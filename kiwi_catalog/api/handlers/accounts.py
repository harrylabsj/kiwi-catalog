# Copyright 2026 harrylabsj
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""商家账号 API（docs/accounts.md）：注册/登录/登出/我的/申请 token。

- register / login 公开（限流防爆破）；登录签发会话 cookie
  （httpOnly + Secure + SameSite=Lax，7 天）；
- me / token-request 需会话（cookie kiwi_session）；
- token 明文仅在已登录会话 `/me` 返回（merchant_tokens.token_encrypted 解密）；
- cookie 传输：fallback 经 payload["_cookie"]，FastAPI 经 request.cookies。
"""

from __future__ import annotations

from pathlib import Path
import sqlite3
from typing import Any

from kiwi_catalog.agent_catalog.sqlite_repository import append_catalog_audit
from kiwi_catalog.api.handlers.common import require_field
from kiwi_catalog.api.handlers.hosted_publication import hosted_base_url
from kiwi_catalog.core.errors import AuthError, ConflictError, ValidationError
from kiwi_catalog.db.session import db_session, now_iso
from kiwi_catalog.services import account_agents as account_agents_service
from kiwi_catalog.services import accounts as accounts_service
from kiwi_catalog.services import binding_requests as binding_requests_service
from kiwi_catalog.services.rate_limit import (
    SQLiteRateLimitBackend,
    enforce_rate_limit,
)

_LOGIN_RATE_LIMIT_PER_15MIN_ENV = "KIWI_CATALOG_LOGIN_RATE_LIMIT_PER_15MIN"


def _audit_token_view(conn: Any, account: dict[str, Any], view: dict[str, Any]) -> None:
    """Record a token reveal without ever putting the bearer value in the audit log."""
    token = view.get("token")
    if not isinstance(token, dict) or token.get("status") != "active":
        return
    merchant_id = str(token.get("merchant_id") or view.get("merchant_id") or "")
    if not merchant_id:
        return
    append_catalog_audit(
        conn,
        "",
        f"account:{account.get('account_id')}",
        "merchant_token_viewed",
        {"merchant_id": merchant_id, "surface": "authenticated_account_view"},
    )


def _redact_token_plaintext(view: dict[str, Any]) -> dict[str, Any]:
    """登录/verify 响应不回明文 owner token（仅 /me 明示回显，审查 L4）。

    ``_audit_token_view`` 已记录回显审计；此处只把明文字段置空，保留
    status/merchant_id 等元数据，避免通过 WAF/代理 body 日志泄露凭据。
    """
    token = view.get("token")
    if isinstance(token, dict):
        redacted = dict(token)
        redacted["token"] = ""
        return {**view, "token": redacted}
    return view


def _client_ip_prefix(payload: dict[str, Any]) -> str:
    """review 2-30：取客户端 IP 的截断前缀作限流桶键（/24 IPv4、/48 IPv6）。

    fallback/FastAPI 两栈经 payload['_client_ip'] 注入（enrollments 同款）；
    缺失时归 'unknown'（限流仍然生效，只是共享一个桶——fail-closed）。
    """
    ip = str(payload.get("_client_ip") or "").strip()
    if ip == "":
        return "unknown"
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:3])
    parts = ip.split(".")
    return ".".join(parts[:3]) if len(parts) == 4 else ip


def _login_rate_limit_per_15min() -> int:
    import os

    raw = os.environ.get(_LOGIN_RATE_LIMIT_PER_15MIN_ENV) or ""
    try:
        value = int(raw)
        return value if value > 0 else 10
    except ValueError:
        return 10


def _enforce_login_ip_limit(
    conn: sqlite3.Connection,
    db_path: str | Path,
    payload: dict[str, Any],
    *,
    scope: str,
) -> None:
    """登录家族的 per-IP 桶（审查 P2）。

    只有 per-email 桶时，密码喷洒可换邮箱绕过；per-IP 上限按邮箱预算的
    5 倍（至少 20/15min）给出，与注册/发码路径同口径。
    """
    limit = _login_rate_limit_per_15min()
    if limit <= 0:
        return
    ip_limit = max(limit * 5, 20)
    _enforce_persisted_rate_limit(
        conn,
        db_path,
        key=f"{scope}-ip:{_client_ip_prefix(payload)}",
        limit=ip_limit,
        window_seconds=900,
        description=f"{scope} per-IP ({ip_limit}/15min per IP prefix)",
    )


def _enforce_persisted_rate_limit(
    conn: sqlite3.Connection,
    db_path: str | Path,
    *,
    key: str,
    limit: int,
    window_seconds: int,
    description: str,
) -> None:
    """Consume an auth-attempt budget in its own committed transaction.

    Authentication failures (wrong password, bad verification code, duplicate
    registration) abort the surrounding request and therefore never reach the
    ``db_session`` commit. Counting the attempt in that same transaction makes
    the counter vanish exactly when it matters most.

    Use a separate connection/session instead of committing the caller's
    connection: a caller may already hold an uncommitted business write, and
    that write must still roll back on failure. Each bucket is committed
    independently, so a breach in a later bucket cannot roll back earlier
    counts. The consume itself remains the atomic ``INSERT ... ON CONFLICT``
    in SQLiteRateLimitBackend.
    """
    # The caller must not hold an uncommitted write: a separate connection
    # cannot safely commit the counter while that write lock is held. All
    # current call sites consume rate limits before business writes; reject
    # any future call that violates the ordering instead of accidentally
    # committing or blocking on the caller's transaction.
    if conn.in_transaction:
        raise RuntimeError("auth rate limit must be consumed before business writes")
    with db_session(db_path) as limit_conn:
        backend = SQLiteRateLimitBackend(
            limit_conn, table="merchant_application_limits", key_column="actor_key"
        )
        enforce_rate_limit(
            backend,
            key=key,
            limit=limit,
            window_seconds=window_seconds,
            description=description,
        )


def _session_token(payload: dict[str, Any]) -> str:
    """从请求取会话 token：cookie 优先（页面），X-Kiwi-Session header 备选。"""
    cookie = accounts_service.session_token_from_cookie(
        str(payload.get("_cookie") or "")
    )
    return cookie or str(payload.get("kiwi_session") or "")


def _require_session(
    db_path: str | Path, payload: dict[str, Any]
) -> tuple[Any, Any, dict[str, Any]]:
    """会话 → (db_session 上下文, 已 enter 的 conn, account dict)。

    调用方负责 finally 里 _ctx.__exit__；无效/过期抛 AuthError（会话前
    已 enter 的上下文在异常路径自行 exit，避免连接泄漏）。
    """
    session_token = _session_token(payload)
    if not session_token:
        raise AuthError("login required")
    _ctx = db_session(db_path)
    conn = _ctx.__enter__()
    try:
        account = accounts_service.resolve_session(conn, session_token)
    except Exception:
        # 审查 L6：resolve_session 抛异常时上下文未 exit，连接泄漏（此前只在
        # account is None 路径 exit）。异常路径显式 exit 再重抛。
        _ctx.__exit__(None, None, None)
        raise
    if account is None:
        _ctx.__exit__(None, None, None)
        raise AuthError("session expired or invalid")
    return _ctx, conn, account


def request_register_code(
    db_path: str | Path, payload: dict[str, Any]
) -> dict[str, Any]:
    """POST /v1/accounts/register/code（公开）——邮箱先行注册第一步：发验证码。

    邮箱已注册 → 409（**明确提示**，刻意接受枚举代价换取 UX 清晰：商家一眼
    知道该去登录而不是等一封永远不来的验证码）。否则签发 6 位码并发信；
    发信失败抛异常（fail-closed，与 issue_verification 同语义）——预留式
    写入失败时恢复覆盖前的旧验证码/已签发 ticket，新邮箱则删除半条预留，
    不留不可用记录。console 模式响应回显明文码（开发/演示，也是验收脚本的
    契约）；smtp 模式只进邮箱。

    限流三道闸（发信风险随发码步骤前移）：per-email + per-IP 前缀 + 全局
    发信预算——只靠 per-email 挡不住轮换邮箱的邮件轰炸/垃圾中继。
    """
    email = str(require_field(payload, "email")).strip().lower()
    with db_session(db_path) as conn:
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"register-code:{email}",
                limit=limit,
                window_seconds=900,
                description=f"register code ({limit}/15min per email)",
            )
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"register-code-ip:{_client_ip_prefix(payload)}",
                limit=max(limit * 5, 20),
                window_seconds=900,
                description=f"register code per-IP ({max(limit * 5, 20)}/15min per IP prefix)",
            )
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key="register-code-email:global",
                limit=max(limit * 50, 200),
                window_seconds=900,
                description=(
                    f"register code global email budget ({max(limit * 50, 200)}/15min)"
                ),
            )
        if accounts_service.account_by_email(conn, email) is not None:
            raise ConflictError("email already registered")
        # 惰性清理过期预验证行（同 connector_identity_requests 的清理语义），
        # 避免弃号邮箱永久占行。
        accounts_service.purge_expired_registrations(conn)
        code = accounts_service.start_registration(conn, email)
    return {"ok": True, "email": email, "verification_code": accounts_service.deliver_code(db_path, code)}


def verify_register_code(
    db_path: str | Path, payload: dict[str, Any]
) -> dict[str, Any]:
    """POST /v1/accounts/register/verify（公开）——验码并签发一次性 ticket。

    通过后返回 ``verification_ticket``（15 分钟、单次使用），register 必须凭
    它建号。**不建号、不发会话**。

    失败一律同形（邮箱没发过码 / 码错 / 码过期都在同一分支），不给侧信道
    区分"这个邮箱正处在注册流程中"——沿用 review 3-64 的三态同形做法。
    """
    email = str(require_field(payload, "email")).strip().lower()
    code = str(require_field(payload, "code")).strip()
    with db_session(db_path) as conn:
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            # 6 位码只有 1e6 空间：per-email 桶是穷举爆破的第一道闸。
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"register-verify:{email}",
                limit=limit,
                window_seconds=900,
                description=f"register code verification ({limit}/15min per email)",
            )
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"register-verify-ip:{_client_ip_prefix(payload)}",
                limit=max(limit * 5, 20),
                window_seconds=900,
                description=(
                    f"register code verification per-IP ({max(limit * 5, 20)}/15min"
                    " per IP prefix)"
                ),
            )
        ticket = accounts_service.verify_registration_code(conn, email, code)
        if not ticket:
            raise AuthError("invalid or expired verification code")
    return {
        "ok": True,
        "email": email,
        "verification_ticket": ticket,
        "expires_in": 900,
    }


def register(
    db_path: str | Path, payload: dict[str, Any]
) -> dict[str, Any]:
    """POST /v1/accounts/register（公开）——邮箱先行注册最后一步：建号 + 自动登录。

    必须先走 register/code → register/verify 拿到 ``verification_ticket``
    （15 分钟、单次使用）。**服务端强制**校验该凭据——页面上的字段解锁只是
    UX，绕过页面直接调接口必须同样被拒。

    建号即 ``email_verified=1``（本流程已证明邮箱归属），因此"已注册、邮箱
    待验证"的中间态对新账号不再出现；注册成功即签发会话（与 verify-email
    通过后的行为一致），商家不必再手工登录一次。

    事务提交后再发欢迎信与运营通知（旁路，发信失败不影响建号）。
    """
    email = str(require_field(payload, "email")).strip().lower()
    password = str(require_field(payload, "password"))
    merchant_name = str(require_field(payload, "merchant_name")).strip()
    phone = str(require_field(payload, "phone")).strip()
    wechat = str(payload.get("wechat") or "").strip()
    # 故意不用 require_field：ticket 校验由 register_account 在**字段校验之后**
    # 执行，否则"商家名称必填"这类 400 会被 ticket 的 400 掩盖，商家看不出
    # 到底是哪一步不对。
    verification_ticket = str(payload.get("verification_ticket") or "").strip()
    # 运营归因：只接受白名单入口值（register_account 内再校验一次）；
    # 老客户端不传 → unknown，不猜测 Referer/UA。
    registration_source = str(payload.get("source") or "").strip()

    with db_session(db_path) as conn:
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"register:{email}",
                limit=limit,
                window_seconds=900,
                description=f"account register ({limit}/15min per email)",
            )
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"register-ip:{_client_ip_prefix(payload)}",
                limit=max(limit * 5, 20),
                window_seconds=900,
                description=f"account register per-IP ({max(limit * 5, 20)}/15min per IP prefix)",
            )
        registered = accounts_service.register_account(
            conn,
            email=email,
            password=password,
            merchant_name=merchant_name,
            phone=phone,
            wechat=wechat,
            verification_ticket=verification_ticket,
            registration_source=registration_source,
        )
        session_token = accounts_service.create_session(
            conn, int(registered["account_id"])
        )
        result = {
            "ok": True,
            "account_id": registered["account_id"],
            "email": registered["email"],
            "email_verified": True,
            "registration_source": registered["registration_source"],
            "__cookies__": [accounts_service.session_cookie_value(session_token)],
        }
    # 两封信都在事务提交之后发：账号已落库，发信失败不得影响注册
    # ——两个函数自身都不抛异常（旁路语义）。
    accounts_service.send_welcome_email(
        merchant_name=merchant_name,
        account_email=str(registered["email"]),
    )
    accounts_service.notify_admin_new_registration(
        merchant_name=merchant_name,
        account_email=str(registered["email"]),
        merchant_id=str(registered["merchant_id"]),
        account_id=registered["account_id"],
        phone=phone,
        wechat=wechat,
        created_at=now_iso(),
    )
    return result


def login(db_path: str | Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /v1/accounts/login（公开）——校验 + 签发会话 cookie。

    邮箱未验证 → 403（提示先验证邮箱）。
    """
    email = str(require_field(payload, "email")).strip()
    password = str(require_field(payload, "password"))

    with db_session(db_path) as conn:
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"login:{email.lower()}",
                limit=limit,
                window_seconds=900,
                description=f"account login ({limit}/15min per email)",
            )
            _enforce_login_ip_limit(conn, db_path, payload, scope="login")
        account = accounts_service.authenticate(conn, email, password)
        if account is None:
            raise AuthError("invalid email or password")
        if str(account.get("status") or "") != "active":
            # 停用账号（凭据已验证正确）：明确告知，而不是伪装成密码错误。
            # 现有会话已在 resolve_session 处 fail-closed 删除，登录被拒后
            # 商家不会再被门禁弹回登录页循环。
            raise AuthError("账号已被停用，如有疑问请联系平台")
        if int(account.get("email_verified") or 0) != 1:
            raise AuthError("email not verified — check your inbox for the code")
        session_token = accounts_service.create_session(conn, int(account["account_id"]))
        view = accounts_service.account_view(conn, account)
        _audit_token_view(conn, account, view)
        return {
            "ok": True,
            **_redact_token_plaintext(view),
            "__cookies__": [accounts_service.session_cookie_value(session_token)],
        }


def verify_email(db_path: str | Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /v1/accounts/verify-email（公开）——验证码校验，通过后自动登录。"""
    email = str(require_field(payload, "email")).strip().lower()
    code = str(require_field(payload, "code")).strip()

    with db_session(db_path) as conn:
        # 审查 H4：验证码校验此前无限流——6 位码（1M 空间）可在 15min 窗口内被
        # 穷举，进而账号接管。按邮箱限流（复用登录限流 env，默认 10/15min）。
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"verify-email:{email.lower()}",
                limit=limit,
                window_seconds=900,
                description=f"email verification ({limit}/15min per email)",
            )
            _enforce_login_ip_limit(conn, db_path, payload, scope="verify-email")
        account = accounts_service.account_by_email(conn, email)
        if account is None:
            raise AuthError("invalid verification code")
        if int(account.get("email_verified") or 0) == 1:
            raise AuthError("email already verified")
        if not accounts_service.verify_email_code(conn, int(account["account_id"]), code):
            raise AuthError("invalid or expired verification code")
        session_token = accounts_service.create_session(conn, int(account["account_id"]))
        view = accounts_service.account_view(conn, account)
        _audit_token_view(conn, account, view)
        result = {
            "ok": True,
            **_redact_token_plaintext(view),
            "__cookies__": [accounts_service.session_cookie_value(session_token)],
        }
    # 欢迎信同样在提交之后发：验证结果已落库，发信失败不影响商家进入后台
    # ——send_welcome_email 自身不抛异常（旁路语义）。
    accounts_service.send_welcome_email(
        merchant_name=str(account.get("merchant_name") or ""),
        account_email=str(account["email"]),
    )
    return result


def resend_code(db_path: str | Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /v1/accounts/resend-code（公开）——重新签发验证码。"""
    email = str(require_field(payload, "email")).strip().lower()
    with db_session(db_path) as conn:
        # 审查 H4：重发验证码同样按邮箱限流，防对某邮箱的刷码骚扰。
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"resend-code:{email.lower()}",
                limit=limit,
                window_seconds=900,
                description=f"verification code resend ({limit}/15min per email)",
            )
        # review 2-30：resend 同样补 per-IP 桶（与 register 同口径）。
        if limit > 0:
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"resend-code-ip:{_client_ip_prefix(payload)}",
                limit=max(limit * 5, 20),
                window_seconds=900,
                description=f"verification code resend per-IP ({max(limit * 5, 20)}/15min per IP prefix)",
            )
            # review 2-30：resend 全局发信预算（同 register）。
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key="resend-code-email:global",
                limit=max(limit * 50, 200),
                window_seconds=900,
                description=f"verification code resend global email budget ({max(limit * 50, 200)}/15min)",
            )
        account = accounts_service.account_by_email(conn, email)
        # review 3-64（A316 收窄）：SMTP 模式下 unknown / known / verified
        # 三态同形通用结果（A313 实证 verified 403、unknown sent:false 仍
        # 枚举）。unknown/verified 不发信不落码；console 开发模式对「已知且
        # 未验证」明示验证码（文档化开发语义）。
        generic = {"ok": True, "email": email, "verification_code": ""}
        if account is None:
            return generic
        if int(account.get("email_verified") or 0) == 1:
            return generic
        code = accounts_service.issue_verification(
            conn, int(account["account_id"]), email
        )
    return {
        "ok": True,
        "email": email,
        "verification_code": accounts_service.deliver_code(db_path, code),  # console 模式才有值
    }


def forgot_password(db_path: str | Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /v1/accounts/forgot-password（公开）——签发密码重置验证码。

    防枚举：邮箱不存在也返回同样的 ok 通用文案（只是不发码）。console
    模式响应带 reset_code（开发/演示）；smtp 模式为空串。
    """
    email = str(require_field(payload, "email")).strip().lower()

    with db_session(db_path) as conn:
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"forgot:{email}",
                limit=limit,
                window_seconds=900,
                description=f"password reset request ({limit}/15min per email)",
            )
            _enforce_login_ip_limit(conn, db_path, payload, scope="forgot-password")
        account = accounts_service.account_by_email(conn, email)
        code: str | accounts_service.PendingCode = ""
        if account is not None:
            code = accounts_service.issue_password_reset(
                conn, int(account["account_id"]), email
            )
    return {
        "ok": True,
        "message": "如果该邮箱已注册，重置验证码已发送",
        "reset_code": accounts_service.deliver_code(db_path, code),  # console 模式才有值
    }


def reset_password(db_path: str | Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /v1/accounts/reset-password（公开）——重置码改密。

    账号不存在与码错误统一 AuthError（不区分，防枚举侧信道）。成功后
    该账号全部会话失效、邮箱标记已验证（服务层语义）。
    """
    email = str(require_field(payload, "email")).strip().lower()
    code = str(require_field(payload, "code")).strip()
    new_password = str(require_field(payload, "new_password"))
    if len(new_password) < 8:
        raise ValidationError("password must be at least 8 characters")
    if len(new_password) > 200:
        raise ValidationError("password too long")

    with db_session(db_path) as conn:
        # 审查 H4：密码重置码校验此前无限流——6 位码（1M 空间）可在 15min 窗口
        # 内被穷举，成功后还会把 email_verified 翻 1，攻击者即可登录读明文
        # 商家 token。按邮箱限流（复用登录限流 env，默认 10/15min）。
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            _enforce_persisted_rate_limit(
                conn,
                db_path,
                key=f"reset-password:{email.lower()}",
                limit=limit,
                window_seconds=900,
                description=f"password reset verification ({limit}/15min per email)",
            )
            _enforce_login_ip_limit(conn, db_path, payload, scope="reset-password")
        account = accounts_service.account_by_email(conn, email)
        if account is None or not accounts_service.reset_password(
            conn, account, code, new_password
        ):
            raise AuthError("invalid or expired reset code")
        return {"ok": True, "message": "password reset"}


def logout(db_path: str | Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /v1/accounts/logout（会话）——销毁会话。"""
    session_token = _session_token(payload)
    with db_session(db_path) as conn:
        if session_token:
            accounts_service.destroy_session(conn, session_token)
        return {"ok": True, "message": "logged out"}


def me(db_path: str | Path, payload: dict[str, Any], query: dict[str, Any]) -> dict[str, Any]:
    """GET /v1/accounts/me（会话）——账号视图（含 token 明文，仅 active）。"""
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        view = accounts_service.account_view(conn, account)
        _audit_token_view(conn, account, view)
        return {"ok": True, **view}
    finally:
        _ctx.__exit__(None, None, None)


def token_request(
    db_path: str | Path, payload: dict[str, Any], query: dict[str, Any]
) -> dict[str, Any]:
    """POST /v1/accounts/token-request（会话）——"我的"里申请 token。

    已有 active → 返回现状；已有 pending → 提示等待；否则建 pending 工单。
    domain/purpose 均选填（D7：门户已零输入，仅 CLI 与老调用方可能带）。
    """
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        # 审查 P3：token-request 此前无限流——被拒/被吊销商户可循环重申请
        # 无限刷 admin 工单（每张需人工 reject）。复用登录限流的 env 值
        # （非正值回退安全默认），按账号维度限流。
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            backend = SQLiteRateLimitBackend(
                conn, table="merchant_application_limits", key_column="actor_key"
            )
            enforce_rate_limit(
                backend,
                key=f"token-request:{str(account.get('id') or account.get('email') or 'unknown')}",
                limit=limit,
                window_seconds=900,
                description=f"token request ({limit}/15min per account)",
            )
        result = accounts_service.request_token(
            conn,
            account,
            domain=str(payload.get("domain") or ""),
            agent_name=str(payload.get("agent_name") or ""),
            agent_id=str(payload.get("agent_id") or ""),
            phone=str(payload.get("phone") or ""),
            purpose=str(payload.get("purpose") or ""),
        )
    finally:
        _ctx.__exit__(None, None, None)
    # 通知必须在事务提交之后（_ctx.__exit__）再发：既保证工单已落库，
    # 也避免发信失败牵连申请——notify_admin_new_application 自身不抛异常。
    if result.get("status") == "pending" and result.get("application_id"):
        accounts_service.notify_admin_new_application(
            merchant_name=str(account.get("merchant_name") or ""),
            account_email=str(account.get("email") or ""),
            merchant_id=str(account.get("merchant_id") or ""),
            account_id=account.get("account_id") or "",
            application_id=result.get("application_id") or "",
            domain=str(payload.get("domain") or ""),
            purpose=str(payload.get("purpose") or ""),
            created_at=now_iso(),
        )
    return {"ok": True, **_redact_token_plaintext(result)}


def profile(db_path: str | Path, payload: dict[str, Any]) -> dict[str, Any]:
    """POST /v1/accounts/profile（会话）——更新账户基本信息（商家名称/电话/微信）。"""
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        view = accounts_service.update_profile(
            conn,
            account,
            merchant_name=str(payload.get("merchant_name") or ""),
            phone=str(payload.get("phone") or ""),
            wechat=str(payload.get("wechat") or ""),
            agent_id=str(payload.get("agent_id") or ""),
        )
        return {"ok": True, **_redact_token_plaintext(view)}
    finally:
        _ctx.__exit__(None, None, None)


# ── 接入记录 / 名片只读（D3；设计 §4.3①/§5.2，门户不产出内容）──────────────


def create_agent(
    db_path: str | Path, payload: dict[str, Any], query: dict[str, Any]
) -> dict[str, Any]:
    """POST /v1/accounts/agents（会话）——创建（或取回）我的接入记录。

    幂等 upsert：已有记录原地返回（一商家一 agent）；否则新建
    self_registered/direct、canonical_domain 留空。限流按账号（与
    token-request 同一 env 值，0 = 禁用）。
    """
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            backend = SQLiteRateLimitBackend(
                conn, table="merchant_application_limits", key_column="actor_key"
            )
            enforce_rate_limit(
                backend,
                key=f"agent-create:{str(account.get('id') or account.get('email') or 'unknown')}",
                limit=limit,
                window_seconds=900,
                description=f"agent create ({limit}/15min per account)",
            )
        return account_agents_service.ensure_my_catalog_agent(
            conn, account, base_url=hosted_base_url()
        )
    finally:
        _ctx.__exit__(None, None, None)


def list_agents(
    db_path: str | Path, payload: dict[str, Any], query: dict[str, Any]
) -> dict[str, Any]:
    """GET /v1/accounts/agents（会话）——我的接入记录列表（含名片状态/绑定摘要/稳定读地址）。"""
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        return account_agents_service.list_my_catalog_agents(
            conn, account, base_url=hosted_base_url()
        )
    finally:
        _ctx.__exit__(None, None, None)


def get_agent_card(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any], query: dict[str, Any]
) -> dict[str, Any]:
    """GET /v1/accounts/agents/{cagt}/card（会话）——名片详情。

    归属检查：会话 merchant_id 必须等于 agent 的 merchant_id，不一致一律
    404（与不存在不可区分）。
    """
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        return account_agents_service.get_my_agent_card(
            conn, account, catalog_agent_id, base_url=hosted_base_url()
        )
    finally:
        _ctx.__exit__(None, None, None)


def set_agent_card_state(
    db_path: str | Path,
    catalog_agent_id: str,
    payload: dict[str, Any],
    query: dict[str, Any],
    action: str,
) -> dict[str, Any]:
    """POST /v1/accounts/agents/{cagt}/card/{pause|resume|withdraw}（会话）——门户名片治理（P1）。

    与运行时签名面（cloud_card）同一状态转移核心；CAS：body 带
    `expected_revision`，不匹配 → 409；非本商家 → 404；限流按账号（与
    token-request 同一 env 值，0 = 禁用）。防重放：会话通道与既有账号写端点
    同一约定（SameSite=Lax cookie + 按账号限流），不引入新机制。
    """
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            backend = SQLiteRateLimitBackend(
                conn, table="merchant_application_limits", key_column="actor_key"
            )
            enforce_rate_limit(
                backend,
                key=f"card-govern:{str(account.get('id') or account.get('email') or 'unknown')}",
                limit=limit,
                window_seconds=900,
                description=f"card governance ({limit}/15min per account)",
            )
        return account_agents_service.set_my_card_state(
            conn,
            account,
            catalog_agent_id,
            action=action,
            expected_revision=payload.get("expected_revision"),
        )
    finally:
        _ctx.__exit__(None, None, None)


# ── 绑定请求确认/拒绝（D1；设计 §4.3③，首次绑定两步闭环的门户侧）──────────


def list_pending_bindings(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any], query: dict[str, Any]
) -> dict[str, Any]:
    """GET /v1/accounts/agents/{cagt}/bindings/pending（会话）——待确认接入请求列表。"""
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        return binding_requests_service.list_pending_requests(conn, account, catalog_agent_id)
    finally:
        _ctx.__exit__(None, None, None)


def decide_binding(
    db_path: str | Path,
    catalog_agent_id: str,
    binding_request_id: str,
    payload: dict[str, Any],
    query: dict[str, Any],
    action: str,
) -> dict[str, Any]:
    """POST /v1/accounts/agents/{cagt}/bindings/{id}/confirm | /reject（会话）。

    confirm：同一事务写 active 绑定 + 消费请求 + 同行其他未决失效 + D2 回填
    canonical_domain；reject：带理由（body.note，必填）标记 rejected 留痕。
    已决请求重复决策 → 409；非本商家 → 404；按账号限流（同 token-request
    的 env 值，0 = 禁用）。
    """
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            backend = SQLiteRateLimitBackend(
                conn, table="merchant_application_limits", key_column="actor_key"
            )
            enforce_rate_limit(
                backend,
                key=f"binding-decide:{str(account.get('id') or account.get('email') or 'unknown')}",
                limit=limit,
                window_seconds=900,
                description=f"binding decision ({limit}/15min per account)",
            )
        if action == "confirm":
            return binding_requests_service.confirm_request(
                conn, account, catalog_agent_id, binding_request_id
            )
        return binding_requests_service.reject_request(
            conn,
            account,
            catalog_agent_id,
            binding_request_id,
            note=str(payload.get("note") or ""),
        )
    finally:
        _ctx.__exit__(None, None, None)


def disconnect_binding(
    db_path: str | Path,
    catalog_agent_id: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """POST /v1/accounts/agents/{cagt}/disconnect（会话；body 带 binding_id）。

    门户「取消连接」：撤销本商家的当前绑定，与运行时签名面的 revoke 同一结果
    （含端点行下线与审计）。非本商家 → 404（与不存在不可区分）；已撤销的绑定
    重复解除幂等返回 `changed:false`；按账号限流（同 token-request 的 env 值）。
    """
    _ctx, conn, account = _require_session(db_path, payload)
    try:
        limit = _login_rate_limit_per_15min()
        if limit > 0:
            backend = SQLiteRateLimitBackend(
                conn, table="merchant_application_limits", key_column="actor_key"
            )
            enforce_rate_limit(
                backend,
                key=f"binding-disconnect:{str(account.get('id') or account.get('email') or 'unknown')}",
                limit=limit,
                window_seconds=900,
                description=f"binding disconnect ({limit}/15min per account)",
            )
        result = account_agents_service.disconnect_my_binding(
            conn, account, catalog_agent_id, str(payload.get("binding_id") or "")
        )
        # 与其它账号写端点一致：成功响应带 ok=True。门户脚本按 r.ok 判断，
        # 缺这个字段会把已经成功的撤销显示成「操作失败」。
        return {"ok": True, **result}
    finally:
        _ctx.__exit__(None, None, None)


def enrollment_detail(db_path: str | Path, enrollment_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    from kiwi_catalog.services import enrollments as service
    ctx, conn, account = _require_session(db_path, payload)
    try:
        backend = SQLiteRateLimitBackend(conn, table="merchant_application_limits", key_column="actor_key")
        enforce_rate_limit(backend, key=f"enrollment-view:{account.get('account_id')}", limit=30,
                           window_seconds=900, description="enrollment preview lookup")
        result = service.public_enrollment(conn, enrollment_id)
        row = conn.execute("select * from enrollments where enrollment_id=?", (enrollment_id,)).fetchone()
        if row and row["merchant_id"] and row["merchant_id"] != account["merchant_id"]:
            from kiwi_catalog.core.errors import NotFoundError
            raise NotFoundError("enrollment not found")
        result["merchant_name"] = account.get("merchant_name", "")
        if row is not None:
            if row["status"] == "ready_for_authorization":
                service.require_portal_enrollment(row)
            challenge = service.owner_challenge(conn, row, account, _session_token(payload))
            if challenge:
                result["owner_challenge"] = challenge
        return result
    finally:
        ctx.__exit__(None, None, None)


def _refuse_binding_takeover(conn, account: dict[str, Any], row: Any) -> None:
    """已有活动绑定的商家，不能被另把密钥的 enrollment 静默顶替。

    授权页 URL 可以被转发（10 分钟有效），而页面上的店铺预览由发起方控制：没有
    配对码核对时，诱骗商家点一下就能把攻击者的 Runtime 绑到商家的目录身份上。
    同一把密钥重跑 `kiwi merchant connect` 仍允许（正常续办/重发名片）；换密钥
    重绑必须先由当前绑定停止（`runtime stop` / 后台断开）或走运营处置。
    """
    from kiwi_catalog.core.errors import ConflictError

    merchant_id = str(account.get("merchant_id") or "")
    if merchant_id == "":
        return
    active = conn.execute(
        "select binding_id, key_id from runtime_bindings where merchant_id=? and status='active'",
        (merchant_id,),
    ).fetchone()
    if active is None:
        return
    if str(active["key_id"] or "") == str(row["key_id"] or ""):
        return
    raise ConflictError(
        "this merchant already has an active Runtime binding; connect again from that runtime "
        "or disconnect it before binding a different one"
    )


def authorize_enrollment(
    db_path: str | Path,
    enrollment_id: str,
    payload: dict[str, Any],
    query: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from kiwi_catalog.services import enrollments as service
    from kiwi_catalog.api.handlers.hosted_publication import hosted_base_url
    from kiwi_catalog.services.account_agents import ensure_my_catalog_agent
    from kiwi_catalog.core.errors import PermissionDenied, NotFoundError
    from urllib.parse import urlsplit
    origin = str(payload.get("_origin") or "")
    referer = str(payload.get("_referer") or "")
    allowed = hosted_base_url().rstrip("/")
    trusted = urlsplit(allowed)
    try:
        source = urlsplit(origin) if origin else urlsplit(referer)
    except ValueError:
        source = urlsplit("")
    if (not (origin or referer) or source.scheme not in ("http", "https") or not source.netloc
            or source.username or source.password or source.scheme != trusted.scheme or source.netloc.lower() != trusted.netloc.lower()):
        raise PermissionDenied("same-origin request required")
    if origin and (source.path or source.query or source.fragment):
        raise PermissionDenied("Origin header must contain an origin only")
    # 配对码只允许走 JSON 请求体：带在查询串里会被代理访问日志、浏览器历史
    # 捕获，且与「不进入 URL」的产品约束冲突。这里显式拒绝而不是静默忽略。
    for name in (query or {}):
        if str(name).lower() in {"user_code", "pairing_code", "pairingcode", "pairing-code",
                                "handoff", "challenge", "proof", "owner_challenge"}:
            raise ValidationError("pairing code must be sent in the JSON request body")
    ctx, conn, account = _require_session(db_path, payload)
    try:
        backend = SQLiteRateLimitBackend(conn, table="merchant_application_limits", key_column="actor_key")
        enforce_rate_limit(backend, key=f"enrollment-authorize:{account.get('account_id')}", limit=10,
                           window_seconds=900, description="enrollment authorization")
        # 配对码是 8 位十六进制短码：账号级预算之外再按 enrollment 计一份，
        # 防止用多个账号轮换猜测同一个待授权请求。成功/失败都计数（与账号桶一致）。
        enforce_rate_limit(backend, key=f"enrollment-pairing:{enrollment_id}", limit=10,
                           window_seconds=900, description="enrollment pairing code")
    except BaseException as exc:
        ctx.__exit__(type(exc), exc, exc.__traceback__)
        raise
    else:
        # tx1 独立提交计数：若把限流放进下面的授权事务，错码/过期等拒绝会把
        # 计数一起回滚——猜测配对码反而完全不受预算约束（与 buyer 日配额同款教训）。
        ctx.__exit__(None, None, None)
    with db_session(db_path) as conn:
        row = conn.execute("select * from enrollments where enrollment_id=?", (enrollment_id,)).fetchone()
        if row is None:
            raise NotFoundError("enrollment not found")
        # 配对码只从 JSON 请求体读取（查询串已在上方显式拒绝）。是否存在、
        # 是否正确统一由 service.authorize 校验：错码与缺码（后端收紧后）都不会
        # 改变 enrollment 状态，前端禁用按钮只是 UX。
        if (row["status"] not in ("ready_for_authorization", "authorized")
                or (row["status"] == "ready_for_authorization" and row["expires_at"] <= now_iso())
                or (row["status"] == "authorized" and row["grant_expires_at"] <= now_iso())
                or (row["merchant_id"] and row["merchant_id"] != account["merchant_id"])):
            from kiwi_catalog.core.errors import ConflictError
            raise ConflictError("enrollment is not available for authorization")
        service.require_portal_enrollment(row)
        _refuse_binding_takeover(conn, account, row)
        agent = ensure_my_catalog_agent(conn, account, base_url=allowed)
        if "handoff" in payload and not isinstance(payload["handoff"], dict):
            raise ValidationError("invalid owner handoff")
        return service.authorize(conn, row, account, str(payload.get("user_code") or ""),
                                 str(agent["catalog_agent_id"]), handoff=payload.get("handoff"),
                                 session_token=_session_token(payload))


def store_opening(db_path: str | Path, payload: dict[str, Any], operation: str,
                  opening_id: str = "") -> dict[str, Any]:
    """Cookie-only owner channel. The issuer and host evidence have no HTTP route.

    可选 ``workbuddy_identity``（新账号绑定模式）随 body 透传给
    ``opening_center.owner_operation``，在事务内验签；本 handler 不自行信任
    任何自报身份。
    """
    import os
    from urllib.parse import urlsplit

    from kiwi_catalog.core.errors import PermissionDenied
    from kiwi_catalog.services.opening_center import owner_operation

    token = accounts_service.session_token_from_cookie(str(payload.get("_cookie") or ""))
    if not token:
        raise AuthError("login required")
    if operation != "read":
        base = os.environ.get("KIWI_CATALOG_PUBLIC_BASE_URL", "").rstrip("/")
        if not base.startswith("https://") or base != "https://" + urlsplit(base).netloc or payload.get("_origin") != base:
            raise PermissionDenied("same-origin owner confirmation required")
    body = {key: val for key, val in payload.items() if not key.startswith("_")}
    # workbuddy_identity 仅作为整体验证入口透传：结构与签名由
    # opening_center._intent → opening_accounts.verify_identity 在事务内核验，
    # 其中 account_scope 为不透明摘要，open_id/密钥不进入日志。默认关（兼容旧路径），
    # KIWI_CATALOG_REQUIRE_WORKBUDDY_IDENTITY=1 时由服务层强制。
    with db_session(db_path) as conn:
        conn.execute("begin" if operation == "read" else "begin immediate")
        account = accounts_service.resolve_session(conn, token, read_only=operation == "read")
        if not account or account["status"] != "active" or account["email_verified"] != 1 or not account["merchant_id"]:
            raise AuthError("verified merchant session required")
        return owner_operation(conn, account, operation, opening_id, body)
