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

"""商家账号体系（注册/登录/会话 + token 加密存储）。

设计（docs/accounts.md）：
- **注册即商家（无需批准）**：注册完成（商家名称 + 邮箱 + 密码）即分配
  平台 merchant_id（mkt_<slug>_<rand>，与审批签发同一 id 空间；存量账号
  会话解析时懒回填）并创建影子 merchants 行——admin dashboard 商家列表
  只读 merchants 表，注册即可见；商家令牌仍需在「我的」提交申请工单、
  经 admin 审批后签发（批准沿用该 merchant_id）；
- **会话**：登录签发随机 session token（SHA-256 落库 + 7 天过期），
  httpOnly cookie 传递（服务端渲染的页面用 cookie，API 端到端测试用 header）；
- **token 找回**：merchant_tokens.token_encrypted 存 Fernet 加密明文——
  登录后"我的"随时可查（解决签发即丢失）；Fernet key 从
  KIWI_CATALOG_OWNER_TOKEN_SECRET 经 scrypt 派生（v2: 前缀标记，旧 SHA-256
  密文仍可解密回退）；
- 密码 hash：PBKDF2-HMAC-SHA256（200k 迭代 + 随机盐）。

依赖例外：cryptography（Fernet）——标准库无可逆加密；安全存储商家
凭证的必要例外，已记入 pyproject dependencies。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
import tomllib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from kiwi_catalog.core.errors import (
    AuthError,
    ConflictError,
    ShoppingCliError,
    ValidationError,
)
from kiwi_catalog.core.tokens import OWNER_SECRET_ENV, configured_owner_secret, token_digest, token_matches
from kiwi_catalog.db.session import now_iso
from kiwi_catalog.services import merchant_tokens as tokens_service

_LOGGER = logging.getLogger(__name__)

_SESSION_TTL_DAYS = 7

# 注册来源白名单（运营归因）：只记录**入口**，不做 Referer/UA 推断。
REGISTRATION_SOURCES = ("unknown", "website", "workbuddy", "admin", "partner", "import")


def normalize_registration_source(value: object) -> str:
    """规范化注册来源；缺省 ``unknown``，白名单外一律拒绝（不静默落库）。"""
    source = str(value or "").strip().lower()
    if not source:
        return "unknown"
    if source not in REGISTRATION_SOURCES:
        raise ValidationError(f"registration_source must be one of {REGISTRATION_SOURCES}")
    return source
_PBKDF2_ITERATIONS = 200_000
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ── 密码 hash（PBKDF2，标准库）───────────────────────────────────────────


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", str(password).encode("utf-8"), salt, _PBKDF2_ITERATIONS
    )
    return f"pbkdf2${_PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_b64, digest_b64 = str(stored).split("$", 3)
        if scheme != "pbkdf2":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        digest = hashlib.pbkdf2_hmac(
            "sha256", str(password).encode("utf-8"), salt, int(iterations)
        )
        return hmac.compare_digest(digest, expected)
    except (ValueError, TypeError):
        return False


# ── token 加密（Fernet，key 从 owner secret 派生）────────────────────────


_FERNET_V2_PREFIX = "v2:"
_KDF_SALT = b"kiwi-token-fernet"
# scrypt 参数（审查 C-H1）：原单次 SHA-256 无拉伸，低熵 secret 可离线爆破。
# n=2^15/r=8/p=1 → ~32MiB 内存硬 + 约 50ms/次，把离线暴力成本抬高数量级。
_KDF_N = 2**15
_KDF_R = 8
_KDF_P = 1


def _owner_secret() -> str:
    secret = configured_owner_secret()
    if not secret:
        raise RuntimeError(f"{OWNER_SECRET_ENV} is not configured")
    return secret


def _fernet(key: bytes) -> Any:
    from cryptography.fernet import Fernet

    return Fernet(base64.urlsafe_b64encode(key))


_fernet_v2_cache: tuple[str, Any] | None = None


def _fernet_v2() -> Any:
    """当前派生（scrypt）：新加密一律用此，密文带 v2: 前缀。

    审查 M5：scrypt（n=2^15 → 32 MiB 内存硬，约 50ms/次）此前每次调用现算，
    ``/me`` / ``login`` / ``verify-email`` 每请求都解密 token → 单请求即可钉
    CPU。进程内按 secret 缓存派生结果（secret 变化时自动失效）。
    """
    global _fernet_v2_cache
    secret = _owner_secret()
    if _fernet_v2_cache is not None and _fernet_v2_cache[0] == secret:
        return _fernet_v2_cache[1]
    key = hashlib.scrypt(
        secret.encode("utf-8"),
        salt=_KDF_SALT,
        n=_KDF_N,
        r=_KDF_R,
        p=_KDF_P,
        # n=2^15/r=8 需 128*n*r = 32 MiB，显式放宽 OpenSSL 默认 32 MiB 上限。
        maxmem=64 * 1024 * 1024,
        dklen=32,
    )
    cipher = _fernet(key)
    _fernet_v2_cache = (secret, cipher)
    return cipher


def _fernet_v1() -> Any:
    """存量兼容：旧密文用单次 SHA-256 派生，仅用于解密回退，不再用于新加密。"""
    key = hashlib.sha256(("kiwi-token-fernet:" + _owner_secret()).encode("utf-8")).digest()
    return _fernet(key)


def encrypt_merchant_token(token: str) -> str:
    return _FERNET_V2_PREFIX + _fernet_v2().encrypt(str(token).encode("utf-8")).decode("ascii")


def decrypt_merchant_token(encrypted: str) -> str:
    if not encrypted:
        return ""
    raw = str(encrypted)
    from cryptography.fernet import InvalidToken

    if raw.startswith(_FERNET_V2_PREFIX):
        cipher = _fernet_v2()
        payload = raw[len(_FERNET_V2_PREFIX):]
    else:
        cipher = _fernet_v1()
        payload = raw
    # 审查 C-H1：解密失败（key 轮换 / 密文损坏）此前被 `except Exception: return ""`
    # 静默吞掉，轮换即静默丢 token。改为 fail-closed：抛类型化错误，由 app
    # 统一映射为错误信封，绝不把「不可恢复」伪装成「无 token」。
    try:
        return cipher.decrypt(payload.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise ShoppingCliError(
            "merchant token 密文无法解密（密钥轮换或数据损坏，需重新签发）"
        ) from exc


# ── 邮箱验证（验证码 + SMTP 发送）────────────────────────────────────────


def assert_email_configuration() -> None:
    """启动期校验：console 模式不得与 SMTP 同时配置（审查 C-13）。

    console 会把验证码放进 HTTP 响应体；若部署同时有生产 SMTP 凭据，说明
    模式误配，必须在启动时失败，而不是等第一个注册请求才 500。
    """
    mode = str(os.environ.get("KIWI_CATALOG_EMAIL_VERIFICATION_MODE") or "").strip().lower()
    if mode == "console" and str(os.environ.get("KIWI_CATALOG_SMTP_HOST") or "").strip():
        raise RuntimeError(
            "refusing console email verification mode while KIWI_CATALOG_SMTP_HOST is configured"
        )


def _verification_mode() -> str:
    """邮件验证模式：smtp（生产发邮件）/ console（开发：验证码随注册响应
    返回）/ 其他或未配置 → fail-closed（注册拒绝，见 register_account）。"""
    assert_email_configuration()
    return str(os.environ.get("KIWI_CATALOG_EMAIL_VERIFICATION_MODE") or "").strip().lower()


def generate_verification_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def store_verification_code(
    conn: sqlite3.Connection, account_id: int, code: str
) -> None:
    """验证码 SHA-256 落库 + 15 分钟过期（不存明文）。"""
    expires_at = (
        datetime.now(UTC) + timedelta(minutes=15)
    ).replace(microsecond=0).isoformat()
    conn.execute(
        "update merchant_accounts set verification_code_hash = ?,"
        " verification_expires_at = ?, updated_at = ? where account_id = ?",
        (token_digest(code), expires_at, now_iso(), account_id),
    )


def _send_email(to: str, subject: str, body: str) -> None:
    """裸发送：标准库 smtplib，凭据走 env。

    env：KIWI_CATALOG_SMTP_HOST / _PORT / _USER / _PASSWORD / _FROM。
    **未配置或发送失败一律抛异常**——调用方决定语义：验证/重置邮件是
    fail-closed（异常 → 事务回滚，见 send_verification_email 的调用链）；
    运营通知是旁路（调用方自行 try/except，不影响请求）。
    """
    host = os.environ.get("KIWI_CATALOG_SMTP_HOST") or ""
    if not host:
        raise RuntimeError("SMTP is not configured")
    import smtplib
    from email.message import EmailMessage

    port = int(os.environ.get("KIWI_CATALOG_SMTP_PORT") or "587")
    user = os.environ.get("KIWI_CATALOG_SMTP_USER") or ""
    password = os.environ.get("KIWI_CATALOG_SMTP_PASSWORD") or ""
    from_addr = os.environ.get("KIWI_CATALOG_SMTP_FROM") or user

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = from_addr
    message["To"] = to
    message.set_content(body)
    with smtplib.SMTP(host, port, timeout=15) as smtp:
        smtp.starttls()
        if user:
            smtp.login(user, password)
        smtp.send_message(message)


def _send_fail_closed(to: str, subject: str, body: str) -> None:
    """fail-closed 发送：配置缺失 / 连接失败 / 认证失败照旧抛异常（服务端问题）。

    唯一例外是**收件人被邮件服务端拒收**（`SMTPRecipientsRefused`，典型如格式
    合法但不存在的地址）：那是调用方的输入问题，不是服务故障。此前它会一路
    冒泡成 500——既不准确，也把用户可修复的错误报成了服务端错误。

    取舍：smtplib 对**临时性拒收**（灰名单、4xx 退信重试）抛的也是同一个异常，
    因此这类情况同样报 400 `email address is not deliverable`。把它当 5xx 会
    让用户以为平台挂了，而当 4xx 至少提示"换个地址或稍后重试"是可行动的；
    如果将来要区分，需要解析 `SMTPRecipientsRefused.recipients` 里的状态码。
    """
    import smtplib

    try:
        _send_email(to, subject, body)
    except smtplib.SMTPRecipientsRefused:
        raise ValidationError("email address is not deliverable") from None


def send_verification_email(email: str, code: str) -> None:
    """发送验证邮件。发送失败抛异常（待发验证码保持不可用）；
    收件人被拒收 → ValidationError（400），不是 500。"""
    _send_fail_closed(
        email,
        "Kiwi 商家账号邮箱验证码",
        f"你的 Kiwi 商家账号验证码是：{code}\n\n15 分钟内有效。如果不是你注册的，请忽略此邮件。",
    )


@dataclass(frozen=True)
class PendingCode:
    kind: str
    email: str
    code: str = field(repr=False)
    reservation: str = field(repr=False)
    # 预留覆盖前的旧 digest 状态（列名, 值）——SMTP 失败时按 CAS 恢复，让旧码
    # 重新可用；None 表示此前没有记录（仅注册新行），失败时删除半条预留。
    previous: tuple[tuple[str, str], ...] | None = field(repr=False, default=None)


def _reserve_code(
    kind: str, email: str, previous: tuple[tuple[str, str], ...] | None = None
) -> tuple[str, str | PendingCode]:
    mode = _verification_mode()
    code = generate_verification_code()
    if mode == "console":
        return token_digest(code), code
    if mode != "smtp":
        raise RuntimeError("email verification is not configured (KIWI_CATALOG_EMAIL_VERIFICATION_MODE)")
    reservation = "pending:" + secrets.token_urlsafe(24)
    return reservation, PendingCode(kind, email, code, reservation, previous)


def deliver_code(db_path: str | Path, pending: str | PendingCode) -> str:
    if isinstance(pending, str):
        return pending
    from kiwi_catalog.db.session import db_session

    targets = {
        "registration": ("registration_verifications", "code_hash"),
        "verification": ("merchant_accounts", "verification_code_hash"),
        "reset": ("merchant_accounts", "reset_code_hash"),
    }
    sender = send_password_reset_email if pending.kind == "reset" else send_verification_email
    try:
        sender(pending.email, pending.code)
    except Exception:
        table, column = targets[pending.kind]
        with db_session(db_path) as conn:
            if pending.previous is None:
                # 新注册：发送失败删除半条预留（与修复前整事务回滚等价）。
                conn.execute(f"delete from {table} where email=? and {column}=?",
                             (pending.email, pending.reservation))
            else:
                # 重发/换发：恢复被预留覆盖的旧 digest——旧验证/重置码在 SMTP
                # 故障期间仍然可用。CAS（code_hash=预留）保证只在本预留仍是当前
                # 值时回写，不覆盖并发重发写入的新预留。
                assignments = ", ".join(f"{name}=?" for name, _ in pending.previous)
                conn.execute(
                    f"update {table} set {assignments} where email=? and {column}=?",
                    (*[value for _, value in pending.previous], pending.email, pending.reservation),
                )
        raise
    table, column = targets[pending.kind]
    with db_session(db_path) as conn:
        # A resend or successfully consumed code wins over a delayed SMTP callback.
        conn.execute(f"update {table} set {column}=? where email=? and {column}=?",
                     (token_digest(pending.code), pending.email, pending.reservation))
    return ""


def issue_verification(conn: sqlite3.Connection, account_id: int, email: str) -> str | PendingCode:
    previous = conn.execute(
        "select verification_code_hash, verification_expires_at"
        " from merchant_accounts where account_id=?",
        (account_id,),
    ).fetchone()
    restore = None
    if previous is not None:
        restore = (
            ("verification_code_hash", str(previous["verification_code_hash"] or "")),
            ("verification_expires_at", str(previous["verification_expires_at"] or "")),
        )
    digest, delivery = _reserve_code("verification", email, restore)
    conn.execute("update merchant_accounts set verification_code_hash=?, verification_expires_at=?,"
                 " updated_at=? where account_id=?", (digest, _registration_expiry(), now_iso(), account_id))
    return delivery


def _registration_expiry(*, minutes: int = 15) -> str:
    """15 分钟口径的过期时刻——与 store_verification_code / issue_password_reset
    的硬编码 15 分钟同一约定（那两处暂未抽常量，此处不顺手改，避免混入无关改动）。"""
    return (datetime.now(UTC) + timedelta(minutes=minutes)).replace(
        microsecond=0
    ).isoformat()


def purge_expired_registrations(
    conn: sqlite3.Connection, *, keep_seconds: int = 86_400
) -> int:
    """惰性清理预验证行：删掉过期超过 keep_seconds 的记录，返回删除条数。

    形状参照 services/connector_identity.py 的 `delete ... where expires_at < ?`。
    这里比 15 分钟多留一天，便于排查"商家说收到码但注册不上"这类工单；
    调用方在 start 里顺手执行，不引独立定时任务。
    """
    cutoff = (
        datetime.now(UTC) - timedelta(seconds=keep_seconds)
    ).replace(microsecond=0).isoformat()
    cursor = conn.execute(
        "delete from registration_verifications"
        " where coalesce(nullif(ticket_expires_at, ''), code_expires_at) < ?",
        (cutoff,),
    )
    return int(cursor.rowcount or 0)


def start_registration(conn: sqlite3.Connection, email: str) -> str | PendingCode:
    """邮箱先行注册第一步：为「尚未注册」的邮箱签发注册验证码。

    console 模式返回明文码（开发/演示，也是验收脚本的契约）；smtp 模式返回
    空串。**发信失败抛异常**（fail-closed，与 issue_verification 同款语义）：
    SMTP 模式先保存不可用的预留标识，发送成功后按标识启用验证码；发送失败时
    deliver_code 恢复覆盖前的旧验证码/已签发 ticket（新邮箱则删除半条预留）。

    调用方必须先确认该邮箱未注册——这里不做存在性检查，重复注册由
    register_account 的 UNIQUE 约束兜底。
    """
    normalized = str(email or "").strip().lower()
    previous = conn.execute(
        "select code_hash, code_expires_at, ticket_hash, ticket_expires_at"
        " from registration_verifications where email = ?",
        (normalized,),
    ).fetchone()
    restore = None
    if previous is not None:
        restore = (
            ("code_hash", str(previous["code_hash"] or "")),
            ("code_expires_at", str(previous["code_expires_at"] or "")),
            ("ticket_hash", str(previous["ticket_hash"] or "")),
            ("ticket_expires_at", str(previous["ticket_expires_at"] or "")),
        )
    digest, delivery = _reserve_code("registration", normalized, restore)
    now = now_iso()
    conn.execute(
        "insert into registration_verifications"
        " (email, code_hash, code_expires_at, ticket_hash, ticket_expires_at,"
        "  created_at, updated_at)"
        " values (?, ?, ?, '', '', ?, ?)"
        " on conflict(email) do update set"
        " code_hash = excluded.code_hash,"
        " code_expires_at = excluded.code_expires_at,"
        # 重发即作废上一张 ticket：否则反复点"重新发送"能刷出多张有效凭据。
        " ticket_hash = '',"
        " ticket_expires_at = '',"
        " updated_at = excluded.updated_at",
        (normalized, digest, _registration_expiry(), now, now),
    )
    return delivery


def verify_registration_code(
    conn: sqlite3.Connection, email: str, code: str
) -> str:
    """校验注册验证码：恒时比较 + 未过期；成则返回一次性 ticket，失败返回空串。

    成功副作用：码当场作废（一次性）、签发 ``secrets.token_urlsafe(32)`` 的
    ticket 并落 SHA-256、15 分钟过期。register_account 必须凭这张 ticket 才
    建号——**不能只记"该邮箱已验证"的时间戳**，那等于一个没有凭据的能力：
    任何知道该邮箱的人都能在窗口内抢先建号并设自己的密码（账号接管）。
    ticket 只有真正读到过验证码的人持有。
    """
    normalized = str(email or "").strip().lower()
    row = conn.execute(
        "select code_hash, code_expires_at from registration_verifications where email = ?",
        (normalized,),
    ).fetchone()
    if row is None:
        return ""
    stored_hash = str(row["code_hash"] or "")
    if not stored_hash or not token_matches(
        token_digest(str(code or "").strip()), stored_hash
    ):
        return ""
    if str(row["code_expires_at"] or "") < now_iso():
        return ""
    ticket = secrets.token_urlsafe(32)
    now = now_iso()
    consumed = conn.execute(
        "update registration_verifications set code_hash = '', code_expires_at = '',"
        " ticket_hash = ?, ticket_expires_at = ?, updated_at = ? where email = ? and code_hash = ? and code_expires_at >= ?",
        (token_digest(ticket), _registration_expiry(), now, normalized, stored_hash, now),
    )
    return ticket if consumed.rowcount == 1 else ""


def consume_registration_ticket(
    conn: sqlite3.Connection, *, email: str, ticket: str
) -> bool:
    """校验并**一次性消费**注册 ticket；返回是否成功。

    单条条件 DELETE 同时完成"比对 + 过期检查 + 标记已用"，SQLite 的写事务
    串行化保证并发两个标签页只有一个拿到 rowcount == 1，另一个直接 403——
    不会双双走到 INSERT 去撞 email 的 UNIQUE 约束。

    这里不做恒时比较：比对的是 256 位熵的一次性 ticket，SQL 等值查找的时序
    侧信道不适用。6 位验证码那条路径仍必须走 ``token_matches``。
    """
    if not ticket:
        return False
    cursor = conn.execute(
        "delete from registration_verifications"
        " where email = ? and ticket_hash = ? and ticket_expires_at > ?",
        (
            str(email or "").strip().lower(),
            token_digest(str(ticket).strip()),
            now_iso(),
        ),
    )
    return cursor.rowcount == 1


def verify_email_code(
    conn: sqlite3.Connection, account_id: int, code: str
) -> bool:
    """校验验证码：恒时比较 + 未过期；成功置 email_verified=1 并清码。"""
    row = conn.execute(
        "select verification_code_hash, verification_expires_at from merchant_accounts"
        " where account_id = ?",
        (account_id,),
    ).fetchone()
    if row is None:
        return False
    stored_hash = str(row["verification_code_hash"] or "")
    if not stored_hash or not token_matches(token_digest(str(code or "").strip()), stored_hash):
        return False
    if str(row["verification_expires_at"] or "") < now_iso():
        return False
    consumed = conn.execute(
        "update merchant_accounts set email_verified = 1,"
        " verification_code_hash = '', verification_expires_at = '', updated_at = ?"
        " where account_id = ? and verification_code_hash=? and verification_expires_at>=?",
        (now_iso(), account_id, stored_hash, now_iso()),
    )
    return consumed.rowcount == 1


# ── 密码重置（忘记密码，与邮箱验证码同机制）──────────────────────────────


def send_password_reset_email(email: str, code: str) -> None:
    """发送密码重置邮件。发送失败抛异常（fail-closed，语义不变）；
    收件人被拒收 → ValidationError（400），与验证码邮件同口径。

    env 与 send_verification_email 相同：KIWI_CATALOG_SMTP_HOST / _PORT /
    _USER / _PASSWORD / _FROM。
    """
    _send_fail_closed(
        email,
        "Kiwi 商家账号密码重置验证码",
        f"你的 Kiwi 商家账号密码重置验证码是：{code}\n\n"
        "15 分钟内有效。如果不是你本人的操作，请忽略此邮件。",
    )


_ADMIN_NOTIFY_EMAIL_ENV = "KIWI_CATALOG_ADMIN_NOTIFY_EMAIL"
_ADMIN_PORTAL_URL = "https://catalog.kiwi.harrylabsj.com/portal/dashboard"


def notify_admin_new_registration(
    *,
    merchant_name: str,
    account_email: str,
    merchant_id: str,
    account_id: int | str,
    phone: str = "",
    wechat: str = "",
    created_at: str = "",
) -> bool:
    """商家**注册账号**（account 落库）后通知运营邮箱。

    - 收件人同接入申请通知：env ``KIWI_CATALOG_ADMIN_NOTIFY_EMAIL``；未配置 →
      返回 False 且不做任何事（本机/测试环境本就不发信，不是错误）。账号在
      此刻已可登录（邮箱先行：建号时 ``email_verified`` 即为 1）。
    - **不抛异常**：通知是旁路，SMTP 故障绝不能影响注册（与验证邮件的 fail-closed
      语义刻意不同；先例见 services/access_log.py 的旁路写法）。调用方应在
      **事务提交之后**调用。
    - 返回是否真的发出（便于测试与日志）。
    """
    to = (os.environ.get(_ADMIN_NOTIFY_EMAIL_ENV) or "").strip()
    if not to:
        _LOGGER.warning("admin registration notification skipped: recipient is not configured")
        return False
    body = (
        "新的商家注册：\n\n"
        f"商家名称：{merchant_name}\n"
        f"账号邮箱：{account_email}\n"
        f"联系电话：{phone or '(未填)'}\n"
        f"微信：{wechat or '(未填)'}\n"
        f"merchant_id：{merchant_id}\n"
        f"account_id：{account_id}\n"
        f"注册时间：{created_at}\n\n"
        f"运营后台：{_ADMIN_PORTAL_URL}\n"
    )
    try:
        # 标题单行化：商家名可含换行，避免 SMTP 头折行。
        name = " ".join((merchant_name or account_email).splitlines())
        _send_email(to, f"[Kiwi] 新商家注册：{name}", body)
        return True
    except Exception as exc:  # noqa: BLE001 —— 旁路：任何发信失败都不得影响注册
        _LOGGER.warning("admin registration notification failed: %r", exc)
        return False


_WELCOME_EMAIL_TEMPLATE_ENV = "KIWI_CATALOG_WELCOME_EMAIL_TEMPLATE"
_WELCOME_EMAIL_TEMPLATE_DEFAULT = (
    Path(__file__).resolve().parent.parent / "templates" / "welcome_email.toml"
)


def welcome_email_template_path() -> Path:
    """欢迎信配置路径：env 覆盖优先，否则用包内默认模板。"""
    override = str(os.environ.get(_WELCOME_EMAIL_TEMPLATE_ENV) or "").strip()
    return Path(override).expanduser() if override else _WELCOME_EMAIL_TEMPLATE_DEFAULT


def load_welcome_email_template() -> tuple[str, str]:
    """读取欢迎信配置 ``(subject, body)``；文件缺失/非法时抛异常。

    调用方（``send_welcome_email``）把这里的异常当作旁路失败处理：不建号回滚、
    也不静默改发旧文案。配置由运营维护时，错误应出现在日志里。
    """
    path = welcome_email_template_path()
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    subject = str(data.get("subject") or "").strip()
    body = str(data.get("body") or "")
    if not subject or not body.strip():
        raise ValueError(f"welcome email template needs non-empty subject/body: {path}")
    return subject, body


def render_welcome_email(
    *, merchant_name: str, account_email: str
) -> tuple[str, str]:
    """按配置渲染 ``(subject, body)``；支持 {merchant_name}/{account_email}。"""
    subject, body = load_welcome_email_template()
    name = " ".join((merchant_name or account_email).splitlines())
    rendered = body.replace("{merchant_name}", name).replace(
        "{account_email}", account_email
    )
    return subject, rendered


def send_welcome_email(*, merchant_name: str, account_email: str) -> bool:
    """商家**首次验证邮箱**（事务提交后）发送欢迎信。

    - 仅 smtp 模式发真实邮件；console/未配置模式返回 False（开发/演示环境本就
      不发信，不是错误）。
    - 文案来自 ``KIWI_CATALOG_WELCOME_EMAIL_TEMPLATE`` 指向的 TOML，缺省为包内
      ``templates/welcome_email.toml``；改文案不需要改代码。
    - **不抛异常**：欢迎信是旁路，SMTP/配置故障不得影响邮箱验证结果。
    """
    if _verification_mode() != "smtp":
        return False
    try:
        subject, body = render_welcome_email(
            merchant_name=merchant_name, account_email=account_email
        )
        _send_email(account_email, subject, body)
        return True
    except Exception as exc:  # noqa: BLE001 —— 旁路：失败不得影响邮箱验证
        _LOGGER.warning("merchant welcome email failed: %r", exc)
        return False


def notify_admin_new_application(
    *,
    merchant_name: str,
    account_email: str,
    merchant_id: str,
    account_id: int | str,
    application_id: int | str,
    domain: str = "",
    purpose: str = "",
    created_at: str = "",
) -> bool:
    """商家**提交接入申请**（新建 pending 工单）时通知运营邮箱。

    - 收件人取自 env ``KIWI_CATALOG_ADMIN_NOTIFY_EMAIL``；未配置 → 返回 False
      且不做任何事（本机/测试环境本就不发信，不是错误）。
    - **不抛异常**：通知是旁路，SMTP 故障绝不能影响商家的申请（与验证邮件的
      fail-closed 语义刻意不同；先例见 services/access_log.py 的旁路写法）。
      调用方应在**事务提交之后**调用。
    - 返回是否真的发出（便于测试与日志）。
    """
    to = (os.environ.get(_ADMIN_NOTIFY_EMAIL_ENV) or "").strip()
    if not to:
        return False
    body = (
        "新的商家接入申请：\n\n"
        f"商家名称：{merchant_name or '(未填)'}\n"
        f"账号邮箱：{account_email or '(未知)'}\n"
        f"merchant_id：{merchant_id or '(未分配)'}\n"
        f"account_id：{account_id}\n"
        f"申请单号：{application_id}\n"
        f"域名/主体：{domain or '(未填)'}\n"
        f"用途：{purpose or '(未填)'}\n"
        f"提交时间：{created_at or '(未知)'}\n\n"
        f"到运营后台审批：{_ADMIN_PORTAL_URL}\n"
    )
    try:
        _send_email(to, f"[Kiwi] 新商家接入申请：{merchant_name or account_email}", body)
        return True
    except Exception as exc:  # noqa: BLE001 —— 旁路：任何发信失败都不得影响申请
        _LOGGER.warning("admin application notification failed: %r", exc)
        return False


def notify_admin_binding_request(
    *,
    merchant_id: str,
    catalog_agent_id: str,
    binding_request_id: str,
    runtime_origin: str,
    a2a_endpoint: str,
    key_thumbprint: str,
    expires_at: str = "",
) -> bool:
    """运行时**首次绑定请求**（待商家门户确认，D1）落库时通知运营邮箱。

    与 notify_admin_new_application 同一旁路语义：收件人取 env
    ``KIWI_CATALOG_ADMIN_NOTIFY_EMAIL``，未配置 → False；**不抛异常**——
    发信失败绝不能影响绑定请求。调用方应在**事务提交之后**调用。
    """
    to = (os.environ.get(_ADMIN_NOTIFY_EMAIL_ENV) or "").strip()
    if not to:
        return False
    body = (
        "新的运行时绑定请求（待商家在门户确认）：\n\n"
        f"merchant_id：{merchant_id or '(未分配)'}\n"
        f"catalog_agent_id：{catalog_agent_id}\n"
        f"请求单号：{binding_request_id}\n"
        f"运行时地址：{runtime_origin or '(未知)'}\n"
        f"A2A 端点：{a2a_endpoint or '(未知)'}\n"
        f"密钥指纹：{key_thumbprint or '(未知)'}\n"
        f"请求过期时间：{expires_at or '(未知)'}\n\n"
        f"运营可见性与撤销入口：{_ADMIN_PORTAL_URL}\n"
    )
    try:
        _send_email(to, f"[Kiwi] 新运行时绑定请求：{runtime_origin or catalog_agent_id}", body)
        return True
    except Exception as exc:  # noqa: BLE001 —— 旁路：任何发信失败都不得影响请求
        _LOGGER.warning("binding request notification failed: %r", exc)
        return False


def notify_admin_token_rotated(
    *, rotated_at: str = "", rotation_count: int | str = "", generated: bool = False,
    actor: str = "",
) -> bool:
    """运营 admin token **被轮换**时通知运营邮箱（2026-09-26）。

    为什么要发这封信：轮换是"旧值立即失效"的动作。若攻击者拿到了 token 并轮换，
    运营会**在没有这封信的情况下毫无察觉**地失去后台（随后只会遇到"invalid"）。
    收件人仍取 env ``KIWI_CATALOG_ADMIN_NOTIFY_EMAIL``；未配置 → False（不发信）。
    **不抛异常**：旁路，绝不因为发信失败让轮换回滚（此时库里已经换了）。
    """
    to = (os.environ.get(_ADMIN_NOTIFY_EMAIL_ENV) or "").strip()
    if not to:
        return False
    body = (
        "运营后台的 admin token 刚刚被轮换。\n\n"
        f"轮换时间：{rotated_at or '(未知)'}\n"
        f"累计轮换次数：{rotation_count or '(未知)'}\n"
        f"新值来源：{'由系统生成' if generated else '由操作者指定'}\n"
        f"操作者：{actor or '(未记录)'}\n\n"
        "**旧 token 已立即失效**：其他浏览器/脚本需要重新输入新值。\n"
        f"如果这不是你本人的操作：请立即在运营后台再次轮换，并检查服务器\n"
        f"（{_ADMIN_PORTAL_URL}）。\n"
    )
    try:
        _send_email(to, "[Kiwi] admin token 已轮换", body)
        return True
    except Exception as exc:  # noqa: BLE001 —— 旁路：发信失败不得影响轮换结果
        _LOGGER.warning("admin token rotation notification failed: %r", exc)
        return False


def issue_password_reset(
    conn: sqlite3.Connection, account_id: int, email: str
) -> str | PendingCode:
    """生成重置码、落库（SHA-256 + 15 分钟过期）、按模式发送。

    console 模式返回重置码明文（开发用）；smtp 模式返回空串（重置码只进
    邮箱）；未配置 fail-closed（抛 RuntimeError）。smtp 模式发送失败时由
    deliver_code 按预留恢复覆盖前的旧重置码。
    """
    previous = conn.execute(
        "select reset_code_hash, reset_expires_at from merchant_accounts where account_id=?",
        (account_id,),
    ).fetchone()
    restore = None
    if previous is not None:
        restore = (
            ("reset_code_hash", str(previous["reset_code_hash"] or "")),
            ("reset_expires_at", str(previous["reset_expires_at"] or "")),
        )
    digest, delivery = _reserve_code("reset", email, restore)
    expires_at = (
        datetime.now(UTC) + timedelta(minutes=15)
    ).replace(microsecond=0).isoformat()
    conn.execute(
        "update merchant_accounts set reset_code_hash = ?,"
        " reset_expires_at = ?, updated_at = ? where account_id = ?",
        (digest, expires_at, now_iso(), account_id),
    )
    return delivery


def reset_password(
    conn: sqlite3.Connection, account: dict[str, Any], code: str, new_password: str
) -> bool:
    """校验重置码并改密：恒时比较 + 未过期，失败返回 False。

    成功则：更新 password_hash、清重置两列、顺手置 email_verified=1
    （能收到码即证明邮箱归属，避免未验证账号重置后仍无法登录的死角）、
    删除该账号全部会话（改密后所有会话失效）。
    """
    account_id = int(account["account_id"])
    row = conn.execute(
        "select reset_code_hash, reset_expires_at from merchant_accounts"
        " where account_id = ?",
        (account_id,),
    ).fetchone()
    if row is None:
        return False
    stored_hash = str(row["reset_code_hash"] or "")
    if not stored_hash or not token_matches(token_digest(str(code or "").strip()), stored_hash):
        return False
    if str(row["reset_expires_at"] or "") < now_iso():
        return False
    consumed = conn.execute(
        "update merchant_accounts set password_hash = ?, email_verified = 1,"
        " reset_code_hash = '', reset_expires_at = '', updated_at = ?"
        " where account_id = ? and reset_code_hash=? and reset_expires_at>=?",
        (hash_password(new_password), now_iso(), account_id, stored_hash, now_iso()),
    )
    if consumed.rowcount != 1:
        return False
    conn.execute(
        "delete from account_sessions where account_id = ?",
        (account_id,),
    )
    return True


def account_by_email(conn: sqlite3.Connection, email: str) -> dict[str, Any] | None:
    row = conn.execute(
        "select * from merchant_accounts where email = ?",
        (str(email or "").strip().lower(),),
    ).fetchone()
    return dict(row) if row is not None else None


# ── 账号 CRUD ─────────────────────────────────────────────────────────────


def ensure_merchant_id(conn: sqlite3.Connection, account_id: int, name_hint: str = "") -> str:
    """为账号分配平台 merchant_id（mkt_<slug>_<rand>，与审批签发同一 id 空间）。

    注册完成即调用；存量无 merchant_id 的账号在会话解析时懒回填。幂等：
    已有 id 直接返回，绝不重复分配（approve_application 亦复用此 id）。
    分配（或确认已有）merchant_id 时同步确保影子 ``merchants`` 行存在——
    admin dashboard 的商家列表只读 merchants 表，**注册即商家、无需审批即可见**。
    """
    row = conn.execute(
        "select merchant_id from merchant_accounts where account_id = ?",
        (account_id,),
    ).fetchone()
    if row is None:
        return ""
    existing = str(row["merchant_id"] or "").strip()
    if existing:
        merchant_id = existing
    else:
        merchant_id = tokens_service.new_platform_merchant_id(
            name_hint or f"account-{account_id}"
        )
        updated = conn.execute(
            "update merchant_accounts set merchant_id = ?, updated_at = ?"
            " where account_id = ? and merchant_id = ''",
            (merchant_id, now_iso(), account_id),
        )
        if updated.rowcount == 0:
            current = conn.execute(
                "select merchant_id from merchant_accounts where account_id = ?", (account_id,)
            ).fetchone()
            merchant_id = str(current["merchant_id"] or "").strip() if current is not None else ""
            if not merchant_id:
                return ""
    # 注册即商家：确保影子 merchants 行存在。insert or ignore 幂等——首次
    # 创建（display 名回退 email 前缀 name_hint），已存在的行（如审批路径
    # 先前创建）不覆盖其业务字段。
    now = now_iso()
    conn.execute(
        "insert or ignore into merchants(id, name, created_at, updated_at)"
        " values (?, ?, ?, ?)",
        (merchant_id, name_hint or merchant_id, now, now),
    )
    return merchant_id


def register_account(
    conn: sqlite3.Connection,
    *,
    email: str,
    password: str,
    merchant_name: str = "",
    phone: str = "",
    wechat: str = "",
    verification_ticket: str = "",
    registration_source: str = "unknown",
) -> dict[str, Any]:
    """注册商家账号（邮箱 + 密码 + 商家名称 + 联系方式）→ 建账号 + 分配
    merchant_id + 影子 merchants 行。

    **邮箱先行**：调用前必须先走 register/code → register/verify 拿到一次性
    ticket，本函数校验并消费它——这是"邮箱归属已证明"的唯一凭据。建号即
    ``email_verified=1``（商家不必也不能再验证一次同一邮箱），因此"先注册
    再验证"的中间态对新账号不再存在。

    ``verification_ticket`` 默认空串：任何漏传的调用方**默认被拒**，不设
    "缺失时跳过校验"的分支（那是一条静默旁路）。校验失败抛 ``AuthError``
    （403）；任何后续步骤抛错都由调用方事务回滚——ticket 会随之归还，商家
    不必重新验证。

    电话必填、微信选填（联系方式，注册即记、基本信息页可改）。注册即成为
    商家（admin dashboard 无需审批即可见）；商家令牌仍需在「我的账户」提交
    申请工单并经 admin 审批签发。
    """
    email = str(email or "").strip().lower()
    merchant_name = str(merchant_name or "").strip()
    phone = str(phone or "").strip()
    wechat = str(wechat or "").strip()
    if not _EMAIL_RE.match(email):
        raise ValidationError("email must be a valid email address")
    if not merchant_name:
        raise ValidationError("merchant_name is required")
    if len(merchant_name) > 200:
        raise ValidationError("merchant_name too long")
    if not phone:
        raise ValidationError("phone is required")
    if len(phone) > 40:
        raise ValidationError("phone too long")
    if wechat and len(wechat) > 200:
        raise ValidationError("wechat too long")
    if len(password) < 8:
        raise ValidationError("password must be at least 8 characters")
    if len(password) > 200:
        raise ValidationError("password too long")
    # 来源白名单与字段校验同层：入口值由页面/合作方提供，服务端只认枚举，
    # 不把任意 query/referer 字符串写进运营报表。
    source = normalize_registration_source(registration_source)

    # ticket 校验放在输入校验之后：否则 400 会被 403 掩盖，商家看不出是
    # 字段填错还是验证过期。这里是**服务端**的唯一防线——页面上的字段解锁
    # 只是 UX，绕过页面直接调接口必须同样被拒。
    if not consume_registration_ticket(conn, email=email, ticket=verification_ticket):
        raise AuthError("email verification required or expired — verify your email first")

    existing = conn.execute(
        "select account_id from merchant_accounts where email = ?", (email,)
    ).fetchone()
    if existing is not None:
        raise ConflictError("email already registered")

    now = now_iso()
    try:
        cursor = conn.execute(
            "insert into merchant_accounts"
            " (email, password_hash, status, merchant_name, phone, wechat,"
            "  email_verified, registration_source, created_at, updated_at)"
            " values (?, ?, 'active', ?, ?, ?, 1, ?, ?, ?)",
            (email, hash_password(password), merchant_name, phone, wechat, source, now, now),
        )
    except sqlite3.IntegrityError as exc:
        # UNIQUE(email) 兜底：并发建号时先到的赢。IntegrityError 不是
        # ShoppingCliError，不收敛会经错误映射变成 500 而不是 409。
        raise ConflictError("email already registered") from exc
    account_id = int(cursor.lastrowid or 0)
    # 注册完成即分配平台 merchant_id（免费通道与审批商家同一身份空间），
    # 影子 merchants 行由 ensure_merchant_id 同步创建——注册即商家，admin
    # dashboard 无需审批即可见。
    merchant_id = ensure_merchant_id(conn, account_id, merchant_name)
    from kiwi_catalog.services.listing_entitlements import ensure_default_entitlement
    ensure_default_entitlement(conn, merchant_id)
    # 审查 C-H2：注册即种入 revoked 占位行，使 require_merchant_token 的 HMAC
    # fallback 对新商户立即关闭——否则「已注册未签发」商户的凭证是对
    # merchant_id 确定的 HMAC，secret 泄露即可派生且无法吊销。approve 的
    # insert or replace 会把它替换为 active 行（无既有行时幂等跳过）。
    if merchant_id:
        conn.execute(
            "insert or ignore into merchant_tokens"
            " (merchant_id, token_hash, token_encrypted, status, issued_at, revoked_at)"
            " values (?, '', '', 'revoked', ?, ?)",
            (merchant_id, now, now),
        )
    return {
        "account_id": account_id,
        "email": email,
        "merchant_id": merchant_id,
        "status": "active",  # 注册即商家；令牌状态单独看 token
        "email_verified": True,  # 邮箱先行：建号时验证已完成（ticket 已消费）
        "registration_source": source,
    }


_DUMMY_PASSWORD_SALT = b"kiwi-catalog-dummy-login-salt"


def dummy_verify_password(password: str) -> None:
    """对未知邮箱执行一次同成本 PBKDF2（审查 P2：登录时序侧信道）。

    邮箱不存在时直接返回会让登录耗时在 ~1ms 与 ~60-100ms 之间明显分层，可
    远程枚举已注册邮箱。这里用固定盐跑同样的迭代次数，只丢弃结果。
    """
    hashlib.pbkdf2_hmac(
        "sha256", str(password or "").encode("utf-8"), _DUMMY_PASSWORD_SALT, _PBKDF2_ITERATIONS
    )


def authenticate(conn: sqlite3.Connection, email: str, password: str) -> dict[str, Any] | None:
    """邮箱 + 密码校验；成功返回账号行 dict，失败返回 None。

    非 active（停用）账号在凭据正确时也返回行，由调用方给出明确的"已停用"
    错误——停用商家反复登不进却只看到"邮箱或密码不正确"会被误导成密码
    问题。错误只在凭据正确时出现，不引入账号枚举面。
    """
    row = conn.execute(
        "select * from merchant_accounts where email = ?",
        (str(email or "").strip().lower(),),
    ).fetchone()
    if row is None:
        dummy_verify_password(password)
        return None
    if not verify_password(str(password or ""), str(row["password_hash"])):
        return None
    return dict(row)


# ── 会话 ──────────────────────────────────────────────────────────────────


def create_session(conn: sqlite3.Connection, account_id: int) -> str:
    """签发会话：返回明文 session token（落库 SHA-256 + 7 天过期）。"""
    session_token = secrets.token_urlsafe(32)
    created_at = datetime.now(UTC).replace(microsecond=0)
    expires_at = (created_at + timedelta(days=_SESSION_TTL_DAYS)).isoformat()
    # Use a subquery for portability to SQLite builds without DELETE LIMIT.
    conn.execute(
        "delete from account_sessions where session_token_hash in ("
        " select session_token_hash from account_sessions"
        " where expires_at <= ? order by expires_at limit 500)",
        (created_at.isoformat(),),
    )
    conn.execute(
        "insert into account_sessions(session_token_hash, account_id, expires_at, created_at)"
        " values (?, ?, ?, ?)",
        (token_digest(session_token), account_id, expires_at, created_at.isoformat()),
    )
    return session_token


def resolve_session(
    conn: sqlite3.Connection, session_token: str, *, read_only: bool = False
) -> dict[str, Any] | None:
    """会话 → 账号（未过期）；过期/未知返回 None。"""
    if not session_token:
        return None
    row = conn.execute(
        "select account_id, expires_at from account_sessions"
        " where session_token_hash = ?",
        (token_digest(session_token),),
    ).fetchone()
    if row is None:
        return None
    if str(row["expires_at"]) <= now_iso():
        if read_only:
            return None
        conn.execute(
            "delete from account_sessions where session_token_hash = ?",
            (token_digest(session_token),),
        )
        return None
    account = conn.execute(
        "select * from merchant_accounts where account_id = ?", (row["account_id"],)
    ).fetchone()
    if account is None:
        return None
    account = dict(account)
    # 审查 P2-1：封禁必须对存量会话 fail-closed。此前 resolve_session 不看
    # status，运营把账号置 suspended 后该商家**现有 cookie 仍在 7 天有效期内
    # 可用**，仍能发布/撤回公开资料、改资料、建 catalog agent、申 token——
    # 封禁功能第一次被使用就会踩到。与 authenticate / require_publication_
    # capacity 同口径：非 active 即删会话并返回 None（与过期处理同分支）。
    if str(account.get("status") or "") != "active":
        if read_only:
            return None
        conn.execute(
            "delete from account_sessions where session_token_hash = ?",
            (token_digest(session_token),),
        )
        return None
    # 状态快照不能升级为写事务。过期与停用仍拒绝，账号状态变更由触发器撤销会话。
    if read_only:
        return account
    # 注册即商家：会话解析时确保 merchant_id + 影子 merchants 行存在——存量
    # 账号懒回填（含已分配 merchant_id 但缺影子行的，admin dashboard 无需
    # 审批即可见）；ensure_merchant_id 幂等，已有 id 直接返回、只补影子行。
    account["merchant_id"] = ensure_merchant_id(
        conn,
        int(account["account_id"]),
        str(account.get("email") or "").split("@", 1)[0],
    )
    return account


def destroy_session(conn: sqlite3.Connection, session_token: str) -> None:
    conn.execute(
        "delete from account_sessions where session_token_hash = ?",
        (token_digest(session_token),),
    )


# ── 账号视图（"我的"）────────────────────────────────────────────────────


def account_view(conn: sqlite3.Connection, account: dict[str, Any]) -> dict[str, Any]:
    """登录态账号视图：资料 + merchant + token（解密明文）+ 计数。

    active token 会在每次已认证账号视图中解密展示（可恢复模型）；工单状态一并返回。
    调用方必须将会话视为敏感凭据，疑似泄露时应轮换 token。
    """
    merchant_id = str(account.get("merchant_id") or "")
    application_id = int(account.get("application_id") or 0)

    application: dict[str, Any] | None = None
    if application_id:
        row = conn.execute(
            "select * from merchant_applications where application_id = ?",
            (application_id,),
        ).fetchone()
        if row is not None:
            application = tokens_service.application_row(row)

    token_info: dict[str, Any] | None = None
    if merchant_id:
        row = conn.execute(
            "select * from merchant_tokens where merchant_id = ?", (merchant_id,)
        ).fetchone()
        # 审查 C-H2：注册种入的 revoked 占位行 token_hash 为空——它只为关闭
        # require_merchant_token 的 HMAC fallback，不得在 /me 里表现为「已有
        # token」。空 hash 视为「尚未签发 token」，维持 token=None。
        if row is not None and str(row["token_hash"] or "") != "":
            plaintext = ""
            if str(row["status"]) == "active":
                plaintext = decrypt_merchant_token(str(row["token_encrypted"] or ""))
            token_info = {
                "merchant_id": merchant_id,
                "status": row["status"],
                "issued_at": row["issued_at"],
                "rotated_at": row["rotated_at"],
                "revoked_at": row["revoked_at"],
                "token": plaintext if str(row["status"]) == "active" else "",
            }

    counts = {"agents": 0, "listings": 0}
    if merchant_id:
        agents = conn.execute(
            "select count(*) as n from catalog_agents where merchant_id = ?",
            (merchant_id,),
        ).fetchone()
        listings = conn.execute(
            "select count(*) as n from commerce_listings where merchant_id = ?",
            (merchant_id,),
        ).fetchone()
        counts = {"agents": int(agents["n"]), "listings": int(listings["n"])}

    from kiwi_catalog.services.listing_entitlements import capacity_or_none
    return {
        "account_id": account["account_id"],
        "email": account["email"],
        "merchant_name": account.get("merchant_name") or "",
        "phone": account.get("phone") or "",
        "wechat": account.get("wechat") or "",
        "created_at": account.get("created_at") or "",
        "merchant_id": merchant_id,
        "application": application,
        "token": token_info,
        "agents_count": counts["agents"],
        "listings_count": counts["listings"],
        "listing_capacity": capacity_or_none(conn, merchant_id) if merchant_id else None,
    }


def request_token(
    conn: sqlite3.Connection,
    account: dict[str, Any],
    *,
    domain: str = "",
    agent_name: str = "",
    agent_id: str = "",
    phone: str = "",
    purpose: str = "",
) -> dict[str, Any]:
    """"我的"里申请 token：已有 active → 返回现状；已有 pending 工单 →
    提示等待；被拒后可重新申请（新建 pending 工单，原被拒工单保留为
    审计记录）；否则用商家信息建工单——商家名称/电话从账号（注册时填写）
    自动带出，页面零输入（D7：申请收成一个按钮，不再收集域名）。"""
    # fail-closed 纵深防御（2026-08-12 关闭匿名申请通道）：申请必须绑定已
    # 分配 merchant_id 的账号；正常路径 resolve_session 已懒回填，为空说明
    # 账号未完成注册，直接拒绝。
    if not str(account.get("merchant_id") or "").strip():
        raise ValidationError("account has no merchant_id — complete registration first")
    view = account_view(conn, account)
    if view["token"] and view["token"]["status"] == "active":
        return {"status": "active", "message": "token already issued", **view}
    if view["application"] and view["application"]["status"] == "pending":
        return {"status": "pending", "message": "application pending review", **view}
    # domain 选填（D7：无域名商家也可申请）：空值直接存空；非空仍走
    # canonical 校验，非法值照旧 ValidationError → 400。
    domain = str(domain or "").strip()
    if domain:
        from kiwi_catalog.services.agent_catalog_writes import normalize_canonical_domain

        domain = normalize_canonical_domain(domain)
    agent_id = str(agent_id or "").strip()
    # 商家名称/电话从账号（注册时填写）自动带出；agent_name/phone 参数仅
    # 历史 API 调用方兼容（页面已不再收集）。
    merchant_name = (
        str(account.get("merchant_name") or "").strip() or str(agent_name or "").strip()
    )
    phone = str(account.get("phone") or "").strip() or str(phone or "").strip()
    if not merchant_name:
        raise ValidationError("agent_name is required to apply for a token")
    # agent_id 仅作展示/归档，无系统逻辑消费——不再必填（历史 API 调用方可带）。
    now = now_iso()
    cursor = conn.execute(
        """
        insert into merchant_applications
            (status, domain, agent_name, agent_id, contact_email, purpose, phone, account_id, created_at)
        values ('pending', ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (domain, merchant_name, agent_id, account["email"], str(purpose or "").strip(), phone, account["account_id"], now),
    )
    application_id = int(cursor.lastrowid or 0)
    conn.execute(
        "update merchant_accounts set application_id = ?, updated_at = ? where account_id = ?",
        (application_id, now, account["account_id"]),
    )
    # 回填账户基本信息（幂等：注册已有值则保持，缺省补齐）
    conn.execute(
        "update merchant_accounts set merchant_name = ?, phone = ?, updated_at = ?"
        " where account_id = ?",
        (merchant_name, phone, now, account["account_id"]),
    )
    return {"status": "pending", "message": "application submitted", "application_id": application_id}


def update_profile(
    conn: sqlite3.Connection,
    account: dict[str, Any],
    *,
    merchant_name: str = "",
    phone: str = "",
    wechat: str = "",
    agent_id: str = "",
) -> dict[str, Any]:
    """更新账户基本信息（商家名称/电话/微信/agent_id，均非空才覆盖）。"""
    merchant_name = str(merchant_name or "").strip()
    phone = str(phone or "").strip()
    wechat = str(wechat or "").strip()
    agent_id = str(agent_id or "").strip()
    if merchant_name and len(merchant_name) > 200:
        raise ValidationError("merchant_name too long")
    if phone and len(phone) > 40:
        raise ValidationError("phone too long")
    if wechat and len(wechat) > 200:
        raise ValidationError("wechat too long")
    if agent_id and len(agent_id) > 200:
        raise ValidationError("agent_id too long")
    if merchant_name:
        conn.execute(
            "update merchant_accounts set merchant_name = ?, updated_at = ?"
            " where account_id = ?",
            (merchant_name, now_iso(), account["account_id"]),
        )
    if phone:
        conn.execute(
            "update merchant_accounts set phone = ?, updated_at = ?"
            " where account_id = ?",
            (phone, now_iso(), account["account_id"]),
        )
    if wechat:
        conn.execute(
            "update merchant_accounts set wechat = ?, updated_at = ?"
            " where account_id = ?",
            (wechat, now_iso(), account["account_id"]),
        )
    if agent_id:
        # agent_id 落在该账号名下的最新申请工单（商家可自行修改/增添自己的 agent ID）
        conn.execute(
            "update merchant_applications set agent_id = ?"
            " where account_id = ? and application_id = ("
            "   select application_id from merchant_applications"
            "   where account_id = ? order by application_id desc limit 1)",
            (agent_id, account["account_id"], account["account_id"]),
        )
    # 重查账号行（更新后的 merchant_name/phone 进视图）
    fresh = conn.execute(
        "select * from merchant_accounts where account_id = ?",
        (account["account_id"],),
    ).fetchone()
    return account_view(conn, dict(fresh))


def session_cookie_value(session_token: str) -> str:
    """Set-Cookie 值（httpOnly + Secure + SameSite=Lax，7 天）。"""
    return (
        f"kiwi_session={session_token}; Path=/; HttpOnly; SameSite=Lax; Secure;"
        f" Max-Age={_SESSION_TTL_DAYS * 86400}"
    )


def session_token_from_cookie(cookie_header: str) -> str:
    """从 Cookie 头提取 kiwi_session（缺失返回空串）。"""
    for part in str(cookie_header or "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == "kiwi_session":
            return value
    return ""
