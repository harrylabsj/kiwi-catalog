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

"""Runtime 绑定与绑定声明（M3；设计 §11.2/§11.4/§11.6）。

    POST /v1/agents/{id}/runtime-bindings                → 创建/轮换绑定（持钥证明）
    POST /v1/agents/{id}/runtime-bindings/{bid}/revoke   → 撤销绑定
    GET  /v1/agents/{id}/runtime-binding                 → 公开读：Catalog 签发的声明 + 治理状态

授权模型（如实记录）：

- **首次绑定**：请求由 Runtime 私钥签名（请求体自带公钥）——证明持钥；另需
  **管理员凭据**（`admin_token`）作为"受控注册"闸门。M4 的开通向导/一次性配对落地后，
  闸门将换成商家授权 + 端点挑战（设计 §6.3），本接口形状保持不变。
- **轮换绑定**：必须由**当前活动绑定**的私钥签名（或管理员）。
- 撤销：同上（当前活动绑定私钥或管理员）；撤销后签发立即停止（声明读取会拒签）。

声明读取不含平台 applicationId、用户 ID 等控制面私有信息。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import logging
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature

from kiwi_catalog.a2a.binding_claims import jwk_thumbprint, read_runtime_binding
from kiwi_catalog.a2a.endpoint_policy import assert_safe_binding_targets
from kiwi_catalog.a2a.public_read_limit import enforce_public_read_limit
from kiwi_catalog.a2a.request_signature import verify_binding_possession, verify_runtime_request
from kiwi_catalog.agent_catalog.catalog_audit import append_catalog_audit
from kiwi_catalog.api import auth as api_auth
from kiwi_catalog.api.auth import AuthError
from kiwi_catalog.core.errors import (
    ConflictError,
    GoneError,
    NotFoundError,
    PermissionDenied,
    ValidationError,
)
from kiwi_catalog.db.session import db_session, now_iso
from kiwi_catalog.services import merchant_tokens as tokens_service
from kiwi_catalog.services import buyer_access as buyer_access_service
from kiwi_catalog.services import runtime_access as runtime_access_service

_LOG = logging.getLogger(__name__)

SIGNATURE_HEADER = "x-kiwi-binding-jws"


def update_public_inquiry_consent(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """Change open-inquiry consent only with the active runtime's signed request."""
    from kiwi_catalog.a2a.enrollment_canonical import canonical_digest
    from kiwi_catalog.services import public_inquiry_consent as policy

    agent_id = str(catalog_agent_id or "").strip()
    jws = str(payload.get("_binding_jws") or "").strip()
    body = {k: v for k, v in payload.items() if not str(k).startswith("_")}
    binding_ref = body.get("binding")
    consent = body.get("consent")
    if not jws or set(body) != {"binding", "consent"} or not isinstance(binding_ref, dict) \
            or set(binding_ref) != {"binding_id"} or not isinstance(binding_ref.get("binding_id"), str) \
            or not isinstance(consent, dict) or set(consent) != {"granted", "terms_version"} \
            or type(consent.get("granted")) is not bool or consent.get("terms_version") != policy.TERMS_VERSION:
        raise ValidationError("valid binding signature and explicit public-inquiry consent are required")
    with db_session(db_path) as conn:
        binding = _current_active_binding(conn, agent_id)
        if binding is None or str(binding["binding_id"]) != binding_ref["binding_id"]:
            raise NotFoundError("active runtime binding not found")
        signed = verify_runtime_request(conn, catalog_agent_id=agent_id, jws=jws, expected_fields={
            "method": "PUT", "path": f"/v1/agents/{agent_id}/public-inquiry-consent",
            "audience": "kiwi-catalog", "body_digest": canonical_digest(body),
            "catalog_agent_id": agent_id, "binding_id": str(binding["binding_id"]),
            "key_id": str(binding["key_id"]), "runtime_origin": str(binding["runtime_origin"]),
            "service_epoch": int(binding["service_epoch"]),
        })
        _check_enrollment_exp(signed)
        args = {"agent_id": agent_id, "merchant_id": str(binding["merchant_id"]),
                "binding_id": str(binding["binding_id"])}
        if consent["granted"]:
            policy.grant(conn, **args, terms_version=policy.TERMS_VERSION)
        else:
            policy.revoke(conn, **args)
        append_catalog_audit(conn, catalog_agent_id=agent_id, actor="runtime-owner",
            event="public_inquiry_consent_changed", details={"granted": consent["granted"], "terms_version": policy.TERMS_VERSION})
        return {"granted": consent["granted"], "terms_version": policy.TERMS_VERSION, "__no_store__": True}


def read_public_inquiry_consent(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """Read owner consent using a signed active binding; safe for reconciliation."""
    from kiwi_catalog.a2a.enrollment_canonical import canonical_digest
    from kiwi_catalog.services import public_inquiry_consent as policy

    agent_id = str(catalog_agent_id or "").strip()
    jws = str(payload.get("_binding_jws") or "").strip()
    if not jws:
        raise ValidationError("binding signature is required")
    with db_session(db_path) as conn:
        binding = _current_active_binding(conn, agent_id)
        if binding is None:
            raise NotFoundError("active runtime binding not found")
        signed = verify_runtime_request(conn, catalog_agent_id=agent_id, jws=jws, expected_fields={
            "method": "GET", "path": f"/v1/agents/{agent_id}/public-inquiry-consent",
            "audience": "kiwi-catalog", "body_digest": canonical_digest({}),
            "catalog_agent_id": agent_id, "binding_id": str(binding["binding_id"]),
            "key_id": str(binding["key_id"]), "runtime_origin": str(binding["runtime_origin"]),
            "service_epoch": int(binding["service_epoch"]),
        })
        _check_enrollment_exp(signed)
        row = conn.execute("select merchant_id,binding_id,terms_version,revoked_at "
                           "from public_inquiry_consents where catalog_agent_id=?", (agent_id,)).fetchone()
        granted = bool(row is not None and row["merchant_id"] == binding["merchant_id"] and
                       row["binding_id"] == binding["binding_id"] and
                       row["terms_version"] == policy.TERMS_VERSION and not row["revoked_at"])
        return {"granted": granted, "policy_active": policy.enabled(conn, agent_id),
                "terms_version": policy.TERMS_VERSION, "__no_store__": True}

def read_bound_account(db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Return the account only to the current, authenticated runtime binding."""
    from kiwi_catalog.a2a.enrollment_canonical import canonical_digest

    agent_id = str(catalog_agent_id or "").strip()
    jws = str(payload.get("_binding_jws") or "").strip()
    if not jws:
        raise ValidationError("binding signature is required")
    with db_session(db_path) as conn:
        binding = _current_active_binding(conn, agent_id)
        if binding is None:
            raise NotFoundError("active runtime binding not found")
        signed = verify_runtime_request(conn, catalog_agent_id=agent_id, jws=jws, expected_fields={
            "method": "GET", "path": f"/v1/agents/{agent_id}/bound-account",
            "audience": "kiwi-catalog", "body_digest": canonical_digest({}),
            "catalog_agent_id": agent_id, "binding_id": str(binding["binding_id"]),
            "key_id": str(binding["key_id"]), "runtime_origin": str(binding["runtime_origin"]),
            "service_epoch": int(binding["service_epoch"]),
        })
        _check_enrollment_exp(signed)
        rows = conn.execute("select email from merchant_accounts where merchant_id=? and status='active' limit 2",
                            (str(binding["merchant_id"]),)).fetchall()
        # 审查 C-12：运行时只需要“哪个账号”用于核对，不返回完整 PII。
        email = str(rows[0]["email"]) if len(rows) == 1 else ""
        local, sep, domain = email.partition("@")
        masked = f"{local[:1]}***@{domain}" if sep and domain and local else None
        return {"email": masked, "__no_store__": True}


# ── A16：绑定拒绝/失败的自有固定诊断码 ─────────────────────────────────────
# 只进服务端日志（code + stage + agent_id + 安全细节），不进响应体、不含
# grant/JWS/密钥/远端原文。响应文案保持既有不变，Runtime 与 ZCode 诊断
# 候选兼容。阶段取值：validate_grant / validate_material / validate_key /
# validate_generation / validate_scope / validate_state / challenge_delivery /
# challenge_response / challenge_commit。
BIND_DIAG_GRANT_UNAVAILABLE = "BIND_GRANT_UNAVAILABLE"
BIND_DIAG_GRANT_MISMATCH = "BIND_GRANT_MISMATCH"
BIND_DIAG_MATERIAL_MISMATCH = "BIND_MATERIAL_MISMATCH"
BIND_DIAG_KEY_MISMATCH = "BIND_KEY_MISMATCH"
BIND_DIAG_GENERATION_MISMATCH = "BIND_GENERATION_MISMATCH"
BIND_DIAG_SCOPE_MISSING = "BIND_SCOPE_MISSING"
BIND_DIAG_BOUND_INACTIVE = "BIND_BOUND_INACTIVE"
BIND_DIAG_CHALLENGE_DELIVERY_FAILED = "BIND_CHALLENGE_DELIVERY_FAILED"
BIND_DIAG_CHALLENGE_REJECTED = "BIND_CHALLENGE_REJECTED"
BIND_DIAG_CHALLENGE_JSON = "BIND_CHALLENGE_INVALID_JSON"
BIND_DIAG_CHALLENGE_SHAPE = "BIND_CHALLENGE_INVALID_SHAPE"
BIND_DIAG_CHALLENGE_MISMATCH = "BIND_CHALLENGE_RESPONSE_MISMATCH"
BIND_DIAG_CHALLENGE_EXPIRED = "BIND_CHALLENGE_EXPIRED"
BIND_DIAG_ENROLLMENT_CHANGED = "BIND_ENROLLMENT_CHANGED"
# C1：持钥证明/签名失败与 nonce 重放（403，原静默）——细分只用自有固定词表，
# 不从异常字符串动态拷贝原因。
BIND_DIAG_POSSESSION_INVALID = "BIND_POSSESSION_INVALID"
BIND_DIAG_POSSESSION_REPLAY = "BIND_POSSESSION_REPLAY"

_SAFE_LOG_ID_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)


def _log_safe_id(value: Any) -> str:
    """日志用标识净化（C2）：只保留安全字符集，其余按 ``\\xHH`` 转义并限长。

    仅用于日志输出；agent 业务身份判断（库行匹配等）仍用原始值，不受影响。
    """
    text = str(value)[:128]
    return "".join(ch if ch in _SAFE_LOG_ID_CHARS else f"\\x{ord(ch):02x}" for ch in text)


def _deny(code: str, stage: str, agent_id: str, message: str, *, detail: str = "",
          cause: BaseException | None = None) -> None:
    """拒绝（403）：固定诊断码落日志后抛 PermissionDenied。

    日志只含自有码、阶段、净化后的 agent 路径标识与可选的安全细节（如远端 HTTP
    状态码）；绝不记录 grant、请求 JWS、公钥材料或异常原文。``cause`` 仅用于
    保留原 ``raise ... from exc`` 的可调试性，不进入日志。
    """
    suffix = f" detail={detail}" if detail else ""
    _LOG.warning("runtime binding denied: code=%s stage=%s agent=%s%s",
                 code, stage, _log_safe_id(agent_id), suffix)
    if cause is not None:
        raise PermissionDenied(message) from cause
    raise PermissionDenied(message)


def _deny_logged(code: str, stage: str, agent_id: str) -> None:
    """拒绝已在途中（PermissionDenied 由下层抛出）：补固定码日志后原样上抛。

    下层异常对象（类型/文案/``__cause__``）逐字保留——响应、状态与事务语义零变更。
    """
    _LOG.warning("runtime binding denied: code=%s stage=%s agent=%s",
                 code, stage, _log_safe_id(agent_id))


def read_runtime_binding_document(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any] | None = None
) -> dict[str, Any]:
    """GET /v1/agents/{id}/runtime-binding —— 公开读，**按客户端 IP 限流**（计划 B3）。

    每次读取都要做一次 Ed25519 签名，因此这一侧的限流不是可选项：不限流等于把
    Catalog 的私钥运算开放给任何匿名来源。
    """
    with db_session(db_path) as conn:
        enforce_public_read_limit(conn, payload, surface="runtime-binding read")
        return read_runtime_binding(conn, str(catalog_agent_id or "").strip())


def read_management_descriptor(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any], query: dict[str, Any]
) -> dict[str, Any]:
    """GET /v1/cloud-enrollments/{id}/management-descriptor（BD §6.3）。

    **私有只读绑定对象**：给已认证的商家入口提供"我这台 Runtime 的管理页在哪"。
    三条纪律：

    1. **归属鉴权**：商家 owner token 解析出的 merchant_id 必须与绑定的 merchant_id
       一致；不一致一律 **404**（与"不存在"不可区分，避免枚举他人 agent）。
    2. **绝不含凭据**：只有绑定元数据——Token/Cookie/平台密钥/商家私钥/底价都不在
       这里，也永远不该出现在这里。它不是认证凭据：打开地址本身不授予管理权限。
    3. **未声明即拒**：运行时没在绑定里声明管理面元数据 → **409**，绝不用 Catalog
       的默认值伪造一个地址（那会把商家导到错的地方，且看起来"能用"）。
    """
    agent_id = str(catalog_agent_id or "").strip()
    # 凭据只从 Authorization header 注入的 payload 读取；不接受 URL query，避免
    # token 进入访问日志、代理缓存和浏览器历史。
    # review P1-6：删除 _allow_query_owner_token 回退——该「仅本地 fallback」
    # 标记曾被共享 wrapper 无条件注入，实际两个栈都接受 query 凭据；两栈的
    # fallback/FastAPI 入口均已统一经 payload_with_auth 注入 header 凭据。
    presented = str(payload.get("_auth_token") or "").strip()
    if not presented:
        raise AuthError("invalid owner token")
    with db_session(db_path) as conn:
        token_row = tokens_service.resolve_merchant_by_token(conn, presented)
        if token_row is None:
            raise AuthError("invalid owner token")
        merchant_id = str(token_row["merchant_id"])

        binding = conn.execute(
            "select * from runtime_bindings where catalog_agent_id = ? and status = 'active'"
            " order by binding_version desc limit 1",
            (agent_id,),
        ).fetchone()
        # 不存在 / 不属本商家 / 无活动绑定：统一 404（不可区分）
        if binding is None or str(binding["merchant_id"]) != merchant_id:
            raise NotFoundError("management descriptor not found")

        base_path = str(binding["management_base_path"] or "")
        api_major = int(binding["management_api_major"] or 0)
        if base_path == "" or api_major < 1:
            raise ConflictError(
                "runtime has not declared management metadata for this binding"
            )

        descriptor: dict[str, Any] = {
            "binding_ref": str(binding["binding_id"]),
            "merchant_id": merchant_id,
            "agent_id": agent_id,
            "runtime_origin": str(binding["runtime_origin"]),
            "management_base_path": base_path,
            "binding_version": int(binding["binding_version"]),
            "deployment_generation": int(binding["service_epoch"]),
            "status": str(binding["status"]),
            "expires_at": str(binding["expires_at"] or ""),
            "management_api_major": api_major,
        }
        # 可选 MCP 路径：B07 通过前运行时不声明，这里就不返回（schema 里是可选字段）。
        mcp_path = str(binding["mcp_path"] or "")
        if mcp_path != "":
            descriptor["mcp_path"] = mcp_path
        # 绑定未设到期时间时，descriptor 的 expires_at 需是合法 date-time；
        # 用"长期有效"的表达而不是空串（空串过不了 schema，也会让入口误判过期）。
        if descriptor["expires_at"] == "":
            descriptor["expires_at"] = "9999-12-31T00:00:00+00:00"
        return descriptor


def _binding_required(payload: dict[str, Any]) -> dict[str, Any]:
    binding = payload.get("binding")
    if not isinstance(binding, dict):
        raise ValidationError("binding must be a JSON object")
    for field in ("runtime_origin", "a2a_endpoint", "key_jwk", "key_id"):
        if not binding.get(field):
            raise ValidationError(f"binding.{field} is required")
    key_jwk = binding.get("key_jwk")
    if not isinstance(key_jwk, dict):
        raise ValidationError("binding.key_jwk must be a JWK object")
    # T035：绑定声明会被 Catalog 原样交给 Buyer（并经 Catalog 签名背书），
    # 因此私网 / loopback / cloud metadata / 保留主机名等危险目标在这里就拒绝，
    # 绝不进入签发链路。DNS 解析到内网的情形由连接时复查兜底（见 endpoint_policy）。
    assert_safe_binding_targets(binding)
    if not isinstance(binding.get("generation"), int):
        raise ValidationError("binding.generation must be an integer")
    if not isinstance(binding.get("service_epoch"), int):
        raise ValidationError("binding.service_epoch must be an integer")
    return binding


def _management_declaration(binding: dict[str, Any]) -> dict[str, Any]:
    """运行时在绑定里声明的**管理面元数据**（BD §6.3）。

    为什么必须由运行时声明、而不是 Catalog 猜：门户要拿它导航到管理页；猜一个
    "/merchant/" 等于把"约定"当"事实"，一旦运行时换了基路径就会把商家导到错的地方。
    未声明 → 描述符端点 409（fail-closed），绝不用默认值伪造。

    可选字段：老运行时（M3 形态）不带它，绑定仍然成立，只是描述符不可用。
    """
    raw = binding.get("management")
    if raw is None:
        return {"management_base_path": "", "management_api_major": 0, "mcp_path": ""}
    if not isinstance(raw, dict):
        raise ValidationError("binding.management must be a JSON object")
    base_path = _safe_management_path(raw.get("base_path"), field="management.base_path")
    mcp_path = _safe_management_path(raw.get("mcp_path"), field="management.mcp_path")
    api_major = raw.get("api_major")
    if not isinstance(api_major, int) or isinstance(api_major, bool) or api_major < 1:
        raise ValidationError("binding.management.api_major must be a positive integer")
    return {
        "management_base_path": base_path,
        "management_api_major": api_major,
        "mcp_path": mcp_path,
    }


def _safe_management_path(value: Any, *, field: str) -> str:
    """管理路径必须是**规范化绝对路径**：防目录穿越与重定向到别处。"""
    if value is None or value == "":
        return ""
    text = str(value).strip()
    if not text.startswith("/"):
        raise ValidationError(f"binding.{field} must start with /")
    if ".." in text or "//" in text or "?" in text or "#" in text:
        raise ValidationError(f"binding.{field} must be a normalized absolute path")
    if len(text) > 64:
        raise ValidationError(f"binding.{field} is too long")
    return text


def _current_active_binding(conn, catalog_agent_id: str):
    return conn.execute(
        "select * from runtime_bindings where catalog_agent_id = ? and status = 'active'"
        " order by binding_version desc limit 1",
        (catalog_agent_id,),
    ).fetchone()


def _begin_immediate(conn: sqlite3.Connection) -> None:
    """BEGIN IMMEDIATE 的 busy_timeout 失败映射为可重试的 409，而不是未分类 500。

    busy_timeout（默认 5000ms）内拿不到写锁 = 另一个绑定/写入在途；客户端
    重试即可恢复，与 IntegrityError→409 的并发撞车同口径。其余
    OperationalError（readonly 库、磁盘 I/O 损坏等）不是并发竞争，原样上抛
    交给全局错误处理，避免把环境故障误报成"可重试的并发冲突"。
    """
    try:
        conn.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as exc:
        message = str(exc).lower()
        if "locked" not in message and "busy" not in message:
            raise
        raise ConflictError("concurrent binding write in progress; retry") from exc


def _next_binding_version(conn: sqlite3.Connection, catalog_agent_id: str) -> int:
    return int(conn.execute(
        "select coalesce(max(binding_version), 0) + 1 from runtime_bindings where catalog_agent_id = ?",
        (catalog_agent_id,),
    ).fetchone()[0])


def _insert_active_binding(
    conn: Any,
    *,
    agent: Any,
    binding: dict[str, Any],
    key_jwk: dict[str, Any],
    thumbprint: str,
    management: dict[str, Any],
    existing: Any,
    actor: str,
) -> dict[str, Any]:
    """在写事务中创建绑定，版本号延续全部历史，只有当前 active 绑定需要撤销。"""
    agent_id = str(agent["catalog_agent_id"])
    version = _next_binding_version(conn, agent_id)
    binding_id = str(binding.get("binding_id") or f"bind_{agent_id[-8:]}_{version}")
    if conn.execute(
        "select 1 from runtime_bindings where binding_id = ?", (binding_id,)
    ).fetchone():
        raise ConflictError(f"binding_id already exists: {binding_id}")
    stamp = now_iso()
    try:
        conn.execute(
            "insert into runtime_bindings (binding_id, catalog_agent_id, merchant_id,"
            " runtime_origin, a2a_endpoint, key_id, key_thumbprint, key_jwk_json,"
            " binding_version, service_epoch, status, expires_at, created_at, updated_at,"
            " management_base_path, management_api_major, mcp_path)"
            " values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?)",
            (
                binding_id,
                agent_id,
                str(agent["merchant_id"] or ""),
                str(binding["runtime_origin"]),
                str(binding["a2a_endpoint"]),
                str(binding["key_id"]),
                thumbprint,
                json.dumps(key_jwk),
                version,
                int(binding["service_epoch"]),
                str(binding.get("expires_at") or ""),
                stamp,
                stamp,
                management["management_base_path"],
                management["management_api_major"],
                management["mcp_path"],
            ),
        )
    except sqlite3.IntegrityError as exc:
        # 审查 P2：并发 max+1 撞唯一索引此前抛未类型化 500。映射为 409。
        raise ConflictError("concurrent binding version allocation; retry") from exc
    if existing is not None:
        # 轮换：旧绑定立即失效（旧私钥不能再签发布/轮换请求）。
        conn.execute(
            "update runtime_bindings set status = 'revoked', updated_at = ? where binding_id = ?",
            (stamp, str(existing["binding_id"])),
        )
    # §4.5：轮换后 a2a 端点行指向新绑定（同事务、幂等）。
    from kiwi_catalog.services.agent_endpoints import sync_cloud_endpoints

    sync_cloud_endpoints(conn, agent_id, stamp)
    append_catalog_audit(
        conn,
        catalog_agent_id=agent_id,
        actor=actor,
        event="runtime_binding_created",
        details={"binding_id": binding_id, "binding_version": version, "key_thumbprint": thumbprint},
    )
    return {
        "binding_id": binding_id,
        "binding_version": version,
        "key_thumbprint": thumbprint,
        "superseded_binding_id": str(existing["binding_id"]) if existing is not None else None,
    }


def create_runtime_binding(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """创建或轮换 Runtime 绑定（持钥证明 + 受控闸门）。

    **首次绑定（D1，设计 §4.3③）**：不再要求 admin token——既有闸门
    （endpoint_policy → 持钥证明 → nonce 防重放）全部通过后落一条
    **待确认接入请求**（runtime_binding_requests），由商家在门户确认后才
    签发 active 绑定；确认前公开读 /runtime-binding 仍 404，Catalog 不提前
    背书。admin token + 持钥证明仍可直接落 active 绑定（运维兜底，旧语义）。
    **轮换**（已有 active 绑定）不受影响：现役私钥签或 admin。
    """
    agent_id = str(catalog_agent_id or "").strip()
    if payload.get("enrollment_id"):
        return _create_enrollment_binding(db_path, agent_id, payload)
    binding = _binding_required(payload)
    jws = str(payload.get("_binding_jws") or "").strip()
    if not jws:
        raise ValidationError(f"missing request signature header ({SIGNATURE_HEADER})")
    # 首绑可附带 WorkBuddy 访问配置（G1 契约 §2.3.1）：此处只做形状校验，
    # 暂存发生在各分支事务内（D1 随请求暂存、确认时激活；admin 兜底直接激活）。
    access_config_raw = payload.get("access_config")
    access_config = (
        runtime_access_service.parse_access_config(access_config_raw)
        if access_config_raw is not None
        else None
    )
    key_jwk = dict(binding["key_jwk"])
    thumbprint = jwk_thumbprint(key_jwk)
    management = _management_declaration(binding)
    signed_fields = {
        "agent_id": agent_id,
        "key_id": str(binding["key_id"]),
        "key_thumbprint": thumbprint,
        "runtime_origin": str(binding["runtime_origin"]),
        "a2a_endpoint": str(binding["a2a_endpoint"]),
        "generation": int(binding["generation"]),
        "service_epoch": int(binding["service_epoch"]),
    }
    notify_request: dict[str, Any] | None = None
    with db_session(db_path) as conn:
        # 保证验签所用的当前绑定与写入时看到的历史版本来自同一事务。
        _begin_immediate(conn)
        agent = conn.execute(
            "select * from catalog_agents where catalog_agent_id = ?", (agent_id,)
        ).fetchone()
        if agent is None:
            raise NotFoundError("catalog agent not found")
        existing = _current_active_binding(conn, agent_id)
        if existing is None:
            # 首次绑定：持钥证明（闸门不变）。
            possession = verify_binding_possession(
                jws=jws, public_jwk=key_jwk, expected_fields=signed_fields
            )
            admin_token = str(payload.get("admin_token") or "")
            if not (admin_token and api_auth.admin_token_matches(admin_token, conn)):
                # D1：落「待确认接入请求」（不写 active 绑定，不提前背书）
                from kiwi_catalog.services import binding_requests as binding_requests_service

                # 审查 P1-13：未认证首绑按来源 IP / 绑定密钥的每小时预算，
                # 挡住「换 agent / 换密钥」的工单噪音与运营邮件轰炸。
                binding_requests_service.enforce_first_bind_budget(
                    conn,
                    client_ip=str(payload.get("_client_ip") or ""),
                    key_thumbprint=thumbprint,
                )
                # 随请求暂存访问配置（pending，CAS 版本）；确认时同事务激活。
                staged = None
                if access_config is not None:
                    staged = runtime_access_service.stage_runtime_access(
                        conn, catalog_agent_id=agent_id, access_config=access_config
                    )
                result = binding_requests_service.create_request(
                    conn,
                    agent=agent,
                    binding=binding,
                    key_jwk=key_jwk,
                    thumbprint=thumbprint,
                    signed_payload=possession,
                    access_config_version=int(staged["config_version"]) if staged else 0,
                )
                if staged is not None:
                    result = {**result, "runtime_access": staged}
                notify_request = result
            else:
                # 运维兜底：admin + 持钥证明直接落 active 绑定（旧语义保留）。
                result = _insert_active_binding(
                    conn,
                    agent=agent,
                    binding=binding,
                    key_jwk=key_jwk,
                    thumbprint=thumbprint,
                    management=management,
                    existing=None,
                    actor=f"admin+possession:{binding['key_id']}",
                )
                if access_config is not None:
                    # admin 路径无网络挑战：配置随绑定直接激活（同 trusted 语义）。
                    staged = runtime_access_service.stage_runtime_access(
                        conn, catalog_agent_id=agent_id, access_config=access_config
                    )
                    result = {
                        **result,
                        "runtime_access": runtime_access_service.activate_runtime_access(
                            conn, catalog_agent_id=agent_id, config_version=int(staged["config_version"])
                        ),
                    }
        else:
            # 轮换：必须由**当前活动绑定**的私钥签名（或管理员）。
            if access_config is not None:
                raise ValidationError(
                    f"access_config is not accepted on rotation;"
                    f" use PUT /v1/agents/{agent_id}/runtime-access"
                )
            admin_token = str(payload.get("admin_token") or "")
            is_admin = bool(admin_token) and api_auth.admin_token_matches(admin_token, conn)
            if is_admin:
                verify_binding_possession(
                    jws=jws, public_jwk=key_jwk, expected_fields=signed_fields
                )
                actor = f"admin+possession:{binding['key_id']}"
            else:
                verify_runtime_request(
                    conn,
                    catalog_agent_id=agent_id,
                    jws=jws,
                    expected_fields={
                        **signed_fields,
                        # 授权这次轮换的**当前活动绑定**（签名必须覆盖它）。
                        "binding_id": str(existing["binding_id"]),
                    },
                )
                actor = f"runtime:{existing['binding_id']}"
            result = _insert_active_binding(
                conn,
                agent=agent,
                binding=binding,
                key_jwk=key_jwk,
                thumbprint=thumbprint,
                management=management,
                existing=existing,
                actor=actor,
            )
    if notify_request is not None:
        # 邮件通知运营（D1）：事务提交之后入旁路队列（审查 P1-13）——SMTP
        # 不再占用请求线程（此前 15s 超时会阻塞每个首绑请求），同 agent+密钥
        # 10 分钟内只发一封。
        from kiwi_catalog.services import notification_outbox

        notification_outbox.enqueue_admin_binding_request(
            merchant_id=str(notify_request["merchant_id"]),
            catalog_agent_id=agent_id,
            binding_request_id=str(notify_request["binding_request_id"]),
            runtime_origin=str(notify_request["runtime_origin"]),
            a2a_endpoint=str(notify_request["a2a_endpoint"]),
            key_thumbprint=str(notify_request["key_thumbprint"]),
            expires_at=str(notify_request["expires_at"]),
        )
    return result


def _create_enrollment_binding(db_path: str | Path, agent_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """持 enrollment grant + 完整请求签名 + 外部端点挑战自动首绑。"""
    import hashlib
    from kiwi_catalog.a2a.enrollment_canonical import canonical_digest
    from kiwi_catalog.a2a.request_signature import consume_request_nonce
    from kiwi_catalog.discovery.fetcher import FetchError, ProfileFetcher
    from kiwi_catalog.discovery.trust import TrustPolicy
    from kiwi_catalog.services.enrollments import current_enrollment_grant, validate_public_jwk

    binding = _binding_required(payload)
    if not isinstance(binding.get("key_id"), str) or not binding["key_id"].strip():
        raise ValidationError("binding.key_id must be a non-empty string")
    for field in ("runtime_origin", "a2a_endpoint"):
        if not isinstance(binding.get(field), str) or not binding[field].strip():
            raise ValidationError(f"binding.{field} must be a non-empty string")
    enrollment_id, grant = str(payload.get("enrollment_id") or ""), str(payload.get("grant") or "")
    jws = str(payload.get("_binding_jws") or "")
    if not enrollment_id or not grant or not jws:
        raise ValidationError("enrollment_id, grant and x-kiwi-binding-jws are required")
    body = {k: v for k, v in payload.items() if not str(k).startswith("_")}
    access_config_raw = payload.get("access_config")
    access_config = (
        runtime_access_service.parse_access_config(access_config_raw)
        if access_config_raw is not None
        else None
    )
    with db_session(db_path) as conn:
        row = conn.execute("select * from enrollments where enrollment_id=?", (enrollment_id,)).fetchone()
        agent = conn.execute("select * from catalog_agents where catalog_agent_id=?", (agent_id,)).fetchone()
        if row is None or agent is None or row["catalog_agent_id"] != agent_id:
            raise NotFoundError("enrollment not found")
        if row["status"] not in ("authorized", "bound") or (row["status"] == "authorized" and row["grant_expires_at"] <= now_iso()):
            _deny(BIND_DIAG_GRANT_UNAVAILABLE, "validate_grant", agent_id, "enrollment grant is expired or unavailable")
        if hashlib.sha256(grant.encode()).hexdigest() != row["grant_hash"]:
            _deny(BIND_DIAG_GRANT_MISMATCH, "validate_grant", agent_id, "invalid enrollment grant")
        if row["merchant_id"] != agent["merchant_id"] or str(binding["runtime_origin"]) != row["runtime_origin"] or str(binding["a2a_endpoint"]) != row["a2a_endpoint"]:
            _deny(BIND_DIAG_MATERIAL_MISMATCH, "validate_material", agent_id, "binding material does not match approved enrollment")
        thumb = validate_public_jwk(dict(binding["key_jwk"]))
        if thumb != row["key_thumbprint"] or str(binding["key_id"]) != row["key_id"]:
            _deny(BIND_DIAG_KEY_MISMATCH, "validate_key", agent_id, "binding key does not match approved enrollment")
        if int(binding["generation"]) != int(row["generation"]) or int(binding["service_epoch"]) != int(row["service_epoch"]):
            _deny(BIND_DIAG_GENERATION_MISMATCH, "validate_generation", agent_id, "binding generation does not match approved enrollment")
        if "runtime:bind" not in json.loads(row["scopes_json"]):
            _deny(BIND_DIAG_SCOPE_MISSING, "validate_scope", agent_id, "enrollment grant does not include runtime:bind")
        try:
            signed = verify_binding_possession(jws=jws, public_jwk=json.loads(row["key_jwk_json"]), expected_fields={
                "method": "POST", "path": f"/v1/agents/{agent_id}/runtime-bindings", "audience": "kiwi-catalog",
                "body_digest": canonical_digest(body), "enrollment_id": enrollment_id,
                "grant_hash": hashlib.sha256(grant.encode()).hexdigest(), "catalog_agent_id": agent_id,
                "key_id": row["key_id"],
                "key_thumbprint": thumb, "runtime_origin": row["runtime_origin"], "a2a_endpoint": row["a2a_endpoint"],
                "generation": int(binding["generation"]), "service_epoch": int(binding["service_epoch"]),
                "authorization_epoch": int(row["authorization_epoch"]),
            })
        except PermissionDenied:
            # C1：持钥证明/签名失败（字段不符/验签失败/alg/kid/时钟窗）——
            # 原异常原样上抛（响应零变更），仅补固定码日志。
            _deny_logged(BIND_DIAG_POSSESSION_INVALID, "validate_possession", agent_id)
            raise
        _check_enrollment_exp(signed)
        try:
            consume_request_nonce(conn, key_id=str(row["key_id"]), nonce=str(signed.get("nonce", "")), issued_at=str(signed.get("issued_at", "")))
        except PermissionDenied:
            _deny_logged(BIND_DIAG_POSSESSION_REPLAY, "validate_possession", agent_id)
            raise
        if current_enrollment_grant(conn, row) is None:
            _deny(BIND_DIAG_GRANT_UNAVAILABLE, "validate_grant", agent_id,
                  "enrollment grant is expired or unavailable")
        if row["status"] == "bound" and row["binding_id"]:
            active = conn.execute("select status from runtime_bindings where binding_id=?", (row["binding_id"],)).fetchone()
            if active is None or active["status"] != "active" or agent["administrative_state"] != "active":
                _deny(BIND_DIAG_BOUND_INACTIVE, "validate_state", agent_id, "bound enrollment is no longer active")
            return _enrollment_binding_result(conn, agent_id, row)
        challenge = secrets.token_urlsafe(32)
        origin = str(row["runtime_origin"]).rstrip("/")
        # 随绑访问配置**不在这里**落库：先完成持钥证明与端点挑战，再在提交绑定的
        # 同一事务里暂存/激活（见下方 challenge_commit）。挑战阶段失败时磁盘上不留
        # 任何版本行，head 不会被一次失败的尝试永久占用——Runtime 在拿到绑定之前
        # 读不到 head（首绑只能声明 0），否则重试会一直撞 CAS 冲突。也就没有任何
        # "事后补偿删除"（不会误删已生效或他人请求的记录）。
        # 已 bound 的重入路径不走这里——配置更新统一由 PUT runtime-access 处理。
        challenge_request = {"enrollment_id": enrollment_id, "challenge": challenge, "origin": origin,
            "key_thumbprint": thumb, "audience": "kiwi-catalog", "issued_at": now_iso(),
            "expires_at": (datetime.now(UTC).replace(microsecond=0) + timedelta(seconds=60)).isoformat()}
    # Network challenge outside SQL transaction. ProfileFetcher pins verified public IP, bounds body and rejects redirects.
    # 带码挑战：分享参数只追加在发送地址上（网关验码后剥除），不进入任何签名材料。
    challenge_url = origin + "/.well-known/kiwi-binding-challenge"
    if access_config is not None:
        challenge_url = runtime_access_service.append_share_parameter(
            challenge_url, str(access_config["secret_value"])
        )
    try:
        try:
            result = ProfileFetcher(TrustPolicy.defaults(), timeout=5).post_json(
                challenge_url, challenge_request, timeout=5)
        except FetchError as exc:
            # 出口网络失败（DNS/连接/TLS 握手/超时）统一收敛为既有可诊断 409；
            # 日志只记自有码 + 异常类型名，不记 URL/异常原文，不放宽任何安全边界。
            # C6：客户端可见面有意保持粗粒度——旧 Runtime 把本 409 映射为
            # BIND_REJECTED（"目录拒绝了本次绑定请求"），精确拒绝原因只在服务端
            # 日志（BIND_CHALLENGE_DELIVERY_FAILED）；两仓口径对齐见 A17 报告 C6，
            # 不在本协议版本扩大响应面。
            _LOG.warning(
                "runtime binding challenge delivery failed: code=%s stage=challenge_delivery agent=%s error_type=%s",
                BIND_DIAG_CHALLENGE_DELIVERY_FAILED, _log_safe_id(agent_id), type(exc).__name__,
            )
            raise ConflictError("runtime endpoint challenge failed; retry when the public HTTPS service is reachable") from exc
        if result.status_code != 200:
            _deny(BIND_DIAG_CHALLENGE_REJECTED, "challenge_delivery", agent_id,
                  "runtime endpoint challenge failed", detail=f"status={result.status_code}")
        try:
            response = json.loads(result.body)
        except (ValueError, TypeError) as exc:
            _deny(BIND_DIAG_CHALLENGE_JSON, "challenge_response", agent_id,
                  "runtime endpoint challenge returned invalid JSON", cause=exc)
        if not isinstance(response, dict) or set(response) != {"enrollment_id", "challenge", "origin", "key_thumbprint", "audience", "issued_at", "expires_at", "key_id", "signature"}:
            _deny(BIND_DIAG_CHALLENGE_SHAPE, "challenge_response", agent_id,
                  "runtime endpoint challenge response shape is invalid")
        for key, value in challenge_request.items():
            if response.get(key) != value:
                _deny(BIND_DIAG_CHALLENGE_MISMATCH, "challenge_response", agent_id,
                      "runtime endpoint challenge response mismatch")
        if datetime.fromisoformat(str(challenge_request["expires_at"])) <= datetime.now(UTC):
            _deny(BIND_DIAG_CHALLENGE_EXPIRED, "challenge_response", agent_id,
                  "runtime endpoint challenge expired")
        try:
            verify_binding_possession(jws=str(response["signature"]), public_jwk=json.loads(row["key_jwk_json"]), expected_fields={
                **{k: response[k] for k in challenge_request}, "key_id": row["key_id"], "purpose": "kiwi-binding-challenge"})
        except PermissionDenied:
            _deny_logged(BIND_DIAG_POSSESSION_INVALID, "challenge_response", agent_id)
            raise
        challenge_jws_payload = _read_jws_payload(str(response["signature"]))
        _check_enrollment_exp({**challenge_jws_payload, "exp": response["expires_at"]})
        with db_session(db_path) as conn:
            _begin_immediate(conn)
            row = conn.execute("select * from enrollments where enrollment_id=?", (enrollment_id,)).fetchone()
            agent = conn.execute("select * from catalog_agents where catalog_agent_id=?", (agent_id,)).fetchone()
            if datetime.fromisoformat(str(challenge_request["expires_at"])) <= datetime.now(UTC):
                _deny(BIND_DIAG_CHALLENGE_EXPIRED, "challenge_commit", agent_id,
                      "runtime endpoint challenge expired")
            if (row is None or agent is None or row["status"] != "authorized" or row["grant_expires_at"] <= now_iso()
                    or row["catalog_agent_id"] != agent_id or row["merchant_id"] != agent["merchant_id"]
                    or agent["administrative_state"] != "active" or current_enrollment_grant(conn, row) is None):
                _deny(BIND_DIAG_ENROLLMENT_CHANGED, "challenge_commit", agent_id,
                      "enrollment authorization changed during endpoint challenge")
            if hashlib.sha256(grant.encode()).hexdigest() != row["grant_hash"] or int(binding["generation"]) != int(row["generation"]) or int(binding["service_epoch"]) != int(row["service_epoch"]) or "runtime:bind" not in json.loads(row["scopes_json"]):
                _deny(BIND_DIAG_ENROLLMENT_CHANGED, "challenge_commit", agent_id,
                      "enrollment grant changed during endpoint challenge")
            try:
                consume_request_nonce(conn, key_id=str(row["key_id"]), nonce=str(challenge_jws_payload.get("nonce", "")), issued_at=str(challenge_jws_payload.get("issued_at", "")))
            except PermissionDenied:
                _deny_logged(BIND_DIAG_POSSESSION_REPLAY, "challenge_commit", agent_id)
                raise
            version = _next_binding_version(conn, agent_id)
            if version != int(row["expected_binding_version"]):
                raise ConflictError("binding version changed since enrollment authorization")
            # 挑战已通过（持钥证明 + 授权校验 + nonce 消费都在上面），此刻才把随绑
            # 凭据写进目录。版本冲突不升级成绑定失败：head 单调递增（含历史
            # invalid/revoked 行），而 Runtime 在拿到绑定之前读不到它（首绑只能
            # 声明 0）。目录保留既有配置、绝不覆盖任何已生效/待验证版本，并把明确
            # 结果回给 Runtime；更换/启用凭据只能走商家签名 + 权威版本的 PUT。
            staged = None
            access_skipped = None
            if access_config is not None:
                expected_version = int(access_config["expected_version"])
                head, head_status = runtime_access_service.current_version_state(conn, agent_id)
                if expected_version != head:
                    access_skipped = {"applied": False, "reason": "runtime_access_version_conflict",
                                      "head_version": head, "head_status": head_status}
                else:
                    try:
                        staged = runtime_access_service.stage_runtime_access(
                            conn, catalog_agent_id=agent_id, access_config=access_config
                        )
                    except ConflictError:
                        # 读到 head 之后又被并发推进：同样降级为"跳过 + 明确回报"，
                        # 绝不覆盖对方的更新。其余 ConflictError（如代管总开关关闭）
                        # 保持原语义，让绑定失败（整事务回滚，不留任何副作用）。
                        concurrent, concurrent_status = runtime_access_service.current_version_state(conn, agent_id)
                        if concurrent == expected_version:
                            raise
                        access_skipped = {"applied": False, "reason": "runtime_access_version_conflict",
                                          "head_version": concurrent, "head_status": concurrent_status}
            outcome = _insert_active_binding(conn, agent=agent, binding=binding, key_jwk=dict(binding["key_jwk"]),
                thumbprint=thumb, management=_management_declaration(binding), existing=_current_active_binding(conn, agent_id), actor=f"enrollment:{enrollment_id}")
            changed = conn.execute("update enrollments set status='bound',binding_id=?,consumed_at=? where enrollment_id=? and status='authorized'",
                                   (outcome["binding_id"], now_iso(), enrollment_id)).rowcount
            if changed != 1:
                raise ConflictError("enrollment grant was concurrently consumed")
            from kiwi_catalog.discovery._validation import canonical_domain_of
            conn.execute("update catalog_agents set canonical_domain=?, updated_at=? where catalog_agent_id=?",
                         (canonical_domain_of(str(row["runtime_origin"])), now_iso(), agent_id))
            from kiwi_catalog.services.binding_requests import record_active_binding_evidence
            record_active_binding_evidence(
                conn, catalog_agent_id=agent_id, binding_id=str(outcome["binding_id"]),
                key_thumbprint=thumb, runtime_origin=str(row["runtime_origin"]),
                a2a_endpoint=str(row["a2a_endpoint"]), checked_at=now_iso(),
            )
            if staged is not None:
                # 绑定落库后同事务激活访问配置；版本已前进（并发提交流）时保留
                # pending——激活失败绝不回滚绑定本身（M-02：不形成验证死锁）。
                try:
                    runtime_access_service.activate_runtime_access(
                        conn, catalog_agent_id=agent_id,
                        config_version=int(staged["config_version"]),
                    )
                except ConflictError:
                    pass
            _withdraw_quarantined_card_on_rebind(conn, agent_id, enrollment_id)
            # 独立变量名：本函数的 `result` 已在上方绑定为 FetchResult（挑战投递
            # 结果），复用同名会让 mypy 按首次赋值推断类型，运行语义不变但类型错误。
            binding_result: dict[str, Any] = _enrollment_binding_result(conn, agent_id, conn.execute("select * from enrollments where enrollment_id=?", (enrollment_id,)).fetchone(), outcome)
            if staged is not None:
                config_version = int(staged["config_version"])
                stored = conn.execute(
                    "select status from runtime_access_configs where catalog_agent_id = ? and config_version = ?",
                    (agent_id, config_version),
                ).fetchone()
                binding_result["access_config_outcome"] = {
                    "applied": True,
                    "config_version": config_version,
                    "status": str(stored["status"]) if stored is not None else "pending",
                }
            elif access_skipped is not None:
                binding_result["access_config_outcome"] = dict(access_skipped)
            return binding_result
    except BaseException:
        # 不做任何补偿删除：随绑访问配置只在上面那个提交事务里暂存/激活，异常会
        # 连同暂存行一起回滚，磁盘上不会残留 pending，也就不会触及任何已生效或
        # 其他请求的记录（挑战阶段失败时一行都还没写）。
        raise


def _check_enrollment_exp(signed: dict[str, Any]) -> None:
    try:
        expires = datetime.fromisoformat(str(signed.get("exp", "")))
        if expires.tzinfo is None or expires <= datetime.now(UTC) or expires > datetime.now(UTC) + timedelta(minutes=2):
            raise ValidationError("request signature expired or has excessive lifetime")
    except ValueError as exc:
        raise ValidationError("request signature exp is missing or malformed") from exc


def _read_jws_payload(jws: str) -> dict[str, Any]:
    import base64
    try:
        segment = jws.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    except Exception as exc:
        raise ValidationError("malformed possession JWS") from exc


def _withdraw_quarantined_card_on_rebind(conn: sqlite3.Connection, agent_id: str, enrollment_id: str) -> None:
    """Retire only a quarantined legacy revision during the authorized binding commit."""
    from kiwi_catalog.a2a.card_store import (
        CardQuarantineError,
        read_active_card,
        withdraw_publication_on_binding_revoke,
    )

    try:
        read_active_card(conn, agent_id)
    except CardQuarantineError:
        # As in normal disconnect, stop advertising the old publication. Do not
        # change its signed bytes or relax the public reader/issuer. The existing
        # WITHDRAWN receipt lets the Runtime publish clean content against its revision.
        actor = f"enrollment:{enrollment_id}"
        withdrawn = withdraw_publication_on_binding_revoke(
            conn, catalog_agent_id=agent_id, actor=actor, now=now_iso(),
        )
        if withdrawn is not None:
            append_catalog_audit(conn, agent_id, actor, "card_publication_withdrawn", {
                "active_revision": withdrawn["active_revision"],
                "reason": "quarantined_card_rebind",
            })
    except (GoneError, NotFoundError):
        # Already withdrawn or no card to retire.
        pass


def _enrollment_binding_result(conn: Any, agent_id: str, row: Any, outcome: dict[str, Any] | None = None) -> dict[str, Any]:
    binding_id = str(row["binding_id"])
    binding = conn.execute("select * from runtime_bindings where binding_id=?", (binding_id,)).fetchone()
    from kiwi_catalog.a2a.binding_claims import read_runtime_binding
    # 绑定回执只交给已通过持钥证明与端点挑战的 Runtime，不是买家公开读：卸载
    # （绑定撤销 → 名片撤回）后重新接入时旧名片仍是 WITHDRAWN，此处若拒签，
    # 提交事务整体回滚，新绑定永远完不成。回执如实带 WITHDRAWN 与当前版本号，
    # Runtime 据此重新发布后名片才恢复可见；买家公开读的拒签语义不变。
    declaration = read_runtime_binding(conn, agent_id, allow_withdrawn=True)
    return {"status": "bound", "enrollment_id": row["enrollment_id"], "binding_id": binding_id,
        "binding_version": int(binding["binding_version"]), "key_thumbprint": row["key_thumbprint"],
        "catalog_agent_id": agent_id, "binding_claim": declaration,
        "superseded_binding_id": (outcome or {}).get("superseded_binding_id")}


def revoke_runtime_binding(
    db_path: str | Path, catalog_agent_id: str, binding_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """撤销绑定（当前活动绑定私钥或管理员）。撤销后声明签发立即停止。"""
    agent_id = str(catalog_agent_id or "").strip()
    target = str(binding_id or "").strip()
    jws = str(payload.get("_binding_jws") or "").strip()
    with db_session(db_path) as conn:
        row = conn.execute(
            "select * from runtime_bindings where catalog_agent_id = ? and binding_id = ?",
            (agent_id, target),
        ).fetchone()
        if row is None:
            raise NotFoundError("runtime binding not found")
        if str(row["status"]) == "revoked":
            return {"binding_id": target, "status": "revoked", "changed": False}
        admin_token = str(payload.get("admin_token") or "")
        is_admin = bool(admin_token) and api_auth.admin_token_matches(admin_token, conn)
        if is_admin:
            actor = "admin"
        else:
            if not jws:
                raise ValidationError(f"missing request signature header ({SIGNATURE_HEADER})")
            verify_runtime_request(
                conn,
                catalog_agent_id=agent_id,
                jws=jws,
                expected_fields={
                    "agent_id": agent_id,
                    "binding_id": target,
                    "publication_state": "REVOKED",
                },
            )
            actor = "runtime"
        now = now_iso()
        conn.execute(
            "update runtime_bindings set status = 'revoked', updated_at = ? where binding_id = ?",
            (now, target),
        )
        # §4.5：撤销后同步端点行——无其他活动绑定时 a2a 与 agent_card 行一并
        # 删除（不再可被发现）；admin 撤销同路（同一函数）。
        from kiwi_catalog.a2a.card_store import withdraw_publication_on_binding_revoke
        from kiwi_catalog.services.agent_endpoints import sync_cloud_endpoints

        # 与门户「取消连接」同一结果：该应用发布的名片一并撤下，稳定读 410。
        withdrawn = withdraw_publication_on_binding_revoke(
            conn,
            catalog_agent_id=agent_id,
            actor=actor,
            now=now,
        )
        if withdrawn is not None:
            append_catalog_audit(
                conn,
                catalog_agent_id=agent_id,
                actor=actor,
                event="card_publication_withdrawn",
                details={
                    "active_revision": withdrawn["active_revision"],
                    "reason": "binding_revoked",
                },
            )
        else:
            # 撤卡路径由 set_publication_state 内部同步端点；没有可撤名片时
            # 才需要在这里补一次（调用幂等，但不必重复执行）。
            sync_cloud_endpoints(conn, agent_id, now)
        append_catalog_audit(
            conn,
            catalog_agent_id=agent_id,
            actor=actor,
            event="runtime_binding_revoked",
            details={"binding_id": target},
        )
        return {"binding_id": target, "status": "revoked", "changed": True}


# ── WorkBuddy 访问配置：更新/撤销（G1 契约 §2.3；C-03）────────────────────

_ACCESS_CHALLENGE_WINDOW_SECONDS = 120
_CHALLENGE_RESPONSE_FIELDS = frozenset({"proof_jws", "key_id", "key_thumbprint", "subject_digest"})


def _endpoint_path(a2a_endpoint: str) -> str:
    """从绑定的 A2A 端点取路径（运行时挑战的 expectedPath 必须与之精确一致）。"""
    from urllib.parse import urlsplit

    return urlsplit(a2a_endpoint).path or "/"


def _build_endpoint_challenge(
    *,
    agent_id: str,
    merchant_id: str,
    origin: str,
    path: str,
    key_thumbprint: str,
    generation: int,
) -> dict[str, Any]:
    """构造 /control/challenge 挑战（结构对齐 kiwi 运行时 proofs.ts BindingChallenge）。"""
    issued = datetime.now(UTC).replace(microsecond=0)
    return {
        "challenge_id": f"rac_{secrets.token_urlsafe(24)}",
        "purpose": "endpoint",
        "nonce": secrets.token_urlsafe(32),
        "agent_id": agent_id,
        "merchant_id": merchant_id,
        "origin": origin,
        "path": path,
        "key_thumbprint": key_thumbprint,
        "generation": int(generation),
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(seconds=_ACCESS_CHALLENGE_WINDOW_SECONDS)).isoformat(),
    }


def _challenge_subject(challenge: dict[str, Any]) -> bytes:
    """挑战主体的规范化字节——**逐字段对齐** proofs.ts challengeSubject 的键序。"""
    subject = {
        "agent_id": challenge["agent_id"],
        "challenge_id": challenge["challenge_id"],
        "expires_at": challenge["expires_at"],
        "generation": challenge["generation"],
        "issued_at": challenge["issued_at"],
        "key_thumbprint": challenge["key_thumbprint"],
        "merchant_id": challenge["merchant_id"],
        "nonce": challenge["nonce"],
        "origin": challenge["origin"],
        "path": challenge["path"],
        "purpose": challenge["purpose"],
    }
    return json.dumps(subject, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _verify_endpoint_challenge_proof(
    proof_jws: str, challenge: dict[str, Any], public_jwk: dict[str, Any]
) -> bytes:
    """验运行时挑战证明，返回挑战主体字节（供 subject_digest 对账）。

    与 proofs.ts verifyBindingChallengeProof 对齐：固定 EdDSA；公钥取自 active
    binding（挑战 key_thumbprint 即该绑定指纹，等价于按指纹钉死钥匙）；证明
    负载必须恰好等于挑战主体，不接受任何自由文本签名。
    """
    from kiwi_catalog.a2a.request_signature import _b64url_decode, _public_key_from_jwk

    try:
        header_segment, payload_segment, signature_segment = str(proof_jws).split(".")
        header = json.loads(_b64url_decode(header_segment))
        signature = _b64url_decode(signature_segment)
        payload = _b64url_decode(payload_segment)
    except Exception as exc:
        raise ValidationError("malformed endpoint challenge proof") from exc
    if not isinstance(header, dict) or header.get("alg") != "EdDSA":
        raise PermissionDenied("endpoint challenge proof alg is not allowed")
    if datetime.fromisoformat(str(challenge["expires_at"])) <= datetime.now(UTC):
        raise PermissionDenied("endpoint challenge expired")
    subject = _challenge_subject(challenge)
    try:
        public_key = _public_key_from_jwk(dict(public_jwk))
        public_key.verify(signature, f"{header_segment}.{payload_segment}".encode("ascii"))
    except InvalidSignature as exc:
        raise PermissionDenied("endpoint challenge proof verification failed") from exc
    if payload != subject:
        raise PermissionDenied("endpoint challenge proof subject mismatch")
    return subject


def _run_endpoint_challenge(
    *, origin: str, challenge: dict[str, Any], secret: str, public_jwk: dict[str, Any]
) -> None:
    """事务外带码端点挑战：POST /control/challenge?sharecode=… 并核验证明。

    分享参数只出现在发送地址上（网关验码后剥除），不进入挑战体或签名材料；
    网络失败收敛为可诊断 409，日志只记自有码与异常类型名。
    """
    from kiwi_catalog.discovery.fetcher import FetchError, ProfileFetcher
    from kiwi_catalog.discovery.trust import TrustPolicy
    from kiwi_catalog.services.runtime_access import append_share_parameter

    agent_id = str(challenge["agent_id"])
    url = append_share_parameter(origin.rstrip("/") + "/control/challenge", secret)
    try:
        result = ProfileFetcher(TrustPolicy.defaults(), timeout=5).post_json(
            url, {"challenge": challenge}, timeout=5
        )
    except FetchError as exc:
        _LOG.warning(
            "runtime access challenge delivery failed: code=%s stage=challenge_delivery agent=%s error_type=%s",
            BIND_DIAG_CHALLENGE_DELIVERY_FAILED, _log_safe_id(agent_id), type(exc).__name__,
        )
        raise ConflictError(
            "runtime endpoint challenge failed; retry when the public HTTPS service is reachable"
        ) from exc
    if result.status_code != 200:
        _deny(BIND_DIAG_CHALLENGE_REJECTED, "challenge_delivery", agent_id,
              "runtime endpoint challenge failed", detail=f"status={result.status_code}")
    try:
        response = json.loads(result.body)
    except (ValueError, TypeError) as exc:
        _deny(BIND_DIAG_CHALLENGE_JSON, "challenge_response", agent_id,
              "runtime endpoint challenge returned invalid JSON", cause=exc)
    if not isinstance(response, dict) or set(response) != _CHALLENGE_RESPONSE_FIELDS:
        _deny(BIND_DIAG_CHALLENGE_SHAPE, "challenge_response", agent_id,
              "runtime endpoint challenge response shape is invalid")
    subject = _verify_endpoint_challenge_proof(str(response["proof_jws"]), challenge, public_jwk)
    digest = f"sha256:{hashlib.sha256(subject).hexdigest()}"
    if str(response["subject_digest"]) != digest:
        _deny(BIND_DIAG_CHALLENGE_MISMATCH, "challenge_response", agent_id,
              "runtime endpoint challenge subject digest mismatch")


def _invalidate_staged_best_effort(
    db_path: str | Path, catalog_agent_id: str, config_version: int
) -> None:
    """挑战失败后使暂存版本失效（清理动作；失败不掩盖原始错误）。"""
    try:
        with db_session(db_path) as conn:
            runtime_access_service.invalidate_runtime_access(
                conn, catalog_agent_id=catalog_agent_id, config_version=config_version
            )
    except Exception:
        _LOG.warning(
            "runtime access staged invalidation failed: agent=%s version=%s",
            _log_safe_id(catalog_agent_id), config_version,
        )


def read_runtime_access(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """GET /v1/agents/{id}/runtime-access —— 商家侧权威读（M-03）。

    与 PUT 同一授权模型（当前 active binding 私钥签名，method=GET、body_digest
    覆盖空对象、exp ≤2min、nonce 一次性消费）。只返回**脱敏**状态：最新版本
    的状态、版本号与六个公开字段，永不回显 share code 或密文。

    没有它，Runtime 在本地状态丢失（重装/恢复/换机）后无法得知 head 版本，
    更新与撤销会一直撞 CAS；工作台也无法区分 pending/invalid/revoked。
    """
    agent_id = str(catalog_agent_id or "").strip()
    jws = str(payload.get("_binding_jws") or "").strip()
    if not jws:
        raise ValidationError(f"missing request signature header ({SIGNATURE_HEADER})")
    from kiwi_catalog.a2a.enrollment_canonical import canonical_digest

    with db_session(db_path) as conn:
        agent = conn.execute(
            "select * from catalog_agents where catalog_agent_id = ?", (agent_id,)
        ).fetchone()
        if agent is None:
            raise NotFoundError("catalog agent not found")
        binding = _current_active_binding(conn, agent_id)
        if binding is None:
            raise NotFoundError("no active runtime binding for this agent")
        signed = verify_runtime_request(
            conn,
            catalog_agent_id=agent_id,
            jws=jws,
            expected_fields={
                "method": "GET",
                "path": f"/v1/agents/{agent_id}/runtime-access",
                "audience": "kiwi-catalog",
                "body_digest": canonical_digest({}),
                "catalog_agent_id": agent_id,
                "binding_id": str(binding["binding_id"]),
                "key_id": str(binding["key_id"]),
                "runtime_origin": str(binding["runtime_origin"]),
                "service_epoch": int(binding["service_epoch"]),
            },
        )
        _check_enrollment_exp(signed)
        if str(agent["administrative_state"]) != "active":
            _deny(BIND_DIAG_BOUND_INACTIVE, "validate_state", agent_id,
                  "catalog agent is not active")
        latest = runtime_access_service.latest_runtime_access(conn, agent_id)
        consent = runtime_access_service.active_consent(conn, agent_id)
        return {
            "ok": True,
            "config_version": int(latest["config_version"]) if latest is not None else 0,
            "recent_faults": runtime_access_service.recent_faults(conn, agent_id),
            "custody_enabled": runtime_access_service.custody_enabled(),
            "consent": (
                {
                    "granted": True,
                    "scope": runtime_access_service.CUSTODY_SCOPE,
                    "terms_version": str(consent["terms_version"]),
                    "granted_at": str(consent["granted_at"]),
                }
                if consent is not None
                else {"granted": False}
            ),
            "runtime_access": (
                runtime_access_service.merchant_projection(latest)
                if latest is not None
                else None
            ),
        }


def read_buyer_access(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """GET /v1/agents/{id}/buyer-access —— 商家侧权威读（签名，脱敏）。

    只返回商家自己的接入方式/版本/公开状态；不含分享码、绑定密钥或任何凭据。
    """
    agent_id = str(catalog_agent_id or "").strip()
    jws = str(payload.get("_binding_jws") or "").strip()
    if not jws:
        raise ValidationError(f"missing request signature header ({SIGNATURE_HEADER})")
    from kiwi_catalog.a2a.enrollment_canonical import canonical_digest

    with db_session(db_path) as conn:
        agent = conn.execute(
            "select administrative_state from catalog_agents where catalog_agent_id = ?",
            (agent_id,),
        ).fetchone()
        if agent is None:
            raise NotFoundError("catalog agent not found")
        binding = buyer_access_service.active_binding(conn, agent_id)
        if binding is None:
            raise NotFoundError("no active runtime binding for this agent")
        signed = verify_runtime_request(
            conn,
            catalog_agent_id=agent_id,
            jws=jws,
            expected_fields={
                "method": "GET",
                "path": f"/v1/agents/{agent_id}/buyer-access",
                "audience": "kiwi-catalog",
                "body_digest": canonical_digest({}),
                "catalog_agent_id": agent_id,
                "binding_id": str(binding["binding_id"]),
                "key_id": str(binding["key_id"]),
                "runtime_origin": str(binding["runtime_origin"]),
                "service_epoch": int(binding["service_epoch"]),
            },
        )
        _check_enrollment_exp(signed)
        if str(agent["administrative_state"]) != "active":
            _deny(BIND_DIAG_BOUND_INACTIVE, "validate_state", agent_id,
                  "catalog agent is not active")
        return buyer_access_service.owner_state(conn, agent_id)


def update_buyer_access(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """PUT /v1/agents/{id}/buyer-access —— 商家显式设置买家路由方式。

    授权：当前 active binding 私钥签名，覆盖 method、path、body_digest、agent、
    binding/key/origin/service_epoch，加 exp（≤2min）和一次性 nonce。写入的是
    **非凭据**模式（auto/share_code/no_share_code），绝不触碰 runtime_access、
    代管密文或已保存分享码。CAS 使用单调 revision；并发/重放不会静默覆盖。
    """
    agent_id = str(catalog_agent_id or "").strip()
    jws = str(payload.get("_binding_jws") or "").strip()
    if not jws:
        raise ValidationError(f"missing request signature header ({SIGNATURE_HEADER})")
    body = {k: v for k, v in payload.items() if not str(k).startswith("_")}
    # 严格形状：任何未知字段都拒绝，避免把凭据/自报"已加白"混进路由状态。
    if set(body) != {"binding", "mode", "expected_revision"}:
        raise ValidationError("binding, mode and expected_revision are required")
    binding_ref = body.get("binding")
    if (
        not isinstance(binding_ref, dict)
        or set(binding_ref) != {"binding_id"}
        or not isinstance(binding_ref.get("binding_id"), str)
        or not binding_ref["binding_id"].strip()
    ):
        raise ValidationError("binding.binding_id is required")
    mode = body.get("mode")
    if not buyer_access_service.is_mode(mode):
        raise ValidationError("mode must be one of auto, share_code, no_share_code")
    expected_revision = body.get("expected_revision")
    if isinstance(expected_revision, bool) or not isinstance(expected_revision, int) or expected_revision < 0:
        raise ValidationError("expected_revision must be a non-negative integer")
    from kiwi_catalog.a2a.enrollment_canonical import canonical_digest

    with db_session(db_path) as conn:
        agent = conn.execute(
            "select * from catalog_agents where catalog_agent_id = ?", (agent_id,)
        ).fetchone()
        if agent is None:
            raise NotFoundError("catalog agent not found")
        binding = buyer_access_service.active_binding(conn, agent_id)
        if binding is None:
            raise NotFoundError("no active runtime binding for this agent")
        if str(agent["administrative_state"]) != "active":
            _deny(BIND_DIAG_BOUND_INACTIVE, "validate_state", agent_id,
                  "catalog agent is not active")
        signed = verify_runtime_request(
            conn,
            catalog_agent_id=agent_id,
            jws=jws,
            expected_fields={
                "method": "PUT",
                "path": f"/v1/agents/{agent_id}/buyer-access",
                "audience": "kiwi-catalog",
                "body_digest": canonical_digest(body),
                "catalog_agent_id": agent_id,
                "binding_id": str(binding["binding_id"]),
                "key_id": str(binding["key_id"]),
                "runtime_origin": str(binding["runtime_origin"]),
                "service_epoch": int(binding["service_epoch"]),
            },
        )
        _check_enrollment_exp(signed)
        # 事务内重查：签名校验与写入之间若发生轮换/撤销，旧 binding 不得写入。
        current = buyer_access_service.active_binding(conn, agent_id)
        if current is None or str(current["binding_id"]) != str(binding_ref["binding_id"]):
            raise ConflictError("runtime binding changed during buyer-access update")
        row = buyer_access_service.update_mode(
            conn,
            catalog_agent_id=agent_id,
            mode=mode,
            expected_revision=expected_revision,
            binding_id=str(current["binding_id"]),
            merchant_id=str(current["merchant_id"] or ""),
        )
        append_catalog_audit(
            conn,
            catalog_agent_id=agent_id,
            actor=f"runtime:{current['binding_id']}",
            event="buyer_access_mode_changed",
            details={"mode": str(row["mode"]), "revision": int(row["revision"])},
        )
        owner = buyer_access_service.owner_state(conn, agent_id)
        return {
            "ok": True,
            "mode": str(row["mode"]),
            "revision": int(row["revision"]),
            "updated_at": str(row["updated_at"]),
            "public_state": str(owner["public_state"]),
            "__no_store__": True,
        }


def update_runtime_access(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """PUT /v1/agents/{id}/runtime-access —— 更新/撤销 WorkBuddy 访问配置。

    授权：当前 active binding 私钥签名，覆盖 method、path、body digest、agent、
    binding/key/origin/service_epoch + exp（≤2min）+ nonce（重放存储消费）。
    流程：tx1 校验并暂存 pending（CAS 版本）→ 事务外带码端点挑战（撤销跳过）
    → tx2 重查绑定与状态后原子激活/撤销。任何失败保留旧 active 版本；响应只
    返回脱敏元数据，绝不回显 secret_value。
    """
    agent_id = str(catalog_agent_id or "").strip()
    jws = str(payload.get("_binding_jws") or "").strip()
    if not jws:
        raise ValidationError(f"missing request signature header ({SIGNATURE_HEADER})")
    binding_ref = payload.get("binding")
    if not isinstance(binding_ref, dict) or not str(binding_ref.get("binding_id") or "").strip():
        raise ValidationError("binding.binding_id is required")
    config = runtime_access_service.parse_access_config(payload.get("access_config"))
    body = {k: v for k, v in payload.items() if not str(k).startswith("_")}
    from kiwi_catalog.a2a.enrollment_canonical import canonical_digest

    with db_session(db_path) as conn:  # tx1：校验 + 暂存
        agent = conn.execute(
            "select * from catalog_agents where catalog_agent_id = ?", (agent_id,)
        ).fetchone()
        if agent is None:
            raise NotFoundError("catalog agent not found")
        binding = _current_active_binding(conn, agent_id)
        if binding is None:
            raise NotFoundError("no active runtime binding for this agent")
        signed = verify_runtime_request(
            conn,
            catalog_agent_id=agent_id,
            jws=jws,
            expected_fields={
                "method": "PUT",
                "path": f"/v1/agents/{agent_id}/runtime-access",
                "audience": "kiwi-catalog",
                "body_digest": canonical_digest(body),
                "catalog_agent_id": agent_id,
                "binding_id": str(binding["binding_id"]),
                "key_id": str(binding["key_id"]),
                "runtime_origin": str(binding["runtime_origin"]),
                "service_epoch": int(binding["service_epoch"]),
            },
        )
        _check_enrollment_exp(signed)
        if str(agent["administrative_state"]) != "active":
            _deny(BIND_DIAG_BOUND_INACTIVE, "validate_state", agent_id,
                  "catalog agent is not active")
        if config["access_mode"] == "none":
            # 撤销：无新版本可暂存，直接进入 tx2 的原子撤销。
            staged_version = 0
        else:
            staged = runtime_access_service.stage_runtime_access(
                conn, catalog_agent_id=agent_id, access_config=config
            )
            staged_version = int(staged["config_version"])
        binding_origin = str(binding["runtime_origin"])
        # 挑战体里的 origin 与运行时 expectedOrigin 精确比较：运行时侧的
        # publicOrigin 已归一（无尾部斜杠），这里同样归一，仅用于构造挑战。
        challenge_origin = binding_origin.rstrip("/")
        binding_epoch = int(binding["service_epoch"])
        binding_key_jwk_json = str(binding["key_jwk_json"])
        merchant_id = str(binding["merchant_id"] or "").strip()
        challenge_request = None
        if config["access_mode"] != "none":
            if not merchant_id:
                # 运行时对空 merchant_id 只会回 400 invalid_challenge；这里提前
                # 给出可诊断的状态冲突，不发无意义请求。
                raise ConflictError("runtime binding has no merchant identity")
            challenge_request = _build_endpoint_challenge(
                agent_id=agent_id,
                merchant_id=merchant_id,
                origin=challenge_origin,
                path=_endpoint_path(str(binding["a2a_endpoint"])),
                key_thumbprint=str(binding["key_thumbprint"]),
                generation=int(binding["service_epoch"]),
            )
    if challenge_request is not None:
        try:
            _run_endpoint_challenge(
                origin=binding_origin,
                challenge=challenge_request,
                secret=str(config["secret_value"]),
                public_jwk=json.loads(binding_key_jwk_json),
            )
        except BaseException:
            _invalidate_staged_best_effort(db_path, agent_id, staged_version)
            raise
    try:
        with db_session(db_path) as conn:  # tx2：重查后原子激活/撤销
            agent = conn.execute(
                "select administrative_state from catalog_agents where catalog_agent_id = ?",
                (agent_id,),
            ).fetchone()
            if agent is None or str(agent["administrative_state"]) != "active":
                raise ConflictError("catalog agent changed during endpoint challenge")
            current = _current_active_binding(conn, agent_id)
            if (
                current is None
                or str(current["binding_id"]) != str(binding_ref["binding_id"])
                or int(current["service_epoch"]) != binding_epoch
            ):
                raise ConflictError("runtime binding changed during endpoint challenge")
            if config["access_mode"] == "none":
                projection = runtime_access_service.revoke_runtime_access(
                    conn, catalog_agent_id=agent_id, access_config=config
                )
                event = "runtime_access_revoked"
            else:
                projection = runtime_access_service.activate_runtime_access(
                    conn, catalog_agent_id=agent_id, config_version=staged_version
                )
                event = "runtime_access_updated"
            append_catalog_audit(
                conn,
                catalog_agent_id=agent_id,
                actor=f"runtime:{current['binding_id']}",
                event=event,
                details={
                    "config_version": int(projection["config_version"]),
                    "access_mode": str(projection["access_mode"]),
                    "status": str(projection["status"]),
                },
            )
            return {"ok": True, "runtime_access": projection}
    except BaseException:
        # 契约 §2.3.3：失败保留旧 active，新版本标 invalid——不得残留 pending。
        # 事务已回滚，失效动作必须在独立事务里做。
        if staged_version > 0:
            _invalidate_staged_best_effort(db_path, agent_id, staged_version)
        raise
