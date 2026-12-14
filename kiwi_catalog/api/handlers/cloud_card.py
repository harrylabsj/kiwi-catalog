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

"""云端名片托管 API（M3；设计 §11.2/§11.3/§14.1）。

读路径（公开、稳定地址）：
    GET /v1/agents/{catalog_agent_id}/agent-card.json   → 原始 Card JSON（不套 ok 信封）
    撤回后 → 410（GoneError，不重定向）；ETag/304 由 ASGI 层统一处理。

写路径（**绑定 Runtime 请求签名**，不接受 owner token）：
    POST /v1/agents/{catalog_agent_id}/card-publications  → 创建不可变 revision
    POST /v1/agents/{catalog_agent_id}/publish            → CAS 原子激活
    POST /v1/agents/{catalog_agent_id}/pause              → 暂停（公开信息保留）
    POST /v1/agents/{catalog_agent_id}/withdraw           → 撤回（稳定地址 410）
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from kiwi_catalog.a2a.public_read_limit import enforce_public_read_limit
from kiwi_catalog.a2a.card_store import (
    activate_card,
    create_card_revision,
    read_active_card,
    set_publication_state,
)
from kiwi_catalog.a2a.request_signature import verify_runtime_request
from kiwi_catalog.agent_catalog.catalog_audit import append_catalog_audit
from kiwi_catalog.core.errors import ValidationError
from kiwi_catalog.db.session import db_session, now_iso
from kiwi_catalog.core.errors import ConflictError


def _enrollment_digest_guard(conn: Any, agent_id: str, binding_id: str, digest: str, card: Any) -> Any:
    """Enrollment scope freezes the first public card digest to the approved preview."""
    row = conn.execute("select * from enrollments where catalog_agent_id=? and binding_id=?",
                       (agent_id, binding_id)).fetchone()
    if row is None:
        return None  # pre-enrollment bindings retain their legacy publication flow
    if row["status"] == "bound" or (row["status"] == "published"
                                    and str(row["public_profile_revision"]).startswith("sha256:")):
        from kiwi_catalog.services.enrollments import current_enrollment_grant
        if isinstance(card, str):
            try:
                card = json.loads(card)
            except ValueError as exc:
                raise ConflictError("stored card is invalid") from exc
        if not isinstance(card, dict) or current_enrollment_grant(conn, row, card=card) is None:
            raise ConflictError("enrollment authorization or approved card changed")
    scopes = json.loads(row["scopes_json"])
    agent = conn.execute("select administrative_state from catalog_agents where catalog_agent_id=?", (agent_id,)).fetchone()
    if (row["status"] not in ("bound", "published") or agent is None or agent["administrative_state"] != "active"
            or "card:publish" not in scopes or digest != row["approved_card_digest"]):
        raise ConflictError("card digest or scope differs from merchant-approved enrollment")
    return row

SIGNATURE_HEADER = "x-kiwi-binding-jws"


def _signature_of(payload: dict[str, Any]) -> str:
    """取绑定 Runtime 的请求签名（两栈都经 payload_with_auth 合并为 `_binding_jws`）。"""
    value = payload.get("_binding_jws")
    if isinstance(value, str) and value.strip():
        return value.strip()
    raise ValidationError(f"missing request signature header ({SIGNATURE_HEADER})")


def published_agent_card(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any] | None = None
) -> dict[str, Any]:
    """GET /v1/agents/{id}/agent-card.json —— 返回**原始 Card JSON**（不套 ok 信封）。

    公开读，按客户端 IP 限流（计划 B3）。资源本身可缓存（`Cache-Control` + ETag），
    限流只是匿名滥用的兜底。历史名片若带分享码链接，**不做原地清洗**（那会让
    响应体与已签名 card_digest/card_etag 不一致）：由 ``read_active_card`` 统一
    隔离为 410，并提示商家重新发布。
    """
    with db_session(db_path) as conn:
        enforce_public_read_limit(conn, payload, surface="agent-card read")
        card, _etag, _state = read_active_card(conn, str(catalog_agent_id or "").strip())
    return card


def _signed_fields(payload: dict[str, Any], catalog_agent_id: str) -> dict[str, Any]:
    publication = payload.get("publication")
    if not isinstance(publication, dict):
        raise ValidationError("publication must be a JSON object")
    return {
        "agent_id": str(publication.get("agent_id", "")).strip() or catalog_agent_id,
        "binding_id": str(publication.get("binding_id", "")),
        "card_digest": str(publication.get("card_digest", "")),
        "expected_revision": publication.get("expected_revision"),
        "generation": publication.get("generation"),
    }


def _audit_rejection(
    db_path: str | Path, catalog_agent_id: str, event: str, reason: str
) -> None:
    """在被拒请求的**独立会话**里记一条审计；审计失败绝不掩盖原始错误。"""
    try:
        with db_session(db_path) as conn:
            append_catalog_audit(
                conn,
                catalog_agent_id=catalog_agent_id,
                actor="runtime",
                event=event,
                details={"reason": reason[:500]},
            )
    except Exception:  # pragma: no cover - 审计失败不改变请求的结果
        pass


def create_card_publication(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """POST /v1/agents/{id}/card-publications —— 创建不可变 revision（不激活）。"""
    agent_id = str(catalog_agent_id or "").strip()
    jws = _signature_of(payload)
    publication = payload.get("publication")
    if not isinstance(publication, dict):
        raise ValidationError("publication must be a JSON object")
    try:
        with db_session(db_path) as conn:
            actor_payload = verify_runtime_request(
                conn,
                catalog_agent_id=agent_id,
                jws=jws,
                expected_fields=_signed_fields(payload, agent_id),
            )
            actor = f"runtime:{actor_payload.get('binding_id', '')}"
            _enrollment_digest_guard(conn, agent_id, str(actor_payload.get("binding_id", "")),
                                     str(publication.get("card_digest", "")), publication.get("agent_card"))
            created = create_card_revision(
                conn,
                catalog_agent_id=agent_id,
                publication=publication,
                actor=actor,
                now=now_iso(),
            )
            append_catalog_audit(
                conn,
                catalog_agent_id=agent_id,
                actor=actor,
                event="card_revision_created",
                details={
                    "card_revision": created["card_revision"],
                    "card_digest": created["card_digest"],
                    "expected_revision": publication.get("expected_revision"),
                },
            )
            return created
    except ValidationError as exc:
        # A6：「拒绝」也要留痕（审计里只有字段**路径/原因**，没有字段值，更没有密钥）。
        # 必须用**另一个会话**写：被拒的发布在同一事务里，异常即回滚——同事务写审计
        # 会连审计一起回滚，等于什么都没记。
        _audit_rejection(db_path, agent_id, "card_publication_rejected", str(exc))
        raise


def activate_card_publication(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    """POST /v1/agents/{id}/publish —— CAS 原子激活指定 revision。"""
    agent_id = str(catalog_agent_id or "").strip()
    jws = _signature_of(payload)
    revision = payload.get("card_revision")
    expected = payload.get("expected_revision")
    if not isinstance(revision, int) or isinstance(revision, bool):
        raise ValidationError("card_revision must be an integer")
    if not isinstance(expected, int) or isinstance(expected, bool):
        raise ValidationError("expected_revision must be an integer")
    with db_session(db_path) as conn:
        actor_payload = verify_runtime_request(
            conn,
            catalog_agent_id=agent_id,
            jws=jws,
            expected_fields={
                "agent_id": agent_id,
                "binding_id": str(payload.get("binding_id", "")),
                "card_revision": revision,
                "expected_revision": expected,
            },
        )
        actor = f"runtime:{actor_payload.get('binding_id', '')}"
        version = conn.execute("select digest,canonical_bytes from agent_card_versions where catalog_agent_id=? and card_revision=?",
                               (agent_id, revision)).fetchone()
        enrol = _enrollment_digest_guard(conn, agent_id, str(actor_payload.get("binding_id", "")),
                                         str(version["digest"]) if version else "",
                                         version["canonical_bytes"] if version else None)
        if expected == 0 or (enrol is not None and enrol["status"] == "bound"):
            from kiwi_catalog.services.opening_publication import check_first_publication

            check_first_publication(conn, agent_id, actor_payload, revision, expected)
        result = activate_card(
            conn,
            catalog_agent_id=agent_id,
            revision=revision,
            expected_revision=expected,
            actor=actor,
            now=now_iso(),
        )
        append_catalog_audit(
            conn,
            catalog_agent_id=agent_id,
            actor=actor,
            event="card_publication_activated",
            details={"active_revision": result["active_revision"], "etag": result["etag"]},
        )
        if enrol is not None:
            conn.execute("update enrollments set status='published' where enrollment_id=? and status='bound'",
                         (enrol["enrollment_id"],))
        return result


def set_card_publication_state(
    db_path: str | Path, catalog_agent_id: str, payload: dict[str, Any], state: str
) -> dict[str, Any]:
    """POST /v1/agents/{id}/pause | /withdraw —— CAS 保护的状态切换。"""
    agent_id = str(catalog_agent_id or "").strip()
    jws = _signature_of(payload)
    expected = payload.get("expected_revision")
    if not isinstance(expected, int) or isinstance(expected, bool):
        raise ValidationError("expected_revision must be an integer")
    with db_session(db_path) as conn:
        actor_payload = verify_runtime_request(
            conn,
            catalog_agent_id=agent_id,
            jws=jws,
            expected_fields={
                "agent_id": agent_id,
                "binding_id": str(payload.get("binding_id", "")),
                "expected_revision": expected,
                "publication_state": state,
            },
        )
        actor = f"runtime:{actor_payload.get('binding_id', '')}"
        result = set_publication_state(
            conn,
            catalog_agent_id=agent_id,
            state=state,
            expected_revision=expected,
            actor=actor,
            now=now_iso(),
        )
        append_catalog_audit(
            conn,
            catalog_agent_id=agent_id,
            actor=actor,
            event=f"card_publication_{state.lower()}",
            details={"active_revision": result["active_revision"]},
        )
        return result
