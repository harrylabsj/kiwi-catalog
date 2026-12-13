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

"""Listing 写服务（升级计划 §5；产品文档 v0.4 §6/§13）。

- ``publish_listing``：canonical 字段 → digest → 行级幂等 upsert
  （product→source_product_ref、capability→publisher_listing_key；缺省按 id
  新建）→ fresh_until = publisher 声明或服务端默认（24h/7d）→ 刷新 FRESH；
- ``withdraw_listing`` / ``reinstate_listing``：owner token 校验（publisher
  自治）；reinstate 仅 SUSPENDED 且 owner Agent 未 suspended/rejected。

请求级幂等（五步模板：replay→rate limit→claim→work→complete→clear）在
api/handlers/listings.py；本模块只做事务窗口内的业务写。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from kiwi_catalog.core.errors import NotFoundError, PermissionDenied
from kiwi_catalog.db.session import now_iso
from kiwi_catalog.listings import sqlite_repository as repo
from kiwi_catalog.listings.domain import (
    ACTIVE,
    PERMANENT_FRESH_UNTIL,
    SUSPENDED,
    WITHDRAWN,
)
from kiwi_catalog.listings.serialization import new_listing_id


def _compute_listing_digest(canonical: dict[str, Any]) -> str:
    """内容字段 canonical JSON + sha256（不含 listing_id/digest/时间戳/状态）。

    同内容 digest 不变——shopping-cli 侧发布去重与服务端幂等 upsert 的锚点。
    """
    content = {key: value for key, value in canonical.items() if key != "fresh_until"}
    serialized = json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _default_fresh_until(listing_type: str, published_fresh_until: str | None = None) -> str:
    """Listing 上架即永久：统一写永久哨兵，忽略 publisher 的 TTL 声明。

    字段与状态列保留用于旧客户端/wire 兼容；新鲜期不再参与可见性、排序或
    自动下架。是否在架只由 publication_state 决定。
    """
    return PERMANENT_FRESH_UNTIL


def _owner_agent(conn: sqlite3.Connection, owner_agent_id: str) -> dict[str, Any] | None:
    return conn.execute(
        "select * from catalog_agents where catalog_agent_id = ?", (owner_agent_id,)
    ).fetchone()


def owner_agent_merchant_id(conn: sqlite3.Connection, owner_agent_id: str) -> str:
    """owner agent 绑定的 merchant_id（未绑定返回空串；agent 不存在也返回空串）。

    供读面接口（GET /v1/agents/{id}/listings）做 owner 身份解析——绑定关系是
    该面授权判断的依据。
    """
    row = _owner_agent(conn, owner_agent_id)
    return str(row["merchant_id"] or "") if row is not None else ""


def _require_owner_active(
    conn: sqlite3.Connection,
    owner_agent_id: str,
    merchant_id: str,
) -> None:
    """发布前提：owner Agent 存在且未 suspended/rejected（fail-closed）。"""
    row = _owner_agent(conn, owner_agent_id)
    if row is None:
        raise NotFoundError(f"Unknown owner catalog agent: {owner_agent_id}")
    administrative = str(row["administrative_state"] or "active")
    if administrative in ("suspended", "rejected"):
        raise PermissionDenied(
            f"owner catalog agent {owner_agent_id} is {administrative}; listing cannot be published"
        )
    merchant = str(row["merchant_id"] or "")
    if merchant and merchant != merchant_id:
        raise PermissionDenied(
            f"owner catalog agent {owner_agent_id} is bound to merchant {merchant}, not {merchant_id}"
        )


PublicationIntent = str | dict[str, str] | None


def _check_publication_target(existing: dict[str, Any] | None, intent: PublicationIntent, digest: str) -> None:
    """Check the row selected for upsert, including a reread after a uniqueness conflict."""
    from kiwi_catalog.listings.quarantine import QUARANTINE_HOLD

    hold = int(existing.get("governance_hold") or 0) if existing else 0
    if hold == 1:
        raise PermissionDenied("LISTINGS_GOVERNANCE_HOLD: administrator release is required")
    if isinstance(intent, dict):
        from kiwi_catalog.listings.quarantine import is_hidden_from_public
        if (existing and intent.get("action") == "restore_withdrawn" and not hold
                and existing["publication_state"] == WITHDRAWN and not is_hidden_from_public(existing)
                and existing["listing_id"] == intent.get("listing_id")
                and existing["listing_digest"] == intent.get("expected_digest")
                and digest != existing["listing_digest"]):
            return
        raise PermissionDenied("LISTINGS_PUBLICATION_INTENT_MISMATCH: expected the original withdrawn revision")
    if intent is None:  # Legacy republish may explicitly reactivate a withdrawn listing.
        return
    # A saved, never-listed SKU cannot become an update or a restore if a
    # second publisher creates the listing between discovery and this write.
    if intent == "create_only" and existing is None:
        return
    if intent == "update_active" and (existing is None or (existing["publication_state"] == ACTIVE and hold == 0)):
        return
    if (intent == "repair_quarantine" and existing is not None
            and existing["publication_state"] == SUSPENDED and hold == QUARANTINE_HOLD
            and existing["listing_digest"] != digest):
        return
    raise PermissionDenied("LISTINGS_PUBLICATION_INTENT_MISMATCH: listing state or digest does not permit this action")


def publish_listing(
    conn: sqlite3.Connection,
    canonical: dict[str, Any],
    *,
    actor: str,
    publication_intent: PublicationIntent = None,
) -> tuple[dict[str, Any], bool]:
    """upsert 一条 listing（行级幂等，见模块 docstring）。

    Returns (row, created: bool)。
    """
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    listing_type = canonical["listing_type"]
    owner_agent_id = canonical["owner_agent_id"]
    merchant_id = canonical["merchant_id"]
    _require_owner_active(conn, owner_agent_id, merchant_id)

    upsert_key = canonical.get("source_product_ref") or canonical.get("publisher_listing_key")
    existing: dict[str, Any] | None = None
    if upsert_key:
        existing = repo.get_listing_by_upsert_key(
            conn, listing_type, owner_agent_id, str(upsert_key)
        )

    digest = _compute_listing_digest(canonical)
    _check_publication_target(existing, publication_intent, digest)
    # 审查 P2：名额治理此前只对 `runtime:` actor 生效——有账号的 legacy
    # owner-token 发布路径完全绕过 free-plan 名额。除 admin 运维处置外，只要
    # merchant 已有账号就统一校验（无账号的旧 owner-token 部署保持兼容）。
    if not actor.startswith("admin") and conn.execute(
        "select 1 from merchant_accounts where merchant_id = ? limit 1", (merchant_id,)
    ).fetchone():
        from kiwi_catalog.services.listing_entitlements import require_publication_capacity

        require_publication_capacity(
            conn, merchant_id,
            existing_state=str(existing["publication_state"]) if existing else None,
        )

    fresh_until = _default_fresh_until(listing_type, canonical.get("fresh_until"))
    timestamp = now_iso()
    # 显式传参的键（listing_type/owner_agent_id/merchant_id）从内容字段中排除，
    # 避免 insert_listing 收到重复 kwargs
    _FIXED_FIELDS = frozenset({"listing_type", "owner_agent_id", "merchant_id"})
    content_fields = {
        key: value
        for key, value in canonical.items()
        if key not in _FIXED_FIELDS and key != "fresh_until"
    }

    if existing is None:
        try:
            row = repo.insert_listing(
                conn,
                listing_id=new_listing_id(),
                listing_type=listing_type,
                owner_agent_id=owner_agent_id,
                merchant_id=merchant_id,
                listing_digest=digest,
                fresh_until=fresh_until,
                created_at=timestamp,
                updated_at=timestamp,
                **content_fields,
            )
        except sqlite3.IntegrityError:
            # 审查 P2：check-then-act 竞态窗口（两个连接同时读到「不存在」，
            # 后到者撞部分唯一索引）——重读一次走 update 半边，干净的行级
            # upsert 而非 500。
            raced = (
                repo.get_listing_by_upsert_key(conn, listing_type, owner_agent_id, str(upsert_key))
                if upsert_key
                else None
            )
            if raced is None:
                raise
            existing = raced
            _check_publication_target(existing, publication_intent, digest)
        else:
            return row, True

    from kiwi_catalog.listings.quarantine import QUARANTINE_HOLD, is_quarantined

    updated = repo.update_listing(
        conn,
        str(existing["listing_id"]),
        updated_at=timestamp,
        fresh_until=fresh_until,
        listing_digest=digest,
        **content_fields,
    )
    assert updated is not None  # update 后立即重读，事务窗口内必存在
    row = updated
    if is_quarantined(existing):
        # 内容隔离（hold=2）只要求商家用新内容重新发布；发布成功即解除隔离。
        # 管理员治理 hold（1）在函数入口已拒绝，不会被这里清掉。
        released = conn.execute(
            "update commerce_listings set governance_hold = 0, publication_state = ?"
            " where listing_id = ? and governance_hold = ?",
            (ACTIVE, str(row["listing_id"]), QUARANTINE_HOLD),
        )
        if released.rowcount != 1:
            raise PermissionDenied("LISTINGS_PUBLICATION_INTENT_MISMATCH: quarantine changed")
        row["governance_hold"] = 0
        row["publication_state"] = ACTIVE
    return row, False


def withdraw_listing(
    conn: sqlite3.Connection,
    listing_id: str,
    *,
    actor: str,
    merchant_id: str,
) -> dict[str, Any]:
    """publisher 主动下架（v0.4 §7.1 WITHDRAWN）。owner 校验在 handler 完成。"""
    row = repo.get_listing(conn, listing_id)
    if row is None:
        raise NotFoundError(f"Unknown listing: {listing_id}")
    if str(row.get("merchant_id") or "") != merchant_id:
        raise PermissionDenied("listing is owned by a different merchant")
    if row.get("publication_state") == WITHDRAWN:
        return row
    repo.set_publication_state(conn, listing_id, WITHDRAWN)
    return repo.get_listing(conn, listing_id) or row


def reinstate_listing(
    conn: sqlite3.Connection,
    listing_id: str,
    *,
    actor: str,
    merchant_id: str,
) -> dict[str, Any]:
    """SUSPENDED → ACTIVE（仅 publisher/governance policy；v0.4 §13）。

    前置：owner Agent 未 suspended/rejected（fail-closed）。WITHDRAWN 的
    listing 不能 reinstate——需重新 publish（同 key upsert 回到 ACTIVE）。
    """
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    row = repo.get_listing(conn, listing_id)
    if row is None:
        raise NotFoundError(f"Unknown listing: {listing_id}")
    if str(row.get("merchant_id") or "") != merchant_id:
        raise PermissionDenied("listing is owned by a different merchant")
    if row.get("publication_state") != SUSPENDED:
        raise PermissionDenied(f"only SUSPENDED listings can be reinstated (got {row.get('publication_state')})")
    from kiwi_catalog.listings.quarantine import QUARANTINE_HOLD

    if int(row.get("governance_hold") or 0) == QUARANTINE_HOLD:
        # 内容隔离不能靠 reinstate 绕过：必须用新内容重新发布（新 digest）。
        raise PermissionDenied(
            "LISTINGS_CONTENT_QUARANTINED: republish with new content is required"
        )
    if int(row.get("governance_hold") or 0) == 1 and actor != "admin":
        raise PermissionDenied("LISTINGS_GOVERNANCE_HOLD: administrator release is required")
    _require_owner_active(conn, str(row.get("owner_agent_id") or ""), merchant_id)
    if conn.execute("select 1 from merchant_accounts where merchant_id=?", (merchant_id,)).fetchone():
        from kiwi_catalog.services.listing_entitlements import require_publication_capacity
        require_publication_capacity(conn, merchant_id, existing_state="SUSPENDED")
    if int(row.get("governance_hold") or 0) == 1:
        conn.execute("update commerce_listings set governance_hold=0 where listing_id=?", (listing_id,))
    repo.set_publication_state(conn, listing_id, ACTIVE)
    return repo.get_listing(conn, listing_id) or row
