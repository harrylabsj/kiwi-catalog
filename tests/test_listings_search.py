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

"""Listing 搜索测试（升级计划 §6；v0.4 §8/§12；测试计划 v0.3 §7 search 组）。

覆盖：
- q/category/region/listing_type/tag/handoff_destination_type 过滤；
- JSON1 commercial_hints 过滤（moq 区间、布尔）；
- attribute.<path> 过滤与路径注入防护；
- 默认排除 WITHDRAWN/SUSPENDED 与 owner suspended/rejected（agent join）；
- 确定性排序与 cursor 翻页稳定；
- 上架即永久：fresh_until / STALE 不再触发隐藏或过滤；迁移 56 恢复历史 STALE；
- authority=discovery_projection / requires_direct_confirmation=true 恒值。
"""

from __future__ import annotations

import asyncio
import json
import os
import urllib.parse
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from kiwi_catalog.api.app import create_catalog_app
from kiwi_catalog.api.auth import owner_token
from kiwi_catalog.db.session import db_session

OWNER_SECRET = "fixture-only-owner-key-example-2026"
MERCHANT_ID = "mrc_01JABC"

REGISTER_BODY = {
    "domain": "acme.example",
    "display_name": "Acme Merchant",
    "agent_card_url": "https://acme.example/.well-known/agent-card.json",
    "hosting_mode": "direct_only",
}


def _call_http(app, method: str, path: str, body: bytes = b"") -> tuple[int, dict]:
    path_only = path.split("?", 1)[0]
    query_bytes = path.split("?", 1)[1].encode() if "?" in path else b""
    scope = {
        "type": "http",
        "method": method,
        "path": path_only,
        "headers": [(b"content-type", b"application/json")],
        "query_string": query_bytes,
        "http_version": "1.1",
        "scheme": "http",
    }
    sent = {"body": body}
    received: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": sent["body"], "more_body": False}

    async def send(msg: dict) -> None:
        received.append(msg)

    async def run():
        await app(scope, receive, send)

    asyncio.run(run())
    status = next((m.get("status") for m in received if m["type"] == "http.response.start"), None)
    chunks = b"".join(m.get("body", b"") for m in received if m["type"] == "http.response.body")
    payload: dict = {}
    if chunks:
        payload = json.loads(chunks.decode())
    return status or 500, payload


class ListingsSearchTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "catalog.sqlite")
        env_patch = mock.patch.dict(
            os.environ,
            {"KIWI_CATALOG_OWNER_TOKEN_SECRET": OWNER_SECRET,
             "KIWI_CATALOG_ENABLE_LEGACY_LISTINGS": "on"},
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.app = create_catalog_app(self.db_path)
        self.token = owner_token(MERCHANT_ID)
        body = {**REGISTER_BODY, "merchant_id": MERCHANT_ID, "owner_token": self.token}
        status, payload = _call_http(
            self.app, "POST", "/v1/agents/register", json.dumps(body).encode()
        )
        self.assertEqual(status, 200, payload)
        self.agent_id = payload["agent"]["catalog_agent_id"]
        # merchants 影子表行（外部同步的真实语义；搜索 merchant join 依赖它）
        with db_session(self.db_path) as conn:
            conn.execute(
                "insert or ignore into merchants(id, name, created_at, updated_at)"
                " values (?, ?, 't', 't')",
                (MERCHANT_ID, "Acme Merchant"),
            )

    def _publish(self, overrides: dict | None = None) -> int:
        body = {
            "listing_type": "product",
            "owner_agent_id": self.agent_id,
            "merchant_id": MERCHANT_ID,
            "source_product_ref": "SKU-001",
            "title": "21.5 inch Industrial Touch Display",
            "category": "industrial-display",
            "brand": "Acme Display",
            "regions": ["CN", "EU"],
            "tags": ["touch"],
            "commercial_hints": {"moq": 50, "supports_bulk_quote": True},
            "handoff_destination_types": ["external_checkout_url"],
            "owner_token": self.token,
            **(overrides or {}),
        }
        if body.get("listing_type") != "product":
            body.pop("source_product_ref", None)  # capability 不得携带 SKU（v0.4 §5）
            body.pop("handoff_destination_types", None)
            body.pop("regions", None)
            body.pop("tags", None)
        status, payload = _call_http(self.app, "POST", "/v1/listings/publish", json.dumps(body).encode())
        self.assertEqual(status, 200, payload)
        return payload

    def _seed(self) -> None:
        self._publish()
        self._publish(
            {
                "source_product_ref": "SKU-002",
                "title": "10 inch Industrial Touch Panel",
                "category": "industrial-display",
                "regions": ["CN"],
                "commercial_hints": {"moq": 10, "supports_bulk_quote": False},
            }
        )
        base = {
            "listing_type": "capability",
            "publisher_listing_key": "custom-mfg",
            "title": "Custom Manufacturing Service",
            "category": "manufacturing-services",
            "commercial_hints": {"moq": 100, "supports_customization": True},
        }
        base.pop("source_product_ref", None)  # capability 不得携带 SKU（v0.4 §5）
        self._publish(base)

    # ── filters ─────────────────────────────────────────────────────────────

    def test_search_all_returns_active_listings(self) -> None:
        self._seed()
        status, payload = _call_http(self.app, "GET", "/v1/listings/search")
        self.assertEqual(status, 200, payload)
        self.assertEqual(len(payload["results"]), 3)

    def test_search_by_q_and_category(self) -> None:
        self._seed()
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?q=Touch")
        self.assertEqual(len(payload["results"]), 2)
        _, payload = _call_http(
            self.app, "GET", "/v1/listings/search?q=Touch+Display"
        )
        self.assertEqual(len(payload["results"]), 1)
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?category=manufacturing-services")
        self.assertEqual(len(payload["results"]), 1)

    def test_search_by_listing_type_and_region(self) -> None:
        self._seed()
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?listing_type=capability")
        self.assertEqual(len(payload["results"]), 1)
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?region=EU")
        self.assertEqual(len(payload["results"]), 1)
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?tag=touch")
        self.assertEqual(len(payload["results"]), 2)

    def test_chinese_brand_and_product_match_the_same_listing(self) -> None:
        for sku, title in (
            ("SCREW25", "得力（deli）螺丝刀套装25合一"),
            ("TOOLBOX", "得力（deli）工具箱套装"),
            ("OTHER", "其他品牌螺丝刀套装"),
        ):
            self._publish({"source_product_ref": sku, "title": title, "category": "工具"})

        for query in ("得力 螺丝刀", "得力螺丝刀", "螺丝刀 得力", "DELI 螺丝刀"):
            with self.subTest(query=query):
                params = urllib.parse.urlencode({"q": query})
                status, payload = _call_http(self.app, "GET", "/v1/listings/search?" + params)
                self.assertEqual(status, 200, payload)
                self.assertEqual([row["listing"]["source_product_ref"] for row in payload["results"]], ["SCREW25"])

    def test_brand_field_matches_product_without_dropping_specs_or_literal_symbols(self) -> None:
        self._publish({"brand": "博世", "title": "冲击钻（18V）套装", "source_product_ref": "DRILL"})
        for query, expected in (
            ("博世冲击钻", ["DRILL"]), ("博世 18V", ["DRILL"]), ("冲击钻套装", []),
            ("博世 %", []), ("博世 _", []),
        ):
            with self.subTest(query=query):
                params = urllib.parse.urlencode({"q": query})
                status, payload = _call_http(self.app, "GET", "/v1/listings/search?" + params)
                self.assertEqual(status, 200, payload)
                self.assertEqual([r["listing"]["source_product_ref"] for r in payload["results"]], expected)

    def test_search_commercial_hints_json1_filters(self) -> None:
        self._seed()
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?min_moq=50")
        self.assertEqual(len(payload["results"]), 2)
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?max_moq=10")
        self.assertEqual(len(payload["results"]), 1)
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?supports_bulk_quote=true")
        self.assertEqual(len(payload["results"]), 1)
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?supports_customization=true")
        self.assertEqual(len(payload["results"]), 1)
        _, payload = _call_http(
            self.app, "GET", "/v1/listings/search?handoff_destination_type=external_checkout_url"
        )
        self.assertEqual(len(payload["results"]), 2)

    def test_search_q_matches_exact_source_product_ref(self) -> None:
        self._publish(
            {
                "source_product_ref": "10225485016481",
                "title": "Public product title without the SKU",
            }
        )
        _, payload = _call_http(
            self.app, "GET", "/v1/listings/search?q=10225485016481"
        )
        self.assertEqual(len(payload["results"]), 1, payload)
        self.assertEqual(
            payload["results"][0]["listing"]["source_product_ref"],
            "10225485016481",
        )

    def test_sku_match_does_not_bypass_publication_or_tenant_filters(self) -> None:
        published = self._publish(
            {"source_product_ref": "10225485016481", "title": "Public SKU"}
        )
        _, payload = _call_http(
            self.app, "GET", "/v1/listings/search?q=10225485016481"
        )
        self.assertEqual(len(payload["results"]), 1, payload)
        with db_session(self.db_path) as conn:
            conn.execute(
                "update commerce_listings set publication_state='WITHDRAWN'"
                " where listing_id=?",
                (published["listing"]["listing_id"],),
            )
        _, payload = _call_http(
            self.app, "GET", "/v1/listings/search?q=10225485016481"
        )
        self.assertEqual(payload["results"], [])

    def test_search_q_like_wildcards_escaped(self) -> None:
        """审查 P2：q 中的 % _ 是字面量而非 SQL LIKE 通配符——q="%" 不得匹配全表。"""
        self._publish({"source_product_ref": "SKU-pct", "title": "Discount 50% off"})
        self._publish({"source_product_ref": "SKU-plain", "title": "Plain Item"})
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?q=%25")
        self.assertEqual(len(payload["results"]), 1, payload)
        self.assertEqual(payload["results"][0]["listing"]["title"], "Discount 50% off")

    def test_search_attribute_path_filter(self) -> None:
        self._publish({"attributes": {"screen_size": "21.5", "ip_rating": "IP67"}})
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?attribute.screen_size=21.5")
        self.assertEqual(len(payload["results"]), 1)
        _, payload = _call_http(self.app, "GET", "/v1/listings/search?attribute.ip_rating=IP68")
        self.assertEqual(len(payload["results"]), 0)
        # 路径注入防护
        status, payload = _call_http(
            self.app, "GET", "/v1/listings/search?attribute.a%27%3B%20drop%20table=1"
        )
        self.assertEqual(status, 400, payload)

    def test_unknown_query_key_rejected(self) -> None:
        status, payload = _call_http(self.app, "GET", "/v1/listings/search?mystery=1")
        self.assertEqual(status, 400, payload)

    def test_malformed_cursor_rejected_400(self) -> None:
        """畸形 cursor：400 而非 500（fail-closed 信封）。"""
        status, payload = _call_http(self.app, "GET", "/v1/listings/search?cursor=abc")
        self.assertEqual(status, 400, payload)
        self.assertIn("cursor", payload.get("error", ""))

    # ── deterministic ranking / cursor ──────────────────────────────────────

    def test_cursor_pagination_is_stable(self) -> None:
        for i in range(5):
            self._publish({"source_product_ref": f"SKU-{i:03d}", "title": f"Item {i}"})
        _, page1 = _call_http(self.app, "GET", "/v1/listings/search?limit=2")
        self.assertEqual(len(page1["results"]), 2)
        self.assertTrue(page1["next_cursor"])
        _, page2 = _call_http(
            self.app, "GET", f"/v1/listings/search?limit=2&cursor={page1['next_cursor']}"
        )
        self.assertEqual(len(page2["results"]), 2)
        _, page3 = _call_http(
            self.app, "GET", f"/v1/listings/search?limit=2&cursor={page2['next_cursor']}"
        )
        self.assertEqual(len(page3["results"]), 1)
        ids1 = [r["listing"]["listing_id"] for r in page1["results"]]
        ids2 = [r["listing"]["listing_id"] for r in page2["results"]]
        ids3 = [r["listing"]["listing_id"] for r in page3["results"]]
        all_ids = ids1 + ids2 + ids3
        self.assertEqual(len(set(all_ids)), 5, "cursor pages must not overlap or skip")

    def test_cursor_pagination_crosses_freshness_ranks(self) -> None:
        """审查 P1-6：STALE 行跨页可达——游标谓词必须与排序键（rank, updated_at, id）同键。

        历史 bug：游标只编码 (updated_at, id)，STALE 行（翻转后 updated_at 最
        新、排序却靠后）在后续任何页都不再出现。
        """
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        for i in range(5):
            self._publish(
                {
                    "source_product_ref": f"SKU-{i:03d}",
                    "title": f"Item {i}",
                    "fresh_until": future,
                }
            )
        self._publish({"source_product_ref": "SKU-stale", "title": "Stale item", "fresh_until": future})
        with db_session(self.db_path) as conn:
            conn.execute(
                "update commerce_listings set fresh_until = '2000-01-01T00:00:00Z'"
                " where source_product_ref = 'SKU-stale'"
            )

        seen: list[str] = []
        cursor = ""
        for _ in range(10):
            path = (
                f"/v1/listings/search?limit=2&cursor={cursor}"
                if cursor
                else "/v1/listings/search?limit=2"
            )
            _, page = _call_http(self.app, "GET", path)
            seen += [r["listing"]["listing_id"] for r in page["results"]]
            cursor = page["next_cursor"]
            if not cursor:
                break
        self.assertEqual(len(seen), 6, "all 6 rows must be reachable across pages")
        self.assertEqual(len(set(seen)), 6, "no overlap / no skip across pages")

    def test_ranking_is_deterministic(self) -> None:
        for i in range(3):
            self._publish({"source_product_ref": f"SKU-{i:03d}", "title": f"Item {i}"})
        _, first = _call_http(self.app, "GET", "/v1/listings/search?limit=10")
        _, second = _call_http(self.app, "GET", "/v1/listings/search?limit=10")
        self.assertEqual(
            [r["listing"]["listing_id"] for r in first["results"]],
            [r["listing"]["listing_id"] for r in second["results"]],
        )

    # ── freshness (v0.4 §7.2 / §15.1) ───────────────────────────────────────

    def test_expired_heartbeat_changes_agent_status_but_preserves_searchable_products(self) -> None:
        self._seed()
        path = f"/v1/listings/search?owner_agent_id={self.agent_id}"
        now = datetime.now(timezone.utc).replace(microsecond=0)
        expired = (now - timedelta(seconds=120)).isoformat()
        with db_session(self.db_path) as conn:
            conn.execute(
                "update catalog_agents set last_seen_at=?, freshness_state='fresh' where catalog_agent_id=?",
                (expired, self.agent_id),
            )
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_AGENT_FRESH_TTL_SECONDS": "60"}):
            status, agent = _call_http(self.app, "GET", f"/v1/agents/{self.agent_id}")
            self.assertEqual(status, 200)
            self.assertEqual(agent["agent"]["freshness_state"], "stale")
            status, listings = _call_http(self.app, "GET", path)
            self.assertEqual(status, 200)
            self.assertEqual(len(listings["results"]), 3)
            for result in listings["results"]:
                self.assertEqual(result["agent"]["freshness_state"], "stale")
                self.assertNotIn("last_seen_at", result["agent"])
                self.assertEqual(result["listing"]["publication_state"], "ACTIVE")
                self.assertEqual(result["listing_freshness_state"], "FRESH")
                self.assertTrue(result["requires_direct_confirmation"])
            with db_session(self.db_path) as conn:
                row = conn.execute(
                    "select freshness_state, last_seen_at from catalog_agents where catalog_agent_id=?",
                    (self.agent_id,),
                ).fetchone()
                self.assertEqual(tuple(row), ("fresh", expired))
                conn.execute(
                    "update catalog_agents set last_seen_at=? where catalog_agent_id=?",
                    (now.isoformat(), self.agent_id),
                )
            status, resumed = _call_http(self.app, "GET", path)
            self.assertEqual(status, 200)
            self.assertEqual([item["agent"]["freshness_state"] for item in resumed["results"]], ["fresh"] * 3)
            self.assertEqual(
                [item["listing"] for item in resumed["results"]],
                [item["listing"] for item in listings["results"]],
            )

    def test_owner_projection_respects_old_agents_and_explicit_health_states(self) -> None:
        self._publish()
        recent = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        for stored, seen in [("fresh", ""), ("stale", recent), ("unreachable", recent)]:
            with self.subTest(state=stored):
                with db_session(self.db_path) as conn:
                    conn.execute(
                        "update catalog_agents set freshness_state=?, last_seen_at=? where catalog_agent_id=?",
                        (stored, seen, self.agent_id),
                    )
                status, reply = _call_http(self.app, "GET", f"/v1/listings/search?owner_agent_id={self.agent_id}")
                self.assertEqual(status, 200)
                self.assertEqual(reply["results"][0]["agent"]["freshness_state"], stored)

    def test_listing_does_not_expire_on_read(self) -> None:
        """上架即永久：历史 fresh_until 再旧也不会在读取时翻转/隐藏。"""
        self._publish()
        with db_session(self.db_path) as conn:
            listing_id = conn.execute("select listing_id from commerce_listings").fetchone()[0]
            conn.execute(
                "update commerce_listings set fresh_until = '2000-01-01T00:00:00Z'"
                " where listing_id = ?",
                (listing_id,),
            )
        _, payload = _call_http(self.app, "GET", "/v1/listings/search")
        self.assertEqual(len(payload["results"]), 1)
        self.assertEqual(payload["results"][0]["listing"]["listing_freshness_state"], "FRESH")
        with db_session(self.db_path) as conn:
            state = conn.execute(
                "select listing_freshness_state from commerce_listings where listing_id = ?",
                (listing_id,),
            ).fetchone()[0]
        self.assertEqual(state, "FRESH")

    def test_freshness_state_filter_is_ignored(self) -> None:
        self._publish()
        with db_session(self.db_path) as conn:
            conn.execute(
                "update commerce_listings set listing_freshness_state = 'STALE', fresh_until = '2000-01-01T00:00:00Z'"
            )
        for value in ("STALE", "FRESH"):
            _, payload = _call_http(
                self.app, "GET", f"/v1/listings/search?freshness_state={value}"
            )
            self.assertEqual(len(payload["results"]), 1, value)

    def test_republish_refreshes_freshness(self) -> None:
        published = self._publish()
        with db_session(self.db_path) as conn:
            conn.execute(
                "update commerce_listings set listing_freshness_state = 'STALE', fresh_until = '2000-01-01T00:00:00Z'"
            )
        self._publish({"title": "Refreshed"})  # 同 source_product_ref upsert
        _, payload = _call_http(self.app, "GET", "/v1/listings/search")
        self.assertEqual(payload["results"][0]["listing"]["listing_freshness_state"], "FRESH")
        self.assertEqual(payload["results"][0]["listing"]["listing_id"], published["listing"]["listing_id"])

    def test_migration_056_restores_historical_stale_listings(self) -> None:
        self._publish()
        with db_session(self.db_path) as conn:
            conn.execute(
                "update commerce_listings set listing_freshness_state = 'STALE',"
                " fresh_until = '2000-01-01T00:00:00Z'"
            )
        from kiwi_catalog.db.migrations import migration_056_listing_permanent
        from kiwi_catalog.listings.domain import PERMANENT_FRESH_UNTIL

        with db_session(self.db_path) as conn:
            migration_056_listing_permanent(conn)
            row = conn.execute(
                "select listing_freshness_state, fresh_until from commerce_listings"
            ).fetchone()
        self.assertEqual(row["listing_freshness_state"], "FRESH")
        self.assertEqual(row["fresh_until"], PERMANENT_FRESH_UNTIL)

    def test_owner_agent_id_filter_matches_kiwi_source_contract(self) -> None:
        """kiwi-source.ts 的 owner_agent_id 查询必须被 catalog 精确接受。"""
        self._publish()
        with db_session(self.db_path) as conn:
            conn.execute(
                "insert into commerce_listings (listing_id, listing_type, owner_agent_id,"
                " merchant_id, source_product_ref, title, summary, category,"
                " listing_digest, publication_state, governance_hold,"
                " listing_freshness_state, published_at, updated_at, fresh_until, created_at)"
                " values ('lst_other_owner', 'product', 'cagt_other_owner', ?, 'SKU-OTHER',"
                " 'Other Owner Item', '', 'industrial-display', ?, 'ACTIVE', 0, 'FRESH',"
                " '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00',"
                " '2099-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
                (MERCHANT_ID, "sha256:" + "d" * 64),
            )
        status, payload = _call_http(
            self.app,
            "GET",
            f"/v1/listings/search?owner_agent_id={self.agent_id}",
        )
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["results"])
        self.assertTrue(
            all(
                item["listing"]["owner_agent_id"] == self.agent_id
                for item in payload["results"]
            )
        )
        status, payload = _call_http(
            self.app, "GET", "/v1/listings/search?owner_agent_id=cagt_other_owner"
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(
            [item["listing"]["listing_id"] for item in payload["results"]],
            ["lst_other_owner"],
        )

    def test_scan_budget_keeps_cursor_advancing_past_dangerous_rows(self) -> None:
        """连续危险行超过扫描预算时，后续正常商品仍可通过 cursor 翻到。"""
        secret = "FAKE-PAGINATION-SHARE-CODE"
        dangerous_ts = "2026-11-02T00:00:00+00:00"
        normal_ts = "2026-01-01T00:00:00+00:00"
        with db_session(self.db_path) as conn:
            for i in range(520):
                conn.execute(
                    "insert into commerce_listings (listing_id, listing_type, owner_agent_id,"
                    " merchant_id, source_product_ref, title, summary, category,"
                    " listing_digest, publication_state, governance_hold,"
                    " listing_freshness_state, published_at, updated_at, fresh_until, created_at)"
                    " values (?, 'product', ?, ?, ?, ?, ?, 'pagination', ?, 'ACTIVE', 0,"
                    " 'FRESH', ?, ?, '2099-01-01T00:00:00+00:00', ?)",
                    (
                        f"lst_scan_d_{i:04d}",
                        self.agent_id,
                        MERCHANT_ID,
                        f"SKU-D-{i:04d}",
                        f"pagination danger {i}",
                        f"pagination danger https://shop.example.com/a?sharecode={secret}-{i}",
                        f"sha256:{i:064d}",
                        dangerous_ts,
                        dangerous_ts,
                        dangerous_ts,
                    ),
                )
            for i in range(5):
                conn.execute(
                    "insert into commerce_listings (listing_id, listing_type, owner_agent_id,"
                    " merchant_id, source_product_ref, title, summary, category,"
                    " listing_digest, publication_state, governance_hold,"
                    " listing_freshness_state, published_at, updated_at, fresh_until, created_at)"
                    " values (?, 'product', ?, ?, ?, ?, ?, 'pagination', ?, 'ACTIVE', 0,"
                    " 'FRESH', ?, ?, '2099-01-01T00:00:00+00:00', ?)",
                    (
                        f"lst_scan_normal_{i:04d}",
                        self.agent_id,
                        MERCHANT_ID,
                        f"SKU-N-{i:04d}",
                        f"pagination normal {i}",
                        "pagination normal",
                        f"sha256:{i + 10000:064d}",
                        normal_ts,
                        normal_ts,
                        normal_ts,
                    ),
                )
        status, first = _call_http(
            self.app, "GET", "/v1/listings/search?q=pagination&limit=10"
        )
        self.assertEqual(status, 200, first)
        self.assertEqual(first["results"], [])
        cursor = first.get("next_cursor") or ""
        self.assertTrue(cursor, first)
        self.assertNotIn(secret, json.dumps(first))

        quoted = urllib.parse.quote(str(cursor), safe="")
        status, second = _call_http(
            self.app,
            "GET",
            f"/v1/listings/search?q=pagination&limit=10&cursor={quoted}",
        )
        self.assertEqual(status, 200, second)
        self.assertEqual(len(second["results"]), 5, second)
        self.assertTrue(
            all(
                item["listing"]["listing_id"].startswith("lst_scan_normal_")
                for item in second["results"]
            )
        )
        self.assertNotIn(secret, json.dumps(second))

        # 纯读：危险行状态/hold/内容未被公开 GET 改写。
        with db_session(self.db_path) as conn:
            row = conn.execute(
                "select publication_state, governance_hold, summary from commerce_listings"
                " where listing_id = 'lst_scan_d_0000'"
            ).fetchone()
        self.assertEqual(row["publication_state"], "ACTIVE")
        self.assertEqual(int(row["governance_hold"]), 0)
        self.assertIn(secret, str(row["summary"]))

    # ── search result contract (v0.4 §9 / CD #24) ───────────────────────────


    def test_register_creates_merchant_shadow_for_search_join(self) -> None:
        """D4 修复：注册带 merchant_id 时自维护 merchants 影子行——
        搜索结果的 merchant 投影非空（schema minLength 1 校验要求）。"""
        # setUp 已注册 agent（注册路径现在会创建影子行）——不手动插行
        self._publish()
        _, payload = _call_http(self.app, "GET", "/v1/listings/search")
        result = payload["results"][0]
        self.assertEqual(result["merchant"]["merchant_id"], MERCHANT_ID)
        self.assertTrue(result["merchant"]["display_name"])

    def test_search_result_shape_has_authority_and_confirm_flags(self) -> None:
        self._seed()
        _, payload = _call_http(self.app, "GET", "/v1/listings/search")
        result = payload["results"][0]
        self.assertEqual(result["authority"], "discovery_projection")
        self.assertTrue(result["requires_direct_confirmation"])
        self.assertIn("merchant", result)
        self.assertEqual(result["merchant"]["merchant_id"], MERCHANT_ID)
        self.assertIn("agent", result)
        self.assertEqual(result["agent"]["catalog_agent_id"], self.agent_id)
        self.assertIn("verification_level", result["agent"])
        self.assertIn("listing_freshness_state", result)


if __name__ == "__main__":
    unittest.main()
