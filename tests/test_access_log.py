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

"""个体访问日志测试（v28 运营质量 + 安全审计数据源）。

覆盖：
- 服务层：surface 六分类、actor 派生、IP 截断、query 摘要凭据剔除、
  target_id 提取、record/list/prune 往返、记录失败不抛错；
- 中间件：fallback 栈（MarketplaceASGIApp 直挂）与 FastAPI 栈（TestClient）
  都落日志，/health 不记，result_count 从响应提取；
- admin 端点：鉴权 fail-closed、倒序返回、surface 过滤、limit/days 钳制、
  响应不含凭据。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from kiwi_catalog.api.app import create_catalog_app
from kiwi_catalog.api import app as app_module
from kiwi_catalog.db.session import open_connection
from kiwi_catalog.services import access_log, buyer_search_events
ADMIN_TOKEN = "test-admin"
OWNER_SECRET = "fixture-only-owner-key-example-2026"


def _make_db() -> Path:
    tmp = tempfile.mkdtemp()
    db = Path(tmp) / "catalog.sqlite"
    conn = open_connection(db)
    conn.close()
    return db


def _call_http(
    app,
    method: str,
    path: str,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    client: tuple[str, int] | None = None,
) -> tuple[int, dict]:
    """直挂 ASGI 调一次请求（fallback 与 FastAPI 都可用；参照 test_admin_api）。"""
    path_only = path.split("?", 1)[0]
    query_bytes = path.split("?", 1)[1].encode() if "?" in path else b""
    scope_headers: list[tuple[bytes, bytes]] = [(b"content-type", b"application/json")]
    for key, value in (headers or {}).items():
        scope_headers.append((key.lower().encode("latin1"), value.encode("latin1")))
    scope: dict = {
        "type": "http",
        "method": method,
        "path": path_only,
        "headers": scope_headers,
        "query_string": query_bytes,
        "http_version": "1.1",
        "scheme": "http",
    }
    if client is not None:
        scope["client"] = client
    sent = {"body": body}
    received: list[dict] = []

    async def receive() -> dict:
        return {"type": "http.request", "body": sent["body"], "more_body": False}

    async def send(msg: dict) -> None:
        received.append(msg)

    async def run() -> None:
        await app(scope, receive, send)

    asyncio.run(run())
    start = next(m for m in received if m["type"] == "http.response.start")
    chunks = b"".join(m.get("body", b"") for m in received if m["type"] == "http.response.body")
    payload: dict = {}
    if chunks:
        try:
            payload = json.loads(chunks.decode())
        except json.JSONDecodeError:
            payload = {"_raw": chunks.decode()}
    return start.get("status", 500), payload


def _check_entry_attribution(test: unittest.TestCase, db_path, search) -> None:
    # Each case uses the same buyer to prove entry attribution is independent of identity.
    cases = (
        ("/v1/agents/search", "workbuddy", "oe_37aed7f0a679e6d4", "oe_37aed7f0a679e6d4"),
        ("/v1/agents/search", "workbuddy", "oe_0b4f87f262be3fc6", "oe_0b4f87f262be3fc6"),
        ("/v1/listings/search", "workbuddy", "oe_6038d999d6308c6b", "oe_6038d999d6308c6b"),
        ("/v1/merchant-publications/search", "workbuddy", "os_b8010c654e343791", "os_b8010c654e343791"),
        ("/v1/listings/search", "hermes", "kiwi-shopping", "kiwi-shopping"),
        ("/v1/agent-catalog/agents/search", "workbuddy", "os_b8010c654e343791", "os_b8010c654e343791"),
        ("/v1/listings/search", "workbuddy", "unrecognized secret text", ""),
        ("/v1/listings/search", "workbuddy", None, ""),
        ("/v1/agents/search", "web", "oe_37aed7f0a679e6d4", ""),
        ("/v1/agents/search", "hermes", "oe_37aed7f0a679e6d4", ""),
    )
    for i, (path, source, header, _) in enumerate(cases):
        headers = {"X-Buyer-Id": "synthetic-buyer", "X-Buyer-Source": source}
        if header is not None:
            headers["X-Buyer-Entry"] = header
        with test.subTest(path=path, entry=header, source=source):
            test.assertEqual(search(f"{path}?q=fixture-{i}", headers), 200)
    with closing(open_connection(db_path)) as conn:
        logs = access_log.list_access_log(conn, surface=access_log.SURFACE_BUYER_SEARCH)
        events = buyer_search_events.list_recent_search_events(conn)
    logs_by_query = {json.loads(row["query_summary"])["q"]: row for row in logs}
    events_by_query = {event["query"]: event for event in events}
    test.assertEqual(len(logs), len(cases))
    test.assertEqual(len(events), len(cases) - 1)  # publications are in access_log only
    test.assertEqual(len({row["actor_key"] for row in logs}), 1)
    for i, (path, source, _, entry) in enumerate(cases):
        keyword = f"fixture-{i}"
        log = logs_by_query[keyword]
        test.assertEqual((log["path"], log["buyer_source"], log["buyer_entry"]), (path, source, entry))
        if path != "/v1/merchant-publications/search":
            event = events_by_query[keyword]
            test.assertEqual((event["buyer_source"], event["buyer_entry"]), (source, entry))


def _has_fastapi() -> bool:
    return app_module.FastAPI is not None


# ── 服务层：纯函数分类 / 脱敏 / 截断 ─────────────────────────────────────────


class AccessLogClassificationTest(unittest.TestCase):
    def test_classify_surface(self) -> None:
        self.assertIsNone(access_log.classify_surface("GET", "/health"))
        # buyer_search：新 /v1 + legacy
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/agents/search"),
            access_log.SURFACE_BUYER_SEARCH,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/listings/search"),
            access_log.SURFACE_BUYER_SEARCH,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/agent-catalog/agents/search"),
            access_log.SURFACE_BUYER_SEARCH,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/merchant-publications/search"),
            access_log.SURFACE_BUYER_SEARCH,
        )
        # buyer_detail：/v1/agents/{id}、/v1/listings/{id}、hosted card/ucp
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/agents/cagt_1"),
            access_log.SURFACE_BUYER_DETAIL,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/listings/lst_1"),
            access_log.SURFACE_BUYER_DETAIL,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/agent-catalog/agents/cagt_1"),
            access_log.SURFACE_BUYER_DETAIL,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/hosted/agents/cagt_1/agent-card.json"),
            access_log.SURFACE_BUYER_DETAIL,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/hosted/agents/cagt_1/ucp"),
            access_log.SURFACE_BUYER_DETAIL,
        )
        # runtime_read：runtime 轮询/控制子资源与名片发现不算买家详情。
        for path in (
            "/v1/agents/cagt_1/runtime-binding",
            "/v1/agents/cagt_1/runtime-bindings",
            "/v1/agents/cagt_1/runtime-access",
            "/v1/agents/cagt_1/runtime-keepalive-consent",
            "/v1/agents/cagt_1/agent-card.json",
            "/v1/agents/cagt_1/buyer-access",
            "/v1/agents/cagt_1/bound-account",
            "/v1/agents/cagt_1/public-inquiry",
            "/v1/agents/cagt_1/public-inquiry-consent",
        ):
            self.assertEqual(
                access_log.classify_surface("GET", path),
                access_log.SURFACE_RUNTIME_READ,
                path,
            )
        # 列表/未知子资源不再兜底成 buyer_detail
        for path in (
            "/v1/agents",
            "/v1/agents/cagt_1/listings",
            "/v1/agent-catalog/agents",
            "/v1/agent-catalog/merchants/mkt_1/agents",
            "/v1/hosted/agents/cagt_1/other",
        ):
            self.assertEqual(
                access_log.classify_surface("GET", path),
                access_log.SURFACE_MERCHANT_WRITE,
                path,
            )
        # merchant_write：POST /v1/* + 商家读端点自查
        self.assertEqual(
            access_log.classify_surface("POST", "/v1/agents/register"),
            access_log.SURFACE_MERCHANT_WRITE,
        )
        self.assertEqual(
            access_log.classify_surface("POST", "/v1/listings/publish"),
            access_log.SURFACE_MERCHANT_WRITE,
        )
        self.assertEqual(
            access_log.classify_surface("POST", "/v1/merchants/mkt_1/rotate"),
            access_log.SURFACE_MERCHANT_WRITE,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/merchants/self"),
            access_log.SURFACE_MERCHANT_WRITE,
        )
        # account_portal：/v1/accounts/*、/portal/*（含首页 /portal）
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/accounts/me"),
            access_log.SURFACE_ACCOUNT_PORTAL,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/portal/apply"),
            access_log.SURFACE_ACCOUNT_PORTAL,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/portal"),
            access_log.SURFACE_ACCOUNT_PORTAL,
        )
        # admin：/v1/admin/*、/portal/admin*、/portal/dashboard
        self.assertEqual(
            access_log.classify_surface("GET", "/v1/admin/dashboard"),
            access_log.SURFACE_ADMIN,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/portal/admin"),
            access_log.SURFACE_ADMIN,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/portal/admin/searches"),
            access_log.SURFACE_ADMIN,
        )
        self.assertEqual(
            access_log.classify_surface("GET", "/portal/dashboard"),
            access_log.SURFACE_ADMIN,
        )

    def test_detail_path_sql_matches_only_single_resource_details(self) -> None:
        import sqlite3

        conn = sqlite3.connect(":memory:")
        conn.execute("create table t(path text)")
        conn.executemany(
            "insert into t(path) values (?)",
            [
                ("/v1/agents/cagt_1",),
                ("/v1/listings/lst_1",),
                ("/v1/agent-catalog/agents/cagt_1",),
                ("/v1/hosted/agents/cagt_1/agent-card.json",),
                ("/v1/hosted/agents/cagt_1/ucp",),
                ("/v1/agents/cagt_1/runtime-binding",),
                ("/v1/agents/cagt_1/agent-card.json",),
                ("/v1/agents",),
                ("/v1/merchant-publications/pub_1",),
            ],
        )
        matched = {
            row[0]
            for row in conn.execute(
                "select path from t where " + access_log.detail_path_sql()
            )
        }
        self.assertEqual(
            matched,
            {
                "/v1/agents/cagt_1",
                "/v1/listings/lst_1",
                "/v1/agent-catalog/agents/cagt_1",
                "/v1/hosted/agents/cagt_1/agent-card.json",
                "/v1/hosted/agents/cagt_1/ucp",
            },
        )

    def test_derive_actor(self) -> None:
        self.assertEqual(
            access_log.derive_actor(access_log.SURFACE_ADMIN, True),
            access_log.ACTOR_ADMIN,
        )
        self.assertEqual(
            access_log.derive_actor(access_log.SURFACE_MERCHANT_WRITE, True),
            access_log.ACTOR_MERCHANT,
        )
        self.assertEqual(
            access_log.derive_actor(access_log.SURFACE_ACCOUNT_PORTAL, True),
            access_log.ACTOR_MERCHANT,
        )
        self.assertEqual(
            access_log.derive_actor(access_log.SURFACE_BUYER_SEARCH, True),
            access_log.ACTOR_BUYER,
        )
        self.assertEqual(
            access_log.derive_actor(access_log.SURFACE_BUYER_DETAIL, True),
            access_log.ACTOR_BUYER,
        )
        for surface in access_log.ALL_SURFACES:
            self.assertEqual(
                access_log.derive_actor(surface, False),
                access_log.ACTOR_ANONYMOUS,
            )

    def test_actor_key_is_sha256_truncated(self) -> None:
        headers = {"authorization": "Bearer tok-123"}
        expected = hashlib.sha256(b"tok-123").hexdigest()[:12]
        self.assertEqual(access_log._actor_key(headers), expected)
        self.assertEqual(access_log._actor_key({}), "")
        self.assertEqual(
            access_log._actor_key({"x-buyer-id": "buyer-1"}),
            hashlib.sha256(b"buyer-1").hexdigest()[:12],
        )

    def test_ip_prefix_truncation(self) -> None:
        self.assertEqual(access_log._ip_prefix("203.0.113.42"), "203.0.113.0")
        self.assertEqual(access_log._ip_prefix("8.8.8.8"), "8.8.8.0")
        # IPv6 截前 4 段（exploded 形式，段宽 4）
        self.assertEqual(
            access_log._ip_prefix("2001:db8:85a3:8d3:1319:8a2e:370:7348"),
            "2001:0db8:85a3:08d3",
        )
        # IPv4-mapped IPv6 先转回 IPv4 再截 /24
        self.assertEqual(access_log._ip_prefix("::ffff:192.168.1.1"), "192.168.1.0")
        # 非 IP → 空串（不记录不可信前缀）
        self.assertEqual(access_log._ip_prefix("not-an-ip"), "")
        self.assertEqual(access_log._ip_prefix(""), "")

    def test_query_summary_scrubs_credentials(self) -> None:
        summary = access_log.build_query_summary(
            access_log.SURFACE_BUYER_SEARCH,
            {
                "q": "tea",
                "category": "drink",
                "limit": "20",
                "owner_token": "sekrit",
                "key": "abc",
                "password": "pw",
                "code": "1234",
                "api_key": "k-1",
            },
        )
        data = json.loads(summary)
        self.assertEqual(data["q"], "tea")
        self.assertEqual(data["filters"]["category"], "drink")
        self.assertEqual(data["filters"]["limit"], "20")
        for cred in ("owner_token", "key", "password", "code", "api_key"):
            self.assertNotIn(cred, data["filters"])
            self.assertNotIn("sekrit", summary)
            self.assertNotIn("abc", summary)
        # 非搜索面 → 空串
        self.assertEqual(access_log.build_query_summary(access_log.SURFACE_ADMIN, {"q": "x"}), "")

    def test_query_summary_bounded_valid_json(self) -> None:
        """超长 q / 筛选值 → 落库仍是合法 JSON 且 ≤500 字符（P2-06 教训）。"""
        summary = access_log.build_query_summary(
            access_log.SURFACE_BUYER_SEARCH,
            {"q": "长" * 4000, "category": "x" * 4000, "region": "sh"},
        )
        self.assertLessEqual(len(summary), 500)
        data = json.loads(summary)  # 合法 JSON
        self.assertIn("q", data)

    def test_target_id_extraction(self) -> None:
        self.assertEqual(access_log.extract_target_id("/v1/agents/cagt_1"), "cagt_1")
        self.assertEqual(access_log.extract_target_id("/v1/agents/cagt_1/refresh"), "cagt_1")
        self.assertEqual(access_log.extract_target_id("/v1/agents/search"), "")
        self.assertEqual(access_log.extract_target_id("/v1/agents/register"), "")
        self.assertEqual(access_log.extract_target_id("/v1/listings/lst_1"), "lst_1")
        self.assertEqual(access_log.extract_target_id("/v1/listings/search"), "")
        self.assertEqual(access_log.extract_target_id("/v1/listings/publish"), "")
        self.assertEqual(access_log.extract_target_id("/v1/merchants/mkt_1/rotate"), "mkt_1")
        self.assertEqual(access_log.extract_target_id("/v1/merchants/self"), "")
        self.assertEqual(access_log.extract_target_id("/v1/hosted/agents/cagt_1/ucp"), "cagt_1")
        self.assertEqual(access_log.extract_target_id("/v1/admin/merchants/mkt_1/report"), "mkt_1")
        self.assertEqual(access_log.extract_target_id("/health"), "")


# ── 服务层：record / list / prune ───────────────────────────────────────────


class AccessLogServiceTest(unittest.TestCase):
    def test_record_and_list_roundtrip(self) -> None:
        db = _make_db()
        conn = open_connection(db)
        access_log.record_access(
            conn,
            method="GET",
            path="/v1/agents/search?q=tea",
            surface=access_log.SURFACE_BUYER_SEARCH,
            actor_kind=access_log.ACTOR_BUYER,
            actor_key="abc123def456",
            ip_prefix="203.0.113.0",
            user_agent="agent/1.0",
            query_summary='{"q": "tea"}',
            status=200,
            result_count=3,
            latency_ms=12,
        )
        conn.commit()
        rows = access_log.list_access_log(conn, days=7, limit=10)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["surface"], access_log.SURFACE_BUYER_SEARCH)
        self.assertEqual(row["actor_kind"], access_log.ACTOR_BUYER)
        self.assertEqual(row["actor_key"], "abc123def456")
        self.assertEqual(row["ip_prefix"], "203.0.113.0")
        self.assertEqual(row["query_summary"], '{"q": "tea"}')
        self.assertEqual(row["status"], 200)
        self.assertEqual(row["result_count"], 3)
        self.assertEqual(row["latency_ms"], 12)
        self.assertEqual(row["target_id"], "")
        conn.close()

    def test_prune_removes_expired_rows(self) -> None:
        db = _make_db()
        conn = open_connection(db)
        old = (datetime.now(UTC) - timedelta(days=100)).replace(microsecond=0).isoformat()
        now = datetime.now(UTC).replace(microsecond=0).isoformat()
        for occurred_at, path in ((old, "/old"), (now, "/new")):
            conn.execute(
                "insert into access_log"
                " (occurred_at, method, path, surface, actor_kind, actor_key, ip_prefix,"
                "  user_agent, query_summary, target_id)"
                " values (?, 'GET', ?, 'buyer_search', 'anonymous', '', '', '', '', '')",
                (occurred_at, path),
            )
        conn.commit()
        access_log.prune_access_log(conn, retention=90)
        conn.commit()
        paths = [r["path"] for r in conn.execute("select path from access_log").fetchall()]
        self.assertEqual(paths, ["/new"])
        conn.close()

    def test_retention_days_env(self) -> None:
        with mock.patch.dict(
            os.environ, {"KIWI_CATALOG_ACCESS_LOG_RETENTION_DAYS": "30"}, clear=False
        ):
            self.assertEqual(access_log.retention_days(), 30)
        with mock.patch.dict(
            os.environ, {"KIWI_CATALOG_ACCESS_LOG_RETENTION_DAYS": ""}, clear=False
        ):
            self.assertEqual(access_log.retention_days(), 90)  # 空串 → 默认
        with mock.patch.dict(
            os.environ, {"KIWI_CATALOG_ACCESS_LOG_RETENTION_DAYS": "abc"}, clear=False
        ):
            self.assertEqual(access_log.retention_days(), 90)  # 非数字 → 默认

    def test_record_access_never_raises_with_broken_conn(self) -> None:
        """记录失败绝不抛错（注入坏连接）：写入与清理都静默。"""
        db = _make_db()
        conn = open_connection(db)
        conn.close()  # 关闭后 execute 抛 ProgrammingError
        access_log.record_access(
            conn,
            method="GET",
            path="/v1/agents/search",
            surface=access_log.SURFACE_BUYER_SEARCH,
            actor_kind=access_log.ACTOR_ANONYMOUS,
        )
        access_log.prune_access_log(conn)
        access_log.record_http_access(
            db,
            method="GET",
            path="/v1/agents/search",
            query={"q": "tea"},
            headers={},
            client_ip="203.0.113.42",
            status=200,
            latency_ms=1,
        )

    def test_health_not_logged_by_record_http_access(self) -> None:
        db = _make_db()
        access_log.record_http_access(
            db,
            method="GET",
            path="/health",
            query={},
            headers={},
            client_ip="203.0.113.42",
            status=200,
            latency_ms=1,
        )
        conn = open_connection(db)
        count = conn.execute("select count(*) as n from access_log").fetchone()["n"]
        conn.close()
        self.assertEqual(count, 0)

    def test_record_http_access_derives_fields(self) -> None:
        """record_http_access 中间件入口：从原始请求/响应字段派生存取。"""
        db = _make_db()
        access_log.record_http_access(
            db,
            method="GET",
            path="/v1/agents/search?q=tea&owner_token=sekrit",
            query={"q": "tea", "owner_token": "sekrit", "category": "drink"},
            headers={"authorization": "Bearer tok-123", "user-agent": "test-agent"},
            client_ip="203.0.113.42",
            status=200,
            latency_ms=5,
            result_count=2,
        )
        conn = open_connection(db)
        row = conn.execute(
            "select * from access_log order by id desc limit 1"
        ).fetchone()
        conn.close()
        self.assertEqual(row["surface"], access_log.SURFACE_BUYER_SEARCH)
        self.assertEqual(row["actor_kind"], access_log.ACTOR_BUYER)
        self.assertEqual(
            row["actor_key"], hashlib.sha256(b"tok-123").hexdigest()[:12]
        )
        self.assertEqual(row["ip_prefix"], "203.0.113.0")
        self.assertEqual(row["target_id"], "")
        summary = json.loads(row["query_summary"])
        self.assertEqual(summary["q"], "tea")
        self.assertNotIn("owner_token", summary["filters"])
        self.assertNotIn("sekrit", json.dumps(dict(row)))
        self.assertEqual(row["result_count"], 2)

    def test_record_http_access_records_buyer_source(self) -> None:
        """渠道来源：显式头优先，其次 X-Buyer-Id 前缀；只落归一化标签。"""
        db = _make_db()
        access_log.record_http_access(
            db,
            method="GET",
            path="/v1/agents/search?q=tea",
            query={"q": "tea"},
            headers={"x-buyer-id": "workbuddy:abc", "user-agent": "test-agent"},
            client_ip="203.0.113.42",
            status=200,
            latency_ms=5,
            result_count=1,
        )
        conn = open_connection(db)
        row = conn.execute("select * from access_log order by id desc limit 1").fetchone()
        conn.close()
        self.assertEqual(row["buyer_source"], "workbuddy")

    def test_buyer_source_derivation_order(self) -> None:
        from kiwi_catalog.services import buyer_origin

        self.assertEqual(
            buyer_origin.derive_buyer_source(
                {"x-buyer-source": "OpenClaw/1.2", "x-buyer-id": "workbuddy:abc"}
            ),
            "openclaw",
        )
        self.assertEqual(
            buyer_origin.derive_buyer_source({"x-buyer-id": "workbuddy:abc"}),
            "workbuddy",
        )
        self.assertEqual(
            buyer_origin.derive_buyer_source({"x-buyer-id": "buyer-agent:workbuddy"}),
            "workbuddy",
        )
        self.assertEqual(
            buyer_origin.derive_buyer_source(
                {"referer": "https://kiwi.harrylabsj.com/buyers"}
            ),
            "web",
        )
        self.assertEqual(
            buyer_origin.derive_buyer_source({"user-agent": "WorkBuddy/5.9.3"}),
            "workbuddy",
        )
        self.assertEqual(buyer_origin.derive_buyer_source({}), "unknown")


# ── 中间件：fallback 栈（MarketplaceASGIApp 直挂）───────────────────────────


class AccessLogMiddlewareFallbackTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "catalog.sqlite")
        from kiwi_catalog.api.fallback_asgi import MarketplaceASGIApp
        from kiwi_catalog.api.route_table import _ROUTE_TABLE, resolve_route

        self.app = MarketplaceASGIApp(
            self.db_path,
            route_provider=lambda: list(_ROUTE_TABLE),
            route_resolver=lambda method, path: resolve_route(method, path),
        )
        env_patch = mock.patch.dict(
            os.environ,
            {"KIWI_CATALOG_ADMIN_TOKEN": ADMIN_TOKEN, "KIWI_CATALOG_OWNER_TOKEN_SECRET": OWNER_SECRET},
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.addCleanup(self.tmp.cleanup)

    def _rows(self, surface: str = "") -> list[dict]:
        conn = open_connection(self.db_path)
        try:
            return access_log.list_access_log(conn, surface=surface, days=7, limit=100)
        finally:
            conn.close()

    def test_health_not_logged(self) -> None:
        status, _ = _call_http(self.app, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(self._rows(), [])

    def test_anonymous_search_logged_with_result_count(self) -> None:
        _call_http(self.app, "GET", "/v1/agents/search?q=tea")
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["surface"], access_log.SURFACE_BUYER_SEARCH)
        self.assertEqual(row["actor_kind"], access_log.ACTOR_ANONYMOUS)
        self.assertEqual(row["actor_key"], "")
        self.assertEqual(row["status"], 200)
        self.assertEqual(row["result_count"], 0)  # 空库
        summary = json.loads(row["query_summary"])
        self.assertEqual(summary["q"], "tea")

    def test_search_entry_attribution(self) -> None:
        _check_entry_attribution(
            self, self.db_path, lambda path, headers: _call_http(self.app, "GET", path, headers=headers)[0]
        )

    def test_buyer_search_with_identity(self) -> None:
        _call_http(
            self.app, "GET", "/v1/agents/search",
            headers={"X-Buyer-Id": "buyer-abc"},
        )
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["actor_kind"], access_log.ACTOR_BUYER)
        self.assertEqual(row["actor_key"], hashlib.sha256(b"buyer-abc").hexdigest()[:12])
        self.assertNotIn("buyer-abc", json.dumps(row))  # 原始身份不落库

    def test_merchant_write_with_bearer_is_merchant(self) -> None:
        status, _ = _call_http(
            self.app,
            "POST",
            "/v1/listings/publish",
            body=b"{}",
            headers={"Authorization": "Bearer mkt-tok-1"},
        )
        # 商家写端点：空 body 先触发 400 校验（校验先于鉴权）；访问日志仍记录
        # 中间件按路径+方法分类（actor=merchant），与最终状态码无关
        self.assertEqual(status, 400)
        rows = self._rows(surface=access_log.SURFACE_MERCHANT_WRITE)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor_kind"], access_log.ACTOR_MERCHANT)
        self.assertEqual(rows[0]["actor_key"], hashlib.sha256(b"mkt-tok-1").hexdigest()[:12])

    def test_query_summary_scrubs_credentials_on_wire(self) -> None:
        _call_http(
            self.app,
            "GET",
            "/v1/agents/search?q=tea&category=drink&owner_token=sekrit&code=1234",
        )
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        summary = json.loads(rows[0]["query_summary"])
        self.assertEqual(summary["q"], "tea")
        self.assertEqual(summary["filters"]["category"], "drink")
        self.assertNotIn("owner_token", summary["filters"])
        self.assertNotIn("code", summary["filters"])
        raw = json.dumps(rows[0])
        self.assertNotIn("sekrit", raw)
        self.assertNotIn("1234", raw)

    def test_ip_prefix_truncated_on_wire(self) -> None:
        _call_http(self.app, "GET", "/v1/agents/search", client=("203.0.113.42", 12345))
        rows = self._rows()
        self.assertEqual(rows[0]["ip_prefix"], "203.0.113.0")
        self.assertNotIn("203.0.113.42", json.dumps(rows[0]))  # 不存完整 IP

    def test_record_failure_does_not_break_request(self) -> None:
        """访问日志 DB 打不开（模拟坏连接）→ 请求仍 200（record_http_access 全兜底）。"""
        from kiwi_catalog.services import access_log as access_log_module

        with mock.patch.object(
            access_log_module, "db_session", side_effect=RuntimeError("db down")
        ):
            status, payload = _call_http(self.app, "GET", "/v1/agents/search")
        self.assertEqual(status, 200, payload)


# ── 中间件：FastAPI 栈（TestClient）────────────────────────────────────────


@unittest.skipUnless(_has_fastapi(), "fastapi not installed")
class AccessLogMiddlewareFastApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_file = Path(self.tmp.name) / "catalog.sqlite"
        env_patch = mock.patch.dict(
            os.environ,
            {"KIWI_CATALOG_ADMIN_TOKEN": ADMIN_TOKEN, "KIWI_CATALOG_OWNER_TOKEN_SECRET": OWNER_SECRET},
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self.addCleanup(self.tmp.cleanup)
        self.app = create_catalog_app(self.db_file)

    def _rows(self, surface: str = "") -> list[dict]:
        conn = open_connection(self.db_file)
        try:
            return access_log.list_access_log(conn, surface=surface, days=7, limit=100)
        finally:
            conn.close()

    def test_search_request_logged(self) -> None:
        from fastapi.testclient import TestClient

        with TestClient(self.app) as client:
            resp = client.get("/v1/agents/search", params={"q": "tea"})
            self.assertEqual(resp.status_code, 200, resp.text)
        rows = self._rows(surface=access_log.SURFACE_BUYER_SEARCH)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor_kind"], access_log.ACTOR_ANONYMOUS)
        self.assertEqual(json.loads(rows[0]["query_summary"])["q"], "tea")

    def test_search_entry_attribution(self) -> None:
        from fastapi.testclient import TestClient

        with TestClient(self.app) as client:
            _check_entry_attribution(
                self, self.db_file, lambda path, headers: client.get(path, headers=headers).status_code
            )

    def test_search_result_count_extracted(self) -> None:
        """FastAPI 中间件从响应体提取 result_count（len(results)）。"""
        from fastapi.testclient import TestClient

        with TestClient(self.app) as client:
            resp = client.post(
                "/v1/agent-catalog/agents/register",
                json={"domain": "merchant.example", "idempotency_key": "r1"},
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            resp = client.get("/v1/agents/search")
            self.assertEqual(resp.status_code, 200, resp.text)
        rows = self._rows(surface=access_log.SURFACE_BUYER_SEARCH)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["result_count"], 1)

    def test_health_not_logged(self) -> None:
        from fastapi.testclient import TestClient

        with TestClient(self.app) as client:
            resp = client.get("/health")
            self.assertEqual(resp.status_code, 200, resp.text)
        conn = open_connection(self.db_file)
        try:
            count = conn.execute("select count(*) as n from access_log").fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual(count, 0)

    def test_record_failure_does_not_break_request(self) -> None:
        """访问日志 DB 打不开（模拟坏连接）→ 请求仍 200（record_http_access 全兜底）。"""
        from fastapi.testclient import TestClient

        from kiwi_catalog.services import access_log as access_log_module

        with mock.patch.object(
            access_log_module, "db_session", side_effect=RuntimeError("db down")
        ):
            with TestClient(self.app) as client:
                resp = client.get("/v1/agents/search")
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_xff_honored_from_trusted_proxy(self) -> None:
        """FastAPI 栈与 fallback 同一 IP 语义：可信代理后取最右客户端地址。

        生产在 Caddy 同机反代后,直连对端恒为 127.0.0.1——不解析 XFF 会让
        ip_prefix 全部退化为 127.0.0.0(验收发现)。取最右合法地址，客户端
        伪造左侧条目无法轮换限流桶（审查 P2）。
        """
        from fastapi.testclient import TestClient

        with TestClient(self.app, client=("127.0.0.1", 50000)) as client:
            resp = client.get(
                "/v1/agents/search", headers={"x-forwarded-for": "198.51.100.9, 203.0.113.7"}
            )
            self.assertEqual(resp.status_code, 200, resp.text)
        rows = self._rows(surface=access_log.SURFACE_BUYER_SEARCH)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip_prefix"], "203.0.113.0")

    def test_failure_paths_logged_too(self) -> None:
        """FastAPI 中间件 early-return 分支(413/400)也落访问日志(与 fallback 对称)。

        审查发现:此前 413/400 直接 return JSONResponse 不记录,双栈不对称;
        统一到 finally 后失败路径也必须记录(验收守则:全覆盖、无旁路)。
        """
        from fastapi.testclient import TestClient

        with TestClient(self.app) as client:
            # 413: content-length 声明超限
            resp = client.post(
                "/v1/agents/register",
                content=b"x" * 2000000,
                headers={"content-type": "application/json"},
            )
            self.assertEqual(resp.status_code, 413, resp.text)
            # 400: 非法 JSON body
            resp = client.post(
                "/v1/agents/register",
                content=b"not-json",
                headers={"content-type": "application/json"},
            )
            self.assertEqual(resp.status_code, 400, resp.text)
            # 404: 未知路径
            resp = client.get("/v1/no-such-path")
            self.assertEqual(resp.status_code, 404, resp.text)
        # /v1/no-such-path 落在 merchant_write 面(classify_surface 兜底),
        # 404 未知 /v1/* 路径与 fallback 一样也记录(status=404)
        rows = self._rows(surface=access_log.SURFACE_MERCHANT_WRITE)
        statuses = sorted(r["status"] for r in rows)
        self.assertEqual(statuses, [400, 404, 413], rows)
        for row in rows:
            self.assertEqual(row["actor_key"], "", "失败路径同样不存身份原文")


# ── admin 端点 GET /v1/admin/access-log ────────────────────────────────────




if __name__ == "__main__":
    unittest.main()
