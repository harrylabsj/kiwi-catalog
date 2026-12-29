# Copyright 2026 harrylabsj
# Licensed under the Apache License, Version 2.0
"""商家连接器服务状态只读投影测试。"""

from __future__ import annotations
import asyncio
import hashlib
import json
import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from unittest import mock
from kiwi_catalog.api.app import create_catalog_app
from kiwi_catalog.db.session import db_session
from kiwi_catalog.services import connector_identity
from kiwi_catalog.services.listing_entitlements import ensure_default_entitlement


def _call(app, authorization=""):
    headers = [(b"content-type", b"application/json")]
    if authorization:
        headers.append((b"authorization", authorization.encode()))
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/v1/accounts/me/service-status",
        "headers": headers,
        "query_string": b"",
        "http_version": "1.1",
        "scheme": "http",
    }
    out = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        out.append(msg)

    asyncio.run(app(scope, receive, send))
    start = next(x for x in out if x["type"] == "http.response.start")
    body = b"".join(x.get("body", b"") for x in out if x["type"] == "http.response.body")
    return start["status"], json.loads(body) if body else {}


class ServiceStatusApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "catalog.sqlite")
        p = mock.patch.dict(
            os.environ,
            {
                "KIWI_CATALOG_EMAIL_VERIFICATION_MODE": "console",
                "KIWI_CATALOG_PUBLIC_BASE_URL": "https://catalog.example",
            },
            clear=False,
        )
        p.start()
        self.addCleanup(p.stop)
        self.app = create_catalog_app(self.db_path)
        self.tokens = {
            "mkt_a": self._token("a@example.test", "A 商家", "mkt_a"),
            "mkt_b": self._token("b@example.test", "B 商家", "mkt_b"),
        }

    def _token(self, email, name, merchant_id):
        from tests.test_connector_identity import _register_and_login

        _register_and_login(self.app, email, name)
        with db_session(self.db_path) as conn:
            conn.execute("update merchant_accounts set merchant_id=? where email=?", (merchant_id, email))
            ensure_default_entitlement(conn, merchant_id)
            acct = conn.execute("select account_id from merchant_accounts where email=?", (email,)).fetchone()
            issued = connector_identity.issue_merchant_token(
                conn,
                account_id=int(acct["account_id"]),
                merchant_id=merchant_id,
                scope="catalog:read",
                now=datetime.now(UTC).replace(microsecond=0).isoformat(),
            )
            conn.commit()
        return issued["access_token"]

    def test_launch_is_explicit_account_scoped_and_idempotent(self):
        from tests.test_connector_identity import _call_http

        endpoint = "/v1/accounts/me/launch"
        auth = "Bearer " + self.tokens["mkt_a"]
        self.assertEqual(_call_http(self.app, "POST", endpoint, b"{}", authorization=auth)[0], 403)
        self.assertEqual(_call(self.app, auth)[1]["account"]["merchant_name"], "A 商家")
        self.assertIsNone(_call(self.app, auth)[1]["first_product"]["started_at"])
        self.assertEqual(_call(self.app, auth)[1]["catalog_store_state"], "no_catalog_record")
        with db_session(self.db_path) as conn:
            account = conn.execute("select account_id from merchant_accounts where merchant_id='mkt_a'").fetchone()
            token = connector_identity.issue_merchant_token(
                conn, account_id=account[0], merchant_id="mkt_a", scope="catalog:read catalog:write",
                now=datetime.now(UTC).replace(microsecond=0).isoformat(),
            )
        write = "Bearer " + token["access_token"]
        for expected in [True, False]:
            result = _call_http(self.app, "POST", endpoint, b'{"capability":"unavailable"}', authorization=write)
            self.assertEqual(result[0], 200, result)
            self.assertEqual(result[1]["first"], expected)
        self.assertIsNotNone(_call(self.app, auth)[1]["first_product"]["started_at"])
        self.assertEqual(_call(self.app, auth)[1]["catalog_store_state"], "intent_only")
        self.assertIsNone(_call(self.app, "Bearer " + self.tokens["mkt_b"])[1]["first_product"]["started_at"])
        self.assertGreaterEqual(_call_http(self.app, "POST", endpoint, b'{"merchant_id":"mkt_b"}',
                                          authorization=write)[0], 400)

    def test_authentication_and_unverified_email(self):
        self.assertEqual(_call(self.app)[0], 403)
        with db_session(self.db_path) as conn:
            conn.execute("update merchant_accounts set email_verified=0 where merchant_id='mkt_a'")
            conn.commit()
        status, data = _call(self.app, "Bearer " + self.tokens["mkt_a"])
        self.assertEqual(status, 200)
        self.assertFalse(data["account"]["email_verified"])
        self.assertEqual(data["catalog_store_state"], "unverified")
        self.assertEqual(data["onboarding"]["status"], "not_started")

    def test_waiting_confirmation_does_not_leak_pairing_or_grant_secrets(self):
        now = datetime.now(UTC)
        with db_session(self.db_path) as conn:
            conn.execute(
                "insert into enrollments(enrollment_id,device_code_hash,user_code,status,key_id,key_thumbprint,"
                "key_jwk_json,runtime_origin,a2a_endpoint,public_preview_json,merchant_id,created_at,expires_at) "
                "values(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "enr_a",
                    hashlib.sha256(b"secret").hexdigest(),
                    "PRIVATE-CODE",
                    "ready_for_authorization",
                    "key",
                    "thumb",
                    "{}",
                    "https://runtime.example",
                    "https://runtime.example/a2a",
                    "{}",
                    "mkt_a",
                    now.isoformat(),
                    (now + timedelta(minutes=10)).isoformat(),
                ),
            )
            conn.commit()
        status, data = _call(self.app, "Bearer " + self.tokens["mkt_a"])
        self.assertEqual(status, 200)
        self.assertEqual(data["catalog_store_state"], "pending")
        self.assertEqual(data["onboarding"]["status"], "awaiting_merchant_confirmation")
        self.assertEqual(data["onboarding"]["authorization_url"], "https://catalog.example/portal/connect/enr_a")
        rendered = json.dumps(data)
        for secret in ("PRIVATE-CODE", "user_code", "device_code", "grant"):
            self.assertNotIn(secret, rendered)

    def seed_published_shops(self):
        now = datetime.now(UTC).replace(microsecond=0).isoformat()
        with db_session(self.db_path) as conn:
            for merchant, last_seen in (("mkt_a", now), ("mkt_b", "2020-01-01T00:00:00+00:00")):
                agent = f"cagt_{merchant}"
                conn.execute(
                    "insert into catalog_agents(catalog_agent_id,merchant_id,display_name,source_type,"
                    "verification_status,verification_level,freshness_state,administrative_state,first_seen_at,last_seen_at,"
                    "created_at,updated_at) values(?,?,?,'hosted','commerce_verified','commerce_verified','fresh','active',?,?,?,?)",
                    (agent, merchant, "服务", now, last_seen, now, now),
                )
                conn.execute(
                    "insert into runtime_bindings(binding_id,catalog_agent_id,merchant_id,runtime_origin,"
                    "a2a_endpoint,key_id,key_thumbprint,key_jwk_json,binding_version,service_epoch,status,created_at,updated_at) "
                    "values(?,?,?,?,?,?,?,?,?,1,'active',?,?)",
                    (
                        f"b_{merchant}",
                        agent,
                        merchant,
                        "https://runtime.example",
                        "https://runtime.example/a2a",
                        "key",
                        "thumb",
                        "{}",
                        1,
                        now,
                        now,
                    ),
                )
                conn.execute("insert into card_publications values(?,?,?, ?,?)", (agent, 1, "ACTIVE", "etag", now))
                conn.execute(
                    "insert into enrollments(enrollment_id,device_code_hash,user_code,status,key_id,key_thumbprint,"
                    "key_jwk_json,runtime_origin,a2a_endpoint,public_preview_json,merchant_id,catalog_agent_id,created_at,expires_at) "
                    "values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        f"e_{merchant}",
                        "hash",
                        f"SECRET-{merchant}",
                        "published",
                        "key",
                        "thumb",
                        "{}",
                        "https://runtime.example",
                        "https://runtime.example/a2a",
                        "{}",
                        merchant,
                        agent,
                        now,
                        now,
                    ),
                )
                conn.execute("update enrollments set binding_id=? where enrollment_id=?",
                             (f"b_{merchant}", f"e_{merchant}"))
                conn.execute(
                    "insert into commerce_listings(listing_id,listing_type,owner_agent_id,merchant_id,title,category,"
                    "listing_digest,publication_state,published_at,updated_at,fresh_until,created_at) values(?, 'product', ?, ?, 'x','x',"
                    "'sha256:x','ACTIVE',?,?,?,?)",
                    (f"l_{merchant}", agent, merchant, now, now, now, now),
                )
            conn.commit()

    def test_published_freshness_quota_and_cross_merchant_isolation(self):
        self.seed_published_shops()
        status, a = _call(self.app, "Bearer " + self.tokens["mkt_a"])
        status_b, b = _call(self.app, "Bearer " + self.tokens["mkt_b"])
        self.assertEqual(status, 200)
        self.assertEqual(status_b, 200)
        self.assertTrue(a["card"]["published"])
        self.assertEqual(a["card"]["origin"], "https://runtime.example")
        self.assertEqual(a["onboarding"]["status"], "published")
        self.assertEqual(a["presence"]["state"], "fresh")
        self.assertEqual(a["listings"], {"used": 1, "total": 5, "plan": "lite", "plan_label": "Lite"})
        self.assertEqual(b["presence"]["state"], "stale")
        self.assertNotIn("mkt_b", json.dumps(a))
        self.assertEqual(a["catalog_store_state"], "recoverable")
        self.assertEqual(a["card"]["card_revision"], 1)
        expected = ["kiwi-store/v1", "mkt_a", "cagt_mkt_a", "b_mkt_a", "thumb",
                    "https://runtime.example", "https://runtime.example/a2a", 1]
        self.assertEqual(a["card"]["binding_ref"], "bound_" + hashlib.sha256(
            json.dumps(expected, separators=(",", ":")).encode()).hexdigest())
        self.assertEqual(a["card"]["agent_id"], "cagt_mkt_a")
        self.assertEqual(b["card"]["agent_id"], "cagt_mkt_b")
        def merchant_card():
            return _call(self.app, "Bearer " + self.tokens["mkt_a"])[1]["card"]
        with db_session(self.db_path) as conn:
            conn.execute("update card_publications set publication_state='PAUSED' where catalog_agent_id='cagt_mkt_a'")
            conn.commit()
        self.assertNotIn("agent_id", merchant_card())
        with db_session(self.db_path) as conn:
            conn.execute("update card_publications set publication_state='ACTIVE' where catalog_agent_id='cagt_mkt_a'")
            conn.execute("update merchant_accounts set email_verified=0 where merchant_id='mkt_a'")
            conn.commit()
        self.assertNotIn("agent_id", merchant_card())
        with db_session(self.db_path) as conn:
            conn.execute("update merchant_accounts set email_verified=1 where merchant_id='mkt_a'")
            conn.execute("update runtime_bindings set merchant_id='mkt_a' where merchant_id='mkt_b'")
            conn.commit()
        self.assertNotIn("agent_id", merchant_card())


    def test_revoked_or_incomplete_store_history_is_not_an_empty_account(self):
        self.seed_published_shops()
        def observe():
            status, data = _call(self.app, "Bearer " + self.tokens["mkt_a"])
            self.assertEqual(status, 200)
            self.assertFalse({"agent_id", "binding_ref", "card_revision"}.intersection(data["card"]))
            self.assertEqual(data["card"]["origin"], "")
            return data["catalog_store_state"]
        for query, expected in [
            ("update runtime_bindings set merchant_id='mkt_a' where binding_id='b_mkt_b'", "multiple"),
            ("update runtime_bindings set merchant_id='mkt_b' where binding_id='b_mkt_b'", None),
            ("update runtime_bindings set expires_at='2001-01-01T00:00:00+00:00' where binding_id='b_mkt_a'", "history"),
            ("update runtime_bindings set expires_at='bad-date' where binding_id='b_mkt_a'", "history"),
            ("update runtime_bindings set expires_at='',status='paused' where binding_id='b_mkt_a'", "history"),
            ("update runtime_bindings set status='active',binding_version=2 where binding_id='b_mkt_a'", "history"),
            ("update enrollments set expected_binding_version=2,binding_id='stale' where merchant_id='mkt_a'", "history"),
            ("delete from enrollments where merchant_id='mkt_a'", "history"),
            ("update runtime_bindings set status='revoked' where merchant_id='mkt_a'", "history"),
            ("delete from card_publications where catalog_agent_id='cagt_mkt_a'", "history"),
            ("delete from runtime_bindings where merchant_id='mkt_a'", "history"),
            ("update commerce_listings set publication_state='WITHDRAWN' where merchant_id='mkt_a'", "history"),
            ("delete from commerce_listings where merchant_id='mkt_a'", "no_catalog_record"),
        ]:
            with db_session(self.db_path) as conn:
                conn.execute(query)
            if expected:
                self.assertEqual(observe(), expected, query)


if __name__ == "__main__":
    unittest.main()
