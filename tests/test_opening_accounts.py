# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""WorkBuddy account binding for store openings (cross-repo protocol).

The trusted platform host signs a per-purpose identity proof
(``kiwi.workbuddy-account.v1``); Catalog verifies it against the independent
host key (``KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX``), reserves a
``workbuddy_account_links`` row at request time and turns it into a permanent
two-way binding only when the owner confirms the original opening. The raw
``open_id``, codes and keys never enter the request, database or logs — only
the opaque ``account_scope`` digest does.

Independent fixture: this module deliberately does NOT inherit the existing
test case classes (pytest would re-collect their methods), it rebuilds the
same isolated environment on temporary SQLite databases only.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import time
import unittest
from typing import Any
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from fastapi.testclient import TestClient

from kiwi_catalog.agent_catalog.sqlite_repository import new_catalog_agent_id
from kiwi_catalog.a2a.binding_claims import jwk_thumbprint
from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes, canonical_digest
from kiwi_catalog.api.app import create_catalog_app
from kiwi_catalog.core.errors import ConflictError, ValidationError
from kiwi_catalog.db.migrations import CURRENT_SCHEMA_VERSION, run_migrations
from kiwi_catalog.db.session import db_session, open_connection
from kiwi_catalog.services import opening_accounts
from kiwi_catalog.services.opening_accounts import reserve
from kiwi_catalog.services.opening_installation import PURPOSE as INSTALLATION_V1
from kiwi_catalog.services.opening_installation import PURPOSE_V2, process_pending, record_installation
from tests.test_cloud_binding import _b64url

BASE = "https://catalog.test"
ADMIN_TOKEN = "opening-accounts-admin"
OWNER_SECRET = "opening-accounts-owner-secret"
ARTIFACT = "sha256:" + "d" * 64
RUNTIME_ORIGIN = "https://qa-isolated.app.workbuddy.host"
A2A_ENDPOINT = RUNTIME_ORIGIN + "/a2a"
INTENT_KEYS = {"purpose", "account_id", "merchant_id", "actions", "request_id", "profile", "batch",
               "workbuddy_account_scope"}
# The host-side client id of the unified WorkBuddy application. Catalog never
# learns it: the scope arrives as an opaque digest and is stored as-is.
HOST_CLIENT_ID = "qa.workbuddy.unified-client"


def account_scope(open_id: str) -> str:
    """Host-side scope: ``sha256:`` over JSON.stringify([clientId, open_id])."""
    payload = json.dumps([HOST_CLIENT_ID, open_id], separators=(",", ":"))
    return "sha256:" + hashlib.sha256(payload.encode()).hexdigest()


class OpeningAccountTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_path = os.path.join(self.temp.name, "catalog.sqlite")
        self.owner = "opening-accounts-owner@example.test"
        issuer = Ed25519PrivateKey.generate()
        self.host = Ed25519PrivateKey.generate()
        key_path = Path(self.temp.name) / "issuer.pem"
        key_path.write_bytes(issuer.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        os.chmod(key_path, 0o600)
        self.issuer = issuer
        self._env = mock.patch.dict(os.environ, {
            "KIWI_CATALOG_ADMIN_TOKEN": ADMIN_TOKEN,
            "KIWI_CATALOG_PUBLIC_BASE_URL": BASE,
            "KIWI_CATALOG_PUBLIC_ORIGIN": "https://catalog.example",
            "KIWI_CATALOG_EMAIL_VERIFICATION_MODE": "console",
            "KIWI_CATALOG_OWNER_TOKEN_SECRET": OWNER_SECRET,
            "KIWI_CATALOG_ISSUER_KEY_FILE": str(key_path),
            "KIWI_CATALOG_ISSUER_KID": "opening-accounts-issuer",
            "KIWI_CATALOG_ISSUER_NAME": "catalog.security.test",
            "KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX": issuer.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw).hex(),
            "KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX": self.host.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw).hex(),
            "KIWI_CATALOG_OPENING_ARTIFACT_DIGEST": ARTIFACT,
            "KIWI_CATALOG_OPENING_RECEIPTS": self.temp.name,
        }, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)

        self.app = create_catalog_app(self.db_path)
        self.client = TestClient(self.app, base_url="https://localhost")
        self.register_owner(self.owner)
        with db_session(self.db_path) as conn:
            self.account_id = conn.execute(
                "select account_id from merchant_accounts where merchant_id=?", (self.merchant_id,)
            ).fetchone()[0]

        # The isolated runtime device key of the future store.
        self.device_key = Ed25519PrivateKey.generate()
        self.device_pem = self.device_key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        self.jwk = {"kty": "OKP", "crv": "Ed25519",
                    "x": _b64url(self.device_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))}
        self.thumbprint = jwk_thumbprint(self.jwk)
        self.opening_id = ""

    def register_owner(self, email: str) -> None:
        issued = self.client.post("/v1/accounts/register/code", json={"email": email})
        self.assertEqual(issued.status_code, 200, issued.text)
        ticket = self.client.post("/v1/accounts/register/verify", json={
            "email": email, "code": issued.json()["verification_code"],
        })
        self.assertEqual(ticket.status_code, 200, ticket.text)
        registered = self.client.post("/v1/accounts/register", json={
            "merchant_name": "Security Merchant A", "email": email,
            "password": "strong-password-123", "phone": "+1 555 0200",
            "verification_ticket": ticket.json()["verification_ticket"],
        })
        self.assertEqual(registered.status_code, 200, registered.text)
        me = self.client.get("/v1/accounts/me")
        self.assertEqual(me.status_code, 200, me.text)
        self.merchant_id = me.json()["merchant_id"]

    # ------------------------------------------------------------------ helpers

    def open_request(self, request_id: str = "test-request-00001", **extra: object) -> dict:
        request: dict = {"request_id": request_id,
                         "profile": {"name": "Security Merchant A", "organization": "Test Merchant",
                                     "version": "1.0.0", "description": "public"},
                         "batch": {"digest": "sha256:" + "b" * 64, "rows": 2}}
        request.update(extra)
        return request

    def identity(self, open_id: str = "open-owner-1", *, request_id: str = "test-request-00001",
                 key: Ed25519PrivateKey | None = None, issued_at: int | None = None, ttl: int = 120,
                 scope: str | None = None, drop: tuple[str, ...] = (), **changes: object) -> dict:
        """A host-signed ``{proof, signature}`` envelope; variations via changes/drop."""
        now = int(time.time()) if issued_at is None else issued_at
        proof: dict = {"purpose": opening_accounts.PROOF_PURPOSE, "audience": BASE,
                       "account_scope": account_scope(open_id) if scope is None else scope,
                       "merchant_id": self.merchant_id, "request_id": request_id,
                       "issued_at": now, "expires_at": now + ttl}
        proof.update(changes)
        for field in drop:
            proof.pop(field, None)
        envelope = {"proof": proof, "signature": (key or self.host).sign(canonical_bytes(proof)).hex()}
        for field in drop:
            envelope.pop(field, None)
        return envelope

    def owner_post(self, path: str, body: dict, status: int = 200) -> dict:
        response = self.client.post("/v1/accounts/store-openings" + path,
                                    headers={"origin": BASE}, json=body)
        self.assertEqual(response.status_code, status, response.text[:400])
        return response.json()

    def start_opening(self, *, open_id: str = "open-owner-1", request_id: str = "test-request-00001",
                      confirm: bool = True, no_identity: bool = False, **identity_kwargs: Any) -> dict:
        request = self.open_request(request_id)
        if not no_identity:
            request["workbuddy_identity"] = self.identity(open_id, request_id=request_id, **identity_kwargs)
        view = self.owner_post("", request)
        self.opening_id = view["opening_id"]
        if confirm:
            return self.owner_post("/" + self.opening_id + "/confirm", {"intent_digest": view["intent_digest"]})
        return view

    def withdraw(self, view: dict, status: int = 200) -> dict:
        return self.owner_post("/" + view["opening_id"] + "/cancel", {"intent_digest": view["intent_digest"]},
                               status)

    def link_row(self, opening_id: str) -> sqlite3.Row | None:
        with db_session(self.db_path) as conn:
            return conn.execute("select * from workbuddy_account_links where opening_id=?",
                                (opening_id,)).fetchone()

    def link_count(self) -> int:
        with db_session(self.db_path) as conn:
            return conn.execute("select count(*) from workbuddy_account_links").fetchone()[0]

    def audit_events(self, opening_id: str) -> list[str]:
        with db_session(self.db_path) as conn:
            return [row[0] for row in conn.execute(
                "select event from opening_audit where opening_id=? order by rowid", (opening_id,))]

    def intent_of(self, opening_id: str) -> dict:
        with db_session(self.db_path) as conn:
            return json.loads(conn.execute("select intent_json from opening_intents where opening_id=?",
                                           (opening_id,)).fetchone()[0])

    def add_intent(self, opening_id: str, merchant_id: str, account_id: int, *,
                   scope: str | None = None, canceled: bool = False) -> None:
        intent: dict = {"purpose": "kiwi.opening-intent.v1"}
        if scope is not None:
            intent["workbuddy_account_scope"] = scope
        with db_session(self.db_path) as conn:
            conn.execute(
                "insert into opening_intents(opening_id,merchant_id,account_id,request_id,intent_json,"
                "intent_digest,created_at,canceled_at) values(?,?,?,?,?,?,?,?)",
                (opening_id, merchant_id, account_id, "req-" + opening_id, json.dumps(intent),
                 "sha256:" + "0" * 64, int(time.time()), int(time.time()) if canceled else None))

    def installation(self, view: dict, *, purpose: str = PURPOSE_V2, scope: str | None = None,
                     app_id: str = "my-app", key: Ed25519PrivateKey | None = None,
                     drop: tuple[str, ...] = (), **changes: object) -> tuple[dict, str]:
        receipt: dict = {"purpose": purpose, "audience": BASE, "inventory_scope": "account",
                         "inventory_complete": True, "prior_stores": 0, "control_verified": True,
                         "installed": True, "artifact_digest": ARTIFACT, "running_digest": ARTIFACT,
                         "app_id": app_id, "deployment_id": "isolated-deployment",
                         "merchant_id": self.merchant_id,
                         "opening_ref": canonical_digest(["kiwi.opening-resume.v1", self.merchant_id,
                                                          view["opening_id"], view["intent_digest"]]),
                         "key_thumbprint": self.thumbprint, "card_digest": "sha256:" + "c" * 64,
                         "generation": 1, "service_epoch": 7,
                         "issued_at": int(time.time()), "expires_at": int(time.time()) + 120,
                         "runtime_origin": RUNTIME_ORIGIN}
        if purpose == PURPOSE_V2:
            receipt["account_scope"] = scope or account_scope("open-owner-1")
        receipt.update(changes)
        for field in drop:
            receipt.pop(field, None)
        return receipt, (key or self.host).sign(canonical_bytes(receipt)).hex()

    def deliver(self, view: dict, **kwargs: Any) -> str:
        if "scope" not in kwargs and view.get("workbuddy_account_ref"):
            kwargs["scope"] = view["workbuddy_account_ref"]
        receipt, signature = self.installation(view, **kwargs)
        return record_installation(self.db_path, receipt, signature)

    def expected_card(self, origin: str = RUNTIME_ORIGIN) -> dict:
        return {"name": "Security Merchant A", "description": "public", "version": "1.0.0",
                "provider": {"organization": "Test Merchant"}, "url": origin,
                "supportedInterfaces": [{"url": origin + "/a2a", "protocolBinding": "JSONRPC",
                                         "protocolVersion": "1.0"}],
                "capabilities": {"extendedAgentCard": True,
                                 "extensions": [{"uri": origin + "/a2a/extensions/negotiation/1.0",
                                                 "required": False}]},
                "skills": [], "defaultInputModes": ["text"], "defaultOutputModes": ["text"],
                "securitySchemes": {"kiwi-signature": {"type": "kiwi-http-message-signature",
                                                       "algorithm": "ed25519", "keyid": origin,
                                                       "publicKeyPem": self.device_pem}},
                "security": [{"scheme": "kiwi-signature"}]}

    def insert_device(self, card: dict, *, origin: str = RUNTIME_ORIGIN, app_id: str = "my-app",
                      enrollment_id: str = "enr-qa-bound-device") -> None:
        # The device row carries no merchant: like the real provisioning fixture
        # it correlates to the opening only by runtime origin and key thumbprint.
        revision = canonical_digest({"purpose": "kiwi.workbuddy-opening-profile.v1", "app_id": app_id,
                                     "runtime_origin": origin, "key_thumbprint": self.thumbprint,
                                     "generation": 1, "service_epoch": 7, "card_digest": canonical_digest(card)})
        now = datetime.now(UTC).replace(microsecond=0)
        with db_session(self.db_path) as conn:
            conn.execute(
                "insert into enrollments(enrollment_id,device_code_hash,user_code,status,key_id,key_thumbprint,"
                "key_jwk_json,runtime_origin,a2a_endpoint,generation,service_epoch,public_preview_json,"
                "public_profile_revision,approved_card_digest,merchant_id,catalog_agent_id,grant_hash,scopes_json,"
                "expected_binding_version,binding_id,created_at,expires_at,grant_expires_at) "
                "values(?,?,?,?,?,?,?,?,?,1,7,?,?,?,?,?,?,?,1,?,?,?,?)",
                (enrollment_id, hashlib.sha256(("device-code-" + enrollment_id).encode()).hexdigest(),
                 "QAOPEN01", "ready_for_authorization", origin, self.thumbprint,
                 json.dumps(self.jwk, separators=(",", ":")), origin, origin + "/a2a",
                 json.dumps(card), revision, canonical_digest(card), "", new_catalog_agent_id(),
                 "0" * 64, json.dumps(["runtime:bind", "card:publish", "heartbeat"]),
                 "", now.isoformat(), (now + timedelta(minutes=10)).isoformat(),
                 (now + timedelta(minutes=10)).isoformat()),
            )

    def scan(self) -> dict:
        return process_pending(self.db_path, sign=self.issuer.sign)

    def set_link(self, opening_id: str, field: str, value: object) -> None:
        with db_session(self.db_path) as conn:
            conn.execute(f"update workbuddy_account_links set {field}=? where opening_id=?",
                         (value, opening_id))

    # --------------------------------------------------- scope digest contract

    def test_account_scope_is_transparent_stable_and_never_decorated(self):
        self.assertEqual(opening_accounts.PROOF_PURPOSE, "kiwi.workbuddy-account.v1")
        scope = account_scope("open-owner-1")
        self.assertRegex(scope, r"sha256:[a-f0-9]{64}")
        # Same account, same digest; different accounts never collide. No
        # session or device material can change the digest.
        self.assertEqual(account_scope("open-owner-1"), scope)
        self.assertNotEqual(account_scope("open-owner-2"), scope)
        # Catalog stores the host digest verbatim — intent, link row and the
        # owner view all carry the same opaque value with nothing added.
        view = self.start_opening(confirm=False)
        self.assertEqual(view["workbuddy_account_ref"], scope)
        self.assertEqual(self.intent_of(view["opening_id"])["workbuddy_account_scope"], scope)
        row = self.link_row(view["opening_id"])
        assert row is not None
        self.assertEqual(row["account_scope"], scope)

    # ------------------------------------------------------- binding lifecycle

    def test_reservation_binds_only_after_owner_confirmation(self):
        scope = account_scope("open-owner-1")
        view = self.start_opening(confirm=False)
        self.assertEqual(view["workbuddy_account_ref"], scope)
        row = self.link_row(view["opening_id"])
        assert row is not None
        self.assertIsNone(row["confirmed_at"])
        self.assertIsNone(row["app_id"])
        self.assertEqual(row["account_scope"], scope)
        self.assertEqual(int(row["account_id"]), self.account_id)
        self.assertEqual(row["merchant_id"], self.merchant_id)
        self.assertEqual(row["opening_id"], view["opening_id"])
        self.assertEqual(self.audit_events(view["opening_id"]),
                         ["workbuddy_account_reserved", "created"])
        # The raw open_id never enters the request record, the intent or the logs.
        with db_session(self.db_path) as conn:
            stored = conn.execute("select intent_json from opening_intents where opening_id=?",
                                  (view["opening_id"],)).fetchone()[0]
            stored += json.dumps([tuple(row) for row in conn.execute(
                "select * from opening_audit where opening_id=?", (view["opening_id"],))])
        self.assertNotIn("open-owner-1", stored)
        confirmed = self.owner_post("/" + view["opening_id"] + "/confirm",
                                    {"intent_digest": view["intent_digest"]})
        self.assertEqual(confirmed["workbuddy_account_ref"], scope)
        row = self.link_row(view["opening_id"])
        assert row is not None
        self.assertIsNotNone(row["confirmed_at"])
        self.assertEqual(self.audit_events(view["opening_id"]),
                         ["workbuddy_account_reserved", "created", "workbuddy_account_confirmed", "confirmed"])

    def test_re_read_shows_the_ref_only_for_new_mode_openings(self):
        old = self.start_opening(confirm=False, no_identity=True)
        self.assertNotIn("workbuddy_account_ref", old)
        self.assertNotIn("workbuddy_account_ref", self.owner_post("", self.open_request()))
        path = "/v1/accounts/store-openings/" + old["opening_id"]
        self.assertNotIn("workbuddy_account_ref", self.client.get(path).json())
        self.assertNotIn("workbuddy_account_ref", self.client.get("/v1/accounts/store-openings/current").json())
        self.withdraw(old)
        new = self.start_opening(request_id="test-request-00002")
        scope = account_scope("open-owner-1")
        self.assertEqual(new["workbuddy_account_ref"], scope)
        replay = self.owner_post("", self.open_request("test-request-00002",
                          workbuddy_identity=self.identity(request_id="test-request-00002")))
        self.assertEqual(replay["workbuddy_account_ref"], scope)
        path = "/v1/accounts/store-openings/" + new["opening_id"]
        self.assertEqual(self.client.get(path).json()["workbuddy_account_ref"], scope)
        self.assertEqual(self.client.get("/v1/accounts/store-openings/current").json()["workbuddy_account_ref"],
                         scope)
        self.assertRegex(new["workbuddy_account_ref"], r"sha256:[a-f0-9]{64}")
        # The private proof envelope is never echoed back.
        self.assertNotIn("workbuddy_identity", json.dumps(new))
        self.assertNotIn("signature", json.dumps(new))

    def test_stable_intent_excludes_signature_and_timestamps(self):
        now = int(time.time())
        first = self.start_opening(confirm=False, issued_at=now)
        intent = self.intent_of(first["opening_id"])
        self.assertEqual(set(intent), INTENT_KEYS)
        self.assertEqual(intent["workbuddy_account_scope"], account_scope("open-owner-1"))
        digest = first["intent_digest"]
        # A freshly signed proof with new timestamps but the same scope is the
        # same application: idempotent retry, same opening, same stable intent.
        retry = self.owner_post("", self.open_request(
            workbuddy_identity=self.identity(issued_at=now - 5)))
        self.assertEqual(retry["opening_id"], first["opening_id"])
        self.assertEqual(retry["intent_digest"], digest)
        # A different account scope on the same request id is different content.
        self.owner_post("", self.open_request(workbuddy_identity=self.identity("open-someone-else")), 409)
        self.assertEqual(self.link_count(), 1)
        with db_session(self.db_path) as conn:
            reserved = conn.execute(
                "select count(*) from opening_audit where event='workbuddy_account_reserved'").fetchone()[0]
        self.assertEqual(reserved, 1)

    def test_unconfirmed_withdrawal_releases_and_allows_reopening(self):
        view = self.start_opening(confirm=False)
        self.assertEqual(self.withdraw(view)["status"], "canceled")
        self.assertIsNone(self.link_row(view["opening_id"]))
        # The withdrawn original keeps answering with the scope recorded in its
        # own immutable intent, even after the row was released.
        path = "/v1/accounts/store-openings/" + view["opening_id"]
        self.assertEqual(self.client.get(path).json()["workbuddy_account_ref"],
                         account_scope("open-owner-1"))
        # The released scope can be reserved again on a fresh request, still
        # unconfirmed until the owner confirms it.
        second = self.start_opening(request_id="test-request-00002", confirm=False)
        row = self.link_row(second["opening_id"])
        assert row is not None
        self.assertIsNone(row["confirmed_at"])
        self.assertIsNone(row["app_id"])
        self.owner_post("/" + second["opening_id"] + "/confirm",
                        {"intent_digest": second["intent_digest"]})
        row = self.link_row(second["opening_id"])
        assert row is not None
        self.assertIsNotNone(row["confirmed_at"])
        self.withdraw(second)
        # The scope-bearing intent in history keeps the account out of the
        # pre-binding (v1) path for good…
        self.owner_post("", self.open_request("test-request-00003"), 409)
        # …while the same identity re-reserves cleanly on a fresh request.
        third = self.start_opening(request_id="test-request-00003")
        self.assertEqual(third["workbuddy_account_ref"], account_scope("open-owner-1"))
        self.assertEqual(self.link_count(), 1)

    def test_confirmed_binding_survives_withdrawal_and_blocks_account_change(self):
        scope = account_scope("open-owner-1")
        view = self.start_opening()
        self.assertEqual(self.withdraw(view)["status"], "canceled")
        row = self.link_row(view["opening_id"])
        assert row is not None
        self.assertIsNotNone(row["confirmed_at"])
        self.assertEqual(row["account_scope"], scope)
        # The bound account can never fall back to the pre-binding path…
        self.owner_post("", self.open_request("test-request-00002"), 409)
        # …nor re-bind a different workbuddy account (换号) to itself.
        self.owner_post("", self.open_request("test-request-00003", workbuddy_identity=self.identity(
            "open-owner-2", request_id="test-request-00003")), 409)
        # A replay of the original request (with a fresh proof of the same
        # scope) stays idempotent on the canceled opening.
        replay = self.owner_post("", self.open_request(
            workbuddy_identity=self.identity(request_id="test-request-00001")))
        self.assertEqual(replay["opening_id"], view["opening_id"])
        self.assertEqual(self.link_count(), 1)
        row = self.link_row(view["opening_id"])
        assert row is not None
        self.assertEqual(row["account_scope"], scope)

    def test_bound_account_blocks_downgrade_while_a_reservation_is_live(self):
        view = self.start_opening(confirm=False)
        # A second request without identity on the occupied account/merchant is
        # refused before any resume logic can hide the binding mode change.
        self.owner_post("", self.open_request("test-request-00002"), 409)
        self.assertEqual(self.link_count(), 1)
        self.assertEqual(self.audit_events(view["opening_id"]),
                         ["workbuddy_account_reserved", "created"])

    def test_confirmed_binding_carries_over_to_a_reopened_opening(self):
        view = self.start_opening()
        row = self.link_row(view["opening_id"])
        assert row is not None
        confirmed_at = row["confirmed_at"]
        # While the original opening is still live it blocks any parallel opening.
        self.owner_post("", self.open_request("test-request-live", workbuddy_identity=self.identity(
            request_id="test-request-live")), 409)
        self.assertEqual(self.withdraw(view)["status"], "canceled")
        # The confirmed binding of the withdrawn opening moves verbatim to the
        # new opening of the same (account, merchant, scope) triple.
        second = self.start_opening(request_id="test-request-00002")
        row = self.link_row(second["opening_id"])
        assert row is not None
        self.assertEqual(row["confirmed_at"], confirmed_at)
        self.assertEqual(row["account_scope"], account_scope("open-owner-1"))
        self.assertIsNone(row["app_id"])
        self.assertIsNone(self.link_row(view["opening_id"]))
        self.assertEqual(second["workbuddy_account_ref"], account_scope("open-owner-1"))
        # Withdrawing the new opening before its own confirmation keeps the
        # earlier confirmed binding alive.
        self.assertEqual(self.withdraw(second)["status"], "canceled")
        row = self.link_row(second["opening_id"])
        assert row is not None
        self.assertEqual(row["confirmed_at"], confirmed_at)
        # The carried-over binding follows the next reopening and confirming it
        # again is idempotent: the original confirmation time is never renewed.
        third = self.start_opening(request_id="test-request-00003")
        row = self.link_row(third["opening_id"])
        assert row is not None
        self.assertEqual(row["confirmed_at"], confirmed_at)
        self.owner_post("/" + third["opening_id"] + "/confirm",
                        {"intent_digest": third["intent_digest"]})
        row = self.link_row(third["opening_id"])
        assert row is not None
        self.assertEqual(row["confirmed_at"], confirmed_at)
        # A verified installation locks the application; from then on the
        # binding can no longer move anywhere.
        self.assertEqual(self.deliver(third), "recorded")
        self.assertEqual(self.withdraw(third)["status"], "canceled")
        self.owner_post("", self.open_request("test-request-00004", workbuddy_identity=self.identity(
            request_id="test-request-00004")), 409)
        row = self.link_row(third["opening_id"])
        assert row is not None
        self.assertEqual(row["app_id"], "my-app")
        self.assertEqual(row["confirmed_at"], confirmed_at)

    # ------------------------------------------------- occupancy and racing

    def test_either_occupied_side_refuses_the_second_link(self):
        self.add_intent("opn-qa-a", "mch-qa-a", 11)
        self.add_intent("opn-qa-b", "mch-qa-b", 22)
        self.add_intent("opn-qa-c", "mch-qa-c", 33)
        scope_a, scope_b = account_scope("open-a"), account_scope("open-b")
        with db_session(self.db_path) as conn:
            reserve(conn, "opn-qa-a", "mch-qa-a", 11, scope_a)
            # Same scope, other opening/merchant/account: occupied either way.
            with self.assertRaisesRegex(ConflictError, "already linked"):
                reserve(conn, "opn-qa-b", "mch-qa-b", 22, scope_a)
            # Same catalog account, different scope: the account is occupied.
            with self.assertRaisesRegex(ConflictError, "already linked"):
                reserve(conn, "opn-qa-b", "mch-qa-b", 11, scope_b)
            reserve(conn, "opn-qa-b", "mch-qa-b", 22, scope_b)
            # Same merchant, different account and scope: the merchant is occupied.
            with self.assertRaisesRegex(ConflictError, "already linked"):
                reserve(conn, "opn-qa-c", "mch-qa-b", 33, account_scope("open-c"))
            # Identical retry of the exact reservation is idempotent.
            reserve(conn, "opn-qa-a", "mch-qa-a", 11, scope_a)
            # A different scope on an already reserved opening is a conflict.
            with self.assertRaisesRegex(ConflictError, "already linked"):
                reserve(conn, "opn-qa-a", "mch-qa-a", 11, account_scope("open-z"))
        with db_session(self.db_path) as conn:
            self.assertEqual(conn.execute("select count(*) from workbuddy_account_links").fetchone()[0], 2)

    def test_carry_over_guards_refuse_partial_histories(self):
        # Each scenario uses its own isolated account/merchant pair.
        accounts = {"happy": 51, "unconfirmed": 52, "appset": 53, "installed": 54, "scopedrift": 55}

        def stage(tag: str, *, confirmed: bool = True, app_id: str | None = None,
                  installed: bool = False, new_scope: str | None = None) -> str:
            old_opening, new_opening = "opn-guard-" + tag + "-old", "opn-guard-" + tag + "-new"
            scope = account_scope("open-guard-" + tag)
            account = accounts[tag]
            self.add_intent(old_opening, "mch-guard-" + tag, account, scope=scope, canceled=True)
            self.add_intent(new_opening, "mch-guard-" + tag, account, scope=new_scope or scope)
            with db_session(self.db_path) as conn:
                conn.execute(
                    "insert into workbuddy_account_links(account_scope,account_id,merchant_id,opening_id,"
                    "confirmed_at,app_id,created_at) values(?,?,?,?,?,?,?)",
                    (scope, account, "mch-guard-" + tag, old_opening, 1234 if confirmed else None, app_id, 1))
                if installed:
                    conn.execute(
                        "insert into opening_consents(opening_id,intent_digest,confirmed_at,expires_at) "
                        "values(?,?,?,?)", (old_opening, "sha256:" + "0" * 64, 1, 2))
                    conn.execute(
                        "insert into opening_installations(opening_id,deployment_id,app_id,runtime_origin,"
                        "key_thumbprint,opening_ref,receipt_json,signature,expires_at) values(?,?,?,?,?,?,?,?,?)",
                        (old_opening, "dep-" + tag, "app-" + tag, "https://" + tag + ".app.workbuddy.host",
                         "sha256:" + "a" * 64, "sha256:" + "b" * 64, "{}", "0" * 128, 9))
            return scope

        with self.subTest(case="happy"):
            scope = stage("happy")
            with db_session(self.db_path) as conn:
                reserve(conn, "opn-guard-happy-new", "mch-guard-happy", accounts["happy"], scope)
                row = conn.execute("select * from workbuddy_account_links").fetchone()
            assert row is not None
            self.assertEqual(row["opening_id"], "opn-guard-happy-new")
            self.assertEqual(row["confirmed_at"], 1234)
        guards: list[tuple[str, dict[str, Any]]] = [
            ("unconfirmed", {"confirmed": False}), ("app-set", {"app_id": "taken"}),
            ("installed", {"installed": True}),
            ("scope-drift", {"new_scope": account_scope("open-drifted")})]
        for case, stage_kwargs in guards:
            with self.subTest(case=case):
                tag = case.replace("-", "")
                new_scope = stage_kwargs.pop("new_scope", None)
                scope = stage(tag, **stage_kwargs)
                with db_session(self.db_path) as conn, self.assertRaisesRegex(ConflictError, "already linked"):
                    reserve(conn, "opn-guard-" + tag + "-new", "mch-guard-" + tag,
                            accounts[tag], new_scope or scope)

    def test_concurrent_reservations_admit_exactly_one_link(self):
        self.add_intent("opn-qa-race-1", "mch-qa-race-1", 101)
        self.add_intent("opn-qa-race-2", "mch-qa-race-2", 202)
        scope = account_scope("open-racer")

        def racer(pair: tuple[str, str]) -> str:
            opening, merchant = pair
            try:
                with closing(open_connection(self.db_path, migrate=False)) as conn:
                    with conn:
                        conn.execute("begin immediate")
                        reserve(conn, opening, merchant, 101 if opening.endswith("1") else 202, scope)
                return opening
            except Exception:
                return ""

        with ThreadPoolExecutor(max_workers=2) as pool:
            winners = list(pool.map(racer, [("opn-qa-race-1", "mch-qa-race-1"),
                                            ("opn-qa-race-2", "mch-qa-race-2")]))
        self.assertEqual(winners.count(""), 1)
        self.assertEqual(self.link_count(), 1)

    def test_concurrent_http_creates_share_one_idempotent_reservation(self):
        request = self.open_request(workbuddy_identity=self.identity())
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.owner_post("", request), range(4)))
        self.assertEqual(len({item["opening_id"] for item in results}), 1)
        self.assertEqual(len({item["intent_digest"] for item in results}), 1)
        self.assertEqual(self.link_count(), 1)
        with db_session(self.db_path) as conn:
            reserved = conn.execute(
                "select count(*) from opening_audit where event='workbuddy_account_reserved'").fetchone()[0]
        self.assertEqual(reserved, 1)

    def test_one_account_cannot_occupy_a_second_application(self):
        first = self.start_opening()
        self.assertEqual(self.deliver(first, app_id="shared-app"), "recorded")
        row = self.link_row(first["opening_id"])
        assert row is not None
        self.assertEqual(row["app_id"], "shared-app")
        # A second owner (own merchant, own scope) cannot point its binding at
        # the same application.
        self.register_owner("second-owner@example.test")
        second = self.start_opening(open_id="open-second-owner", request_id="test-request-00002")
        with self.assertRaisesRegex(ConflictError, "already assigned"):
            self.deliver(second, app_id="shared-app")
        row = self.link_row(second["opening_id"])
        assert row is not None
        self.assertIsNone(row["app_id"])

    # --------------------------------------------------------- proof checking

    def test_invalid_or_stale_proofs_are_rejected(self):
        now = int(time.time())
        bad_scopes = ["sha256:" + "A" * 64, "0" * 64, "sha256:" + "a" * 63, "sha256:" + "a" * 65,
                      "sha3:" + "a" * 64, "sha256:" + ("a" * 31 + "G" * 33), ""]
        cases: list[tuple[str, dict]] = [
            ("missing-scope", {"drop": ("account_scope",)}),
            ("extra-proof-field", {"extra": True}),
            ("wrong-purpose", {"purpose": "kiwi.workbuddy-account.v2"}),
            ("wrong-audience", {"audience": "https://other.test"}),
            ("wrong-merchant", {"merchant_id": "mch-other"}),
            ("missing-request-id", {"drop": ("request_id",)}),
            ("missing-expiry", {"drop": ("expires_at",)}),
            *[("scope-" + str(index), {"scope": value}) for index, value in enumerate(bad_scopes)],
            ("ttl-0", {"issued_at": now, "expires_at": now}),
            ("ttl-301", {"issued_at": now - 5, "expires_at": now + 296}),
            ("expired", {"issued_at": now - 600, "expires_at": now - 300}),
            ("not-yet-valid", {"issued_at": now + 30, "expires_at": now + 130}),
            ("issued-float", {"issued_at": float(now), "expires_at": now + 120}),
            ("expires-str", {"issued_at": now, "expires_at": str(now + 120)}),
            ("expires-bool", {"issued_at": now, "expires_at": True}),
        ]
        for name, changes in cases:
            with self.subTest(case=name):
                envelope = self.identity(request_id="test-request-00001", **changes)
                self.owner_post("", {**self.open_request(), "workbuddy_identity": envelope}, 400)
        self.assertEqual(self.link_count(), 0)
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute(
                "select 1 from opening_audit where event='workbuddy_account_reserved'").fetchone())

    def test_malformed_signature_envelopes_are_rejected(self):
        for name, mutate in [
            ("wrong-key", lambda envelope: envelope.update(
                signature=Ed25519PrivateKey.generate().sign(
                    canonical_bytes(envelope["proof"])).hex())),
            ("issuer-key-signer", lambda envelope: envelope.update(
                signature=self.issuer.sign(canonical_bytes(envelope["proof"])).hex())),
            ("uppercase", lambda envelope: envelope.update(signature=envelope["signature"].upper())),
            ("truncated", lambda envelope: envelope.update(signature=envelope["signature"][:-2])),
            ("nonhex", lambda envelope: envelope.update(signature="z" * 128)),
            ("not-a-string", lambda envelope: envelope.update(signature=123)),
            ("missing-signature", lambda envelope: envelope.pop("signature")),
            ("envelope-extra", lambda envelope: envelope.update(note="x")),
            ("missing-proof", lambda envelope: envelope.pop("proof")),
            ("proof-not-a-dict", lambda envelope: envelope.update(proof="proof")),
        ]:
            with self.subTest(case=name):
                envelope = self.identity()
                mutate(envelope)
                self.owner_post("", {**self.open_request(), "workbuddy_identity": envelope}, 400)
        self.assertEqual(self.link_count(), 0)

    def test_missing_or_broken_host_key_fails_closed(self):
        envelope = self.identity()
        issuer_hex = self.issuer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        for name, host, issuer in [("missing", "", issuer_hex), ("nonhex", "zz" * 32, issuer_hex),
                                   ("short", "a" * 63, issuer_hex),
                                   ("host-equals-issuer", issuer_hex, issuer_hex),
                                   ("issuer-malformed", self.host.public_key().public_bytes(
                                       Encoding.Raw, PublicFormat.Raw).hex(), "zz" * 32)]:
            with self.subTest(case=name), mock.patch.dict(os.environ, {
                    "KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX": host,
                    "KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX": issuer}):
                self.owner_post("", {**self.open_request(), "workbuddy_identity": envelope}, 400)
        self.assertEqual(self.link_count(), 0)

    def test_replayed_proof_for_another_request_or_merchant_is_rejected(self):
        # The exact envelope minted for one request cannot be replayed on
        # another request: the proof binds the request id of the original body.
        stolen = self.identity(request_id="test-request-00001")
        self.owner_post("", self.open_request("test-request-00002",
                          workbuddy_identity=stolen), 400)
        # Nor the same request under a different merchant identity.
        foreign = self.identity(merchant_id="mch-foreign")
        self.owner_post("", {**self.open_request(), "workbuddy_identity": foreign}, 400)
        self.assertEqual(self.link_count(), 0)

    def test_boundary_ttl_proof_is_accepted(self):
        view = self.start_opening(confirm=False, ttl=300)
        self.assertEqual(view["workbuddy_account_ref"], account_scope("open-owner-1"))

    # ------------------------------------------------------------ strict mode

    def test_strict_mode_requires_identity_and_blocks_pre_binding_confirmation(self):
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_REQUIRE_WORKBUDDY_IDENTITY": "1"}):
            self.owner_post("", self.open_request("test-request-strict0"), 409)
        view = self.start_opening(confirm=False, no_identity=True, request_id="test-request-strict1")
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_REQUIRE_WORKBUDDY_IDENTITY": "1"}):
            # Even an idempotent replay of the exact same pre-binding request is refused.
            self.owner_post("", self.open_request("test-request-strict1"), 409)
            self.owner_post("/" + view["opening_id"] + "/confirm",
                            {"intent_digest": view["intent_digest"]}, 409)
            self.assertEqual(self.audit_events(view["opening_id"]), ["created"])
            # The owner can still withdraw the pre-binding opening.
            self.assertEqual(self.withdraw(view)["status"], "canceled")
            # A request carrying a valid identity is accepted under strict mode.
            strict = self.start_opening(request_id="test-request-strict2")
            self.assertEqual(strict["workbuddy_account_ref"], account_scope("open-owner-1"))

    # ------------------------------------------------------- installation v2

    def test_v2_installation_matches_only_the_bound_scope(self):
        view = self.start_opening()
        scope = account_scope("open-owner-1")
        # A bound opening refuses the legacy v1 receipt…
        with self.assertRaisesRegex(ValidationError, "matching v2 installation"):
            self.deliver(view, purpose=INSTALLATION_V1)
        # …a v2 receipt for a different account…
        with self.assertRaisesRegex(ValidationError, "matching v2 installation"):
            self.deliver(view, scope=account_scope("open-other"))
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from opening_installations").fetchone())
        # …and accepts only the exact confirmed scope, here at the 300s TTL edge.
        now = int(time.time())
        receipt, signature = self.installation(view, issued_at=now, expires_at=now + 300)
        self.assertEqual(record_installation(self.db_path, receipt, signature), "recorded")
        row = self.link_row(view["opening_id"])
        assert row is not None
        self.assertEqual(row["account_scope"], scope)
        self.assertEqual(row["app_id"], "my-app")
        self.assertIsNotNone(row["confirmed_at"])
        # An identical retry of the same signed receipt stays idempotent.
        self.assertEqual(record_installation(self.db_path, receipt, signature), "recorded")
        self.assertEqual(self.link_count(), 1)

    def test_unbound_opening_intercepts_v2_and_keeps_v1_requirements(self):
        view = self.start_opening(no_identity=True)
        with self.assertRaisesRegex(ValidationError, "does not accept account binding"):
            self.deliver(view, purpose=PURPOSE_V2, scope=account_scope("open-owner-1"))
        # The legacy v1 path keeps enforcing its original inventory requirements.
        with self.assertRaisesRegex(ValidationError, "installation"):
            self.deliver(view, purpose=INSTALLATION_V1, inventory_complete=False)
        with self.assertRaisesRegex(ValidationError, "installation"):
            self.deliver(view, purpose=INSTALLATION_V1, prior_stores=1)
        self.assertEqual(self.deliver(view, purpose=INSTALLATION_V1), "recorded")
        with db_session(self.db_path) as conn:
            self.assertEqual(conn.execute("select count(*) from opening_installations").fetchone()[0], 1)
            self.assertIsNone(conn.execute("select 1 from workbuddy_account_links").fetchone())

    def test_installation_requires_the_confirmed_link_of_this_opening(self):
        view = self.start_opening(confirm=False)
        scope = account_scope("open-owner-1")
        # Only a reservation exists: simulating a host delivery before the owner
        # confirms must not bind anything.
        with db_session(self.db_path) as conn:
            conn.execute("insert into opening_consents(opening_id,intent_digest,confirmed_at,expires_at) "
                         "values(?,?,?,?)", (view["opening_id"], view["intent_digest"],
                                             int(time.time()), int(time.time()) + 1800))
        with self.assertRaisesRegex(ConflictError, "not bound to this verified workbuddy account"):
            self.deliver(view)
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from opening_installations").fetchone())
        # Once the reservation is confirmed (the owner confirmation writes
        # confirmed_at — covered end-to-end elsewhere), the delivery commits.
        self.set_link(view["opening_id"], "confirmed_at", int(time.time()))
        self.assertEqual(self.deliver(view), "recorded")
        # Even a replay re-checks the link row against this exact opening.
        self.set_link(view["opening_id"], "account_scope", account_scope("open-tampered"))
        with self.assertRaisesRegex(ConflictError, "not bound to this verified workbuddy account"):
            self.deliver(view)
        self.set_link(view["opening_id"], "account_scope", scope)
        self.set_link(view["opening_id"], "account_id", self.account_id + 1)
        with self.assertRaisesRegex(ConflictError, "not bound to this verified workbuddy account"):
            self.deliver(view)
        self.set_link(view["opening_id"], "account_id", self.account_id)
        self.assertEqual(self.deliver(view), "recorded")

    def test_v2_receipt_adds_exactly_the_account_scope_field(self):
        view = self.start_opening()
        with self.assertRaisesRegex(ValidationError, "invalid installation evidence"):
            self.deliver(view, drop=("account_scope",))
        with self.assertRaisesRegex(ValidationError, "invalid installation evidence"):
            self.deliver(view, session_id="device-session")
        with self.assertRaisesRegex(ValidationError, "invalid installation evidence"):
            self.deliver(view, purpose=INSTALLATION_V1, account_scope=account_scope("open-owner-1"))
        with self.assertRaisesRegex(ValidationError, "invalid installation evidence"):
            self.deliver(view, scope="sha256:" + "F" * 64)
        with self.assertRaisesRegex(ValidationError, "installation"):
            self.deliver(view, audience="https://other.test")
        with self.assertRaisesRegex(ValidationError, "installation"):
            self.deliver(view, issued_at=int(time.time()) - 5, expires_at=int(time.time()) + 296)
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from opening_installations").fetchone())

    def test_installation_requires_independent_host_and_issuer_keys(self):
        view = self.start_opening()
        host_hex = self.host.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX": host_hex}):
            with self.assertRaisesRegex(ValidationError, "installation"):
                self.deliver(view)
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX": ""}):
            with self.assertRaisesRegex(ValidationError, "installation"):
                self.deliver(view)
        self.assertEqual(self.deliver(view), "recorded")

    def test_bound_opening_issues_a_grant_through_the_confirmed_link(self):
        view = self.start_opening()
        card = self.expected_card()
        self.assertEqual(self.deliver(view, card_digest=canonical_digest(card)), "recorded")
        self.insert_device(card)
        self.assertEqual(self.scan(), {"next": 0, "issued": 1})
        self.assertEqual(self.scan(), {"next": 0})
        path = "/v1/accounts/store-openings/" + view["opening_id"]
        self.assertEqual(self.client.get(path).json()["status"], "issued")
        # The confirmed binding survives issuance unchanged.
        row = self.link_row(view["opening_id"])
        assert row is not None
        self.assertEqual(row["account_scope"], account_scope("open-owner-1"))
        self.assertEqual(row["app_id"], "my-app")

    # -------------------------------------------------------------- migration

    def test_migration_66_to_67_preserves_history_and_allows_reopening(self):
        self.assertGreaterEqual(CURRENT_SCHEMA_VERSION, 67)
        view = self.start_opening(confirm=False)
        with db_session(self.db_path) as conn:
            before_intents = [tuple(row) for row in conn.execute("select * from opening_intents")]
            before_audit = [tuple(row) for row in conn.execute("select * from opening_audit")]
            before_accounts = [tuple(row) for row in conn.execute("select * from merchant_accounts")]
            conn.execute("drop table workbuddy_account_links")
            conn.execute("pragma user_version=66")
        for _ in range(2):
            with db_session(self.db_path) as conn:
                run_migrations(conn)
                self.assertEqual(conn.execute("pragma user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                self.assertEqual(conn.execute("select count(*) from workbuddy_account_links").fetchone()[0], 0)
                self.assertEqual([tuple(row) for row in conn.execute("select * from opening_intents")],
                                 before_intents)
                self.assertEqual([tuple(row) for row in conn.execute("select * from opening_audit")],
                                 before_audit)
                self.assertEqual([tuple(row) for row in conn.execute("select * from merchant_accounts")],
                                 before_accounts)
        # The migrated database fails closed on the live original whose link
        # row is gone — it never silently pretends the binding is intact.
        response = self.client.post("/v1/accounts/store-openings", headers={"origin": BASE},
                                    json=self.open_request(workbuddy_identity=self.identity()))
        self.assertEqual(response.status_code, 409, response.text[:300])
        self.assertEqual(response.json()["error"], "workbuddy account reservation missing")
        # After withdrawing the original, a new opening with the same identity binds again.
        self.withdraw(view)
        reopened = self.start_opening(request_id="test-request-00002", confirm=False)
        row = self.link_row(reopened["opening_id"])
        assert row is not None
        self.assertIsNone(row["confirmed_at"])
        self.owner_post("/" + reopened["opening_id"] + "/confirm",
                        {"intent_digest": reopened["intent_digest"]})
        row = self.link_row(reopened["opening_id"])
        assert row is not None
        self.assertIsNotNone(row["confirmed_at"])
