# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes, canonical_digest
from kiwi_catalog.core.errors import ConflictError, ValidationError
from kiwi_catalog.db.session import db_session
from kiwi_catalog.services.store_opening import cancel_opening
from kiwi_catalog.discovery.fetcher import FetchResult, ProfileFetcher
from tests.test_cloud_binding import _b64url, _call, _jws
from tests.test_enrollment_security import EnrollmentFixture, RUNTIME_ORIGIN


class StoreOpeningTests(EnrollmentFixture):
    def setUp(self):
        super().setUp()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.signer = Ed25519PrivateKey.generate()
        self.enrollment = "enr_new_store"
        self.device, self.digest = self._insert_enrollment(
            enrollment_id=self.enrollment, status="ready_for_authorization"
        )
        with db_session(self.db_path) as conn:
            account = conn.execute(
                "select account_id from merchant_accounts where merchant_id=?", (self.merchant_id,)
            ).fetchone()
        self.origin = "https://trial.app.workbuddy.host"
        self.signature = {
            "type": "kiwi-http-message-signature", "algorithm": "ed25519", "keyid": RUNTIME_ORIGIN,
            "publicKeyPem": self.private_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(),
        }
        self.env = mock.patch.dict(os.environ, {
            "KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX": self.signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
            "KIWI_CATALOG_OPENING_RECEIPTS": self.directory.name,
            "KIWI_CATALOG_PUBLIC_BASE_URL": "https://catalog.test",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        now = int(time.time())
        self.approval = {
            "purpose": "kiwi.open-new-store.v1", "audience": "https://catalog.test",
            "account_id": account[0], "merchant_id": self.merchant_id, "app_id": "my-app",
            "enrollment_id": self.enrollment, "runtime_origin": self.origin, "key_thumbprint": self.thumbprint,
            "generation": 1, "service_epoch": 7,
            "actions": ["runtime:bind", "card:publish", "heartbeat"], "issued_at": now, "expires_at": now + 180,
        }

        self.store_preview(self.signature)

    def store_preview(self, signature, **extra):
        preview = {"name": "Security Merchant A", "description": "public", "skills": [],
                   "url": self.origin, "version": "1.0.0",
                   "supportedInterfaces": [{"url": self.origin + "/a2a", "protocolBinding": "JSONRPC",
                                            "protocolVersion": "1.0"}],
                   "securitySchemes": {"kiwi-signature": signature}}
        preview.update(extra)
        self.preview = preview
        self.approval["card_digest"] = canonical_digest(preview)
        revision = canonical_digest({
            "purpose": "kiwi.workbuddy-opening-profile.v1", "app_id": "my-app",
            "runtime_origin": self.origin, "key_thumbprint": self.thumbprint,
            "generation": 1, "service_epoch": 7, "card_digest": self.approval["card_digest"],
        })
        self.revision = revision
        with db_session(self.db_path) as conn:
            conn.execute(
                "update enrollments set merchant_id='',catalog_agent_id='',runtime_origin=?,a2a_endpoint=?,"
                "grant_hash='',grant_expires_at='',approved_card_digest='',scopes_json='[]',"
                "public_preview_json=?,public_profile_revision=? where enrollment_id=?",
                (self.origin, self.origin + "/a2a", json.dumps(preview), revision, self.enrollment),
            )

    def receipt(self, signer=None, **updates):
        body = {**self.approval, **updates}
        signature = (signer or self.signer).sign(canonical_bytes(body))
        path = Path(self.directory.name) / (self.enrollment + ".json")
        path.write_text(json.dumps({"approval": body, "signature": signature.hex()}))

    def poll(self, expected_status=200, **extras):
        fields = {
            "method": "POST", "path": "/v1/enrollments/device/token", "audience": "kiwi-catalog",
            "device_code_hash": self.digest, "key_id": RUNTIME_ORIGIN, "key_thumbprint": self.thumbprint,
            "exp": (datetime.now(UTC) + timedelta(seconds=30)).isoformat(),
        }
        signature = _jws(self.private_pem, RUNTIME_ORIGIN, fields)
        status, result = _call(self.app, "POST", "/v1/enrollments/device/token",
                               {"device_code": self.device, **extras}, signature=signature)
        self.assertEqual(status, expected_status, result)
        return result

    def notice(self, signer=None, **updates):
        now = int(time.time())
        body = {"purpose": "kiwi.cancel-new-store.v1", "approval": self.approval,
                "issued_at": now, "expires_at": now + 120, **updates}
        signature = (signer or self.signer).sign(canonical_bytes(body))
        path = Path(self.directory.name) / (self.enrollment + ".cancel.json")
        path.write_text(json.dumps({"cancellation": body, "signature": signature.hex()}))
        return path

    def cancel(self, changed=True):
        self.assertEqual(cancel_opening(self.db_path, self.enrollment), {"status": "canceled", "changed": changed})

    def check_opening(self, expected="pending", *, status=200, **overrides):
        path = "/v1/enrollments/device/opening-status"
        fields = {"method": "POST", "path": path, "audience": "kiwi-catalog",
                  "key_id": RUNTIME_ORIGIN, "key_thumbprint": self.thumbprint,
                  "enrollment_id": self.enrollment, "device_code_hash": self.digest,
                  "public_profile_revision": self.revision,
                  "exp": (datetime.now(UTC) + timedelta(seconds=30)).isoformat(), **overrides}
        signature = _jws(self.private_pem, RUNTIME_ORIGIN, fields)
        body = {"enrollment_id": self.enrollment}
        actual, data = _call(self.app, "POST", path, body, signature=signature)
        self.assertEqual(actual, status, data)
        if status == 200:
            claims = json.loads(base64.urlsafe_b64decode(signature.split(".")[1] + "=="))
            self.assertEqual(data, {"opening_status": expected, "request_nonce": claims["nonce"]})
        return path, body, signature

    def test_opening_status_never_exchanges_device_or_releases_a_grant(self):
        self.receipt()
        path, body, signature = self.check_opening()
        self.assertEqual(_call(self.app, "POST", path, body, signature=signature)[0], 403)
        with db_session(self.db_path) as conn:
            row = conn.execute("select status, grant_hash from enrollments where enrollment_id=?",
                               (self.enrollment,)).fetchone()
            self.assertEqual(tuple(row), ("ready_for_authorization", ""))
            self.assertIsNone(conn.execute("select 1 from audit_events where event='store_opening_approved'").fetchone())
        grant = self.poll()
        self.check_opening()
        self.set_owner(active=False)
        self.check_opening("unverified")
        self.set_owner()
        self.bind(grant)
        self.check_opening()
        self.notice()
        self.cancel()
        for item in Path(self.directory.name).glob("*.json"):
            item.unlink()
        self.check_opening("canceled")
        self.check_opening("canceled")

    def test_opening_status_is_not_a_generic_cancellation_or_publication_claim(self):
        self.published_store()
        self.check_opening("unverified")
        with db_session(self.db_path) as conn:
            conn.execute("update enrollments set status='canceled' where enrollment_id=?", (self.enrollment,))
        self.check_opening("unverified")

    def test_opening_status_requires_the_original_device_application_and_request(self):
        self.receipt()
        self.notice()
        self.cancel()
        self.check_opening("canceled")
        for key, value in [("path", "/v1/enrollments/device/token"), ("enrollment_id", "another"),
                           ("device_code_hash", "0" * 64), ("public_profile_revision", "sha256:" + "1" * 64)]:
            with self.subTest(field=key):
                self.check_opening(status=403, **{key: value})

    def test_cancel_before_poll_persists_without_notice_or_receipt(self):
        self.notice()
        with self.assertRaises(ConflictError):
            cancel_opening(self.db_path, self.enrollment)
        self.receipt()
        self.cancel()
        self.cancel(False)
        for path in Path(self.directory.name).glob("*.json"):
            path.unlink()
        self.poll(409)
        self.receipt()
        self.poll(409)
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from runtime_bindings").fetchone())
            self.assertIsNone(conn.execute("select 1 from audit_events where event='store_opening_approved'").fetchone())

    def test_cancellation_requires_exact_issuer_consent_and_fresh_notice(self):
        self.receipt()
        grant = self.poll()
        now = int(time.time())
        for changes in [
            {"signer": Ed25519PrivateKey.generate()}, {"purpose": self.approval["purpose"]},
            {"issued_at": True}, {"expires_at": now}, {"expires_at": now + 500},
            {"issued_at": now + 40}, {"extra": True},
            *[{"approval": {**self.approval, key: value}} for key, value in [
                ("account_id", self.approval["account_id"] + 1), ("app_id", "another-app"),
                ("merchant_id", "other"), ("audience", "https://other.test"),
                ("enrollment_id", "enr_other"), ("expires_at", self.approval["expires_at"] + 1),
            ]],
        ]:
            with self.subTest(field=next(iter(changes))):
                self.notice(**changes)
                with self.assertRaises((ValidationError, ConflictError)):
                    cancel_opening(self.db_path, self.enrollment)
        self.assertEqual(self.poll()["grant"], grant["grant"])

    def test_cancel_after_poll_can_outlive_consent_without_restoring_owner(self):
        self.receipt()
        grant = self.poll()
        (Path(self.directory.name) / (self.enrollment + ".json")).unlink()
        self.set_owner(active=False)
        now = int(time.time()) + 190
        with mock.patch("time.time", return_value=now):
            self.notice()
            self.cancel()
            self.cancel(False)
        self.set_owner()
        self.poll(409)
        self.bind(grant, expected_status=403)

    def test_cancellation_during_remote_challenge_prevents_binding_commit(self):
        self.receipt()
        grant = self.poll()
        self.notice()
        self.bind(grant, cancel_during=True, expected_status=403)
        self.bind(grant, expected_status=403)
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from runtime_bindings").fetchone())

    def test_cancellation_rolls_back_with_audit_and_never_reopens_after_retry(self):
        self.receipt()
        grant = self.poll()
        binding = self.bind(grant)
        self.notice()
        with mock.patch("kiwi_catalog.services.store_opening.append_catalog_audit", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                cancel_opening(self.db_path, self.enrollment)

        def state():
            with db_session(self.db_path) as conn:
                return tuple(conn.execute(
                    "select e.status, b.status, e.authorization_epoch from enrollments e "
                    "join runtime_bindings b on b.binding_id=e.binding_id where e.enrollment_id=?",
                    (self.enrollment,),
                ).fetchone())

        self.assertEqual(state(), ("bound", "active", grant["authorization_epoch"]))
        self.cancel()
        self.cancel(False)
        self.assertEqual(state(), ("canceled", "revoked", grant["authorization_epoch"] + 1))
        self.bind(grant, expected_status=403)
        agent = grant["catalog_agent_id"]
        fields = {"agent_id": agent, "binding_id": binding["binding_id"], "expected_revision": 0,
                  "generation": 1, "card_digest": self.approval["card_digest"]}
        publication = {**fields, "schema_version": "0.1.2", "wire_profile": "a2a-1.0", "agent_card": self.preview}
        status, _ = _call(self.app, "POST", f"/v1/agents/{agent}/card-publications",
                          {"publication": publication}, signature=_jws(self.private_pem, RUNTIME_ORIGIN, fields))
        self.assertIn(status, (403, 409))
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from card_publications").fetchone())
            self.assertEqual(conn.execute("select count(*) from audit_events where event='store_opening_canceled'").fetchone()[0], 1)

    def test_cancellation_after_publication_leaves_active_store_untouched(self):
        agent, binding = self.published_store()
        self.notice()
        with self.assertRaises(ConflictError):
            cancel_opening(self.db_path, self.enrollment)
        with db_session(self.db_path) as conn:
            self.assertEqual(conn.execute("select status from runtime_bindings where binding_id=?", (binding,)).fetchone()[0], "active")
            self.assertIsNotNone(conn.execute("select 1 from card_publications where catalog_agent_id=?", (agent,)).fetchone())
            self.assertIsNone(conn.execute("select 1 from audit_events where event='store_opening_canceled'").fetchone())

    def test_new_store_waits_for_issuer_and_never_switches_to_portal_pairing(self):
        path = f"/v1/accounts/enrollments/{self.enrollment}"
        self.assertEqual(self.client.get(path).status_code, 409)
        with db_session(self.db_path) as conn:
            code = conn.execute("select user_code from enrollments where enrollment_id=?", (self.enrollment,)).fetchone()[0]
            agents = conn.execute("select count(*) from catalog_agents").fetchone()[0]
        for payload in ({"user_code": code}, {"handoff": {}}, {}):
            response = self.client.post(path + "/authorize", json=payload, headers={"origin": "https://catalog.test"})
            self.assertEqual(response.status_code, 409)
        with db_session(self.db_path) as conn:
            row = conn.execute("select status,merchant_id,grant_hash from enrollments where enrollment_id=?",
                               (self.enrollment,)).fetchone()
            self.assertEqual(tuple(row), ("ready_for_authorization", "", ""))
            self.assertEqual(conn.execute("select count(*) from catalog_agents").fetchone()[0], agents)
        self.assertEqual(self.poll()["error"], "authorization_pending")
        self.receipt()
        grant = self.poll()
        self.assertEqual(grant["merchant_id"], self.merchant_id)
        self.assertEqual(grant["grant"], self.poll()["grant"])

    def test_pending_workbuddy_status_keeps_the_original_request_without_a_pairing_url(self):
        from kiwi_catalog.services.connector_identity import issue_merchant_token
        from tests.test_service_status import _call as read_status

        with db_session(self.db_path) as conn:
            conn.execute("update enrollments set merchant_id=? where enrollment_id=?", (self.merchant_id, self.enrollment))
            token = issue_merchant_token(
                conn, account_id=self.approval["account_id"], merchant_id=self.merchant_id, scope="catalog:read",
                now=datetime.now(UTC).replace(microsecond=0).isoformat(),
            )["access_token"]
        status, reply = read_status(self.app, "Bearer " + token)
        self.assertEqual(status, 200)
        self.assertEqual(reply["catalog_store_state"], "pending")
        self.assertEqual(reply["onboarding"]["authorization_url"], "")
        self.assertEqual(reply["onboarding"]["expires_at"], "")
        self.assertNotIn(self.enrollment, json.dumps(reply))

    def test_verified_approval_is_scoped_and_idempotent(self):
        self.assertEqual(self.poll()["error"], "authorization_pending")
        self.receipt()
        grant = self.poll()
        self.assertEqual(grant["merchant_id"], self.merchant_id)
        self.assertEqual(grant["approved_card_digest"], self.approval["card_digest"])
        self.assertEqual(grant["grant"], self.poll()["grant"])
        self.assertNotIn("user_code", grant)

    def test_body_assertions_wrong_authority_and_mutated_claims_are_ignored(self):
        self.assertEqual(self.poll(approval=self.approval)["error"], "authorization_pending")
        self.receipt(Ed25519PrivateKey.generate())
        self.assertEqual(self.poll()["error"], "authorization_pending")
        for updates in [
            {"key_thumbprint": "different"}, {"card_digest": "other"}, {"generation": True},
            {"service_epoch": 6}, {"enrollment_id": "other"}, {"audience": "https://other.test"},
            {"merchant_id": "not-this-merchant"}, {"account_id": 999999}, {"app_id": ""},
            {"expires_at": 1}, {"expires_at": self.approval["issued_at"] + 301}, {"actions": ["runtime:bind"]},
            {"runtime_origin": "https://not-this-store.test"},
        ]:
            with self.subTest(updates=updates):
                self.receipt(**updates)
                self.assertEqual(self.poll()["error"], "authorization_pending")

    def test_wrong_but_well_formed_app_cannot_claim_or_consume_the_correct_enrollment(self):
        self.receipt(app_id="other-verified-app")
        self.assertEqual(self.poll(app_id="my-app")["error"], "authorization_pending")
        with db_session(self.db_path) as conn:
            row = conn.execute("select status,merchant_id,catalog_agent_id,grant_hash from enrollments "
                               "where enrollment_id=?", (self.enrollment,)).fetchone()
            self.assertEqual(tuple(row)[:3], ("ready_for_authorization", "", ""))
            self.assertFalse(row[3])
        self.receipt()
        self.assertEqual(self.poll()["merchant_id"], self.merchant_id)

    def test_manual_or_missing_revision_cannot_be_upgraded_by_an_automatic_receipt(self):
        self.receipt()
        for value in ("1", "", "profile-v1", "sha256:" + "0" * 64):
            with db_session(self.db_path) as conn:
                conn.execute("update enrollments set public_profile_revision=? where enrollment_id=?",
                             (value, self.enrollment))
            self.assertEqual(self.poll(public_profile_revision=self.approval["card_digest"])["error"],
                             "authorization_pending")

    def test_even_a_signed_receipt_and_matching_digest_require_the_enrollment_key_on_the_card(self):
        other_key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        for changes in ({"keyid": "other"}, {"publicKeyPem": other_key.decode()}, {"publicKeyPem": "broken"},
                        {"algorithm": "other"}, {"type": "unknown"}):
            self.store_preview({**self.signature, **changes})
            self.receipt()
            self.assertEqual(self.poll()["error"], "authorization_pending")

    def test_suspended_or_unverified_shop_and_prior_binding_do_not_activate(self):
        self.receipt()
        for status, verified in (("suspended", 1), ("active", 0)):
            with db_session(self.db_path) as conn:
                conn.execute("update merchant_accounts set status=?, email_verified=? where merchant_id=?",
                             (status, verified, self.merchant_id))
            self.assertEqual(self.poll()["error"], "authorization_pending")
        with db_session(self.db_path) as conn:
            conn.execute("update merchant_accounts set email_verified=1 where merchant_id=?", (self.merchant_id,))
        self._create_legacy_binding()
        self.assertEqual(self.poll()["error"], "authorization_pending")
        with db_session(self.db_path) as conn:
            conn.execute("update runtime_bindings set status='revoked' where merchant_id=?", (self.merchant_id,))
        self.assertEqual(self.poll()["error"], "authorization_pending")

    def set_owner(self, *, active=True, verified=True):
        with db_session(self.db_path) as conn:
            conn.execute("update merchant_accounts set status=?,email_verified=? where account_id=?",
                         ("active" if active else "suspended", int(verified), self.approval["account_id"]))

    def test_poll_rechecks_the_exact_authorized_owner_and_profile_without_a_second_receipt(self):
        self.receipt()
        grant = self.poll()["grant"]
        (Path(self.directory.name) / (self.enrollment + ".json")).unlink()
        for change in ({"active": False}, {"verified": False}):
            self.set_owner(**change)
            self.assertNotIn("grant", self.poll(expected_status=409))
        self.set_owner()
        with db_session(self.db_path) as conn:
            original = self.approval["account_id"]
            conn.execute("update merchant_accounts set account_id=? where account_id=?", (original + 500, original))
        self.assertNotIn("grant", self.poll(expected_status=409))
        with db_session(self.db_path) as conn:
            conn.execute("update merchant_accounts set account_id=? where account_id=?", (original, original + 500))
        self.assertEqual(self.poll()["grant"], grant)
        with db_session(self.db_path) as conn:
            conn.execute("update enrollments set public_profile_revision='changed' where enrollment_id=?",
                         (self.enrollment,))
        self.assertNotIn("grant", self.poll(expected_status=409))

    def bind(self, approval, *, suspend_during=False, cancel_during=False, expected_status=200):
        agent = approval["catalog_agent_id"]
        path = f"/v1/agents/{agent}/runtime-bindings"
        body = {"enrollment_id": self.enrollment, "grant": approval["grant"], "binding": {
            "runtime_origin": self.origin, "a2a_endpoint": self.origin + "/a2a", "key_id": RUNTIME_ORIGIN,
            "key_jwk": self.jwk, "generation": 1, "service_epoch": 7,
        }}
        signature = _jws(self.private_pem, RUNTIME_ORIGIN, {
            "method": "POST", "path": path, "audience": "kiwi-catalog",
            "body_digest": canonical_digest(body), "enrollment_id": self.enrollment,
            "grant_hash": hashlib.sha256(approval["grant"].encode()).hexdigest(),
            "catalog_agent_id": agent, "key_id": RUNTIME_ORIGIN, "key_thumbprint": self.thumbprint,
            "runtime_origin": self.origin, "a2a_endpoint": self.origin + "/a2a", "generation": 1,
            "service_epoch": 7, "authorization_epoch": approval["authorization_epoch"],
            "exp": (datetime.now(UTC) + timedelta(seconds=30)).isoformat(),
        })

        def respond(url, payload, *, timeout):
            self.assertEqual(url, self.origin + "/.well-known/kiwi-binding-challenge")
            if cancel_during:
                self.cancel()
            if suspend_during:
                self.set_owner(active=False)
            header = _b64url(json.dumps({"alg": "EdDSA", "kid": RUNTIME_ORIGIN}).encode())
            fields = {**payload, "key_id": RUNTIME_ORIGIN, "purpose": "kiwi-binding-challenge",
                      "nonce": "fixture-" + os.urandom(16).hex()}
            signed = header + "." + _b64url(json.dumps(fields).encode())
            response = {**payload, "key_id": RUNTIME_ORIGIN,
                        "signature": signed + "." + _b64url(self.private_key.sign(signed.encode()))}
            return FetchResult(url=url, status_code=200, body=json.dumps(response), fetched_at=time.time())

        with mock.patch.object(ProfileFetcher, "post_json", side_effect=respond) as challenge:
            status, result = _call(self.app, "POST", path, body, signature=signature)
            self.assertEqual(status, expected_status, result)
            self.assertEqual(challenge.call_count, int(cancel_during or suspend_during or expected_status == 200))
        return result

    def test_freeze_during_challenge_stops_commit_and_restore_reuses_the_same_approval(self):
        self.receipt()
        approval = self.poll()
        self.bind(approval, suspend_during=True, expected_status=403)
        self.bind(approval, expected_status=403)
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from runtime_bindings").fetchone())
            self.assertEqual(conn.execute("select status from enrollments where enrollment_id=?",
                                          (self.enrollment,)).fetchone()[0], "authorized")
        self.set_owner()
        self.assertEqual(self.bind(approval)["status"], "bound")

    def test_first_card_is_the_approved_content_and_activation_rechecks_its_owner(self):
        self.receipt()
        approval = self.poll()
        binding = self.bind(approval)
        agent = approval["catalog_agent_id"]
        base = {"agent_id": agent, "binding_id": binding["binding_id"], "expected_revision": 0}
        fields = {**base, "generation": 1, "card_digest": self.approval["card_digest"]}

        def create(card, expected):
            publication = {**fields, "schema_version": "0.1.2", "wire_profile": "a2a-1.0", "agent_card": card}
            status, result = _call(self.app, "POST", f"/v1/agents/{agent}/card-publications",
                                   {"publication": publication}, signature=_jws(self.private_pem, RUNTIME_ORIGIN, fields))
            self.assertEqual(status, expected, result)
            return result

        create({**self.preview, "name": "Unapproved name"}, 409)
        self.set_owner(verified=False)
        create(self.preview, 409)
        self.set_owner()
        version = create(self.preview, 200)["card_revision"]
        self.assertEqual(version, 1)

        def activate(expected):
            data = {**base, "card_revision": version}
            status, result = _call(self.app, "POST", f"/v1/agents/{agent}/publish",
                                   data, signature=_jws(self.private_pem, RUNTIME_ORIGIN, data))
            self.assertEqual(status, expected, result)

        self.set_owner(active=False)
        activate(409)
        self.set_owner()
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from card_publications where catalog_agent_id=?", (agent,)).fetchone())
            conn.execute("update agent_card_versions set canonical_bytes=? where catalog_agent_id=?",
                         (json.dumps({**self.preview, "name": "Modified"}), agent))
        activate(409)
        with db_session(self.db_path) as conn:
            conn.execute("update agent_card_versions set canonical_bytes=? where catalog_agent_id=?",
                         (json.dumps(self.preview), agent))
        activate(200)
        with db_session(self.db_path) as conn:
            self.assertEqual(conn.execute("select status from enrollments where enrollment_id=?",
                                          (self.enrollment,)).fetchone()[0], "published")
            self.assertEqual(conn.execute("select count(*) from audit_events where event='store_opening_approved'").fetchone()[0], 1)

    def staged_store(self, *, managed=False):
        if not managed:
            self.receipt()
        grant = self.poll()
        agent = grant["catalog_agent_id"]
        binding = self.bind(grant)["binding_id"]
        fields = {"agent_id": agent, "binding_id": binding, "expected_revision": 0,
                  "generation": 1, "card_digest": self.approval["card_digest"]}
        publication = {**fields, "schema_version": "0.1.2", "wire_profile": "a2a-1.0",
                       "agent_card": self.preview}
        path = f"/v1/agents/{agent}"
        status, response = _call(self.app, "POST", path + "/card-publications",
                                 {"publication": publication}, signature=_jws(self.private_pem, RUNTIME_ORIGIN, fields))
        self.assertEqual(status, 200, response)
        activate = {"agent_id": agent, "binding_id": binding, "expected_revision": 0,
                    "card_revision": response["card_revision"]}
        return agent, binding, activate

    def test_cancel_after_card_staging_retains_history_but_stops_activation(self):
        agent, binding, activate = self.staged_store()
        self.notice()
        self.cancel()
        status, _ = _call(self.app, "POST", f"/v1/agents/{agent}/publish", activate,
                          signature=_jws(self.private_pem, RUNTIME_ORIGIN, activate))
        self.assertIn(status, (403, 409))
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from card_publications").fetchone())
            self.assertEqual(conn.execute("select count(*) from agent_card_versions where catalog_agent_id=?",
                                          (agent,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("select status from runtime_bindings where binding_id=?",
                                          (binding,)).fetchone()[0], "revoked")

    def published_store(self):
        agent, binding, activate = self.staged_store()
        path = f"/v1/agents/{agent}"
        status, response = _call(self.app, "POST", path + "/publish", activate,
                                 signature=_jws(self.private_pem, RUNTIME_ORIGIN, activate))
        self.assertEqual(status, 200, response)
        # A normal store must still work after the one-shot opening receipt is gone.
        (Path(self.directory.name) / (self.enrollment + ".json")).unlink()
        with db_session(self.db_path) as conn:
            conn.execute("update enrollments set grant_expires_at='2000-01-01' where enrollment_id=?",
                         (self.enrollment,))
        return agent, binding

    def test_status_cannot_offer_a_different_account_the_original_opening(self):
        from kiwi_catalog.services.connector_identity import issue_merchant_token
        from tests.test_service_status import _call as read_status

        self.published_store()
        owner_id = self.approval["account_id"]
        with db_session(self.db_path) as conn:
            other = conn.execute(
                "insert into merchant_accounts(email,password_hash,merchant_name,merchant_id,status,"
                "email_verified,created_at,updated_at) values(?,?,?,?, 'active',1,?,?)",
                ("isolated-second@example.test", "fixture", "same store", self.merchant_id,
                 datetime.now(UTC).isoformat(), datetime.now(UTC).isoformat()),
            ).lastrowid
            def issue(account):
                return "Bearer " + issue_merchant_token(
                    conn, account_id=account, merchant_id=self.merchant_id, scope="catalog:read",
                    now=datetime.now(UTC).replace(microsecond=0).isoformat(),
                )["access_token"]
            original, alternate = issue(owner_id), issue(other)
        for token, expected in [(original, "recoverable"), (alternate, "unverified"), (original, "recoverable")]:
            status, data = read_status(self.app, token)
            self.assertEqual(status, 200)
            self.assertEqual(data["catalog_store_state"], expected)
            self.assertEqual("binding_ref" in data["card"], token == original)
            if token == alternate:
                self.assertNotIn("agent_id", data["card"])
                self.assertEqual(data["card"]["origin"], "")

    def test_published_store_keeps_original_owner_across_account_changes_and_retries(self):
        from kiwi_catalog.listings.contracts import validate_publish_payload
        from tests.test_listings_binding_auth import _call_route

        agent, binding = self.published_store()
        original = self.approval["account_id"]

        def request(method, path, body, idem, **extra):
            fields = {"agent_id": agent, "binding_id": binding, "merchant_id": self.merchant_id,
                      "method": method, "path": path, "audience": "kiwi-catalog", "key_id": RUNTIME_ORIGIN,
                      "exp": (datetime.now(UTC) + timedelta(seconds=60)).isoformat(), **extra}
            if idem:
                fields["idempotency_key"] = idem
            return _call_route(self.app, method, path, body, _jws(self.private_pem, RUNTIME_ORIGIN, fields),
                               idem, query_string="limit=20" if method == "GET" else "")

        def publish(ref):
            body = {"owner_agent_id": agent, "merchant_id": self.merchant_id, "source_product_ref": ref,
                    "listing_type": "product", "title": "Opening owner example", "category": "test-products",
                    "regions": ["CN"], "attributes": {"size": "1"}}
            return request("POST", "/v1/listings/publish", body, "store-owner-" + ref,
                           listing_digest=canonical_digest(validate_publish_payload(body)))

        def read():
            query = {"limit": 20, "cursor": "", "freshness_state": ""}
            return request("GET", f"/v1/agents/{agent}/listings", None, "", query_digest=canonical_digest(query))

        status, first = publish("A")
        self.assertEqual(status, 200, first)
        listing = first["listing"]["listing_id"]

        def withdraw():
            return request("POST", f"/v1/listings/{listing}/withdraw", {}, "opening-withdraw",
                           listing_id=listing, body_digest=canonical_digest({}))

        def activate():
            data = {"agent_id": agent, "binding_id": binding, "card_revision": 1, "expected_revision": 1}
            return _call(self.app, "POST", f"/v1/agents/{agent}/publish", data,
                         signature=_jws(self.private_pem, RUNTIME_ORIGIN, data))

        def bound_account():
            return request("GET", f"/v1/agents/{agent}/bound-account", None, "",
                           catalog_agent_id=agent, runtime_origin=self.origin, service_epoch=7,
                           body_digest=canonical_digest({}))

        def heartbeat():
            return request("POST", f"/v1/agent-catalog/agents/{agent}/heartbeat", {}, "")

        def signal():
            body = {"event": "saved", "listing_id": "", "digest": ""}
            return request("POST", f"/v1/agents/{agent}/launch-signals", body, "", body_digest=canonical_digest(body))

        self.assertEqual(read()[0], 200)
        with db_session(self.db_path) as conn:
            conn.execute("update merchant_accounts set account_id=? where account_id=?", (original + 500, original))
        for name, op, code in [
            ("read", read, 403), ("replay", lambda: publish("A"), 403),
            ("new", lambda: publish("B"), 403), ("withdraw", withdraw, 403),
            ("bound account", bound_account, 403), ("activate", activate, 403), ("heartbeat", heartbeat, 403), ("signal", signal, 403),
        ]:
            with self.subTest(operation=name):
                status, body = op()
                self.assertEqual(status, code)
                self.assertNotIn(listing, json.dumps(body))
        with db_session(self.db_path) as conn:
            conn.execute("update merchant_accounts set account_id=? where account_id=?", (original, original + 500))
            rows = conn.execute("select listing_id, publication_state from commerce_listings where merchant_id=?",
                                (self.merchant_id,)).fetchall()
            self.assertEqual([tuple(row) for row in rows], [(listing, "ACTIVE")])
        for flags in ({"verified": False}, {"active": False}):
            self.set_owner(**flags)
            self.assertEqual(read()[0], 403)
            self.assertEqual(publish("A")[0], 403)
            self.assertEqual(withdraw()[0], 403)
            self.assertEqual(activate()[0], 403)
        self.set_owner()
        self.assertEqual(read()[0], 200)
        self.assertEqual(bound_account()[0], 200)
        self.assertEqual(heartbeat()[0], 200)
        self.assertEqual(signal()[0], 200)
        self.assertTrue(publish("A")[1]["idempotent"])
        self.assertEqual(activate()[0], 200)
        self.assertEqual(withdraw()[0], 200)
        self.assertEqual(publish("B")[0], 200)
        with db_session(self.db_path) as conn:
            conn.execute("update enrollments set status='canceled', authorization_epoch=authorization_epoch+1 "
                         "where enrollment_id=?", (self.enrollment,))
        self.assertEqual(read()[0], 403)
        self.assertEqual(activate()[0], 403)
        self.assertEqual(heartbeat()[0], 403)
        self.assertEqual(signal()[0], 403)

    center = "/v1/accounts/store-openings"

    def opening_request(self):
        return {"request_id": "test-request-00001",
                "profile": {"name": self.preview["name"], "organization": "Test Merchant",
                            "version": self.preview["version"], "description": self.preview["description"]},
                "batch": {"digest": "sha256:" + "b" * 64, "rows": 2}}

    def owner_post(self, path, body, status=200):
        response = self.client.post(self.center + path, headers={"origin": "https://catalog.test"}, json=body)
        self.assertEqual(response.status_code, status, response.text[:300])
        return response.json()

    def start_opening(self, confirm=True):
        view = self.owner_post("", self.opening_request())
        self.opening = "/" + view["opening_id"]
        self.confirmation = {"intent_digest": view["intent_digest"]}
        if confirm:
            return self.owner_post(self.opening + "/confirm", self.confirmation)
        return view

    def test_paused_intake_preserves_existing_consent_and_withdrawal(self):
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_INTAKE_PAUSED": "1"}):
            self.owner_post("", self.opening_request(), 409)
            self.assertEqual(self.client.get(self.center + "/current").status_code, 404)
            with db_session(self.db_path) as conn:
                for table in ("opening_intents", "opening_consents", "opening_audit"):
                    self.assertEqual(conn.execute(f"select count(*) from {table}").fetchone()[0], 0)

        first = self.start_opening(False)
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_INTAKE_PAUSED": "1"}):
            self.assertEqual(self.owner_post("", self.opening_request()), first)
            self.owner_post("", {**self.opening_request(), "batch": {"digest": "sha256:" + "f" * 64, "rows": 1}}, 409)
            self.owner_post(self.opening + "/confirm", self.confirmation, 409)
            self.assertEqual(self.client.get(self.center + self.opening).json(), first)
            with db_session(self.db_path) as conn:
                self.assertEqual(conn.execute("select count(*) from opening_consents").fetchone()[0], 0)
                self.assertEqual(conn.execute("select count(*) from opening_audit").fetchone()[0], 1)

        with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_INTAKE_PAUSED": "0"}):
            confirmed = self.owner_post(self.opening + "/confirm", self.confirmation)
        self.assertEqual(confirmed["status"], "awaiting_deployment")
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_INTAKE_PAUSED": "1"}):
            self.assertEqual(self.owner_post("", self.opening_request()), confirmed)
            self.assertEqual(self.owner_post(self.opening + "/confirm", self.confirmation), confirmed)
            self.assertEqual(self.client.get(self.center + "/current").json(), confirmed)
            self.assertEqual(self.owner_post(self.opening + "/cancel", self.confirmation)["status"], "canceled")
            self.owner_post("", {**self.opening_request(), "request_id": "test-request-00002"}, 409)
            with db_session(self.db_path) as conn:
                self.assertEqual(conn.execute("select count(*) from opening_audit").fetchone()[0], 3)

    def test_pausing_intake_does_not_abandon_a_confirmed_installation(self):
        self.prepare_installation()
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_INTAKE_PAUSED": "1"}):
            self.assertEqual(self.deliver(), "recorded")
            self.assertEqual(self.scan(), {"next": 0, "issued": 1})
            self.assertEqual(self.scan(), {"next": 0})
            self.assertEqual(self.opening_status(), "issued")
            self.assertEqual(self.owner_post(self.opening + "/cancel", self.confirmation)["status"], "canceled")
            self.assertNotIn("grant", self.poll(expected_status=409))

    def test_invalid_intake_setting_rejects_new_confirmation_but_keeps_owner_cancel(self):
        self.start_opening(False)
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_INTAKE_PAUSED": "unexpected"}):
            self.owner_post(self.opening + "/confirm", self.confirmation, 409)
            self.assertEqual(self.owner_post(self.opening + "/cancel", self.confirmation)["status"], "canceled")
            self.owner_post("", {**self.opening_request(), "request_id": "test-request-00002"}, 409)

    def test_opening_resumes_exact_request_and_prevents_parallel_shop(self):
        first = self.start_opening(False)
        self.assertEqual(first["status"], "awaiting_consent")
        self.assertEqual(self.owner_post("", self.opening_request()), first)
        self.assertEqual(self.client.get(self.center + "/current").json(), first)
        self.owner_post("", {**self.opening_request(), "batch": None}, 400)
        self.owner_post("", {**self.opening_request(), "request_id": "test-request-00002"}, 409)
        self.owner_post("", {**self.opening_request(), "batch": {**first["batch"], "rows": 4}}, 409)
        self.owner_post(self.opening + "/confirm", {"intent_digest": "other"}, 409)
        confirmed = self.owner_post(self.opening + "/confirm", self.confirmation)
        self.assertEqual(confirmed["status"], "awaiting_deployment")
        self.assertEqual(self.owner_post(self.opening + "/confirm", self.confirmation), confirmed)
        self.assertEqual(self.owner_post("", self.opening_request()), confirmed)
        self.assertEqual(self.poll()["error"], "authorization_pending")
        for _ in range(2):
            self.assertEqual(self.owner_post(self.opening + "/cancel", self.confirmation)["status"], "canceled")
        self.owner_post(self.opening + "/confirm", self.confirmation, 409)
        self.assertEqual(self.owner_post("", self.opening_request())["status"], "canceled")
        with db_session(self.db_path) as conn:
            self.assertEqual(conn.execute("select count(*) from opening_audit").fetchone()[0], 3)

    def prepare_worker(self, *, confirm=True):
        self.store_preview(self.signature, provider={"organization": "Test Merchant"},
                           capabilities={"extendedAgentCard": True, "extensions": [
                               {"uri": self.origin + "/a2a/extensions/negotiation/1.0", "required": False}]},
                           defaultInputModes=["text"], defaultOutputModes=["text"],
                           security=[{"scheme": "kiwi-signature"}])
        view = self.start_opening(confirm)
        self.host = Ed25519PrivateKey.generate()
        artifact = "sha256:" + "d" * 64
        os.environ["KIWI_CATALOG_OPENING_ARTIFACT_DIGEST"] = artifact
        os.environ["KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX"] = self.host.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw).hex()
        now = int(time.time())
        self.evidence = {k: v for k, v in self.approval.items() if k != "actions"}
        self.evidence.update({"purpose": "kiwi.workbuddy-deployment.v1", "opening_id": view["opening_id"],
                              "intent_digest": view["intent_digest"], "deployment_id": "isolated-deployment",
                              "inventory_scope": "account", "inventory_complete": True, "prior_stores": 0,
                              "control_verified": True, "installed": True, "artifact_digest": artifact,
                              "running_digest": artifact, "issued_at": now, "expires_at": now + 180})

    def issue(self, host=None, sign=None, **updates):
        from kiwi_catalog.services.opening_issuer import issue

        document = {**self.evidence, **updates}
        signature = (host or self.host).sign(canonical_bytes(document)).hex()
        return issue(self.db_path, document, signature, sign=sign or self.signer.sign)

    def opening_status(self):
        response = self.client.get(self.center + self.opening)
        self.assertEqual(response.status_code, 200)
        for private in ("grant", "signature", "enrollment_id", "app_id", "deployment_id", "runtime_origin"):
            self.assertNotIn(private, response.json())
        return response.json()["status"]

    def test_center_verifies_issues_consumes_and_publishes_without_receipt_files(self):
        self.prepare_worker()
        self.assertEqual(self.issue(), "issued")
        self.assertEqual(self.issue(sign=mock.Mock(side_effect=AssertionError)), "issued")
        self.assertEqual(self.opening_status(), "issued")
        with self.assertRaises(ConflictError):
            self.issue(deployment_id="other")
        agent, _, activate = self.staged_store(managed=True)
        self.assertEqual(self.issue(), "consumed")
        self.assertEqual(self.opening_status(), "bound")
        status, _ = _call(self.app, "POST", f"/v1/agents/{agent}/publish", activate,
                          signature=_jws(self.private_pem, RUNTIME_ORIGIN, activate))
        self.assertEqual(status, 200)
        self.assertEqual(self.opening_status(), "published")
        self.owner_post(self.opening + "/cancel", self.confirmation, 409)
        with db_session(self.db_path) as conn:
            self.assertEqual([r[0] for r in conn.execute("select event from opening_audit order by rowid")],
                             ["created", "confirmed", "verified", "issued", "consumed"])
            self.assertEqual(conn.execute("select count(*) from card_publications").fetchone()[0], 1)
            self.assertEqual(conn.execute("select count(*) from commerce_listings").fetchone()[0], 0)

    def test_center_rejects_untrusted_evidence_and_wrong_runtime(self):
        self.prepare_worker()
        with self.assertRaises(ValidationError):
            self.issue(host=self.signer)
        with self.assertRaises(ValidationError):
            self.issue(sign=self.host.sign)
        for changes in ({"app_id": "other"}, {"intent_digest": "other"}, {"account_id": 999999},
                        {"merchant_id": "other"}, {"running_digest": "sha256:" + "f" * 64},
                        {"prior_stores": 1}, {"prior_stores": False}, {"inventory_complete": False},
                        {"inventory_scope": "device"}, {"installed": False}, {"control_verified": False},
                        {"generation": True}, {"key_thumbprint": "other"}, {"audience": "https://other.test"},
                        {"expires_at": self.evidence["issued_at"] + 301}, {"expires_at": int(time.time())},
                        {"actions": ["excel:publish"]}):
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                self.issue(**changes)
        self.receipt()
        self.assertEqual(self.poll()["error"], "authorization_pending")
        with db_session(self.db_path) as conn:
            self.assertFalse(conn.execute("select 1 from deployment_evidence").fetchone())
        self.assertEqual(self.issue(), "issued")
        with db_session(self.db_path) as conn:
            conn.execute("update deployment_evidence set evidence_digest='changed'")
        self.assertEqual(self.poll()["error"], "authorization_pending")

    def test_center_cannot_approve_a_different_public_profile_even_with_host_signature(self):
        self.prepare_worker()
        self.store_preview(self.signature, **{**self.preview, "description": "unapproved"})
        with self.assertRaises(ValidationError):
            self.issue(card_digest=self.approval["card_digest"])

    def test_center_requires_active_owner_and_confirmation_and_rechecks_history(self):
        self.prepare_worker(confirm=False)
        with self.assertRaises(ConflictError):
            self.issue()
        self.owner_post(self.opening + "/confirm", self.confirmation)
        self.set_owner(active=False)
        with self.assertRaises(ConflictError):
            self.issue()
        self.set_owner()
        self._create_legacy_binding()
        with self.assertRaises(ConflictError):
            self.issue()
        self.assertEqual(self.poll()["error"], "authorization_pending")

    def test_center_cancel_before_poll_prevents_consumption_after_restart(self):
        self.prepare_worker()
        self.issue()
        self.owner_post(self.opening + "/cancel", self.confirmation)
        self.assertEqual(self.opening_status(), "canceled")
        self.receipt()
        self.poll(409)
        self.check_opening("canceled")
        with self.assertRaises(ConflictError):
            self.issue()

    def test_center_cancel_after_bind_stops_publication(self):
        self.prepare_worker()
        self.issue()
        agent, binding, activate = self.staged_store(managed=True)
        self.owner_post(self.opening + "/cancel", self.confirmation)
        status, _ = _call(self.app, "POST", f"/v1/agents/{agent}/publish", activate,
                          signature=_jws(self.private_pem, RUNTIME_ORIGIN, activate))
        self.assertIn(status, (403, 409))
        with db_session(self.db_path) as conn:
            self.assertEqual(conn.execute("select status from runtime_bindings where binding_id=?",
                                          (binding,)).fetchone()[0], "revoked")

    def test_center_cookie_origin_and_other_owner_on_both_transports(self):
        from kiwi_catalog.api.app import create_catalog_app
        from kiwi_catalog.services.accounts import create_session
        from tests.test_cloud_binding import _call_full

        self.start_opening(False)
        with db_session(self.db_path) as conn:
            now = datetime.now(UTC).isoformat()
            other = conn.execute(
                "insert into merchant_accounts(email,password_hash,merchant_name,merchant_id,status,"
                "email_verified,created_at,updated_at) values(?,?,?,?, 'active',1,?,?)",
                ("second@example.test", "unused", "other", self.merchant_id, now, now),
            ).lastrowid
            token = create_session(conn, other)
        with mock.patch("kiwi_catalog.api.app.FastAPI", None):
            fallback = create_catalog_app(self.db_path)
        path = self.center + self.opening
        owner = (b"cookie", ("kiwi_session=" + self.client.cookies["kiwi_session"]).encode())
        alt = (b"cookie", ("kiwi_session=" + token).encode())
        origin = (b"origin", b"https://catalog.test")
        for app in (self.app, fallback):
            for headers, status in [([alt, origin], 404), ([owner], 403), ([owner, (b"origin", b"https://other.test")], 403)]:
                self.assertEqual(_call_full(app, "POST", path + "/confirm", self.confirmation,
                                            extra_headers=headers)[0], status)
            self.assertEqual(_call_full(app, "GET", path, extra_headers=[alt])[0], 404)
            self.assertEqual(_call_full(app, "GET", path, extra_headers=[owner])[0], 200)
            self.assertIn(_call_full(app, "POST", path + "/confirm",
                                     {**self.confirmation, "_cookie": owner[1].decode()},
                                     extra_headers=[origin])[0], (400, 401, 403))
        with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_INTAKE_PAUSED": "1"}):
            self.assertEqual(_call_full(fallback, "POST", path + "/confirm", self.confirmation,
                                        extra_headers=[owner, origin])[0], 409)
        self.assertEqual(self.opening_status(), "awaiting_consent")
        self.assertEqual(_call_full(fallback, "POST", path + "/confirm", self.confirmation,
                                    extra_headers=[owner, origin])[0], 200)

    def test_center_concurrent_create_and_issue_have_one_durable_result(self):
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.owner_post("", self.opening_request()), range(4)))
        self.assertEqual(len({item["opening_id"] for item in results}), 1)
        self.prepare_worker()
        signer = mock.Mock(wraps=self.signer.sign)
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(lambda _: self.issue(sign=signer), range(4))), ["issued"] * 4)
        signer.assert_called_once()
        with db_session(self.db_path) as conn:
            self.assertEqual(conn.execute("select count(*) from opening_intents").fetchone()[0], 1)
            self.assertEqual(conn.execute("select count(*) from deployment_evidence").fetchone()[0], 1)

    def test_center_expired_consent_or_approval_never_renews_on_retry(self):
        self.prepare_worker()
        self.issue()
        with mock.patch("time.time", return_value=self.evidence["expires_at"] + 1):
            self.assertEqual(self.issue(), "expired")
            self.assertEqual(self.opening_status(), "expired")
            self.owner_post(self.opening + "/confirm", self.confirmation, 409)
        with db_session(self.db_path) as conn:
            conn.execute("update opening_consents set expires_at=0")
        self.assertEqual(self.poll()["error"], "authorization_pending")
        with self.assertRaises(ConflictError):
            self.issue()
        self.assertEqual(self.owner_post(self.opening + "/cancel", self.confirmation)["status"], "canceled")

    def test_center_audit_failure_rolls_back_seal_and_allows_retry(self):
        self.prepare_worker()
        with mock.patch("kiwi_catalog.services.opening_issuer.audit", side_effect=RuntimeError("test fault")):
            with self.assertRaises(RuntimeError):
                self.issue()
        self.assertEqual(self.opening_status(), "awaiting_deployment")
        self.assertEqual(self.poll()["error"], "authorization_pending")
        self.assertEqual(self.issue(), "issued")
        grant = self.poll()
        self.assertEqual(grant["grant"], self.poll()["grant"])
        self.assertEqual(set(grant["scopes"]), {"runtime:bind", "card:publish", "heartbeat"})
        self.assertEqual(self.opening_status(), "authorized")

    def test_center_unlinked_intent_is_pending_without_portal_or_identity_disclosure(self):
        from kiwi_catalog.services.connector_identity import issue_merchant_token
        from tests.test_service_status import _call as read_status

        self.start_opening()
        with db_session(self.db_path) as conn:
            token = issue_merchant_token(
                conn, account_id=self.approval["account_id"], merchant_id=self.merchant_id, scope="catalog:read",
                now=datetime.now(UTC).replace(microsecond=0).isoformat(),
            )["access_token"]
        status, reply = read_status(self.app, "Bearer " + token)
        self.assertEqual(status, 200)
        self.assertEqual(reply["catalog_store_state"], "pending")
        self.assertEqual(reply["onboarding"]["authorization_url"], "")
        self.assertNotIn(self.opening[1:], json.dumps(reply))
        self.assertEqual(reply["opening_ref"], canonical_digest([
            "kiwi.opening-resume.v1", self.merchant_id, self.opening[1:], self.confirmation["intent_digest"],
        ]))
        with db_session(self.db_path) as conn:
            conn.execute("update opening_consents set expires_at=0")
        self.assertNotIn("opening_ref", read_status(self.app, "Bearer " + token)[1])

    def test_center_never_accepts_caller_targets_or_stores_private_file_data(self):
        for field in ["merchant_id", "account_id", "app_id", "runtime_origin", "file_path", "evidence", "signature"]:
            self.owner_post("", {**self.opening_request(), field: "not-allowed"}, 400)
        for batch in ({"digest": "test", "rows": 1}, {**self.opening_request()["batch"], "rows": True},
                      {**self.opening_request()["batch"], "cells": ["private"]}):
            self.owner_post("", {**self.opening_request(), "batch": batch}, 400)
        self._create_legacy_binding()
        self.owner_post("", self.opening_request(), 409)
        with db_session(self.db_path) as conn:
            conn.execute("update runtime_bindings set status='revoked'")
        self.owner_post("", self.opening_request(), 409)

    def test_center_migration_64_preserves_existing_store_and_is_repeatable(self):
        from kiwi_catalog.db.migrations import CURRENT_SCHEMA_VERSION, run_migrations

        self._create_legacy_binding()
        with db_session(self.db_path) as conn:
            before = tuple(conn.execute("select * from runtime_bindings").fetchone())
            for table in ("opening_installations", "deployment_evidence", "opening_consents", "opening_audit",
                          "opening_intents", "workbuddy_account_links"):
                conn.execute("drop table " + table)
            conn.execute("pragma user_version=64")
            for _ in range(2):
                run_migrations(conn)
                # 64 是历史起点；断言的是当前迁移终点（随新增迁移前移）。
                self.assertEqual(conn.execute("pragma user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
                self.assertEqual(tuple(conn.execute("select * from runtime_bindings").fetchone()), before)
                self.assertEqual(conn.execute("select count(*) from opening_intents").fetchone()[0], 0)

    def test_center_allows_opening_without_excel_and_marks_owner_response_private(self):
        request = self.opening_request()
        del request["batch"]
        response = self.client.post(self.center, json=request, headers={"origin": "https://catalog.test"})
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.json()["batch"])
        self.assertNotIn("__no_store__", response.json())
        self.assertIn("no-store", response.headers["cache-control"])
        self.owner_post("", {**request, "profile": {**request["profile"],
                          "description": "https://example.test/?sharecode=private"}}, 400)

    def test_center_connector_only_correlates_a_confirmed_unassigned_original(self):
        from kiwi_catalog.services.connector_identity import issue_merchant_token
        from tests.test_service_status import _call as read_status

        self.prepare_worker(confirm=False)
        with db_session(self.db_path) as conn:
            token = issue_merchant_token(
                conn, account_id=self.approval["account_id"], merchant_id=self.merchant_id, scope="catalog:read",
                now=datetime.now(UTC).replace(microsecond=0).isoformat(),
            )["access_token"]

        def status():
            response, result = read_status(self.app, "Bearer " + token)
            self.assertEqual(response, 200)
            self.assertEqual(result["catalog_store_state"], "pending")
            return result

        self.assertNotIn("opening_ref", status())
        self.owner_post(self.opening + "/confirm", self.confirmation)
        self.assertIn("opening_ref", status())
        self.issue(issued_at=int(time.time()))
        self.assertNotIn("opening_ref", status())

    def test_center_preserves_original_app_after_pre_bind_withdrawal(self):
        self.prepare_worker()
        self.issue()
        self.owner_post(self.opening + "/cancel", self.confirmation)
        request = {**self.opening_request(), "request_id": "test-request-00002"}
        view = self.owner_post("", request)
        self.owner_post("/" + view["opening_id"] + "/confirm", {"intent_digest": view["intent_digest"]})
        self.enrollment = "enr_another"
        self._insert_enrollment(enrollment_id=self.enrollment, status="ready_for_authorization")
        self.store_preview(self.signature, **self.preview)
        with self.assertRaisesRegex(ConflictError, "original application"):
            self.issue(opening_id=view["opening_id"], intent_digest=view["intent_digest"],
                       enrollment_id=self.enrollment, deployment_id="second-deployment", issued_at=int(time.time()))

    def test_center_freezes_visible_sheet_without_disclosing_worksheet_names(self):
        request = self.opening_request()
        batch = request["batch"]
        for invalid in (True, 0, -1, 129, "2", 1.5, None):
            self.owner_post("", {**request, "batch": {**batch, "visible_sheet": invalid}}, 400)
        self.owner_post("", {**request, "batch": {**batch, "worksheet": "private"}}, 400)
        selected = {**request, "batch": {**batch, "visible_sheet": 2}}
        original = self.owner_post("", selected)
        self.assertEqual(original["batch"], selected["batch"])
        self.assertEqual(original["request_ref"], canonical_digest([
            "kiwi.opening-request.v1", self.merchant_id, request["request_id"],
        ]))
        self.assertNotIn("request_id", original)
        self.owner_post("", {**request, "batch": {**batch, "visible_sheet": 1}}, 409)
        self.owner_post("", request, 409)
        self.assertEqual(self.client.get(self.center + "/current").json(), original)

    def prepare_installation(self):
        self.prepare_worker()
        self.installation = {k: v for k, v in self.evidence.items()
                             if k not in {"account_id", "opening_id", "enrollment_id", "intent_digest"}}
        self.installation["purpose"] = "kiwi.workbuddy-installation.v1"
        self.installation["opening_ref"] = canonical_digest([
            "kiwi.opening-resume.v1", self.merchant_id, self.opening[1:], self.confirmation["intent_digest"],
        ])
        # The original unit fixture creates a sample device before registration.
        # Put its timestamp after the protected consent, as in real bootstrapping.
        with db_session(self.db_path) as conn:
            conn.execute("update enrollments set created_at=? where enrollment_id=?",
                         (datetime.fromtimestamp(self.evidence["issued_at"], UTC).isoformat(), self.enrollment))

    def deliver(self, signer=None, **changes):
        from kiwi_catalog.services.opening_installation import record_installation

        body = {**self.installation, **changes}
        signature = (signer or self.host).sign(canonical_bytes(body)).hex()
        return record_installation(self.db_path, body, signature)

    def scan(self, sign=None, **kwargs):
        from kiwi_catalog.services.opening_installation import process_pending

        return process_pending(self.db_path, sign=sign or self.signer.sign, **kwargs)

    def test_installation_first_matches_after_new_device_and_replay_without_caller_device_id(self):
        self.prepare_installation()
        with db_session(self.db_path) as conn:
            conn.execute("delete from enrollments where enrollment_id=?", (self.enrollment,))
        self.assertEqual(self.deliver(), "recorded")
        self.assertEqual(self.deliver(), "recorded")
        self.assertEqual(self.opening_status(), "awaiting_device")
        self.assertEqual(self.scan(), {"next": 0, "awaiting_device": 1})
        self.device, self.digest = self._insert_enrollment(enrollment_id=self.enrollment, status="ready_for_authorization")
        self.store_preview(self.signature, **self.preview)
        self.assertEqual(self.poll()["error"], "authorization_pending")
        self.assertEqual(self.scan(), {"next": 0, "issued": 1})
        self.assertEqual(self.scan(), {"next": 0})
        grant = self.poll()
        self.assertEqual(grant["merchant_id"], self.merchant_id)
        self.assertEqual(self.poll()["grant"], grant["grant"])
        self.bind(grant)
        self.assertEqual(self.deliver(), "recorded")
        self.assertEqual(self.opening_status(), "bound")
        with db_session(self.db_path) as conn:
            saved = conn.execute("select receipt_json from opening_installations").fetchone()[0]
            for key in ("enrollment_id", "account_id", "opening_id", "intent_digest", "device_code", "password"):
                self.assertNotIn(key, json.loads(saved))
            self.assertEqual([x[0] for x in conn.execute("select event from opening_audit order by rowid")],
                             ["created","confirmed","installation_recorded","signing_requested","verified","issued","consumed"])

    def test_installation_rejects_wrong_reservation_scope_artifact_and_extra_identifiers(self):
        self.prepare_installation()
        for update in ({"merchant_id":"another"}, {"opening_ref":"sha256:"+"f"*64}, {"app_id":""},
                       {"inventory_complete":False}, {"prior_stores":False}, {"prior_stores":1},
                       {"control_verified":False}, {"installed":False}, {"inventory_scope":"task"},
                       {"running_digest":"sha256:"+"f"*64}, {"runtime_origin":self.origin+"/other"},
                       {"audience":"https://wrong.test"}, {"enrollment_id":self.enrollment},
                       {"account_id":self.approval["account_id"]}, {"access_token":"private"},
                       {"generation":True}, {"expires_at":int(time.time())+301},
                       {"issued_at":int(time.time())+10}, {"purpose":"kiwi.workbuddy-deployment.v1"}):
            with self.subTest(fields=list(update)), self.assertRaises((ConflictError, ValidationError)):
                self.deliver(**update)
        with self.assertRaises(ValidationError):
            self.deliver(self.signer)
        self.assertEqual(self.scan(), {"next":0})
        self.assertEqual(self.opening_status(), "awaiting_deployment")
        self.assertEqual(self.poll()["error"], "authorization_pending")

    def test_installation_cannot_be_replaced_or_bypassed_by_legacy_issuer(self):
        self.prepare_installation()
        self.deliver()
        for update in ({"deployment_id":"other"}, {"app_id":"other"}, {"runtime_origin":"https://b.app.workbuddy.host"},
                       {"key_thumbprint":"sha256:"+"a"*64}, {"expires_at":self.evidence["expires_at"]+1}):
            with self.subTest(fields=list(update)), self.assertRaises(ConflictError):
                self.deliver(**update)
        with self.assertRaises(ConflictError):
            self.issue()
        self.receipt()
        self.assertEqual(self.poll()["error"], "authorization_pending")
        self.assertEqual(self.scan(), {"next":0,"issued":1})

    def test_installation_canceled_before_grant_cannot_be_reused_or_recreated(self):
        self.prepare_installation()
        self.deliver()
        self.owner_post(self.opening+"/cancel", self.confirmation)
        self.assertEqual(self.scan(), {"next":0})
        with self.assertRaises(ConflictError):
            self.deliver()
        self.receipt()
        self.assertEqual(self.poll()["error"],"authorization_pending")
        self.assertEqual(self.opening_status(), "canceled")
        self.owner_post("", {**self.opening_request(),"request_id":"new-request-99999"},409)

    def test_installation_two_live_candidates_and_old_attempts_never_choose_latest(self):
        self.prepare_installation()
        self.deliver()
        with db_session(self.db_path) as conn:
            cols = [r[1] for r in conn.execute("pragma table_info(enrollments)")]
            original = dict(conn.execute("select * from enrollments where enrollment_id=?", (self.enrollment,)).fetchone())
            original.update(enrollment_id="enr_other",user_code="ABCD1234",device_code_hash="other")
            conn.execute("insert into enrollments("+",".join(cols)+") values("+",".join("?" for _ in cols)+")",
                         [original[c] for c in cols])
        self.assertEqual(self.scan(), {"next":0,"needs_review":1})
        self.assertEqual(self.opening_status(), "needs_review")
        with db_session(self.db_path) as conn:
            conn.execute("update enrollments set status='canceled' where enrollment_id='enr_other'")
        self.assertEqual(self.scan(), {"next":0,"needs_review":1})
        self.assertEqual(self.poll()["error"], "authorization_pending")

    def test_installation_key_rotation_expiry_account_changes_and_failed_commit_stop_worker(self):
        self.prepare_installation()
        self.deliver()
        self.set_owner(active=False)
        self.assertEqual(self.scan(), {"next":0,"needs_review":1})
        self.set_owner()
        self.assertEqual(self.client.get(self.center+self.opening).status_code,403)
        login = self.client.post("/v1/accounts/login", json={"email":self.owner,"password":"strong-password-123"})
        self.assertEqual(login.status_code,200)
        for setting in ("KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX", "KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX",
                        "KIWI_CATALOG_OPENING_ARTIFACT_DIGEST"):
            with mock.patch.dict(os.environ, {setting:""}):
                self.assertEqual(self.scan(), {"next":0,"needs_review":1})
        with mock.patch("time.time", return_value=self.installation["expires_at"]):
            self.assertEqual(self.opening_status(), "expired")
            self.assertEqual(self.scan(), {"next":0})
        with mock.patch("kiwi_catalog.services.opening_issuer.audit", side_effect=RuntimeError("test fault")):
            with self.assertRaises(RuntimeError):
                self.scan()
        self.assertEqual(self.opening_status(), "needs_review")
        self.assertEqual(self.poll()["error"], "authorization_pending")
        self.assertEqual(self.scan(), {"next":0,"issued":1})

    def test_installation_local_tamper_never_signs_and_no_private_receipt_leaks(self):
        self.prepare_installation()
        self.deliver()
        with db_session(self.db_path) as conn:
            conn.execute("update opening_installations set receipt_json=json_set(receipt_json,'$.installed',0)")
        self.assertEqual(self.scan(sign=mock.Mock(side_effect=AssertionError)), {"next":0,"needs_review":1})
        self.assertEqual(self.poll()["error"], "authorization_pending")
        view = self.client.get(self.center+self.opening).json()
        for key in ("opening_ref","app_id","signature","receipt_json","key_thumbprint","deployment_id","runtime_origin"):
            self.assertNotIn(key,view)

    def test_installation_concurrent_deliveries_and_worker_passes_issue_once(self):
        from concurrent.futures import ThreadPoolExecutor

        self.prepare_installation()
        sign = mock.Mock(wraps=self.signer.sign)
        with ThreadPoolExecutor(max_workers=3) as pool:
            self.assertEqual(list(pool.map(lambda _: self.deliver(), range(3))), ["recorded"]*3)
            list(pool.map(lambda _: self.scan(sign=sign), range(3)))
        sign.assert_called_once()
        self.assertEqual(self.opening_status(), "issued")
        self.assertEqual(self.scan(), {"next":0})
        for invalid in ({"after":-1},{"limit":0},{"limit":True},{"limit":101}):
            with self.assertRaises(ValidationError):
                self.scan(**invalid)

    def test_installation_wrong_approved_app_keeps_the_device_pending(self):
        self.prepare_installation()
        self.deliver(app_id="different-app")
        self.assertEqual(self.scan(sign=mock.Mock(side_effect=AssertionError)), {"next":0,"needs_review":1})
        self.assertEqual(self.poll()["error"], "authorization_pending")

    def test_opening_read_does_not_upgrade_to_writer_while_a_device_is_signing(self):
        self.start_opening()
        with db_session(self.db_path) as conn:
            conn.execute("begin immediate")
            conn.execute("update opening_consents set expires_at=0")
            self.assertEqual(self.opening_status(), "awaiting_deployment")
            conn.rollback()

    def test_installation_migration_from_65_preserves_already_issued_approval(self):
        from kiwi_catalog.db.migrations import CURRENT_SCHEMA_VERSION, run_migrations

        self.prepare_worker()
        self.issue()
        with db_session(self.db_path) as conn:
            before = tuple(conn.execute("select * from deployment_evidence").fetchone())
            conn.execute("drop index opening_enrollment_match")
            conn.execute("drop table opening_installations")
            conn.execute("drop table workbuddy_account_links")
            conn.execute("pragma user_version=65")
            run_migrations(conn)
            self.assertEqual(conn.execute("pragma user_version").fetchone()[0],CURRENT_SCHEMA_VERSION)
            self.assertEqual(tuple(conn.execute("select * from deployment_evidence").fetchone()),before)
            self.assertIsNone(conn.execute("select 1 from opening_installations").fetchone())
        self.assertEqual(self.poll()["merchant_id"], self.merchant_id)

    def test_installation_pending_reference_disappears_before_assignment_and_keeps_history_on_cancel(self):
        from kiwi_catalog.services.connector_identity import issue_merchant_token
        from tests.test_service_status import _call as read_status

        self.prepare_installation()
        with db_session(self.db_path) as conn:
            token = issue_merchant_token(
                conn, account_id=self.approval["account_id"], merchant_id=self.merchant_id, scope="catalog:read",
                now=datetime.now(UTC).replace(microsecond=0).isoformat(),
            )["access_token"]
        def current():
            code, body = read_status(self.app, "Bearer " + token)
            self.assertEqual(code,200)
            return body
        self.assertIn("opening_ref", current())
        self.deliver()
        self.assertEqual(current()["catalog_store_state"],"pending")
        self.assertNotIn("opening_ref",current())
        self.owner_post(self.opening+"/cancel", self.confirmation)
        self.assertEqual(current()["catalog_store_state"],"history")
        self.assertNotIn("opening_ref",current())

    def test_installation_preconsent_device_cannot_claim_owner_confirmation(self):
        self.prepare_installation()
        with db_session(self.db_path) as conn:
            conn.execute("update enrollments set created_at='2000-01-01T00:00:00+00:00'")
        self.deliver()
        self.assertEqual(self.scan(),{"next":0,"awaiting_device":1})
        self.assertEqual(self.poll()["error"],"authorization_pending")

    def test_signing_wait_does_not_lock_out_owner_withdrawal_or_allow_late_grant(self):
        self.prepare_installation()
        self.deliver()

        def delayed_sign(payload):
            self.assertEqual(self.opening_status(), "awaiting_device")
            self.assertEqual(self.scan(sign=mock.Mock(side_effect=AssertionError)), {"next":0,"busy":1})
            self.assertEqual(self.owner_post(self.opening+"/cancel", self.confirmation)["status"], "canceled")
            return self.signer.sign(payload)

        self.assertEqual(self.scan(sign=delayed_sign), {"next":0,"canceled":1})
        self.assertEqual(self.opening_status(), "canceled")
        self.assertEqual(self.poll()["error"], "authorization_pending")
        self.assertEqual(self.scan(), {"next":0})
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from deployment_evidence").fetchone())
            self.assertIsNone(conn.execute("select 1 from opening_audit where event in ('issued','consumed')").fetchone())

    def test_signing_rechecks_owner_and_card_after_wait(self):
        self.prepare_installation()
        self.deliver()

        def suspend(payload):
            self.set_owner(active=False)
            return self.signer.sign(payload)

        self.assertEqual(self.scan(sign=suspend),{"next":0,"needs_review":1})
        self.set_owner()

        def changed(payload):
            with db_session(self.db_path) as conn:
                conn.execute("update enrollments set public_profile_revision='different'")
            return self.signer.sign(payload)

        self.assertEqual(self.scan(sign=changed),{"next":0,"needs_review":1})
        self.assertEqual(self.poll()["error"],"authorization_pending")
        with db_session(self.db_path) as conn:
            self.assertFalse(conn.execute("select 1 from deployment_evidence").fetchone())

    def test_signing_expiry_during_wait_never_renews_original_receipt(self):
        self.prepare_installation()
        self.deliver()
        clock = [self.installation["issued_at"]]

        def delayed(payload):
            clock[0] = self.installation["expires_at"]
            return self.signer.sign(payload)

        with mock.patch("time.time", side_effect=lambda:clock[0]):
            self.assertEqual(self.scan(sign=delayed), {"next":0,"expired":1})
            self.assertEqual(self.opening_status(), "expired")
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from deployment_evidence").fetchone())

    def test_signing_preserves_original_proposal_across_clock_tick(self):
        self.prepare_installation()
        self.deliver()
        base = self.installation["issued_at"]
        clock = [base]

        def delayed(payload):
            self.assertEqual(json.loads(payload)["approval"]["issued_at"],base)
            clock[0] += 2
            return self.signer.sign(payload)

        with mock.patch("time.time",side_effect=lambda:clock[0]):
            self.assertEqual(self.scan(sign=delayed), {"next":0,"issued":1})
        self.assertEqual(self.poll()["merchant_id"],self.merchant_id)

    def test_lost_signature_retries_the_exact_proposal_without_extending_lifetime(self):
        from kiwi_catalog.services.opening_installation import SignerUnavailable

        self.prepare_installation()
        self.deliver()
        base = self.installation["issued_at"]
        attempts = []
        replies = {}

        def unreliable(payload):
            attempts.append(payload)
            if payload not in replies:
                replies[payload] = self.signer.sign(payload)
            if len(attempts) == 1:
                raise SignerUnavailable
            return replies[payload]

        with mock.patch("time.time", return_value=base + 1):
            self.assertEqual(self.scan(sign=unreliable), {"next":0, "signer_unavailable":1})
        self.assertEqual(self.poll()["error"], "authorization_pending")
        with mock.patch("time.time", return_value=base + 12):
            self.assertEqual(self.scan(sign=unreliable), {"next":0, "issued":1})
        self.assertEqual(len(attempts), 2)
        self.assertEqual(len(replies), 1)
        self.assertEqual(attempts[0], attempts[1])
        proof = json.loads(attempts[0])["approval"]
        self.assertEqual(proof["issued_at"], base + 1)
        self.assertEqual(proof["expires_at"], self.installation["expires_at"])
        with db_session(self.db_path) as conn:
            self.assertEqual(json.loads(conn.execute("select approval_json from deployment_evidence").fetchone()[0]), proof)

    def test_original_signing_request_rejects_a_different_device_issuer_or_clock_before_retry(self):
        from kiwi_catalog.services.opening_installation import SignerUnavailable

        self.prepare_installation()
        self.deliver()
        base = self.installation["issued_at"]
        never = mock.Mock(side_effect=AssertionError)
        with mock.patch("time.time", return_value=base + 10):
            self.assertEqual(self.scan(sign=mock.Mock(side_effect=SignerUnavailable)), {"next":0,"signer_unavailable":1})
        with mock.patch("time.time", return_value=base + 3):
            self.assertEqual(self.scan(sign=never), {"next":0,"needs_review":1})
        with mock.patch("time.time", return_value=base + 11):
            with mock.patch.dict(os.environ, {"KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX":"bc"*32}):
                self.assertEqual(self.scan(sign=never), {"next":0,"needs_review":1})
            with db_session(self.db_path) as conn:
                conn.execute("update enrollments set enrollment_id='enr_alternate' where enrollment_id=?",
                             (self.enrollment,))
            self.assertEqual(self.scan(sign=never), {"next":0,"needs_review":1})
            with db_session(self.db_path) as conn:
                conn.execute("update enrollments set enrollment_id=? where enrollment_id='enr_alternate'",
                             (self.enrollment,))
            self.assertEqual(self.scan(), {"next":0,"issued":1})
        never.assert_not_called()

    def test_pending_signature_is_progress_only_and_withdrawal_stops_all_retries(self):
        from kiwi_catalog.services.opening_installation import SignerUnavailable

        self.prepare_installation()
        self.deliver()

        def status():
            return self.client.get(self.center+self.opening).json()

        before = status()
        self.assertNotIn("signing_pending", before)
        self.assertEqual(self.scan(sign=mock.Mock(side_effect=SignerUnavailable)), {"next":0,"signer_unavailable":1})
        self.assertEqual(status(), {**before, "signing_pending":True})
        self.assertEqual(self.poll()["error"], "authorization_pending")
        self.assertEqual(self.owner_post(self.opening+"/cancel",self.confirmation)["status"], "canceled")
        self.assertNotIn("signing_pending", status())
        self.assertEqual(self.scan(sign=mock.Mock(side_effect=AssertionError)), {"next":0})
        with db_session(self.db_path) as conn:
            self.assertEqual([r[0] for r in conn.execute("select event from opening_audit order by rowid")],
                             ["created","confirmed","installation_recorded","signing_requested","canceled"])
            self.assertIsNone(conn.execute("select 1 from deployment_evidence").fetchone())

    def test_signing_digest_change_or_disappearance_during_wait_blocks_commit(self):
        self.prepare_installation()
        self.deliver()

        def changed(payload):
            with db_session(self.db_path) as conn:
                conn.execute("update opening_audit set digest='changed' where event='signing_requested'")
            return self.signer.sign(payload)

        self.assertEqual(self.scan(sign=changed), {"next":0,"needs_review":1})
        self.assertEqual(self.scan(sign=mock.Mock(side_effect=AssertionError)), {"next":0,"needs_review":1})
        self.assertEqual(self.poll()["error"], "authorization_pending")
        with db_session(self.db_path) as conn:
            self.assertIsNone(conn.execute("select 1 from deployment_evidence").fetchone())
