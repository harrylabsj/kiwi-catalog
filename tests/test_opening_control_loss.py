# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""A platform control loss pauses one unpublished installation, never decides for its owner."""

from __future__ import annotations

import time
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes, canonical_digest
from kiwi_catalog.core.errors import ConflictError, ValidationError
from kiwi_catalog.db.session import db_session
from kiwi_catalog.scripts.opening_receipt import receive
from kiwi_catalog.services.connector_identity import issue_merchant_token
from kiwi_catalog.services.opening_installation import SignerUnavailable
from kiwi_catalog.services.opening_signer import sign_pending
from tests import test_store_opening
from tests.test_cloud_binding import _call, _jws
from tests.test_enrollment_security import RUNTIME_ORIGIN
from tests.test_service_status import _call as read_status


class ControlLossTests(unittest.TestCase):
    def setUp(self):
        self.f = test_store_opening.StoreOpeningTests("test_signing_preserves_original_proposal_across_clock_tick")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.prepare_installation()
        self.db = Path(self.f.db_path).resolve()
        self.original = {
            "receipt": self.f.installation,
            "signature": self.f.host.sign(canonical_bytes(self.f.installation)).hex(),
        }

    def document(self, **overrides):
        when = int(time.time())
        loss = {
            "purpose": "kiwi.workbuddy-installation-control-lost.v1",
            "audience": self.f.installation["audience"],
            "receipt_digest": canonical_digest(self.f.installation),
            "issued_at": when,
            "expires_at": when + 120,
            **overrides,
        }
        return {
            "control_loss": loss,
            "installation": self.original,
            "signature": self.f.host.sign(canonical_bytes(loss)).hex(),
        }

    def hold(self):
        self.assertEqual(receive(self.db, canonical_bytes(self.document())), "held")
        self.assertEqual(self.f.opening_status(), "needs_review")
        view = self.f.client.get(self.f.center + self.f.opening).json()
        self.assertNotIn("signing_pending", view)
        self.assertIs(view["control_review_required"], True)

    def directory(self):
        with db_session(self.db) as conn:
            token = issue_merchant_token(
                conn,
                account_id=self.f.approval["account_id"],
                merchant_id=self.f.merchant_id,
                scope="catalog:read",
                now=datetime.now(UTC).replace(microsecond=0).isoformat(),
            )["access_token"]
        status, data = read_status(self.f.app, "Bearer " + token)
        self.assertEqual(status, 200)
        self.assertNotIn("opening_ref", data)
        self.assertNotIn("binding_ref", data["card"])
        return data["catalog_store_state"]

    def issue(self):
        self.assertEqual(self.f.deliver(), "recorded")
        self.assertEqual(self.f.scan(), {"next": 0, "issued": 1})

    def publish(self, agent, activate):
        return _call(
            self.f.app,
            "POST",
            f"/v1/agents/{agent}/publish",
            activate,
            signature=_jws(self.f.private_pem, RUNTIME_ORIGIN, activate),
        )[0]

    def test_notice_overtakes_original_and_cannot_be_undone_by_replay(self):
        self.hold()
        self.hold()
        with self.assertRaises(ConflictError):
            self.f.deliver()
        self.assertEqual(self.f.scan(sign=Mock(side_effect=AssertionError)), {"next": 0})
        self.f.check_opening("unverified")
        self.assertEqual(self.f.poll()["error"], "authorization_pending")
        self.assertEqual(self.directory(), "unverified")
        with db_session(self.db) as conn:
            events = [r[0] for r in conn.execute("select event from opening_audit order by rowid")]
            self.assertEqual(events, ["created", "confirmed", "installation_recorded", "installation_control_lost"])
        self.f.owner_post(self.f.opening + "/confirm", self.f.confirmation, 409)
        self.f.owner_post(self.f.opening + "/cancel", self.f.confirmation)
        self.assertEqual(self.f.opening_status(), "canceled")
        self.assertNotIn("control_review_required", self.f.client.get(self.f.center + self.f.opening).json())
        self.assertEqual(self.directory(), "history")

    def test_bad_notice_cannot_insert_a_live_installation(self):
        now = int(time.time())
        for change in (
            {"purpose": "kiwi.workbuddy-installation.v1"},
            {"audience": "https://wrong.example"},
            {"issued_at": True},
            {"issued_at": now + 60},
            {"expires_at": now},
            {"expires_at": now + 301},
            {"receipt_digest": "sha256:" + "f" * 64},
            {"grant": "invalid"},
        ):
            with self.assertRaises(ValidationError):
                receive(self.db, canonical_bytes(self.document(**change)))
        doc = self.document()
        for changed in (
            {**doc, "signature": self.f.signer.sign(canonical_bytes(doc["control_loss"])).hex()},
            {**doc, "installation": {**self.original, "signature": "f" * 128}},
            {**doc, "control_loss": None},
            {**doc, "extra": 1},
        ):
            with self.assertRaises(ValidationError):
                receive(self.db, canonical_bytes(changed))
        with self.assertRaises(ValueError):
            receive(self.db, b'{"signature":null,' + canonical_bytes(doc)[1:])
        self.assertEqual(self.f.opening_status(), "awaiting_deployment")
        self.issue()

    def test_loss_while_signing_drops_late_result(self):
        self.f.deliver()

        def interrupted(payload):
            self.hold()
            return self.f.signer.sign(payload)

        self.assertEqual(self.f.scan(sign=interrupted), {"next": 0, "needs_review": 1})
        self.assertEqual(self.f.scan(), {"next": 0})
        self.assertEqual(self.f.poll()["error"], "authorization_pending")

    def test_prior_cached_signature_cannot_be_retrieved_after_hold(self):
        self.f.deliver()
        capture = Mock(side_effect=SignerUnavailable)
        self.assertEqual(self.f.scan(sign=capture), {"next": 0, "signer_unavailable": 1})
        payload = capture.call_args.args[0]
        state = self.db.parent / "private-state"
        state.mkdir(mode=0o700)
        sign_pending(self.db, state, payload, sign=self.f.signer.sign)
        self.hold()
        with self.assertRaises(ValidationError):
            sign_pending(self.db, state, payload, sign=Mock(side_effect=AssertionError))

    def test_issued_permit_cannot_be_collected_or_replaced(self):
        self.issue()
        self.hold()
        self.f.receipt()
        self.assertEqual(self.f.poll()["error"], "authorization_pending")
        self.f.check_opening("unverified")
        with db_session(self.db) as conn:
            self.assertIsNone(conn.execute("select consumed_at from deployment_evidence").fetchone()[0])
        self.f.owner_post(self.f.opening + "/cancel", self.f.confirmation)
        self.f.check_opening("canceled")

    def test_recheck_during_endpoint_challenge_and_after_owner_recovery(self):
        self.issue()
        grant = self.f.poll()

        def hold_while_inactive():
            self.f.set_owner(active=False)
            self.assertEqual(receive(self.db, canonical_bytes(self.document())), "held")
            self.f.set_owner()

        with patch.object(self.f, "cancel", side_effect=hold_while_inactive):
            self.f.bind(grant, cancel_during=True, expected_status=403)
        self.f.bind(grant, expected_status=403)
        self.f.poll(409)
        # Suspending an account invalidates its prior session. A new login
        # restores the owner, not the installation's management authority.
        login = self.f.client.post(
            "/v1/accounts/login", json={"email": self.f.owner, "password": "strong-password-123"}
        )
        self.assertEqual(login.status_code, 200)
        self.assertEqual(self.f.opening_status(), "needs_review")

    def test_bound_draft_is_held_without_faking_owner_cancellation(self):
        self.issue()
        agent, binding, activate = self.f.staged_store(managed=True)
        self.hold()
        self.f.check_opening("unverified")
        self.assertIn(self.publish(agent, activate), (403, 409))
        self.assertEqual(self.directory(), "unverified")
        with db_session(self.db) as conn:
            self.assertEqual(
                conn.execute("select status from runtime_bindings where binding_id=?", (binding,)).fetchone()[0],
                "active",
            )
            self.assertEqual(conn.execute("select count(*) from agent_card_versions").fetchone()[0], 1)
        self.f.owner_post(self.f.opening + "/cancel", self.f.confirmation)
        self.f.check_opening("canceled")
        self.assertEqual(self.directory(), "history")

    def test_no_change_after_first_publication(self):
        self.issue()
        agent, _, activate = self.f.staged_store(managed=True)
        with patch("kiwi_catalog.services.opening_publication.request_signature",
                   side_effect=lambda path, key, data, stopped: self.f.host.sign(data)):
            self.assertEqual(self.publish(agent, activate), 200)
        with self.assertRaises(ConflictError):
            receive(self.db, canonical_bytes(self.document()))
        self.assertEqual(self.f.opening_status(), "published")
        self.assertEqual(self.f.deliver(), "recorded")
        with db_session(self.db) as conn:
            self.assertIsNone(
                conn.execute("select 1 from opening_audit where event='installation_control_lost'").fetchone()
            )

    def test_expired_installation_does_not_make_a_fresh_hold_ineffective(self):
        self.issue()
        agent, _, activate = self.f.staged_store(managed=True)
        with patch("time.time", return_value=self.f.installation["expires_at"] + 1):
            self.assertEqual(receive(self.db, canonical_bytes(self.document())), "held")
        self.assertIn(self.publish(agent, activate), (403, 409))

    def test_loss_for_another_signed_deployment_cannot_hold_original(self):
        self.f.deliver()
        other = {**self.f.installation, "deployment_id": "different"}
        document = self.document(receipt_digest=canonical_digest(other))
        document["installation"] = {"receipt": other, "signature": self.f.host.sign(canonical_bytes(other)).hex()}
        with self.assertRaises(ConflictError):
            receive(self.db, canonical_bytes(document))
        self.assertEqual(self.f.scan(), {"next": 0, "issued": 1})
        self.assertEqual(self.f.opening_status(), "issued")

    def delivery(self, document, expected):
        from kiwi_catalog.scripts.opening_receipt import acknowledge_loss

        result = acknowledge_loss(self.db, canonical_bytes(document))
        self.assertEqual(result, {"status": expected, "delivery_digest": canonical_digest(document)})

    def test_lost_delivery_response_survives_expiry_then_owner_withdrawal(self):
        self.issue()
        document = self.document()
        self.delivery(document, "held")
        with db_session(self.db) as conn:
            before = [tuple(r) for r in conn.execute("select * from opening_audit order by rowid")]
        with patch("time.time", return_value=document["control_loss"]["expires_at"] + 5):
            self.delivery(document, "held")
            self.delivery(self.document(), "already_held")
            with self.assertRaises(ValidationError):
                receive(self.db, canonical_bytes(document))
        with db_session(self.db) as conn:
            self.assertEqual(before, [tuple(r) for r in conn.execute("select * from opening_audit order by rowid")])
        self.f.owner_post(self.f.opening + "/cancel", self.f.confirmation)
        self.delivery(document, "owner_canceled")
        self.assertEqual(self.f.opening_status(), "canceled")

    def test_expiry_without_receipt_does_not_install_or_hold(self):
        document = self.document()
        with patch("time.time", return_value=document["control_loss"]["expires_at"]):
            self.delivery(document, "recheck_required")
        self.assertEqual(self.f.opening_status(), "awaiting_deployment")
        self.issue()
        with patch("time.time", return_value=document["control_loss"]["expires_at"]):
            self.delivery(document, "recheck_required")
        self.assertEqual(self.f.opening_status(), "issued")

    def test_delivery_only_reports_published_without_changing_the_original(self):
        self.issue()
        agent, _, activate = self.f.staged_store(managed=True)
        with patch("kiwi_catalog.services.opening_publication.request_signature",
                   side_effect=lambda path, key, data, stopped: self.f.host.sign(data)):
            self.assertEqual(self.publish(agent, activate), 200)
        document = self.document()
        self.delivery(document, "published")
        self.assertEqual(self.f.opening_status(), "published")
        with db_session(self.db) as conn:
            self.assertIsNone(
                conn.execute("select 1 from opening_audit where event='installation_control_lost'").fetchone()
            )

    def test_ack_mode_never_registers_a_positive_receipt_or_accepts_a_changed_notice(self):
        from kiwi_catalog.scripts.opening_receipt import acknowledge_loss

        doc = self.document()
        for item in (self.original, {**doc, "signature": "0" * 128}, {**doc, "extra": True}):
            with self.assertRaises(ValidationError):
                acknowledge_loss(self.db, canonical_bytes(item))
        self.assertEqual(self.f.opening_status(), "awaiting_deployment")
        self.delivery(doc, "held")
        with self.assertRaises(ValidationError):
            acknowledge_loss(self.db, canonical_bytes({**doc, "signature": "f" * 128}))
        with db_session(self.db) as conn:
            conn.execute("update opening_installations set app_id='mismatch'")
        with self.assertRaises(ConflictError):
            acknowledge_loss(self.db, canonical_bytes(doc))

    def test_no_success_for_uncommitted_delivery(self):
        import sqlite3

        with db_session(self.db) as conn:
            conn.execute(
                "create trigger hold_failure before insert on opening_audit "
                "when NEW.event='installation_control_lost' begin select raise(abort,'unavailable'); end"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.delivery(self.document(), "held")
        self.assertEqual(self.f.opening_status(), "awaiting_deployment")
        with db_session(self.db) as conn:
            self.assertIsNone(conn.execute("select 1 from opening_installations").fetchone())
