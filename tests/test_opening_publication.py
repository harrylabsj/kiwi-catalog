# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""First visibility of a temporary WorkBuddy installation, including concurrent owner decisions."""

from __future__ import annotations

import json
import os
import socket
import time
import unittest
from threading import Thread
from unittest.mock import patch

from kiwi_catalog.a2a.enrollment_canonical import canonical_digest
from kiwi_catalog.db.session import db_session
from kiwi_catalog.scripts.opening_receipt import receive
from tests import test_opening_control_loss


class PublicationControlTests(unittest.TestCase):
    def setUp(self):
        self.case = test_opening_control_loss.ControlLossTests("test_no_change_after_first_publication")
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.f = self.case.f
        self.case.issue()
        self.agent, self.binding, self.body = self.f.staged_store(managed=True)
        self.path = self.case.db.parent / "check.sock"
        self.env = patch.dict(os.environ, {"KIWI_CATALOG_OPENING_CONTROL_SOCKET": str(self.path)})
        self.env.start()
        self.addCleanup(self.env.stop)

    def attempt(self):
        return self.case.publish(self.agent, self.body)

    def counts(self):
        with db_session(self.case.db) as conn:
            return (
                conn.execute("select count(*) from card_publications").fetchone()[0],
                conn.execute(
                    "select count(*) from opening_audit where event='publication_control_verified'"
                ).fetchone()[0],
            )

    def roundtrip(self, respond):
        observed = []
        errors = []
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.settimeout(5)
            server.bind(str(self.path))
            server.listen()

            def handle():
                try:
                    channel, _ = server.accept()
                    with channel, channel.makefile("rb") as stream:
                        channel.settimeout(5)
                        data = stream.readline(1024)
                        self.assertTrue(data.endswith(b"\n"))
                        observed.append(json.loads(data))
                        reply = respond(data[:-1])
                        if reply is not None:
                            channel.sendall(reply.hex().encode() + b"\n")
                except BaseException as exc:
                    errors.append(exc)

            worker = Thread(target=handle, daemon=True)
            worker.start()
            try:
                status = self.attempt()
            finally:
                worker.join(timeout=6)
                self.path.unlink()
        if errors:
            raise errors[0]
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(observed), 1)
        return status, observed[0]

    def test_unavailable_host_never_publishes_then_fresh_attempt_succeeds(self):
        with patch.dict(os.environ, {"KIWI_CATALOG_OPENING_CONTROL_SOCKET": ""}):
            self.assertEqual(self.attempt(), 403)
        self.assertEqual(self.attempt(), 403)
        self.assertEqual(self.counts(), (0, 0))
        self.assertEqual(self.f.opening_status(), "bound")
        status, challenge = self.roundtrip(self.f.host.sign)
        self.assertEqual(status, 200)
        self.assertEqual(set(challenge), {"purpose", "audience", "receipt_digest", "nonce", "publication_digest"})
        self.assertEqual(challenge["purpose"], "kiwi.workbuddy-first-publication.v1")
        self.assertEqual(challenge["receipt_digest"], canonical_digest(self.f.installation))
        self.assertEqual(self.counts(), (1, 1))
        self.assertEqual(self.f.opening_status(), "published")
        # A later normal update of a published store must not depend on this service.
        self.body["expected_revision"] = self.body["card_revision"]
        self.assertEqual(self.attempt(), 200)
        self.assertEqual(self.counts(), (1, 1))

    def test_lost_response_old_signature_and_wrong_signer_never_pass(self):
        original = []

        def discard(data):
            original.append(self.f.host.sign(data))

        first, a = self.roundtrip(discard)
        second, b = self.roundtrip(lambda _: original[0])
        third, _ = self.roundtrip(self.f.signer.sign)
        self.assertEqual([first, second, third], [403, 403, 403])
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertNotEqual(a["publication_digest"], b["publication_digest"])
        self.assertEqual(self.counts(), (0, 0))
        self.assertEqual(self.roundtrip(self.f.host.sign)[0], 200)

    def test_owner_withdrawal_can_commit_while_waiting_for_host(self):
        def withdraw(data):
            self.f.owner_post(self.f.opening + "/cancel", self.f.confirmation)
            return self.f.host.sign(data)

        status, _ = self.roundtrip(withdraw)
        self.assertIn(status, (403, 409))
        self.assertEqual(self.f.opening_status(), "canceled")
        self.assertEqual(self.counts(), (0, 0))

    def test_signed_hold_can_commit_while_waiting_for_host(self):
        def pause(data):
            self.assertEqual(receive(self.case.db, json.dumps(self.case.document()).encode()), "held")
            return self.f.host.sign(data)

        status, _ = self.roundtrip(pause)
        self.assertIn(status, (403, 409))
        self.assertEqual(self.f.opening_status(), "needs_review")
        self.assertEqual(self.counts(), (0, 0))

    def test_changed_binding_during_host_read_is_not_accepted(self):
        def replace(data):
            with db_session(self.case.db) as conn:
                conn.execute("update runtime_bindings set status='revoked' where binding_id=?", (self.binding,))
            return self.f.host.sign(data)

        self.assertEqual(self.roundtrip(replace)[0], 409)
        self.assertEqual(self.counts(), (0, 0))

    def test_slow_host_returns_no_authority(self):
        def timeout(_):
            time.sleep(3.2)

        self.assertEqual(self.roundtrip(timeout)[0], 403)
        self.assertEqual(self.counts(), (0, 0))

    def test_missing_installation_cannot_downgrade_to_legacy(self):
        with db_session(self.case.db) as conn:
            conn.execute("delete from opening_installations")
        self.assertEqual(self.attempt(), 409)
        self.assertEqual(self.counts(), (0, 0))

    def test_detached_enrollment_cannot_be_treated_as_a_legacy_binding(self):
        with db_session(self.case.db) as conn:
            conn.execute("update enrollments set binding_id='' where enrollment_id=?", (self.f.enrollment,))
        self.assertEqual(self.attempt(), 409)
        self.assertEqual(self.counts(), (0, 0))

    def test_rollback_after_host_approval_does_not_leave_a_success_audit(self):
        from kiwi_catalog.core.errors import ConflictError

        with patch("kiwi_catalog.api.handlers.cloud_card.activate_card", side_effect=ConflictError("changed")):
            self.assertEqual(self.roundtrip(self.f.host.sign)[0], 409)
        self.assertEqual(self.counts(), (0, 0))
        self.assertEqual(self.roundtrip(self.f.host.sign)[0], 200)
        self.assertEqual(self.counts(), (1, 1))

    def projection(self):
        view = self.f.client.get(self.f.center + "/current")
        self.assertEqual(view.status_code, 200)
        for field in (
            "deployment_id",
            "app_id",
            "runtime_origin",
            "key_thumbprint",
            "receipt_json",
            "enrollment_id",
            "signature",
        ):
            self.assertNotIn(field, view.json())
        return view.json()

    def test_installation_projection_is_read_only_and_matches_the_signed_receipt(self):
        self.assertNotIn("installation", self.projection())
        self.assertEqual(self.roundtrip(self.f.host.sign)[0], 200)
        view = self.projection()
        receipt = self.f.installation
        self.assertEqual(view["installation"], {
            "app_id": receipt["app_id"],
            "runtime_origin": receipt["runtime_origin"],
            "deployment_id": receipt["deployment_id"],
            "generation": receipt["generation"],
            "service_epoch": receipt["service_epoch"],
            "artifact_digest": receipt["artifact_digest"],
        })
        self.assertNotIn("signature", json.dumps(view["installation"]))
        self.assertIn("deployment_ref", view)
        with db_session(self.case.db) as conn:
            conn.execute("update opening_installations set app_id='changed'")
        self.assertNotIn("installation", self.projection())

    def test_deployment_reference_only_for_the_published_and_active_original_binding(self):
        self.assertNotIn("deployment_ref", self.projection())
        self.assertEqual(self.roundtrip(self.f.host.sign)[0], 200)
        receipt = self.f.installation
        expected = canonical_digest(
            [
                "kiwi.opening-deployment.v1",
                receipt["opening_ref"],
                receipt["app_id"],
                receipt["runtime_origin"],
                receipt["deployment_id"],
                receipt["generation"],
                receipt["service_epoch"],
                receipt["artifact_digest"],
            ]
        )
        self.assertEqual(self.projection()["deployment_ref"], expected)
        with patch.dict(os.environ, {"KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX": ""}):
            self.assertNotIn("deployment_ref", self.projection())
        for table, key, temp in (
            ("runtime_bindings", "status", "paused"),
            ("card_publications", "publication_state", "PAUSED"),
            ("opening_installations", "deployment_id", "different"),
            ("opening_installations", "signature", "f" * 128),
            ("deployment_evidence", "deployment_id", "replacement"),
        ):
            with self.subTest(table=table, field=key):
                with db_session(self.case.db) as conn:
                    old = conn.execute(f"select {key} from {table}").fetchone()[0]
                    conn.execute(f"update {table} set {key}=?", (temp,))
                view = self.projection()
                self.assertEqual(view["status"], "published")
                self.assertNotIn("deployment_ref", view)
                with db_session(self.case.db) as conn:
                    conn.execute(f"update {table} set {key}=?", (old,))
        self.assertEqual(self.projection()["deployment_ref"], expected)
        with db_session(self.case.db) as conn:
            conn.execute("delete from opening_audit where event='publication_control_verified'")
        self.assertNotIn("deployment_ref", self.projection())
