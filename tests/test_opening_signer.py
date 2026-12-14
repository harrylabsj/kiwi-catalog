# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Use disposable accounts, pipes and distinct processes for all signing exercises."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes
from kiwi_catalog.core.errors import ShoppingCliError
from kiwi_catalog.db.session import db_session
from kiwi_catalog.services.opening_installation import SignerUnavailable
from kiwi_catalog.services.opening_signer import sign_pending
from tests import test_store_opening


class OpeningSignerTests(unittest.TestCase):
    def setUp(self):
        shop = test_store_opening.StoreOpeningTests("test_signing_preserves_original_proposal_across_clock_tick")
        self.shop = shop
        self.addCleanup(shop.doCleanups)
        shop.setUp()
        shop.prepare_installation()
        shop.deliver()
        self.db = Path(shop.db_path).resolve()
        self.state = self.db.parent / "signer"
        self.state.mkdir(mode=0o700)
        self.ledger = self.state / "opening-signatures.sqlite"
        self.env = {k:v for k,v in os.environ.items() if k in {
            "PATH", "PYTHONDONTWRITEBYTECODE", "KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX",
            "KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX", "KIWI_CATALOG_PUBLIC_BASE_URL",
            "KIWI_CATALOG_OPENING_ARTIFACT_DIGEST",
        }}
        self.env["HOME"] = str(self.state)

    def proposal(self):
        capture = Mock(side_effect=SignerUnavailable)
        self.assertEqual(self.shop.scan(sign=capture), {"next":0, "signer_unavailable":1})
        return capture.call_args.args[0]

    def spawn(self, role, args, fds):
        command = [sys.executable, "-m", "kiwi_catalog.scripts.opening_"+role, "--db", str(self.db), *args]
        child = subprocess.Popen(command, env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, pass_fds=fds, text=True)
        def close():
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=6)
        self.addCleanup(close)
        return child

    def signer(self, key=None):
        other, service = socket.socketpair()
        self.addCleanup(other.close)
        other.settimeout(5)
        reader, writer = os.pipe()
        try:
            with service, os.fdopen(writer,"wb") as pipe:
                child = self.spawn("signer", ["--state-dir", str(self.state), "--channel-fd", str(service.fileno()),
                                  "--key-fd", str(reader)], (service.fileno(), reader))
                pipe.write((key or self.shop.signer).private_bytes_raw())
        finally:
            os.close(reader)
        return child, other

    def events(self, child, expected=0):
        out, err = child.communicate(timeout=10)
        self.assertEqual(child.returncode, expected, err[:200])
        self.assertFalse(err)
        for secret in (self.shop.enrollment,self.shop.merchant_id,self.shop.origin,"sha256:","opn_","signature"):
            self.assertNotIn(secret, out)
        return [json.loads(line)["event"] for line in out.splitlines()]

    def test_restart_after_committed_reply_then_fresh_worker_consumes_the_same_permit(self):
        original = self.proposal()
        first, client = self.signer()
        client.sendall(original+b"\n")
        # Do not read any response. Only the signer's own commit notification
        # is observed before the old signer and channel are discarded.
        self.assertEqual(json.loads(first.stdout.readline()), {"event":"signer_ready"})
        self.assertEqual(json.loads(first.stdout.readline()), {"event":"signer_recorded"})
        first.kill()
        first.wait(timeout=5)
        client.close()
        self.assertEqual(self.shop.poll()["error"], "authorization_pending")
        self.assertEqual(self.ledger.stat().st_mode & 0o777, 0o600)
        for secret in (self.shop.opening[1:], self.shop.enrollment,self.shop.merchant_id,self.shop.origin):
            self.assertNotIn(secret.encode(), self.ledger.read_bytes())
        time.sleep(1.05)
        second, peer = self.signer()
        worker = self.spawn("worker", ["--signer-fd",str(peer.fileno()),"--once"], (peer.fileno(),))
        peer.close()
        self.assertIn("opening_scan", self.events(worker))
        self.assertEqual(self.events(second), ["signer_ready","signer_replayed"])
        self.assertEqual(self.shop.opening_status(),"issued")
        self.assertEqual(self.shop.poll()["merchant_id"], self.shop.merchant_id)
        with db_session(self.db) as conn:
            self.assertEqual(conn.execute("select count(*) from deployment_evidence").fetchone()[0], 1)
        self.assertEqual(self.shop.scan(), {"next":0})

    def test_replay_after_withdrawal_is_rejected_even_in_a_new_process(self):
        payload = self.proposal()
        first, client = self.signer()
        client.sendall(payload+b"\n")
        self.assertEqual(len(client.makefile("rb").readline()),129)
        client.close()
        self.assertIn("signer_recorded", self.events(first))
        self.shop.owner_post(self.shop.opening+"/cancel",self.shop.confirmation)
        second, client = self.signer()
        client.sendall(payload+b"\n")
        self.assertEqual(client.recv(256),b"denied\n")
        client.close()
        self.assertEqual(self.events(second),["signer_ready","signer_rejected"])
        self.assertEqual(self.shop.opening_status(),"canceled")
        self.assertEqual(self.shop.poll()["error"], "authorization_pending")

    def test_rejects_unrecorded_noncanonical_or_changed_claims_before_key_use(self):
        original = self.proposal()
        value = json.loads(original)
        sign = Mock(side_effect=AssertionError)
        for bad in (original+b" ", original.replace(b"{", b'{"x":1,',1),
                    canonical_bytes({**value,"purpose":"other"}),
                    canonical_bytes({**value,"approval":{**value["approval"],"actions":["payment"]}}),
                    canonical_bytes({**value,"opening_id":"opn_"+"k"*32})):
            with self.assertRaises(ShoppingCliError):
                sign_pending(self.db,self.state,bad,sign=sign)
        with db_session(self.db) as conn:
            conn.execute("delete from opening_audit where event='signing_requested'")
        with self.assertRaises(ShoppingCliError):
            sign_pending(self.db,self.state,original,sign=sign)
        sign.assert_not_called()

    def test_invalid_or_outdated_result_never_falls_back_to_signing_again(self):
        payload = self.proposal()
        sign = Mock(wraps=self.shop.signer.sign)
        self.assertFalse(sign_pending(self.db,self.state,payload,sign=sign)[1])
        self.assertTrue(sign_pending(self.db,self.state,payload,sign=sign)[1])
        with patch("time.time", return_value=self.shop.installation["expires_at"]), self.assertRaises(ShoppingCliError):
            sign_pending(self.db,self.state,payload,sign=sign)
        with sqlite3.connect(self.ledger) as conn:
            conn.execute("update results set signature=zeroblob(64)")
        conn.close()
        with self.assertRaises(ShoppingCliError):
            sign_pending(self.db,self.state,payload,sign=sign)
        sign.assert_called_once()

    def test_withdrawal_during_signing_stops_response(self):
        payload = self.proposal()
        def withdraw(data):
            self.shop.owner_post(self.shop.opening+"/cancel",self.shop.confirmation)
            return self.shop.signer.sign(data)
        with self.assertRaises(ShoppingCliError):
            sign_pending(self.db,self.state,payload,sign=withdraw)
        self.assertEqual(self.shop.opening_status(),"canceled")

    def test_wrong_signing_key_or_unprotected_storage_never_produces_a_result(self):
        child, client = self.signer(Ed25519PrivateKey.generate())
        self.assertEqual(self.events(child, 1), ["signer_unavailable"])
        client.close()
        payload = self.proposal()
        self.state.chmod(0o755)
        with self.assertRaises(ValueError):
            sign_pending(self.db,self.state,payload,sign=Mock(side_effect=AssertionError))
        self.assertFalse(self.ledger.exists())

    def test_live_issuer_rejects_different_claims_before_and_after_recording(self):
        original = self.proposal()
        child, peer = self.signer()
        changed = original.replace(b"runtime:bind", b"other:action")
        self.assertNotEqual(original, changed)
        with peer.makefile("rb") as stream:
            for line in (changed, original, changed, original):
                peer.sendall(line+b"\n")
                answer = stream.readline(130)
                if line == changed:
                    self.assertEqual(answer, b"denied\n")
                else:
                    self.shop.signer.public_key().verify(bytes.fromhex(answer.decode().strip()), original)
        peer.close()
        self.assertEqual(self.events(child), ["signer_ready", "signer_rejected", "signer_recorded",
                                              "signer_rejected", "signer_replayed"])
        self.assertEqual(self.shop.poll()["error"], "authorization_pending")

    def test_no_file_or_unassigned_pipe_can_replace_the_private_channel_or_key(self):
        from kiwi_catalog.scripts.opening_signer import _key
        from kiwi_catalog.scripts.opening_worker import _private_channel

        with self.assertRaises(ValueError):
            _private_channel(0)
        with self.db.open("rb") as source, self.assertRaises(ValueError):
            _key(source.fileno())
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb"), os.fdopen(writer, "wb"), self.assertRaises((ValueError,OSError)):
            _private_channel(reader)
        channel, other = socket.socketpair()
        with channel, other, self.assertRaises(ValueError):
            _key(channel.fileno())
        self.assertFalse(self.ledger.exists())

    def test_worker_channel_loss_never_commits_or_switches_to_another_signer(self):
        peer, other = socket.socketpair()
        with peer, other:
            child = self.spawn("worker", ["--signer-fd", str(other.fileno()), "--once"], (other.fileno(),))
            peer.settimeout(5)
            with peer.makefile("rb") as stream:
                self.assertTrue(stream.readline(16386).endswith(b"\n"))
        self.assertIn("worker_failed", self.events(child, 1))
        self.assertEqual(self.shop.poll()["error"], "authorization_pending")
        self.assertTrue(self.shop.client.get(self.shop.center+self.shop.opening).json()["signing_pending"])

    def test_rechecks_issuer_and_original_device_and_does_not_accept_a_substitute_ledger(self):
        payload = self.proposal()
        sign = Mock(wraps=self.shop.signer.sign)
        _, replayed = sign_pending(self.db,self.state,payload,sign=sign)
        self.assertFalse(replayed)
        with patch.dict(os.environ, {"KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX":"fb"*32}), self.assertRaises(ShoppingCliError):
            sign_pending(self.db,self.state,payload,sign=sign)
        with db_session(self.db) as conn:
            conn.execute("update enrollments set status='canceled' where enrollment_id=?", (self.shop.enrollment,))
        with self.assertRaises(ShoppingCliError):
            sign_pending(self.db,self.state,payload,sign=sign)
        alias = self.state / "alias"
        alias.hardlink_to(self.ledger)
        with self.assertRaises(ValueError):
            sign_pending(self.db,self.state,payload,sign=sign)
        sign.assert_called_once()

    def test_no_ready_signal_for_invalid_state_directory_or_missing_catalog_tables(self):
        self.state.chmod(0o755)
        child, client = self.signer()
        self.assertEqual(self.events(child,1), ["signer_unavailable"])
        client.close()
        self.state.chmod(0o700)
        self.db = self.db.parent / "empty.sqlite"
        self.db.touch(mode=0o600)
        child, client = self.signer()
        self.assertEqual(self.events(child,1), ["signer_unavailable"])
        client.close()
        self.assertEqual(self.db.stat().st_size,0)
        self.assertFalse(self.ledger.exists())
