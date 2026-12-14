# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Disposable Catalog, owner, installation and key. No production credentials."""

from __future__ import annotations

import argparse
import json
import os
import select
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from threading import Event
from unittest.mock import patch

from kiwi_catalog.db.session import db_session
from kiwi_catalog.scripts import opening_pair
from tests import test_store_opening


class OpeningPairTests(unittest.TestCase):
    command = [sys.executable, "-m", "kiwi_catalog.scripts.opening_pair"]
    cwd = None

    def setUp(self):
        self.shop = test_store_opening.StoreOpeningTests("test_signing_preserves_original_proposal_across_clock_tick")
        self.addCleanup(self.shop.doCleanups)
        self.shop.setUp()
        self.shop.prepare_installation()
        self.shop.deliver()
        self.db = Path(self.shop.db_path).resolve()
        self.state = self.db.parent / "private"
        self.state.mkdir(mode=0o700)
        self.env = {name: os.environ[name] for name in opening_pair._PUBLIC}
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"

    def start(self, *extra, key=None, once=True, state=None, keep_open=False, fd=None):
        command = [
            *self.command,
            "--db",
            str(self.db),
            "--state-dir",
            str(state or self.state),
            "--interval",
            "0.25",
            "--page-size",
            "1",
            *extra,
        ]
        if once:
            command.append("--once")
        if fd is None:
            reader, writer = os.pipe()
            if keep_open:
                self.key_pipe = os.fdopen(writer, "wb", buffering=0)
                self.addCleanup(self.key_pipe.close)
            try:
                os.write(writer, self.shop.signer.private_bytes_raw() if key is None else key)
            finally:
                if not keep_open:
                    os.close(writer)
        else:
            reader = os.dup(fd)
        try:
            child = subprocess.Popen(
                [*command, "--key-fd", str(reader)],
                env=self.env,
                cwd=self.cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=(reader,),
                bufsize=0,
            )
        finally:
            os.close(reader)

        def close():
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=5)

        self.addCleanup(close)
        return child

    def events(self, child, code=0):
        out, err = child.communicate(timeout=16)
        self.assertEqual(child.returncode, code, (out[:256], err[:256]))
        self.assertEqual(err, b"")
        for private in (
            self.shop.enrollment,
            self.shop.origin,
            self.shop.merchant_id,
            "opn_",
            "sha256:",
            str(self.db),
            self.shop.signer.private_bytes_raw().hex(),
        ):
            self.assertNotIn(private.encode(), out)
        return [json.loads(line) for line in out.splitlines()]

    def pending(self):
        self.assertEqual(self.shop.opening_status(), "awaiting_device")
        with db_session(self.db) as conn:
            self.assertEqual(conn.execute("select count(*) from deployment_evidence").fetchone()[0], 0)
            self.assertEqual(
                conn.execute("select count(*) from opening_audit where event='signing_requested'").fetchone()[0], 0
            )

    def test_pair_starts_in_order_issues_once_and_restarts_without_reissue(self):
        events = self.events(self.start())
        self.assertEqual([e["event"] for e in events[:2]], ["signer_ready", "opening_worker_ready"])
        self.assertIn({"event": "signer_recorded"}, events)
        self.assertIn({"event": "opening_scan", "issued": 1}, events)
        self.assertEqual(events[-1], {"event": "opening_pair_stopped"})
        self.assertEqual(self.shop.opening_status(), "issued")
        again = self.events(self.start())
        self.assertIn({"event": "opening_scan"}, again)
        self.assertNotIn({"event": "signer_recorded"}, again)
        self.assertNotIn({"event": "signer_replayed"}, again)
        self.assertEqual(self.shop.poll()["merchant_id"], self.shop.merchant_id)

    def test_bad_or_truncated_key_never_starts_worker(self):
        for key in (self.shop.host.private_bytes_raw(), bytes(31), bytes(33)):
            self.assertEqual(self.events(self.start(key=key), 1), [{"event": "opening_pair_failed"}])
            self.pending()
        self.assertFalse((self.state / "opening-signatures.sqlite").exists())

    def test_refuses_file_key_shared_storage_and_exposed_results(self):
        with self.db.open("rb") as source:
            self.assertEqual(self.events(self.start(fd=source.fileno()), 2), [{"event": "configuration_invalid"}])
        self.assertEqual(self.events(self.start(state=self.db.parent), 2), [{"event": "configuration_invalid"}])
        self.state.chmod(0o755)
        self.assertEqual(self.events(self.start(), 1), [{"event": "opening_pair_failed"}])
        self.pending()

    def test_withdrawn_while_signer_waits_for_key(self):
        child = self.start(keep_open=True)
        self.shop.owner_post(self.shop.opening + "/cancel", self.shop.confirmation)
        self.key_pipe.close()
        events = self.events(child)
        self.assertIn({"event": "opening_scan"}, events)
        self.assertNotIn({"event": "signer_recorded"}, events)
        self.assertEqual(self.shop.opening_status(), "canceled")
        self.assertEqual(self.shop.poll()["error"], "authorization_pending")

    def test_foreground_stops_both_children(self):
        child = self.start(once=False)
        for name in ("signer_ready", "opening_worker_ready"):
            self.assertTrue(select.select([child.stdout], [], [], 8)[0])
            self.assertEqual(json.loads(child.stdout.readline()), {"event": name})
        child.terminate()
        self.assertEqual(self.events(child)[-1], {"event": "opening_pair_stopped"})

    def run_pair(self, writer_open=False):
        reader, writer = os.pipe()
        os.write(writer, self.shop.signer.private_bytes_raw())
        if writer_open:
            self.addCleanup(os.close, writer)
        else:
            os.close(writer)
        args = argparse.Namespace(
            db=self.db, state_dir=self.state, key_fd=reader, interval=0.25, page_size=1, once=False
        )
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(opening_pair._run(args, Event()), 1)
        return [json.loads(s)["event"] for s in output.getvalue().splitlines()]

    def test_stalled_pipe_times_out_before_scan(self):
        with patch.object(opening_pair, "_STARTUP", 0.3):
            self.assertEqual(self.run_pair(writer_open=True), [])
        self.pending()

    def test_either_child_exiting_stops_both_even_when_idle(self):
        self.shop.owner_post(self.shop.opening + "/cancel", self.shop.confirmation)
        for role in ("signer", "worker"):
            with self.subTest(role=role):
                self.check_disconnect(role)
        self.assertEqual(self.shop.opening_status(), "canceled")

    def check_disconnect(self, role):
        original_start, original_monitor = opening_pair._start, opening_pair._monitor
        children = {}

        def start(stack, name, args, fds):
            child = original_start(stack, name, args, fds)
            children[name] = child
            return child

        def monitor(*args):
            # Simulate the launcher losing just one lifetime pipe. The
            # affected child must stop even without any pending work.
            pipe = children[role].stdin
            assert pipe is not None
            pipe.close()
            self.assertEqual(children[role].wait(timeout=4), 1)
            return original_monitor(*args)

        with patch.object(opening_pair, "_start", start), patch.object(opening_pair, "_monitor", monitor):
            self.assertEqual(self.run_pair()[:2], ["signer_ready", "opening_worker_ready"])
        self.assertEqual(set(children), {"signer", "worker"})
        self.assertTrue(all(child.poll() is not None for child in children.values()))

    def test_only_known_counts_are_reported(self):
        with redirect_stdout(StringIO()) as output:
            for message in (
                {"event": "opening_scan", "issued": True},
                {"event": "opening_scan", "issued": 101},
                {"event": "opening_scan", "merchant": 1},
                {"event": "signer_replayed"},
                {"event": "worker_failed", "details": "private"},
                {"event": "unrecognized"},
            ):
                with self.assertRaises(ValueError):
                    opening_pair._report(json.dumps(message).encode(), signer=False)
            with self.assertRaises(ValueError):
                opening_pair._report(b'{"event":"opening_scan"}', signer=True)
        self.assertEqual(output.getvalue(), "")
