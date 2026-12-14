# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Isolated worker process and private signer transport regressions."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch

from kiwi_catalog.scripts import opening_worker
from tests import test_store_opening


class WorkerProcessTests(unittest.TestCase):
    def setUp(self):
        self.shop = test_store_opening.StoreOpeningTests("test_opening_read_does_not_upgrade_to_writer_while_a_device_is_signing")
        self.addCleanup(self.shop.doCleanups)
        self.shop.setUp()
        self.shop.prepare_installation()
        self.shop.deliver()
        self.socket_path = str(Path(self.shop.temp.name).resolve() / "sign.sock")
        self.cmd = [sys.executable, "-m", "kiwi_catalog.scripts.opening_worker", "--db", self.shop.db_path,
                    "--signer-socket", self.socket_path, "--interval", "0.25", "--page-size", "1"]
        self.env = {k:v for k,v in os.environ.items()
                    if k in {"PATH","HOME","PYTHONPATH","PYTHONDONTWRITEBYTECODE","KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX",
                             "KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX", "KIWI_CATALOG_PUBLIC_BASE_URL",
                             "KIWI_CATALOG_OPENING_ARTIFACT_DIGEST"}}

    def listen(self):
        server = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.addCleanup(server.close)
        server.bind(self.socket_path)
        server.listen()
        server.settimeout(8)
        return server

    def spawn(self, *args):
        child = subprocess.Popen([*self.cmd,*args], env=self.env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        def cleanup():
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=8)
        self.addCleanup(cleanup)
        return child

    def read_proposal(self,server):
        client,_ = server.accept()
        self.addCleanup(client.close)
        client.settimeout(5)
        with client.makefile("rb") as stream:
            data = stream.readline(8192)
        self.assertTrue(data.endswith(b"\n"))
        doc = json.loads(data)
        self.assertEqual(doc["purpose"], "kiwi.catalog-opening.v1")
        self.assertEqual(doc["approval"]["actions"], ["runtime:bind","card:publish","heartbeat"])
        self.assertEqual(doc["approval"]["enrollment_id"],self.shop.enrollment)
        self.assertNotIn(b"device_code",data)
        return client,data[:-1]

    def result(self, child, code):
        out,err = child.communicate(timeout=9)
        self.assertEqual(child.returncode,code)
        self.assertEqual(err,"")
        for private in ("opening_id", "app_id", self.shop.merchant_id, self.shop.enrollment, self.shop.origin,
                        self.socket_path, "signature", "sha256:", "approval_json"):
            self.assertNotIn(private,out)
        return [json.loads(line) for line in out.splitlines()]

    def test_outage_wrong_key_and_crash_preserve_request_then_restart_once(self):
        self.assertIn({"event":"signer_unavailable"}, self.result(self.spawn("--once"),1))
        server = self.listen()
        for mode in ("short", "wrong-key", "crash", "ok"):
            child = self.spawn("--once")
            client,payload = self.read_proposal(server)
            if mode == "crash":
                child.kill()
                child.wait(timeout=5)
                client.close()
                self.assertEqual(self.shop.opening_status(),"awaiting_device")
                continue
            signer = self.shop.host if mode == "wrong-key" else self.shop.signer
            client.sendall(b"bad\n" if mode=="short" else signer.sign(payload).hex().encode()+b"\n")
            client.close()
            events = self.result(child,0 if mode=="ok" else 1)
            if mode=="ok":
                self.assertIn({"event":"opening_scan","issued":1},events)
            else:
                self.assertIn({"event":"signer_unavailable"},events)
                self.assertEqual(self.shop.opening_status(),"awaiting_device")
                self.assertEqual(self.shop.poll()["error"],"authorization_pending")
        self.assertEqual(self.shop.opening_status(),"issued")
        self.assertIn({"event":"opening_scan"},self.result(self.spawn("--once"),0))
        self.assertEqual(self.shop.poll()["merchant_id"],self.shop.merchant_id)

    def test_worker_crash_after_external_signing_resumes_original_signed_bytes(self):
        server = self.listen()
        worker = self.spawn("--once")
        client, original = self.read_proposal(server)
        saved = self.shop.signer.sign(original).hex().encode() + b"\n"
        worker.kill()
        worker.wait(timeout=6)
        client.close()
        self.assertEqual(self.shop.poll()["error"], "authorization_pending")
        self.assertTrue(self.shop.client.get(self.shop.center+self.shop.opening).json()["signing_pending"])
        time.sleep(1.05)
        resumed = self.spawn("--once")
        second, retry = self.read_proposal(server)
        self.assertTrue(retry == original, "new process drifted from the first request")
        second.sendall(saved)
        second.close()
        self.assertIn({"event":"opening_scan","issued":1}, self.result(resumed,0))
        self.assertNotIn("signing_pending", self.shop.client.get(self.shop.center+self.shop.opening).json())
        self.assertEqual(self.shop.poll()["merchant_id"],self.shop.merchant_id)
        self.assertIn({"event":"opening_scan"}, self.result(self.spawn("--once"),0))

    def test_owner_can_cancel_while_signer_process_is_waiting(self):
        server = self.listen()
        child = self.spawn("--once")
        client,payload = self.read_proposal(server)
        self.shop.owner_post(self.shop.opening+"/cancel",self.shop.confirmation)
        client.sendall(self.shop.signer.sign(payload).hex().encode()+b"\n")
        client.close()
        self.assertIn({"event":"opening_scan","canceled":1},self.result(child,0))
        self.assertEqual(self.shop.opening_status(),"canceled")
        self.assertEqual(self.shop.poll()["error"],"authorization_pending")

    def test_stop_while_signer_is_disconnected_does_not_record_approval(self):
        server = self.listen()
        child = self.spawn()
        client,_ = self.read_proposal(server)
        child.terminate()
        events = self.result(child,0)
        client.close()
        self.assertEqual(events[-1],{"event":"opening_worker_stopped"})
        self.assertEqual(self.shop.opening_status(),"awaiting_device")

    def test_missing_configuration_and_nonprivate_paths_fail_closed(self):
        self.assertIn({"event":"configuration_invalid"},self.result(self.spawn("--interval","nan","--once"),2))
        self.assertIn({"event":"configuration_invalid"},self.result(self.spawn("--signer-socket","relative","--once"),2))
        self.env.pop("KIWI_CATALOG_OPENING_ARTIFACT_DIGEST")
        self.assertIn({"event":"configuration_invalid"},self.result(self.spawn("--once"),2))
        self.assertEqual(self.shop.opening_status(),"awaiting_device")


class WorkerLoopTests(unittest.TestCase):
    def test_all_pages_scanned_then_next_pass_restarts_at_zero(self):
        stop = Event()
        calls = []

        def page(db, *, sign, after, limit, stopped):
            calls.append(after)
            if len(calls)==4:
                stop.set()
            return {"next":15 if after==0 else 0}
        with patch.object(opening_worker,"process_pending",side_effect=page):
            self.assertEqual(opening_worker.run(Path("unused"),sign=Mock(),stopped=stop,
                                                interval=0.01,page_size=1,once=False),0)
        self.assertEqual(calls,[0,15,0,15])


class ReceiptProcessTests(unittest.TestCase):
    def test_signed_input_only_with_no_embedded_configuration_or_issuer_secret(self):
        shop = test_store_opening.StoreOpeningTests("test_installation_first_matches_after_new_device_and_replay_without_caller_device_id")
        self.addCleanup(shop.doCleanups)
        shop.setUp()
        shop.prepare_installation()
        from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes

        receipt = shop.installation
        signature = shop.host.sign(canonical_bytes(receipt)).hex()
        doc = {"receipt":receipt, "signature":signature}
        real = json.dumps(doc).encode()
        env = {k:v for k,v in os.environ.items() if k in {"PATH","HOME","PYTHONPATH","PYTHONDONTWRITEBYTECODE",
               "KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX","KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX",
               "KIWI_CATALOG_OPENING_ARTIFACT_DIGEST","KIWI_CATALOG_PUBLIC_BASE_URL"}}

        def deliver(data, expected):
            result = subprocess.run(
                [sys.executable,"-m","kiwi_catalog.scripts.opening_receipt","--db",shop.db_path],
                input=data, capture_output=True, timeout=10, env=env, check=False,
            )
            self.assertEqual(result.returncode,0 if expected=="recorded" else 2)
            self.assertEqual(json.loads(result.stdout),{"status":expected})
            self.assertEqual(result.stderr,b"")

        for bad in [b"{}", b"\xff", b"x"*16385, real+real, b'{"signature":"duplicate",'+real[1:],
                    json.dumps({**doc,"db":"/other"}).encode(),
                    json.dumps({**doc,"receipt":{**receipt,"app_id":"other"}}).encode()]:
            deliver(bad,"rejected")
        self.assertEqual(shop.scan(),{"next":0})
        deliver(real,"recorded")
        deliver(real,"recorded")
        self.assertEqual(shop.opening_status(),"awaiting_device")
        self.assertEqual(shop.poll()["error"],"authorization_pending")
        self.assertEqual(shop.scan(),{"next":0,"issued":1})
