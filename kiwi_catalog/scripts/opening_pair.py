# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Run one local opening signer and its worker. The caller supplies a one-shot key pipe."""

from __future__ import annotations

import argparse
import json
import os
import selectors
import signal
import socket
import stat
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from threading import Event

from kiwi_catalog.scripts.opening_worker import _config

_PUBLIC = (
    "KIWI_CATALOG_PUBLIC_BASE_URL",
    "KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX",
    "KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX",
    "KIWI_CATALOG_OPENING_ARTIFACT_DIGEST",
)
_STARTUP = 10.0
_SIGNER_EVENTS = {"signer_recorded", "signer_replayed", "signer_rejected", "signer_unavailable"}
_WORKER_EVENTS = {"opening_worker_stopped", "database_unavailable", "signer_unavailable", "worker_failed"}
_COUNTS = {"busy", "issued", "awaiting_device", "canceled", "consumed", "expired", "needs_review", "stopped"}


def _report(line: bytes, *, signer: bool) -> None:
    item = json.loads(line)
    if not isinstance(item, dict):
        raise ValueError("unexpected event")
    event = item.pop("event", None)
    if not signer and event == "opening_scan":
        if not item.keys() <= _COUNTS or any(type(n) is not int or not 0 <= n <= 100 for n in item.values()):
            raise ValueError("unexpected scan report")
    elif not isinstance(event, str) or item or event not in (_SIGNER_EVENTS if signer else _WORKER_EVENTS):
        raise ValueError("unexpected event")
    print(json.dumps({"event": event, **item}, separators=(",", ":")), flush=True)


def _emit(event: str) -> None:
    print(json.dumps({"event": event}, separators=(",", ":")), flush=True)


def _reap(child: subprocess.Popen[bytes]) -> None:
    try:
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=4)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
    finally:
        if child.stdin:
            child.stdin.close()
        if child.stdout:
            child.stdout.close()


def _start(stack: ExitStack, role: str, args: list[str], fds: tuple[int, ...]) -> subprocess.Popen[bytes]:
    entry = Path(__file__).resolve(strict=True).with_name("_opening_child.py")
    if not entry.is_file() or entry.is_symlink():
        raise ValueError("missing opening child")
    child = subprocess.Popen(
        [sys.executable, "-I", "-B", str(entry), role, *args],
        env={key: os.environ[key] for key in _PUBLIC},
        cwd="/",
        pass_fds=fds,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        bufsize=0,
    )
    stack.callback(_reap, child)
    return child


def _ready(child: subprocess.Popen[bytes], event: str, stopped: Event) -> bool:
    # Consume exactly the first bounded line. No worker is started while the
    # signing key, schema or result store is unavailable or the pipe is stalled.
    assert child.stdout is not None
    deadline = time.monotonic() + _STARTUP
    first = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ)
        while not stopped.is_set() and time.monotonic() < deadline and len(first) < 128:
            if not selector.select(0.1):
                continue
            byte = child.stdout.read(1)
            if not byte:
                break
            if byte == b"\n":
                if json.loads(first) != {"event": event}:
                    return False
                _emit(event)
                return True
            first.extend(byte)
    return False


def _monitor(signer: subprocess.Popen[bytes], worker: subprocess.Popen[bytes], stopped: Event, once: bool) -> int:
    # Both children emit only their existing content-free JSON events. Drain
    # concurrently even for a long multi-page scan, and reap both on any exit.
    assert signer.stdout is not None and worker.stdout is not None
    with selectors.DefaultSelector() as selector:
        for stream in (signer.stdout, worker.stdout):
            selector.register(stream, selectors.EVENT_READ, bytearray())
        deadline = None
        while selector.get_map():
            if stopped.is_set():
                return 0
            if deadline is not None and time.monotonic() >= deadline:
                return 1
            for key, _ in selector.select(0.15):
                data = os.read(key.fd, 4096)
                if not data:
                    if not once or key.data:
                        return 1
                    selector.unregister(key.fd)
                    # The signer may see EOF just before the worker exits.
                    deadline = time.monotonic() + 4
                    continue
                key.data.extend(data)
                while b"\n" in key.data:
                    line, _, rest = key.data.partition(b"\n")
                    key.data[:] = rest
                    _report(line, signer=key.fileobj is signer.stdout)
                if len(key.data) > 1024:
                    return 1
    return int(worker.wait(timeout=4) != 0 or signer.wait(timeout=4) != 0)


def _run(args: argparse.Namespace, stopped: Event) -> int:
    with ExitStack() as stack:
        client, server = socket.socketpair()
        stack.enter_context(client)
        stack.enter_context(server)
        common = ["--db", str(args.db)]
        with os.fdopen(args.key_fd, "rb", buffering=0), server:
            signer = _start(
                stack,
                "signer",
                [
                    *common,
                    "--state-dir",
                    str(args.state_dir),
                    "--channel-fd",
                    str(server.fileno()),
                    "--key-fd",
                    str(args.key_fd),
                ],
                (server.fileno(), args.key_fd),
            )
        if not _ready(signer, "signer_ready", stopped) or stopped.is_set():
            return 0 if stopped.is_set() else 1
        with client:
            worker = _start(
                stack,
                "worker",
                [
                    *common,
                    "--signer-fd",
                    str(client.fileno()),
                    "--interval",
                    str(args.interval),
                    "--page-size",
                    str(args.page_size),
                    *(["--once"] if args.once else []),
                ],
                (client.fileno(),),
            )
        if not _ready(worker, "opening_worker_ready", stopped):
            return 0 if stopped.is_set() else 1
        return _monitor(signer, worker, stopped, args.once)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run a dedicated Catalog opening signer and worker", allow_abbrev=False
    )
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--key-fd", required=True, type=int)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--page-size", type=int, default=50)
    args = parser.parse_args()
    try:
        _config()
        if (
            not 0.25 <= args.interval <= 30
            or not 1 <= args.page_size <= 100
            or args.key_fd < 3
            or not stat.S_ISFIFO(os.fstat(args.key_fd).st_mode)
            or not args.db.is_file()
            or args.db.resolve(strict=True) != args.db
            or not args.state_dir.is_dir()
            or args.state_dir.resolve(strict=True) != args.state_dir
            or args.db.parent == args.state_dir
        ):
            raise ValueError("invalid opening pair configuration")
    except (OSError, ValueError, RuntimeError, OverflowError):
        _emit("configuration_invalid")
        return 2

    stopped = Event()

    def stop(*_: object) -> None:
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        result = _run(args, stopped)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        result = 1
    _emit("opening_pair_failed" if result else "opening_pair_stopped")
    return result


if __name__ == "__main__":
    sys.exit(main())
