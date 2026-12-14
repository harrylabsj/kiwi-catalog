# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Private Catalog opening worker. No HTTP server, signing key or implicit migration."""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import socket
import sqlite3
import sys
from collections.abc import Callable
from contextlib import ExitStack, closing
from pathlib import Path
from threading import Event
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kiwi_catalog.db.session import open_connection
from kiwi_catalog.services.opening_center import DIGEST
from kiwi_catalog.services.opening_channel import channel_sign, check_directory, request_signature
from kiwi_catalog.services.opening_installation import process_pending


def _config() -> Ed25519PublicKey:
    host = os.environ.get("KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX", "")
    issuer = os.environ.get("KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX", "")
    artifact = os.environ.get("KIWI_CATALOG_OPENING_ARTIFACT_DIGEST", "")
    base = os.environ.get("KIWI_CATALOG_PUBLIC_BASE_URL", "").rstrip("/")
    parsed = urlsplit(base)
    if (host == issuer or not all(re.fullmatch("[a-f0-9]{64}", k) for k in (host, issuer))
            or not DIGEST.fullmatch(artifact) or not parsed.hostname or parsed.username is not None
            or base != "https://" + parsed.netloc):
        raise ValueError("incomplete worker configuration")
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(issuer))


def _private_channel(fd: int) -> socket.socket:
    # The launcher grants one worker a dedicated, unnamed socketpair end.
    # No listeners, named endpoints, network transports or stdio.
    if fd < 3:
        raise ValueError("private descriptor required")
    channel = socket.socket(fileno=fd)
    try:
        channel.set_inheritable(False)
        if (channel.family != socket.AF_UNIX or channel.type != socket.SOCK_STREAM
                or channel.getsockname() or channel.getpeername()):
            raise ValueError("private socketpair required")
        return channel
    except Exception:
        channel.close()
        raise


def _emit(event: str, **counts: int) -> None:
    print(json.dumps({"event": event, **counts}, separators=(",", ":")), flush=True)


def run(db: Path, *, sign: Callable[[bytes], bytes], stopped: Event, interval: float,
        page_size: int, once: bool) -> int:
    cursor = 0
    failures = 0
    retry = False
    while not stopped.is_set():
        try:
            report = process_pending(db, sign=sign, after=cursor, limit=page_size, stopped=stopped)
        except sqlite3.OperationalError:
            if stopped.is_set():
                break
            _emit("database_unavailable")
            if once:
                return 1
            failures = min(failures + 1, 5)
            stopped.wait(min(15.0, interval * (2 ** failures)))
            continue
        if stopped.is_set():
            break
        cursor = report.pop("next")
        if report.pop("signer_unavailable", 0):
            _emit("signer_unavailable")
            retry = True
        if report.get("busy"):
            retry = True
        if report or once:
            _emit("opening_scan", **report)
        if cursor:
            continue
        if once:
            return 1 if retry else 0
        failures = min(failures + 1, 5) if retry else 0
        stopped.wait(min(15.0, interval * (2 ** failures)) if retry else interval)
        retry = False
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Reconcile signed Catalog installations with original devices")
    parser.add_argument("--db", required=True, type=Path)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--signer-socket", type=Path)
    target.add_argument("--signer-fd", type=int, help="dedicated socketpair end from a trusted launcher")
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--page-size", type=int, default=50)
    parser.add_argument("--once", action="store_true", help="scan one pass across all pages and exit")
    args = parser.parse_args()
    stopped = Event()
    try:
        if not 0.25 <= args.interval <= 30 or not 1 <= args.page_size <= 100:
            raise ValueError("invalid scan bounds")
        key = _config()
        if args.signer_socket is not None:
            check_directory(args.signer_socket)
        db = args.db.resolve(strict=True)
        with closing(open_connection(db, migrate=False)):
            pass
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        _emit("configuration_invalid")
        return 2

    def stop(*_: object) -> None:
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        with ExitStack() as stack:
            channel = (stack.enter_context(_private_channel(args.signer_fd))
                       if args.signer_fd is not None else None)

            def sign(data: bytes) -> bytes:
                if channel is not None:
                    return channel_sign(channel, key, data, stopped)
                return request_signature(args.signer_socket, key, data, stopped)

            _emit("opening_worker_ready")
            return run(db, sign=sign, stopped=stopped, interval=args.interval,
                       page_size=args.page_size, once=args.once)
    except (OSError, RuntimeError, ValueError, sqlite3.Error):
        _emit("worker_failed")
        return 1
    finally:
        _emit("opening_worker_stopped")


if __name__ == "__main__":
    sys.exit(main())
