# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Private signer process for a supervisor-provisioned local opening worker."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import stat
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kiwi_catalog.core.errors import ShoppingCliError
from kiwi_catalog.scripts.opening_worker import _config, _private_channel
from kiwi_catalog.services.opening_signer import MAX_PROPOSAL, check_signer, sign_pending


def _key(fd: int) -> Ed25519PrivateKey:
    # A one-shot pipe from the trusted launcher. No key path, argv, env,
    # application socket, terminal input or development-key fallback.
    if fd < 3 or not stat.S_ISFIFO(os.fstat(fd).st_mode):
        raise ValueError("private key pipe required")
    with os.fdopen(fd, "rb") as source:
        material = bytearray(33)
        try:
            if source.readinto(material) != 32:
                raise ValueError("invalid key input")
            key = Ed25519PrivateKey.from_private_bytes(memoryview(material)[:32])
        finally:
            material[:] = bytes(len(material))
    if key.public_key().public_bytes_raw() != _config().public_bytes_raw():
        raise ValueError("incorrect signer identity")
    return key


def _event(name: str) -> None:
    print(json.dumps({"event": name}, separators=(",", ":")), flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Sign current Catalog opening requests on a dedicated channel")
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--channel-fd", required=True, type=int)
    parser.add_argument("--key-fd", required=True, type=int)
    args = parser.parse_args()
    try:
        db = args.db.resolve(strict=True)
        if not db.is_file() or args.channel_fd == args.key_fd:
            raise ValueError("invalid signing configuration")
        key = _key(args.key_fd)
        with _private_channel(args.channel_fd) as channel, channel.makefile("rb") as stream:
            check_signer(db, args.state_dir)
            _event("signer_ready")
            while True:
                line = stream.readline(MAX_PROPOSAL + 2)
                if not line:
                    return 0
                if not line.endswith(b"\n") or len(line) > MAX_PROPOSAL + 1:
                    _event("signer_rejected")
                    return 1
                try:
                    result, replay = sign_pending(db, args.state_dir, line[:-1], sign=key.sign)
                except (ShoppingCliError, ValueError, RecursionError, TypeError, KeyError):
                    _event("signer_rejected")
                    channel.sendall(b"denied\n")
                    continue
                _event("signer_replayed" if replay else "signer_recorded")
                channel.sendall(result.hex().encode("ascii") + b"\n")
    except (OSError, ValueError, sqlite3.Error, RuntimeError, OverflowError, ShoppingCliError):
        _event("signer_unavailable")
        return 1


if __name__ == "__main__":
    sys.exit(main())
