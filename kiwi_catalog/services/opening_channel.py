# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Bounded, private Unix signature transport for independent local services."""
from __future__ import annotations

import os
import re
import socket
import stat
import time
from pathlib import Path
from threading import Event

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kiwi_catalog.services.opening_installation import SignerUnavailable


def check_directory(path: Path) -> None:
    if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent:
        raise ValueError("absolute private socket directory required")
    info = path.parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("invalid socket directory")


def channel_sign(channel: socket.socket, key: Ed25519PublicKey, payload: bytes, stopped: Event,
                  *, deadline: float | None = None) -> bytes:
    if stopped.is_set():
        raise SignerUnavailable
    # No pipelining. A broken or timed-out channel is terminal: the
    # supervisor must replace the pair so a late response cannot be reused.
    if deadline is None:
        deadline = time.monotonic() + 3.0
    channel.settimeout(max(0.001, deadline - time.monotonic()))
    channel.sendall(payload + b"\n")
    reply = bytearray()
    while len(reply) < 129:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("signer response timeout")
        channel.settimeout(left)
        if stopped.is_set():
            raise SignerUnavailable
        part = channel.recv(130 - len(reply))
        if not part:
            raise ConnectionError("signer disconnected")
        reply.extend(part)
        if reply == b"denied\n":
            raise SignerUnavailable
    if stopped.is_set():
        raise SignerUnavailable
    if not re.fullmatch(rb"[0-9a-f]{128}\n", reply):
        raise ValueError("invalid signer response")
    signature = bytes.fromhex(reply[:-1].decode("ascii"))
    try:
        key.verify(signature, payload)
    except InvalidSignature as exc:
        raise ValueError("unverified signer response") from exc
    return signature


def request_signature(path: Path, key: Ed25519PublicKey, payload: bytes, stopped: Event) -> bytes:
    # One connection per proposal, one bounded response. The private signing
    # service receives only the canonical, domain-separated message.
    try:
        check_directory(path)
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or stopped.is_set():
            raise SignerUnavailable
        deadline = time.monotonic() + 3.0
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(3.0)
            client.connect(os.fspath(path))
            return channel_sign(client, key, payload, stopped, deadline=deadline)
    except (OSError, ValueError) as exc:
        raise SignerUnavailable from exc
