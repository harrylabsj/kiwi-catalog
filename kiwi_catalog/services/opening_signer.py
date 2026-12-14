# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Independent signing policy for recorded installations. No public entry point."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
import time
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes
from kiwi_catalog.core.errors import ValidationError
from kiwi_catalog.db.migrations import CURRENT_SCHEMA_VERSION
from kiwi_catalog.services.opening_installation import _proposal

MAX_PROPOSAL = 16384


def _snapshot(db: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=0.5)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("pragma query_only=on")
        conn.execute("pragma trusted_schema=off")
        conn.execute("begin")
        if conn.execute("pragma user_version").fetchone()[0] != CURRENT_SCHEMA_VERSION:
            raise ValidationError("unverified catalog")
        return conn
    except Exception:
        conn.close()
        raise


def _authorize(db: Path, opening: str, payload: bytes) -> int:
    # A peer may select an opening for review, never the claims to sign.
    # Read a live WAL snapshot. Immutable mode could hide a recent withdrawal.
    with closing(_snapshot(db)) as conn:
        row = conn.execute("select opening_ref from opening_installations where opening_id=?", (opening,)).fetchone()
        if not row:
            raise ValidationError("missing installation")
        proposal = _proposal(conn, row["opening_ref"], phase="verify")
        if isinstance(proposal, str) or canonical_bytes(proposal[0]) != payload:
            raise ValidationError("not the pending signing request")
        return int(proposal[0]["approval"]["expires_at"])


def _ledger(directory: Path) -> sqlite3.Connection:
    info = directory.lstat()
    if (not directory.is_absolute() or directory.resolve(strict=True) != directory
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise ValueError("private result directory required")
    path = directory / "opening-signatures.sqlite"
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CREAT, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise ValueError("private result store required")
    finally:
        os.close(fd)
    conn = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=1.0)
    try:
        conn.execute("pragma trusted_schema=off")
        conn.execute("pragma synchronous=full")
        conn.execute("create table if not exists results (opening_hash blob primary key, "
                     "request_hash blob not null, signature blob not null, expires_at integer not null)")
        return conn
    except Exception:
        conn.close()
        raise


def check_signer(db: Path, directory: Path) -> None:
    """Reject an incompatible catalog or inaccessible state before signalling readiness."""
    if db.parent == directory:
        raise ValueError("dedicated result directory required")
    with closing(_snapshot(db)) as conn:
        conn.execute("select opening_ref from opening_installations limit 0")
    with closing(_ledger(directory)) as ledger:
        ledger.execute("select opening_hash,request_hash,signature,expires_at from results limit 0")


def sign_pending(db: Path, directory: Path, payload: bytes, *,
                 sign: Callable[[bytes], bytes]) -> tuple[bytes, bool]:
    """Return a verified result only after committing the private signer journal."""
    if not 0 < len(payload) <= MAX_PROPOSAL:
        raise ValidationError("invalid proposal size")
    document = json.loads(payload.decode("utf-8"))
    opening = document.get("opening_id") if isinstance(document, dict) else None
    if not isinstance(opening, str) or not re.fullmatch(r"opn_[a-zA-Z0-9_-]{32}", opening):
        raise ValidationError("invalid opening")
    issuer = bytes.fromhex(os.environ["KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX"])
    verifier = Ed25519PublicKey.from_public_bytes(issuer)
    index = hashlib.sha256(opening.encode()).digest()
    request = hashlib.sha256(issuer + payload).digest()
    if db.parent == directory:
        raise ValueError("dedicated result directory required")
    with closing(_ledger(directory)) as ledger, ledger:
        # Serialize only this signer's result store, never the business DB.
        ledger.execute("begin immediate")
        deadline = _authorize(db, opening, payload)
        prior = ledger.execute("select request_hash,signature,expires_at from results where opening_hash=?",
                               (index,)).fetchone()
        if prior:
            if prior[0] != request or prior[2] != deadline:
                raise ValidationError("conflicting original result")
            signature = prior[1]
        else:
            signature = sign(payload)
        try:
            if not isinstance(signature, bytes) or len(signature) != 64:
                raise ValidationError("invalid signature size")
            verifier.verify(signature, payload)
        except InvalidSignature as exc:
            raise ValidationError("invalid signing result") from exc
        if not prior:
            ledger.execute("insert into results values(?,?,?,?)", (index, request, signature, deadline))
        ledger.execute("delete from results where expires_at<=?", (int(time.time()),))
    # Recheck after signing, also on cache hits. The worker independently
    # performs its own in-transaction check immediately before issuance.
    if _authorize(db, opening, payload) != deadline:
        raise ValidationError("changed approval window")
    return signature, prior is not None
