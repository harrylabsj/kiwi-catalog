# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Read-only opening status for the private installation delivery channel.

Accepts one ``opening_ref`` on standard input and reports the owner-side
projection state. No receipt, signature, credential or identifier other than
the digest is accepted, and nothing here grants or withdraws authorization.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

from kiwi_catalog.core.errors import ValidationError
from kiwi_catalog.services.opening_center import DIGEST, _view

MAX_REQUEST = 256


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate field")
    return value


def _request(data: bytes) -> str:
    if not 0 < len(data) <= MAX_REQUEST:
        raise ValidationError("invalid request size")
    document = json.loads(data.decode("utf-8"), object_pairs_hook=_strict_object)
    if (not isinstance(document, dict) or set(document) != {"opening_ref"}
            or not isinstance(document["opening_ref"], str)
            or not DIGEST.fullmatch(document["opening_ref"])):
        raise ValidationError("invalid opening reference")
    return document["opening_ref"]


def _read_only(db: Path) -> sqlite3.Connection:
    target = db.resolve(strict=True)
    conn = sqlite3.connect(f"file:{target}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    return conn


def status(db: Path, opening_ref: str) -> dict[str, Any]:
    """One bounded read-only projection. ``unknown`` means not recorded here."""
    with closing(_read_only(db)) as conn:
        saved = conn.execute(
            "select opening_id from opening_installations where opening_ref=?", (opening_ref,)
        ).fetchone()
        if not saved:
            return {"opening_ref": opening_ref, "status": "unknown"}
        row = conn.execute(
            "select * from opening_intents where opening_id=?", (saved["opening_id"],)
        ).fetchone()
        if not row:
            return {"opening_ref": opening_ref, "status": "unknown"}
        view = _view(conn, row)
        return {
            "opening_ref": opening_ref,
            "status": {
                "state": view["status"],
                "control_review_required": bool(view.get("control_review_required")),
                "signing_pending": bool(view.get("signing_pending")),
            },
        }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Report one recorded opening installation state (read-only)",
        allow_abbrev=False,
    )
    parser.add_argument("--db", type=Path, required=True)
    args = parser.parse_args()
    result: dict[str, Any] = {"opening_ref": None, "status": "rejected"}
    code = 2
    try:
        opening_ref = _request(sys.stdin.buffer.read(MAX_REQUEST + 1))
        result = status(args.db, opening_ref)
        code = 0
    except (ValidationError, ValueError, RecursionError):
        pass
    except (OSError, RuntimeError, sqlite3.Error, KeyError, TypeError):
        # A malformed stored projection is reported as unavailable, never as
        # a state, and never as a write.
        result, code = {"opening_ref": None, "status": "unavailable"}, 1
    print(json.dumps(result, separators=(",", ":")))
    return code


if __name__ == "__main__":
    sys.exit(main())
