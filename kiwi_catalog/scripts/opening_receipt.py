# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Accept one signed platform installation on private stdin. No signing capability."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from kiwi_catalog.core.errors import ConflictError, ValidationError
from kiwi_catalog.services.opening_installation import record_installation

MAX_DOCUMENT = 16384


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate field")
    return value


def receive(db: Path, data: bytes) -> str:
    if not 0 < len(data) <= MAX_DOCUMENT:
        raise ValidationError("invalid receipt size")
    document = json.loads(data.decode("utf-8"), object_pairs_hook=_strict_object)
    if isinstance(document, dict) and set(document) == {"installation", "control_loss", "signature"}:
        original = document["installation"]
        if (not isinstance(original, dict) or set(original) != {"receipt", "signature"}
                or not isinstance(original["receipt"], dict) or not isinstance(original["signature"], str)
                or not isinstance(document["control_loss"], dict) or not isinstance(document["signature"], str)):
            raise ValidationError("invalid control loss notice")
        return record_installation(db, original["receipt"], original["signature"],
                                   control_loss=document["control_loss"], loss_signature=document["signature"])
    if (not isinstance(document, dict) or set(document) != {"receipt", "signature"}
            or not isinstance(document["receipt"], dict) or not isinstance(document["signature"], str)):
        raise ValidationError("invalid receipt format")
    return record_installation(db, document["receipt"], document["signature"])


def main() -> int:
    parser = argparse.ArgumentParser(description="Record one signed installation from standard input")
    parser.add_argument("--db", type=Path, required=True)
    args = parser.parse_args()
    try:
        status = receive(args.db, sys.stdin.buffer.read(MAX_DOCUMENT + 1))
    except (ValidationError, ValueError, RecursionError):
        status = "rejected"
    except ConflictError:
        status = "conflict"
    except (OSError, RuntimeError, sqlite3.Error):
        status = "unavailable"
    print(json.dumps({"status":status}, separators=(",", ":")))
    if status in ("recorded", "held"):
        return 0
    return 1 if status == "unavailable" else 2


if __name__ == "__main__":
    sys.exit(main())
