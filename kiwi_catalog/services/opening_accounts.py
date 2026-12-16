# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""WorkBuddy account binding for store openings (docs/workbuddy-store-opening.md).

A trusted platform host signs a per-purpose identity proof; Catalog verifies it
against ``KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX`` (the same independent host
key used for installation receipts — never a Catalog issuer key, and the host
key must differ from ``KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX``). The proof carries only an opaque ``account_scope`` digest computed by the
unified WorkBuddy client from its real ``clientId`` and ``open_id`` (the
purpose constant is not a ``clientId``): the raw ``open_id``, codes and keys
never enter the request body, the database or logs. The stability of the user
identity behind the scope digest is guaranteed by the signing trusted host, not
by any Catalog-side constant. The scope contains no session or device binding.

Lifecycle inside the owner ``owner_operation`` transaction: ``create`` reserves
a ``workbuddy_account_links`` row (``confirmed_at`` NULL, ``app_id`` NULL); the
owner confirming the original opening writes ``confirmed_at``; the ``app_id``
stays NULL until a verified installation records the actual application after
that confirmation (deployment verification). Withdrawing an unconfirmed
original releases only the reservation, while a confirmed binding survives
withdrawal, expiry and deployment failure.

A confirmed binding whose original opening was later withdrawn may be carried
over to a new opening of the same (account, merchant, scope) triple by
``reserve`` — only when the old intent was explicitly canceled, the link row
never gained an ``app_id``, no installation or issuance exists for the old
opening, and the new request matches exactly. The carried-over row keeps its
original ``confirmed_at``: the new opening still needs its own separately
confirmed consent, and withdrawing the new opening before that confirmation
must not release the earlier confirmed binding. Any other conflict is refused.
The withdrawn opening's original scope stays verifiable from its own immutable
``opening_intents`` row.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes
from kiwi_catalog.core.errors import ConflictError, ValidationError

PROOF_PURPOSE = "kiwi.workbuddy-account.v1"
MAX_PROOF_TTL = 300
_HEX128 = re.compile(r"[a-f0-9]{128}")
_SCOPE = re.compile(r"sha256:[a-f0-9]{64}")
_ORIGIN_HOST = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
    r"(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*"
)


def _host_key() -> str:
    return os.environ.get("KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX", "")


def _issuer_key() -> str:
    return os.environ.get("KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX", "")


def _canonical_https_origin(value: Any) -> str | None:
    """Return a canonical HTTPS origin or None; paths, userinfo and default ports are rejected."""
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    if not value.startswith("https://") or value.endswith("/") or value != value.lower():
        return None
    authority = value[8:]
    if not authority or any(ch in authority for ch in "/?#@\\"):
        return None
    if any(not ("!" <= ch <= "~") for ch in authority):
        return None
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            return None
        host = authority[1:end]
        tail = authority[end + 1:]
        if not tail:
            port_text = ""
        elif tail.startswith(":"):
            port_text = tail[1:]
            if not port_text:
                return None
        else:
            return None
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return None
    else:
        host, sep, port_text = authority.partition(":")
        if len(host) > 253 or not _ORIGIN_HOST.fullmatch(host):
            return None
        if sep and not port_text:
            return None
        if not sep:
            port_text = ""
    if port_text:
        if not re.fullmatch(r"[1-9][0-9]{0,4}", port_text):
            return None
        port = int(port_text)
        if port == 443 or not 1 <= port <= 65535:
            return None
    return value


def verify_identity(identity: Any, base_url: str, merchant_id: str, request_id: str) -> str:
    """Validate ``{proof, signature}`` and return the opaque account scope.

    Raises ValidationError on any structural, freshness or signature problem.
    Refuses when the trusted host key is not configured (fail closed), when a
    configured issuer key is malformed or equals the host key, when the proof
    audience is not the current canonical HTTPS Catalog origin, or when the
    purpose is wrong or the proof has expired. Failures never echo key or
    proof content.
    """
    host = _host_key()
    issuer = _issuer_key()
    if (not re.fullmatch(r"[a-f0-9]{64}", host)
            or (issuer != "" and (issuer == host
                                  or not re.fullmatch(r"[a-f0-9]{64}", issuer)))):
        raise ValidationError("trusted workbuddy identity verification unavailable")
    origin = _canonical_https_origin(base_url)
    if origin is None:
        raise ValidationError("trusted workbuddy identity verification unavailable")
    if not isinstance(identity, dict) or set(identity) != {"proof", "signature"}:
        raise ValidationError("invalid workbuddy identity envelope")
    proof = identity["proof"]
    signature = identity["signature"]
    if not isinstance(signature, str) or not _HEX128.fullmatch(signature):
        raise ValidationError("invalid workbuddy identity signature")
    if not isinstance(proof, dict):
        raise ValidationError("invalid workbuddy identity proof")
    expected = {"purpose": PROOF_PURPOSE, "audience": origin, "merchant_id": merchant_id,
                "request_id": request_id}
    if (set(proof) != set(expected) | {"account_scope", "issued_at", "expires_at"}
            or any(proof[k] != v for k, v in expected.items())
            or not isinstance(proof["account_scope"], str)
            or not _SCOPE.fullmatch(proof["account_scope"])
            or type(proof["issued_at"]) is not int or type(proof["expires_at"]) is not int):
        raise ValidationError("invalid workbuddy identity proof")
    issued, expires = proof["issued_at"], proof["expires_at"]
    now = int(time.time())
    if not 0 < expires - issued <= MAX_PROOF_TTL or not issued <= now < expires:
        raise ValidationError("workbuddy identity proof expired or not yet valid")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(host)).verify(
            bytes.fromhex(signature), canonical_bytes(proof))
    except (InvalidSignature, ValueError, TypeError, ValidationError, RecursionError):
        raise ValidationError("workbuddy identity proof signature rejected") from None
    return proof["account_scope"]


def reservation(conn: sqlite3.Connection, opening_id: str) -> sqlite3.Row | None:
    """The account link row for an opening, reserved or confirmed."""
    return conn.execute("select * from workbuddy_account_links where opening_id=?",
                        (opening_id,)).fetchone()


def _intent(conn: sqlite3.Connection, opening_id: str) -> sqlite3.Row | None:
    return conn.execute("select * from opening_intents where opening_id=?",
                        (opening_id,)).fetchone()


def _intent_matches(conn: sqlite3.Connection, opening_id: str, merchant_id: str,
                    account_id: int, account_scope: str) -> sqlite3.Row | None:
    """Return the intent row only when its persisted scope and owner match exactly."""
    intent = _intent(conn, opening_id)
    if intent is None:
        return None
    try:
        data = json.loads(intent["intent_json"])
    except (TypeError, ValueError, RecursionError):
        return None
    if (not isinstance(data, dict)
            or data.get("workbuddy_account_scope") != account_scope
            or intent["merchant_id"] != merchant_id
            or int(intent["account_id"]) != int(account_id)):
        return None
    return intent


def _carry_over_ok(conn: sqlite3.Connection, existing: sqlite3.Row, opening_id: str,
                   merchant_id: str, account_id: int, account_scope: str) -> bool:
    """A confirmed binding may move to a new opening only under every guard."""
    if existing["confirmed_at"] is None or existing["app_id"] is not None:
        return False
    if (existing["merchant_id"] != merchant_id
            or int(existing["account_id"]) != int(account_id)
            or existing["account_scope"] != account_scope):
        return False
    old = _intent_matches(conn, existing["opening_id"], merchant_id, account_id, account_scope)
    if old is None or old["canceled_at"] is None:
        return False
    if conn.execute("select 1 from opening_installations where opening_id=? limit 1",
                    (existing["opening_id"],)).fetchone():
        return False
    if conn.execute("select 1 from deployment_evidence where opening_id=? limit 1",
                    (existing["opening_id"],)).fetchone():
        return False
    return _intent_matches(conn, opening_id, merchant_id, account_id, account_scope) is not None


def reserve(conn: sqlite3.Connection, opening_id: str, merchant_id: str,
            account_id: int, account_scope: str) -> None:
    """Reserve the (account, merchant, scope) triple; confirmed only by the owner.

    The reserved row starts with both ``confirmed_at`` and ``app_id`` NULL;
    only a verified installation later locks the real ``app_id``. Uniqueness is
    enforced by the database for concurrent racers; a conflict yields a safe
    message with no cross-account detail. Identical retries are idempotent. A
    confirmed binding of the same triple whose original opening was withdrawn
    without any installation or issuance is carried over to the new opening,
    keeping its original ``confirmed_at`` (see module docstring).
    """
    existing_rows = conn.execute(
        "select * from workbuddy_account_links where opening_id=? or account_scope=?",
        (opening_id, account_scope)).fetchall()
    if existing_rows:
        if len(existing_rows) == 1:
            existing = existing_rows[0]
            if (existing["opening_id"] == opening_id and existing["account_scope"] == account_scope
                    and existing["merchant_id"] == merchant_id
                    and int(existing["account_id"]) == int(account_id)):
                return
            if _carry_over_ok(conn, existing, opening_id, merchant_id, account_id, account_scope):
                try:
                    updated = conn.execute(
                        "update workbuddy_account_links set opening_id=? where account_scope=?",
                        (opening_id, existing["account_scope"])).rowcount
                except sqlite3.IntegrityError:
                    raise ConflictError(
                        "workbuddy account is already linked to another opening") from None
                if updated == 1:
                    return
        raise ConflictError("workbuddy account is already linked to another opening")
    try:
        conn.execute(
            "insert into workbuddy_account_links(account_scope,account_id,merchant_id,opening_id,"
            "confirmed_at,app_id,created_at) values(?,?,?,?,null,null,?)",
            (account_scope, int(account_id), merchant_id, opening_id, int(time.time())))
    except sqlite3.IntegrityError:
        raise ConflictError(
            "workbuddy account or merchant is already linked to another opening") from None


def confirm(conn: sqlite3.Connection, opening_id: str) -> None:
    """Owner confirmed the original opening: fix the reservation in place.

    The link row's scope, account and merchant must equal the
    ``workbuddy_account_scope``, ``account_id`` and ``merchant_id`` recorded in
    the opening's own intent; any mismatch is a refusal. Re-confirming is
    idempotent.
    """
    intent = _intent(conn, opening_id)
    try:
        data = json.loads(intent["intent_json"]) if intent is not None else None
    except (TypeError, ValueError, RecursionError):
        data = None
    expected_scope = data.get("workbuddy_account_scope") if isinstance(data, dict) else None
    row = reservation(conn, opening_id)
    if row is None:
        raise ConflictError("workbuddy account reservation missing")
    if (intent is None or not isinstance(expected_scope, str)
            or not _SCOPE.fullmatch(expected_scope)
            or row["account_scope"] != expected_scope
            or int(row["account_id"]) != int(intent["account_id"])
            or row["merchant_id"] != intent["merchant_id"]):
        raise ConflictError("workbuddy account reservation does not match the opening intent")
    if conn.execute("update workbuddy_account_links set confirmed_at=? where opening_id=? "
                    "and confirmed_at is null", (int(time.time()), opening_id)).rowcount:
        return


def release(conn: sqlite3.Connection, opening_id: str) -> None:
    """Release an unconfirmed reservation only; confirmed bindings are permanent.

    This covers the carried-over case too: a binding that kept its earlier
    ``confirmed_at`` across openings is never released by withdrawing the new
    opening before that opening's own confirmation.
    """
    conn.execute("delete from workbuddy_account_links where opening_id=? and confirmed_at is null "
                 "and app_id is null", (opening_id,))


def require_bound_account(conn: sqlite3.Connection, opening_id: str,
                          merchant_id: str, account_scope: str) -> None:
    """Installation-side check: the opening must be bound to this exact identity.

    Compares only the confirmed binding of the same original opening and
    merchant; the bound row's scope, ``account_id`` and ``merchant_id`` must
    also match the opening's own intent. Any mismatch is a safe, non-leaking
    refusal. Call inside the installation transaction.
    """
    row = conn.execute(
        "select merchant_id,account_id,account_scope from workbuddy_account_links "
        "where opening_id=? and confirmed_at is not null", (opening_id,)).fetchone()
    intent = _intent(conn, opening_id)
    try:
        data = json.loads(intent["intent_json"]) if intent is not None else None
    except (TypeError, ValueError, RecursionError):
        data = None
    intent_scope = data.get("workbuddy_account_scope") if isinstance(data, dict) else None
    if (row is None or intent is None or intent_scope != account_scope
            or row["merchant_id"] != merchant_id
            or row["account_scope"] != account_scope
            or int(row["account_id"]) != int(intent["account_id"])
            or row["merchant_id"] != intent["merchant_id"]):
        raise ConflictError("opening is not bound to this verified workbuddy account")


def downgrade_blocked(conn: sqlite3.Connection, account_id: int, merchant_id: str) -> bool:
    """True when this account or merchant already reserved/bound a workbuddy account.

    Such an account or merchant must never fall back to the pre-binding path,
    including after an unconfirmed reservation was released by withdrawal.
    """
    return conn.execute(
        "select 1 from workbuddy_account_links where account_id=? or merchant_id=? "
        "union all select 1 from opening_intents where (account_id=? or merchant_id=?) "
        "and case when json_valid(intent_json) then json_extract(intent_json,"
        "'$.workbuddy_account_scope') end is not null limit 1",
        (int(account_id), merchant_id, int(account_id), merchant_id)).fetchone() is not None
