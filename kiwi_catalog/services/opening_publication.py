# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Fresh, per-request host control checks for the first publication of a recorded installation."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes, canonical_digest
from kiwi_catalog.a2a.request_signature import DEFAULT_CLOCK_SKEW_SECONDS
from kiwi_catalog.core.errors import ConflictError, PermissionDenied, ValidationError
from kiwi_catalog.services.enrollments import verify_opening_binding_owner
from kiwi_catalog.services.opening_center import audit, control_lost
from kiwi_catalog.services.opening_channel import request_signature
from kiwi_catalog.services.opening_installation import SignerUnavailable, _original, _validate
from kiwi_catalog.services.opening_issuer import _binding, _envelope, _intent_scope, _verify

PURPOSE = "kiwi.workbuddy-first-publication.v1"
UNVERIFIED = "original application control not verified"


def _required(condition: Any) -> None:
    if not condition:
        raise ConflictError(UNVERIFIED)


def _snapshot(conn: sqlite3.Connection, agent: str, binding_id: str,
              revision: int, expected: int) -> dict[str, Any] | None:
    enrollment = conn.execute(
        "select * from enrollments where catalog_agent_id=? and binding_id=?", (agent, binding_id),
    ).fetchone()
    if enrollment is None or enrollment["status"] == "published":
        # A first activation on an installed binding needs its original
        # enrollment. Do not reinterpret missing records as pre-enrollment.
        _required(not conn.execute(
            "select 1 from runtime_bindings b join opening_installations s "
            "on b.runtime_origin=s.runtime_origin or b.key_thumbprint=s.key_thumbprint "
            "where b.catalog_agent_id=? and b.binding_id=? and not exists "
            "(select 1 from card_publications where catalog_agent_id=?)", (agent, binding_id, agent),
        ).fetchone())
        return None
    record = conn.execute(
        "select d.*,s.receipt_json,s.signature as receipt_signature,s.opening_ref from deployment_evidence d "
        "left join opening_installations s using(opening_id) where d.enrollment_id=?",
        (enrollment["enrollment_id"],),
    ).fetchone()
    if not record or not record["receipt_json"]:
        # Legacy enrollment and direct issuer approvals have no independent installation.
        # A partially missing installed record must never downgrade to those flows.
        _required(not conn.execute(
            "select 1 from opening_installations where runtime_origin=? or key_thumbprint=?",
            (enrollment["runtime_origin"], enrollment["key_thumbprint"]),
        ).fetchone())
        if record:
            _required(not conn.execute(
                "select 1 from opening_audit where opening_id=? and event='installation_recorded'",
                (record["opening_id"],),
            ).fetchone())
        return None
    opening = record["opening_id"]
    _required(enrollment["status"] == "bound" and expected == 0 and record["consumed_at"] is not None
              and not control_lost(conn, opening))
    _required(not conn.execute("select 1 from card_publications where catalog_agent_id=?", (agent,)).fetchone())
    receipt = json.loads(record["receipt_json"])
    _validate(receipt, record["receipt_signature"])
    owner = _original(conn, receipt)
    scope = _intent_scope(owner)
    if scope is not None:
        # First publication of a bound opening requires the confirmed account
        # link, still pointed at the receipt's original application and this
        # exact account.
        _binding(conn, opening, owner["merchant_id"], scope,
                 account_id=owner["account_id"], app_id=receipt["app_id"])
    proof = json.loads(record["approval_json"])
    digest = canonical_digest(receipt)
    _required(all(receipt[k] == enrollment[k] for k in ("runtime_origin", "key_thumbprint", "generation", "service_epoch")))
    _required(owner["opening_id"] == opening and receipt["opening_ref"] == record["opening_ref"]
              and owner["merchant_id"] == enrollment["merchant_id"] and record["evidence_digest"] == digest
              and record["deployment_id"] == receipt["deployment_id"]
              and proof["enrollment_id"] == enrollment["enrollment_id"] and proof["account_id"] == owner["account_id"]
              and _verify(os.environ.get("KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX", ""), record["signature"],
                          _envelope(opening, owner["intent_digest"], digest, proof)))
    _required(conn.execute(
        "select 1 from opening_audit where opening_id=? and event='installation_recorded' and digest=?",
        (opening, digest),
    ).fetchone())
    binding = conn.execute(
        "select * from runtime_bindings where catalog_agent_id=? and binding_id=? and status='active'",
        (agent, binding_id),
    ).fetchone()
    _required(binding and (not binding["expires_at"] or datetime.fromisoformat(binding["expires_at"]) > datetime.now(UTC)))
    verify_opening_binding_owner(conn, binding, account_id=owner["account_id"])
    version = conn.execute(
        "select digest,canonical_bytes from agent_card_versions where catalog_agent_id=? and card_revision=?",
        (agent, revision),
    ).fetchone()
    _required(version and version["digest"] == receipt["card_digest"] == enrollment["approved_card_digest"]
              and canonical_digest(json.loads(version["canonical_bytes"])) == version["digest"])
    return {"opening": opening, "digest": digest, "audience": receipt["audience"],
            "host_key": os.environ["KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX"],
            "binding": tuple(binding), "enrollment": tuple(enrollment), "record": tuple(record)}


def check_first_publication(conn: sqlite3.Connection, agent: str, request: dict[str, Any],
                            revision: int, expected: int) -> None:
    """Called after runtime signature and nonce validation, before the first public write."""
    try:
        binding = request["binding_id"]
        before = _snapshot(conn, agent, binding, revision, expected)
        if before is None:
            return
        challenge = {"purpose": PURPOSE, "audience": before["audience"], "receipt_digest": before["digest"],
                     "nonce": secrets.token_hex(32),
                     "publication_digest": canonical_digest([agent, binding, revision, expected, request["nonce"]])}
        message = canonical_bytes(challenge)
        host = Ed25519PublicKey.from_public_bytes(bytes.fromhex(before["host_key"]))
        path = Path(os.environ.get("KIWI_CATALOG_OPENING_CONTROL_SOCKET", ""))
        # The only write so far is replay prevention. Persist it, release the
        # lock, and let the owner or a loss notice win while the host responds.
        conn.commit()
        deadline = time.monotonic() + 3.0
        signature = request_signature(path, host, message, Event())
        conn.execute("begin immediate")
        _required(before == _snapshot(conn, agent, binding, revision, expected))
        issued = datetime.fromisoformat(request["issued_at"])
        if issued.tzinfo is None:
            issued = issued.replace(tzinfo=UTC)
        _required(abs((datetime.now(UTC) - issued).total_seconds()) <= DEFAULT_CLOCK_SKEW_SECONDS)
        if time.monotonic() >= deadline:
            raise SignerUnavailable
        audit(conn, before["opening"], "publication_control_verified", canonical_digest([challenge,signature.hex()]))
    except SignerUnavailable as exc:
        # A definitive refusal before activation. Never report this after a
        # write or on an uncertain commit; the runtime may retry this revision.
        raise PermissionDenied("OPENING_CONTROL_UNVERIFIED") from exc
    except (ValidationError, ValueError, KeyError, TypeError, RuntimeError, OSError) as exc:
        raise ConflictError(UNVERIFIED) from exc
