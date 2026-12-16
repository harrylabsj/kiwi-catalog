# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Private worker boundary. Never expose the signer or evidence intake as an account API."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes, canonical_digest
from kiwi_catalog.core.errors import ConflictError, ValidationError
from kiwi_catalog.db.session import now_iso, open_connection
from kiwi_catalog.services.opening_accounts import require_bound_account
from kiwi_catalog.services.opening_center import ACTIONS, DIGEST, audit, control_lost, require_new_store
from kiwi_catalog.services.store_opening import MAX_TTL, PURPOSE, _matches_target

SCOPE = re.compile(r"sha256:[a-f0-9]{64}")


def _intent_scope(row: sqlite3.Row) -> str | None:
    """The stable account intent from the confirmed intent, never session or device data."""
    try:
        scope = json.loads(row["intent_json"]).get("workbuddy_account_scope")
    except (ValueError, RecursionError) as exc:
        raise ValidationError("unreadable opening intent") from exc
    if scope is None:
        return None
    if not isinstance(scope, str) or not SCOPE.fullmatch(scope):
        raise ValidationError("invalid bound account intent")
    return scope


def _binding(conn: sqlite3.Connection, opening: str, merchant_id: str, scope: str,
             *, account_id: int, app_id: str | None = None) -> sqlite3.Row:
    """Recheck the confirmed account link on this exact opening, merchant,
    account and application.

    The verification itself is require_bound_account: no return value on
    success, a raised error on any mismatch. There is no fallback path and no
    way to skip the check. A missing, foreign or repointed binding must fail
    here: an account is never moved to a different application by a later
    request.
    """
    require_bound_account(conn, opening, merchant_id, scope)
    row = conn.execute(
        "select * from workbuddy_account_links where opening_id=? and merchant_id=? and account_scope=?",
        (opening, merchant_id, scope),
    ).fetchone()
    if (row is None or int(row["account_id"]) != int(account_id)
            or (app_id is not None and row["app_id"] != app_id)):
        raise ConflictError("confirmed account binding required")
    return row


def _verify(key: str, signature: str, document: dict[str, Any]) -> bool:
    if (not re.fullmatch("[a-f0-9]{64}", key) or not isinstance(signature, str)
            or not re.fullmatch("[a-f0-9]{128}", signature)):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
            bytes.fromhex(signature), canonical_bytes(document))
        return True
    except (ValueError, InvalidSignature, ValidationError):
        return False


def _envelope(opening: str, intent_digest: str, evidence_digest: str, proof: dict[str, Any]) -> dict[str, Any]:
    return {"purpose": "kiwi.catalog-opening.v1", "opening_id": opening, "intent_digest": intent_digest,
            "evidence_digest": evidence_digest, "approval": proof}


def _expected_card(device: sqlite3.Row, profile: dict[str, str]) -> dict[str, Any]:
    """Only generated technical fields may differ from the owner's approved public profile."""
    origin = device["runtime_origin"]
    preview = json.loads(device["public_preview_json"])
    schemes = preview.get("securitySchemes") if isinstance(preview, dict) else None
    signature = schemes.get("kiwi-signature") if isinstance(schemes, dict) else None
    if not isinstance(signature, dict) or set(signature) != {"type", "keyid", "algorithm", "publicKeyPem"}:
        raise ValidationError("missing enrollment signature")
    return {
        "name": profile["name"], "description": profile["description"], "version": profile["version"],
        "provider": {"organization": profile["organization"]}, "url": origin,
        "supportedInterfaces": [{"url": origin + "/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"extendedAgentCard": True,
                         "extensions": [{"uri": origin + "/a2a/extensions/negotiation/1.0", "required": False}]},
        "skills": [], "defaultInputModes": ["text"], "defaultOutputModes": ["text"],
        "securitySchemes": {"kiwi-signature": signature}, "security": [{"scheme": "kiwi-signature"}],
    }


def issue(db_path: str | Path, evidence: dict[str, Any], signature: str, *,
          sign: Callable[[bytes], bytes]) -> str:
    """Verify independent host attestation and atomically persist one sealed approval."""
    # Freeze caller data before verification. The private worker owns the key handle.
    evidence = json.loads(canonical_bytes(evidence))
    host = os.environ.get("KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX", "")
    issuer = os.environ.get("KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX", "")
    artifact = os.environ.get("KIWI_CATALOG_OPENING_ARTIFACT_DIGEST", "")
    if (not isinstance(evidence, dict) or not DIGEST.fullmatch(artifact) or host == issuer
            or not _verify(host, signature, evidence)):
        raise ValidationError("trusted deployment evidence required")
    if any(not isinstance(evidence.get(k), str) or not re.fullmatch("[A-Za-z0-9_-]{1,128}", evidence[k])
           for k in ("opening_id", "enrollment_id", "deployment_id", "app_id")):
        raise ValidationError("invalid deployment identifiers")
    opening = evidence["opening_id"]
    digest = canonical_digest(evidence)
    with closing(open_connection(db_path, migrate=False)) as conn, conn:
        conn.execute("begin immediate")
        if conn.execute("select 1 from opening_installations where opening_id=? or deployment_id=? "
                        "or app_id=? or runtime_origin=? or key_thumbprint=?",
                        (opening, evidence["deployment_id"], evidence["app_id"], str(evidence.get("runtime_origin")),
                         str(evidence.get("key_thumbprint")))).fetchone():
            raise ConflictError("continue the recorded installation")
        envelope = _prepare_approval(conn, evidence, digest)
        if isinstance(envelope, str):
            return envelope
        return _commit_approval(conn, envelope, evidence["deployment_id"], sign(canonical_bytes(envelope)))


def _prepare_approval(conn: sqlite3.Connection, evidence: dict[str, Any], digest: str,
                      *, issued_at: int | None = None) -> str | dict[str, Any]:
    """Construct a proposal using only revalidated host claims and the current snapshot."""
    opening = evidence["opening_id"]
    artifact = os.environ.get("KIWI_CATALOG_OPENING_ARTIFACT_DIGEST", "")
    now = int(time.time())
    row = conn.execute(
        "select i.*,c.confirmed_at,c.expires_at from opening_intents i join opening_consents c "
        "on c.opening_id=i.opening_id and c.intent_digest=i.intent_digest "
        "join merchant_accounts a on a.account_id=i.account_id and a.merchant_id=i.merchant_id "
        "where i.opening_id=? and i.canceled_at is null and a.status='active' and a.email_verified=1",
        (opening,),
    ).fetchone()
    if not row or not row["confirmed_at"] <= now < row["expires_at"]:
        raise ConflictError("active owner consent required")
    intent = json.loads(row["intent_json"])
    if canonical_digest(intent) != row["intent_digest"]:
        raise ConflictError("opening intent changed")
    scope = _intent_scope(row)
    if scope is not None:
        # A bound opening can never be issued through the direct legacy path
        # without the confirmed account link locked to this application and
        # this exact account.
        _binding(conn, opening, row["merchant_id"], scope,
                 account_id=row["account_id"], app_id=evidence["app_id"])
    prior = conn.execute("select * from deployment_evidence where opening_id=? or enrollment_id=? "
                         "or deployment_id=?", (opening, evidence["enrollment_id"], evidence["deployment_id"])).fetchone()
    if prior:
        if prior["evidence_digest"] != digest:
            raise ConflictError("deployment or opening already assigned")
        return "consumed" if prior["consumed_at"] is not None else (
            "issued" if json.loads(prior["approval_json"])["expires_at"] > now else "expired")
    device = conn.execute("select * from enrollments where enrollment_id=?", (evidence["enrollment_id"],)).fetchone()
    if (not device or device["status"] != "ready_for_authorization" or device["expires_at"] <= now_iso()
            or device["a2a_endpoint"] != device["runtime_origin"] + "/a2a"):
        raise ConflictError("pending original enrollment required")
    require_new_store(conn, row["merchant_id"], device["enrollment_id"])
    if conn.execute("select 1 from runtime_bindings where runtime_origin=? or key_thumbprint=?",
                    (device["runtime_origin"], device["key_thumbprint"])).fetchone():
        raise ConflictError("existing runtime")
    if conn.execute(
        "select 1 from deployment_evidence d join enrollments e using(enrollment_id) "
        "where e.runtime_origin=? or e.key_thumbprint=? or json_extract(d.approval_json,'$.app_id')=? limit 1",
        (device["runtime_origin"], device["key_thumbprint"], evidence["app_id"]),
    ).fetchone():
        raise ConflictError("original application already assigned")
    start, end = evidence.get("issued_at"), evidence.get("expires_at")
    if (type(start) is not int or type(end) is not int
            or not row["confirmed_at"] <= start <= now < end <= start + MAX_TTL):
        raise ValidationError("stale deployment verification")
    claims = {"audience": os.environ.get("KIWI_CATALOG_PUBLIC_BASE_URL", "").rstrip("/"),
              "account_id": row["account_id"], "merchant_id": row["merchant_id"], "app_id": evidence["app_id"],
              "card_digest": canonical_digest(_expected_card(device, intent["profile"])),
              **{k: device[k] for k in ("enrollment_id", "runtime_origin", "key_thumbprint",
                                        "generation", "service_epoch")}}
    expected = {**claims, "purpose": "kiwi.workbuddy-deployment.v1", "opening_id": opening,
                "intent_digest": row["intent_digest"], "deployment_id": evidence["deployment_id"],
                "inventory_scope": "account", "inventory_complete": True, "prior_stores": 0,
                "control_verified": True, "installed": True, "artifact_digest": artifact,
                "running_digest": artifact, "issued_at": start, "expires_at": end}
    if issued_at is not None and not start <= issued_at <= now:
        raise ValidationError("invalid approval window")
    proof = {**claims, "purpose": PURPOSE, "actions": list(ACTIONS),
             "issued_at": now if issued_at is None else issued_at, "expires_at": min(row["expires_at"], end)}
    if (set(expected) != set(evidence) or any(type(evidence[k]) is not type(v) or evidence[k] != v
                                              for k, v in expected.items()) or not _matches_target(device, proof)):
        raise ValidationError("deployment does not match the approved opening")
    return _envelope(opening, row["intent_digest"], digest, proof)


def _commit_approval(conn: sqlite3.Connection, envelope: dict[str, Any], deployment: str, signature: bytes) -> str:
    """Persist a validated, still current proposal and both audit events atomically."""
    issuer = os.environ.get("KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX", "")
    opening, proof, digest = envelope["opening_id"], envelope["approval"], envelope["evidence_digest"]
    seal = signature.hex()
    if not _verify(issuer, seal, envelope) or time.time() >= proof["expires_at"]:
        raise ValidationError("invalid issuer response")
    conn.execute("insert into deployment_evidence(opening_id,enrollment_id,deployment_id,evidence_digest,"
                 "approval_json,signature) values(?,?,?,?,?,?)",
                 (opening, proof["enrollment_id"], deployment, digest, json.dumps(proof), seal))
    audit(conn, opening, "verified", digest)
    audit(conn, opening, "issued", canonical_digest(proof))
    return "issued"


def managed_approval(conn: sqlite3.Connection, enrollment: str) -> tuple[str, dict[str, Any] | None]:
    """A linked device cannot fall back to an external receipt, even after withdrawal."""
    row = conn.execute(
        "select d.*,i.account_id,i.merchant_id,i.intent_digest,i.canceled_at,c.expires_at "
        "from deployment_evidence d join opening_intents i using(opening_id) "
        "left join opening_consents c on c.opening_id=i.opening_id and c.intent_digest=i.intent_digest "
        "where d.enrollment_id=?", (enrollment,),
    ).fetchone()
    if not row:
        return "", None
    opening = row["opening_id"]
    if control_lost(conn, opening):
        return opening, None
    if row["canceled_at"] is not None or row["consumed_at"] is not None or (row["expires_at"] or 0) <= time.time():
        return opening, None
    proof = json.loads(row["approval_json"])
    envelope = _envelope(opening, row["intent_digest"], row["evidence_digest"], proof)
    if (not _verify(os.environ.get("KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX", ""), row["signature"], envelope)
            or proof["account_id"] != row["account_id"] or proof["merchant_id"] != row["merchant_id"]):
        return opening, None
    return opening, proof
