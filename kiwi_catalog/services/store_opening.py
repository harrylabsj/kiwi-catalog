# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Optional first-store consent verified during signed device polling.

Only the trusted provisioner may supply receipts. No request body, MCP argument,
share link or environment value supplied by a tenant is an owner assertion.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

from kiwi_catalog.a2a.binding_claims import jwk_thumbprint
from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes, canonical_digest
from kiwi_catalog.agent_catalog.sqlite_repository import append_catalog_audit
from kiwi_catalog.core.errors import ValidationError
from kiwi_catalog.db.session import now_iso
from kiwi_catalog.services.account_agents import ensure_my_catalog_agent

PURPOSE = "kiwi.open-new-store.v1"
MAX_TTL = 300


def _receipt(enrollment_id: str) -> dict[str, Any] | None:
    directory = os.environ.get("KIWI_CATALOG_OPENING_RECEIPTS", "")
    key = os.environ.get("KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX", "")
    if not directory or not re.fullmatch("[a-f0-9]{64}", key):
        return None
    if not re.fullmatch("[A-Za-z0-9_-]{1,120}", enrollment_id) or not os.path.isabs(directory):
        return None
    try:
        target = Path(directory) / (enrollment_id + ".json")
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > 8192:
                return None
            document = json.loads(stream.read(8193))
        if not isinstance(document, dict) or set(document) != {"approval", "signature"}:
            return None
        approval = document["approval"]
        if not isinstance(approval, dict):
            return None
        signed = canonical_bytes(approval)
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(document["signature"]), signed)
        return approval
    except (OSError, TypeError, ValueError, RecursionError, InvalidSignature, ValidationError):
        return None


def _matches_application(enrollment: sqlite3.Row, proof: dict[str, Any]) -> bool:
    """Compare the signed enrollment revision with the independent app receipt.

    Correlation is not ownership: the provisioner must verify account and
    deployment control before signing. Never infer app_id from the hostname.
    """
    if not re.fullmatch(r"https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.app\.workbuddy\.host",
                        enrollment["runtime_origin"]):
        return False
    expected = canonical_digest({
        "purpose": "kiwi.workbuddy-opening-profile.v1",
        "app_id": proof["app_id"],
        "runtime_origin": enrollment["runtime_origin"],
        "key_thumbprint": enrollment["key_thumbprint"],
        "generation": enrollment["generation"],
        "service_epoch": enrollment["service_epoch"],
        "card_digest": proof["card_digest"],
    })
    if enrollment["public_profile_revision"] != expected:
        return False
    preview = json.loads(enrollment["public_preview_json"])
    schemes = preview.get("securitySchemes") if isinstance(preview, dict) else None
    signature = schemes.get("kiwi-signature") if isinstance(schemes, dict) else None
    if (not isinstance(signature, dict) or signature.get("type") != "kiwi-http-message-signature"
            or signature.get("algorithm") != "ed25519" or signature.get("keyid") != enrollment["key_id"]):
        return False
    pem = signature.get("publicKeyPem")
    if not isinstance(pem, str) or not 0 < len(pem) <= 1024:
        return False
    try:
        key = load_pem_public_key(pem.encode("ascii"))
        if not isinstance(key, Ed25519PublicKey):
            return False
        if key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo) != pem.encode("ascii"):
            return False
        x = base64.urlsafe_b64encode(key.public_bytes(Encoding.Raw, PublicFormat.Raw)).rstrip(b"=").decode("ascii")
        return jwk_thumbprint({"kty": "OKP", "crv": "Ed25519", "x": x}) == enrollment["key_thumbprint"]
    except (ValueError, TypeError, UnsupportedAlgorithm, ValidationError):
        return False


def approve_if_verified(conn: sqlite3.Connection, enrollment: sqlite3.Row) -> bool:
    """Call only after validating the device signature and consuming its nonce."""
    from kiwi_catalog.services.enrollments import _grant_verified_enrollment

    if enrollment["status"] != "ready_for_authorization" or enrollment["expires_at"] <= now_iso():
        return False
    proof = _receipt(enrollment["enrollment_id"])
    if proof is None:
        return False
    base = os.environ.get("KIWI_CATALOG_PUBLIC_BASE_URL", "").rstrip("/")
    if not base.startswith("https://") or not str(enrollment["runtime_origin"]).startswith("https://"):
        return False
    expected = {
        "purpose": PURPOSE,
        "audience": base,
        "enrollment_id": enrollment["enrollment_id"],
        "runtime_origin": enrollment["runtime_origin"],
        "key_thumbprint": enrollment["key_thumbprint"],
        "generation": enrollment["generation"],
        "service_epoch": enrollment["service_epoch"],
        "card_digest": canonical_digest(json.loads(enrollment["public_preview_json"])),
        "actions": ["runtime:bind", "card:publish", "heartbeat"],
    }
    fields = {"merchant_id", "account_id", "app_id", "issued_at", "expires_at"}
    if set(proof) != set(expected) | fields or any(
        type(proof[k]) is not type(value) or proof[k] != value for k, value in expected.items()
    ):
        return False
    if any(type(proof[k]) is not int for k in ("issued_at", "expires_at", "account_id")):
        return False
    if not (proof["issued_at"] <= int(time.time()) < proof["expires_at"] <= proof["issued_at"] + MAX_TTL):
        return False
    if any(not isinstance(proof[k], str) or not re.fullmatch("[A-Za-z0-9_-]{1,128}", proof[k])
           for k in ("app_id", "merchant_id")):
        return False
    if not _matches_application(enrollment, proof):
        return False
    merchant = proof["merchant_id"]
    if not 0 < proof["account_id"] < 2**63:
        return False
    if enrollment["merchant_id"] and enrollment["merchant_id"] != merchant:
        return False
    account = conn.execute(
        "select account_id, merchant_id, merchant_name from merchant_accounts "
        "where account_id=? and merchant_id=? and email_verified=1 and status='active'",
        (proof["account_id"], merchant),
    ).fetchone()
    if account is None:
        return False
    # A signed, time-limited installation approval cannot reopen, replace or
    # transfer a store. Any historical binding, even a revoked one, blocks it.
    if conn.execute(
        "select 1 from runtime_bindings where merchant_id=? or runtime_origin=? or key_thumbprint=? "
        "union all select 1 from enrollments where merchant_id=? and enrollment_id<>? "
        "and status in ('authorized','verifying','bound','published') "
        "union all select 1 from commerce_listings where merchant_id=? limit 1",
        (merchant, enrollment["runtime_origin"], enrollment["key_thumbprint"],
         merchant, enrollment["enrollment_id"], merchant),
    ).fetchone():
        return False
    if conn.execute(
        "select 1 from card_publications c join catalog_agents a on a.catalog_agent_id=c.catalog_agent_id "
        "where a.merchant_id=? limit 1", (merchant,),
    ).fetchone():
        return False
    if enrollment["catalog_agent_id"] and not conn.execute(
        "select 1 from catalog_agents where merchant_id=? and catalog_agent_id=?",
        (merchant, enrollment["catalog_agent_id"]),
    ).fetchone():
        return False
    agent = ensure_my_catalog_agent(conn, dict(account), base_url=base)
    agent_id = str(agent["catalog_agent_id"])
    if enrollment["catalog_agent_id"] and enrollment["catalog_agent_id"] != agent_id:
        return False
    _grant_verified_enrollment(conn, enrollment, dict(account), agent_id, automatic=True)
    append_catalog_audit(conn, agent_id, "merchant:" + merchant, "store_opening_approved", {
        "enrollment_id": enrollment["enrollment_id"], "app_id": proof["app_id"],
        "approval_digest": canonical_digest(proof),
    })
    return True
