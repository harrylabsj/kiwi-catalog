# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Private installation receipts. Match the original device inside Catalog only.

The trusted platform adapter knows the reservation reference, deployment and
observed public identity. It never needs a device code, enrollment ID, account
database ID, owner session, or issuer key. No public HTTP endpoint is defined.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from collections.abc import Callable
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any, Literal

from kiwi_catalog.a2a.enrollment_canonical import canonical_bytes, canonical_digest
from kiwi_catalog.core.errors import ConflictError, ValidationError
from kiwi_catalog.db.session import now_iso, open_connection
from kiwi_catalog.services.opening_accounts import require_bound_account
from kiwi_catalog.services.opening_center import DIGEST, audit, control_lost, require_new_store
from kiwi_catalog.services.opening_issuer import (_binding, _commit_approval, _intent_scope,
                                                  _prepare_approval, _verify)
from kiwi_catalog.services.verification_queue_ownership import acquire_worker_lock
from kiwi_catalog.services.store_opening import MAX_TTL

PURPOSE = "kiwi.workbuddy-installation.v1"
PURPOSE_V2 = "kiwi.workbuddy-installation.v2"
_IDS = ("app_id", "deployment_id", "merchant_id")
_DIGESTS = ("opening_ref", "key_thumbprint", "card_digest")
_NUMBERS = ("generation", "service_epoch", "issued_at", "expires_at")


class SignerUnavailable(Exception):
    """Transient signing service failures must not change an owner's consent."""


def _validate(receipt: dict[str, Any], signature: str) -> None:
    host = os.environ.get("KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX", "")
    issuer = os.environ.get("KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX", "")
    artifact = os.environ.get("KIWI_CATALOG_OPENING_ARTIFACT_DIGEST", "")
    base = os.environ.get("KIWI_CATALOG_PUBLIC_BASE_URL", "").rstrip("/")
    if (not isinstance(receipt, dict) or not re.fullmatch("[a-f0-9]{64}", issuer) or host == issuer
            or not DIGEST.fullmatch(artifact) or not base.startswith("https://")
            or not _verify(host, signature, receipt)):
        raise ValidationError("trusted signed installation required")
    purpose = receipt.get("purpose")
    if purpose not in (PURPOSE, PURPOSE_V2):
        raise ValidationError("unsupported installation purpose")
    fixed = {"purpose": purpose, "audience": base, "inventory_scope": "account", "inventory_complete": True,
             "prior_stores": 0, "control_verified": True, "installed": True,
             "artifact_digest": artifact, "running_digest": artifact}
    fields = set(fixed).union(_IDS, _DIGESTS, _NUMBERS, {"runtime_origin"})
    if purpose == PURPOSE_V2:
        # v1 receipts stay exactly as before; only the bound mode adds the field.
        fields.add("account_scope")
    if (set(receipt) != fields
            or any(type(receipt[k]) is not type(v) or receipt[k] != v for k, v in fixed.items())
            or any(not isinstance(receipt[k], str) or not re.fullmatch("[A-Za-z0-9_-]{1,128}", receipt[k])
                   for k in _IDS)
            or any(not isinstance(receipt[k], str) or not DIGEST.fullmatch(receipt[k]) for k in _DIGESTS)
            or any(type(receipt[k]) is not int or receipt[k] < 1 for k in _NUMBERS)
            or not isinstance(receipt["runtime_origin"], str)
            or not re.fullmatch(r"https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.app\.workbuddy\.host",
                                receipt["runtime_origin"])
            or not receipt["issued_at"] < receipt["expires_at"] <= receipt["issued_at"] + MAX_TTL
            or purpose == PURPOSE_V2
            and (not isinstance(receipt["account_scope"], str)
                 or not re.fullmatch(r"sha256:[a-f0-9]{64}", receipt["account_scope"]))):
        raise ValidationError("invalid installation evidence")


def _require_scope(row: sqlite3.Row, receipt: dict[str, Any]) -> str | None:
    """The receipt's binding mode is fixed by the confirmed intent, not by the caller."""
    scope = _intent_scope(row)
    if scope is None:
        if receipt["purpose"] != PURPOSE:
            raise ValidationError("this opening does not accept account binding")
    elif receipt["purpose"] != PURPOSE_V2 or receipt.get("account_scope") != scope:
        raise ValidationError("bound opening requires a matching v2 installation")
    return scope


def _original(conn: sqlite3.Connection, receipt: dict[str, Any], *, for_hold: bool = False) -> sqlite3.Row:
    row = conn.execute(
        "select i.*,c.confirmed_at,c.expires_at from opening_intents i join opening_consents c "
        "on c.opening_id=i.opening_id and c.intent_digest=i.intent_digest "
        "join merchant_accounts a on a.account_id=i.account_id and a.merchant_id=i.merchant_id "
        "where i.merchant_id=? and i.canceled_at is null and (? or (a.status='active' and a.email_verified=1))",
        (receipt["merchant_id"], for_hold),
    ).fetchone()
    if (not row or canonical_digest(json.loads(row["intent_json"])) != row["intent_digest"]
            or canonical_digest(["kiwi.opening-resume.v1", row["merchant_id"], row["opening_id"],
                                 row["intent_digest"]]) != receipt["opening_ref"]
            or not row["confirmed_at"] <= receipt["issued_at"] < row["expires_at"]):
        raise ConflictError("original confirmed opening required")
    return row


def _check_loss(receipt: dict[str, Any], loss: dict[str, Any], signature: str) -> None:
    """Authenticate the original observation even when it can no longer change state."""
    host = os.environ.get("KIWI_CATALOG_OPENING_HOST_PUBLIC_KEY_HEX", "")
    start, end = loss.get("issued_at"), loss.get("expires_at")
    digest = canonical_digest(receipt)
    if (type(start) is not int or type(end) is not int
            or not receipt["issued_at"] <= start <= int(time.time()) or not start < end <= start + MAX_TTL
            or loss != {"purpose": "kiwi.workbuddy-installation-control-lost.v1", "audience": receipt["audience"],
                         "receipt_digest": digest, "issued_at": start, "expires_at": end}
            or not _verify(host, signature, loss)):
        raise ValidationError("invalid control loss notice")


def _delivery_outcome(conn: sqlite3.Connection, receipt: dict[str, Any], signature: str,
                      loss: dict[str, Any]) -> str | None:
    """Resolve a lost response from the same installation, never from a merchant's latest request."""
    saved = conn.execute(
        "select s.*,i.canceled_at,i.intent_digest,i.merchant_id from opening_installations s "
        "join opening_intents i using(opening_id) where s.opening_ref=?", (receipt["opening_ref"],),
    ).fetchone()
    if saved:
        opening = saved["opening_id"]
        digest = canonical_digest(receipt)
        if (saved["receipt_json"] != canonical_bytes(receipt).decode() or saved["signature"] != signature
                or any(receipt[k] != saved[k] for k in ("deployment_id", "app_id", "merchant_id", "runtime_origin",
                                                       "key_thumbprint", "expires_at"))
                or canonical_digest(["kiwi.opening-resume.v1", saved["merchant_id"], opening,
                                     saved["intent_digest"]]) != saved["opening_ref"]):
            raise ConflictError("installation changed")
        audit_rows = dict(conn.execute("select event,digest from opening_audit where opening_id=?", (opening,)))
        if audit_rows.get("installation_recorded") != digest:
            raise ConflictError("installation audit mismatch")
        if saved["canceled_at"] is not None:
            if audit_rows.get("canceled") != saved["intent_digest"]:
                raise ConflictError("withdrawal not verified")
            return "owner_canceled"
        link = conn.execute(
            "select d.evidence_digest,e.status from deployment_evidence d "
            "left join enrollments e using(enrollment_id) where d.opening_id=?", (opening,),
        ).fetchone()
        if link and (link["evidence_digest"] != digest or not link["status"]):
            raise ConflictError("unverified device")
        if link and link["status"] == "published":
            return "published"
        if "installation_control_lost" in audit_rows:
            if audit_rows["installation_control_lost"] == canonical_digest(loss):
                return "held"
            return "already_held"
    # Do not renew the old observation or insert an installation on an expired retry.
    if int(time.time()) >= loss["expires_at"] or (not saved and int(time.time()) >= receipt["expires_at"]):
        return "recheck_required"
    return None


def _hold(conn: sqlite3.Connection, opening: str, receipt: dict[str, Any],
          loss: dict[str, Any]) -> str:
    """A signed negative observation cannot grant access, cancel consent or close a live store."""
    digest = canonical_digest(receipt)
    if not loss["issued_at"] <= int(time.time()) < loss["expires_at"]:
        raise ValidationError("stale control loss notice")
    if not conn.execute(
        "select 1 from opening_audit where opening_id=? and event='installation_recorded' and digest=?",
        (opening, digest),
    ).fetchone():
        raise ConflictError("installation audit mismatch")
    link = conn.execute(
        "select d.evidence_digest,e.status,e.catalog_agent_id from deployment_evidence d "
        "left join enrollments e using(enrollment_id) where d.opening_id=?", (opening,),
    ).fetchone()
    if link and (link["evidence_digest"] != digest
                 or link["status"] not in {"ready_for_authorization", "authorized", "bound"}
                 or conn.execute("select 1 from card_publications where catalog_agent_id=?",
                                 (link["catalog_agent_id"],)).fetchone()):
        raise ConflictError("first publication already completed or state changed")
    if not control_lost(conn, opening):
        audit(conn, opening, "installation_control_lost", canonical_digest(loss))
    return "held"


def record_installation(db_path: str | Path, receipt: dict[str, Any], signature: str, *,
                        control_loss: dict[str, Any] | None = None, loss_signature: str = "", delivery_ack: bool = False) -> str:
    """Persist an independently verified receipt without issuing or polling a grant."""
    receipt = json.loads(canonical_bytes(receipt))
    _validate(receipt, signature)
    if control_loss is not None:
        if not isinstance(control_loss, dict):
            raise ValidationError("invalid control loss notice")
        control_loss = json.loads(canonical_bytes(control_loss))
        _check_loss(receipt, control_loss, loss_signature)
    elif loss_signature or delivery_ack:
        raise ValidationError("missing control loss notice")
    with closing(open_connection(db_path, migrate=False)) as conn, conn:
        conn.execute("begin immediate")
        if delivery_ack and control_loss is not None:
            outcome = _delivery_outcome(conn, receipt, signature, control_loss)
            if outcome:
                return outcome
        row = _original(conn, receipt, for_hold=control_loss is not None)
        opening = row["opening_id"]
        scope = _require_scope(row, receipt)
        encoded = canonical_bytes(receipt).decode()
        fields = (opening, receipt["deployment_id"], receipt["app_id"],
                  receipt["runtime_origin"], receipt["key_thumbprint"])
        prior = conn.execute(
            "select * from opening_installations where opening_id=? or deployment_id=? "
            "or app_id=? or runtime_origin=? or key_thumbprint=?", fields,
        ).fetchone()
        if prior:
            if prior["opening_id"] != opening or prior["receipt_json"] != encoded or prior["signature"] != signature:
                raise ConflictError("installation already assigned")
            if scope is not None:
                # The binding stays pointed at its original application, even
                # on an identical retry of the same signed receipt.
                _binding(conn, opening, row["merchant_id"], scope,
                         account_id=row["account_id"], app_id=receipt["app_id"])
            if control_loss is not None:
                return _hold(conn, opening, receipt, control_loss)
            if control_lost(conn, opening):
                raise ConflictError("installation held for review")
            return "recorded"
        if not receipt["issued_at"] <= int(time.time()) < min(receipt["expires_at"], row["expires_at"]):
            raise ValidationError("installation receipt expired or not yet valid")
        require_new_store(conn, row["merchant_id"])
        if conn.execute(
            "select 1 from deployment_evidence d where d.opening_id=? or d.deployment_id=? "
            "or json_extract(d.approval_json,'$.app_id')=? or json_extract(d.approval_json,'$.runtime_origin')=? "
            "or json_extract(d.approval_json,'$.key_thumbprint')=? limit 1", fields,
        ).fetchone() or conn.execute(
            "select 1 from runtime_bindings where runtime_origin=? or key_thumbprint=? limit 1", fields[-2:],
        ).fetchone():
            raise ConflictError("original application already in use")
        conn.execute("insert into opening_installations(opening_id,deployment_id,app_id,runtime_origin,"
                     "key_thumbprint,opening_ref,receipt_json,signature,expires_at) values(?,?,?,?,?,?,?,?,?)",
                     (*fields, receipt["opening_ref"], encoded, signature, receipt["expires_at"]))
        if scope is not None:
            # The binding row was reserved at creation and confirmed with the
            # original opening: it already exists here with app_id NULL, so
            # never insert a new one. In the same transaction, verify the
            # exact identity first, then point the row at this application
            # under precise conditions. Anything other than exactly one
            # updated row fails and rolls the whole installation back.
            require_bound_account(conn, opening, row["merchant_id"], scope)
            updated = conn.execute(
                "update workbuddy_account_links set app_id=? "
                "where opening_id=? and account_scope=? and account_id=? and merchant_id=? "
                "and confirmed_at is not null and app_id is null",
                (receipt["app_id"], opening, scope, row["account_id"], row["merchant_id"]),
            ).rowcount
            if updated != 1:
                raise ConflictError("account binding conflict")
        audit(conn, opening, "installation_recorded", canonical_digest(receipt))
        # A loss notification can overtake the original delivery. Reserve its
        # exact installation and hold it in the same transaction, or neither.
        if control_loss is not None:
            return _hold(conn, opening, receipt, control_loss)
        return "recorded"


def _proposal(conn: sqlite3.Connection, opening_ref: str,
              *, phase: Literal["inspect", "reserve", "verify"]) -> str | tuple[dict[str, Any], str]:
    """Re-read the installation, original owner and sole eligible device in one snapshot."""
    saved = conn.execute(
        "select s.*,i.canceled_at from opening_installations s join opening_intents i using(opening_id) "
        "where s.opening_ref=?", (opening_ref,),
    ).fetchone()
    if not saved:
        raise ConflictError("no recorded installation")
    if saved["canceled_at"] is not None:
        return "canceled"
    if control_lost(conn, saved["opening_id"]):
        return "needs_review"
    try:
        receipt = json.loads(saved["receipt_json"])
    except (ValueError, RecursionError) as exc:
        raise ValidationError("unreadable installation") from exc
    _validate(receipt, saved["signature"])
    if any(receipt[k] != saved[k] for k in ("opening_ref", "deployment_id", "app_id", "runtime_origin",
                                           "key_thumbprint", "expires_at")):
        raise ConflictError("installation changed")
    row = _original(conn, receipt)
    opening = row["opening_id"]
    scope = _require_scope(row, receipt)
    if scope is not None:
        _binding(conn, opening, row["merchant_id"], scope,
                 account_id=row["account_id"], app_id=receipt["app_id"])
    digest = canonical_digest(receipt)
    if saved["opening_id"] != opening or not conn.execute(
        "select 1 from opening_audit where opening_id=? and event='installation_recorded' and digest=?",
        (opening, digest),
    ).fetchone():
        raise ConflictError("installation audit mismatch")
    prior = conn.execute("select * from deployment_evidence where opening_id=?", (opening,)).fetchone()
    if prior:
        if prior["evidence_digest"] != digest:
            raise ConflictError("opening already assigned")
        if prior["consumed_at"] is not None:
            return "consumed"
        return "issued" if int(time.time()) < json.loads(prior["approval_json"])["expires_at"] else "expired"
    if not receipt["issued_at"] <= int(time.time()) < min(receipt["expires_at"], row["expires_at"]):
        return "expired"
    require_new_store(conn, row["merchant_id"])
    # Include canceled and expired attempts. A later retry must not silently
    # replace a device for the same installation.
    candidates = conn.execute(
        "select enrollment_id,status,expires_at,generation,service_epoch from enrollments "
        "where runtime_origin=? and key_thumbprint=? and created_at>=? limit 2",
        (receipt["runtime_origin"], receipt["key_thumbprint"],
         datetime.fromtimestamp(row["confirmed_at"], UTC).isoformat(timespec="seconds")),
    ).fetchall()
    if not candidates:
        return "awaiting_device"
    device = candidates[0]
    if (len(candidates) != 1 or device["status"] != "ready_for_authorization"
            or device["expires_at"] <= now_iso()
            or any(device[key] != receipt[key] for key in ("generation", "service_epoch"))):
        raise ConflictError("unique pending original device required")
    # Derive the internal identifiers only from the verified reservation and
    # signed device record. Seal the digest of the actual signed receipt.
    # The issuer envelope carries no host binding field; the account link is
    # verified separately against the recorded receipt.
    evidence = {k: v for k, v in receipt.items() if k not in ("opening_ref", "account_scope")}
    evidence.update(purpose="kiwi.workbuddy-deployment.v1", opening_id=opening,
                    enrollment_id=device["enrollment_id"], account_id=row["account_id"],
                    intent_digest=row["intent_digest"])
    # Never reconstruct a second authorization with a fresh issued_at after
    # the first signature may already have left the independent signer.
    request = conn.execute(
        "select occurred_at,digest from opening_audit where opening_id=? and event='signing_requested'",
        (opening,),
    ).fetchone()
    if request is None:
        if phase == "verify":
            raise ConflictError("missing signing request")
        if phase == "inspect":
            return "reserve"
    elif type(request["occurred_at"]) is not int:
        raise ConflictError("invalid signing request")
    envelope = _prepare_approval(conn, evidence, digest, issued_at=request["occurred_at"] if request else None)
    if isinstance(envelope, str):
        return envelope
    fingerprint = canonical_digest(["kiwi.opening-signing-request.v1",
                                    os.environ.get("KIWI_CATALOG_OPENING_PUBLIC_KEY_HEX", ""),
                                    canonical_digest(envelope)])
    if request is None:
        # Persist only a digest and the exact second in the proposal. Sampling
        # the clock again here would break retries across a second boundary.
        conn.execute(
            "insert into opening_audit(opening_id,event,occurred_at,digest) values(?,'signing_requested',?,?)",
            (opening, envelope["approval"]["issued_at"], fingerprint),
        )
    elif request["digest"] != fingerprint:
        raise ConflictError("original signing request changed")
    return envelope, evidence["deployment_id"]


def reconcile_installation(db_path: str | Path, opening_ref: str, *, sign: Callable[[bytes], bytes],
                           stopped: Event | None = None) -> str:
    """Wait for an external signer without blocking withdrawal or device writes."""
    path = Path(db_path).expanduser().resolve(strict=True)
    try:
        owner = acquire_worker_lock(path, opening=True)
    except ConflictError:
        # Another scanner owns this pass. No change to merchant-visible status.
        return "busy"
    with closing(owner), closing(open_connection(path, migrate=False)) as conn:
        with conn:
            conn.execute("begin")
            candidate = _proposal(conn, opening_ref, phase="inspect")
        if candidate == "reserve":
            # Do not upgrade the read snapshot. Recheck in a short write
            # transaction, commit before calling the signer, never renew it.
            with conn:
                conn.execute("begin immediate")
                candidate = _proposal(conn, opening_ref, phase="reserve")
        if isinstance(candidate, str):
            return candidate
        envelope, deployment = candidate
        payload = canonical_bytes(envelope)
        if stopped is not None and stopped.is_set():
            return "stopped"
        signature = sign(payload)
        with conn:
            conn.execute("begin immediate")
            if stopped is not None and stopped.is_set():
                return "stopped"
            fresh = _proposal(conn, opening_ref, phase="verify")
            if isinstance(fresh, str):
                return fresh
            checked, current_deployment = fresh
            if current_deployment != deployment or canonical_bytes(checked) != payload:
                raise ConflictError("installation changed while signing")
            return _commit_approval(conn, checked, current_deployment, signature)


def process_pending(db_path: str | Path, *, sign: Callable[[bytes], bytes],
                    after: int = 0, limit: int = 50, stopped: Event | None = None) -> dict[str, int]:
    """Run one bounded private-worker page. Restart from zero on the next pass.

    One ambiguous receipt must not starve unrelated stores. Each issuance
    transaction rechecks the original owner, consent and current device.
    """
    if type(after) is not int or not 0 <= after < 2**63 or type(limit) is not int or not 1 <= limit <= 100:
        raise ValidationError("invalid installation page")
    now = int(time.time())
    with closing(open_connection(db_path, migrate=False)) as conn:
        rows = conn.execute(
            "select s.rowid as position,s.opening_ref from opening_installations s "
            "join opening_intents i using(opening_id) join opening_consents c using(opening_id) "
            "left join deployment_evidence d using(opening_id) "
            "where s.rowid>? and s.expires_at>? and c.expires_at>? and i.canceled_at is null "
            "and not exists (select 1 from opening_audit a where a.opening_id=i.opening_id "
            "and a.event='installation_control_lost') and d.opening_id is null order by s.rowid limit ?", (after, now, now, limit + 1),
        ).fetchall()
    report = {"next": rows[limit - 1]["position"] if len(rows) > limit else 0}
    for saved in rows[:limit]:
        if stopped is not None and stopped.is_set():
            break
        try:
            state = reconcile_installation(db_path, saved["opening_ref"], sign=sign, stopped=stopped)
        except SignerUnavailable:
            # Continue the rest of the page. A failed signature is not a
            # merchant rejection and must not block unrelated valid receipts.
            state = "signer_unavailable"
        except (ValidationError, ConflictError):
            # Keep a bounded, content-free reason for the owner. Re-read on
            # retry so an account recovery can continue the same signed record.
            with closing(open_connection(db_path, migrate=False)) as conn, conn:
                conn.execute(
                    "insert or ignore into opening_audit(opening_id,event,occurred_at,digest) "
                    "select i.opening_id,'installation_needs_review',?,i.intent_digest "
                    "from opening_installations s join opening_intents i using(opening_id) "
                    "left join deployment_evidence d using(opening_id) where s.opening_ref=? "
                    "and i.canceled_at is null and d.opening_id is null", (int(time.time()), saved["opening_ref"]),
                )
            state = "needs_review"
        report[state] = report.get(state, 0) + 1
    return report
