# Copyright 2026 harrylabsj
# SPDX-License-Identifier: Apache-2.0
"""Owner-side opening ledger. Call inside a transaction with a resolved session."""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import time
from typing import Any

from kiwi_catalog.a2a.card_store import scan_publication_leaks
from kiwi_catalog.a2a.enrollment_canonical import canonical_digest
from kiwi_catalog.core.errors import ConflictError, NotFoundError, ValidationError
from kiwi_catalog.db.session import now_iso

ACTIONS = ("runtime:bind", "card:publish", "heartbeat")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
CONSENT_TTL = 1800


def audit(conn: sqlite3.Connection, opening: str, event: str, digest: str) -> None:
    conn.execute("insert into opening_audit(opening_id,event,occurred_at,digest) values(?,?,?,?)",
                 (opening, event, int(time.time()), digest))


def control_lost(conn: sqlite3.Connection, opening: str) -> bool:
    return conn.execute(
        "select 1 from opening_audit where opening_id=? and event='installation_control_lost'", (opening,),
    ).fetchone() is not None


def enrollment_held(conn: sqlite3.Connection, enrollment: str) -> bool:
    return conn.execute(
        "select 1 from deployment_evidence d join opening_audit a using(opening_id) "
        "where d.enrollment_id=? and a.event='installation_control_lost'", (enrollment,),
    ).fetchone() is not None


def require_new_store(conn: sqlite3.Connection, merchant: str, enrollment: str = "") -> None:
    if conn.execute(
        "select 1 from runtime_bindings where merchant_id=? "
        "union all select 1 from commerce_listings where merchant_id=? "
        "union all select 1 from card_publications c join catalog_agents a using(catalog_agent_id) "
        "where a.merchant_id=? union all select 1 from enrollments where merchant_id=? "
        "and enrollment_id<>? union all select 1 from opening_installations s join opening_intents i "
        "using(opening_id) where i.merchant_id=? and i.canceled_at is not null limit 1",
        (merchant, merchant, merchant, merchant, enrollment, merchant),
    ).fetchone():
        raise ConflictError("resolve existing store or enrollment first")


IDENTITY_ENV = "KIWI_CATALOG_REQUIRE_WORKBUDDY_IDENTITY"


def _identity_required() -> bool:
    return os.environ.get(IDENTITY_ENV, "0") == "1"


def _base_origin() -> str:
    return os.environ.get("KIWI_CATALOG_PUBLIC_BASE_URL", "").rstrip("/")


def _intent(body: dict[str, Any], account: dict[str, Any]) -> dict[str, Any]:
    from kiwi_catalog.services.opening_accounts import verify_identity

    if not {"request_id", "profile"} <= set(body) <= {"request_id", "profile", "batch",
                                                      "workbuddy_identity"}:
        raise ValidationError("expected request_id, profile and optional batch")
    request = body["request_id"]
    profile = body["profile"]
    if not isinstance(request, str) or not re.fullmatch("[A-Za-z0-9_-]{16,96}", request):
        raise ValidationError("invalid opening request id")
    limits = {"name": 80, "description": 1000, "organization": 200, "version": 64}
    if not isinstance(profile, dict) or set(profile) != set(limits):
        raise ValidationError("invalid opening profile")
    for key, limit in limits.items():
        value = profile[key]
        if (not isinstance(value, str) or not value.strip() or value != value.strip()
                or len(value) > limit or not value.isprintable()):
            raise ValidationError("invalid opening profile field")
    if scan_publication_leaks(profile):
        raise ValidationError("private information in opening profile")
    if "batch" in body:
        batch = body["batch"]
        if (not isinstance(batch, dict) or not {"digest", "rows"} <= set(batch) <= {"digest", "rows", "visible_sheet"}
                or ("visible_sheet" in batch and (type(batch["visible_sheet"]) is not int
                                                 or not 1 <= batch["visible_sheet"] <= 128))
                or not isinstance(batch["digest"], str) or not DIGEST.fullmatch(batch["digest"])
                or type(batch["rows"]) is not int or not 0 < batch["rows"] <= 1048576):
            raise ValidationError("expected file digest, row count and optional visible worksheet number")
    intent: dict[str, Any] = {"purpose": "kiwi.opening-intent.v1", "account_id": account["account_id"],
                              "merchant_id": account["merchant_id"], "actions": list(ACTIONS),
                              "request_id": body["request_id"], "profile": body["profile"]}
    if "batch" in body:
        intent["batch"] = body["batch"]
    if "workbuddy_identity" in body:
        # Only the opaque, host-verified account scope enters the stable intent
        # digest; the proof signature and timestamps never do.
        intent["workbuddy_account_scope"] = verify_identity(
            body["workbuddy_identity"], _base_origin(), account["merchant_id"],
            body["request_id"])
    return intent


def _require_intake() -> None:
    """Hold only new requests and first consents during a staged rollout or rollback."""
    if os.environ.get("KIWI_CATALOG_OPENING_INTAKE_PAUSED", "0") != "0":
        raise ConflictError("new store opening intake paused")


def _create(conn: sqlite3.Connection, account: dict[str, Any], body: dict[str, Any]) -> str:
    from kiwi_catalog.services.opening_accounts import downgrade_blocked, reserve

    if _identity_required() and "workbuddy_identity" not in body:
        raise ConflictError("verified workbuddy identity required for new openings")
    if "workbuddy_identity" not in body and downgrade_blocked(conn, account["account_id"],
                                                              account["merchant_id"]):
        # An account or merchant that already reserved or bound a workbuddy
        # identity can never fall back to the pre-binding path.
        raise ConflictError("this account or merchant already uses workbuddy account binding")
    intent = _intent(body, account)
    digest = canonical_digest(intent)
    prior = conn.execute("select opening_id,intent_digest from opening_intents where account_id=? and request_id=?",
                         (account["account_id"], body["request_id"])).fetchone()
    if prior:
        if prior["intent_digest"] != digest:
            raise ConflictError("request already used with different content")
        return str(prior["opening_id"])
    merchant = account["merchant_id"]
    if conn.execute("select 1 from opening_intents where merchant_id=? and canceled_at is null",
                    (merchant,)).fetchone():
        raise ConflictError("resume existing opening")
    _require_intake()
    require_new_store(conn, merchant)
    opening = "opn_" + secrets.token_urlsafe(24)
    conn.execute("insert into opening_intents(opening_id,merchant_id,account_id,request_id,intent_json,"
                 "intent_digest,created_at) values(?,?,?,?,?,?,?)",
                 (opening, merchant, account["account_id"], body["request_id"], json.dumps(intent),
                  digest, int(time.time())))
    if "workbuddy_identity" in body:
        # Same transaction as the intent: reserves the link row with app_id
        # NULL until a verified installation records the real application
        # after the owner confirms the original opening; a database uniqueness
        # race is a safe refusal.
        reserve(conn, opening, merchant, account["account_id"], intent["workbuddy_account_scope"])
        audit(conn, opening, "workbuddy_account_reserved", intent["workbuddy_account_scope"])
    audit(conn, opening, "created", digest)
    return opening


def _published_deployment(conn: sqlite3.Connection, row: sqlite3.Row, evidence: sqlite3.Row) -> dict[str, Any] | None:
    """Private comparison only. A published application URL does not identify the deployment."""
    from kiwi_catalog.core.errors import PermissionDenied
    from kiwi_catalog.services.enrollments import verify_opening_binding_owner
    from kiwi_catalog.services.opening_installation import _validate

    saved = conn.execute(
        "select s.* from opening_installations s join opening_audit a using(opening_id) "
        "where s.opening_id=? and a.event='installation_recorded' and a.digest=? "
        "and exists(select 1 from opening_audit v where v.opening_id=s.opening_id "
        "and v.event='publication_control_verified')",
        (row["opening_id"], evidence["evidence_digest"]),
    ).fetchone()
    if not saved:
        return None
    binding = conn.execute(
        "select b.* from runtime_bindings b join enrollments e using(binding_id,catalog_agent_id) "
        "join card_publications c using(catalog_agent_id) where e.enrollment_id=? and e.status='published' "
        "and b.merchant_id=? and b.status='active' and (b.expires_at='' or b.expires_at>?) "
        "and c.publication_state='ACTIVE' and c.active_revision>0",
        (evidence["enrollment_id"], row["merchant_id"], now_iso()),
    ).fetchone()
    if not binding:
        return None
    try:
        receipt = json.loads(saved["receipt_json"])
        _validate(receipt, saved["signature"])
        verify_opening_binding_owner(conn, binding, account_id=row["account_id"])
        if (canonical_digest(receipt) != evidence["evidence_digest"]
                or receipt["deployment_id"] != evidence["deployment_id"]
                or receipt["merchant_id"] != row["merchant_id"]
                or receipt["opening_ref"] != canonical_digest(["kiwi.opening-resume.v1", row["merchant_id"],
                                                              row["opening_id"], row["intent_digest"]])
                or any(receipt[k] != saved[k] for k in ("app_id", "runtime_origin", "deployment_id", "key_thumbprint",
                                                       "opening_ref", "expires_at"))
                or any(receipt[k] != binding[k] for k in ("runtime_origin", "key_thumbprint", "service_epoch"))):
            return None
        return receipt
    except (ConflictError, PermissionDenied, ValidationError, ValueError, TypeError, KeyError, RecursionError):
        return None


def _deployment_projection(receipt: dict[str, Any]) -> dict[str, Any]:
    """Read-only identity fields for upgrade cross-checks. Grants no permission."""
    return {
        "deployment_ref": canonical_digest(["kiwi.opening-deployment.v1", receipt["opening_ref"], receipt["app_id"],
                                            receipt["runtime_origin"], receipt["deployment_id"], receipt["generation"],
                                            receipt["service_epoch"], receipt["artifact_digest"]]),
        "installation": {k: receipt[k] for k in ("app_id", "runtime_origin", "deployment_id", "generation",
                                                 "service_epoch", "artifact_digest")},
    }


def _view(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    opening = row["opening_id"]
    intent = json.loads(row["intent_json"])
    consent = conn.execute("select * from opening_consents where opening_id=?", (opening,)).fetchone()
    evidence = conn.execute("select * from deployment_evidence where opening_id=?", (opening,)).fetchone()
    now = int(time.time())
    status = "awaiting_consent"
    signing = False
    held = False
    if row["canceled_at"] is not None:
        status = "canceled"
    elif control_lost(conn, opening):
        # A platform hold does not record or imply an owner withdrawal.
        held = True
        status = "needs_review"
    elif consent and now >= consent["expires_at"] and (not evidence or evidence["consumed_at"] is None):
        status = "expired"
    elif evidence:
        enrollment = conn.execute("select status,expires_at,grant_expires_at from enrollments where enrollment_id=?",
                                  (evidence["enrollment_id"],)).fetchone()
        status = "needs_review"
        if enrollment and evidence["consumed_at"] is not None:
            status = enrollment["status"]
            if status == "authorized" and enrollment["grant_expires_at"] <= now_iso():
                status = "expired"
        elif enrollment and enrollment["status"] == "ready_for_authorization":
            status = ("issued" if now < json.loads(evidence["approval_json"])["expires_at"]
                      and now_iso() < enrollment["expires_at"] else "expired")
    elif consent:
        receipt = conn.execute("select expires_at from opening_installations where opening_id=?", (opening,)).fetchone()
        if receipt:
            events = {item[0] for item in conn.execute(
                "select event from opening_audit where opening_id=? "
                "and event in ('installation_needs_review','signing_requested')", (opening,),
            )}
            status = "needs_review" if "installation_needs_review" in events else "awaiting_device"
            signing = "signing_requested" in events
            if receipt["expires_at"] <= now:
                status = "expired"
        else:
            status = "awaiting_deployment"
    receipt = _published_deployment(conn, row, evidence) if status == "published" and evidence else None
    deployment = _deployment_projection(receipt) if receipt else None
    from kiwi_catalog.services.opening_accounts import reservation as account_link
    bound = account_link(conn, opening)
    scope = intent.get("workbuddy_account_scope")
    if scope is not None:
        # workbuddy_account_ref 从已认证原单落库的 workbuddy_account_scope 回读：
        # 未确认预留随撤回释放或原账号另行申请后，原单仍向原登录人返回此引用。
        # 未撤销原单的预留缺失或字段不符时必须停止，不能仅凭意图值填引用通过。
        if not isinstance(scope, str) or not DIGEST.fullmatch(scope):
            raise ConflictError("workbuddy account reservation does not match the opening intent")
        if bound is not None and (
                bound["account_scope"] != scope
                or int(bound["account_id"]) != int(row["account_id"])
                or bound["merchant_id"] != row["merchant_id"]):
            raise ConflictError("workbuddy account reservation does not match the opening intent")
        if row["canceled_at"] is None and bound is None:
            raise ConflictError("workbuddy account reservation missing")
    elif bound is not None:
        raise ConflictError("workbuddy account reservation does not match the opening intent")
    return {"__no_store__": True, "opening_id": opening, "intent_digest": row["intent_digest"], "status": status,
            **({"deployment_ref": deployment["deployment_ref"], "installation": deployment["installation"]} if deployment else {}),
            **({"workbuddy_account_ref": scope} if scope is not None else {}),
            **({"control_review_required": True} if held else {}),
            **({"signing_pending": True} if signing and status == "awaiting_device" else {}),
            "request_ref": canonical_digest(["kiwi.opening-request.v1", row["merchant_id"], row["request_id"]]),
            "profile": intent["profile"], "batch": intent.get("batch"), "actions": intent["actions"],
            "merchant_id": row["merchant_id"], "consent_expires_at": consent["expires_at"] if consent else None}


def owner_operation(conn: sqlite3.Connection, account: dict[str, Any], operation: str,
                    opening: str, body: dict[str, Any]) -> dict[str, Any]:
    if operation == "create":
        opening = _create(conn, account, body)
    row = conn.execute("select * from opening_intents where account_id=? and merchant_id=? and "
                       "((?='current' and canceled_at is null) or opening_id=?)",
                       (account["account_id"], account["merchant_id"], opening, opening)).fetchone()
    if not row:
        raise NotFoundError("opening not found")
    if operation in ("create", "read"):
        return _view(conn, row)
    if opening == "current" or body != {"intent_digest": row["intent_digest"]}:
        raise ConflictError("confirmation must match the exact opening")
    if operation == "confirm":
        view = _view(conn, row)
        if view["status"] in ("canceled", "expired", "needs_review"):
            raise ConflictError("opening cannot be confirmed")
        if view["status"] == "awaiting_consent":
            intent = json.loads(row["intent_json"])
            if "workbuddy_account_scope" not in intent and _identity_required():
                # A pre-binding intent may not be confirmed to dodge the new-mode gate;
                # reject before writing any consent row.
                raise ConflictError("verified workbuddy identity required for this opening")
            _require_intake()
            require_new_store(conn, row["merchant_id"])
            now = int(time.time())
            conn.execute("insert into opening_consents(opening_id,intent_digest,confirmed_at,expires_at) "
                         "values(?,?,?,?)", (opening, row["intent_digest"], now, now + CONSENT_TTL))
            if "workbuddy_account_scope" in intent:
                # The owner's own confirmation is the only path that fixes the
                # reservation (confirmed_at); app_id is locked later by a
                # verified installation.
                from kiwi_catalog.services.opening_accounts import confirm as confirm_link
                confirm_link(conn, opening)
                audit(conn, opening, "workbuddy_account_confirmed",
                      intent["workbuddy_account_scope"])
            audit(conn, opening, "confirmed", row["intent_digest"])
    elif operation == "cancel" and row["canceled_at"] is None:
        from kiwi_catalog.services.store_opening import _cancel_before_publication

        link = conn.execute("select * from deployment_evidence where opening_id=?", (opening,)).fetchone()
        if link:
            device = conn.execute("select * from enrollments where enrollment_id=?", (link["enrollment_id"],)).fetchone()
            if not device:
                raise ConflictError("missing original enrollment")
            _cancel_before_publication(conn, device, json.loads(link["approval_json"]))
        conn.execute("update opening_intents set canceled_at=? where opening_id=?", (int(time.time()), opening))
        # Withdrawal of an unconfirmed original releases only the reservation;
        # a confirmed binding survives withdrawal, expiry and deployment failure.
        from kiwi_catalog.services.opening_accounts import release as release_link
        release_link(conn, opening)
        audit(conn, opening, "canceled", row["intent_digest"])
    return owner_operation(conn, account, "read", opening, {})
