# Copyright 2026 harrylabsj
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0

"""当前商家服务状态的连接器只读投影。"""

from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from kiwi_catalog.agent_catalog.freshness import effective_freshness_state
from kiwi_catalog.core.errors import AuthError, NotFoundError, PermissionDenied
from kiwi_catalog.db.session import db_session, now_iso
from kiwi_catalog.services import connector_identity as identity_service
from kiwi_catalog.services.enrollments import is_workbuddy_opening
from kiwi_catalog.services.listing_entitlements import capacity
from kiwi_catalog.services import merchant_launch


def _merchant_identity(conn: Any, payload: dict[str, Any]) -> dict[str, Any]:
    token = str(payload.get("_auth_token") or "")
    identity = identity_service.verify_merchant_token(conn, token)
    if identity is None:
        raise AuthError("invalid or expired connector merchant token")
    if "catalog:read" not in str(identity.get("scope") or "").split():
        raise AuthError("connector merchant token lacks catalog:read scope")
    return identity


def _origin(value: str) -> str:
    parsed = urlsplit(str(value or ""))
    if parsed.scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _service_url(enrollment_id: str) -> str:
    base = str(os.environ.get("KIWI_CATALOG_PUBLIC_BASE_URL") or "http://localhost").rstrip("/")
    return f"{base}/portal/connect/{enrollment_id}"


def _onboarding_status(enrollment: Any, publication: Any) -> str:
    if enrollment is None:
        return "not_started"
    state = str(enrollment["status"] or "")
    card_state = str(publication["publication_state"] or "") if publication is not None else ""
    if card_state == "PAUSED":
        return "paused"
    if state == "published" and card_state == "ACTIVE":
        return "published"
    if state == "published":
        return "failed"
    if state == "ready_for_authorization":
        expires_at = str(enrollment["expires_at"] or "")
        return "awaiting_merchant_confirmation" if expires_at and expires_at > now_iso() else "failed"
    if state in ("authorized", "verifying", "bound", "published"):
        return "binding"
    if state in ("expired", "canceled"):
        return "failed"
    return "failed"


def _binding_live(expires_at: str) -> bool:
    if expires_at == "":
        return True
    try:
        expiry = datetime.fromisoformat(expires_at)
        return expiry.tzinfo is not None and expiry > datetime.now(UTC)
    except (TypeError, ValueError):
        return False


def _binding_ref(binding: Any) -> str:
    """Correlate an account lookup with the independently signed binding in Kiwi."""
    fields = [binding[k] for k in ("merchant_id", "catalog_agent_id", "binding_id", "key_thumbprint",
                                    "runtime_origin", "a2a_endpoint")]
    if not all(isinstance(v, str) and v for v in fields) or binding["binding_version"] < 1:
        return ""
    value = ["kiwi-store/v1", *fields, binding["binding_version"]]
    return "bound_" + hashlib.sha256(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def _catalog_history(conn: Any, merchant_id: str) -> bool:
    # A revoked binding, a withdrawn card or an inactive listing still belongs
    # to the original store. A task-local empty list cannot erase its history.
    return conn.execute(
        "select 1 from runtime_bindings where merchant_id=? "
        "union all select 1 from commerce_listings where merchant_id=? "
        "union all select 1 from card_publications c join catalog_agents a on a.catalog_agent_id=c.catalog_agent_id "
        "where a.merchant_id=? union all select 1 from opening_installations s join opening_intents i "
        "using(opening_id) where i.merchant_id=? limit 1", (merchant_id, merchant_id, merchant_id, merchant_id),
    ).fetchone() is not None


def service_status(db_path: str | Path, payload: dict[str, Any]) -> dict[str, Any]:
    """只按有效连接器凭据中的商家身份读取服务状态，不接收商家 ID 参数。"""
    with db_session(db_path) as conn:
        identity = _merchant_identity(conn, payload)
        merchant_id = str(identity["merchant_id"])
        if not conn.in_transaction:
            conn.execute("begin")
        account = conn.execute(
            "select merchant_id,merchant_name,email_verified,status from merchant_accounts where account_id=? and merchant_id=?",
            (int(identity["account_id"]), merchant_id),
        ).fetchone()
        if account is None:
            raise NotFoundError("merchant account not found")

        candidates = conn.execute(
            "select binding_id,catalog_agent_id,merchant_id,runtime_origin,status,binding_version,"
            "key_id,key_thumbprint,service_epoch,a2a_endpoint,expires_at from runtime_bindings "
            "where merchant_id=? and status<>'revoked' order by binding_version desc limit 2",
            (merchant_id,),
        ).fetchall()
        binding = candidates[0] if len(candidates) == 1 else None
        agent = None
        publication = None
        if binding is not None:
            agent = conn.execute(
                "select catalog_agent_id,freshness_state,last_seen_at,verification_level,administrative_state "
                "from catalog_agents where catalog_agent_id=? and merchant_id=?",
                (str(binding["catalog_agent_id"]), merchant_id),
            ).fetchone()
            publication = conn.execute(
                "select active_revision,publication_state from card_publications where catalog_agent_id=?",
                (str(binding["catalog_agent_id"]),),
            ).fetchone()
        enrollment = conn.execute(
            "select enrollment_id,status,expires_at,catalog_agent_id,binding_id,expected_binding_version,"
            "key_thumbprint,service_epoch,key_id,runtime_origin,a2a_endpoint,public_profile_revision from enrollments "
            "where merchant_id=? order by created_at desc,enrollment_id desc limit 1",
            (merchant_id,),
        ).fetchone()

        if agent is None:
            presence = "unknown"
            last_seen_at = ""
            verification_level = "unknown"
        else:
            fresh = effective_freshness_state(dict(agent), now=now_iso())
            presence = "fresh" if fresh == "fresh" else "stale"
            last_seen_at = str(agent["last_seen_at"] or "")
            verification_level = str(agent["verification_level"] or "unknown")

        try:
            quota = capacity(conn, merchant_id)
            listings = {
                "used": quota["active_used"],
                "total": quota["active_limit"],
                "plan": quota["plan_code"],
                "plan_label": quota["plan_label"],
            }
        except PermissionDenied:
            # No entitlement means no grant; still expose already-active usage
            # while returning a zero total rather than implying publishing access.
            used = conn.execute(
                "select count(*) from commerce_listings where merchant_id=? and publication_state='ACTIVE'",
                (merchant_id,),
            ).fetchone()[0]
            listings = {
                "used": int(used),
                "total": 0,
                "plan": None,
                "plan_label": None,
            }

        enrollment_status = _onboarding_status(enrollment, publication)
        awaiting = (enrollment is not None and enrollment_status == "awaiting_merchant_confirmation"
                    and not is_workbuddy_opening(enrollment))
        published = publication is not None and str(publication["publication_state"]) == "ACTIVE"
        # Only a unique, account-owned active store can be selected for recovery.
        # This public identifier is a lookup hint, never an authorization grant.
        recovery_hint: dict[str, Any] = {}
        verified = account["status"] == "active" and account["email_verified"] == 1 and bool(merchant_id)
        continuation: dict[str, str] = {}
        if verified and conn.execute(
            "select 1 from opening_intents i join opening_audit a using(opening_id) "
            "where i.merchant_id=? and i.canceled_at is null and a.event='installation_control_lost'", (merchant_id,),
        ).fetchone():
            verified = False
        if not verified:
            store_state = "unverified"
        elif len(candidates) > 1:
            store_state = "multiple"
        elif enrollment_status in ("awaiting_merchant_confirmation", "binding"):
            store_state = "pending"
        elif not binding and not enrollment and conn.execute(
            "select 1 from opening_intents where merchant_id=? and canceled_at is null", (merchant_id,),
        ).fetchone():
            store_state = "pending"
            # Only the original, confirmed, still unassigned intent may continue.
            # The reference alone contains neither the owner proof nor the opening id.
            confirmed = conn.execute(
                "select i.opening_id,i.intent_digest from opening_intents i "
                "join opening_consents c using(opening_id) left join deployment_evidence d using(opening_id) "
                "where i.merchant_id=? and i.account_id=? and i.canceled_at is null and d.opening_id is null "
                "and not exists (select 1 from opening_installations s where s.opening_id=i.opening_id) "
                "and c.intent_digest=i.intent_digest and c.confirmed_at<=? and c.expires_at>?",
                (merchant_id, identity["account_id"], int(time.time()), int(time.time())),
            ).fetchone()
            if confirmed and not _catalog_history(conn, merchant_id):
                from kiwi_catalog.a2a.enrollment_canonical import canonical_digest

                continuation["opening_ref"] = canonical_digest([
                    "kiwi.opening-resume.v1", merchant_id, confirmed["opening_id"], confirmed["intent_digest"],
                ])
        elif binding is not None or enrollment is not None or _catalog_history(conn, merchant_id):
            store_state = "history"
        else:
            store_state = "no_catalog_record"
        if (
            verified and binding is not None and binding["status"] == "active"
            and _binding_live(binding["expires_at"])
            and agent is not None and agent["administrative_state"] == "active"
            and published and enrollment_status == "published" and enrollment is not None
            and enrollment["catalog_agent_id"] == binding["catalog_agent_id"]
            and enrollment["binding_id"] == binding["binding_id"]
            and enrollment["expected_binding_version"] == binding["binding_version"]
            and enrollment["key_thumbprint"] == binding["key_thumbprint"]
            and enrollment["key_id"] == binding["key_id"]
            and enrollment["runtime_origin"] == binding["runtime_origin"]
            and enrollment["a2a_endpoint"] == binding["a2a_endpoint"]
            and enrollment["service_epoch"] == binding["service_epoch"]
            and publication is not None and publication["active_revision"] > 0
        ):
            from kiwi_catalog.services.enrollments import verify_opening_binding_owner

            try:
                verify_opening_binding_owner(conn, binding, account_id=int(identity["account_id"]))
                reference = _binding_ref(binding)
                if reference:
                    store_state = "recoverable"
                    recovery_hint = {"agent_id": str(binding["catalog_agent_id"]), "binding_ref": reference,
                                     "card_revision": publication["active_revision"]}
            except PermissionDenied:
                store_state = "unverified"
        if store_state in ("multiple", "unverified"):
            awaiting = False
        progress = merchant_launch.progress(conn, merchant_id, str(binding["binding_id"]) if binding else "")
        if store_state == "no_catalog_record" and progress.get("started_at"):
            store_state = "intent_only"
        return {
            "ok": True,
            "catalog_store_state": store_state,
            **continuation,
            "account": {
                "merchant_id": merchant_id,
                "email_verified": bool(account["email_verified"]),
                "merchant_name": str(account["merchant_name"] or ""),
            },
            "onboarding": {
                "status": enrollment_status,
                "authorization_url": _service_url(str(enrollment["enrollment_id"])) if awaiting else "",
                "expires_at": str(enrollment["expires_at"] or "") if awaiting else "",
            },
            "card": {
                "published": published,
                **recovery_hint,
                "origin": _origin(str(binding["runtime_origin"] or "")) if binding is not None and recovery_hint else "",
                "verification_level": verification_level,
            },
            "presence": {"state": presence, "last_seen_at": last_seen_at},
            "listings": listings,
            "first_product": progress,
        }


def begin_launch(db_path: str | Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Record one explicit intent. No registration, deployments or public writes here."""
    from kiwi_catalog.core.errors import ValidationError

    with db_session(db_path) as conn:
        conn.execute("begin immediate")
        identity = _merchant_identity(conn, payload)
        if "catalog:write" not in str(identity.get("scope") or "").split():
            raise PermissionDenied("catalog:write required")
        if any(not k.startswith("_") and k != "capability" for k in payload):
            raise ValidationError("unexpected activation fields")
        merchant = str(identity["merchant_id"])
        first = merchant_launch.begin(conn, merchant, str(payload.get("capability", "unknown")))
        return {"ok": True, "first": first, "started_at": merchant_launch.progress(conn, merchant)["started_at"]}
