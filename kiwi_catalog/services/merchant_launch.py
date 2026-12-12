# Copyright 2026 harrylabsj
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Merchant activation cohorts and receipt-backed progress. Never store draft or inquiry text."""

from __future__ import annotations

import sqlite3
from typing import Any

from kiwi_catalog.core.errors import PermissionDenied, ValidationError
from kiwi_catalog.db.session import now_iso
from kiwi_catalog.services.listing_entitlements import capacity

SIGNALS = {"saved", "customer_inquiry", "test_published", "stock_overwritten"}


def begin(conn: sqlite3.Connection, merchant: str, capability: str) -> bool:
    """Called only after an explicit activation intent. Never infer intent from status GETs."""
    if capability not in ("available", "unavailable", "unknown"):
        raise ValidationError("invalid WorkBuddy capability")
    try:
        plan = str(capacity(conn, merchant)["plan_code"])
    except PermissionDenied:
        plan = "not_entitled"
    prior = conn.execute(
        """select 1 from runtime_bindings where merchant_id=?
           union all select 1 from commerce_listings where merchant_id=?
           union all select 1 from enrollments where merchant_id=? limit 1""",
        (merchant, merchant, merchant),
    ).fetchone()
    return conn.execute(
        """insert or ignore into merchant_launches (merchant_id,started_at,cohort,plan,capability)
           values(?,?,?,?,?)""",
        (merchant, now_iso(), "existing" if prior else "new", plan, capability),
    ).rowcount == 1


def published(conn: sqlite3.Connection, row: Any, binding_id: str) -> None:
    if row["listing_type"] != "product" or row["publication_state"] != "ACTIVE":
        return
    # Invoked after request-level replay checks and within the publication transaction.
    # A changed public digest is a new version, not a duplicate publish.
    conn.execute(
        """insert into merchant_launch_products
           (merchant_id,agent_id,binding_id,listing_id,digest,published_at)
           values(?,?,?,?,?,?) on conflict(merchant_id,listing_id,digest)
           do update set duplicate_at=coalesce(duplicate_at,excluded.published_at)""",
        (row["merchant_id"], row["owner_agent_id"], binding_id, row["listing_id"],
         row["listing_digest"], now_iso()),
    )


def signal(conn: sqlite3.Connection, merchant: str, agent: str, binding: str,
           event: str, listing: str, digest: str) -> None:
    if event in SIGNALS and not listing and not digest:
        conn.execute("insert or ignore into merchant_launch_signals values (?,?,?,?)",
                     (merchant, binding, event, now_iso()))
        return
    if event not in ("found", "received") or not listing or not digest:
        raise ValidationError("invalid launch event")
    # Only a verified, current publisher can report its own exact active revision.
    # A received test implies the same-item search already succeeded.
    now = now_iso()
    updated = conn.execute(
        """update merchant_launch_products set found_at=coalesce(found_at,?),
           received_at=coalesce(received_at,?)
           where merchant_id=? and agent_id=? and binding_id=? and listing_id=? and digest=?
           and exists (select 1 from commerce_listings where merchant_id=? and owner_agent_id=?
                       and listing_id=? and listing_digest=? and publication_state='ACTIVE')""",
        (now, now if event == "received" else None, merchant, agent, binding, listing, digest,
         merchant, agent, listing, digest),
    )
    if not updated.rowcount:
        raise PermissionDenied("launch receipt is not current")


def progress(conn: sqlite3.Connection, merchant: str, binding: str = "") -> dict[str, Any]:
    """Keep the cloud intent and the current binding distinct. A saved draft is not a listing."""
    start = conn.execute("select started_at from merchant_launches where merchant_id=?", (merchant,)).fetchone()
    events = dict(conn.execute(
        "select event,first_at from merchant_launch_signals where merchant_id=? and binding_id=?",
        (merchant, binding),
    ))
    item = conn.execute(
        """select p.published_at,p.found_at,p.received_at from merchant_launch_products p
           join commerce_listings l on l.listing_id=p.listing_id and l.listing_digest=p.digest
           and l.owner_agent_id=p.agent_id and l.merchant_id=p.merchant_id
           where p.merchant_id=? and p.binding_id=? and l.publication_state='ACTIVE'
           order by p.published_at desc, p.rowid desc limit 1""", (merchant, binding),
    ).fetchone()
    return {"started_at": start[0] if start else None, "saved_at": events.get("saved"),
            "published_at": item[0] if item else None, "found_at": item[1] if item else None,
            "received_at": item[2] if item else None, "customer_at": events.get("customer_inquiry")}


def report(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """One row per cohort. Quality is measured on the very first successful revision."""
    rows = conn.execute(
        """with launches as (
          select m.*, datetime(m.started_at,'+1 day')<=datetime(?) mature,
            datetime(p.published_at)<=datetime(m.started_at,'+1 day') converted,
            p.listing_id is not null published, p.found_at is not null found,
            p.received_at is not null received,
            (select min(first_at) from merchant_launch_signals s where s.merchant_id=m.merchant_id
             and s.event='customer_inquiry' and s.first_at>=m.started_at) customer,
            (select count(distinct r.runtime_origin) from runtime_bindings r
             where r.merchant_id=m.merchant_id and r.created_at>=m.started_at)>1 multiple_instances,
            exists(select 1 from merchant_launch_products d where d.merchant_id=m.merchant_id
                   and d.duplicate_at>=m.started_at) duplicates,
            exists(select 1 from merchant_launch_signals s where s.merchant_id=m.merchant_id
                   and s.event='test_published' and s.first_at>=m.started_at) test_published,
            exists(select 1 from merchant_launch_signals s where s.merchant_id=m.merchant_id
                   and s.event='stock_overwritten' and s.first_at>=m.started_at) stock_overwritten
          from merchant_launches m left join merchant_launch_products p on p.rowid=(
             select x.rowid from merchant_launch_products x where x.merchant_id=m.merchant_id
             and x.published_at>=m.started_at order by x.published_at,x.rowid limit 1))
          select cohort,plan,capability,count(*) started,sum(mature) eligible,
            sum(mature and coalesce(converted,0)) within_24h,sum(published) published,
            sum(found) found,sum(received) received,count(customer) customer_inquiries,
            sum(multiple_instances) multiple_instances,sum(duplicates) duplicates,
            sum(test_published) test_published,sum(stock_overwritten) stock_overwritten
          from launches group by cohort,plan,capability order by cohort,plan,capability""",
        (now_iso(),),
    )
    return [dict(row) for row in rows]
