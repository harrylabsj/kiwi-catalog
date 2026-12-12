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


def _record(conn: sqlite3.Connection, merchant: str, binding: str, event: str, at: str) -> None:
    conn.execute("insert or ignore into merchant_launch_signals values (?,?,?,?)", (merchant, binding, event, at))


def published(conn: sqlite3.Connection, row: Any, binding_id: str) -> None:
    if row["listing_type"] != "product" or row["publication_state"] != "ACTIVE":
        return
    # Keep the first publisher and its receipts intact for the cohort report.
    merchant, listing, digest = row["merchant_id"], row["listing_id"], row["listing_digest"]
    now = now_iso()
    inserted = conn.execute(
        """insert into merchant_launch_products
           (merchant_id,agent_id,binding_id,listing_id,digest,published_at)
           values(?,?,?,?,?,?) on conflict(merchant_id,listing_id,digest) do nothing""",
        (merchant, row["owner_agent_id"], binding_id, listing, digest, now),
    )
    if inserted.rowcount:
        return
    conn.execute(
        """update merchant_launch_products set duplicate_at=coalesce(duplicate_at,?)
           where merchant_id=? and listing_id=? and digest=?""", (now, merchant, listing, digest),
    )
    original = conn.execute(
        """select p.binding_id, p.duplicate_at < m.started_at as prior_duplicate
           from merchant_launch_products p left join merchant_launches m on m.merchant_id=p.merchant_id
           where p.merchant_id=? and p.listing_id=? and p.digest=?""",
        (merchant, listing, digest),
    ).fetchone()
    if original["prior_duplicate"]:
        # Preserve the first-ever duplicate while counting this one in the launch cohort.
        _record(conn, merchant, binding_id, "launch_duplicate", now)
    if binding_id and binding_id != original["binding_id"]:
        # Server-only event names: evidence for this additional binding, never a new first revision.
        _record(conn, merchant, binding_id, f"published:{listing}:{digest}", now)


def signal(conn: sqlite3.Connection, merchant: str, agent: str, binding: str,
           event: str, listing: str, digest: str) -> bool | None:
    now = now_iso()
    if event in SIGNALS and not listing and not digest:
        if event == "customer_inquiry":
            started = conn.execute("select 1 from merchant_launches where merchant_id=?", (merchant,)).fetchone()
            # Preserve first-ever inquiries without counting a pre-launch event in the same second.
            phase = "launch_customer_inquiry" if started else "prelaunch_customer_inquiry"
            _record(conn, merchant, binding, phase, now)
            return bool(started)
        _record(conn, merchant, binding, event, now)
        return None
    if event not in ("found", "received") or not listing or not digest:
        raise ValidationError("invalid launch event")
    # Only a verified, current publisher can report its own exact active revision.
    # A received test implies the same-item search already succeeded.
    revision = conn.execute(
        """select p.binding_id from merchant_launch_products p
           join commerce_listings l on l.listing_id=p.listing_id and l.listing_digest=p.digest
           and l.owner_agent_id=p.agent_id and l.merchant_id=p.merchant_id
           where p.merchant_id=? and p.agent_id=? and p.listing_id=? and p.digest=?
           and l.publication_state='ACTIVE'""", (merchant, agent, listing, digest),
    ).fetchone()
    if revision is None:
        raise PermissionDenied("launch receipt is not current")
    if revision[0] == binding:
        conn.execute(
            """update merchant_launch_products set found_at=coalesce(found_at,?),
               received_at=coalesce(received_at,?) where merchant_id=? and listing_id=? and digest=?""",
            (now, now if event == "received" else None, merchant, listing, digest),
        )
        return None
    if not conn.execute(
        "select 1 from merchant_launch_signals where merchant_id=? and binding_id=? and event=?",
        (merchant, binding, f"published:{listing}:{digest}"),
    ).fetchone():
        raise PermissionDenied("launch receipt is not current")
    _record(conn, merchant, binding, f"found:{listing}:{digest}", now)
    if event == "received":
        _record(conn, merchant, binding, f"received:{listing}:{digest}", now)
    return None


def progress(conn: sqlite3.Connection, merchant: str, binding: str = "") -> dict[str, Any]:
    """Keep the cloud intent and the current binding distinct. A saved draft is not a listing."""
    start = conn.execute("select started_at from merchant_launches where merchant_id=?", (merchant,)).fetchone()
    phase = "launch_customer_inquiry" if start else "prelaunch_customer_inquiry"
    events = dict(conn.execute(
        """select event,first_at from merchant_launch_signals where merchant_id=? and binding_id=?
           and event in ('saved','customer_inquiry',?)""", (merchant, binding, phase),
    ))
    customer = events.get("customer_inquiry")
    if not customer or (start and customer < start[0]):
        customer = events.get(phase)
    item = conn.execute(
        """select coalesce(s.first_at,p.published_at) as published_at,p.found_at,p.received_at,
                  p.listing_id,p.digest,p.binding_id
           from merchant_launch_products p
           join commerce_listings l on l.listing_id=p.listing_id and l.listing_digest=p.digest
           and l.owner_agent_id=p.agent_id and l.merchant_id=p.merchant_id
           left join merchant_launch_signals s on s.merchant_id=p.merchant_id and s.binding_id=?
           and s.event='published:'||p.listing_id||':'||p.digest
           where p.merchant_id=? and (p.binding_id=? or s.first_at is not null) and l.publication_state='ACTIVE'
           order by published_at desc, p.rowid desc limit 1""", (binding, merchant, binding),
    ).fetchone()
    found, received = (item[1], item[2]) if item else (None, None)
    if item and item["binding_id"] != binding:
        key = f"{item['listing_id']}:{item['digest']}"
        receipts = dict(conn.execute(
            "select event,first_at from merchant_launch_signals where merchant_id=? and binding_id=? and event in (?,?)",
            (merchant, binding, f"found:{key}", f"received:{key}"),
        ))
        found, received = receipts.get(f"found:{key}"), receipts.get(f"received:{key}")
    return {"started_at": start[0] if start else None, "saved_at": events.get("saved"),
            "published_at": item[0] if item else None, "found_at": found,
            "received_at": received, "customer_at": customer}


def report(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """One row per cohort. Quality is measured on the very first successful revision."""
    rows = conn.execute(
        """with launches as (
          select m.*, datetime(m.started_at,'+1 day')<=datetime(?) mature,
            datetime(p.published_at)<=datetime(m.started_at,'+1 day') converted,
            p.listing_id is not null published, p.found_at is not null found,
            p.received_at is not null received,
            (select min(first_at) from merchant_launch_signals s where s.merchant_id=m.merchant_id
             and s.event in ('customer_inquiry','launch_customer_inquiry') and s.first_at>=m.started_at) customer,
            (select count(distinct r.runtime_origin) from runtime_bindings r
             where r.merchant_id=m.merchant_id and r.created_at>=m.started_at)>1 multiple_instances,
            (exists(select 1 from merchant_launch_products d where d.merchant_id=m.merchant_id
                   and d.duplicate_at>=m.started_at)
             or exists(select 1 from merchant_launch_signals s where s.merchant_id=m.merchant_id
                   and s.event='launch_duplicate' and s.first_at>=m.started_at)) duplicates,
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
