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

"""kiwi-catalog schema migrations (阶段 2 独立库).

Catalog migration chain extracted from shopping-cli db/migrations.py
(v10–v15), renumbered 1–6.  The two repos now evolve their schema versions
independently.  Table DDL that already lives in db/models.py is re-created
idempotently here (create table if not exists), matching the shopping-cli
split between models.py and migrations.

Extraction date: 2026-08-06.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

CURRENT_SCHEMA_VERSION = 67


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[sqlite3.Connection], None]


def schema_user_version(conn: sqlite3.Connection) -> int:
    row = conn.execute("pragma user_version").fetchone()
    return int(row[0] or 0) if row is not None else 0


def _set_schema_user_version(conn: sqlite3.Connection, version: int) -> None:
    conn.execute(f"pragma user_version = {int(version)}")


# v1 — agent catalog foundation (shopping-cli v10)
_AGENT_CATALOG_DDL = [
    """
    create table if not exists catalog_agents (
        catalog_agent_id text primary key,
        merchant_id text,
        hosted_runtime_agent_id text,
        display_name text not null,
        provider_name text not null default '',
        canonical_domain text not null default '',
        agent_type text not null default '',
        source_type text not null
            check(source_type in ('hosted','self_registered','discovered','imported','admin_curated')),
        lifecycle_status text not null default 'active'
            check(lifecycle_status in ('active','inactive','deprecated')),
        verification_status text not null default 'discovered'
            check(verification_status in (
                'discovered','profile_valid','domain_verified','agent_verified',
                'commerce_verified','stale','rejected','suspended','unreachable'
            )),
        hosting_mode text not null default 'unknown'
            check(hosting_mode in ('direct','hosted','hybrid','unknown')),
        first_seen_at text not null,
        last_seen_at text not null,
        last_verified_at text not null default '',
        created_at text not null,
        updated_at text not null
    )
    """,
    """
    create table if not exists agent_endpoints (
        endpoint_id integer primary key autoincrement,
        catalog_agent_id text not null,
        kind text not null check(kind in ('a2a','agent_card','ucp_profile','hosted_gateway')),
        url text not null default '',
        protocol text not null default '',
        protocol_version text not null default '',
        preference integer not null default 0,
        auth_summary_json text not null default '{}',
        status text not null default 'active',
        last_checked_at text not null default ''
    )
    """,
    """
    create table if not exists agent_capabilities (
        catalog_agent_id text not null,
        namespace text not null,
        capability_id text not null,
        version text not null default '',
        required integer not null default 0,
        source text not null default '',
        schema_url text not null default '',
        spec_url text not null default '',
        last_verified_at text not null default '',
        primary key (catalog_agent_id, namespace, capability_id)    )
    """,
    """
    create table if not exists agent_skills (
        catalog_agent_id text not null,
        skill_id text not null,
        name text not null,
        description text not null default '',
        tags_json text not null default '[]',
        input_modes_json text not null default '[]',
        output_modes_json text not null default '[]',
        primary key (catalog_agent_id, skill_id)    )
    """,
    """
    create table if not exists agent_profile_snapshots (
        snapshot_id integer primary key autoincrement,
        catalog_agent_id text not null,
        profile_type text not null check(profile_type in ('agent_card','ucp')),
        source_url text not null default '',
        etag text not null default '',
        last_modified text not null default '',
        content_hash text not null default '',
        raw_json text not null default '{}',
        fetched_at text not null default '',
        fresh_until text not null default '',
        validation_status text not null default 'pending'    )
    """,
    """
    create table if not exists agent_verifications (
        verification_id integer primary key autoincrement,
        catalog_agent_id text not null,
        verification_type text not null,
        result text not null default '',
        evidence_json text not null default '{}',
        checked_at text not null default '',
        expires_at text not null default ''
    )
    """,
]

# v5 — a2a inbound idempotency ledger (shopping-cli v14)
_A2A_INBOUND_IDEMPOTENCY_DDL = """
    create table if not exists a2a_inbound_idempotency (
        sender_identity text not null,
        message_id text not null,
        digest text not null,
        status text not null default 'processing',
        response_json text not null default '{}',
        created_at text not null,
        updated_at text not null,
        primary key (sender_identity, message_id)
    )
"""

# v6 — persistent verification queue ledger (shopping-cli v15)
_VERIFICATION_QUEUE_TASKS_DDL = """
    create table if not exists verification_queue_tasks (
        task_id text primary key,
        catalog_agent_id text not null,
        kind text not null,
        actor text not null default 'verification_worker',
        status text not null default 'pending'
            check (status in ('pending','running','completed','failed','timeout')),
        enqueued_at real not null,
        started_at real not null default 0,
        finished_at real not null default 0,
        verification_status text not null default '',
        error text not null default '',
        result_json text not null default '{}',
        created_at text not null,
        updated_at text not null
    );
"""
_VERIFICATION_QUEUE_RECOVERY_INDEX_DDL = """
    create index if not exists idx_verification_queue_recovery
        on verification_queue_tasks(status)
"""

def migration_001_agent_catalog(conn: sqlite3.Connection) -> None:
    for statement in _AGENT_CATALOG_DDL:
        conn.execute(statement)


def migration_002_agent_catalog_register_limits(conn: sqlite3.Connection) -> None:
    """Per-domain registration budget (§17.4) for the public register route."""
    conn.execute("""
        create table if not exists agent_catalog_register_limits (
            canonical_domain text not null,
            window_start text not null,
            request_count integer not null default 0,
            updated_at text not null,
            primary key (canonical_domain, window_start)
        )
        """)


def migration_003_agent_catalog_write_idempotency(conn: sqlite3.Connection) -> None:
    """Generic idempotency + rate-limit tables for Agent Catalog writes (§10.4)."""
    conn.execute("""
        create table if not exists agent_catalog_write_idempotency (
            endpoint text not null,
            actor_key text not null,
            idempotency_key text not null,
            request_hash text not null,
            status text not null,
            response_json text not null default '{}',
            created_at text not null,
            updated_at text not null,
            primary key (endpoint, actor_key, idempotency_key)
        )
        """)
    conn.execute("""
        create table if not exists agent_catalog_write_rate_limits (
            actor_key text not null,
            window_start text not null,
            request_count integer not null default 0,
            updated_at text not null,
            primary key (actor_key, window_start)
        )
        """)


def migration_004_agent_trust_observations(conn: sqlite3.Connection) -> None:
    """§5.7 private-only agent_trust_observations table.

    DDL 与 db/models.py 的 SCHEMA 逐字一致——此前为空函数，旧库走迁移路径
    升级后缺少该表（fresh DB 走 SCHEMA 有，同一 schema 两种行为）。
    """
    conn.execute(
        """
        create table if not exists agent_trust_observations (
            observation_id integer primary key autoincrement,
            catalog_agent_id text not null,
            kind text not null
                check(kind in (
                    'protocol_compliance','timeout_rate','schema_error_rate',
                    'successful_exchange','local_asserted_dispute'
                )),
            value real not null,
            source text not null default '',
            evidence_ref text not null default '',
            observed_at text not null,
            expires_at text not null default ''
        )
        """
    )



def migration_005_a2a_inbound_idempotency(conn: sqlite3.Connection) -> None:
    """Hosted A2A inbound idempotency ledger (binding rc1 §3.6)."""
    conn.execute(_A2A_INBOUND_IDEMPOTENCY_DDL)


def migration_006_verification_queue_tasks(conn: sqlite3.Connection) -> None:
    """Persistent verification queue ledger (v3.0-P4)."""
    conn.execute(_VERIFICATION_QUEUE_TASKS_DDL)
    conn.execute(_VERIFICATION_QUEUE_RECOVERY_INDEX_DDL)


def migration_007_merchant_single_agent(conn: sqlite3.Connection) -> None:
    """一商家一 agent 约束：merchant_id 非空时唯一（部分唯一索引）。

    弱引用 schema 下 merchant_id 是普通列——本索引从数据层兜底
    「一个商家只能有一个 catalog agent」，服务层另有显式校验
    （ConflictError 而非 IntegrityError）。

    审查 P2：建索引前检测历史重复绑定——旧库若已存在重复，直接建索引会
    硬失败让整条迁移链回滚、服务无法启动且无任何诊断；改为 fail-closed
    给出数据清单。
    """
    duplicates = conn.execute(
        "select merchant_id, count(*) as n, group_concat(catalog_agent_id, ',') as ids"
        " from catalog_agents where merchant_id != ''"
        " group by merchant_id having count(*) > 1"
    ).fetchall()
    if duplicates:
        detail = "; ".join(
            f"{row['merchant_id']}(n={row['n']}: {row['ids']})" for row in duplicates
        )
        raise RuntimeError(
            "cannot create merchant unique index — duplicate merchant bindings exist: "
            + detail
        )
    conn.execute(
        "create unique index if not exists idx_catalog_agents_merchant_unique"
        " on catalog_agents(merchant_id) where merchant_id != ''"
    )


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    """SQLite 表存在性检查（索引迁移的前提；部分 schema 夹具可能缺表）。"""
    row = conn.execute(
        "select 1 from sqlite_master where type = 'table' and name = ?", (table,)
    ).fetchone()
    return row is not None


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    """SQLite 列存在性检查（幂等 ALTER 的前提）。"""
    rows = conn.execute(f"pragma table_info({table})").fetchall()
    return any(row[1] == column for row in rows)


def migration_008_three_state_domains(conn: sqlite3.Connection) -> None:
    """三正交状态域（产品文档 kiwi-catalog v0.3 §7）。

    legacy 单列 ``verification_status`` 保留为折叠投影（折叠优先级
    rejected > suspended > unreachable > stale > verification_level），
    legacy /v1/agent-catalog/* 消费方与 metrics 继续读它。新列：

    * verification_level —— 证据链级别（5 阶阶梯）；
    * freshness_state    —— FRESH / STALE / UNREACHABLE；
    * administrative_state —— ACTIVE / SUSPENDED / REJECTED（终态）；
    * handoff_destination_types —— KTH destination_type 词表 JSON 数组；
    * last_refresh_attempt_at / last_refresh_result —— 刷新审计。

    幂等：全新库的列由 models.py SCHEMA 直接创建（本迁移对已存在的列跳过
    ALTER，避免 duplicate column）；旧库（user_version < 8）在这里补列。
    回填：legacy 的 stale/unreachable 归 freshness，suspended/rejected 归
    administrative，阶梯值归 verification_level；折叠结果与旧值一致。
    回填在 migration 运行窗口内是安全的（user_version 门保证每库只跑一次）。

    审查 P2：回填加 WHERE 守卫——只回填仍持默认值（未被中间版本写入）的行；
    中间版本已写入真实三域值的行不得被 legacy 推导值覆盖（数据丢失不可恢复）。
    """
    new_columns: list[tuple[str, str]] = [
        (
            "verification_level",
            (
                "text not null default 'discovered' check(verification_level in ("
                " 'discovered','profile_valid','domain_verified','agent_verified','commerce_verified'))"
            ),
        ),
        (
            "freshness_state",
            "text not null default 'fresh' check(freshness_state in ('fresh','stale','unreachable'))",
        ),
        (
            "administrative_state",
            "text not null default 'active' check(administrative_state in ('active','suspended','rejected'))",
        ),
        ("handoff_destination_types", "text not null default '[]'"),
        ("last_refresh_attempt_at", "text not null default ''"),
        ("last_refresh_result", "text not null default ''"),
    ]
    for name, ddl in new_columns:
        if not _column_exists(conn, "catalog_agents", name):
            conn.execute(f"alter table catalog_agents add column {name} {ddl}")
    conn.execute(
        """
        update catalog_agents set
          verification_level = case
            when verification_status in (
              'discovered','profile_valid','domain_verified','agent_verified','commerce_verified')
            then verification_status else 'discovered' end,
          freshness_state = case
            when verification_status = 'stale' then 'stale'
            when verification_status = 'unreachable' then 'unreachable'
            else 'fresh' end,
          administrative_state = case
            when verification_status = 'suspended' then 'suspended'
            when verification_status = 'rejected' then 'rejected'
            else 'active' end
        where verification_level = 'discovered'
          and freshness_state = 'fresh'
          and administrative_state = 'active'
        """
    )


def migration_009_shadow_tables(conn: sqlite3.Connection) -> None:
    """影子表（merchants / audit_events / meta）补齐。

    独立 schema 的弱引用影子表在 fresh SCHEMA（models.py）里创建，但迁移链
    提取时遗漏——旧库（user_version < 9）升级后 audit/merchants 缺失，审计
    事件无处落。DDL 与 models.py 逐字一致（弱引用、无 FK）。
    """
    conn.execute(
        """
        create table if not exists merchants (
            id text primary key,
            name text not null,
            city text not null default '',
            service_area text not null default '',
            contact text not null default '',
            hours text not null default '',
            automation_boundaries text not null default '',
            tags_json text not null default '[]',
            created_at text not null,
            updated_at text not null
        )
        """
    )
    conn.execute(
        """
        create table if not exists audit_events (
            id integer primary key autoincrement,
            conversation_id text not null default '',
            actor text not null,
            event text not null,
            details_json text not null default '{}',
            created_at text not null
        )
        """
    )
    conn.execute(
        """
        create table if not exists meta (
            key text primary key,
            value text not null default ''
        )
        """
    )


_MERCHANT_TOKEN_DDL = [
    """
    create table if not exists merchant_tokens (
        merchant_id text primary key,
        token_hash text not null,
        token_encrypted text not null default '',
        status text not null default 'active'
            check(status in ('active','revoked')),
        issued_at text not null,
        rotated_at text not null default '',
        revoked_at text not null default ''
    ) without rowid
    """,
    """
    create table if not exists merchant_applications (
        application_id integer primary key autoincrement,
        status text not null default 'pending'
            check(status in ('pending','approved','rejected')),
        domain text not null,
        agent_name text not null,
        contact_email text not null,
        purpose text not null default '',
        phone text not null default '',
        merchant_id text not null default '',
        review_note text not null default '',
        account_id integer not null default 0,
        created_at text not null,
        reviewed_at text not null default ''
    )
    """,
    """
    create table if not exists merchant_application_limits (
        actor_key text not null,
        window_start text not null,
        request_count integer not null default 0,
        updated_at text not null,
        primary key (actor_key, window_start)
    )
    """,
    """
    create table if not exists usage_metrics (
        metric text not null,
        day text not null,
        count integer not null default 0,
        updated_at text not null,
        primary key (metric, day)
    )
    """,
]


_USAGE_METRICS_DDL = [
    """
    create table if not exists usage_metrics (
        metric text not null,
        day text not null,
        count integer not null default 0,
        updated_at text not null,
        primary key (metric, day)
    )
    """,
]

_ACCOUNTS_DDL = [
    """
    create table if not exists merchant_accounts (
        account_id integer primary key autoincrement,
        email text not null unique,
        password_hash text not null,
        merchant_id text not null default '',
        application_id integer not null default 0,
        status text not null default 'active'
            check(status in ('active','suspended')),
        created_at text not null,
        updated_at text not null
    )
    """,
    """
    create table if not exists account_sessions (
        session_token_hash text primary key,
        account_id integer not null,
        expires_at text not null,
        created_at text not null
    )
    """,
]


_COMMERCE_LISTINGS_DDL = [
    """
    create table if not exists commerce_listings (
        id integer primary key autoincrement,
        listing_id text not null unique,
        listing_type text not null
            check(listing_type in ('product','capability')),
        owner_agent_id text not null,
        merchant_id text not null,
        source_product_ref text,
        publisher_listing_key text,
        source_revision text not null default '',
        title text not null,
        summary text not null default '',
        category text not null,
        brand text not null default '',
        attributes_json text not null default '{}',
        regions_json text not null default '[]',
        tags_json text not null default '[]',
        commercial_hints_json text not null default '{}',
        handoff_destination_types_json text not null default '[]',
        listing_digest text not null,
        publication_state text not null default 'ACTIVE'
            check(publication_state in ('ACTIVE','WITHDRAWN','SUSPENDED')),
        listing_freshness_state text not null default 'FRESH'
            check(listing_freshness_state in ('FRESH','STALE')),
        published_at text not null,
        updated_at text not null,
        fresh_until text not null,
        created_at text not null
    )
    """,
    """
    create index if not exists idx_commerce_listings_owner
        on commerce_listings(owner_agent_id)
    """,
    """
    create index if not exists idx_commerce_listings_type_category
        on commerce_listings(listing_type, category)
    """,
    """
    create index if not exists idx_commerce_listings_publication_freshness
        on commerce_listings(publication_state, listing_freshness_state)
    """,
    """
    create index if not exists idx_commerce_listings_updated
        on commerce_listings(updated_at, id)
    """,
    """
    create unique index if not exists idx_commerce_listings_product_ref_unique
        on commerce_listings(owner_agent_id, listing_type, source_product_ref)
        where source_product_ref is not null
    """,
    """
    create unique index if not exists idx_commerce_listings_publisher_key_unique
        on commerce_listings(owner_agent_id, listing_type, publisher_listing_key)
        where publisher_listing_key is not null
    """,
]


def migration_011_search_indexes_and_domain_unique(conn: sqlite3.Connection) -> None:
    """审查 P2：分页/翻转索引 + 一域一 agent 数据层兜底。

    - idx_commerce_listings_fresh_until（partial，FRESH 行）：STALE 惰性翻转
      （每次读/搜索执行 ``fresh_until < now AND state='FRESH'`` 的 UPDATE）
      此前全表扫描 + WAL 写放大，匿名读洪泛 = 写锁竞争放大器；
    - idx_catalog_agents_canonical_domain_unique（partial，非空域）：
      canonical_domain 并发注册重复行的数据层兜底（服务层 check-then-act
      有竞态窗口，曾产生永久重复行）。建索引前检测历史重复——fail-closed
      给出数据清单而非静默失败（v7 merchant 唯一索引的教训）。
    """
    conn.execute(
        "create index if not exists idx_commerce_listings_fresh_until"
        " on commerce_listings(fresh_until) where listing_freshness_state = 'FRESH'"
    )
    duplicates = conn.execute(
        "select canonical_domain, count(*) as n,"
        " group_concat(catalog_agent_id, ',') as ids"
        " from catalog_agents where canonical_domain != ''"
        " group by canonical_domain having count(*) > 1"
    ).fetchall()
    if duplicates:
        detail = "; ".join(
            f"{row['canonical_domain']}(n={row['n']}: {row['ids']})" for row in duplicates
        )
        raise RuntimeError(
            "cannot create canonical_domain unique index — duplicate domains exist: " + detail
        )
    conn.execute(
        "create unique index if not exists idx_catalog_agents_canonical_domain_unique"
        " on catalog_agents(canonical_domain) where canonical_domain != ''"
    )


def migration_010_commerce_listings(conn: sqlite3.Connection) -> None:
    """Listing 域（产品文档 kiwi-catalog v0.4；升级计划 §3）。

    DDL 与 db/models.py 的 SCHEMA 逐字一致（tests/test_shadow_tables.py
    锁定 fresh 路径与迁移路径等价）。listing_freshness_state 是 Listing 域
    独立状态（FRESH/STALE 大写），与 catalog_agents.freshness_state 分离。
    """
    for statement in _COMMERCE_LISTINGS_DDL:
        conn.execute(statement)


def migration_012_merchant_tokens(conn: sqlite3.Connection) -> None:
    """Merchant token 分发（docs/kiwi-catalog-token-portal-design-v0.1 §3）。

    DDL 与 db/models.py 的 SCHEMA 逐字一致（tests/test_shadow_tables.py
    锁定 fresh 路径与迁移路径等价）。merchant_tokens 每 merchant 至多一条
    active 行；token_hash = SHA-256(明文)，明文永不落库。
    """
    for statement in _MERCHANT_TOKEN_DDL:
        conn.execute(statement)


def migration_013_usage_metrics(conn: sqlite3.Connection) -> None:
    """运营埋点（dashboard 数据源）。

    DDL 与 db/models.py 的 SCHEMA 逐字一致（test_shadow_tables 守护）。
    """
    for statement in _USAGE_METRICS_DDL:
        conn.execute(statement)


def migration_014_accounts(conn: sqlite3.Connection) -> None:
    """账号体系（docs/accounts.md）：幂等 ALTER + 回填 + 新表。

    - merchant_tokens 加 token_encrypted（Fernet 加密明文，存量行回填空串）；
    - merchant_applications 加 account_id（存量行回填 0）；
    - merchant_accounts / account_sessions 建表。
    """
    for column, table in (
        ("token_encrypted text not null default ''", "merchant_tokens"),
        ("account_id integer not null default 0", "merchant_applications"),
    ):
        existing = {
            str(row[1])
            for row in conn.execute(f"pragma table_info({table})").fetchall()
        }
        column_name = column.split()[0]
        if column_name not in existing:
            conn.execute(f"alter table {table} add column {column}")
    for statement in _ACCOUNTS_DDL:
        conn.execute(statement)


def migration_015_email_verification(conn: sqlite3.Connection) -> None:
    """邮箱验证（docs/accounts.md）：merchant_accounts 幂等加 3 列。"""
    for column in (
        "email_verified integer not null default 0",
        "verification_code_hash text not null default ''",
        "verification_expires_at text not null default ''",
    ):
        existing = {
            str(row[1]) for row in conn.execute("pragma table_info(merchant_accounts)").fetchall()
        }
        column_name = column.split()[0]
        if column_name not in existing:
            conn.execute(f"alter table merchant_accounts add column {column}")


def migration_016_account_profile(conn: sqlite3.Connection) -> None:
    """账户基本信息（docs/accounts.md）：merchant_name/phone 列 + 工单 phone。"""
    for column, table in (
        ("merchant_name text not null default ''", "merchant_accounts"),
        ("phone text not null default ''", "merchant_accounts"),
        ("phone text not null default ''", "merchant_applications"),
    ):
        existing = {
            str(row[1]) for row in conn.execute(f"pragma table_info({table})").fetchall()
        }
        column_name = column.split()[0]
        if column_name not in existing:
            conn.execute(f"alter table {table} add column {column}")
    for column, table in (
        ("token_encrypted text not null default ''", "merchant_tokens"),
        ("account_id integer not null default 0", "merchant_applications"),
    ):
        existing = {
            str(row[1])
            for row in conn.execute(f"pragma table_info({table})").fetchall()
        }
        column_name = column.split()[0]
        if column_name not in existing:
            conn.execute(f"alter table {table} add column {column}")
    for statement in _ACCOUNTS_DDL:
        conn.execute(statement)


def migration_017_drop_domain_unique_index(conn: sqlite3.Connection) -> None:
    """注册规则（2026-08-10 用户要求）：一个域名可注册多个商家，一个商家只能有一个 agent。

    - 删除 `idx_catalog_agents_canonical_domain_unique`（一域一 agent 的数据层
      兜底）——域名不再是全局唯一键，不同商家的 agent 可注册同一域名；
    - 保留 `idx_catalog_agents_merchant_unique`（一商家一 agent）不变。
    register 写入层已改为以 merchant 为主键（services/agent_catalog_writes.py）。
    """
    conn.execute("drop index if exists idx_catalog_agents_canonical_domain_unique")


_BUYER_SEARCH_EVENTS_DDL = [
    """
create table if not exists buyer_search_events (
        event_id integer primary key autoincrement,
        search_type text not null,
        query text not null default '',
        filters_json text not null default '{}',
        result_count integer not null default 0,
        result_summary_json text not null default '[]',
        created_at text not null
    )
    """,
    """
create index if not exists idx_buyer_search_events_created
        on buyer_search_events(created_at desc, event_id desc)

    """,
]


def migration_018_buyer_search_events(conn: sqlite3.Connection) -> None:
    """买家搜索事件保留（运营数据源）。

    DDL 与 db/models.py 的 SCHEMA 逐字一致（test_shadow_tables 守护）。
    """
    for statement in _BUYER_SEARCH_EVENTS_DDL:
        conn.execute(statement)


def migration_019_listing_handoff_destination_ref(conn: sqlite3.Connection) -> None:
    """commerce_listings.handoff_destination_ref 列（每商品成交入口，KTH）。

    幂等 ALTER（参照 v16 模式）；fresh 路径由 models.py SCHEMA 创建，旧库在此补列。
    """
    if not _column_exists(conn, "commerce_listings", "handoff_destination_ref"):
        conn.execute(
            "alter table commerce_listings add column handoff_destination_ref text not null default ''"
        )


def migration_020_merchant_shopping_token(conn: sqlite3.Connection) -> None:
    """merchant_tokens.shopping_token_encrypted 列（"我的商品"写回 shopping-cli 用）。

    商家在 portal 绑定自己的 SHOPPING_MERCHANT_TOKEN，Fernet 加密存储（与 owner
    token 的 token_encrypted 同机制）。幂等 ALTER（参照 v16 模式）。
    （代理/绑定面从未部署即移除，该死列由 v23 重新删除。）
    """
    if not _column_exists(conn, "merchant_tokens", "shopping_token_encrypted"):
        conn.execute(
            "alter table merchant_tokens add column shopping_token_encrypted text not null default ''"
        )


def migration_021_merchant_application_agent_id(conn: sqlite3.Connection) -> None:
    """merchant_applications.agent_id 列（申请令牌必填，商家指定 agent 标识）。"""
    if not _column_exists(conn, "merchant_applications", "agent_id"):
        conn.execute(
            "alter table merchant_applications add column agent_id text not null default ''"
        )


_DISCOVERY_ENTRIES_DDL = [
    """
    create table if not exists discovery_entries (
        entry_id text primary key,
        merchant_id text not null,
        name text not null,
        created_at text not null,
        updated_at text not null
    )
    """,
    """
    create index if not exists idx_discovery_entries_merchant
        on discovery_entries(merchant_id)
    """,
    """
    create index if not exists idx_discovery_entries_name_lower
        on discovery_entries(lower(name))
    """,
]


def migration_022_discovery_entries(conn: sqlite3.Connection) -> None:
    """发现条目表（catalog-local discovery entry，替代 shopping-cli 代理通道）。

    商家经门户上传商品名称（仅名称），买家 agent 经 /v1/discovery/search
    匿名检索并按 agent 引用跳转。DDL 与 db/models.py 的 SCHEMA 逐字一致
    （tests/test_shadow_tables.py 锁定 fresh 路径与迁移路径等价）。

    伴随变更（无数据迁移——代理/绑定功能从未部署）：
    merchant_tokens.shopping_token_encrypted 列的代码读写随代理通道移除
    （v23 已把该死列从库中删除）。
    """
    for statement in _DISCOVERY_ENTRIES_DDL:
        conn.execute(statement)


def migration_023_drop_merchant_shopping_token(conn: sqlite3.Connection) -> None:
    """删除 merchant_tokens.shopping_token_encrypted 死列（审查 P3-05）。

    代理/绑定面随 v22 移除后该列无任何读写（从未部署，无数据迁移——
    列值全是默认空串）。SQLite ≥3.35 原生 DROP COLUMN（部署镜像
    python:3.13 自带 3.4x）；幂等：列不存在则跳过。
    """
    if _column_exists(conn, "merchant_tokens", "shopping_token_encrypted"):
        conn.execute(
            "alter table merchant_tokens drop column shopping_token_encrypted"
        )


def migration_024_password_reset(conn: sqlite3.Connection) -> None:
    """忘记密码重置（docs/accounts.md）：merchant_accounts 幂等加 2 列。

    reset_code_hash（6 位重置码 SHA-256，与邮箱验证码同机制）、
    reset_expires_at（15 分钟过期）。fresh 路径由 models.py SCHEMA 创建。
    """
    for column in (
        "reset_code_hash text not null default ''",
        "reset_expires_at text not null default ''",
    ):
        if not _column_exists(conn, "merchant_accounts", column.split()[0]):
            conn.execute(f"alter table merchant_accounts add column {column}")


def migration_025_merchant_account_wechat(conn: sqlite3.Connection) -> None:
    """商家联系方式微信（docs/accounts.md）：merchant_accounts 幂等加 wechat 列。

    注册时选填（与 phone 同属联系方式）；基本信息页可改。fresh 路径由
    models.py SCHEMA 创建。
    """
    if not _column_exists(conn, "merchant_accounts", "wechat"):
        conn.execute("alter table merchant_accounts add column wechat text not null default ''")


_BUYER_SEARCH_DAILY_DDL = [
    """
create table if not exists buyer_search_daily (
        day text not null,
        metric text not null,
        buyer_hash text not null,
        count integer not null default 1,
        updated_at text not null,
        primary key (day, metric, buyer_hash)
    )
    """,
]


def migration_026_buyer_search_daily(conn: sqlite3.Connection) -> None:
    """每日去重买家统计（运营 dashboard 数据源，services/buyer_stats.py）。

    day × metric × buyer_hash（日作用域 HMAC 截断，pseudonymous，不存原始
    身份）。DDL 与 db/models.py 的 SCHEMA 逐字一致（test_shadow_tables 守护）。
    """
    for statement in _BUYER_SEARCH_DAILY_DDL:
        conn.execute(statement)


_BUYER_KEYWORD_DAILY_DDL = [
    """
create table if not exists buyer_keyword_daily (
        day text not null,
        search_type text not null,
        keyword text not null,
        searches integer not null default 0,
        zero_results integer not null default 0,
        updated_at text not null,
        primary key (day, search_type, keyword)
    )
    """,
]


def migration_027_buyer_keyword_daily(conn: sqlite3.Connection) -> None:
    """每日买家搜索关键词统计（运营 dashboard 数据源，services/buyer_stats.py）。

    day × search_type × keyword（归一化 query，非身份数据）；searches 为搜索
    次数、zero_results 为未命中次数（供需缺口信号）。与 buyer_search_events
    的原始事件流不同：本表是日聚合、无保留上限裁剪。DDL 与 db/models.py 的
    SCHEMA 逐字一致（test_shadow_tables 守护）。
    """
    for statement in _BUYER_KEYWORD_DAILY_DDL:
        conn.execute(statement)


_ACCESS_LOG_DDL = [
    """
create table if not exists access_log (
        id integer primary key autoincrement,
        occurred_at text not null,
        method text not null,
        path text not null,
        surface text not null,
        actor_kind text not null,
        actor_key text not null,
        ip_prefix text not null,
        user_agent text not null,
        query_summary text not null,
        target_id text not null,
        status integer,
        result_count integer,
        latency_ms integer
    )
    """,
    """
create index if not exists idx_access_log_occurred
        on access_log(occurred_at)
    """,
    """
create index if not exists idx_access_log_surface_occurred
        on access_log(surface, occurred_at)
    """,
    """
create index if not exists idx_access_log_target
        on access_log(target_id)
    """,
]


def migration_028_access_log(conn: sqlite3.Connection) -> None:
    """个体访问日志（运营质量 + 安全审计数据源，services/access_log.py）。

    运营原则修订（2026-08-22）：从「只记次数不记个体日志」改为「记录个体
    访问日志用于运营质量与安全审计」——最小必要仍适用：绝不记录凭据本体、
    身份一律派生（actor_key = SHA-256 截断）、IP 只存截断前缀、日志有保留期
    （env KIWI_CATALOG_ACCESS_LOG_RETENTION_DAYS，默认 90 天）。与
    usage_metrics（只记次数）互补。DDL 与 db/models.py 的 SCHEMA 逐字一致
    （test_shadow_tables 守护）。
    """
    for statement in _ACCESS_LOG_DDL:
        conn.execute(statement)


_MERCHANT_PUBLICATIONS_DDL = [
    """
create table if not exists merchant_publications (
        publication_id text primary key,
        merchant_id text not null,
        status text not null default 'draft'
            check(status in ('draft','published','withdrawn')),
        source_kind text not null default 'merchant_declared'
            check(source_kind in ('merchant_declared')),
        merchant_display_name text not null,
        shop_platform text not null default '',
        shop_url text not null default '',
        title text not null,
        category text not null default '',
        summary text not null default '',
        faq_json text not null default '[]',
        published_at text not null default '',
        expires_at text not null default '',
        version integer not null default 1,
        created_at text not null,
        updated_at text not null
    )
    """,
    """
create index if not exists idx_merchant_publications_merchant
        on merchant_publications(merchant_id)
    """,
    """
create index if not exists idx_merchant_publications_status_updated
        on merchant_publications(status, updated_at, publication_id)
    """,
    """
create unique index if not exists idx_merchant_publications_merchant_title_unique
        on merchant_publications(merchant_id, lower(title))
        where status != 'withdrawn'
    """,
]


def migration_029_merchant_publications(conn: sqlite3.Connection) -> None:
    """商家公开资料表（M0 工作包 A，kiwi 仓 merchant-buddy 第 0 版设计 §4）。

    已验证商家账号会话发布的 public-only 声明快照（draft/published/withdrawn
    状态域，source_kind=merchant_declared）；注册账户的电话/邮箱不进入本表
    （写入侧私密字段扫描）。DDL 与 db/models.py 的 SCHEMA 逐字一致
    （tests/test_shadow_tables.py 锁定 fresh 路径与迁移路径等价）。
    """
    for statement in _MERCHANT_PUBLICATIONS_DDL:
        conn.execute(statement)


_BUYER_SUBSCRIPTION_DDL = [
    """
create table if not exists merchant_public_events (
        event_id text primary key,
        merchant_id text not null,
        publication_id text not null default '',
        event_type text not null
            check(event_type in (
                'product_added','product_updated','faq_updated','service_notice',
                'publication_withdrawn')),
        version integer not null,
        payload_json text not null default '{}',
        created_at text not null
    )
    """,
    """
create unique index if not exists idx_merchant_public_events_merchant_version
        on merchant_public_events(merchant_id, version)
    """,
    """
create index if not exists idx_merchant_public_events_merchant_created
        on merchant_public_events(merchant_id, created_at, event_id)
    """,
    """
create table if not exists buyer_follows (
        buyer_subject text not null,
        merchant_id text not null,
        category text not null default '',
        status text not null default 'active'
            check(status in ('active','cancelled')),
        consent_version text not null default '',
        last_seen_at text not null default '',
        created_at text not null,
        updated_at text not null,
        primary key (buyer_subject, merchant_id)
    )
    """,
    """
create index if not exists idx_buyer_follows_merchant_status
        on buyer_follows(merchant_id, status)
    """,
]


def migration_030_buyer_subscriptions(conn: sqlite3.Connection) -> None:
    """买家主动订阅（M4，kiwi 仓 merchant-buddy 第 0 版设计 §4/§6 第 4 步）。

    - merchant_publications 加 view_count 列（幂等 ALTER，参照 v24/v25 模式；
      非商家本人的公开详情浏览计数，商家匿名汇总数据源）；
    - 新建 merchant_public_events（public-only 发布动态，version 按商家单调
      递增）与 buyer_follows（买家显式关注，拉取式订阅水位 last_seen_at）。
    DDL 与 db/models.py 的 SCHEMA 逐字一致（tests/test_shadow_tables.py
    锁定 fresh 路径与迁移路径等价）。
    """
    if not _column_exists(conn, "merchant_publications", "view_count"):
        conn.execute(
            "alter table merchant_publications add column view_count integer not null default 0"
        )
    for statement in _BUYER_SUBSCRIPTION_DDL:
        conn.execute(statement)


_CONNECTOR_IDENTITY_DDL = [
    """
create table if not exists connector_identity_requests (
        request_id text primary key,
        client_label text not null default '',
        return_url text not null,
        status text not null default 'pending'
            check(status in ('pending','approved','denied','consumed')),
        account_id integer,
        merchant_id text not null default '',
        merchant_name text not null default '',
        code_digest text not null default '',
        created_at text not null,
        expires_at text not null,
        decided_at text not null default '',
        consumed_at text not null default ''
    )
    """,
    """
create index if not exists idx_connector_identity_requests_status_expires
        on connector_identity_requests(status, expires_at)
    """,
    """
create index if not exists idx_connector_identity_requests_code
        on connector_identity_requests(code_digest)
    """,
]


def migration_031_connector_identity(conn: sqlite3.Connection) -> None:
    """商家连接器（「Kiwi 商家运营」）的一次性身份授权（kiwi 仓 merchant-buddy
    第 1 版设计 §3.2 / 商家连接器发布计划 §3.1）。

    商家连接器入口创建授权请求 → 商家在门户登录/注册并确认 → catalog 签发一次性
    code（只落 sha256 摘要）→ 入口以 connector token 兑换 merchant_id。
    DDL 与 db/models.py 的 SCHEMA 逐字一致（tests/test_shadow_tables.py
    锁定 fresh 路径与迁移路径等价）。
    """
    for statement in _CONNECTOR_IDENTITY_DDL:
        conn.execute(statement)


_CONNECTOR_MERCHANT_TOKEN_DDL = [
    """
create table if not exists connector_merchant_tokens (
        token_hash text primary key,
        account_id integer not null,
        merchant_id text not null,
        scope text not null default '',
        request_id text not null default '',
        created_at text not null,
        expires_at text not null,
        revoked_at text not null default '',
        last_used_at text not null default ''
    )
    """,
    """
create index if not exists idx_connector_merchant_tokens_merchant
        on connector_merchant_tokens(merchant_id, expires_at)
    """,
]


def migration_032_connector_merchant_tokens(conn: sqlite3.Connection) -> None:
    """商家连接器凭据（kiwi 仓 merchant-buddy 第 1 版设计 §3.2 / 发布计划 §3.1）。

    商家在门户确认连接后，入口用一次性 code 兑换到绑定
    ``account_id + merchant_id + scope`` 的作用域令牌，凭它代表**该商家**调用
    目录的商家接口（公开资料草稿/发布状态/撤回）。明文只返回一次，库中存
    sha256 摘要；可撤销、有过期（对齐入口对 WorkBuddy 的 refresh 生命周期）。
    DDL 与 db/models.py 的 SCHEMA 逐字一致（tests/test_shadow_tables.py 守护）。
    """
    for statement in _CONNECTOR_MERCHANT_TOKEN_DDL:
        conn.execute(statement)


_CLOUD_CARD_DDL = [
    """
create table if not exists agent_card_versions (
        catalog_agent_id text not null,
        card_revision integer not null,
        wire_profile text not null,
        canonical_bytes text not null,
        digest text not null,
        created_by text not null,
        created_at text not null,
        primary key (catalog_agent_id, card_revision)
    )
    """,
    """
create index if not exists idx_agent_card_versions_agent_digest
        on agent_card_versions(catalog_agent_id, digest)
    """,
    """
create table if not exists card_publications (
        catalog_agent_id text primary key,
        active_revision integer not null,
        publication_state text not null
            check(publication_state in ('ACTIVE','PAUSED','WITHDRAWN')),
        etag text not null,
        updated_at text not null
    )
    """,
    """
create table if not exists runtime_bindings (
        binding_id text primary key,
        catalog_agent_id text not null,
        merchant_id text not null,
        runtime_origin text not null,
        a2a_endpoint text not null,
        key_id text not null,
        key_thumbprint text not null,
        key_jwk_json text not null,
        binding_version integer not null,
        service_epoch integer not null,
        status text not null check(status in ('active','paused','revoked')),
        expires_at text not null default '',
        created_at text not null,
        updated_at text not null
    )
    """,
    """
create unique index if not exists idx_runtime_bindings_agent_version
        on runtime_bindings(catalog_agent_id, binding_version)
    """,
    """
create index if not exists idx_runtime_bindings_agent_status
        on runtime_bindings(catalog_agent_id, status)
    """,
]


def migration_033_cloud_card_store(conn: sqlite3.Connection) -> None:
    for statement in _CLOUD_CARD_DDL:
        conn.execute(statement)


_CONTROL_PLANE_NONCE_DDL = [
    """
create table if not exists control_plane_nonces (
        key_id text not null,
        nonce text not null,
        issued_at text not null,
        expires_at text not null,
        created_at text not null,
        primary key (key_id, nonce)
    )
    """,
    """
create index if not exists idx_control_plane_nonces_expires
        on control_plane_nonces(expires_at)
    """,
]


def migration_034_control_plane_nonces(conn: sqlite3.Connection) -> None:
    """SIG-04：控制面写请求的 nonce 重放存储。

    主键 `(key_id, nonce)` 就是重放判定本身：同 `同名字段` 第二次出现即冲突。
    `expires_at = issued_at + 时钟偏移窗口`，过窗即可清理——重放窗口外的请求本来就
    会被时间窗拒绝，不必留更久。
    """
    for statement in _CONTROL_PLANE_NONCE_DDL:
        conn.execute(statement)


#: 绑定记录上由**运行时声明**的管理面元数据（BD 设计 §6.3）。
#: 用 ADD COLUMN 而不是改表：既有绑定行保持默认空值 = "未声明"，
#: 描述符端点据此 fail-closed，而不是替运行时猜一个路径。
_RUNTIME_MANAGEMENT_DECLARATION_COLUMNS = (
    ("management_base_path", "text not null default ''"),
    ("management_api_major", "integer not null default 0"),
    ("mcp_path", "text not null default ''"),
)


def migration_035_runtime_management_declaration(conn: sqlite3.Connection) -> None:
    """BD §6.3：运行时在绑定里声明管理面元数据（路径 / API major / 可选 MCP 路径）。

    这三个字段是**运行时的事实**，不是 Catalog 的猜测：没有它们，门户只能靠"约定"
    导航到管理页。既有行留空 = 未声明 → 描述符端点返回 409，绝不用默认值伪造。
    """
    # 守卫：全新库由 models.SCHEMA 一次建出（已含这三列），迁移在它之后跑——
    # 不判存在会 "duplicate column name"。本仓既有 ALTER 迁移同此写法。
    existing = {
        str(row[1]) for row in conn.execute("pragma table_info(runtime_bindings)").fetchall()
    }
    for name, decl in _RUNTIME_MANAGEMENT_DECLARATION_COLUMNS:
        if name not in existing:
            conn.execute(f"alter table runtime_bindings add column {name} {decl}")


def migration_036_publication_draft_isolation(conn: sqlite3.Connection) -> None:
    """允许同名草稿与已发布快照并存，保存草稿不污染公开版本。"""
    conn.execute("drop index if exists idx_merchant_publications_merchant_title_unique")
    conn.execute(
        "create unique index if not exists idx_merchant_publications_merchant_title_published_unique"
        " on merchant_publications(merchant_id, lower(title)) where status = 'published'"
    )


_ADMIN_CREDENTIAL_DDL = [
    """
create table if not exists admin_credentials (
        credential_id integer primary key check(credential_id = 1),
        token_digest text not null,
        rotated_at text not null,
        rotated_by text not null default '',
        rotation_count integer not null default 1
    )
    """,
]


def migration_037_admin_credentials(conn: sqlite3.Connection) -> None:
    """运营 admin token 轮换存储（2026-09-26）。

    单例行只存 **SHA-256 摘要**（与商家令牌同一模型：明文只在轮换响应里返回一次）。
    `check(credential_id = 1)` 就是单例约束本身。

    语义：**有行 = 已轮换**。此后 env 里的 `KIWI_CATALOG_ADMIN_TOKEN` 只作首次
    引导，不再被接受——否则"轮换"对已经拿到旧值的人毫无作用。恢复路径 = 删掉这
    一行并重启（把控制权交回服务器配置）。
    """
    for statement in _ADMIN_CREDENTIAL_DDL:
        conn.execute(statement)


_RUNTIME_BINDING_REQUESTS_DDL = [
    """
create table if not exists runtime_binding_requests (
        binding_request_id text primary key,
        catalog_agent_id text not null,
        merchant_id text not null,
        runtime_origin text not null,
        a2a_endpoint text not null,
        key_id text not null,
        key_thumbprint text not null,
        key_jwk_json text not null,
        generation integer not null,
        service_epoch integer not null,
        nonce text not null,
        status text not null
            check(status in ('pending','confirmed','rejected','expired')),
        requested_at text not null,
        expires_at text not null,
        decided_at text not null default '',
        decided_note text not null default ''
    )
    """,
    """
create index if not exists idx_runtime_binding_requests_agent_status
        on runtime_binding_requests(catalog_agent_id, status)
    """,
    """
create index if not exists idx_runtime_binding_requests_expires
        on runtime_binding_requests(expires_at)
    """,
]


def migration_038_runtime_binding_requests(conn: sqlite3.Connection) -> None:
    """首次绑定两步闭环（D1，设计 §4.3③）：待确认接入请求表。

    附加式新表——不动 ``runtime_bindings`` 的 CHECK 与「一次只有一个 active
    绑定」的既有不变量。未决请求带 TTL（默认 72h）与每 agent 未决上限
    （默认 3 条）；confirmed/rejected/expired 为终态决策，留痕可追溯。
    """
    for statement in _RUNTIME_BINDING_REQUESTS_DDL:
        conn.execute(statement)


def migration_039_enrollments(conn: sqlite3.Connection) -> None:
    """短期设备接入授权与一次业务确认；设备/grant 仅存摘要。"""
    conn.execute("""
        create table if not exists enrollments (
          enrollment_id text primary key, device_code_hash text not null,
          user_code text not null, status text not null check(status in
          ('ready_for_authorization','authorized','verifying','bound','published','expired','canceled')),
          key_id text not null, key_thumbprint text not null, key_jwk_json text not null,
          runtime_origin text not null, a2a_endpoint text not null,
          generation integer not null default 1, service_epoch integer not null default 1,
          public_preview_json text not null, public_profile_revision text not null default '',
          approved_card_digest text not null default '', merchant_id text not null default '',
          catalog_agent_id text not null default '', grant_hash text not null default '',
          scopes_json text not null default '[]', expected_binding_version integer not null default 1,
          authorization_epoch integer not null default 1, binding_id text not null default '',
          created_at text not null, expires_at text not null, grant_expires_at text not null default '',
          authorized_at text not null default '', consumed_at text not null default '')
    """)
    conn.execute("create unique index if not exists idx_enrollments_user_code on enrollments(user_code)")
    conn.execute("create index if not exists idx_enrollments_status_expiry on enrollments(status, expires_at)")


def migration_040_listing_entitlements(conn: sqlite3.Connection) -> None:
    """Separate publication capacity from merchant credentials and approval tickets."""
    conn.execute("""create table if not exists listing_plans (
        plan_code text primary key, active_limit integer not null check(active_limit >= 0),
        updated_at text not null)""")
    conn.execute("""create table if not exists merchant_listing_entitlements (
        merchant_id text primary key, plan_code text not null,
        status text not null check(status in ('active','suspended')),
        limit_override integer check(limit_override >= 0),
        updated_at text not null)""")
    conn.execute("""create table if not exists listing_entitlement_audit (
        id integer primary key autoincrement, merchant_id text not null,
        actor text not null, action text not null, detail_json text not null,
        created_at text not null)""")
    if not _column_exists(conn, "commerce_listings", "governance_hold"):
        conn.execute("alter table commerce_listings add column governance_hold integer not null default 0")
    # Existing SUSPENDED rows were generated by governance suspension; protect
    # them from ordinary upsert even after the owning Agent is reinstated.
    conn.execute("update commerce_listings set governance_hold=1 where publication_state='SUSPENDED'")
    from kiwi_catalog.db.session import now_iso
    now = now_iso()
    conn.execute(
        "insert or ignore into listing_plans (plan_code, active_limit, updated_at)"
        " values ('free', 20, ?)",
        (now,),
    )
    # Preserve already-public inventory during migration without granting extra
    # capacity to accounts with no publications. Every exception is auditable.
    conn.execute("""insert or ignore into merchant_listing_entitlements
        (merchant_id, plan_code, status, limit_override, updated_at)
        select ma.merchant_id, 'free', 'active',
          case when count(distinct cl.listing_id) > 20 then count(distinct cl.listing_id) else null end, ?
        from merchant_accounts ma left join commerce_listings cl
          on cl.merchant_id=ma.merchant_id and cl.publication_state='ACTIVE'
        where ma.merchant_id <> '' group by ma.merchant_id""", (now,))
    conn.execute("""insert into listing_entitlement_audit
        (merchant_id,actor,action,detail_json,created_at)
        select merchant_id,'migration','grandfather_existing_listings',
          '{"reason":"existing active listings exceed free capacity"}',?
        from merchant_listing_entitlements where limit_override is not null""", (now,))


def migration_041_free_listing_limit(conn: sqlite3.Connection) -> None:
    """Raise only the untouched v40 free-plan default from 10 to 20 slots."""
    from kiwi_catalog.db.session import now_iso
    now = now_iso()
    changed = conn.execute("""update listing_plans set active_limit=20, updated_at=?
        where plan_code='free' and active_limit=10
          and not exists (select 1 from listing_entitlement_audit
                          where action='plan_limit_changed'
                            and json_extract(detail_json, '$.plan_code')='free')""", (now,))
    if changed.rowcount:
        conn.execute("""insert into listing_entitlement_audit
            (merchant_id,actor,action,detail_json,created_at)
            values ('','migration','free_default_increased',
                    '{"old_limit":10,"new_limit":20}',?)""", (now,))


def migration_042_registration_verifications(conn: sqlite3.Connection) -> None:
    """邮箱先行注册的预验证记录（邮箱还不存在账号时的验证码宿主）。

    v15 把验证码寄生在 merchant_accounts 行上；新流程要求"验证邮箱归属
    之后才建号"，此刻没有账号行可依附，因此单独建表。验码通过后签发一次性
    ticket（见 services/accounts.py 的 consume_registration_ticket）。过期行
    的清理由 register/code 顺手去做（与 connector_identity_requests 同款惰性
    策略），迁移本身不删数据。
    """
    conn.execute("""
    create table if not exists registration_verifications (
        email text primary key,
        code_hash text not null default '',
        code_expires_at text not null default '',
        ticket_hash text not null default '',
        ticket_expires_at text not null default '',
        created_at text not null,
        updated_at text not null
    )
    """)
    conn.execute(
        "create index if not exists idx_registration_verifications_expiry"
        " on registration_verifications(code_expires_at)"
    )


def migration_043_runtime_access_configs(conn: sqlite3.Connection) -> None:
    """独立、版本化的 WorkBuddy 访问配置；只存密文，单 active 由索引兜底。"""
    for statement in _RUNTIME_ACCESS_CONFIGS_DDL:
        conn.execute(statement)
    # 绑定请求 → 暂存配置版本的关联（D1 首绑附 access_config：请求创建时
    # 暂存 pending，商家确认后同事务激活）。幂等 ALTER，已有列即跳过；完整
    # 迁移链上该表必然存在，表缺失（裸库直调本迁移）时跳过。
    tables = {
        str(row[0])
        for row in conn.execute("select name from sqlite_master where type = 'table'")
    }
    if (
        "runtime_binding_requests" in tables
        and not _column_exists(conn, "runtime_binding_requests", "access_config_version")
    ):
        conn.execute(
            "alter table runtime_binding_requests"
            " add column access_config_version integer not null default 0"
        )


_RUNTIME_ACCESS_CONFIGS_DDL = [
    """
create table if not exists runtime_access_configs (
        catalog_agent_id text not null,
        config_version integer not null check(config_version >= 1),
        provider text not null check(provider = 'workbuddy'),
        access_mode text not null check(access_mode = 'share_parameter'),
        parameter_name text not null check(parameter_name = 'sharecode'),
        secret_ciphertext text not null,
        key_id text not null,
        adapter_version text not null check(adapter_version = 'workbuddy-share-v1'),
        auth_mode text not null check(auth_mode = 'signature'),
        status text not null check(status in ('pending','active','invalid','revoked')),
        validated_at text not null default '',
        created_at text not null,
        updated_at text not null,
        primary key (catalog_agent_id, config_version)
    ) without rowid
    """,
    """
create unique index if not exists idx_runtime_access_configs_one_active
        on runtime_access_configs(catalog_agent_id) where status = 'active'
    """,
    """
create index if not exists idx_runtime_access_configs_agent_status
        on runtime_access_configs(catalog_agent_id, status)
    """,
]


def migration_044_runtime_access_consents(conn: sqlite3.Connection) -> None:
    """商家对"目录代管分享码"的显式授权；撤回后自动失效。"""
    for statement in _RUNTIME_ACCESS_CONSENTS_DDL:
        conn.execute(statement)


_RUNTIME_ACCESS_CONSENTS_DDL = [
    """
create table if not exists runtime_access_consents (
        catalog_agent_id text primary key,
        merchant_id text not null,
        scope text not null check(scope = 'directory_custody'),
        terms_version text not null,
        granted_at text not null,
        revoked_at text not null default ''
    ) without rowid
    """,
]


def migration_045_runtime_access_revoked_reason(conn: sqlite3.Connection) -> None:
    """记录配置被废弃的原因：替换（superseded）与商家撤销（merchant_revoked）要能分开。"""
    tables = {
        str(row[0])
        for row in conn.execute("select name from sqlite_master where type = 'table'")
    }
    if "runtime_access_configs" in tables and not _column_exists(
        conn, "runtime_access_configs", "revoked_reason"
    ):
        conn.execute(
            "alter table runtime_access_configs"
            " add column revoked_reason text not null default ''"
        )


def migration_046_runtime_access_faults(conn: sqlite3.Connection) -> None:
    """买家报告的门禁失败（C-06）：只存"哪个商家、哪个买家、何时、什么码"，
    不存分享码本身；同一买家同一商家同一码在同一时刻只记一次（主键去重）。"""
    for statement in _RUNTIME_ACCESS_FAULTS_DDL:
        conn.execute(statement)


_RUNTIME_ACCESS_FAULTS_DDL = [
    """
create table if not exists runtime_access_faults (
        catalog_agent_id text not null,
        buyer_key text not null,
        code text not null check(code in ('gate_rejected','config_missing')),
        occurred_at text not null,
        primary key (catalog_agent_id, buyer_key, code, occurred_at)
    ) without rowid
    """,
    """
create index if not exists idx_runtime_access_faults_agent_time
        on runtime_access_faults(catalog_agent_id, occurred_at)
    """,
]


def migration_047_public_inquiry_consent(conn: sqlite3.Connection) -> None:
    # Separate opt-in: old custody consent only covered accepted followers.
    conn.execute("""create table if not exists public_inquiry_consents (
        catalog_agent_id text primary key,
        merchant_id text not null,
        binding_id text not null,
        terms_version text not null,
        granted_at text not null,
        revoked_at text not null default ''
    ) without rowid""")



def migration_048_runtime_keepalive_consents(conn: sqlite3.Connection) -> None:
    """Separate, default-off consent for catalog-side sharecode keepalive.

    Directory custody consent and public-inquiry consent do not authorize
    periodic keepalive. Only an explicit merchant grant for this scope is used.
    """
    conn.execute(
        """
create table if not exists runtime_keepalive_consents (
        catalog_agent_id text primary key,
        merchant_id text not null,
        scope text not null check(scope = 'directory_keepalive'),
        terms_version text not null,
        granted_at text not null,
        revoked_at text not null default ''
    ) without rowid
    """
    )



def migration_049_runtime_keepalive_state(conn: sqlite3.Connection) -> None:
    """Persist cross-process keepalive throttle/claims across restarts."""
    tables = {
        str(row[0])
        for row in conn.execute("select name from sqlite_master where type = 'table'")
    }
    if "runtime_keepalive_consents" in tables:
        columns = {
            str(row[1])
            for row in conn.execute("pragma table_info(runtime_keepalive_consents)").fetchall()
        }
        if "last_attempt_at" not in columns:
            conn.execute(
                "alter table runtime_keepalive_consents"
                " add column last_attempt_at text not null default ''"
            )
    conn.execute(
        """
create table if not exists runtime_keepalive_state (
        singleton integer primary key check(singleton = 1),
        last_tick_at text not null default ''
    ) without rowid
    """
    )
    conn.execute(
        "insert or ignore into runtime_keepalive_state(singleton,last_tick_at) values(1,'')"
    )


def migration_050_account_registration_source(conn: sqlite3.Connection) -> None:
    """账号注册来源（运营归因）：区分官网 / WorkBuddy / 管理端 / 合作方 / 导入。

    只记录**入口**，不推断：缺省 ``unknown``；服务端只接受白名单值（见
    services.accounts.REGISTRATION_SOURCES），不信任任意 Referer/UA。存量账号
    停留在 ``unknown``，不做猜测性回填。
    """
    if not _column_exists(conn, "merchant_accounts", "registration_source"):
        conn.execute(
            "alter table merchant_accounts"
            " add column registration_source text not null default 'unknown'"
            " check(registration_source in"
            " ('unknown','website','workbuddy','admin','partner','import'))"
        )


def migration_051_catalog_domain_bindings(conn: sqlite3.Connection) -> None:
    """domain-control 一次性挑战绑定（审查 P1-12）。

    背景：domain-control 旧实现只要求 ``https://{domain}/.well-known/agent-card.json``
    与 ``/.well-known/ucp`` 返回 200，**不校验内容回指哪个 catalog_agent 行**；
    而「一个域名可注册多个商家」是显式产品规则。攻击者注册第二商家、把
    profile URL 指向受害者的真实 card/ucp 即可借走已验证身份。

    修复：自注册/发现类 agent 的 domain-control 必须让域名发布本行的
    challenge（``/.well-known/kiwi-catalog-agent.json``），验证时逐次回读比对。

    存量迁移：升级前已通过 domain 阶段的非 hosted 行标记为 ``legacy``——它们
    继续按旧证据通过，不因新规则突然掉级；**新注册行**一律
    ``challenge_pending``，必须先发布 challenge 才能通过 domain 阶段。域名变更
    时绑定行被清除并重新签发（见 agent_catalog_writes）。
    """
    conn.execute(
        """
create table if not exists catalog_domain_bindings (
        catalog_agent_id text primary key
            references catalog_agents(catalog_agent_id) on delete cascade,
        canonical_domain text not null,
        state text not null default 'challenge_pending'
            check(state in ('challenge_pending','verified','legacy')),
        challenge text not null default '',
        challenge_issued_at text not null default '',
        bound_at text not null default '',
        updated_at text not null
    ) without rowid
    """
    )
    conn.execute(
        """
create index if not exists idx_catalog_domain_bindings_domain
        on catalog_domain_bindings(canonical_domain, state)
    """
    )
    rows = conn.execute(
        "select catalog_agent_id, canonical_domain, created_at, last_verified_at"
        " from catalog_agents"
        " where canonical_domain != ''"
        " and source_type != 'hosted'"
        " and verification_level in ('domain_verified','agent_verified','commerce_verified')"
    ).fetchall()
    for row in rows:
        conn.execute(
            "insert or ignore into catalog_domain_bindings"
            " (catalog_agent_id, canonical_domain, state, bound_at, updated_at)"
            " values (?, ?, 'legacy', ?, ?)",
            (
                str(row["catalog_agent_id"]),
                str(row["canonical_domain"]),
                str(row["last_verified_at"] or row["created_at"] or ""),
                str(row["created_at"] or ""),
            ),
        )


def migration_052_anonymous_domain_unique(conn: sqlite3.Connection) -> None:
    """匿名注册同域并发兜底（审查 P3）。

    v17 删除域名唯一索引后，匿名路径的 check-then-act 在并发下可产生重复
    active 匿名行（一域一 agent 规则只靠应用层读检查）。补 partial unique
    index：仅约束「未绑定商家 + active」的行，商家多行同域与治理态行不受影响。

    存量库若已存在重复行（历史竞态），跳过建索引以免升级失败；应用层规则
    继续生效，运营可清理后再重建。
    """
    duplicate = conn.execute(
        "select canonical_domain from catalog_agents"
        " where (merchant_id is null or merchant_id = '')"
        " and administrative_state = 'active'"
        " group by canonical_domain having count(*) > 1 limit 1"
    ).fetchone()
    if duplicate is not None:
        return
    conn.execute(
        """
create unique index if not exists idx_catalog_agents_anonymous_domain
        on catalog_agents(canonical_domain)
        where (merchant_id is null or merchant_id = '') and administrative_state = 'active'
    """
    )


def migration_053_buyer_source(conn: sqlite3.Connection) -> None:
    """买家渠道来源（运营归因）：记录 ``workbuddy`` / ``web`` / ``openclaw`` 等。

    只落归一化后的渠道标签（最长 64 字符），不落完整 Referer、不落原始
    买家身份、不做地理定位。存量行保持空串（读侧展示为 ``unknown``）。
    与 ``merchant_accounts.registration_source`` 同一「只记入口、不推断」口径；
    派生逻辑见 services/buyer_origin.py。
    """
    if not _column_exists(conn, "buyer_search_events", "buyer_source"):
        conn.execute(
            "alter table buyer_search_events"
            " add column buyer_source text not null default ''"
        )
    if not _column_exists(conn, "access_log", "buyer_source"):
        conn.execute(
            "alter table access_log"
            " add column buyer_source text not null default ''"
        )
    conn.execute(
        "create index if not exists idx_buyer_search_events_source"
        " on buyer_search_events(buyer_source, created_at desc)"
    )
    conn.execute(
        "create index if not exists idx_access_log_source"
        " on access_log(buyer_source, occurred_at)"
    )


def migration_054_trade_platform_rules(conn: sqlite3.Connection) -> None:
    """运营可配置的交易平台规则：平台 ID/名称 ↔ 域名 ↔ 商品链接模板。

    商家导入商品时只填平台 + 平台商品 ID，链接由服务端按模板生成；平台
    允许范围不再硬编码为京东/淘宝/天猫，而是由运营后台维护。域名用于
    校验模板 host，防止把链接生成到任意站点。
    """
    conn.execute(
        """
        create table if not exists trade_platform_rules (
            id text primary key,
            label text not null,
            domain text not null,
            url_template text not null,
            enabled integer not null default 1,
            sort_order integer not null default 0,
            created_at text not null,
            updated_at text not null
        )
        """
    )
    if conn.execute("select count(*) from trade_platform_rules").fetchone()[0] == 0:
        now = datetime.now(UTC).isoformat()
        conn.executemany(
            "insert into trade_platform_rules"
            " (id, label, domain, url_template, enabled, sort_order, created_at, updated_at)"
            " values (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("jd", "京东", "jd.com", "https://item.jd.com/{id}.html", 1, 10, now, now),
                (
                    "taobao",
                    "淘宝",
                    "taobao.com",
                    "https://item.taobao.com/item.htm?id={id}",
                    1,
                    20,
                    now,
                    now,
                ),
                (
                    "tmall",
                    "天猫",
                    "tmall.com",
                    "https://detail.tmall.com/item.htm?id={id}",
                    1,
                    30,
                    now,
                    now,
                ),
            ],
        )


def migration_055_listing_plan_tiers(conn: sqlite3.Connection) -> None:
    """Rename free to lite, seed the five tiers, and lower the untouched lite default to 5."""
    from kiwi_catalog.db.session import now_iso

    now = now_iso()
    if not _column_exists(conn, "listing_plans", "label"):
        conn.execute("alter table listing_plans add column label text not null default ''")
    if not _column_exists(conn, "listing_plans", "sort_order"):
        conn.execute(
            "alter table listing_plans add column sort_order integer not null default 0"
        )
    conn.execute(
        "create index if not exists idx_commerce_listings_merchant_state"
        " on commerce_listings(merchant_id, publication_state)"
    )

    # Rename the legacy free plan to lite (same row, same limit; v55 may lower
    # the untouched default below). If both rows exist, move entitlements first.
    lite = conn.execute(
        "select 1 from listing_plans where plan_code='lite'"
    ).fetchone()
    free = conn.execute(
        "select 1 from listing_plans where plan_code='free'"
    ).fetchone()
    if lite is None and free is not None:
        conn.execute(
            "update listing_plans set plan_code='lite', label='Lite', sort_order=10"
            " where plan_code='free'"
        )
        conn.execute(
            "update merchant_listing_entitlements set plan_code='lite'"
            " where plan_code='free'"
        )
    elif lite is not None and free is not None:
        conn.execute(
            "update merchant_listing_entitlements set plan_code='lite'"
            " where plan_code='free'"
        )
        conn.execute("delete from listing_plans where plan_code='free'")

    tiers = (
        ("lite", "Lite", 5, 10),
        ("plus", "Plus", 20, 20),
        ("pro", "Pro", 50, 30),
        ("max", "Max", 100, 40),
        ("ultra", "Ultra", 500, 50),
    )
    for code, label, limit, sort_order in tiers:
        conn.execute(
            "insert or ignore into listing_plans"
            " (plan_code, label, active_limit, sort_order, updated_at)"
            " values (?, ?, ?, ?, ?)",
            (code, label, limit, sort_order, now),
        )
        conn.execute(
            "update listing_plans set label=?, sort_order=?"
            " where plan_code=? and label=''",
            (label, sort_order, code),
        )

    custom = conn.execute(
        "select 1 from listing_entitlement_audit"
        " where action='plan_limit_changed' and actor <> 'migration'"
        " and json_extract(detail_json, '$.plan_code') in ('free','lite') limit 1"
    ).fetchone()
    if custom is None:
        changed = conn.execute(
            "update listing_plans set active_limit=5, updated_at=?"
            " where plan_code='lite' and active_limit=20",
            (now,),
        ).rowcount
        if changed:
            conn.execute(
                "insert into listing_entitlement_audit"
                " (merchant_id,actor,action,detail_json,created_at)"
                " values ('','migration','plan_limit_changed',?,?)",
                (
                    json.dumps(
                        {"plan_code": "lite", "old_limit": 20, "new_limit": 5},
                        sort_keys=True,
                    ),
                    now,
                ),
            )
    else:
        lite_limit = conn.execute(
            "select active_limit from listing_plans where plan_code='lite'"
        ).fetchone()
        conn.execute(
            "insert into listing_entitlement_audit"
            " (merchant_id,actor,action,detail_json,created_at)"
            " values ('','migration','lite_default_preserved_custom',?,?)",
            (
                json.dumps(
                    {
                        "plan_code": "lite",
                        "limit": int(lite_limit[0]) if lite_limit is not None else None,
                    },
                    sort_keys=True,
                ),
                now,
            ),
        )

    # v40 granted some merchants a limit_override to preserve their pre-plan
    # inventory. The new lite tier is intentionally 5, so clear only overrides
    # that came from that migration and were never re-set by an operator.
    grandfather_overrides = conn.execute(
        """
        select e.merchant_id, e.limit_override
        from merchant_listing_entitlements e
        where e.plan_code='lite' and e.limit_override is not null
          and exists (select 1 from listing_entitlement_audit a
                      where a.merchant_id=e.merchant_id
                        and a.action='grandfather_existing_listings')
          and not exists (
              select 1 from listing_entitlement_audit b
              where b.merchant_id=e.merchant_id
                and b.action='merchant_entitlement_changed'
                and b.id > (select min(a2.id) from listing_entitlement_audit a2
                            where a2.merchant_id=e.merchant_id
                              and a2.action='grandfather_existing_listings')
          )
        """
    ).fetchall()
    for merchant_id, old_override in grandfather_overrides:
        conn.execute(
            "update merchant_listing_entitlements"
            " set limit_override=null, updated_at=? where merchant_id=?",
            (now, merchant_id),
        )
        conn.execute(
            "insert into listing_entitlement_audit"
            " (merchant_id,actor,action,detail_json,created_at)"
            " values (?, 'migration', 'grandfather_override_cleared', ?, ?)",
            (
                merchant_id,
                json.dumps(
                    {"plan_code": "lite", "old_override": int(old_override)},
                    sort_keys=True,
                ),
                now,
            ),
        )

    # Keep the existing ACTIVE rows, but make the reduction visible to ops.
    affected = conn.execute(
        """
        select e.merchant_id, count(cl.listing_id) as used
        from merchant_listing_entitlements e
        join commerce_listings cl
          on cl.merchant_id=e.merchant_id and cl.publication_state='ACTIVE'
        where e.plan_code='lite'
        group by e.merchant_id
        having used > 5
        """
    ).fetchall()
    for merchant_id, used in affected:
        conn.execute(
            "insert into listing_entitlement_audit"
            " (merchant_id,actor,action,detail_json,created_at)"
            " values (?, 'migration', 'lite_capacity_reduced', ?, ?)",
            (
                merchant_id,
                json.dumps(
                    {"active_used": int(used), "new_default": 5}, sort_keys=True
                ),
                now,
            ),
        )
    if affected:
        conn.execute(
            "insert into listing_entitlement_audit"
            " (merchant_id,actor,action,detail_json,created_at)"
            " values ('','migration','lite_default_lowered',?,?)",
            (
                json.dumps(
                    {
                        "old_limit": 20,
                        "new_limit": 5,
                        "affected_merchants": len(affected),
                    },
                    sort_keys=True,
                ),
                now,
            ),
        )


def migration_056_listing_permanent(conn: sqlite3.Connection) -> None:
    """Listing 上架即永久：清掉历史 STALE 与 TTL，统一写 FRESH + 永久哨兵。

    新鲜期概念取消后，是否在架只由 publication_state 决定；列与 wire 字段保留
    用于旧客户端兼容。
    """
    from kiwi_catalog.listings.domain import PERMANENT_FRESH_UNTIL

    conn.execute(
        "update commerce_listings set listing_freshness_state = 'FRESH',"
        " fresh_until = ?",
        (PERMANENT_FRESH_UNTIL,),
    )


_AGENT_ENDPOINT_INDEX_DDL: tuple[tuple[str, str], ...] = (
    (
        "agent_endpoints",
        """
create unique index if not exists idx_agent_endpoints_agent_kind_unique
        on agent_endpoints(catalog_agent_id, kind)
    """,
    ),
    (
        "agent_verifications",
        """
create index if not exists idx_agent_verifications_agent_checked
        on agent_verifications(catalog_agent_id, checked_at)
    """,
    ),
    (
        "agent_profile_snapshots",
        """
create index if not exists idx_agent_profile_snapshots_agent
        on agent_profile_snapshots(catalog_agent_id, snapshot_id)
    """,
    ),
    (
        "agent_trust_observations",
        """
create index if not exists idx_agent_trust_observations_agent
        on agent_trust_observations(catalog_agent_id, observed_at)
    """,
    ),
)


def migration_058_agent_endpoint_uniqueness(conn: sqlite3.Connection) -> None:
    """审查 P1-3：agent_endpoints 的 (catalog_agent_id, kind) 唯一约束 + 证据表索引。

    三处 upsert（sqlite_repository.upsert_profile_endpoints、
    services/agent_endpoints._upsert_a2a_endpoint、验证服务的端点写回）此前都是
    "先 select 后 insert"，而表上只有 endpoint_id 主键：HTTP handler
    （sync_cloud_endpoints）与验证服务并发时两个连接都 select 到空 → 双 insert →
    同一 agent 出现两条 agent_card/a2a 行。此后 update 分支只改首行（无 ORDER BY，
    rowid 顺序即首次插入行），重复行永不自愈——list_endpoints 返回两行，公开投影
    的 endpoint 可能是旧值。

    修法（与 v7/v11 的 fail-closed 检测不同——重复行不是运营数据冲突，而是竞态
    产物，合并是确定性的）：先合并历史重复行（按 rowid 保留首行，即历史 update
    分支一直在改的那行），再建唯一索引；upsert 改为 ON CONFLICT 原子写。

    顺带补齐三张 append-only 证据表的 (catalog_agent_id, 时间/序号) 索引：
    agent_verifications/agent_profile_snapshots/agent_trust_observations 此前只有
    自增主键，按 agent 的读取是全表扫。

    新库也经过本迁移。唯一索引必须在这里去重后创建，因为 SCHEMA 中的 DDL
    会在新库和旧库上先于迁移执行。
    """
    conn.execute(
        "delete from agent_endpoints where endpoint_id not in ("
        " select min(endpoint_id) from agent_endpoints"
        " group by catalog_agent_id, kind)"
    )
    for table, statement in _AGENT_ENDPOINT_INDEX_DDL:
        # 唯一索引是正确性约束，必须建；证据表索引只是性能补偿——部分/裁剪
        # schema（测试夹具、单迁移复现）里没有那些表时跳过，不让整条迁移链失败。
        if table == "agent_endpoints" or _table_exists(conn, table):
            conn.execute(statement)


def migration_057_commerce_receipts(conn: sqlite3.Connection) -> None:
    """买家识别与交易回执 · C1：独立回执存储。

    按（商家, 报告方角色, 已验证报告方, 事件 ID）唯一幂等；content_hash 用于
    同 ID 不同内容的冲突判定。公开页面永不投影本表。
    """
    for statement in _COMMERCE_RECEIPTS_DDL:
        conn.execute(statement)


# 与 db/models.py SCHEMA 中 commerce_receipts 段保持逐字节一致（DDL 双处收敛）。
_COMMERCE_RECEIPTS_DDL = [
    """
create table if not exists commerce_receipts (
        receipt_id integer primary key,
        protocol_version text not null,
        event_id text not null,
        event_type text not null check (event_type in (
            'merchant_agreement_issued', 'buyer_agreement_accepted',
            'merchant_entry_offered', 'buyer_handoff_generated',
            'merchant_order_created')),
        reporter_role text not null check (reporter_role in ('merchant', 'buyer', 'order_adapter')),
        merchant_id text not null,
        negotiation_id text not null default '',
        merchant_agreement_id text not null default '',
        accepted_offer_id text not null default '',
        terms_digest text not null default '',
        buyer_binding text not null default '',
        entry_type text not null default '',
        quote_ref_json text not null default '{}',
        handoff_ref text not null default '',
        order_channel text not null default '',
        order_ref text not null default '',
        order_evidence_json text not null default '{}',
        occurred_at text not null,
        received_at text not null,
        reporter_identity text not null,
        assurance text not null check (assurance in ('verified', 'self_signed', 'adapter_delegated')),
        content_hash text not null,
        payload_json text not null,
        created_at text not null,
        unique (merchant_id, reporter_role, reporter_identity, event_id)
    )
    """,
    """
create index if not exists idx_commerce_receipts_negotiation
        on commerce_receipts(merchant_id, negotiation_id, event_type)
    """,
    """
create index if not exists idx_commerce_receipts_order
        on commerce_receipts(merchant_id, order_channel, order_ref)
    """,
    """
create index if not exists idx_commerce_receipts_agreement
        on commerce_receipts(merchant_id, merchant_agreement_id)
    """,
]


def migration_059_operational_indexes(conn: sqlite3.Connection) -> None:
    """Indexes for session expiry, retention, application status and domain lookups."""
    for statement in (
        "create index if not exists idx_account_sessions_account on account_sessions(account_id)",
        "create index if not exists idx_account_sessions_expiry on account_sessions(expires_at)",
        "create index if not exists idx_catalog_write_idempotency_status_updated"
        " on agent_catalog_write_idempotency(status, updated_at)",
        "create index if not exists idx_commerce_receipts_received on commerce_receipts(received_at)",
        "create index if not exists idx_merchant_applications_status"
        " on merchant_applications(status, application_id)",
        "create trigger if not exists revoke_sessions_on_account_status_change"
        " after update of status on merchant_accounts"
        " when new.status != old.status"
        " begin delete from account_sessions where account_id = new.account_id; end",
    ):
        conn.execute(statement)


def migration_060_receipt_lookup(conn: sqlite3.Connection) -> None:
    conn.execute("update commerce_receipts set negotiation_id=trim(json_extract(quote_ref_json, '$.negotiation_id'))"
                 " where negotiation_id='' and event_type in ('merchant_entry_offered','buyer_handoff_generated')"
                 " and json_type(quote_ref_json, '$.negotiation_id')='text'")

    from kiwi_catalog.services.commerce_facts import refresh_receipt

    conn.execute("create table if not exists commerce_fact_rows (fact_key text primary key, merchant_id text not null,"
                 " kind text not null, group_key text not null, confirmed integer not null,"
                 " verified integer not null, payload text not null)")
    conn.execute("create index if not exists idx_fact_groups on commerce_fact_rows(merchant_id,kind,group_key)")
    conn.execute("create index if not exists idx_fact_pages on commerce_fact_rows(merchant_id,fact_key)")
    conn.execute("create index if not exists idx_order_agreement_ref on commerce_receipts"
                 "(merchant_id,json_extract(order_evidence_json,'$.merchant_agreement_ref'))"
                 " where event_type='merchant_order_created'")
    conn.execute("create table if not exists commerce_fact_totals(merchant_id text not null, kind text not null,"
                 " total integer not null, confirmed integer not null, verified integer not null,"
                 " primary key(merchant_id,kind))")
    conn.execute("""create trigger if not exists commerce_fact_count_insert after insert on commerce_fact_rows begin
        insert into commerce_fact_totals values(new.merchant_id,new.kind,1,new.confirmed,new.verified)
        on conflict(merchant_id,kind) do update set total=total+1, confirmed=confirmed+new.confirmed,
        verified=verified+new.verified; end""")
    conn.execute("""create trigger if not exists commerce_fact_count_delete after delete on commerce_fact_rows begin
        update commerce_fact_totals set total=total-1, confirmed=confirmed-old.confirmed, verified=verified-old.verified
        where merchant_id=old.merchant_id and kind=old.kind; end""")
    original_factory = conn.row_factory
    try:
        conn.row_factory = sqlite3.Row
        for (receipt_id,) in conn.execute("select min(receipt_id) from commerce_receipts group by merchant_id,"
                                          " case when event_type in ('merchant_agreement_issued','buyer_agreement_accepted')"
                                          " then json_array('intent',negotiation_id,merchant_agreement_id)"
                                          " when event_type='merchant_order_created' then json_array('order',order_channel,order_ref)"
                                          " else json_array('entry',receipt_id) end"):
            refresh_receipt(conn, receipt_id)
    finally:
        conn.row_factory = original_factory


def migration_061_follow_ack_tokens(conn: sqlite3.Connection) -> None:
    """不透明 follow-ack token：拉取时服务端记下待确认水位，ack 只能凭上次
    拉取签发的 token 推进（不接受客户端自述时间戳）。"""
    for column in ("pending_seen_at", "pending_ack_token"):
        if (column,) not in [
            (str(row[1]),) for row in conn.execute("pragma table_info(buyer_follows)")
        ]:
            conn.execute(
                f"alter table buyer_follows add column {column} text not null default ''"
            )


def migration_062_binding_heartbeat(conn: sqlite3.Connection) -> None:
    """独立 last-signed-heartbeat 列：运维「近期在线」信号不再挂在会被清理的
    限流表（agent_catalog_write_rate_limits）生命周期上。"""
    if ("last_signed_heartbeat_at",) not in [
        (str(row[1]),) for row in conn.execute("pragma table_info(runtime_bindings)")
    ]:
        conn.execute(
            "alter table runtime_bindings add column last_signed_heartbeat_at text not null default ''"
        )


def migration_063_buyer_entry(conn: sqlite3.Connection) -> None:
    """Keep entry attribution separate from channel and leave historical rows untagged."""
    for table in ("buyer_search_events", "access_log"):
        if not _column_exists(conn, table, "buyer_entry"):
            conn.execute(f"alter table {table} add column buyer_entry text not null default ''")


def migration_064_merchant_launch(conn: sqlite3.Connection) -> None:
    from kiwi_catalog.db.models import LAUNCH_SCHEMA

    for ddl in LAUNCH_SCHEMA:
        conn.execute(ddl)


def migration_065_opening_center(conn: sqlite3.Connection) -> None:
    from kiwi_catalog.db.models import OPENING_SCHEMA

    for ddl in OPENING_SCHEMA:
        conn.execute(ddl)


def migration_066_opening_installations(conn: sqlite3.Connection) -> None:
    from kiwi_catalog.db.models import INSTALLATION_SCHEMA

    for ddl in INSTALLATION_SCHEMA:
        conn.execute(ddl)
    conn.execute("create index if not exists opening_enrollment_match on enrollments"
                 "(runtime_origin, key_thumbprint, created_at)")


def migration_067_workbuddy_account_links(conn: sqlite3.Connection) -> None:
    from kiwi_catalog.db.models import ACCOUNT_LINK_SCHEMA

    for ddl in ACCOUNT_LINK_SCHEMA:
        conn.execute(ddl)


MIGRATIONS: tuple[Migration, ...] = (
    Migration(1, "agent_catalog", migration_001_agent_catalog),
    Migration(2, "agent_catalog_register_limits", migration_002_agent_catalog_register_limits),
    Migration(3, "agent_catalog_write_idempotency", migration_003_agent_catalog_write_idempotency),
    Migration(4, "agent_trust_observations", migration_004_agent_trust_observations),
    Migration(5, "a2a_inbound_idempotency", migration_005_a2a_inbound_idempotency),
    Migration(6, "verification_queue_tasks", migration_006_verification_queue_tasks),
    Migration(7, "merchant_single_agent", migration_007_merchant_single_agent),
    Migration(8, "three_state_domains", migration_008_three_state_domains),
    Migration(9, "shadow_tables", migration_009_shadow_tables),
    Migration(10, "commerce_listings", migration_010_commerce_listings),
    Migration(11, "search_indexes_and_domain_unique", migration_011_search_indexes_and_domain_unique),
    Migration(12, "merchant_tokens", migration_012_merchant_tokens),
    Migration(13, "usage_metrics", migration_013_usage_metrics),
    Migration(14, "accounts", migration_014_accounts),
    Migration(15, "email_verification", migration_015_email_verification),
    Migration(16, "account_profile", migration_016_account_profile),
    Migration(17, "drop_domain_unique_index", migration_017_drop_domain_unique_index),
    Migration(18, "buyer_search_events", migration_018_buyer_search_events),
    Migration(19, "listing_handoff_destination_ref", migration_019_listing_handoff_destination_ref),
    Migration(20, "merchant_shopping_token", migration_020_merchant_shopping_token),
    Migration(21, "merchant_application_agent_id", migration_021_merchant_application_agent_id),
    Migration(22, "discovery_entries", migration_022_discovery_entries),
    Migration(23, "drop_merchant_shopping_token", migration_023_drop_merchant_shopping_token),
    Migration(24, "password_reset", migration_024_password_reset),
    Migration(25, "merchant_account_wechat", migration_025_merchant_account_wechat),
    Migration(26, "buyer_search_daily", migration_026_buyer_search_daily),
    Migration(27, "buyer_keyword_daily", migration_027_buyer_keyword_daily),
    Migration(28, "access_log", migration_028_access_log),
    Migration(29, "merchant_publications", migration_029_merchant_publications),
    Migration(30, "buyer_subscriptions", migration_030_buyer_subscriptions),
    Migration(31, "connector_identity", migration_031_connector_identity),
    Migration(32, "connector_merchant_tokens", migration_032_connector_merchant_tokens),
    Migration(33, "cloud_card_store", migration_033_cloud_card_store),
    Migration(34, "control_plane_nonces", migration_034_control_plane_nonces),
    Migration(35, "runtime_management_declaration", migration_035_runtime_management_declaration),
    Migration(36, "publication_draft_isolation", migration_036_publication_draft_isolation),
    Migration(37, "admin_credentials", migration_037_admin_credentials),
    Migration(38, "runtime_binding_requests", migration_038_runtime_binding_requests),
    Migration(39, "enrollments", migration_039_enrollments),
    Migration(40, "listing_entitlements", migration_040_listing_entitlements),
    Migration(41, "free_listing_limit", migration_041_free_listing_limit),
    Migration(42, "registration_verifications", migration_042_registration_verifications),
    Migration(43, "runtime_access_configs", migration_043_runtime_access_configs),
    Migration(44, "runtime_access_consents", migration_044_runtime_access_consents),
    Migration(45, "runtime_access_revoked_reason", migration_045_runtime_access_revoked_reason),
    Migration(46, "runtime_access_faults", migration_046_runtime_access_faults),
    Migration(47, "public_inquiry_consent", migration_047_public_inquiry_consent),
    Migration(48, "runtime_keepalive_consents", migration_048_runtime_keepalive_consents),
    Migration(49, "runtime_keepalive_state", migration_049_runtime_keepalive_state),
    Migration(50, "account_registration_source", migration_050_account_registration_source),
    Migration(51, "catalog_domain_bindings", migration_051_catalog_domain_bindings),
    Migration(52, "anonymous_domain_unique", migration_052_anonymous_domain_unique),
    Migration(53, "buyer_source", migration_053_buyer_source),
    Migration(54, "trade_platform_rules", migration_054_trade_platform_rules),
    Migration(55, "listing_plan_tiers", migration_055_listing_plan_tiers),
    Migration(56, "listing_permanent", migration_056_listing_permanent),
    Migration(57, "commerce_receipts", migration_057_commerce_receipts),
    Migration(58, "agent_endpoint_uniqueness", migration_058_agent_endpoint_uniqueness),
    Migration(59, "operational_indexes", migration_059_operational_indexes),
    Migration(60, "receipt_lookup", migration_060_receipt_lookup),
    Migration(61, "follow_ack_tokens", migration_061_follow_ack_tokens),
    Migration(62, "binding_heartbeat", migration_062_binding_heartbeat),
    Migration(63, "buyer_entry", migration_063_buyer_entry),
    Migration(64, "merchant_launch", migration_064_merchant_launch),
    Migration(65, "opening_center", migration_065_opening_center),
    Migration(66, "opening_installations", migration_066_opening_installations),
    Migration(67, "workbuddy_account_links", migration_067_workbuddy_account_links),
)


def run_migrations(conn: sqlite3.Connection) -> None:
    # 审查 C-M4：迁移链包在 SAVEPOINT 里——legacy 隔离模式下 DDL 常立即自提交，
    # 中途抛错则前半段已落库且 user_version 停在最后成功条（此前靠逐条幂等自愈）。
    # SAVEPOINT 让整条链原子回滚（含 user_version 的 PRAGMA 改动）；并发双开靠
    # busy_timeout 串行化，索引迁移的 CREATE INDEX IF NOT EXISTS 幂等兜底。
    # review 3-55（返修）：BEGIN IMMEDIATE 取写锁后**保持到迁移结束**才
    # commit——原返修 BEGIN 后立即 commit，写锁即刻释放，并发双进程首开仍
    # 可同时进入迁移链（A313 独验）。写锁覆盖整个链；链内原子性仍由
    # SAVEPOINT 承担（legacy 隔离模式 DDL 自提交语义不变）。
    # review 3-55（A316 收窄）：兼容调用方已有事务——已在事务中时不能
    # BEGIN IMMEDIATE（SQLite 报错），退回 SAVEPOINT 原语义（外层事务已持锁）。
    # review 3-55（A323 校准）：**事务归属收口**——A317 raw C4 实证：调用方
    # 已有外层事务时，末尾 conn.commit() 会把外层一并提交（caller rollback
    # 失效、scratch 表/version 泄漏提交）。归属规则：
    #   - 自己无外层事务：BEGIN IMMEDIATE 取写权并**持有到链结束**，锁内重读
    #     version；结束时只 commit **自己的**事务。
    #   - 调用方已有事务：不 BEGIN、不 commit/rollback 外层——只用自己命名
    #     SAVEPOINT 包链，失败仅回滚自身范围；外层提交/回滚由 caller 决定。
    #     deferred 外层若并发下写权升级失败，SQLite 显式抛错保外层语义
    #     （不假宣所有外层先持写权）。
    in_outer_tx = bool(getattr(conn, "in_transaction", False))
    own_tx = not in_outer_tx
    if own_tx:
        conn.execute("BEGIN IMMEDIATE")
    # review 3-55（A328 余项）：version 读取与 SAVEPOINT 创建收进 try——
    # own BEGIN 之后这两步失败此前会越过 own rollback，遗留 open 事务；
    # savepoint_created 守卫区分「savepoint 未建立」（无可回滚目标）与
    # 「链中失败」（回滚自身 SAVEPOINT 范围）。outer 一律不代回滚/代提交。
    savepoint_created = False
    try:
        current_version = schema_user_version(conn)
        conn.execute("SAVEPOINT kiwi_migrations")
        savepoint_created = True
        for migration in MIGRATIONS:
            if migration.version <= current_version:
                continue
            migration.apply(conn)
            _set_schema_user_version(conn, migration.version)
        # additive 表：不提升 user_version（旧版本仍可打开同一库），但迁移
        # 路径与 fresh SCHEMA 必须收敛到同一表集合。跑在迁移 SAVEPOINT 内，
        # 失败随链回滚；已存在时是 no-op。
        from kiwi_catalog.services.buyer_access import ensure_schema

        ensure_schema(conn)
        conn.execute("RELEASE SAVEPOINT kiwi_migrations")
    except BaseException:
        # review 3-55（A326）：apply 异常只回滚自身 SAVEPOINT 范围——caller
        # outer 事务与原错误原样保留（不盲 rollback caller outer）。
        if savepoint_created:
            conn.execute("ROLLBACK TO SAVEPOINT kiwi_migrations")
            conn.execute("RELEASE SAVEPOINT kiwi_migrations")
        if own_tx:
            conn.rollback()
        raise
    if own_tx:
        # review 3-55（A326）：own 事务 COMMIT 失败（磁盘满/锁等）→ 显式
        # rollback 自身收尾，不留 open transaction；原错误上抛。
        try:
            conn.commit()
        except BaseException:
            try:
                conn.rollback()
            except BaseException:
                pass  # 收尾失败不掩盖 COMMIT 原错误
            raise
