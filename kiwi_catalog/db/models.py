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

"""kiwi-catalog standalone schema (阶段 2 独立库).

Catalog domain DDL extracted from shopping-cli db/models.py (10 tables,
foreign keys to merchants/agents dropped — 弱引用) plus minimal shadow
tables (merchants public fields for the join projection, audit_events for
catalog audit) and meta.  a2a_inbound_idempotency and
verification_queue_tasks live in migrations (v5/v6), matching the
shopping-cli v14/v15 split.

Extraction date: 2026-08-06.  Keep in sync with the shopping-cli DDL
until the repos diverge intentionally (phase 3+).

SCHEMA is the current bootstrap snapshot. Existing columns and indexes have
historical DDL here as well as in migrations. New structural changes belong
in an ordered migration, with corresponding snapshot changes where needed.
The bootstrap runs SCHEMA before migrations, so an index that needs a new
column or cleanup of historical duplicates is created only by the migration.
"""

# Additive tables. Existing installs use the same DDL inside the migration savepoint.
LAUNCH_SCHEMA = [
    """create table if not exists merchant_launches (
        merchant_id text primary key, started_at text not null,
        cohort text not null, plan text not null, capability text not null
    )""",
    """create table if not exists merchant_launch_signals (
        merchant_id text not null, binding_id text not null, event text not null,
        first_at text not null, primary key(merchant_id, binding_id, event)
    )""",
    """create table if not exists merchant_launch_products (
        merchant_id text not null, agent_id text not null, binding_id text not null,
        listing_id text not null, digest text not null, published_at text not null,
        found_at text, received_at text, duplicate_at text,
        primary key(merchant_id, listing_id, digest)
    )""",
]

OPENING_SCHEMA = [
    """create table if not exists opening_intents (
        opening_id text primary key, merchant_id text not null, account_id integer not null,
        request_id text not null, intent_json text not null, intent_digest text not null,
        created_at integer not null, canceled_at integer, unique(account_id, request_id)
    )""",
    """create unique index if not exists opening_one_per_merchant
        on opening_intents(merchant_id) where canceled_at is null""",
    """create table if not exists opening_consents (
        opening_id text primary key references opening_intents(opening_id),
        intent_digest text not null, confirmed_at integer not null, expires_at integer not null
    )""",
    """create table if not exists deployment_evidence (
        opening_id text primary key references opening_consents(opening_id),
        enrollment_id text not null unique, deployment_id text not null unique,
        evidence_digest text not null unique, approval_json text not null,
        signature text not null, consumed_at integer
    )""",
    """create table if not exists opening_audit (
        opening_id text not null references opening_intents(opening_id),
        event text not null, occurred_at integer not null, digest text not null,
        primary key(opening_id, event)
    )""",
]

INSTALLATION_SCHEMA = [
    """create table if not exists opening_installations (
        opening_id text primary key references opening_consents(opening_id),
        opening_ref text not null unique, deployment_id text not null unique, app_id text not null unique,
        runtime_origin text not null unique, key_thumbprint text not null unique,
        receipt_json text not null, signature text not null, expires_at integer not null
    )""",
    """create index if not exists opening_installations_pending on opening_installations(expires_at, opening_id)""",
]

# workbuddy_account_links: account ↔ merchant ↔ opening 归属绑定。confirmed_at
# NULL = 待预留，非空 = 已确认。无外键（弱引用，无级联删除）：绑定只能显式
# 建立/释放，绝不随其他行删除而自动解绑。不凭旧意图或昵称推断归属。
ACCOUNT_LINK_SCHEMA = [
    """create table if not exists workbuddy_account_links (
        account_scope text primary key not null,
        account_id integer not null unique,
        merchant_id text not null unique,
        opening_id text not null unique,
        confirmed_at integer,
        app_id text unique,
        created_at integer not null
    )""",
]

SCHEMA = [
    *OPENING_SCHEMA,
    *INSTALLATION_SCHEMA,
    *ACCOUNT_LINK_SCHEMA,
    *LAUNCH_SCHEMA,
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
        verification_level text not null default 'discovered'
            check(verification_level in (
                'discovered','profile_valid','domain_verified','agent_verified',
                'commerce_verified'
            )),
        freshness_state text not null default 'fresh'
            check(freshness_state in ('fresh','stale','unreachable')),
        administrative_state text not null default 'active'
            check(administrative_state in ('active','suspended','rejected')),
        handoff_destination_types text not null default '[]',
        last_refresh_attempt_at text not null default '',
        last_refresh_result text not null default '',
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
        primary key (catalog_agent_id, namespace, capability_id)
    )
    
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
        primary key (catalog_agent_id, skill_id)
    )
    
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
        validation_status text not null default 'pending'
    )
    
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
    """
create table if not exists agent_catalog_register_limits (
        canonical_domain text not null,
        window_start text not null,
        request_count integer not null default 0,
        updated_at text not null,
        primary key (canonical_domain, window_start)
    )
    
    """,
    """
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
    
    """,
    """
create table if not exists agent_catalog_write_rate_limits (
        actor_key text not null,
        window_start text not null,
        request_count integer not null default 0,
        updated_at text not null,
        primary key (actor_key, window_start)
    )
    
    """,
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
    
    """,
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
    """,
    # v12 — merchant token 分发（docs/kiwi-catalog-token-portal-design-v0.1 §3）。
    # merchant_tokens：每 merchant 至多一条 active 行；token_hash = SHA-256(明文)，
    # token_encrypted = Fernet 加密明文（v14 起，登录后"我的"可查）；明文不进
    # 日志。merchant_applications：申请工单，approve 时平台签发 mkt_<rand>
    # merchant_id 并原子写入三张表；account_id（v14）归属注册账号。
    #（v20 的 shopping_token_encrypted 列随代理/绑定面移除成为死列，v23 已删除。）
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
        -- v21 — 申请必填 agent_id（商家指定自己的 agent 标识）
        agent_id text not null default '',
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
    # v13 — 运营埋点（dashboard 数据源）。metric × day 每日计数，原子
    # INSERT ON CONFLICT +1；day 为 UTC 日期（YYYY-MM-DD）。
    """
create table if not exists usage_metrics (
        metric text not null,
        day text not null,
        count integer not null default 0,
        updated_at text not null,
        primary key (metric, day)
    )
    """,
    # v14 — 账号体系（docs/accounts.md）。merchant_accounts：注册即建账号并
    # 分配平台 merchant_id（存量空值行会话解析时懒回填）；account_sessions：登录会话（随机
    # session token 落库 SHA-256 + 过期）；merchant_tokens.token_encrypted：
    # Fernet 加密的明文 token（登录后"我的"可查——解决签发即丢失）；
    # merchant_applications.account_id：注册自动建工单的归属账号。
    # v15 — 邮箱验证：email_verified（0/1）、verification_code_hash（6 位
    # 验证码 SHA-256）、verification_expires_at（15 分钟过期）。
    # v16 — 账户基本信息：merchant_name（商家名称）、phone（电话，选填）；
    # merchant_applications.phone（申请工单电话，选填）。
    # v24 — 忘记密码重置：reset_code_hash（6 位重置码 SHA-256）、
    # reset_expires_at（15 分钟过期），与邮箱验证码同机制。
    """
create table if not exists merchant_accounts (
        account_id integer primary key autoincrement,
        email text not null unique,
        password_hash text not null,
        email_verified integer not null default 0,
        verification_code_hash text not null default '',
        verification_expires_at text not null default '',
        reset_code_hash text not null default '',
        reset_expires_at text not null default '',
        merchant_name text not null default '',
        phone text not null default '',
        wechat text not null default '',
        merchant_id text not null default '',
        application_id integer not null default 0,
        status text not null default 'active'
            check(status in ('active','suspended')),
        created_at text not null,
        updated_at text not null
    )
    """,
    # v42 — 注册改为邮箱先行：先证明邮箱归属，再创建账号。账号还不存在时
    # 验证码没有 merchant_accounts 行可依附（v15 的 verification_code_hash
    # 寄生在账号行上），因此单独建表。一行一邮箱（email 主键、小写归一化）：
    # code_hash 为 6 位码的 SHA-256 / code_expires_at 为 +15 分钟；验码通过后
    # 码即作废，改发一次性 ticket_hash（secrets.token_urlsafe(32)，同样 15
    # 分钟）——register 必须凭 ticket 建号。之所以不记"该邮箱已验证"的时间戳：
    # 那是一个没有凭据的能力，任何知道该邮箱的人都能在窗口内抢先建号设密码
    # （账号接管）；ticket 只有真正读到过验证码的人持有。建号即删除该行。
    # 过期行由 register/code 顺手惰性清理——形状参照 connector_identity_requests。
    """
create table if not exists registration_verifications (
        email text primary key,
        code_hash text not null default '',
        code_expires_at text not null default '',
        ticket_hash text not null default '',
        ticket_expires_at text not null default '',
        created_at text not null,
        updated_at text not null
    )
    """,
    """
create index if not exists idx_registration_verifications_expiry
        on registration_verifications(code_expires_at)
    """,
    """
create table if not exists account_sessions (
        session_token_hash text primary key,
        account_id integer not null,
        expires_at text not null,
        created_at text not null
    )
    """,
    """
create table if not exists audit_events (
        id integer primary key autoincrement,
        conversation_id text not null default '',
        actor text not null,
        event text not null,
        details_json text not null default '{}',
        created_at text not null
    )
    """,
    """
create table if not exists meta (
        key text primary key,
        value text not null default ''
    )
    """,
    # v10 — commerce listings（产品文档 kiwi-catalog v0.4 §4/§5/§14；升级计划 §3）
    # listing_freshness_state 对应升级计划的 freshness_state 列，wire 层与
    # agent 域 freshness_state 拼写区分（评审 P2-7；M1 listing-record.schema.json）。
    # 幂等 upsert key：ProductListing→source_product_ref（必填）、
    # CapabilityListing→publisher_listing_key（publisher 稳定 external key；
    # 缺省按 id 幂等=每次 publish 新建行）。两个 partial unique index 兜底
    # 行级唯一（NULL 行不参与，弱引用无 FK 约定）。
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
        -- v19 — 每商品成交入口（KTH destination_ref）：商家声明并维护的实际
        -- 交易入口（URL 类为 https URL；联系/会话类为 opaque ref）。
        handoff_destination_ref text not null default '',
        listing_digest text not null,
        publication_state text not null default 'ACTIVE'
            check(publication_state in ('ACTIVE','WITHDRAWN','SUSPENDED')),
        governance_hold integer not null default 0,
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
create index if not exists idx_commerce_listings_fresh_until
        on commerce_listings(fresh_until) where listing_freshness_state = 'FRESH'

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
    # v18 — 买家搜索事件（运营数据源）。每次 buyer 搜索记一条：search_type
    # agent/listing、query、filters、result_count、result_summary（前 N 条摘要）、
    # created_at。有界保留由 services/buyer_search_events.py 裁剪。
    """
create table if not exists buyer_search_events (
        event_id integer primary key autoincrement,
        search_type text not null,
        buyer_source text not null default '',
        buyer_entry text not null default '',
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
    # v22 — 发现条目（catalog-local discovery entry）：商家上传商品名称
    #（仅名称），买家 agent 匿名检索后按 agent 引用跳转。无配额逻辑。
    # DDL 与迁移链 migration_022 逐字一致（test_shadow_tables 守护）。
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
    # v26 — 每日去重买家统计（运营 dashboard 数据源）：day × metric ×
    # buyer_hash（日作用域 HMAC 截断，pseudonymous，不存原始身份——隐私设计
    # 见 services/buyer_stats.py）；count 为该买家当日该指标的搜索事件数。
    # DDL 与迁移链 migration_026 逐字一致（test_shadow_tables 守护）。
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
    # v27 — 每日买家搜索关键词统计（运营 dashboard 数据源）：day ×
    # search_type（agent/listing，与 buyer_search_events 词表一致）× keyword
    #（归一化 query）；searches 搜索次数、zero_results 未命中次数（供需缺口
    # 信号）。日聚合、无界——区别于 buyer_search_events 的有界原始事件流。
    # DDL 与迁移链 migration_027 逐字一致（test_shadow_tables 守护）。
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
    # v28 — 个体访问日志（运营质量 + 安全审计数据源）。运营原则修订
    #（2026-08-22）：从「只记次数不记个体日志」改为「记录个体访问日志用于
    # 运营质量与安全审计」——最小必要仍适用：绝不记录凭据本体、身份一律派生
    #（actor_key = SHA-256 截断 12 hex）、IP 只存截断前缀（IPv4 /24、IPv6
    # 前 4 段）、日志有保留期（env KIWI_CATALOG_ACCESS_LOG_RETENTION_DAYS
    # 默认 90 天，写路径每 N 条概率触发清理）。字段提取在
    # services/access_log.py；DDL 与迁移链 migration_028 逐字一致
    #（test_shadow_tables 守护）。
    """
create table if not exists access_log (
        id integer primary key autoincrement,
        occurred_at text not null,
        method text not null,
        path text not null,
        surface text not null,
        buyer_source text not null default '',
        buyer_entry text not null default '',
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
    # v29 — 商家公开资料（M0 工作包 A，kiwi 仓
    # docs/merchant-buddy/v0-m0-catalog-to-expert-development-brief.md）。
    # 已验证商家账号会话（非 owner token）发布的公开声明快照：
    # source_kind 恒为 merchant_declared，public-only 白名单字段——注册账户的
    # 电话/邮箱/凭据绝不进入本表（写入侧私密字段扫描 + 公开投影白名单双保险）。
    # 不产生 Agent Card / A2A 端点 / 实时报价标记（inquiry_available=false）。
    # published 行按 (merchant_id, lower(title)) 唯一；draft 可与 published 并存，
    # 避免未确认内容覆盖公开快照（弱引用无 FK 约定）。
    # v30 — view_count（非商家本人的公开详情浏览计数，商家匿名汇总数据源）。
    # DDL 与迁移链 migration_029/030 逐字一致（test_shadow_tables 守护）。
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
        view_count integer not null default 0,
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
    create unique index if not exists idx_merchant_publications_merchant_title_published_unique
        on merchant_publications(merchant_id, lower(title))
        where status = 'published'
    """,
    # v30 — 商家公开事件流 + 买家关注（M4 拉取式订阅，kiwi 仓
    # docs/merchant-buddy/v0-ai-cs-and-pull-subscriptions-design.md §4）。
    # merchant_public_events：发布/更新/撤回公开资料时服务端生成的 public-only
    # 发布动态（version 按 merchant_id 单调递增，唯一索引兜底；created_at 按
    # merchant_id 严格递增——买家 last_seen_at 水位不丢不重的前提）；payload
    # 复用 M0 公开投影白名单，RFQ/内部任务状态一律不进入本流。buyer_follows：
    # 买家显式关注（buyer_subject 为不透明字符串——当前取 account:{account_id}，
    # 未来可换 WorkBuddy open_id；搜索/浏览/询价不产生订阅行）。
    # DDL 与迁移链 migration_030 逐字一致（test_shadow_tables 守护）。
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
        pending_seen_at text not null default '',
        pending_ack_token text not null default '',
        created_at text not null,
        updated_at text not null,
        primary key (buyer_subject, merchant_id)
    )
    """,
    """
create index if not exists idx_buyer_follows_merchant_status
        on buyer_follows(merchant_id, status)
    """,
    # v31 — 商家连接器（「Kiwi 商家运营」）的一次性身份授权（kiwi 仓
    # docs/merchant-buddy/generic-merchant-connector-release-plan.md §3.1）。
    # 商家连接器入口在服务端创建
    # 授权请求（connector token 鉴权 + return_url 白名单），商家在门户登录/注册
    # 并显式确认后签发一次性 code，入口以 connector token 兑换
    # {merchant_id, merchant_name}——目录密码永不交给入口，merchant_id 只能来自
    # 本表（由服务端会话确认并落库），不接受客户端自述值。单次消费由 status
    # 终态 consumed 表达；过期按 expires_at 判定（惰性清理，不落 expired 状态）。
    # DDL 与迁移链 migration_031 逐字一致（test_shadow_tables 守护）。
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
    # v32 — 商家连接器凭据（入口代表商家调目录 API 的作用域令牌）。商家在门户
    # 确认连接后由 exchange 一次性签发（明文只返回一次，库中只存 sha256），
    # 绑定 account_id + merchant_id + scope，可撤销、有过期。merchant_id 仍只
    # 来自服务端确认结果——凭据只能证明「已确认过的那个商家」，不能被客户端
    # 自述值改写。DDL 与迁移链 migration_032 逐字一致（test_shadow_tables 守护）。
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
    # v33 — 云端名片托管与绑定（M3；设计 §11.2）。DDL 与迁移链
    # migration_033 逐字一致（test_shadow_tables 守护）：不可变名片版本、
    # 发布状态（ACTIVE/PAUSED/WITHDRAWN）、Runtime 绑定（含公钥 JWK 与指纹）。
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
        last_signed_heartbeat_at text not null default '',
        created_at text not null,
        updated_at text not null,
        management_base_path text not null default '',
        management_api_major integer not null default 0,
        mcp_path text not null default ''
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
    # v37 — 运营 admin token 轮换（2026-09-26）。DDL 与 migration_037 逐字一致
    # （test_shadow_tables 守护）：单例行存 **摘要**，明文永不落库。
    # 存在行 = 已轮换：env 的 KIWI_CATALOG_ADMIN_TOKEN 只作**首次引导**，此后
    # 服务器配置里的旧值不再被接受（这正是轮换的意义）。恢复路径 = 删除该行
    # （服务器上 CLI/psql 均不可得，用 sqlite3 + 重启，见 docs/accounts.md）。
    """
create table if not exists admin_credentials (
        credential_id integer primary key check(credential_id = 1),
        token_digest text not null,
        rotated_at text not null,
        rotated_by text not null default '',
        rotation_count integer not null default 1
    )
    """,
    # v38 — 首次绑定两步闭环（D1，设计 §4.3③）：待确认接入请求。DDL 与迁移链
    # migration_038 逐字一致（test_shadow_tables 守护）。附加式新表，不动
    # runtime_bindings 的 CHECK；未决请求带 TTL 与每 agent 未决上限，终态
    # （confirmed/rejected/expired）留痕。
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
        decided_note text not null default '',
        access_config_version integer not null default 0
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
    # v40 — 商品名额与凭据解耦；迁移对存量账号回填免费方案。
    """
create table if not exists listing_plans (
        plan_code text primary key, label text not null default '',
        active_limit integer not null check(active_limit >= 0),
        sort_order integer not null default 0, updated_at text not null
    )
    """,
    """
create table if not exists merchant_listing_entitlements (
        merchant_id text primary key, plan_code text not null,
        status text not null check(status in ('active','suspended')),
        limit_override integer check(limit_override >= 0),
        updated_at text not null
    )
    """,
    """
create table if not exists listing_entitlement_audit (
        id integer primary key autoincrement, merchant_id text not null,
        actor text not null, action text not null, detail_json text not null,
        created_at text not null
    )
    """,
    # v43 — WorkBuddy 访问配置。分享码只存独立密钥的 Fernet 密文；公开投影
    # 只读取 active 行，部分唯一索引保证每个 Agent 至多一个 active 版本。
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
        revoked_reason text not null default '',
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
    # v46 — 买家报告的门禁失败（C-06）。只存商家/买家/时间/码，不存分享码。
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
    # v44 — 商家对"目录代管分享码"的显式授权（撤回后 revoked_at 非空即失效）。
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
    """
create table if not exists runtime_keepalive_consents (
        catalog_agent_id text primary key,
        merchant_id text not null,
        scope text not null check(scope = 'directory_keepalive'),
        terms_version text not null,
        granted_at text not null,
        revoked_at text not null default '',
        last_attempt_at text not null default ''
    ) without rowid
    """,
    """
create table if not exists runtime_keepalive_state (
        singleton integer primary key check(singleton = 1),
        last_tick_at text not null default ''
    ) without rowid
    """,
    # v51 — domain-control 一次性挑战绑定（审查 P1-12）。well-known 200 只证明
    # 域名可达，不证明该 catalog_agent 行属于域名控制者；验证时必须回指本行
    # 的 challenge。state 语义见 services/domain_bindings.py。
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
    """,
    """
create index if not exists idx_catalog_domain_bindings_domain
        on catalog_domain_bindings(canonical_domain, state)
    """,
    # additive（不提升 schema 版本）— 商家接入方式 → 买家路由的公开非凭据
    # 投影。只存模式与版本；不存分享码/链接/密文。旧版本 Catalog 可继续打开
    # 同一库，新版本在存量库上由 buyer_access.ensure_schema 幂等补建。
    """
create table if not exists buyer_access_routes (
        catalog_agent_id text primary key,
        mode text not null check(mode in ('auto','share_code','no_share_code')),
        revision integer not null check(revision >= 1),
        binding_id text not null,
        merchant_id text not null default '',
        created_at text not null,
        updated_at text not null
    ) without rowid
    """,
    """
create index if not exists idx_buyer_access_routes_binding
        on buyer_access_routes(binding_id)
    """,
    # 买家识别与交易回执 · C1：独立回执入口。业务事实的产生方主动报告；
    # 按（已验证报告方, 事件 ID）幂等，同 ID 不同内容记冲突。
    # 公开页面不投影本表——逐笔回执只对参与方与运营可见。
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


INDEXES: list[str] = []  # catalog 搜索是 WHERE 过滤，无 marketplace 索引依赖
