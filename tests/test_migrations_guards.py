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

"""迁移升级守卫回归测试（审查 P2）。

- v7 唯一索引：历史重复 merchant 绑定 → fail-closed 明确错误（而非静默卡死启动）；
- v8 回填：只回填仍持默认值的行——中间版本已写入的真实三域值不得被覆盖；
- v11 canonical_domain 唯一索引：数据层兜底存在，重复写入抛 IntegrityError；
- v23 死列删除：shopping_token_encrypted 从旧库移除，既有行其他列不丢。
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

import kiwi_catalog.db.migrations as migrations_mod
from kiwi_catalog.db.migrations import (
    MIGRATIONS,
    Migration,
    _set_schema_user_version,
    migration_007_merchant_single_agent,
    migration_008_three_state_domains,
    migration_011_search_indexes_and_domain_unique,
    migration_023_drop_merchant_shopping_token,
    run_migrations,
    schema_user_version,
)
from kiwi_catalog.db.session import open_connection

_TS = "2026-01-01T00:00:00+00:00"


class SchemaCompletenessTest(unittest.TestCase):
    def test_v57_missing_receipts_is_rejected_without_recreating_table(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            db = Path(root) / "catalog.sqlite"
            with closing(open_connection(db)) as conn, conn:
                conn.execute("drop table commerce_receipts")
                _set_schema_user_version(conn, 57)
            with self.assertRaisesRegex(RuntimeError, "v57.*table commerce_receipts"):
                open_connection(db)
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(schema_user_version(conn), 57)
                self.assertIsNone(conn.execute(
                    "select 1 from sqlite_schema where name='commerce_receipts'"
                ).fetchone())

    def test_current_schema_checks_previously_unchecked_table_columns_and_constraints(self) -> None:
        cases = (
            ("drop table merchant_tokens", r"table merchant_tokens"),
            ("alter table merchant_tokens rename column token_hash to omitted_hash", r"column merchant_tokens\.token_hash"),
            ("drop index idx_agent_endpoints_agent_kind_unique", r"index idx_agent_endpoints_agent_kind_unique"),
            ("drop trigger revoke_sessions_on_account_status_change", r"trigger revoke_sessions_on_account_status_change"),
        )
        for statement, expected in cases:
            with self.subTest(object=expected), tempfile.TemporaryDirectory() as root:
                db = Path(root) / "catalog.sqlite"
                with closing(open_connection(db)) as conn, conn:
                    conn.execute(statement)
                for migrate in (True, False):
                    with self.assertRaisesRegex(RuntimeError, expected):
                        open_connection(db, migrate=migrate)

    def test_v62_search_attribution_migration_leaves_existing_rows_untagged(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            db = Path(root) / "catalog.sqlite"
            with closing(open_connection(db)) as conn, conn:
                conn.execute("alter table buyer_search_events drop column buyer_entry")
                conn.execute("alter table access_log drop column buyer_entry")
                _set_schema_user_version(conn, 62)
                conn.execute(
                    "insert into buyer_search_events(search_type, buyer_source, query, created_at)"
                    " values ('agent', 'workbuddy', 'legacy tea', ?)", (_TS,)
                )
                conn.execute(
                    "insert into access_log(occurred_at, method, path, surface, buyer_source,"
                    " actor_kind, actor_key, ip_prefix, user_agent, query_summary, target_id)"
                    " values (?, 'GET', '/v1/agents/search', 'buyer_search', 'workbuddy',"
                    " 'buyer', '', '', '', ?, '')", (_TS, '{"q": "legacy tea"}')
                )
            with closing(open_connection(db)) as conn:
                self.assertEqual(schema_user_version(conn), migrations_mod.CURRENT_SCHEMA_VERSION)
                self.assertEqual(tuple(conn.execute(
                    "select buyer_source, buyer_entry, query from buyer_search_events"
                ).fetchone()), ("workbuddy", "", "legacy tea"))
                self.assertEqual(tuple(conn.execute(
                    "select buyer_source, buyer_entry, query_summary from access_log"
                ).fetchone()), ("workbuddy", "", '{"q": "legacy tea"}'))

    def test_valid_old_schema_upgrades_without_requiring_future_columns(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            db = Path(root) / "catalog.sqlite"
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.row_factory = sqlite3.Row
                for migration in MIGRATIONS:
                    if migration.version > 53:
                        break
                    migration.apply(conn)
                _set_schema_user_version(conn, 53)
            with closing(open_connection(db)) as conn:
                self.assertEqual(schema_user_version(conn), migrations_mod.CURRENT_SCHEMA_VERSION)
                self.assertIsNotNone(conn.execute("select 1 from commerce_receipts limit 1").description)


def _legacy_db() -> tuple[Path, sqlite3.Connection]:
    """只跑迁移链的旧库（不经 open_connection 的 fresh SCHEMA）。"""
    tmp = tempfile.mkdtemp()
    db = Path(tmp) / "legacy.sqlite"
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    for migration in MIGRATIONS:
        migration.apply(conn)
    _set_schema_user_version(conn, len(MIGRATIONS))
    conn.commit()
    return db, conn


def _insert_agent(
    conn: sqlite3.Connection, agent_id: str, domain: str, merchant_id: str = ""
) -> None:
    conn.execute(
        "insert into catalog_agents("
        " catalog_agent_id, canonical_domain, merchant_id, display_name,"
        " source_type, hosting_mode, lifecycle_status, verification_status,"
        " verification_level, freshness_state, administrative_state,"
        " handoff_destination_types, first_seen_at, last_seen_at,"
        " created_at, updated_at)"
        " values (?, ?, ?, ?, 'self_registered', 'direct', 'active',"
        " 'discovered', 'discovered', 'fresh', 'active',"
        " '[]', ?, ?, ?, ?)",
        (agent_id, domain, merchant_id, agent_id, _TS, _TS, _TS, _TS),
    )


class Migration007DuplicateGuardTest(unittest.TestCase):
    def test_duplicate_merchant_bindings_fail_closed_with_listing(self) -> None:
        """审查 P2：v7 建唯一索引前检测重复——给出数据清单而非裸 IntegrityError。"""
        _, conn = _legacy_db()
        try:
            conn.execute("drop index if exists idx_catalog_agents_merchant_unique")
            _insert_agent(conn, "cagt_a", "a.example", "mrc_1")
            _insert_agent(conn, "cagt_b", "b.example", "mrc_1")
            conn.commit()
            with self.assertRaises(RuntimeError) as ctx:
                migration_007_merchant_single_agent(conn)
            message = str(ctx.exception)
            self.assertIn("mrc_1", message)
            self.assertIn("cagt_a", message)
            self.assertIn("cagt_b", message)
        finally:
            conn.close()


class Migration008BackfillGuardTest(unittest.TestCase):
    def test_real_values_not_overwritten_by_backfill(self) -> None:
        """审查 P2：列已存在 + 已写入真实值（中间版本场景）→ 回填不得覆盖。"""
        _, conn = _legacy_db()
        try:
            _insert_agent(conn, "cagt_x", "x.example")
            # 模拟中间版本写入：真实三域值 + legacy 折叠列被置为 suspended
            conn.execute(
                "update catalog_agents set verification_level = 'profile_valid',"
                " freshness_state = 'fresh', administrative_state = 'active',"
                " verification_status = 'suspended' where catalog_agent_id = 'cagt_x'"
            )
            conn.commit()
            migration_008_three_state_domains(conn)
            conn.commit()
            row = conn.execute(
                "select verification_level, administrative_state from catalog_agents"
                " where catalog_agent_id = 'cagt_x'"
            ).fetchone()
            # legacy status='suspended' 推导 admin='suspended'——但真实值
            # 'active' 必须保留（列非默认值 → 回填守卫跳过）
            self.assertEqual(row[0], "profile_valid")
            self.assertEqual(row[1], "active")
        finally:
            conn.close()

    def test_default_rows_still_backfilled(self) -> None:
        """仍持默认值的行（列刚被本次 ALTER 添加的场景）正常回填。"""
        _, conn = _legacy_db()
        try:
            _insert_agent(conn, "cagt_x", "x.example")
            conn.execute(
                "update catalog_agents set verification_status = 'rejected'"
                " where catalog_agent_id = 'cagt_x'"
            )
            conn.commit()
            migration_008_three_state_domains(conn)
            conn.commit()
            row = conn.execute(
                "select administrative_state from catalog_agents"
                " where catalog_agent_id = 'cagt_x'"
            ).fetchone()
            self.assertEqual(row[0], "rejected")
        finally:
            conn.close()


class Migration011DomainUniqueTest(unittest.TestCase):
    def test_duplicate_domain_insert_raises_integrity_error(self) -> None:
        """审查 P2：canonical_domain 部分唯一索引兜底并发注册重复行。"""
        _, conn = _legacy_db()
        try:
            migration_011_search_indexes_and_domain_unique(conn)
            _insert_agent(conn, "cagt_a", "dup.example")
            conn.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                _insert_agent(conn, "cagt_b", "dup.example")
        finally:
            conn.close()


class MigrationAtomicityTest(unittest.TestCase):
    def test_opening_upgrade_from_v64_can_abort_and_resume_without_replacing_the_store(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            db = Path(root) / "store.sqlite"
            schema = "select type, name, sql from sqlite_schema order by type, name"
            merchant = "select * from catalog_agents where catalog_agent_id='cagt_original'"
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.row_factory = sqlite3.Row
                with mock.patch.object(migrations_mod, "MIGRATIONS", [m for m in MIGRATIONS if m.version <= 64]):
                    run_migrations(conn)
                _insert_agent(conn, "cagt_original", "original.example")
                self.assertEqual(schema_user_version(conn), 64)
                before = [tuple(row) for row in conn.execute(schema)]
                original = tuple(conn.execute(merchant).fetchone())

            # Interrupt after both opening tables and indexes exist, before v66 is committed.
            def interrupt(conn: sqlite3.Connection) -> None:
                self.assertEqual(schema_user_version(conn), 65)
                migrations_mod.migration_066_opening_installations(conn)
                raise RuntimeError("interrupted opening upgrade")

            interrupted = [Migration(66, m.name, interrupt) if m.version == 66 else m for m in MIGRATIONS]
            with mock.patch.object(migrations_mod, "MIGRATIONS", interrupted):
                with self.assertRaisesRegex(RuntimeError, "interrupted opening upgrade"):
                    open_connection(db)
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(schema_user_version(conn), 64)
                self.assertEqual(conn.execute(schema).fetchall(), before)
                self.assertEqual(conn.execute(merchant).fetchone(), original)
            for migrate in (True, False):
                with closing(open_connection(db, migrate=migrate)) as conn:
                    self.assertEqual(schema_user_version(conn), migrations_mod.CURRENT_SCHEMA_VERSION)
                    self.assertEqual(tuple(conn.execute(merchant).fetchone()), original)
                    self.assertEqual(conn.execute("select count(*) from opening_intents").fetchone()[0], 0)
                    self.assertEqual(conn.execute("select count(*) from opening_installations").fetchone()[0], 0)
                    self.assertEqual(conn.execute("pragma foreign_key_check").fetchall(), [])

    def test_failed_migration_rolls_back_user_version_and_ddl(self) -> None:
        """审查 C-M4：迁移链 SAVEPOINT 原子——中途失败回滚 DDL 与 user_version。"""
        tmp = tempfile.mkdtemp()
        db = Path(tmp) / "atomic.sqlite"
        conn = sqlite3.connect(db)
        try:
            def failing(c: sqlite3.Connection) -> None:
                c.execute("create table tmp_c4_marker (x integer)")
                _set_schema_user_version(c, 1)  # 模拟 apply 后的 user_version 推进
                raise RuntimeError("boom mid-migration")

            fake = [Migration(version=1, name="c4_fake", apply=failing)]
            with mock.patch.object(migrations_mod, "MIGRATIONS", fake):
                with self.assertRaises(RuntimeError):
                    run_migrations(conn)
            # DDL 回滚：失败迁移建的表不存在
            row = conn.execute(
                "select name from sqlite_master where type='table' and name='tmp_c4_marker'"
            ).fetchone()
            self.assertIsNone(row)
            # user_version 回滚到 0（此前中途失败会停在最后成功条）
            self.assertEqual(schema_user_version(conn), 0)
        finally:
            conn.close()


class Migration023DropShoppingTokenTest(unittest.TestCase):
    """审查 P3-05：v23 删除 merchant_tokens.shopping_token_encrypted 死列。"""

    def _db_at_v22(self) -> sqlite3.Connection:
        """只跑到 v22 的旧库（仍含 shopping_token_encrypted 列）。"""
        tmp = tempfile.mkdtemp()
        conn = sqlite3.connect(Path(tmp) / "legacy.sqlite")
        conn.row_factory = sqlite3.Row
        for migration in MIGRATIONS:
            if migration.version > 22:
                break
            migration.apply(conn)
        _set_schema_user_version(conn, 22)
        conn.commit()
        return conn

    def test_column_dropped_and_other_columns_preserved(self) -> None:
        conn = self._db_at_v22()
        try:
            conn.execute(
                "insert into merchant_tokens("
                " merchant_id, token_hash, token_encrypted, shopping_token_encrypted,"
                " status, issued_at, rotated_at, revoked_at)"
                " values ('mkt_a', 'hash-a', 'enc-a', 'shop-enc-a', 'active', ?, 'r1', '')",
                (_TS,),
            )
            conn.commit()
            migration_023_drop_merchant_shopping_token(conn)
            conn.commit()
            columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(merchant_tokens)").fetchall()
            }
            self.assertNotIn("shopping_token_encrypted", columns)
            # 数据保留：既有行的其他列不丢
            row = conn.execute(
                "select * from merchant_tokens where merchant_id = 'mkt_a'"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["token_hash"], "hash-a")
            self.assertEqual(row["token_encrypted"], "enc-a")
            self.assertEqual(row["status"], "active")
            self.assertEqual(row["issued_at"], _TS)
            self.assertEqual(row["rotated_at"], "r1")
            # 幂等：列已不存在再跑不报错
            migration_023_drop_merchant_shopping_token(conn)
        finally:
            conn.close()


class Migration029MerchantPublicationsTest(unittest.TestCase):
    """v29 商家公开资料表：迁移链建表 + 幂等 + 部分唯一索引兜底。"""

    def test_table_created_with_indexes_and_idempotent(self) -> None:
        _, conn = _legacy_db()
        try:
            from kiwi_catalog.db.migrations import migration_029_merchant_publications

            migration_029_merchant_publications(conn)
            conn.commit()
            columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(merchant_publications)").fetchall()
            }
            for expected in (
                "publication_id",
                "merchant_id",
                "status",
                "source_kind",
                "merchant_display_name",
                "title",
                "faq_json",
                "published_at",
                "expires_at",
                "version",
                "created_at",
                "updated_at",
            ):
                self.assertIn(expected, columns)
            # 部分唯一索引兜底：同一商家同名商品（非撤回行）第二次写入冲突
            conn.execute(
                "insert into merchant_publications("
                " publication_id, merchant_id, status, merchant_display_name, title,"
                " created_at, updated_at)"
                " values ('mpub_a', 'mkt_1', 'published', 'Acme', 'Tea', ?, ?)",
                (_TS, _TS),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "insert into merchant_publications("
                    " publication_id, merchant_id, status, merchant_display_name, title,"
                    " created_at, updated_at)"
                    " values ('mpub_b', 'mkt_1', 'draft', 'Acme', 'tea', ?, ?)",
                    (_TS, _TS),
                )
            conn.rollback()
            # 撤回行不参与唯一约束：同名可再次发布
            conn.execute(
                "insert into merchant_publications("
                " publication_id, merchant_id, status, merchant_display_name, title,"
                " created_at, updated_at)"
                " values ('mpub_c', 'mkt_1', 'withdrawn', 'Acme', 'Tea', ?, ?)",
                (_TS, _TS),
            )
            conn.commit()
            # 幂等：再跑一次不报错（create table/index if not exists）
            migration_029_merchant_publications(conn)
        finally:
            conn.close()


class Migration030BuyerSubscriptionsTest(unittest.TestCase):
    """v30 买家订阅：两新表 + view_count 幂等 ALTER + 版本唯一索引兜底。"""

    def test_tables_created_and_idempotent(self) -> None:
        _, conn = _legacy_db()
        try:
            from kiwi_catalog.db.migrations import migration_030_buyer_subscriptions

            # _legacy_db 已跑全链（含 v30）——此处验证表/列/索引就位
            for table in ("merchant_public_events", "buyer_follows"):
                row = conn.execute(
                    "select name from sqlite_master where type='table' and name = ?",
                    (table,),
                ).fetchone()
                self.assertIsNotNone(row, table)
            columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(merchant_public_events)").fetchall()
            }
            for expected in (
                "event_id",
                "merchant_id",
                "publication_id",
                "event_type",
                "version",
                "payload_json",
                "created_at",
            ):
                self.assertIn(expected, columns)
            follow_columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(buyer_follows)").fetchall()
            }
            for expected in (
                "buyer_subject",
                "merchant_id",
                "category",
                "status",
                "consent_version",
                "last_seen_at",
                "created_at",
            ):
                self.assertIn(expected, follow_columns)
            # 旧库 ALTER 路径：merchant_publications 有 view_count
            publication_columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(merchant_publications)").fetchall()
            }
            self.assertIn("view_count", publication_columns)
            # (merchant_id, version) 唯一索引兜底：同商家同版本第二次写入冲突
            conn.execute(
                "insert into merchant_public_events("
                " event_id, merchant_id, publication_id, event_type, version,"
                " payload_json, created_at)"
                " values ('mev_a', 'mkt_1', 'mpub_a', 'product_added', 1, '{}', ?)",
                (_TS,),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "insert into merchant_public_events("
                    " event_id, merchant_id, publication_id, event_type, version,"
                    " payload_json, created_at)"
                    " values ('mev_b', 'mkt_1', 'mpub_a', 'product_updated', 1, '{}', ?)",
                    (_TS,),
                )
            conn.rollback()
            # 不同商家同版本不冲突
            conn.execute(
                "insert into merchant_public_events("
                " event_id, merchant_id, publication_id, event_type, version,"
                " payload_json, created_at)"
                " values ('mev_a', 'mkt_1', 'mpub_a', 'product_added', 1, '{}', ?)",
                (_TS,),
            )
            conn.execute(
                "insert into merchant_public_events("
                " event_id, merchant_id, publication_id, event_type, version,"
                " payload_json, created_at)"
                " values ('mev_c', 'mkt_2', 'mpub_b', 'product_added', 1, '{}', ?)",
                (_TS,),
            )
            # event_type 词表 fail-closed
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "insert into merchant_public_events("
                    " event_id, merchant_id, publication_id, event_type, version,"
                    " payload_json, created_at)"
                    " values ('mev_d', 'mkt_1', '', 'rfq_internal', 2, '{}', ?)",
                    (_TS,),
                )
            conn.rollback()
            # buyer_follows 主键幂等：同买家同商家重复行冲突
            conn.execute(
                "insert into buyer_follows("
                " buyer_subject, merchant_id, category, status, consent_version,"
                " last_seen_at, created_at, updated_at)"
                " values ('account:1', 'mkt_1', '', 'active', '', ?, ?, ?)",
                (_TS, _TS, _TS),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "insert into buyer_follows("
                    " buyer_subject, merchant_id, category, status, consent_version,"
                    " last_seen_at, created_at, updated_at)"
                    " values ('account:1', 'mkt_1', '茶', 'active', '', ?, ?, ?)",
                    (_TS, _TS, _TS),
                )
            conn.rollback()
            # 幂等：再跑一次不报错（create if not exists + 列存在跳过 ALTER）
            migration_030_buyer_subscriptions(conn)
        finally:
            conn.close()


class Migration038RuntimeBindingRequestsTest(unittest.TestCase):
    """v38 待确认接入请求表（D1）：迁移链建表 + 幂等 + status CHECK + 不动既有 CHECK。"""

    def test_table_created_with_indexes_and_idempotent(self) -> None:
        _, conn = _legacy_db()
        try:
            from kiwi_catalog.db.migrations import migration_038_runtime_binding_requests

            migration_038_runtime_binding_requests(conn)
            conn.commit()
            columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(runtime_binding_requests)").fetchall()
            }
            for expected in (
                "binding_request_id",
                "catalog_agent_id",
                "merchant_id",
                "runtime_origin",
                "a2a_endpoint",
                "key_id",
                "key_thumbprint",
                "key_jwk_json",
                "generation",
                "service_epoch",
                "nonce",
                "status",
                "requested_at",
                "expires_at",
                "decided_at",
                "decided_note",
            ):
                self.assertIn(expected, columns)
            indexes = {
                str(row[1])
                for row in conn.execute("pragma index_list(runtime_binding_requests)").fetchall()
            }
            self.assertIn("idx_runtime_binding_requests_agent_status", indexes)
            self.assertIn("idx_runtime_binding_requests_expires", indexes)
            # status CHECK 兜底：非法值被拒绝
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "insert into runtime_binding_requests("
                    " binding_request_id, catalog_agent_id, merchant_id, runtime_origin,"
                    " a2a_endpoint, key_id, key_thumbprint, key_jwk_json, generation,"
                    " service_epoch, nonce, status, requested_at, expires_at)"
                    " values ('breq_x', 'cagt_1', 'mkt_1', 'https://r.example',"
                    " 'https://r.example/a2a', 'k1', 't1', '{}', 1, 1, 'n1', 'bogus', ?, ?)",
                    (_TS, _TS),
                )
            conn.rollback()
            # 附加式承诺：runtime_bindings 的 CHECK 原样（一次只有一个 active 的不变量不动）
            sql = conn.execute(
                "select sql from sqlite_master where type = 'table' and name = 'runtime_bindings'"
            ).fetchone()[0]
            self.assertIn("check(status in ('active','paused','revoked'))", sql)
            # 幂等：再跑一次不报错（create table/index if not exists）
            migration_038_runtime_binding_requests(conn)
        finally:
            conn.close()


class Migration043RuntimeAccessConfigsTest(unittest.TestCase):
    """v43 独立访问配置表：状态约束、密文字段与单 active 索引。"""

    def test_table_created_with_indexes_and_idempotent(self) -> None:
        _, conn = _legacy_db()
        try:
            from kiwi_catalog.db.migrations import migration_043_runtime_access_configs

            migration_043_runtime_access_configs(conn)
            columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(runtime_access_configs)").fetchall()
            }
            for expected in (
                "catalog_agent_id",
                "config_version",
                "provider",
                "access_mode",
                "parameter_name",
                "secret_ciphertext",
                "key_id",
                "adapter_version",
                "auth_mode",
                "status",
                "validated_at",
                "created_at",
                "updated_at",
            ):
                self.assertIn(expected, columns)
            self.assertNotIn("secret_value", columns)
            indexes = {
                str(row[1])
                for row in conn.execute("pragma index_list(runtime_access_configs)").fetchall()
            }
            self.assertIn("idx_runtime_access_configs_one_active", indexes)
            self.assertIn("idx_runtime_access_configs_agent_status", indexes)
            # 绑定请求 → 暂存配置版本的关联列（幂等 ALTER，重复执行不报错）。
            request_columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(runtime_binding_requests)").fetchall()
            }
            self.assertIn("access_config_version", request_columns)

            def insert(version: int, status: str) -> None:
                conn.execute(
                    "insert into runtime_access_configs (catalog_agent_id, config_version,"
                    " provider, access_mode, parameter_name, secret_ciphertext, key_id,"
                    " adapter_version, auth_mode, status, created_at, updated_at)"
                    " values ('cagt_1', ?, 'workbuddy', 'share_parameter', 'sharecode',"
                    " 'ciphertext', 'key-v1', 'workbuddy-share-v1', 'signature', ?, ?, ?)",
                    (version, status, _TS, _TS),
                )

            insert(1, "active")
            with self.assertRaises(sqlite3.IntegrityError):
                insert(2, "active")
            conn.rollback()
            insert(1, "active")
            insert(2, "invalid")
            with self.assertRaises(sqlite3.IntegrityError):
                insert(3, "bogus")
            conn.rollback()
            migration_043_runtime_access_configs(conn)
        finally:
            conn.close()


class Migration044RuntimeAccessConsentsTest(unittest.TestCase):
    """v44 代管授权表：单主键、撤回时间、条款版本与会话状态约束。"""

    def test_table_created_with_constraints_and_idempotent(self) -> None:
        _, conn = _legacy_db()
        try:
            from kiwi_catalog.db.migrations import migration_044_runtime_access_consents

            migration_044_runtime_access_consents(conn)
            columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(runtime_access_consents)").fetchall()
            }
            for expected in (
                "catalog_agent_id",
                "merchant_id",
                "scope",
                "terms_version",
                "granted_at",
                "revoked_at",
            ):
                self.assertIn(expected, columns)
            # 未授权/非法 scope 一律拒绝。
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "insert into runtime_access_consents"
                    " (catalog_agent_id, merchant_id, scope, terms_version, granted_at)"
                    " values ('cagt_1', 'mkt_1', 'other_scope', 'v1', ?)",
                    (_TS,),
                )
            conn.rollback()
            conn.execute(
                "insert into runtime_access_consents"
                " (catalog_agent_id, merchant_id, scope, terms_version, granted_at)"
                " values ('cagt_1', 'mkt_1', 'directory_custody', 'v1', ?)",
                (_TS,),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "insert into runtime_access_consents"
                    " (catalog_agent_id, merchant_id, scope, terms_version, granted_at)"
                    " values ('cagt_1', 'mkt_1', 'directory_custody', 'v1', ?)",
                    (_TS,),
                )
            conn.rollback()
            migration_044_runtime_access_consents(conn)
        finally:
            conn.close()


class Migration045RuntimeAccessRevokedReasonTest(unittest.TestCase):
    """v45：给访问配置加可区分的废弃原因（替换 / 商家撤销）。"""

    def test_column_added_idempotently(self) -> None:
        _, conn = _legacy_db()
        try:
            from kiwi_catalog.db.migrations import (
                migration_043_runtime_access_configs,
                migration_045_runtime_access_revoked_reason,
            )

            migration_043_runtime_access_configs(conn)
            migration_045_runtime_access_revoked_reason(conn)
            columns = {
                str(row[1])
                for row in conn.execute("pragma table_info(runtime_access_configs)").fetchall()
            }
            self.assertIn("revoked_reason", columns)
            conn.execute(
                "insert into runtime_access_configs (catalog_agent_id, config_version,"
                " provider, access_mode, parameter_name, secret_ciphertext, key_id,"
                " adapter_version, auth_mode, status, created_at, updated_at)"
                " values ('cagt_1', 1, 'workbuddy', 'share_parameter', 'sharecode',"
                " 'ciphertext', 'key-v1', 'workbuddy-share-v1', 'signature', 'revoked', ?, ?)",
                (_TS, _TS),
            )
            reason = conn.execute(
                "select revoked_reason from runtime_access_configs where catalog_agent_id = 'cagt_1'"
            ).fetchone()[0]
            self.assertEqual(reason, "")
            # 重复执行不报错。
            migration_045_runtime_access_revoked_reason(conn)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
