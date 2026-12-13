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

"""kiwi-catalog public API fallback route table.

This table contains only public catalog and business API routes. Private HTML
pages and operational routes are contributed by configured extensions. The
app facade keeps payload validation, error mapping and FastAPI/fallback
selection; both stacks dispatch through this table plus extension routes.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kiwi_catalog.api.extensions import ExtensionRouteSpec, extension_route_specs

from kiwi_catalog.api.handlers import accounts as accounts_handlers
from kiwi_catalog.api.handlers import agent_catalog as agent_catalog_handlers
from kiwi_catalog.api.handlers import buyer_follows as buyer_follows_handlers
from kiwi_catalog.api.handlers import cloud_binding as cloud_binding_handlers
from kiwi_catalog.api.handlers import commerce_receipts as commerce_receipts_handlers
from kiwi_catalog.api.handlers import public_inquiry as public_inquiry_handlers
from kiwi_catalog.api.handlers import runtime_keepalive as runtime_keepalive_handlers
from kiwi_catalog.api.handlers import cloud_card as cloud_card_handlers
from kiwi_catalog.api.handlers import connector_identity as connector_identity_handlers
from kiwi_catalog.api.handlers import hosted_publication as hosted_publication_handlers
from kiwi_catalog.api.handlers import listings as listings_handlers
from kiwi_catalog.api.handlers import merchant_publications as merchant_publications_handlers
from kiwi_catalog.api.handlers import merchants as merchants_handlers
from kiwi_catalog.api.handlers import public_merchant as public_merchant_handlers
from kiwi_catalog.api.handlers import service_status as service_status_handlers
from kiwi_catalog.api.handlers import trade_platforms as trade_platforms_handlers
from kiwi_catalog.api.handlers import enrollments as enrollment_handlers
from kiwi_catalog.api.route_matching import match_path as _match_path
from kiwi_catalog.api.route_matching import compile_template, paths_overlap


def _health(db_path: str | Path) -> dict[str, Any]:
    return {"ok": True, "service": "kiwi-catalog", "db": str(db_path)}


@dataclass(frozen=True)
class RouteEntry:
    methods: set[str]
    path_template: str
    handler: Any
    extension_name: str = ""


_ROUTE_TABLE: tuple[RouteEntry, ...] = (
RouteEntry({"GET"}, "/health", lambda db_path, payload, query, **kw: _health(db_path)),
RouteEntry({"GET"}, "/v1/issuer-keys", lambda db_path, payload, query, **kw: enrollment_handlers.issuer_keys()),
RouteEntry(
        {"GET"},
        "/v1/agent-catalog/agents",
        lambda db_path, payload, query, **kw: _list_catalog_agents(db_path, payload, query),
    ),
RouteEntry(
        {"GET"},
        "/v1/agent-catalog/agents/search",
        lambda db_path, payload, query, **kw: _search_agent_catalog(db_path, payload, query),
    ),
RouteEntry(
        {"GET"},
        "/v1/agent-catalog/agents/{catalog_agent_id}",
        lambda db_path, payload, query, catalog_agent_id: _get_catalog_agent(
            db_path, catalog_agent_id=catalog_agent_id
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agent-catalog/merchants/{merchant_id}/agents",
        lambda db_path, payload, query, merchant_id: _list_merchant_catalog_agents(
            db_path, merchant_id=merchant_id, query=query or {}
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agent-catalog/agents/register",
        lambda db_path, payload, query, **kw: _register_catalog_agent(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/agent-catalog/agents/{catalog_agent_id}/heartbeat",
        lambda db_path, payload, query, catalog_agent_id: _heartbeat_catalog_agent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agent-catalog/agents/{catalog_agent_id}/refresh",
        lambda db_path, payload, query, catalog_agent_id: _refresh_catalog_agent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agent-catalog/agents/{catalog_agent_id}/verify",
        lambda db_path, payload, query, catalog_agent_id: _verify_catalog_agent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agent-catalog/agents/{catalog_agent_id}/claim",
        lambda db_path, payload, query, catalog_agent_id: _claim_catalog_agent(
            db_path, catalog_agent_id, payload
        ),
    ),
    RouteEntry(
        {"GET"},
        "/v1/agent-catalog/agents/{catalog_agent_id}/domain-challenge",
        lambda db_path, payload, query, catalog_agent_id: _get_domain_challenge(
            db_path, catalog_agent_id, payload
        ),
    ),
    RouteEntry(
        {"POST"},
        "/v1/agent-catalog/agents/{catalog_agent_id}/domain-challenge/rotate",
        lambda db_path, payload, query, catalog_agent_id: _rotate_domain_challenge(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agent-catalog/agents/{catalog_agent_id}/suspend",
        lambda db_path, payload, query, catalog_agent_id: _suspend_catalog_agent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agent-catalog/agents/{catalog_agent_id}/reinstate",
        lambda db_path, payload, query, catalog_agent_id: _reinstate_catalog_agent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents",
        lambda db_path, payload, query, **kw: _v1_list_agents(db_path, payload, query),
    ),
RouteEntry(
        {"GET"},
        "/v1/marketplace-platforms",
        lambda db_path, payload, query, **kw: trade_platforms_handlers.list_marketplace_platforms(
            db_path, payload, query
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/marketplace-platforms",
        lambda db_path, payload, query, **kw: trade_platforms_handlers.create_marketplace_platform(
            db_path, payload
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/marketplace-platforms/admin",
        lambda db_path, payload, query, **kw: (
            trade_platforms_handlers.list_marketplace_platforms_for_admin(
                db_path, payload, query
            )
        ),
    ),
RouteEntry(
        {"PUT"},
        "/v1/marketplace-platforms/{platform_id}",
        lambda db_path, payload, query, platform_id: (
            trade_platforms_handlers.update_marketplace_platform(
                db_path, platform_id, payload
            )
        ),
    ),
RouteEntry(
        {"DELETE"},
        "/v1/marketplace-platforms/{platform_id}",
        lambda db_path, payload, query, platform_id: (
            trade_platforms_handlers.delete_marketplace_platform(
                db_path, platform_id, payload
            )
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents/search",
        lambda db_path, payload, query, **kw: _v1_search_agents(db_path, payload, query),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents/{catalog_agent_id}",
        lambda db_path, payload, query, catalog_agent_id: _v1_get_agent(
            db_path, catalog_agent_id=catalog_agent_id, query=query
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/register",
        lambda db_path, payload, query, **kw: _v1_register_agent(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/refresh",
        lambda db_path, payload, query, catalog_agent_id: _v1_refresh_agent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/verify",
        lambda db_path, payload, query, catalog_agent_id: _v1_verify_agent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/claim",
        lambda db_path, payload, query, catalog_agent_id: _v1_claim_agent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/runtime-bindings",
        lambda db_path, payload, query, catalog_agent_id: _create_runtime_binding(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"PUT"},
        "/v1/agents/{catalog_agent_id}/runtime-access",
        lambda db_path, payload, query, catalog_agent_id: _update_runtime_access(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents/{catalog_agent_id}/runtime-access",
        lambda db_path, payload, query, catalog_agent_id: _read_runtime_access(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"PUT"},
        "/v1/agents/{catalog_agent_id}/buyer-access",
        lambda db_path, payload, query, catalog_agent_id: cloud_binding_handlers.update_buyer_access(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents/{catalog_agent_id}/buyer-access",
        lambda db_path, payload, query, catalog_agent_id: cloud_binding_handlers.read_buyer_access(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"GET"}, "/v1/agents/{catalog_agent_id}/bound-account",
        lambda db_path, payload, query, catalog_agent_id: cloud_binding_handlers.read_bound_account(db_path, catalog_agent_id, payload),
    ),
RouteEntry(
        {"PUT"},
        "/v1/agents/{catalog_agent_id}/public-inquiry-consent",
        lambda db_path, payload, query, catalog_agent_id: cloud_binding_handlers.update_public_inquiry_consent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"PUT"},
        "/v1/agents/{catalog_agent_id}/runtime-keepalive-consent",
        lambda db_path, payload, query, catalog_agent_id: runtime_keepalive_handlers.update_consent(
            db_path, catalog_agent_id, payload
        ),
    ),
    RouteEntry(
        {"GET"},
        "/v1/agents/{catalog_agent_id}/runtime-keepalive-consent",
        lambda db_path, payload, query, catalog_agent_id: runtime_keepalive_handlers.read_consent(
            db_path, catalog_agent_id, payload
        ),
    ),
    RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/public-inquiry",
        lambda db_path, payload, query, catalog_agent_id: public_inquiry_handlers.forward(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents/{catalog_agent_id}/public-inquiry",
        lambda db_path, payload, query, catalog_agent_id: public_inquiry_handlers.availability(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents/{catalog_agent_id}/public-inquiry-consent",
        lambda db_path, payload, query, catalog_agent_id: cloud_binding_handlers.read_public_inquiry_consent(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/runtime-bindings/{binding_id}/revoke",
        lambda db_path, payload, query, catalog_agent_id, binding_id: _revoke_runtime_binding(
            db_path, catalog_agent_id, binding_id, payload
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents/{catalog_agent_id}/runtime-binding",
        lambda db_path, payload, query, catalog_agent_id: _read_runtime_binding(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/cloud-enrollments/{catalog_agent_id}/management-descriptor",
        lambda db_path, payload, query, catalog_agent_id: _read_management_descriptor(
            db_path, catalog_agent_id, payload, query
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents/{catalog_agent_id}/agent-card.json",
        lambda db_path, payload, query, catalog_agent_id: _published_agent_card(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/card-publications",
        lambda db_path, payload, query, catalog_agent_id: _create_card_publication(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/publish",
        lambda db_path, payload, query, catalog_agent_id: _activate_card_publication(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/pause",
        lambda db_path, payload, query, catalog_agent_id: _set_card_publication_state(
            db_path, catalog_agent_id, payload, "PAUSED"
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/withdraw",
        lambda db_path, payload, query, catalog_agent_id: _set_card_publication_state(
            db_path, catalog_agent_id, payload, "WITHDRAWN"
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/hosted/agents/{catalog_agent_id}/agent-card.json",
        lambda db_path, payload, query, catalog_agent_id: _hosted_agent_card_document(
            db_path, catalog_agent_id
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/hosted/agents/{catalog_agent_id}/ucp",
        lambda db_path, payload, query, catalog_agent_id: _hosted_ucp_profile_document(
            db_path, catalog_agent_id
        ),
    ),
# ── /v1/listings（v0.4 新 API：Product-first Commerce Discovery）────────────
# 顺序约束：/v1/listings/search 必须先于 /v1/listings/{listing_id}
#（_match_path 顺序匹配；与 /v1/agents/search 先例一致）。
RouteEntry(
        {"GET"},
        "/v1/listings/search",
        lambda db_path, payload, query, **kw: _v1_search_listings(db_path, payload, query),
    ),
RouteEntry(
        {"GET"},
        "/v1/listings/{listing_id}",
        lambda db_path, payload, query, listing_id: _v1_get_listing(
            db_path, listing_id=listing_id
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/agents/{catalog_agent_id}/listings",
        lambda db_path, payload, query, catalog_agent_id: _v1_list_agent_listings(
            db_path, catalog_agent_id, query or {}, payload or {}
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/agents/{catalog_agent_id}/launch-signals",
        lambda db_path, payload, query, catalog_agent_id: listings_handlers.launch_signal(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/me/launch",
        lambda db_path, payload, query, **kw: service_status_handlers.begin_launch(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/listings/publish",
        lambda db_path, payload, query, **kw: _v1_publish_listing(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/listings/{listing_id}/withdraw",
        lambda db_path, payload, query, listing_id: _v1_withdraw_listing(
            db_path, listing_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/listings/{listing_id}/reinstate",
        lambda db_path, payload, query, listing_id: _v1_reinstate_listing(
            db_path, listing_id, payload
        ),
    ),
# ── /v1/merchants（token 分发，docs/kiwi-catalog-token-portal-design-v0.1 §4）──
# 顺序约束：/v1/merchants/applications 先于 /v1/merchants/{merchant_id}/rotate
#（_match_path 顺序匹配，全路径正则无参数冲突；method 也不同）。
# POST /v1/merchants/applications 2026-08-12 起会话鉴权（原匿名公开通道被滥用
# 关闭），与 /v1/accounts/token-request 同一处理函数。
RouteEntry(
        {"POST"},
        "/v1/merchants/applications",
        lambda db_path, payload, query, **kw: _v1_submit_application(db_path, payload),
    ),
RouteEntry(
        {"GET"},
        "/v1/merchants/self",
        lambda db_path, payload, query, **kw: _v1_merchant_self(db_path, payload, query),
    ),
# ── /v1/commerce/receipts（买家识别与交易回执 · C1）────────────────────────
# 业务事实的产生方主动报告：商家 token / 买方自签 JWS / 运营协助（适配器）。
# 逐笔回执只对参与方与运营可见；公开页面不投影。
RouteEntry(
        {"POST"},
        "/v1/commerce/receipts",
        lambda db_path, payload, query, **kw: _v1_commerce_receipts_submit(db_path, payload),
    ),
RouteEntry(
        {"GET"},
        "/v1/commerce/receipts",
        lambda db_path, payload, query, **kw: _v1_commerce_receipts_list(db_path, payload, query),
    ),
# ── /v1/commerce/facts（买家识别与交易回执 · C2：独立事实投影，只读）────────
RouteEntry(
        {"GET"},
        "/v1/commerce/facts",
        lambda db_path, payload, query, **kw: _v1_commerce_facts(db_path, payload, query),
    ),
# ── /v1/accounts（商家账号，docs/accounts.md）───────────────────────────────
# 邮箱先行注册：register/code（发码）→ register/verify（验码换 ticket）→
# register（凭 ticket 建号 + 自动登录）。三段共用 register/ 前缀，读起来是
# 一条流程；与 legacy 的 verify-email / resend-code 刻意区分开。
RouteEntry(
        {"POST"},
        "/v1/accounts/register/code",
        lambda db_path, payload, query, **kw: _v1_account_request_register_code(
            db_path, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/register/verify",
        lambda db_path, payload, query, **kw: _v1_account_verify_register_code(
            db_path, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/register",
        lambda db_path, payload, query, **kw: _v1_account_register(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/login",
        lambda db_path, payload, query, **kw: _v1_account_login(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/logout",
        lambda db_path, payload, query, **kw: _v1_account_logout(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/verify-email",
        lambda db_path, payload, query, **kw: _v1_account_verify_email(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/resend-code",
        lambda db_path, payload, query, **kw: _v1_account_resend_code(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/forgot-password",
        lambda db_path, payload, query, **kw: _v1_account_forgot_password(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/reset-password",
        lambda db_path, payload, query, **kw: _v1_account_reset_password(db_path, payload),
    ),
RouteEntry(
        {"GET"},
        "/v1/accounts/me",
        lambda db_path, payload, query, **kw: _v1_account_me(db_path, payload, query),
    ),
RouteEntry(
        {"GET"},
        "/v1/accounts/me/service-status",
        lambda db_path, payload, query, **kw: _v1_account_service_status(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/token-request",
        lambda db_path, payload, query, **kw: _v1_account_token_request(db_path, payload, query),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/profile",
        lambda db_path, payload, query, **kw: _v1_account_profile(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/agents",
        lambda db_path, payload, query, **kw: _v1_account_create_agent(db_path, payload, query),
    ),
RouteEntry(
        {"GET"},
        "/v1/accounts/agents",
        lambda db_path, payload, query, **kw: _v1_account_list_agents(db_path, payload, query),
    ),
RouteEntry({"POST"}, "/v1/accounts/store-openings",
          lambda db_path, payload, query, **kw: accounts_handlers.store_opening(
              db_path, payload, "create"
          )),
RouteEntry({"GET"}, "/v1/accounts/store-openings/{opening_id}",
          lambda db_path, payload, query, opening_id: accounts_handlers.store_opening(
              db_path, payload, "read", opening_id
          )),
RouteEntry({"POST"}, "/v1/accounts/store-openings/{opening_id}/confirm",
          lambda db_path, payload, query, opening_id: accounts_handlers.store_opening(
              db_path, payload, "confirm", opening_id
          )),
RouteEntry({"POST"}, "/v1/accounts/store-openings/{opening_id}/cancel",
          lambda db_path, payload, query, opening_id: accounts_handlers.store_opening(
              db_path, payload, "cancel", opening_id
          )),
RouteEntry({"GET"}, "/v1/accounts/enrollments/{enrollment_id}",
          lambda db_path, payload, query, enrollment_id: accounts_handlers.enrollment_detail(db_path, enrollment_id, payload)),
RouteEntry({"POST"}, "/v1/accounts/enrollments/{enrollment_id}/authorize",
          lambda db_path, payload, query, enrollment_id: accounts_handlers.authorize_enrollment(
              db_path, enrollment_id, payload, query or {}
          )),
RouteEntry({"POST"}, "/v1/enrollments/device",
          lambda db_path, payload, query, **kw: enrollment_handlers.create_device(db_path, payload)),
RouteEntry({"POST"}, "/v1/enrollments/device/opening-status",
          lambda db_path, payload, query, **kw: enrollment_handlers.opening_status(db_path, payload)),
RouteEntry({"POST"}, "/v1/enrollments/device/token",
          lambda db_path, payload, query, **kw: enrollment_handlers.device_token(db_path, payload)),
RouteEntry(
        {"GET"},
        "/v1/accounts/agents/{catalog_agent_id}/card",
        lambda db_path, payload, query, catalog_agent_id: _v1_account_get_agent_card(
            db_path, catalog_agent_id, payload, query
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/agents/{catalog_agent_id}/card/pause",
        lambda db_path, payload, query, catalog_agent_id: _v1_account_set_agent_card_state(
            db_path, catalog_agent_id, payload, query, "pause"
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/agents/{catalog_agent_id}/card/resume",
        lambda db_path, payload, query, catalog_agent_id: _v1_account_set_agent_card_state(
            db_path, catalog_agent_id, payload, query, "resume"
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/agents/{catalog_agent_id}/card/withdraw",
        lambda db_path, payload, query, catalog_agent_id: _v1_account_set_agent_card_state(
            db_path, catalog_agent_id, payload, query, "withdraw"
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/accounts/agents/{catalog_agent_id}/bindings/pending",
        lambda db_path, payload, query, catalog_agent_id: _v1_account_list_pending_bindings(
            db_path, catalog_agent_id, payload, query
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/agents/{catalog_agent_id}/bindings/{binding_request_id}/confirm",
        lambda db_path, payload, query, catalog_agent_id, binding_request_id: (
            _v1_account_decide_binding(db_path, catalog_agent_id, binding_request_id, payload, query, "confirm")
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/agents/{catalog_agent_id}/bindings/{binding_request_id}/reject",
        lambda db_path, payload, query, catalog_agent_id, binding_request_id: (
            _v1_account_decide_binding(db_path, catalog_agent_id, binding_request_id, payload, query, "reject")
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/accounts/agents/{catalog_agent_id}/disconnect",
        lambda db_path, payload, query, catalog_agent_id: (
            _v1_account_disconnect_binding(db_path, catalog_agent_id, payload)
        ),
    ),
    # ── /v1/merchant-publications（M0 商家公开资料，docs/accounts.md §publications）
    # 顺序约束：/search 与 /stats 静态段必须先于 /{publication_id} 参数段
    #（_match_path 顺序匹配；与 /v1/listings/search 先例一致）。
RouteEntry(
        {"POST"},
        "/v1/merchant-publications",
        lambda db_path, payload, query, **kw: _v1_create_merchant_publication(db_path, payload),
    ),
RouteEntry(
        {"GET"},
        "/v1/merchant-publications/search",
        lambda db_path, payload, query, **kw: _v1_search_merchant_publications(db_path, payload, query),
    ),
RouteEntry(
        {"GET"},
        "/v1/merchant-publications/stats",
        lambda db_path, payload, query, **kw: _v1_merchant_publication_stats(db_path, payload),
    ),
RouteEntry(
        {"GET"},
        "/v1/merchant-publications/{publication_id}",
        lambda db_path, payload, query, publication_id: _v1_get_merchant_publication(
            db_path, publication_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/merchant-publications/{publication_id}/withdraw",
        lambda db_path, payload, query, publication_id: _v1_withdraw_merchant_publication(
            db_path, publication_id, payload
        ),
    ),
    # ── 公开商家主页（匿名 HTML；无外部 shop_url 的商家也有有效主页）──────
    # 仅公开投影数据；/merchants/{id} 是等价别名，便于外部链接兼容。
RouteEntry(
        {"GET"},
        "/m/{merchant_id}",
        lambda db_path, payload, query, merchant_id: _public_merchant_home(
            db_path, merchant_id, payload, query
        ),
    ),
RouteEntry(
        {"GET"},
        "/merchants/{merchant_id}",
        lambda db_path, payload, query, merchant_id: _public_merchant_home(
            db_path, merchant_id, payload, query
        ),
    ),
RouteEntry(
        {"GET"},
        "/merchant/{merchant_id}",
        lambda db_path, payload, query, merchant_id: _public_merchant_home(
            db_path, merchant_id, payload, query
        ),
    ),
    # ── /v1/me/follows（M4 买家主动订阅，docs/accounts.md §follows）──────────
    # 顺序约束：/updates 静态段必须先于 /{merchant_id} 参数段。
    # PUT 与 DELETE 拆成两条 RouteEntry（方法不同，与 /v1/merchants/applications 先例一致）。
RouteEntry(
        {"GET"},
        "/v1/me/follows",
        lambda db_path, payload, query, **kw: _v1_list_my_follows(db_path, payload),
    ),
RouteEntry(
        {"GET"},
        "/v1/me/follows/updates",
        lambda db_path, payload, query, **kw: _v1_follow_updates(db_path, payload),
    ),
RouteEntry(
        {"POST"}, "/v1/me/follows/updates/ack",
        lambda db_path, payload, query, **kw: buyer_follows_handlers.acknowledge_updates(db_path, payload),
    ),
RouteEntry(
        {"PUT"},
        "/v1/me/follows/{merchant_id}",
        lambda db_path, payload, query, merchant_id: _v1_follow_merchant(
            db_path, merchant_id, payload
        ),
    ),
RouteEntry(
        {"DELETE"},
        "/v1/me/follows/{merchant_id}",
        lambda db_path, payload, query, merchant_id: _v1_unfollow_merchant(
            db_path, merchant_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/me/merchant-access/{catalog_agent_id}/fault",
        lambda db_path, payload, query, catalog_agent_id: _v1_report_merchant_access_fault(
            db_path, catalog_agent_id, payload
        ),
    ),
RouteEntry(
        {"GET"},
        "/v1/me/merchant-access/{catalog_agent_id}",
        lambda db_path, payload, query, catalog_agent_id: _v1_get_merchant_access(
            db_path, catalog_agent_id, payload
        ),
    ),
    # ── /v1/connector-identity（商家连接器一次性身份授权；merchant-buddy
    #    第 1 版设计 §3.2）。静态段 /exchange 必须先于 /{request_id} 参数段
    #    （_match_path 顺序匹配）。
RouteEntry(
        {"POST"},
        "/v1/connector-identity/requests",
        lambda db_path, payload, query, **kw: _v1_create_connector_identity_request(
            db_path, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/connector-identity/exchange",
        lambda db_path, payload, query, **kw: _v1_exchange_connector_identity(db_path, payload),
    ),
RouteEntry(
        {"POST"},
        "/v1/connector-identity/revoke",
        lambda db_path, payload, query, **kw: _v1_revoke_connector_identity(db_path, payload),
    ),
RouteEntry(
        {"GET"},
        "/v1/connector-identity/requests/{request_id}",
        lambda db_path, payload, query, request_id: _v1_get_connector_identity_request(
            db_path, request_id, payload
        ),
    ),
RouteEntry(
        {"POST"},
        "/v1/connector-identity/requests/{request_id}/decision",
        lambda db_path, payload, query, request_id: _v1_decide_connector_identity_request(
            db_path, request_id, payload
        ),
    ),

)

def _list_catalog_agents(db_path, payload, query):
    return agent_catalog_handlers.list_catalog_agents(db_path, query)


def _search_agent_catalog(db_path, payload, query):
    return agent_catalog_handlers.search_agent_catalog(db_path, query, auth_payload=payload or {})


def _get_catalog_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.get_catalog_agent(db_path, catalog_agent_id)


def _list_merchant_catalog_agents(db_path, merchant_id, payload=None, query=None):
    return agent_catalog_handlers.list_merchant_catalog_agents(db_path, merchant_id, query or {})


def _register_catalog_agent(db_path, payload):
    return agent_catalog_handlers.register_catalog_agent(db_path, payload)


def _heartbeat_catalog_agent(db_path, catalog_agent_id, payload):
    return agent_catalog_handlers.heartbeat_catalog_agent(db_path, catalog_agent_id, payload)


def _refresh_catalog_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.refresh_catalog_agent(db_path, catalog_agent_id, payload or {})


def _verify_catalog_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.verify_catalog_agent(db_path, catalog_agent_id, payload or {})


def _claim_catalog_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.claim_catalog_agent(db_path, catalog_agent_id, payload or {})


def _get_domain_challenge(db_path, catalog_agent_id, payload=None, query=None):
    merged = dict(payload or {})
    if query and query.get("merchant_id") and not merged.get("merchant_id"):
        merged["merchant_id"] = query.get("merchant_id")
    return agent_catalog_handlers.get_domain_challenge(db_path, catalog_agent_id, merged)


def _rotate_domain_challenge(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.rotate_domain_challenge(
        db_path, catalog_agent_id, payload or {}
    )


def _suspend_catalog_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.suspend_catalog_agent(db_path, catalog_agent_id, payload or {})


def _reinstate_catalog_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.reinstate_catalog_agent(db_path, catalog_agent_id, payload or {})


def _create_runtime_binding(db_path: str | Path, catalog_agent_id: str, payload: dict):
    return cloud_binding_handlers.create_runtime_binding(db_path, catalog_agent_id, payload)


def _update_runtime_access(db_path: str | Path, catalog_agent_id: str, payload: dict):
    return cloud_binding_handlers.update_runtime_access(db_path, catalog_agent_id, payload)


def _read_runtime_access(db_path: str | Path, catalog_agent_id: str, payload: dict):
    return cloud_binding_handlers.read_runtime_access(db_path, catalog_agent_id, payload)


def _revoke_runtime_binding(
    db_path: str | Path, catalog_agent_id: str, binding_id: str, payload: dict
):
    return cloud_binding_handlers.revoke_runtime_binding(
        db_path, catalog_agent_id, binding_id, payload
    )


def _read_management_descriptor(
    db_path: str | Path,
    catalog_agent_id: str,
    payload: dict | None = None,
    query: dict | None = None,
):
    # review P1-6：不再注入 _allow_query_owner_token——凭据只从 Authorization
    # header（payload_with_auth 注入的 _auth_token）读取，owner_token 不进 URL
    # （访问日志/代理缓存/浏览器历史暴露面）。此前共享 wrapper 无条件注入该
    # 标记，注释声称的「仅本地 fallback 旧约定」漂移成了两个栈都吃 query 凭据。
    return cloud_binding_handlers.read_management_descriptor(
        db_path,
        catalog_agent_id,
        payload or {},
        query or {},
    )


def _read_runtime_binding(db_path: str | Path, catalog_agent_id: str, payload: dict | None = None):
    return cloud_binding_handlers.read_runtime_binding_document(
        db_path, catalog_agent_id, payload
    )


def _published_agent_card(db_path: str | Path, catalog_agent_id: str, payload: dict | None = None):
    """GET /v1/agents/{id}/agent-card.json —— 原始 Card JSON（M3 稳定读地址）。"""
    return cloud_card_handlers.published_agent_card(db_path, catalog_agent_id, payload)


def _create_card_publication(db_path: str | Path, catalog_agent_id: str, payload: dict):
    return cloud_card_handlers.create_card_publication(db_path, catalog_agent_id, payload)


def _activate_card_publication(db_path: str | Path, catalog_agent_id: str, payload: dict):
    return cloud_card_handlers.activate_card_publication(db_path, catalog_agent_id, payload)


def _set_card_publication_state(
    db_path: str | Path, catalog_agent_id: str, payload: dict, state: str
):
    return cloud_card_handlers.set_card_publication_state(db_path, catalog_agent_id, payload, state)


def _hosted_agent_card_document(db_path, catalog_agent_id, payload=None, query=None):
    return hosted_publication_handlers.hosted_agent_card(db_path, catalog_agent_id)


def _hosted_ucp_profile_document(db_path, catalog_agent_id, payload=None, query=None):
    return hosted_publication_handlers.hosted_ucp_profile(db_path, catalog_agent_id)


# ── /v1/agents（v0.3 新 API：三正交状态域 record）──────────────────────────


def _v1_list_agents(db_path, payload, query):
    return agent_catalog_handlers.v1_list_agents(db_path, query)


def _v1_search_agents(db_path, payload, query):
    return agent_catalog_handlers.v1_search_agents(db_path, query, auth_payload=payload or {})


def _v1_get_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.v1_get_agent(db_path, catalog_agent_id, query or {})


def _v1_register_agent(db_path, payload):
    return agent_catalog_handlers.v1_register_agent(db_path, payload)


def _v1_refresh_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.v1_refresh_agent(db_path, catalog_agent_id, payload or {})


def _v1_verify_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.v1_verify_agent(db_path, catalog_agent_id, payload or {})


def _v1_claim_agent(db_path, catalog_agent_id, payload=None, query=None):
    return agent_catalog_handlers.v1_claim_agent(db_path, catalog_agent_id, payload or {})


# ── /v1/listings wrapper（v0.4）────────────────────────────────────────────


def _v1_search_listings(db_path, payload, query):
    return listings_handlers.v1_search_listings(db_path, query or {}, auth_payload=payload or {})


# ── /v1/merchants wrapper（token 分发）────────────────────────────────────


def _v1_submit_application(db_path, payload):
    # 2026-08-12 关闭匿名申请通道（假邮箱直接提交工单被滥用）：该端点改为
    # 会话鉴权，与 /v1/accounts/token-request 同一处理函数；payload 多余字段
    #（contact_email 等）自然忽略，contact_email 取账号邮箱。
    return accounts_handlers.token_request(db_path, payload, {})


def _v1_merchant_self(db_path, payload, query):
    return merchants_handlers.self_status(db_path, payload, query or {})


# ── /v1/commerce/receipts wrapper（买家识别与交易回执 · C1）────────────────


def _v1_commerce_receipts_submit(db_path, payload):
    return commerce_receipts_handlers.submit(db_path, payload or {})


def _v1_commerce_receipts_list(db_path, payload, query):
    return commerce_receipts_handlers.list_receipts(db_path, payload or {}, query or {})


def _v1_commerce_facts(db_path, payload, query):
    return commerce_receipts_handlers.query_facts(db_path, payload or {}, query or {})


# ── /v1/accounts wrapper（商家账号）──────────────────────────────────────


def _v1_account_request_register_code(db_path, payload):
    return accounts_handlers.request_register_code(db_path, payload)


def _v1_account_verify_register_code(db_path, payload):
    return accounts_handlers.verify_register_code(db_path, payload)


def _v1_account_register(db_path, payload):
    return accounts_handlers.register(db_path, payload)


def _v1_account_login(db_path, payload):
    return accounts_handlers.login(db_path, payload)


def _v1_account_logout(db_path, payload):
    return accounts_handlers.logout(db_path, payload)


def _v1_account_verify_email(db_path, payload):
    return accounts_handlers.verify_email(db_path, payload)


def _v1_account_resend_code(db_path, payload):
    return accounts_handlers.resend_code(db_path, payload)


def _v1_account_forgot_password(db_path, payload):
    return accounts_handlers.forgot_password(db_path, payload)


def _v1_account_reset_password(db_path, payload):
    return accounts_handlers.reset_password(db_path, payload)


def _v1_account_me(db_path, payload, query):
    return accounts_handlers.me(db_path, payload, query or {})


def _v1_account_service_status(db_path, payload):
    return service_status_handlers.service_status(db_path, payload or {})


def _v1_account_token_request(db_path, payload, query):
    return accounts_handlers.token_request(db_path, payload, query or {})


def _v1_account_profile(db_path, payload):
    return accounts_handlers.profile(db_path, payload)


def _v1_account_create_agent(db_path, payload, query):
    return accounts_handlers.create_agent(db_path, payload, query or {})


def _v1_account_list_agents(db_path, payload, query):
    return accounts_handlers.list_agents(db_path, payload, query or {})


def _v1_account_get_agent_card(db_path, catalog_agent_id, payload, query):
    return accounts_handlers.get_agent_card(db_path, catalog_agent_id, payload, query or {})


def _v1_account_set_agent_card_state(db_path, catalog_agent_id, payload, query, action):
    return accounts_handlers.set_agent_card_state(
        db_path, catalog_agent_id, payload, query or {}, action
    )


def _v1_account_list_pending_bindings(db_path, catalog_agent_id, payload, query):
    return accounts_handlers.list_pending_bindings(db_path, catalog_agent_id, payload, query or {})


def _v1_account_decide_binding(db_path, catalog_agent_id, binding_request_id, payload, query, action):
    return accounts_handlers.decide_binding(
        db_path, catalog_agent_id, binding_request_id, payload, query or {}, action
    )


def _v1_account_disconnect_binding(db_path, catalog_agent_id, payload):
    return accounts_handlers.disconnect_binding(db_path, catalog_agent_id, payload)


def _v1_create_device_enrollment(db_path, payload):
    return enrollment_handlers.create_device(db_path, payload)


def _v1_device_opening_status(db_path, payload):
    return enrollment_handlers.opening_status(db_path, payload)


def _v1_device_enrollment_token(db_path, payload):
    return enrollment_handlers.device_token(db_path, payload)


# ── /v1/merchant-publications wrapper（M0 商家公开资料）──────────────────


def _v1_create_merchant_publication(db_path, payload):
    return merchant_publications_handlers.create_publication(db_path, payload)


def _v1_search_merchant_publications(db_path, payload, query):
    return merchant_publications_handlers.search_publications(
        db_path, query or {}, auth_payload=payload or {}
    )


def _v1_get_merchant_publication(db_path, publication_id, payload=None):
    return merchant_publications_handlers.get_publication(db_path, publication_id, payload or {})


def _v1_merchant_publication_stats(db_path, payload):
    return merchant_publications_handlers.publication_stats(db_path, payload)


def _v1_withdraw_merchant_publication(db_path, publication_id, payload):
    return merchant_publications_handlers.withdraw_publication(db_path, publication_id, payload)


def _public_merchant_home(db_path, merchant_id, payload=None, query=None):
    return public_merchant_handlers.public_merchant_home(
        db_path, merchant_id, payload, query
    )


# ── /v1/me/follows wrapper（M4 买家主动订阅）──────────────────────────────


def _v1_follow_merchant(db_path, merchant_id, payload):
    return buyer_follows_handlers.follow_merchant(db_path, merchant_id, payload)


def _v1_unfollow_merchant(db_path, merchant_id, payload):
    return buyer_follows_handlers.unfollow_merchant(db_path, merchant_id, payload)


def _v1_list_my_follows(db_path, payload):
    return buyer_follows_handlers.list_my_follows(db_path, payload)


def _v1_get_merchant_access(db_path, catalog_agent_id, payload=None):
    return buyer_follows_handlers.get_merchant_access(db_path, catalog_agent_id, payload or {})


def _v1_report_merchant_access_fault(db_path, catalog_agent_id, payload=None):
    return buyer_follows_handlers.report_merchant_access_fault(
        db_path, catalog_agent_id, payload or {}
    )


def _v1_follow_updates(db_path, payload):
    return buyer_follows_handlers.follow_updates(db_path, payload)


# ── /v1/connector-identity wrapper（商家连接器一次性身份授权）──────────────


def _v1_create_connector_identity_request(db_path, payload):
    return connector_identity_handlers.create_identity_request(db_path, payload)


def _v1_get_connector_identity_request(db_path, request_id, payload):
    return connector_identity_handlers.get_identity_request(db_path, request_id, payload)


def _v1_decide_connector_identity_request(db_path, request_id, payload):
    return connector_identity_handlers.decide_identity_request(db_path, request_id, payload)


def _v1_exchange_connector_identity(db_path, payload):
    return connector_identity_handlers.exchange_identity_request(db_path, payload)


def _v1_revoke_connector_identity(db_path, payload):
    return connector_identity_handlers.revoke_identity_token(db_path, payload)


def _v1_get_listing(db_path, listing_id, payload=None, query=None):
    return listings_handlers.v1_get_listing(db_path, listing_id)


def _v1_list_agent_listings(db_path, catalog_agent_id, query, auth_payload=None):
    return listings_handlers.v1_list_agent_listings(
        db_path, catalog_agent_id, query, auth_payload or {}
    )


def _v1_publish_listing(db_path, payload):
    return listings_handlers.v1_publish_listing(db_path, payload)


def _v1_withdraw_listing(db_path, listing_id, payload=None, query=None):
    return listings_handlers.v1_withdraw_listing(db_path, listing_id, payload or {})


def _v1_reinstate_listing(db_path, listing_id, payload=None, query=None):
    return listings_handlers.v1_reinstate_listing(db_path, listing_id, payload or {})


_extension_route_cache: tuple[tuple[ExtensionRouteSpec, ...], tuple[RouteEntry, ...]] | None = None


def extension_routes() -> tuple[RouteEntry, ...]:
    """Validate and filter configured routes once per extension load."""
    global _extension_route_cache
    specs = extension_route_specs()
    if not specs:
        return ()
    if _extension_route_cache is not None and _extension_route_cache[0] is specs:
        return _extension_route_cache[1]
    occupied = [(route.path_template, route.methods) for route in _ROUTE_TABLE]
    routes = []
    for spec in specs:
        if compile_template(spec.path_template) is None:
            continue
        methods = set()
        for method in sorted(spec.methods):
            conflict = next((path for path, reserved in occupied
                             if method in reserved and paths_overlap(path, spec.path_template)), None)
            if conflict is not None:
                logging.getLogger(__name__).warning(
                    "ignoring overlapping extension route: %s %s conflicts with %s",
                    method, spec.path_template, conflict,
                )
                continue
            methods.add(method)
        if methods:
            occupied.append((spec.path_template, methods))
            routes.append(RouteEntry(methods, spec.path_template, spec.handler, spec.extension_name))
    result = tuple(routes)
    _extension_route_cache = (specs, result)
    return result


def all_routes() -> tuple[RouteEntry, ...]:
    """Return the built-in routes followed by accepted extension routes."""
    return _ROUTE_TABLE + extension_routes()


def resolve_route(
    method: str, path: str, routes: tuple[RouteEntry, ...] | list[Any] | None = None
) -> tuple[bool, bool]:
    """Return (path_known, method_allowed) without parsing the request body."""
    table = all_routes() if routes is None else tuple(routes)
    path_known = False
    for route in table:
        template = getattr(route, "path_template", None) or getattr(route, "path", "")
        # 动态 route 模板严格收窄为 str；非 str（异常值）fail-closed：不视为匹配，
        # 绝不把 Any/None 强转成可能错误的字符串去匹配。
        if not isinstance(template, str):
            continue
        if _match_path(template, path) is None:
            continue
        path_known = True
        if method.upper() in route.methods:
            return True, True
    return path_known, False
