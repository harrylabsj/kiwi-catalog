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

"""FastAPI route installation for the kiwi-catalog dual stack.

Move-only extraction of the route registration that app.py used to perform
inside ``register_fastapi_routes``.  Keeps the same module-level FastAPI
availability guard (so the module imports cleanly without fastapi and
``FastAPI`` is ``None``), the same ``Authorization``/``Idempotency-Key``
header defaults, the same body-limit / etag / security-header middleware, and
the same route table registration.  The fallback stack is untouched; both
stacks continue to share the wrappers in ``api.route_table``.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from kiwi_catalog.api.handlers import accounts as accounts_handlers
from kiwi_catalog.api.handlers import buyer_follows as buyer_follows_handlers
from kiwi_catalog.api.handlers import cloud_binding as cloud_binding_handlers
from kiwi_catalog.api.handlers import public_inquiry as public_inquiry_handlers
from kiwi_catalog.api.handlers import runtime_keepalive as runtime_keepalive_handlers
from kiwi_catalog.api.handlers import public_merchant as public_merchant_handlers
from kiwi_catalog.api.handlers import service_status as service_status_handlers
from kiwi_catalog.api.handlers import trade_platforms as trade_platforms_handlers
from kiwi_catalog.api.limits import decode_request_body, max_request_body_bytes
from kiwi_catalog.api.transport import (
    BODY_METHODS,
    RESPONSE_META_FIELDS,
    SECURITY_HEADERS,
    redirect_location,
    strip_transport_fields,
)
from kiwi_catalog.api.ip_trust import resolve_asgi_client_ip
from kiwi_catalog.api.extensions import run_fastapi_hooks
from kiwi_catalog.api.route_matching import route_shape
from kiwi_catalog.services.buyer_origin import derive_buyer_source, normalize_buyer_entry
from kiwi_catalog.api.route_table import (
    _activate_card_publication,
    _claim_catalog_agent,
    _create_card_publication,
    _create_runtime_binding,
    _get_catalog_agent,
    _get_domain_challenge,
    _health,
    _heartbeat_catalog_agent,
    _hosted_agent_card_document,
    _hosted_ucp_profile_document,
    _list_catalog_agents,
    _list_merchant_catalog_agents,
    _published_agent_card,
    _read_management_descriptor,
    _read_runtime_binding,
    _refresh_catalog_agent,
    _register_catalog_agent,
    _reinstate_catalog_agent,
    _revoke_runtime_binding,
    _rotate_domain_challenge,
    _search_agent_catalog,
    _set_card_publication_state,
    _suspend_catalog_agent,
    _v1_claim_agent,
    _v1_commerce_facts,
    _v1_commerce_receipts_list,
    _v1_commerce_receipts_submit,
    _v1_create_connector_identity_request,
    _v1_create_merchant_publication,
    _v1_create_device_enrollment,
    _v1_device_enrollment_token,
    _v1_device_opening_status,
    _v1_decide_connector_identity_request,
    _v1_exchange_connector_identity,
    _v1_follow_merchant,
    _v1_follow_updates,
    _v1_get_agent,
    _v1_get_connector_identity_request,
    _v1_get_listing,
    _v1_get_merchant_publication,
    _v1_list_agent_listings,
    _v1_list_agents,
    _v1_list_my_follows,
    _v1_merchant_publication_stats,
    _v1_merchant_self,
    _v1_publish_listing,
    _v1_refresh_agent,
    _v1_revoke_connector_identity,
    _v1_register_agent,
    _v1_reinstate_listing,
    _v1_search_agents,
    _v1_search_listings,
    _v1_search_merchant_publications,
    _v1_submit_application,
    _v1_unfollow_merchant,
    _v1_verify_agent,
    _v1_withdraw_listing,
    _v1_withdraw_merchant_publication,
    _verify_catalog_agent,
    extension_routes,
    resolve_route,
)
from kiwi_catalog.core.errors import PayloadTooLargeError, ValidationError
from kiwi_catalog.services import access_log as access_log_service

# ── FastAPI dual-stack (phase 3 follow-up) ─────────────────────────────────
# FastAPI 可用时 create_catalog_app 返回 FastAPI app（13 条 catalog 路由，
# 与 fallback ASGI 共用 wrapper）；不可用时回退 fallback。

try:
    from fastapi import FastAPI
    from fastapi import Header as _Header
    from fastapi import Request as _FastAPIRequest
except ImportError:
    FastAPI = None  # type: ignore[assignment,misc]
    _Header = None  # type: ignore[assignment]
    _FastAPIRequest = None  # type: ignore[assignment,misc]


def _auth_header_default() -> Any:
    if _Header is None:
        return ""
    return _Header(default="")


def _idempotency_key_header_default() -> Any:
    if _Header is None:
        return ""
    return _Header(default="", alias="Idempotency-Key")


AUTHORIZATION_HEADER = _auth_header_default()
IDEMPOTENCY_KEY_HEADER = _idempotency_key_header_default()


def _binding_jws_header_default() -> Any:
    if _Header is None:
        return ""
    return _Header(default="", alias=BINDING_JWS_HEADER_NAME)


#: M3 控制面写接口的 Runtime 请求签名头（设计 §14.1：owner token 不进 JSON body）。
BINDING_JWS_HEADER_NAME = "x-kiwi-binding-jws"
BINDING_JWS_HEADER = _binding_jws_header_default()


def register_fastapi_routes(app: Any, db_path: str | Path) -> None:
    """Register the 13 catalog routes on a FastAPI app.

    Exception mapping mirrors the fallback handle_request (403/404/409/429/
    400) so both stacks behave identically on the wire.
    """
    from fastapi.responses import JSONResponse, Response
    from starlette.routing import Match

    from kiwi_catalog.api import auth as api_auth
    from kiwi_catalog.discovery.cache import compute_etag, etag_matches

    class CatalogResponse(JSONResponse):
        """Render transport markers on both shared and native extension routes."""

        def __init__(
            self, content: Any, status_code: int = 200, headers: Mapping[str, str] | None = None,
            media_type: str | None = None, background: Any = None,
        ) -> None:
            cookies: Iterable[str] = ()
            redirect = None
            self._raw_transport_body = False
            outgoing = dict(headers or {})
            if isinstance(content, dict) and RESPONSE_META_FIELDS.intersection(content):
                status_code = int(content.get("__status__", status_code))
                redirect = content.get("__redirect__")
                html = content.get("__html__")
                cookies = content.get("__cookies__") or ()
                if content.get("__no_store__") or cookies or redirect is not None or html is not None:
                    outgoing["cache-control"] = "no-store"
                if redirect is not None:
                    outgoing["location"] = redirect_location(redirect)
                    self._raw_transport_body = True
                    status_code, content = 302, b""
                elif html is not None:
                    self._raw_transport_body = True
                    media_type, content = "text/html", str(html)
                else:
                    content = {key: value for key, value in content.items() if key not in RESPONSE_META_FIELDS}
            super().__init__(content, status_code, outgoing, media_type, background)
            if redirect is not None and "content-type" in self.headers:
                del self.headers["content-type"]
            for cookie in cookies:
                self.headers.append("set-cookie", str(cookie))

        def render(self, content: Any) -> bytes:
            if self._raw_transport_body:
                return bytes(Response.render(self, content))
            return super().render(content)

    app.router.default_response_class = CatalogResponse

    @app.middleware("http")
    async def _parity_middleware(request: _FastAPIRequest, call_next: Any) -> Any:
        """审查 P2：FastAPI 栈补齐 fallback 的传输/JSON 资源上限与 GET 304 语义。

        - body 大小上限（413）、JSON 解析失败（400）、非对象 body（400）、
          validate_payload 深度/节点/字符串上限（400/413）——此前 FastAPI 栈
          无任何限制（任意大/深 body 直入内存）；
        - 空 body 视为 {}（与 fallback ``json.loads(... or "{}")`` 一致）；
        - GET 200 响应带 etag，显式 If-None-Match 匹配 → 304（fallback §18）。
        """
        started = time.perf_counter()
        final_status: int | None = None
        final_result_count: int | None = None

        def _record_access() -> None:
            """访问日志（v28）：与 fallback 栈共用 record_http_access（失败不抛错）。

            统一在 ``finally`` 触发——每个退出路径（含 413/400 早退、404/405、
            304/200/500）都记录，与 fallback 栈 ``finally: _record_access_log()``
            行为对齐（审查发现：早退分支此前不记录，双栈不对称）。GET 200 分支
            在读取响应体后提取 result_count；其余响应不读 body（result_count 仅
            搜索面有意义，而搜索是 GET 200）。
            """
            headers = {key.lower(): value for key, value in request.headers.items()}
            query = {key: value for key, value in request.query_params.multi_items()}
            # 与 fallback 栈同一 IP 语义：仅可信代理(默认回环)采信 XFF——
            # 生产在 Caddy 同机反代后,直连对端恒为 127.0.0.1,不解析 XFF
            # 会让 ip_prefix 全部退化为 127.0.0.0。
            client_ip = resolve_asgi_client_ip(request.scope)
            access_log_service.record_http_access(
                db_path,
                method=request.method,
                path=request.url.path,
                query=query,
                headers=headers,
                client_ip=client_ip,
                status=final_status if final_status is not None else 500,
                latency_ms=int((time.perf_counter() - started) * 1000),
                result_count=final_result_count,
            )

        def _request_error(status: int, error: str) -> Any:
            nonlocal final_status
            final_status = status
            return JSONResponse({"ok": False, "error": error}, status_code=status, headers=SECURITY_HEADERS)

        try:
            # Resolve routing before parsing, including native extension hooks
            # whose paths are not declared in the shared route table.
            _, method_allowed = resolve_route(request.method, request.url.path)
            if not method_allowed:
                method_allowed = any(
                    route.matches(request.scope)[0] == Match.FULL
                    for route in app.router.routes
                )
            if request.method in BODY_METHODS and method_allowed:
                maximum = max_request_body_bytes()
                try:
                    content_length = int(request.headers.get("content-length", "") or 0)
                except ValueError:
                    content_length = 0
                if content_length > maximum:
                    return _request_error(413, "request body is too large")
                chunks: list[bytes] = []
                total = 0
                async for chunk in request.stream():
                    total += len(chunk)
                    if total > maximum:
                        return _request_error(413, "request body is too large")
                    chunks.append(chunk)
                body = b"".join(chunks) or b"{}"
                try:
                    request.state.catalog_payload = decode_request_body(body)
                except PayloadTooLargeError as exc:
                    return _request_error(413, str(exc))
                except ValidationError as exc:
                    return _request_error(400, str(exc))
                # stream() 已消费——把缓存 body 塞回 receive，让 FastAPI 依赖正常解析
                async def _receive() -> dict[str, Any]:
                    return {"type": "http.request", "body": body, "more_body": False}

                request._receive = _receive
                request._stream_consumed = False

            response = await call_next(request)
            final_status = response.status_code

            response.headers.update(SECURITY_HEADERS)
            if response.headers.get("content-type", "").startswith("text/html"):
                response.headers["cache-control"] = "no-store"

            # GET 条件请求（fallback §18：仅成功表示 + 显式 If-None-Match）；
            # no-store 路由（受控凭据分发）不参与缓存与条件请求。
            if request.method == "GET" and response.status_code == 200:
                if "no-store" in response.headers.get("cache-control", "").lower():
                    # no-store 的搜索响应（include=buyer_access 等）仍需读 body
                    # 提取 result_count：否则 access_log 里结果数为 NULL，关键词
                    # 统计会把「结果未知」误判成「零结果」。只读 body，不发 etag、
                    # 不参与 304——与 fallback 栈始终捕获响应体取数的语义对齐。
                    if (
                        access_log_service.classify_surface(
                            request.method, request.url.path
                        )
                        == access_log_service.SURFACE_BUYER_SEARCH
                    ):
                        body = b"".join([chunk async for chunk in response.body_iterator])
                        final_result_count = access_log_service.result_count_from_body(body)
                        reconstructed = Response(content=body, status_code=200)
                        reconstructed.raw_headers = list(response.raw_headers)
                        return reconstructed
                    return response
                body = b"".join([chunk async for chunk in response.body_iterator])
                etag = compute_etag(body)
                if response.headers.getlist("set-cookie"):
                    reconstructed = Response(content=body, status_code=200)
                    reconstructed.raw_headers = list(response.raw_headers)
                    final_result_count = access_log_service.result_count_from_body(body)
                    return reconstructed
                headers = dict(response.headers)
                headers["etag"] = etag
                if_none_match = request.headers.get("if-none-match", "")
                if if_none_match and etag_matches(if_none_match, etag):
                    final_status = 304
                    return Response(status_code=304, headers=headers)
                final_result_count = access_log_service.result_count_from_body(body)
                return Response(
                    content=body, status_code=200, headers=headers, media_type=response.media_type
                )
            return response
        finally:
            await asyncio.to_thread(_record_access)

    def _query_params_from_request(request: _FastAPIRequest) -> dict[str, str]:
        """Mirror fallback parse_qs(keep_blank_values=True) + last-value-wins.

        FastAPI 只识别声明过的 query 参数、静默丢弃其余键（含 attribute.* 动态键
        与未知键），与 fallback 全量透传语义分裂（审查 P2-3）。共享 handler 自带
        键白名单校验，路由层不做参数裁剪。

        注意：必须用模块级导入的 _FastAPIRequest（from __future__ import
        annotations 会把函数内导入的注解变成字符串，FastAPI 无法解析 → 参数被
        误判为 query 字段）。
        """
        return {key: value for key, value in request.query_params.multi_items()}


    # ── 审查 P2：错误形状与 fallback 对齐 ───────────────────────────────
    # fallback 的 404/405/400/500 都是 {"ok": false, "error": ...} 信封 +
    # 明确文案；FastAPI 默认的 {"detail": ...} / 纯文本 500 让依赖 ok/error
    # 信封的客户端在双栈切换后解析失败。错误映射提取到 error_handlers
    #（transport 类型注入，模块本身不硬依赖 FastAPI/Starlette）。

    from fastapi.exceptions import RequestValidationError
    from starlette.exceptions import HTTPException as StarletteHTTPException

    from kiwi_catalog.api.error_handlers import register_exception_handlers

    register_exception_handlers(
        app,
        json_response=JSONResponse,
        request_type=_FastAPIRequest,
        request_validation_error=RequestValidationError,
        http_exception=StarletteHTTPException,
        logger_name=__name__,
    )

    def _buyer_payload(request: _FastAPIRequest) -> dict[str, Any]:
        """买家搜索 GET 路由的 payload：合并 Bearer / X-Buyer-Id 身份头。

        与 fallback_asgi 的头合并对齐（_auth_token 经 payload_with_auth，
        _buyer_id 显式透传）；身份只用于每日去重买家统计
        （services/buyer_stats.py，不落原始值）；可信来源 IP 仅用于公开读预算。
        """
        payload = api_auth.payload_with_auth(
            {}, request.headers.get("authorization", ""), ""
        )
        buyer_id = request.headers.get("x-buyer-id", "")
        if buyer_id:
            payload["_buyer_id"] = buyer_id
        headers = dict(request.headers)
        buyer_source = derive_buyer_source(headers)
        payload["_buyer_source"] = buyer_source
        if access_log_service.classify_surface(request.method, request.url.path) == access_log_service.SURFACE_BUYER_SEARCH:
            payload["_buyer_entry"] = normalize_buyer_entry(headers.get("x-buyer-entry"), buyer_source)
        payload["_client_ip"] = resolve_asgi_client_ip(request.scope)
        return payload

    @app.get("/health")
    def health() -> dict[str, Any]:
        return _health(db_path)

    @app.get("/v1/marketplace-platforms")
    def v1_marketplace_platforms(request: _FastAPIRequest) -> dict[str, Any]:
        return trade_platforms_handlers.list_marketplace_platforms(
            db_path, _buyer_payload(request), {}
        )

    @app.get("/v1/marketplace-platforms/admin")
    def v1_marketplace_platforms_admin(request: _FastAPIRequest) -> dict[str, Any]:
        return trade_platforms_handlers.list_marketplace_platforms_for_admin(
            db_path,
            api_auth.payload_with_auth(
                {}, request.headers.get("authorization", ""), ""
            ),
            {},
        )

    @app.post("/v1/marketplace-platforms")
    def v1_create_marketplace_platform(
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return trade_platforms_handlers.create_marketplace_platform(
            db_path, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    @app.put("/v1/marketplace-platforms/{platform_id}")
    def v1_update_marketplace_platform(
        platform_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return trade_platforms_handlers.update_marketplace_platform(
            db_path,
            platform_id,
            api_auth.payload_with_auth(payload, authorization, idempotency_key),
        )

    @app.delete("/v1/marketplace-platforms/{platform_id}")
    def v1_delete_marketplace_platform(
        platform_id: str,
        authorization: str = AUTHORIZATION_HEADER,
    ) -> dict[str, Any]:
        return trade_platforms_handlers.delete_marketplace_platform(
            db_path,
            platform_id,
            api_auth.payload_with_auth({}, authorization, ""),
        )

    @app.get("/v1/agent-catalog/agents")
    def list_catalog_agents(request: _FastAPIRequest) -> dict[str, Any]:
        return _list_catalog_agents(db_path, {}, _query_params_from_request(request))

    @app.get("/v1/agent-catalog/agents/search")
    def search_agent_catalog(request: _FastAPIRequest) -> dict[str, Any]:
        return _search_agent_catalog(
            db_path, _buyer_payload(request), _query_params_from_request(request)
        )

    @app.get("/v1/agent-catalog/agents/{catalog_agent_id}")
    def get_catalog_agent(catalog_agent_id: str) -> dict[str, Any]:
        return _get_catalog_agent(db_path, catalog_agent_id)

    @app.get("/v1/agent-catalog/merchants/{merchant_id}/agents")
    def list_merchant_catalog_agents(
        merchant_id: str, request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _list_merchant_catalog_agents(
            db_path, merchant_id, {}, _query_params_from_request(request)
        )

    @app.post("/v1/agent-catalog/agents/register")
    def register_catalog_agent(
        request: _FastAPIRequest,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        # 审查 P1-1：公开 register 的未认证调用按传输层 IP 分桶，FastAPI 栈必须
        # 和 fallback 一样先剥客户端伪造的 _client_ip 再注入 server 侧解析值，
        # 否则 payload 里没有 _client_ip → 全体落到共享常量桶（轮换 junk token
        # 仍被 IP 桶约束，但没有 per-IP 预算）。
        return _register_catalog_agent(
            db_path,
            api_auth.payload_with_auth(
                _rate_limit_ip_payload(request, payload), authorization, idempotency_key
            ),
        )

    @app.post("/v1/agent-catalog/agents/{catalog_agent_id}/heartbeat")
    def v1_heartbeat_catalog_agent(
        request: _FastAPIRequest, catalog_agent_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        # D6：心跳接受绑定私钥签名——x-kiwi-binding-jws 头必须透传（fallback
        # 栈在 payload_with_auth 里对所有路由统一合并，这里对齐）。
        return _heartbeat_catalog_agent(
            db_path,
            catalog_agent_id,
            api_auth.payload_with_auth(
                payload,
                request.headers.get("authorization", ""),
                "",
                request.headers.get(BINDING_JWS_HEADER_NAME, ""),
            ),
        )

    @app.post("/v1/agent-catalog/agents/{catalog_agent_id}/refresh")
    def refresh_catalog_agent(
        catalog_agent_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _refresh_catalog_agent(
            db_path, catalog_agent_id, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    @app.post("/v1/agent-catalog/agents/{catalog_agent_id}/verify")
    def verify_catalog_agent(
        catalog_agent_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _verify_catalog_agent(
            db_path, catalog_agent_id, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    @app.get("/v1/agent-catalog/agents/{catalog_agent_id}/domain-challenge")
    def get_domain_challenge(
        catalog_agent_id: str,
        merchant_id: str = "",
        authorization: str = AUTHORIZATION_HEADER,
    ) -> dict[str, Any]:
        payload = api_auth.payload_with_auth({}, authorization, "")
        if merchant_id:
            payload["merchant_id"] = merchant_id
        return _get_domain_challenge(db_path, catalog_agent_id, payload)

    @app.post("/v1/agent-catalog/agents/{catalog_agent_id}/domain-challenge/rotate")
    def rotate_domain_challenge(
        catalog_agent_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _rotate_domain_challenge(
            db_path,
            catalog_agent_id,
            api_auth.payload_with_auth(payload, authorization, idempotency_key),
        )

    @app.post("/v1/agent-catalog/agents/{catalog_agent_id}/claim")
    def claim_catalog_agent(
        catalog_agent_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _claim_catalog_agent(
            db_path, catalog_agent_id, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    @app.post("/v1/agent-catalog/agents/{catalog_agent_id}/suspend")
    def suspend_catalog_agent(
        catalog_agent_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _suspend_catalog_agent(
            db_path, catalog_agent_id, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    @app.post("/v1/agent-catalog/agents/{catalog_agent_id}/reinstate")
    def reinstate_catalog_agent(
        catalog_agent_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _reinstate_catalog_agent(
            db_path, catalog_agent_id, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    def _public_record_response(result: dict[str, Any]) -> Any:
        """include=buyer_access 的公开 record 不参与 HTTP 缓存（撤销及时生效）。"""
        no_store = bool(result.pop("__no_store__", False))
        return _JSONResponse(result, headers={"cache-control": "no-store"}) if no_store else result

    @app.get("/v1/agents")
    def v1_list_agents(request: _FastAPIRequest) -> Any:
        return _public_record_response(
            _v1_list_agents(db_path, {}, _query_params_from_request(request))
        )

    @app.get("/v1/agents/search")
    def v1_search_agents(request: _FastAPIRequest) -> Any:
        return _public_record_response(
            _v1_search_agents(
                db_path, _buyer_payload(request), _query_params_from_request(request)
            )
        )

    @app.get("/v1/agents/{catalog_agent_id}")
    def v1_get_agent(catalog_agent_id: str, request: _FastAPIRequest) -> Any:
        return _public_record_response(
            _v1_get_agent(
                db_path,
                catalog_agent_id,
                # 必须显式 query=：第 3 个位置参数是 payload，传错会让
                # include 等查询参数被静默丢弃（没有 buyer_access / no-store）。
                query=_query_params_from_request(request),
            )
        )

    @app.post("/v1/agents/register")
    def v1_register_agent(
        request: _FastAPIRequest,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        # 审查 P1-1：与 /v1/agent-catalog/agents/register 同口径注入可信 IP。
        return _v1_register_agent(
            db_path,
            api_auth.payload_with_auth(
                _rate_limit_ip_payload(request, payload), authorization, idempotency_key
            ),
        )

    @app.post("/v1/agents/{catalog_agent_id}/refresh")
    def v1_refresh_agent(
        catalog_agent_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _v1_refresh_agent(
            db_path, catalog_agent_id, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    @app.post("/v1/agents/{catalog_agent_id}/verify")
    def v1_verify_agent(
        catalog_agent_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _v1_verify_agent(
            db_path, catalog_agent_id, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    @app.post("/v1/agents/{catalog_agent_id}/claim")
    def v1_claim_agent(
        catalog_agent_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _v1_claim_agent(
            db_path, catalog_agent_id, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    # ── M3 云端名片托管与 Runtime 绑定（与 route_table 逐条对齐） ──────────
    # 写接口不接受 owner token；授权凭据是 `x-kiwi-binding-jws`（Runtime 用绑定私钥
    # 对语义字段签名）。两栈的共同口径在 api_auth.payload_with_auth 第 4 参。
    def _client_payload(request: _FastAPIRequest) -> dict[str, Any]:
        """公开读的 payload：只带客户端 IP（限流分桶用，与 parity 中间件同一解析规则）。"""
        return {"_client_ip": resolve_asgi_client_ip(request.scope)}

    def _cloud_payload(payload: dict[str, Any], request: _FastAPIRequest) -> dict[str, Any]:
        merged = api_auth.payload_with_auth(
            payload,
            request.headers.get("authorization", ""),
            request.headers.get("idempotency-key", ""),
            request.headers.get(BINDING_JWS_HEADER_NAME, ""),
        )
        # 审查 P1-13：首绑 per-IP 预算需要传输层解析的来源 IP（可信 XFF /
        # 直连对端）。与 fallback 栈及账号限流同口径：先剥除客户端可伪造值
        # 再注入 server 侧解析结果。
        merged.pop("_client_ip", None)
        merged["_client_ip"] = resolve_asgi_client_ip(request.scope)
        return merged

    @app.get("/v1/agents/{catalog_agent_id}/agent-card.json")
    def published_agent_card_route(catalog_agent_id: str, request: _FastAPIRequest) -> Any:
        # 发**规范字节**（而不是让 FastAPI 自己序列化）：响应体与 `card_etag` 的
        # 承诺对象逐字节相同，`If-None-Match: <claims.card_etag>` 在两栈都能 304。
        from kiwi_catalog.a2a.card_store import CARD_CACHE_CONTROL, canonical_card_bytes

        return Response(
            content=canonical_card_bytes(
                _published_agent_card(db_path, catalog_agent_id, _client_payload(request))
            ),
            media_type="application/json",
            # 稳定读地址：公开只读 + ETag ⇒ 允许中间缓存但必须回源重验证（计划 A3）。
            headers={"cache-control": CARD_CACHE_CONTROL},
        )

    @app.post("/v1/agents/{catalog_agent_id}/card-publications")
    def create_card_publication_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _create_card_publication(
            db_path, catalog_agent_id, _cloud_payload(payload, request)
        )

    @app.post("/v1/agents/{catalog_agent_id}/publish")
    def activate_card_publication_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _activate_card_publication(
            db_path, catalog_agent_id, _cloud_payload(payload, request)
        )

    @app.post("/v1/agents/{catalog_agent_id}/pause")
    def pause_card_publication_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _set_card_publication_state(
            db_path, catalog_agent_id, _cloud_payload(payload, request), "PAUSED"
        )

    @app.post("/v1/agents/{catalog_agent_id}/withdraw")
    def withdraw_card_publication_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _set_card_publication_state(
            db_path, catalog_agent_id, _cloud_payload(payload, request), "WITHDRAWN"
        )

    @app.post("/v1/agents/{catalog_agent_id}/runtime-bindings")
    def create_runtime_binding_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _create_runtime_binding(
            db_path, catalog_agent_id, _cloud_payload(payload, request)
        )

    @app.put("/v1/agents/{catalog_agent_id}/runtime-access")
    def update_runtime_access_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> dict[str, Any]:
        return cloud_binding_handlers.update_runtime_access(
            db_path, catalog_agent_id, _cloud_payload(payload, request)
        )

    @app.get("/v1/agents/{catalog_agent_id}/runtime-access")
    def read_runtime_access_route(
        catalog_agent_id: str, request: _FastAPIRequest
    ) -> dict[str, Any]:
        return cloud_binding_handlers.read_runtime_access(
            db_path, catalog_agent_id, _cloud_payload({}, request)
        )

    @app.put("/v1/agents/{catalog_agent_id}/buyer-access")
    def update_buyer_access_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> _JSONResponse:
        result = cloud_binding_handlers.update_buyer_access(
            db_path, catalog_agent_id, _cloud_payload(payload, request)
        )
        result.pop("__no_store__", None)
        return _JSONResponse(result, headers={"cache-control": "no-store"})

    @app.get("/v1/agents/{catalog_agent_id}/buyer-access")
    def read_buyer_access_route(
        catalog_agent_id: str, request: _FastAPIRequest
    ) -> _JSONResponse:
        result = cloud_binding_handlers.read_buyer_access(
            db_path, catalog_agent_id, _cloud_payload({}, request)
        )
        result.pop("__no_store__", None)
        return _JSONResponse(result, headers={"cache-control": "no-store"})

    @app.get("/v1/agents/{catalog_agent_id}/bound-account")
    def read_bound_account_route(catalog_agent_id: str, request: _FastAPIRequest) -> _JSONResponse:
        result = cloud_binding_handlers.read_bound_account(db_path, catalog_agent_id, _cloud_payload({}, request))
        result.pop("__no_store__", None)
        return _JSONResponse(result, headers={"cache-control": "no-store"})

    @app.put("/v1/agents/{catalog_agent_id}/public-inquiry-consent")
    def update_public_inquiry_consent_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> _JSONResponse:
        result = cloud_binding_handlers.update_public_inquiry_consent(
            db_path, catalog_agent_id, _cloud_payload(payload, request)
        )
        result.pop("__no_store__", None)
        return _JSONResponse(result, headers={"cache-control": "no-store"})

    @app.get("/v1/agents/{catalog_agent_id}/public-inquiry-consent")
    def read_public_inquiry_consent_route(
        catalog_agent_id: str, request: _FastAPIRequest
    ) -> _JSONResponse:
        result = cloud_binding_handlers.read_public_inquiry_consent(
            db_path, catalog_agent_id, _cloud_payload({}, request)
        )
        result.pop("__no_store__", None)
        return _JSONResponse(result, headers={"cache-control": "no-store"})

    @app.put("/v1/agents/{catalog_agent_id}/runtime-keepalive-consent")
    def update_runtime_keepalive_consent_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> _JSONResponse:
        result = runtime_keepalive_handlers.update_consent(
            db_path, catalog_agent_id, _account_payload(request, payload)
        )
        result.pop("__no_store__", None)
        return _JSONResponse(result, headers={"cache-control": "no-store"})

    @app.get("/v1/agents/{catalog_agent_id}/runtime-keepalive-consent")
    def read_runtime_keepalive_consent_route(
        catalog_agent_id: str, request: _FastAPIRequest
    ) -> _JSONResponse:
        result = runtime_keepalive_handlers.read_consent(
            db_path, catalog_agent_id, _account_payload(request, {})
        )
        result.pop("__no_store__", None)
        return _JSONResponse(result, headers={"cache-control": "no-store"})

    @app.post("/v1/agents/{catalog_agent_id}/public-inquiry")
    async def forward_public_inquiry_route(catalog_agent_id: str, request: _FastAPIRequest) -> _JSONResponse:
        allowed = {"content-type", "content-digest", "signature", "signature-input", "a2a-version", "a2a-extensions"}
        forwarded: dict[str, str] = {}
        for raw_name, raw_value in request.scope.get("headers", []):
            name = raw_name.decode("latin-1").lower()
            if name in allowed:
                if name in forwarded:
                    return _JSONResponse({"ok": False, "error": "duplicate inquiry header"}, status_code=400)
                forwarded[name] = raw_value.decode("latin-1")
        payload = _client_payload(request)
        import base64
        payload["_raw_inquiry_body_b64"] = base64.b64encode(await request.body()).decode("ascii")
        payload["_inquiry_headers"] = forwarded
        result = await asyncio.to_thread(public_inquiry_handlers.forward, db_path, catalog_agent_id, payload)
        status = int(result.pop("__status__", 200))
        result.pop("__no_store__", None)
        return _JSONResponse(result, status_code=status, headers={"cache-control": "no-store"})

    @app.get("/v1/agents/{catalog_agent_id}/public-inquiry")
    def public_inquiry_availability_route(catalog_agent_id: str, request: _FastAPIRequest) -> _JSONResponse:
        result = public_inquiry_handlers.availability(db_path, catalog_agent_id, _client_payload(request))
        result.pop("__no_store__", None)
        return _JSONResponse(result, headers={"cache-control": "no-store"})

    @app.post("/v1/agents/{catalog_agent_id}/runtime-bindings/{binding_id}/revoke")
    def revoke_runtime_binding_route(
        catalog_agent_id: str,
        binding_id: str,
        payload: dict[str, Any],
        request: _FastAPIRequest,
    ) -> dict[str, Any]:
        return _revoke_runtime_binding(
            db_path, catalog_agent_id, binding_id, _cloud_payload(payload, request)
        )

    @app.get("/v1/cloud-enrollments/{catalog_agent_id}/management-descriptor")
    def read_management_descriptor_route(
        catalog_agent_id: str, request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _read_management_descriptor(
            db_path,
            catalog_agent_id,
            api_auth.payload_with_auth({}, request.headers.get("authorization", ""), ""),
            _query_params_from_request(request),
        )

    @app.get("/v1/agents/{catalog_agent_id}/runtime-binding")
    def read_runtime_binding_route(
        catalog_agent_id: str, request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _read_runtime_binding(db_path, catalog_agent_id, _client_payload(request))

    @app.get("/v1/hosted/agents/{catalog_agent_id}/agent-card.json")
    def hosted_agent_card_route(catalog_agent_id: str) -> Any:
        return _hosted_agent_card_document(db_path, catalog_agent_id)

    @app.get("/v1/hosted/agents/{catalog_agent_id}/ucp")
    def hosted_ucp_profile_route(catalog_agent_id: str) -> Any:
        return _hosted_ucp_profile_document(db_path, catalog_agent_id)

    @app.get("/v1/listings/search")
    def v1_search_listings(request: _FastAPIRequest) -> dict[str, Any]:
        return _v1_search_listings(
            db_path, _buyer_payload(request), _query_params_from_request(request)
        )

    @app.get("/v1/listings/{listing_id}")
    def v1_get_listing(listing_id: str) -> dict[str, Any]:
        return _v1_get_listing(db_path, listing_id)

    @app.get("/v1/agents/{catalog_agent_id}/listings")
    def v1_list_agent_listings(
        catalog_agent_id: str, request: _FastAPIRequest
    ) -> dict[str, Any]:
        # admin token 只经 Authorization header（KC-SEC-02，与 fallback 一致）；
        # owner_token 自查仍走 query。payload_with_auth 把 Bearer 合并为
        # _auth_token 供 handler 做 admin 校验。
        return _v1_list_agent_listings(
            db_path,
            catalog_agent_id,
            _query_params_from_request(request),
            api_auth.payload_with_auth(
                {}, request.headers.get("authorization", ""), "",
                request.headers.get(BINDING_JWS_HEADER_NAME, ""),
            ),
        )

    @app.post("/v1/listings/publish")
    def v1_publish_listing(
        request: _FastAPIRequest,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _v1_publish_listing(
            db_path,
            api_auth.payload_with_auth(
                payload,
                authorization,
                idempotency_key,
                request.headers.get(BINDING_JWS_HEADER_NAME, ""),
            ),
        )

    @app.post("/v1/listings/{listing_id}/withdraw")
    def v1_withdraw_listing(
        request: _FastAPIRequest,
        listing_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _v1_withdraw_listing(
            db_path, listing_id,
            api_auth.payload_with_auth(
                payload, authorization, idempotency_key,
                request.headers.get(BINDING_JWS_HEADER_NAME, ""),
            ),
        )

    @app.post("/v1/listings/{listing_id}/reinstate")
    def v1_reinstate_listing(
        listing_id: str,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        return _v1_reinstate_listing(
            db_path, listing_id, api_auth.payload_with_auth(payload, authorization, idempotency_key)
        )

    # ── /v1/merchants（token 分发，docs §4；门户 HTML 页 fallback-only）────

    @app.post("/v1/merchants/applications")
    def v1_submit_application(
        request: _FastAPIRequest,
        payload: dict[str, Any],
        authorization: str = AUTHORIZATION_HEADER,
        idempotency_key: str = IDEMPOTENCY_KEY_HEADER,
    ) -> dict[str, Any]:
        # 2026-08-12 起会话鉴权（原匿名公开通道被滥用关闭）：与
        # /v1/accounts/token-request 同一处理函数，cookie 经 _account_payload 透传。
        return _v1_submit_application(
            db_path,
            _account_payload(
                request, payload
            ),
        )

    def _merchant_payload_with_session(
        request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """商家发现条目路由的 payload：追加透传会话 cookie（门户账号会话鉴权）。

        与 fallback_asgi 的全量 cookie 透传对齐；payload 应先经
        api_auth.payload_with_auth 合并 Authorization/idempotency 头。
        """
        cookie = request.headers.get("cookie", "")
        if cookie:
            payload = dict(payload)
            payload["_cookie"] = cookie
        return payload

    @app.get("/v1/merchants/self")
    def v1_merchant_self(request: _FastAPIRequest) -> dict[str, Any]:
        return _v1_merchant_self(
            db_path,
            api_auth.payload_with_auth({}, request.headers.get("authorization", ""), ""),
            _query_params_from_request(request),
        )

    # ── /v1/commerce/receipts（买家识别与交易回执 · C1；Bearer 经 payload_with_auth）──
    def _receipts_payload(request: _FastAPIRequest, body: dict[str, Any] | None = None) -> dict[str, Any]:
        merged = api_auth.payload_with_auth(
            dict(body or {}),
            request.headers.get("authorization", ""),
            request.headers.get("idempotency-key", ""),
        )
        merged.pop("_client_ip", None)
        merged["_client_ip"] = resolve_asgi_client_ip(request.scope)
        return merged

    @app.post("/v1/commerce/receipts")
    def v1_commerce_receipts_submit(
        request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return _v1_commerce_receipts_submit(db_path, _receipts_payload(request, payload))

    @app.get("/v1/commerce/receipts")
    def v1_commerce_receipts_list(request: _FastAPIRequest) -> dict[str, Any]:
        return _v1_commerce_receipts_list(
            db_path, _receipts_payload(request), _query_params_from_request(request)
        )

    @app.get("/v1/commerce/facts")
    def v1_commerce_facts(request: _FastAPIRequest) -> dict[str, Any]:
        return _v1_commerce_facts(
            db_path, _receipts_payload(request), _query_params_from_request(request)
        )

    # ── /v1/accounts（商家账号；cookie 会话经 request 透传）───────────────
    from fastapi.responses import JSONResponse as _JSONResponse

    def _account_response(result: dict[str, Any]) -> _JSONResponse:
        return CatalogResponse(result)

    def _account_payload(request: _FastAPIRequest, body: dict[str, Any]) -> dict[str, Any]:
        payload = api_auth.payload_with_auth(
            strip_transport_fields(body or {}),
            request.headers.get("authorization", ""),
            request.headers.get("idempotency-key", ""),
            request.headers.get(BINDING_JWS_HEADER_NAME, ""),
        )
        cookie = request.headers.get("cookie", "")
        if cookie:
            payload["_cookie"] = cookie
        payload["_origin"] = request.headers.get("origin", "")
        payload["_referer"] = request.headers.get("referer", "")
        payload["_client_ip"] = resolve_asgi_client_ip(request.scope)
        return payload

    def _rate_limit_ip_payload(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        """review 2-30（返修）：限流分桶 IP 只信 server 侧解析（trusted XFF +
        直连 peer）——payload 携带的 _client_ip 是客户端可伪造值，先剥除再注入，
        否则轮换伪造 IP 即可跨桶打穿 per-IP 限流。"""
        body = strip_transport_fields(payload or {}, path=request.url.path)
        body["_client_ip"] = resolve_asgi_client_ip(request.scope)
        return body

    @app.post("/v1/accounts/register/code")
    def v1_account_request_register_code(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        # 必须走 _rate_limit_ip_payload：否则 payload['_client_ip'] 为空，
        # _client_ip_prefix 归 "unknown"，全体客户端共享一个 per-IP 桶。
        return accounts_handlers.request_register_code(db_path, _rate_limit_ip_payload(request, payload))

    @app.post("/v1/accounts/register/verify")
    def v1_account_verify_register_code(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        return accounts_handlers.verify_register_code(db_path, _rate_limit_ip_payload(request, payload))

    @app.post("/v1/accounts/register")
    def v1_account_register(request: _FastAPIRequest, payload: dict[str, Any]) -> _JSONResponse:
        return _account_response(accounts_handlers.register(db_path, _rate_limit_ip_payload(request, payload)))

    @app.post("/v1/accounts/login")
    def v1_account_login(request: _FastAPIRequest, payload: dict[str, Any]) -> _JSONResponse:
        return _account_response(
            accounts_handlers.login(db_path, _rate_limit_ip_payload(request, payload))
        )

    @app.post("/v1/accounts/logout")
    def v1_account_logout(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        return accounts_handlers.logout(db_path, _account_payload(request, payload))

    @app.post("/v1/accounts/verify-email")
    def v1_account_verify_email(request: _FastAPIRequest, payload: dict[str, Any]) -> _JSONResponse:
        return _account_response(
            accounts_handlers.verify_email(db_path, _rate_limit_ip_payload(request, payload))
        )

    @app.post("/v1/accounts/resend-code")
    def v1_account_resend_code(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        return accounts_handlers.resend_code(db_path, _rate_limit_ip_payload(request, payload))

    @app.post("/v1/accounts/forgot-password")
    def v1_account_forgot_password(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        return accounts_handlers.forgot_password(
            db_path, _rate_limit_ip_payload(request, payload)
        )

    @app.post("/v1/accounts/reset-password")
    def v1_account_reset_password(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        return accounts_handlers.reset_password(
            db_path, _rate_limit_ip_payload(request, payload)
        )

    @app.get("/v1/accounts/me")
    def v1_account_me(request: _FastAPIRequest) -> dict[str, Any]:
        return accounts_handlers.me(db_path, _account_payload(request, {}), {})

    @app.post("/v1/accounts/me/launch")
    def account_launch(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        return service_status_handlers.begin_launch(db_path, _account_payload(request, payload))

    @app.post("/v1/agents/{catalog_agent_id}/launch-signals")
    def agent_launch(catalog_agent_id: str, request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        from kiwi_catalog.api.handlers.listings import launch_signal

        return launch_signal(db_path, catalog_agent_id, _account_payload(request, payload))

    @app.get("/v1/accounts/me/service-status")
    def v1_account_service_status(request: _FastAPIRequest) -> dict[str, Any]:
        return service_status_handlers.service_status(db_path, _account_payload(request, {}))

    @app.post("/v1/accounts/token-request")
    def v1_account_token_request(
        request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return accounts_handlers.token_request(db_path, _account_payload(request, payload), {})

    @app.post("/v1/accounts/profile")
    def v1_account_profile(
        request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return accounts_handlers.profile(db_path, _account_payload(request, payload))

    @app.post("/v1/accounts/agents")
    def v1_account_create_agent(
        request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return accounts_handlers.create_agent(db_path, _account_payload(request, payload), {})

    @app.post("/v1/accounts/store-openings")
    def v1_opening_create(request: _FastAPIRequest, payload: dict[str, Any]) -> _JSONResponse:
        return _account_response(accounts_handlers.store_opening(db_path, _account_payload(request, payload), "create"))

    @app.get("/v1/accounts/store-openings/{opening_id}")
    def v1_opening_read(request: _FastAPIRequest, opening_id: str) -> _JSONResponse:
        return _account_response(accounts_handlers.store_opening(db_path, _account_payload(request, {}), "read", opening_id))

    @app.post("/v1/accounts/store-openings/{opening_id}/confirm")
    def v1_opening_confirm(request: _FastAPIRequest, opening_id: str, payload: dict[str, Any]) -> _JSONResponse:
        return _account_response(accounts_handlers.store_opening(db_path, _account_payload(request, payload), "confirm", opening_id))

    @app.post("/v1/accounts/store-openings/{opening_id}/cancel")
    def v1_opening_cancel(request: _FastAPIRequest, opening_id: str, payload: dict[str, Any]) -> _JSONResponse:
        return _account_response(accounts_handlers.store_opening(db_path, _account_payload(request, payload), "cancel", opening_id))

    @app.get("/v1/accounts/enrollments/{enrollment_id}")
    def v1_account_enrollment(request: _FastAPIRequest, enrollment_id: str) -> dict[str, Any]:
        return accounts_handlers.enrollment_detail(db_path, enrollment_id, _account_payload(request, {}))

    @app.post("/v1/accounts/enrollments/{enrollment_id}/authorize")
    def v1_account_authorize_enrollment(request: _FastAPIRequest, enrollment_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return accounts_handlers.authorize_enrollment(
            db_path, enrollment_id, _account_payload(request, payload),
            _query_params_from_request(request),
        )

    @app.post("/v1/enrollments/device")
    def v1_create_device_enrollment(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        body = dict(payload or {})
        body.pop("_client_ip", None)
        body["_client_ip"] = resolve_asgi_client_ip(request.scope)
        return _v1_create_device_enrollment(db_path, api_auth.payload_with_auth(body, "", "", request.headers.get(BINDING_JWS_HEADER_NAME, "")))

    @app.post("/v1/enrollments/device/opening-status")
    def v1_device_opening_status(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        body = dict(payload or {})
        body["_client_ip"] = resolve_asgi_client_ip(request.scope)
        return _v1_device_opening_status(db_path, api_auth.payload_with_auth(
            body, "", "", request.headers.get(BINDING_JWS_HEADER_NAME, ""),
        ))

    @app.post("/v1/enrollments/device/token")
    def v1_device_enrollment_token(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        body = dict(payload or {})
        body.pop("_client_ip", None)
        body["_client_ip"] = resolve_asgi_client_ip(request.scope)
        return _v1_device_enrollment_token(db_path, api_auth.payload_with_auth(body, "", "", request.headers.get(BINDING_JWS_HEADER_NAME, "")))

    @app.get("/v1/issuer-keys")
    def v1_issuer_keys() -> dict[str, Any]:
        from kiwi_catalog.api.handlers.enrollments import issuer_keys
        return issuer_keys()

    @app.get("/v1/accounts/agents")
    def v1_account_list_agents(request: _FastAPIRequest) -> dict[str, Any]:
        return accounts_handlers.list_agents(db_path, _account_payload(request, {}), {})

    @app.get("/v1/accounts/agents/{catalog_agent_id}/card")
    def v1_account_get_agent_card(request: _FastAPIRequest, catalog_agent_id: str) -> dict[str, Any]:
        return accounts_handlers.get_agent_card(
            db_path, catalog_agent_id, _account_payload(request, {}), {}
        )

    @app.post("/v1/accounts/agents/{catalog_agent_id}/card/pause")
    def v1_account_pause_agent_card(
        request: _FastAPIRequest, catalog_agent_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return accounts_handlers.set_agent_card_state(
            db_path, catalog_agent_id, _account_payload(request, payload), {}, "pause"
        )

    @app.post("/v1/accounts/agents/{catalog_agent_id}/card/resume")
    def v1_account_resume_agent_card(
        request: _FastAPIRequest, catalog_agent_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return accounts_handlers.set_agent_card_state(
            db_path, catalog_agent_id, _account_payload(request, payload), {}, "resume"
        )

    @app.post("/v1/accounts/agents/{catalog_agent_id}/card/withdraw")
    def v1_account_withdraw_agent_card(
        request: _FastAPIRequest, catalog_agent_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return accounts_handlers.set_agent_card_state(
            db_path, catalog_agent_id, _account_payload(request, payload), {}, "withdraw"
        )

    @app.get("/v1/accounts/agents/{catalog_agent_id}/bindings/pending")
    def v1_account_list_pending_bindings(
        request: _FastAPIRequest, catalog_agent_id: str
    ) -> dict[str, Any]:
        return accounts_handlers.list_pending_bindings(
            db_path, catalog_agent_id, _account_payload(request, {}), {}
        )

    @app.post("/v1/accounts/agents/{catalog_agent_id}/bindings/{binding_request_id}/confirm")
    def v1_account_confirm_binding(
        request: _FastAPIRequest, catalog_agent_id: str, binding_request_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return accounts_handlers.decide_binding(
            db_path, catalog_agent_id, binding_request_id, _account_payload(request, payload), {}, "confirm"
        )

    @app.post("/v1/accounts/agents/{catalog_agent_id}/bindings/{binding_request_id}/reject")
    def v1_account_reject_binding(
        request: _FastAPIRequest, catalog_agent_id: str, binding_request_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return accounts_handlers.decide_binding(
            db_path, catalog_agent_id, binding_request_id, _account_payload(request, payload), {}, "reject"
        )

    @app.post("/v1/accounts/agents/{catalog_agent_id}/disconnect")
    def v1_account_disconnect_binding(
        request: _FastAPIRequest, catalog_agent_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return accounts_handlers.disconnect_binding(
            db_path, catalog_agent_id, _account_payload(request, payload)
        )

    # ── /v1/merchant-publications（M0 商家公开资料；会话 cookie 经 _account_payload 透传）
    @app.post("/v1/merchant-publications")
    def v1_create_merchant_publication(
        request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return _v1_create_merchant_publication(db_path, _account_payload(request, payload))

    @app.get("/v1/merchant-publications/search")
    def v1_search_merchant_publications(request: _FastAPIRequest) -> dict[str, Any]:
        return _v1_search_merchant_publications(
            db_path, _buyer_payload(request), _query_params_from_request(request)
        )

    # /stats 静态段必须先于 /{publication_id} 注册（FastAPI 按注册顺序匹配，
    # 与 fallback 路由表顺序约束一致）。
    @app.get("/v1/merchant-publications/stats")
    def v1_merchant_publication_stats(request: _FastAPIRequest) -> dict[str, Any]:
        # 商家本人匿名汇总（会话鉴权；不返回任何买家身份）
        return _v1_merchant_publication_stats(db_path, _account_payload(request, {}))

    @app.get("/v1/merchant-publications/{publication_id}")
    def v1_get_merchant_publication(
        publication_id: str, request: _FastAPIRequest
    ) -> dict[str, Any]:
        # 可选会话：商家本人可见自己的 draft/withdrawn（匿名仅 published）
        return _v1_get_merchant_publication(
            db_path, publication_id, _account_payload(request, {})
        )

    @app.post("/v1/merchant-publications/{publication_id}/withdraw")
    def v1_withdraw_merchant_publication(
        publication_id: str,
        request: _FastAPIRequest,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        return _v1_withdraw_merchant_publication(
            db_path, publication_id, _account_payload(request, payload)
        )

    # ── 公开商家主页（匿名 HTML；与 fallback 路由表同一 handler）──────────
    def _public_merchant_home_response(merchant_id: str, request: _FastAPIRequest) -> Any:
        from fastapi.responses import HTMLResponse

        result = public_merchant_handlers.public_merchant_home(
            db_path,
            merchant_id,
            _client_payload(request),
            _query_params_from_request(request),
        )
        return HTMLResponse(
            str(result["__html__"]),
            status_code=int(result.get("__status__") or 200),
            headers={"cache-control": "no-store"},
        )

    @app.get("/m/{merchant_id}")
    def v1_public_merchant_home(merchant_id: str, request: _FastAPIRequest) -> Any:
        return _public_merchant_home_response(merchant_id, request)

    @app.get("/merchants/{merchant_id}")
    def v1_public_merchant_home_alias(merchant_id: str, request: _FastAPIRequest) -> Any:
        return _public_merchant_home_response(merchant_id, request)

    @app.get("/merchant/{merchant_id}")
    def v1_public_merchant_home_singular_alias(
        merchant_id: str, request: _FastAPIRequest
    ) -> Any:
        return _public_merchant_home_response(merchant_id, request)

    # ── /v1/connector-identity（商家连接器一次性身份授权；connector token 或
    #    商家会话，见 handlers/connector_identity.py）。静态段 /requests 与
    #    /exchange 先于 /requests/{request_id} 注册（与 fallback 路由表同序）。
    @app.post("/v1/connector-identity/requests")
    def v1_create_connector_identity_request(
        request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        # connector token 走 Authorization 头（与 fallback 栈的头合并对齐）
        return _v1_create_connector_identity_request(
            db_path,
            api_auth.payload_with_auth(payload, request.headers.get("authorization", ""), ""),
        )

    @app.post("/v1/connector-identity/exchange")
    def v1_exchange_connector_identity(
        request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return _v1_exchange_connector_identity(
            db_path,
            api_auth.payload_with_auth(payload, request.headers.get("authorization", ""), ""),
        )

    @app.post("/v1/connector-identity/revoke")
    def v1_revoke_connector_identity(
        request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return _v1_revoke_connector_identity(
            db_path,
            api_auth.payload_with_auth(payload, request.headers.get("authorization", ""), ""),
        )

    @app.get("/v1/connector-identity/requests/{request_id}")
    def v1_get_connector_identity_request(
        request_id: str, request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _v1_get_connector_identity_request(
            db_path, request_id, _account_payload(request, {})
        )

    @app.post("/v1/connector-identity/requests/{request_id}/decision")
    def v1_decide_connector_identity_request(
        request_id: str, request: _FastAPIRequest, payload: dict[str, Any]
    ) -> dict[str, Any]:
        return _v1_decide_connector_identity_request(
            db_path, request_id, _account_payload(request, payload)
        )

    # ── /v1/me/follows（M4 买家主动订阅；会话 cookie 经 _account_payload 透传）
    # /updates 静态段先于 /{merchant_id} 注册。
    @app.get("/v1/me/follows")
    def v1_list_my_follows(request: _FastAPIRequest) -> dict[str, Any]:
        return _v1_list_my_follows(db_path, _account_payload(request, {}))

    @app.get("/v1/me/follows/updates")
    def v1_follow_updates(request: _FastAPIRequest) -> dict[str, Any]:
        return _v1_follow_updates(db_path, _account_payload(request, {}))

    @app.post("/v1/me/follows/updates/ack")
    def v1_acknowledge_updates(request: _FastAPIRequest, payload: dict[str, Any]) -> dict[str, Any]:
        from kiwi_catalog.api.handlers.buyer_follows import acknowledge_updates
        return acknowledge_updates(db_path, _account_payload(request, payload))

    @app.put("/v1/me/follows/{merchant_id}")
    def v1_follow_merchant(
        merchant_id: str,
        request: _FastAPIRequest,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return _v1_follow_merchant(
            db_path, merchant_id, _account_payload(request, payload or {})
        )

    @app.delete("/v1/me/follows/{merchant_id}")
    def v1_unfollow_merchant(
        merchant_id: str, request: _FastAPIRequest
    ) -> dict[str, Any]:
        return _v1_unfollow_merchant(db_path, merchant_id, _account_payload(request, {}))

    @app.post("/v1/me/merchant-access/{catalog_agent_id}/fault")
    def report_merchant_access_fault_route(
        catalog_agent_id: str, payload: dict[str, Any], request: _FastAPIRequest
    ) -> _JSONResponse:
        result = buyer_follows_handlers.report_merchant_access_fault(
            db_path, catalog_agent_id, _account_payload(request, payload)
        )
        no_store = bool(result.pop("__no_store__", False))
        headers = {"cache-control": "no-store"} if no_store else None
        return _JSONResponse(result, headers=headers)

    @app.get("/v1/me/merchant-access/{catalog_agent_id}")
    def get_merchant_access_route(
        catalog_agent_id: str, request: _FastAPIRequest
    ) -> _JSONResponse:
        result = buyer_follows_handlers.get_merchant_access(
            db_path, catalog_agent_id, _account_payload(request, {})
        )
        no_store = bool(result.pop("__no_store__", False))
        headers = {"cache-control": "no-store"} if no_store else None
        return _JSONResponse(result, headers=headers)

    # Native hooks can override their own shared declaration.
    shared_routes = extension_routes()
    overridden = run_fastapi_hooks(app, db_path, shared_routes)

    def _extension_endpoint(handler: Any) -> Any:
        def endpoint(request: _FastAPIRequest) -> Any:
            payload = _account_payload(request, getattr(request.state, "catalog_payload", {}))
            buyer_id = request.headers.get("x-buyer-id")
            if buyer_id:
                payload["_buyer_id"] = buyer_id
            payload["_buyer_source"] = derive_buyer_source(dict(request.headers))
            result = handler(db_path, payload, _query_params_from_request(request), **request.path_params)
            return CatalogResponse(result)

        return endpoint

    for route in shared_routes:
        shape = route_shape(route.path_template)
        methods = sorted(method for method in route.methods if (shape, method) not in overridden)
        if methods:
            app.add_api_route(route.path_template, _extension_endpoint(route.handler), methods=methods)
