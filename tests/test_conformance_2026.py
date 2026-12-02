# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com>
# SPDX-License-Identifier: Apache-2.0

"""MCP 2026-07-28 request _meta, result envelope, and routing header conformance."""

from __future__ import annotations

import json
from typing import Any

import pytest

from passmcp_sdk import (
    INVALID_PARAMS,
    METHOD_NOT_FOUND,
    McpServer,
    Tool,
)
from passmcp_sdk.http_transport import HttpRequest, StreamableHttpHandler

PV = "io.modelcontextprotocol/protocolVersion"
CAPS = "io.modelcontextprotocol/clientCapabilities"
FULL_META = {PV: "2026-07-28", CAPS: {}}


def _server(**kwargs: Any) -> McpServer:
    srv = McpServer(name="conf", version="0.0.11", **kwargs)
    health = Tool(name="health", description="Health", read_only_hint=True)
    srv.register_tool(health, lambda _a: "ok")
    return srv


def _req(method: str, meta: dict[str, Any] | None, **params: Any) -> dict[str, Any]:
    body: dict[str, Any] = dict(params)
    if meta is not None:
        body["_meta"] = meta
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": body}


def test_stateless_request_without_client_capabilities_is_rejected() -> None:
    srv = _server()
    resp = srv.handle_request(_req("tools/list", {PV: "2026-07-28"}))
    assert resp is not None
    assert resp["error"]["code"] == INVALID_PARAMS
    assert CAPS in resp["error"]["message"]


def test_server_discover_without_meta_is_rejected() -> None:
    resp = _server().handle_request(_req("server/discover", None))
    assert resp is not None and resp["error"]["code"] == INVALID_PARAMS


def test_stateless_request_with_full_meta_is_answered() -> None:
    resp = _server().handle_request(_req("tools/list", FULL_META))
    assert resp is not None and "result" in resp


def test_legacy_request_without_meta_still_answered() -> None:
    resp = _server().handle_request({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert resp == {"jsonrpc": "2.0", "id": 1, "result": {}}


def test_stateless_only_server_rejects_request_without_meta() -> None:
    srv = _server(supported_versions=("2026-07-28",))
    resp = srv.handle_request(_req("tools/list", None))
    assert resp is not None and resp["error"]["code"] == INVALID_PARAMS


def test_http_missing_meta_is_400() -> None:
    handler = StreamableHttpHandler(_server())
    body = json.dumps(_req("tools/list", {PV: "2026-07-28"})).encode()
    resp = handler.handle(
        HttpRequest(
            method="POST",
            headers={"MCP-Protocol-Version": "2026-07-28", "MCP-Method": "tools/list"},
            body=body,
        )
    )
    assert resp.status == 400
    assert resp.json()["error"]["code"] == INVALID_PARAMS


def test_client_sends_protocol_meta_on_every_request() -> None:
    from passmcp_sdk import McpClient

    sent: list[dict[str, Any]] = []
    srv = _server()

    def transport(envelope: dict[str, Any]) -> dict[str, Any] | None:
        sent.append(envelope)
        return srv.handle_request(envelope)

    client = McpClient(transport)
    client.discover()
    client.list_tools()
    assert sent and all(env["params"]["_meta"] == FULL_META for env in sent)


@pytest.mark.parametrize(
    "method",
    ["initialize", "ping", "logging/setLevel", "resources/subscribe", "resources/unsubscribe"],
)
def test_removed_methods_refused_without_handshake_revisions(method: str) -> None:
    srv = _server(supported_versions=("2026-07-28",))
    for meta in (FULL_META, None):
        resp = srv.handle_request(_req(method, meta))
        assert resp is not None and resp["error"]["code"] == METHOD_NOT_FOUND


def test_removed_methods_answered_while_handshake_revisions_declared() -> None:
    srv = _server()
    assert "2025-11-25" in srv.supported_versions
    resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert resp is not None and "result" in resp


def test_http_removed_method_is_method_not_found_before_meta() -> None:
    handler = StreamableHttpHandler(_server(supported_versions=("2026-07-28",)))
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode()
    resp = handler.handle(HttpRequest(method="POST", body=body))
    assert resp.status == 404
    assert resp.json()["error"]["code"] == METHOD_NOT_FOUND


@pytest.mark.parametrize(
    ("method", "params"),
    [
        ("server/discover", {}),
        ("tools/list", {}),
        ("tools/call", {"name": "health", "arguments": {}}),
    ],
)
def test_stateless_results_carry_result_type_complete(method: str, params: dict[str, Any]) -> None:
    resp = _server().handle_request(_req(method, FULL_META, **params))
    assert resp is not None and resp["result"]["resultType"] == "complete"


def test_handler_result_type_is_kept() -> None:
    srv = _server()
    srv.register_tool(
        Tool(name="ask", description="Asks", read_only_hint=True),
        lambda _a: {"resultType": "input_required", "inputRequests": {}},
    )
    resp = srv.handle_request(_req("tools/call", FULL_META, name="ask", arguments={}))
    assert resp is not None and resp["result"]["resultType"] == "input_required"


def test_stateless_results_carry_server_info_meta() -> None:
    from passmcp_sdk import CacheHints

    srv = _server(cache_hints=CacheHints(ttl_ms=1000, cache_scope="public"))
    info = {"name": "conf", "version": "0.0.11"}
    for method, params in (("tools/list", {}), ("tools/call", {"name": "health"})):
        resp = srv.handle_request(_req(method, FULL_META, **params))
        assert resp is not None
        assert resp["result"]["_meta"]["io.modelcontextprotocol/serverInfo"] == info
    listed = srv.handle_request(_req("tools/list", FULL_META))
    assert listed is not None and listed["result"]["_meta"]["ttlMs"] == 1000


def test_list_results_default_to_uncacheable_hints() -> None:
    resp = _server().handle_request(_req("tools/list", FULL_META))
    assert resp is not None
    assert resp["result"]["ttlMs"] == 0 and resp["result"]["cacheScope"] == "private"


def test_discover_and_resources_read_carry_cache_hints() -> None:
    from passmcp_sdk import CacheHints, Resource

    srv = _server(cache_hints=CacheHints(ttl_ms=5000, cache_scope="public"))
    srv.register_resource(Resource(uri="demo://a", name="a"), lambda _u: "A")
    for method, params in (("server/discover", {}), ("resources/read", {"uri": "demo://a"})):
        resp = srv.handle_request(_req(method, FULL_META, **params))
        assert resp is not None
        result = resp["result"]
        assert (result["ttlMs"], result["cacheScope"]) == (5000, "public"), method
        assert result["_meta"]["ttlMs"] == 5000
        assert "io.modelcontextprotocol/serverInfo" in result["_meta"]
