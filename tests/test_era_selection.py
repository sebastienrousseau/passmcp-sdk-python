# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""Dual-era servers pick legacy semantics only for a client that opened with initialize.

MCP 2026-07-28, Versioning, "Backward Compatibility with Initialization-Based
Versions": a request carrying per-request ``_meta`` is served statelessly and an
``initialize`` request selects legacy semantics. Streamable HTTP: every POST
carries ``MCP-Protocol-Version`` (400 + -32020 when missing), and a version the
server does not implement gets 400 + an UnsupportedProtocolVersionError.
"""

from __future__ import annotations

import json
from typing import Any

from passmcp_sdk import (
    HEADER_MISMATCH,
    INVALID_PARAMS,
    UNSUPPORTED_PROTOCOL_VERSION,
    HttpClientTransport,
    McpServer,
    Tool,
)
from passmcp_sdk.http_transport import HttpRequest, HttpResponse, StreamableHttpHandler

PV = "io.modelcontextprotocol/protocolVersion"
CAPS = "io.modelcontextprotocol/clientCapabilities"


def _server() -> McpServer:
    srv = McpServer(name="era", version="0.0.11")
    srv.register_tool(Tool(name="health", read_only_hint=True), lambda _a: "ok")
    return srv


def _bare(method: str, req_id: int = 1) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "method": method}


def _init() -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}},
    }


def _post(handler: StreamableHttpHandler, body: dict[str, Any], **headers: str) -> HttpResponse:
    hdrs = {k.replace("_", "-"): v for k, v in headers.items()}
    return handler.handle(HttpRequest(method="POST", headers=hdrs, body=json.dumps(body).encode()))


def test_bare_request_before_initialize_is_refused() -> None:
    srv = _server()
    for method in ("tools/list", "ping"):
        resp = srv.handle_request(_bare(method))
        assert resp is not None and resp["error"]["code"] == INVALID_PARAMS, method


def test_bare_request_after_initialize_is_served_as_legacy() -> None:
    srv = _server()
    assert "result" in (srv.handle_request(_init()) or {})
    resp = srv.handle_request(_bare("tools/list", 2))
    assert resp is not None and "resultType" not in resp["result"]
    assert resp["result"]["tools"][0]["name"] == "health"


def test_unsupported_meta_version_is_refused() -> None:
    srv = _server()
    req = {**_bare("tools/list"), "params": {"_meta": {PV: "2099-01-01", CAPS: {}}}}
    resp = srv.handle_request(req)
    assert resp is not None
    assert resp["error"]["code"] == UNSUPPORTED_PROTOCOL_VERSION
    assert resp["error"]["data"] == {
        "supported": list(srv.supported_versions),
        "requested": "2099-01-01",
    }


def test_http_post_without_version_header_is_400() -> None:
    handler = StreamableHttpHandler(_server())
    # A legacy initialize from another client must not open the era for this one.
    assert _post(handler, _init()).status == 200
    resp = _post(handler, _bare("tools/list"))
    assert resp.status == 400
    assert resp.json()["error"]["code"] == HEADER_MISMATCH


def test_http_stateless_request_without_version_header_is_400() -> None:
    handler = StreamableHttpHandler(_server())
    body = {**_bare("tools/list"), "params": {"_meta": {PV: "2026-07-28", CAPS: {}}}}
    resp = _post(handler, body)
    assert resp.status == 400
    assert resp.json()["error"]["code"] == HEADER_MISMATCH


def test_http_legacy_header_serves_bare_request() -> None:
    handler = StreamableHttpHandler(_server())
    resp = _post(handler, _bare("tools/list"), MCP_Protocol_Version="2025-11-25")
    assert resp.status == 200
    assert "resultType" not in resp.json()["result"]


def test_http_unknown_version_header_is_400_unsupported() -> None:
    handler = StreamableHttpHandler(_server())
    resp = _post(handler, _bare("tools/list"), MCP_Protocol_Version="1999-01-01")
    assert resp.status == 400
    err = resp.json()["error"]
    assert err["code"] == UNSUPPORTED_PROTOCOL_VERSION
    assert err["data"]["requested"] == "1999-01-01"


def test_http_unsupported_version_in_header_and_meta_is_400() -> None:
    handler = StreamableHttpHandler(_server())
    body = {**_bare("tools/list"), "params": {"_meta": {PV: "2099-01-01", CAPS: {}}}}
    resp = _post(handler, body, MCP_Protocol_Version="2099-01-01")
    assert resp.status == 400
    assert resp.json()["error"]["code"] == UNSUPPORTED_PROTOCOL_VERSION


def test_http_initialize_needs_no_version_header() -> None:
    resp = _post(StreamableHttpHandler(_server()), _init())
    assert resp.status == 200 and resp.json()["result"]["protocolVersion"] == "2025-11-25"


def test_legacy_http_client_sends_its_version_header() -> None:
    handler = StreamableHttpHandler(_server())
    seen: list[HttpRequest] = []

    def opener(req: HttpRequest) -> HttpResponse:
        seen.append(req)
        return handler.handle(req)

    tr = HttpClientTransport("http://127.0.0.1/mcp", protocol_version="2025-11-25", opener=opener)
    tr(_init())
    resp = tr(_bare("tools/list", 2))
    assert resp is not None and resp["result"]["tools"][0]["name"] == "health"
    assert seen[-1].header("MCP-Protocol-Version") == "2025-11-25"
