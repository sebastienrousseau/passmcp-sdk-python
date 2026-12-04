# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""Inputs the fuzz targets in fuzz/ found to escape as stray exceptions."""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest

from passmcp_sdk import HEADER_MISMATCH, McpServer, Tool
from passmcp_sdk.http_transport import HttpRequest, StreamableHttpHandler
from passmcp_sdk.http_wire import decode_header_value
from passmcp_sdk.oauth import (
    OAuthError,
    ProtectedResourceMetadata,
    authorization_server_metadata_url,
    protected_resource_metadata_urls,
    validate_protected_resource_metadata,
)

META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
}


def _server() -> McpServer:
    srv = McpServer(name="fz", version="0.0.11")
    srv.register_tool(Tool(name="echo", read_only_hint=True), lambda _a: "ok")
    return srv


def test_non_ascii_base64_sentinel_does_not_decode() -> None:
    assert decode_header_value("=?base64?ZWNobw=\x83\x8c=?=") is None


def test_non_ascii_mcp_name_is_header_mismatch() -> None:
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "echo", "arguments": {}, "_meta": META},
    }
    resp = StreamableHttpHandler(_server()).handle(
        HttpRequest(
            method="POST",
            headers={
                "MCP-Protocol-Version": "2026-07-28",
                "MCP-Method": "tools/call",
                "Mcp-Name": "=?base64?ZWNobw=\x83?=",
            },
            body=json.dumps(body).encode(),
        )
    )
    assert resp.status == 400 and resp.json()["error"]["code"] == HEADER_MISMATCH


def test_unparsable_path_is_not_the_metadata_document() -> None:
    prm = ProtectedResourceMetadata(
        resource="https://mcp.example.com/mcp",
        authorization_servers=("https://auth.example.com",),
    )
    handler = StreamableHttpHandler(
        _server(), bearer_validator=lambda _t: False, protected_resource_metadata=prm
    )
    assert handler.handle(HttpRequest(method="GET", path="//[x")).status == 401


@pytest.mark.parametrize(
    "call",
    [
        lambda: protected_resource_metadata_urls("https://[mcp].example.com/mcp"),
        lambda: authorization_server_metadata_url("https://auth.examp\x96e\r].co%e/tenant"),
        lambda: validate_protected_resource_metadata(
            json.dumps(
                {
                    "resource": "httphttp://[s]://mcp.example.com/cp",
                    "authorization_servers": ["https://auth.example.com"],
                }
            ),
            "https://mcp.example.com/mcp",
        ),
    ],
)
def test_malformed_url_is_an_oauth_error(call: Callable[[], object]) -> None:
    with pytest.raises(OAuthError):
        call()
