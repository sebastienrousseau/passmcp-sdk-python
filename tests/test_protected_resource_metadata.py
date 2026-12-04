# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""RFC 9728 Protected Resource Metadata served by StreamableHttpHandler."""

from __future__ import annotations

import json

import pytest

from passmcp_sdk import McpServer, OAuthError, ProtectedResourceMetadata, Tool
from passmcp_sdk.http_transport import HttpRequest, StreamableHttpHandler
from passmcp_sdk.oauth import parse_bearer_challenge, validate_protected_resource_metadata

RESOURCE = "https://mcp.example.com/mcp"
PRM = ProtectedResourceMetadata(
    resource=RESOURCE,
    authorization_servers=("https://auth.example.com",),
    scopes_supported=("mcp:read",),
)


def _handler(
    prm: ProtectedResourceMetadata | None = PRM, **kwargs: object
) -> StreamableHttpHandler:
    srv = McpServer(name="prm", version="0.0.11")
    health = Tool(name="health", description="Health", read_only_hint=True)
    srv.register_tool(health, lambda _a: "ok")
    return StreamableHttpHandler(
        srv,
        bearer_validator=lambda tok: tok == "valid-secret",
        protected_resource_metadata=prm,
        **kwargs,  # type: ignore[arg-type]
    )


@pytest.mark.parametrize(
    "path",
    [
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp?x=1",
    ],
)
def test_metadata_is_served_without_credentials(path: str) -> None:
    resp = _handler().handle(HttpRequest(method="GET", path=path))
    assert resp.status == 200
    assert resp.header("Content-Type") == "application/json"
    doc = json.loads(resp.body)
    assert doc == {
        "resource": RESOURCE,
        "authorization_servers": ["https://auth.example.com"],
        "scopes_supported": ["mcp:read"],
    }
    # The document a client fetches must pass the SDK's own client check.
    assert validate_protected_resource_metadata(resp.body, RESOURCE) == PRM


def test_metadata_is_served_to_a_cross_origin_client() -> None:
    # The document is public; a browser-based client sends its own Origin.
    resp = _handler().handle(
        HttpRequest(
            method="GET",
            path="/.well-known/oauth-protected-resource/mcp",
            headers={"Origin": "https://app.example.org"},
        )
    )
    assert resp.status == 200


def test_challenge_points_at_the_served_document() -> None:
    resp = _handler().handle(HttpRequest(method="POST", body=b"{}"))
    assert resp.status == 401
    challenge = parse_bearer_challenge(resp.header("WWW-Authenticate") or "")
    assert challenge.resource_metadata == (
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
    )


def test_explicit_metadata_url_is_kept() -> None:
    url = "https://mcp.example.com/.well-known/oauth-protected-resource/custom"
    resp = _handler(resource_metadata_url=url).handle(HttpRequest(method="POST", body=b"{}"))
    assert parse_bearer_challenge(resp.header("WWW-Authenticate") or "").resource_metadata == url


def test_other_paths_and_methods_still_need_credentials() -> None:
    handler = _handler()
    assert handler.handle(HttpRequest(method="GET", path="/mcp")).status == 401
    assert handler.handle(
        HttpRequest(method="POST", path="/.well-known/oauth-protected-resource/mcp")
    ).status == 401


def test_without_the_option_nothing_is_served() -> None:
    resp = _handler(prm=None).handle(
        HttpRequest(method="GET", path="/.well-known/oauth-protected-resource/mcp")
    )
    assert resp.status == 401


def test_invalid_metadata_is_refused_at_construction() -> None:
    with pytest.raises(OAuthError):
        _handler(prm=ProtectedResourceMetadata(resource=RESOURCE, authorization_servers=()))
    with pytest.raises(OAuthError):
        _handler(
            prm=ProtectedResourceMetadata(
                resource=RESOURCE, authorization_servers=("http://auth.example.com",)
            )
        )
