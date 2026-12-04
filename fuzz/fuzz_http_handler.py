# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""Fuzz StreamableHttpHandler.handle with arbitrary verbs, headers and bodies.

Input layout, so a seed is readable and the replay needs no Atheris: the first
byte picks the verb and whether the handler is protected; the rest splits at
the first blank line into header lines (`Name: value`) and the body.
"""

from __future__ import annotations

import json
import sys

from passmcp_sdk import McpServer, OriginGuard, Tool
from passmcp_sdk.http_transport import HttpRequest, StreamableHttpHandler
from passmcp_sdk.oauth import ProtectedResourceMetadata

_VERBS = ("POST", "GET", "DELETE", "PUT", "OPTIONS")
_STATUSES = frozenset({200, 202, 400, 401, 403, 404, 405})
_PRM = ProtectedResourceMetadata(
    resource="https://mcp.example.com/mcp",
    authorization_servers=("https://auth.example.com",),
)


def _handler(protected: bool) -> StreamableHttpHandler:
    srv = McpServer(name="fuzz", version="0.0.0")
    srv.register_tool(Tool(name="echo", read_only_hint=True), lambda _a: "ok")
    if not protected:
        return StreamableHttpHandler(srv)
    return StreamableHttpHandler(
        srv,
        origin_guard=OriginGuard(["https://app.example.com"]),
        bearer_validator=lambda tok: tok == "fuzz-token",
        protected_resource_metadata=_PRM,
    )


def _request(data: bytes) -> tuple[HttpRequest, bool]:
    selector = data[0] if data else 0
    head, _, body = data[1:].partition(b"\n\n")
    headers: dict[str, str] = {}
    for line in head.decode("utf-8", "replace").splitlines():
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip()] = value.strip()
    path = headers.pop("X-Fuzz-Path", "/mcp")
    verb = _VERBS[selector % len(_VERBS)]
    return HttpRequest(method=verb, headers=headers, body=body, path=path), bool(selector & 0x80)


def TestOneInput(data: bytes) -> None:
    req, protected = _request(data)
    resp = _handler(protected).handle(req)
    if resp.status not in _STATUSES:
        raise AssertionError(f"unexpected HTTP status {resp.status}")
    if resp.body and not isinstance(json.loads(resp.body), dict):
        raise AssertionError("response body is not a JSON object")


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
