# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com>
# SPDX-License-Identifier: Apache-2.0

"""Streamable HTTP server handler and client transport for MCP 2025-06-18 .. 2026-07-28."""

from __future__ import annotations

import base64
import binascii
import json
import secrets
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import urlsplit

from passmcp_sdk.oauth import (
    ProtectedResourceMetadata,
    build_bearer_challenge,
    protected_resource_metadata_urls,
    validate_protected_resource_metadata,
)
from passmcp_sdk.server import McpServer, OriginGuard
from passmcp_sdk.types import (
    HEADER_MISMATCH,
    INVALID_PARAMS,
    INVALID_REQUEST,
    META_PROTOCOL_VERSION,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    REVISION_2026_07_28,
    JsonRpcError,
)

BearerValidator = Callable[[str], bool]
HttpOpener = Callable[["HttpRequest"], "HttpResponse"]


@dataclass(frozen=True)
class HttpRequest:
    """Pure in-memory Streamable HTTP request representation."""

    method: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""
    path: str = "/mcp"

    def header(self, name: str) -> str | None:
        target = name.lower()
        for key, val in self.headers.items():
            if key.lower() == target:
                return val
        return None


@dataclass(frozen=True)
class HttpResponse:
    """Pure in-memory Streamable HTTP response representation."""

    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str) -> str | None:
        target = name.lower()
        for key, val in self.headers.items():
            if key.lower() == target:
                return val
        return None

    def json(self) -> dict[str, Any]:
        decoded = json.loads(self.body.decode("utf-8"))
        if not isinstance(decoded, dict):
            raise ValueError("HTTP response JSON is not an object")
        return decoded


def _json_response(
    status: int, payload: Mapping[str, Any], extra_headers: Mapping[str, str] | None = None
) -> HttpResponse:
    headers = {"Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    return HttpResponse(
        status=status,
        headers=headers,
        body=json.dumps(payload).encode("utf-8"),
    )


def _rpc_err_body(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _extract_bearer_token(auth_header: str | None) -> str | None:
    if auth_header is None:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return None
    return parts[1].strip()


# Methods whose target name or URI the 2026-07-28 binding mirrors into Mcp-Name.
_NAME_FIELDS = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
_B64_PREFIX = "=?base64?"
_B64_SUFFIX = "?="


def _header_safe(value: str) -> bool:
    if value.startswith(_B64_PREFIX) and value.endswith(_B64_SUFFIX):
        return False
    if value != value.strip(" \t"):
        return False
    return all(ch == "\t" or 0x20 <= ord(ch) <= 0x7E for ch in value)


def encode_header_value(value: str) -> str:
    """Render a value for an MCP header, Base64-sentinel-encoding unsafe ones."""
    if _header_safe(value):
        return value
    return _B64_PREFIX + base64.b64encode(value.encode("utf-8")).decode("ascii") + _B64_SUFFIX


def decode_header_value(value: str) -> str | None:
    """Reverse encode_header_value; None when a sentinel value does not decode."""
    if not (value.startswith(_B64_PREFIX) and value.endswith(_B64_SUFFIX)):
        return value
    inner = value[len(_B64_PREFIX) : -len(_B64_SUFFIX)]
    try:
        return base64.b64decode(inner, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None


def _target_name(decoded: Mapping[str, Any]) -> str | None:
    field_name = _NAME_FIELDS.get(str(decoded.get("method")))
    params = decoded.get("params")
    if field_name is None or not isinstance(params, Mapping):
        return None
    value = params.get(field_name)
    return value if isinstance(value, str) else None


def _check_name_header(req: HttpRequest, decoded: Any) -> HttpResponse | None:
    name_hdr = req.header("Mcp-Name")
    if name_hdr is None or not isinstance(decoded, Mapping):
        return None
    if decode_header_value(name_hdr) == _target_name(decoded):
        return None
    return _json_response(
        400,
        _rpc_err_body(decoded.get("id"), HEADER_MISMATCH, "Mcp-Name header disagrees with body"),
    )


def _check_method_header(req: HttpRequest, body: Mapping[str, Any]) -> HttpResponse | None:
    method_hdr = req.header("MCP-Method")
    if method_hdr is None or method_hdr == body.get("method"):
        return None
    return _json_response(
        400,
        _rpc_err_body(
            body.get("id"), HEADER_MISMATCH, "MCP-Method header disagrees with body method"
        ),
    )


def _check_version_header(req: HttpRequest, body: Mapping[str, Any]) -> HttpResponse | None:
    proto_hdr = req.header("MCP-Protocol-Version")
    params = body.get("params")
    meta = params.get("_meta") if isinstance(params, Mapping) else None
    body_ver = meta.get(META_PROTOCOL_VERSION) if isinstance(meta, Mapping) else None
    if proto_hdr is None or not isinstance(body_ver, str) or body_ver == proto_hdr:
        return None
    return _json_response(
        400,
        _rpc_err_body(body.get("id"), HEADER_MISMATCH, "MCP-Protocol-Version disagrees with _meta"),
    )


def _check_stateless_headers(req: HttpRequest, decoded: Any) -> HttpResponse | None:
    if (
        req.header("MCP-Protocol-Version") != REVISION_2026_07_28
        and req.header("MCP-Method") is None
        and req.header("Mcp-Name") is None
    ):
        return None
    body: Mapping[str, Any] = decoded if isinstance(decoded, Mapping) else {}
    return (
        _check_method_header(req, body)
        or _check_version_header(req, body)
        or _check_name_header(req, decoded)
    )


def _is_meta_error(server: McpServer, decoded: Mapping[str, Any]) -> bool:
    """Report whether a -32602 answer was the 2026-07-28 missing-_meta refusal."""
    method = decoded.get("method")
    params = decoded.get("params")
    if not isinstance(method, str) or not isinstance(params, Mapping | None):
        return False
    return server.request_meta_error(method, params or {}) is not None


def _rpc_http_status(server: McpServer, decoded: Any, rpc_resp: Mapping[str, Any]) -> int:
    err = rpc_resp.get("error")
    if server.revision != REVISION_2026_07_28 or not isinstance(err, Mapping):
        return 200
    if err.get("code") == METHOD_NOT_FOUND:
        return 404
    # The route exists (else -32601) and _meta is checked before any handler
    # runs, so a -32602 here with incomplete _meta is that refusal: HTTP 400.
    if err.get("code") == INVALID_PARAMS and _is_meta_error(server, decoded):
        return 400
    return 200


class StreamableHttpHandler:
    """Conforming Streamable HTTP processor with OriginGuard, Bearer auth, and sessions."""

    def __init__(
        self,
        server: McpServer,
        *,
        origin_guard: OriginGuard | None = None,
        bearer_validator: BearerValidator | None = None,
        resource_metadata_url: str = "",
        required_scope: str = "",
        enable_sessions: bool | None = None,
        protected_resource_metadata: ProtectedResourceMetadata | None = None,
    ) -> None:
        self.server = server
        self.origin_guard = origin_guard if origin_guard is not None else server.origin_guard
        self.bearer_validator = bearer_validator
        self.protected_resource_metadata = protected_resource_metadata
        self._prm_paths: frozenset[str] = frozenset()
        if protected_resource_metadata is not None:
            # Refuse a document no conforming client would accept, at startup
            # rather than on the first client's discovery.
            prm = protected_resource_metadata
            validate_protected_resource_metadata(prm.to_json(), prm.resource)
            urls = protected_resource_metadata_urls(prm.resource)
            self._prm_paths = frozenset(urlsplit(u).path for u in urls)
            resource_metadata_url = resource_metadata_url or urls[0]
        self.resource_metadata_url = resource_metadata_url
        self.required_scope = required_scope
        self.enable_sessions = (
            enable_sessions
            if enable_sessions is not None
            else (server.revision != REVISION_2026_07_28)
        )
        self._sessions: set[str] = set()

    def _serve_metadata(self, req: HttpRequest) -> HttpResponse | None:
        """Answer a GET for the RFC 9728 document at its well-known paths.

        The document is public by definition: it is what an unauthenticated
        client reads to learn where to get a token, so it is served before the
        bearer check. It is served before the Origin check too, because a
        browser-based client fetches it cross-origin and it carries nothing a
        DNS-rebinding page could not read from the public endpoint.
        """
        prm = self.protected_resource_metadata
        if prm is None or req.method.upper() != "GET":
            return None
        if urlsplit(req.path).path not in self._prm_paths:
            return None
        return HttpResponse(
            status=200, headers={"Content-Type": "application/json"}, body=prm.to_json()
        )

    def _authenticate(self, req: HttpRequest) -> HttpResponse | None:
        if self.bearer_validator is None:
            return None
        token = _extract_bearer_token(req.header("Authorization"))
        if token is not None and self.bearer_validator(token):
            return None
        challenge = build_bearer_challenge(
            resource_metadata=self.resource_metadata_url,
            scope=self.required_scope,
            error="invalid_token" if token is not None else "",
        )
        return _json_response(
            401,
            _rpc_err_body(None, INVALID_REQUEST, "Unauthorized"),
            {"WWW-Authenticate": challenge},
        )

    def _check_session(
        self, req: HttpRequest, decoded: Any
    ) -> tuple[HttpResponse | None, dict[str, str]]:
        if not self.enable_sessions:
            return None, {}
        method = decoded.get("method") if isinstance(decoded, Mapping) else None
        req_id = decoded.get("id") if isinstance(decoded, Mapping) else None
        sid = req.header("Mcp-Session-Id")
        if method == "initialize":
            new_sid = secrets.token_urlsafe(24)
            self._sessions.add(new_sid)
            return None, {"Mcp-Session-Id": new_sid}
        if sid is not None and sid not in self._sessions:
            err_resp = _json_response(
                404, _rpc_err_body(req_id, INVALID_REQUEST, "Unknown session")
            )
            return err_resp, {}
        return None, ({"Mcp-Session-Id": sid} if sid else {})

    def handle(self, req: HttpRequest) -> HttpResponse:
        """Process an HttpRequest in-memory and return an HttpResponse."""
        metadata = self._serve_metadata(req)
        if metadata is not None:
            return metadata
        if self.origin_guard is not None and not self.origin_guard.is_allowed(req.header("Origin")):
            return _json_response(403, _rpc_err_body(None, INVALID_REQUEST, "Forbidden Origin"))
        auth_err = self._authenticate(req)
        if auth_err is not None:
            return auth_err
        if req.method.upper() != "POST":
            return _json_response(
                405,
                _rpc_err_body(None, INVALID_REQUEST, "Method Not Allowed"),
                {"Allow": "POST"},
            )
        try:
            decoded = json.loads(req.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _json_response(400, _rpc_err_body(None, PARSE_ERROR, "Parse error"))
        mismatch = _check_stateless_headers(req, decoded)
        if mismatch is not None:
            return mismatch
        sess_err, resp_headers = self._check_session(req, decoded)
        if sess_err is not None:
            return sess_err
        rpc_resp = self.server.handle_request(decoded)
        if rpc_resp is None:
            return HttpResponse(status=202, headers=resp_headers, body=b"")
        status = _rpc_http_status(self.server, decoded, rpc_resp)
        return _json_response(status, rpc_resp, resp_headers)

    def to_wsgi(self) -> Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]]:
        """Adapt this StreamableHttpHandler to a PEP 3333 WSGI application callable."""

        def _app(
            environ: dict[str, Any], start_response: Callable[[str, list[tuple[str, str]]], Any]
        ) -> Iterable[bytes]:
            headers: dict[str, str] = {}
            for key, val in environ.items():
                if key.startswith("HTTP_"):
                    headers[key[5:].replace("_", "-")] = str(val)
            if "CONTENT_TYPE" in environ:
                headers["Content-Type"] = str(environ["CONTENT_TYPE"])
            length = int(environ.get("CONTENT_LENGTH") or 0)
            body = environ["wsgi.input"].read(length) if length > 0 else b""
            resp = self.handle(
                HttpRequest(
                    method=str(environ.get("REQUEST_METHOD", "GET")),
                    headers=headers,
                    body=body,
                    path=str(environ.get("PATH_INFO", "/mcp")),
                )
            )
            start_response(f"{resp.status} MCP", list(resp.headers.items()))
            return [resp.body]

        return _app

    def make_request_handler(self) -> type[BaseHTTPRequestHandler]:
        """Return a stdlib BaseHTTPRequestHandler subclass bound to this handler."""
        parent = self

        class _BoundHandler(BaseHTTPRequestHandler):
            def _dispatch_http(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                hdrs = {k: v for k, v in self.headers.items()}
                resp = parent.handle(
                    HttpRequest(method=self.command, headers=hdrs, body=raw, path=self.path)
                )
                self.send_response(resp.status)
                for k, v in resp.headers.items():
                    self.send_header(k, v)
                self.end_headers()
                if resp.body:
                    self.wfile.write(resp.body)

            do_POST = _dispatch_http  # noqa: N815
            do_GET = _dispatch_http  # noqa: N815
            do_DELETE = _dispatch_http  # noqa: N815

            def log_message(self, _format: str, *_args: object) -> None:
                return

        return _BoundHandler


def _urllib_opener(timeout: float = 10.0) -> HttpOpener:
    def _open(req: HttpRequest) -> HttpResponse:
        ureq = urllib.request.Request(
            req.path, data=req.body, headers=dict(req.headers), method=req.method
        )
        try:
            with urllib.request.urlopen(ureq, timeout=timeout) as resp:  # noqa: S310
                return HttpResponse(
                    status=resp.status, headers=dict(resp.headers.items()), body=resp.read()
                )
        except urllib.error.HTTPError as exc:
            return HttpResponse(
                status=exc.code,
                headers=dict(exc.headers.items()) if exc.headers else {},
                body=exc.read(),
            )

    return _open


class HttpClientTransport:
    """Streamable HTTP client transport supporting Bearer tokens, sessions, and mirrored headers."""

    def __init__(
        self,
        endpoint: str,
        *,
        bearer_token: str | None = None,
        protocol_version: str | None = REVISION_2026_07_28,
        headers: Mapping[str, str] | None = None,
        opener: HttpOpener | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.endpoint = endpoint
        self.bearer_token = bearer_token
        self.protocol_version = protocol_version
        self._extra_headers = dict(headers) if headers else {}
        self._opener = opener if opener is not None else _urllib_opener(timeout=timeout)
        self.session_id: str | None = None

    def _headers_for(self, payload: dict[str, Any]) -> dict[str, str]:
        hdrs: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self._extra_headers,
        }
        if self.bearer_token:
            hdrs["Authorization"] = f"Bearer {self.bearer_token}"
        if self.session_id:
            hdrs["Mcp-Session-Id"] = self.session_id
        method = payload.get("method")
        if self.protocol_version == REVISION_2026_07_28 and isinstance(method, str):
            hdrs["MCP-Protocol-Version"] = REVISION_2026_07_28
            hdrs["MCP-Method"] = method
            target = _target_name(payload)
            if target is not None:
                hdrs["Mcp-Name"] = encode_header_value(target)
        return hdrs

    def __call__(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        hdrs = self._headers_for(payload)
        resp = self._opener(
            HttpRequest(
                method="POST",
                headers=hdrs,
                body=json.dumps(payload).encode("utf-8"),
                path=self.endpoint,
            )
        )
        sid = resp.header("Mcp-Session-Id")
        if sid:
            self.session_id = sid
        if resp.status in {202, 204} or not resp.body:
            if resp.status >= 400:
                raise JsonRpcError(
                    INVALID_REQUEST,
                    f"HTTP {resp.status}",
                    {"status": resp.status, "wwwAuthenticate": resp.header("WWW-Authenticate")},
                )
            return None
        decoded = json.loads(resp.body.decode("utf-8"))
        if not isinstance(decoded, dict):
            raise JsonRpcError(INVALID_REQUEST, "Invalid JSON-RPC response envelope")
        return decoded
