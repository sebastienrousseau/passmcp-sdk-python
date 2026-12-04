# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""Streamable HTTP wire types and the 2026-07-28 routing-header checks."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from passmcp_sdk.types import (
    HEADER_MISMATCH,
    META_PROTOCOL_VERSION,
    REVISION_2026_07_28,
)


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
    except ValueError:
        # binascii.Error for bad Base64, a bare ValueError for non-ASCII
        # input, UnicodeDecodeError for bytes that are not UTF-8: all three
        # are ValueError, and all three mean the header does not decode.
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
