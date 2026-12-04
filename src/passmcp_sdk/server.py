# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""Capability-gated MCP JSON-RPC 2.0 server with SEP-2164 and SEP-2549 conformance."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from passmcp_sdk.origin import OriginGuard as OriginGuard
from passmcp_sdk.schema import CacheHints, validate_object_schema
from passmcp_sdk.types import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    LEGACY_RESOURCE_NOT_FOUND,
    META_CLIENT_CAPABILITIES,
    META_PROTOCOL_VERSION,
    META_SERVER_INFO,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    REVISION_2026_07_28,
    SUPPORTED_REVISIONS,
    UNSUPPORTED_PROTOCOL_VERSION,
    CallToolResult,
    JsonRpcError,
    Prompt,
    PromptMessage,
    Resource,
    ResourceContent,
    ResourceTemplate,
    Tool,
)

_NO_CACHE = CacheHints(ttl_ms=0, cache_scope="private")

# Methods 2026-07-28 removed that this server implements for handshake clients.
_HANDSHAKE_METHODS = frozenset({"initialize", "ping"})

ToolHandler = Callable[[dict[str, Any]], Any]
ResourceHandler = Callable[[str], Any]
PromptHandler = Callable[[dict[str, str]], Any]


def _rpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _is_valid_envelope(req: Mapping[str, Any]) -> bool:
    method = req.get("method")
    return req.get("jsonrpc") == "2.0" and isinstance(method, str) and bool(method.strip())


def _format_tool_output(tool: Tool, output: Any) -> dict[str, Any]:
    if isinstance(output, CallToolResult):
        return output.to_wire()
    if isinstance(output, str):
        return {"content": [{"type": "text", "text": output}]}
    if isinstance(output, Mapping):
        result = dict(output)
        if "content" not in result and tool.output_schema is not None:
            return {
                "content": [{"type": "text", "text": json.dumps(result, sort_keys=True)}],
                "structuredContent": result,
            }
        return result
    raise TypeError("Tool handler must return str, CallToolResult, or Mapping")


def _format_resource_output(uri: str, mime_type: str, output: Any) -> dict[str, Any]:
    if isinstance(output, str):
        return {"contents": [{"uri": uri, "mimeType": mime_type, "text": output}]}
    if isinstance(output, ResourceContent):
        return {"contents": [output.to_wire()]}
    if isinstance(output, list) and all(isinstance(x, ResourceContent) for x in output):
        return {"contents": [x.to_wire() for x in output]}
    if isinstance(output, Mapping):
        return dict(output)
    raise TypeError("Resource handler must return str, ResourceContent, list, or Mapping")


def _format_prompt_output(description: str, output: Any) -> dict[str, Any]:
    if isinstance(output, str):
        msg = PromptMessage(role="user", text=output).to_wire()
        res: dict[str, Any] = {"messages": [msg]}
        if description:
            res["description"] = description
        return res
    if isinstance(output, list) and all(isinstance(x, PromptMessage) for x in output):
        res = {"messages": [x.to_wire() for x in output]}
        if description:
            res["description"] = description
        return res
    if isinstance(output, Mapping):
        return dict(output)
    raise TypeError("Prompt handler must return str, list[PromptMessage], or Mapping")


class McpServer:
    """Capability-derived JSON-RPC 2.0 MCP server across 2025-06-18 .. 2026-07-28."""

    def __init__(
        self,
        name: str,
        version: str,
        *,
        revision: str = REVISION_2026_07_28,
        cache_hints: CacheHints | None = None,
        origin_guard: OriginGuard | None = None,
        instructions: str | None = None,
        supported_versions: Sequence[str] | None = None,
    ) -> None:
        if not name.strip() or not version.strip():
            raise ValueError("McpServer name and version must be non-empty")
        if revision not in SUPPORTED_REVISIONS:
            raise ValueError(f"Unsupported MCP revision: {revision!r}")
        self.name = name
        self.version = version
        self.revision = revision
        self.cache_hints = cache_hints
        self.origin_guard = origin_guard
        self.instructions = instructions
        self.supported_versions: tuple[str, ...] = (
            tuple(supported_versions)
            if supported_versions is not None
            else SUPPORTED_REVISIONS
            if revision == REVISION_2026_07_28
            else (revision,)
        )
        self._tools: dict[str, tuple[Tool, ToolHandler]] = {}
        self._resources: dict[str, tuple[Resource, ResourceHandler]] = {}
        self._templates: dict[str, ResourceTemplate] = {}
        self._prompts: dict[str, tuple[Prompt, PromptHandler]] = {}
        # Set once a client opens with initialize when this server is the
        # whole connection (stdio, in-process). HTTP passes the era per
        # request instead, because one server answers many clients there.
        self._legacy_opened = False

    def register_tool(self, tool: Tool, handler: ToolHandler) -> None:
        """Register a tool and enable the tools capability."""
        self._tools[tool.name] = (tool, handler)

    def register_resource(self, resource: Resource, handler: ResourceHandler) -> None:
        """Register a readable resource and enable the resources capability."""
        self._resources[resource.uri] = (resource, handler)

    def register_resource_template(self, template: ResourceTemplate) -> None:
        """Register a resource URI template and enable the resources capability."""
        self._templates[template.uri_template] = template

    def register_prompt(self, prompt: Prompt, handler: PromptHandler) -> None:
        """Register a prompt template and enable the prompts capability."""
        self._prompts[prompt.name] = (prompt, handler)

    def capabilities(self) -> dict[str, Any]:
        """Derive MCP server capabilities strictly from registered handlers."""
        caps: dict[str, Any] = {}
        if self._tools:
            caps["tools"] = {}
        if self._resources or self._templates:
            caps["resources"] = {}
        if self._prompts:
            caps["prompts"] = {}
        return caps

    def _with_list_meta(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.revision != REVISION_2026_07_28:
            return payload
        # SEP-2549 requires ttlMs and cacheScope; unconfigured means "do not cache".
        hints = self.cache_hints if self.cache_hints is not None else _NO_CACHE
        return hints.apply_to_list(payload)

    def _handle_initialize(self, params: Mapping[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        negotiated = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_REVISIONS
            else self.revision
        )
        res: dict[str, Any] = {
            "protocolVersion": negotiated,
            "capabilities": self.capabilities(),
            "serverInfo": {"name": self.name, "version": self.version},
        }
        if self.instructions:
            res["instructions"] = self.instructions
        return res

    def _handle_discover(self) -> dict[str, Any]:
        if self.revision != REVISION_2026_07_28:
            raise JsonRpcError(METHOD_NOT_FOUND, "Method not found: server/discover")
        caps = self.capabilities()
        info = {"name": self.name, "version": self.version}
        res: dict[str, Any] = {
            "resultType": "complete",
            "protocolVersion": self.revision,
            "supportedVersions": list(self.supported_versions),
            "serverInfo": info,
            "capabilities": caps,
            "_meta": {META_SERVER_INFO: dict(info)},
        }
        if "tools" in caps:
            res["tools"] = [tool.to_wire() for tool, _ in self._tools.values()]
        if "resources" in caps:
            res["resources"] = [item.to_wire() for item, _ in self._resources.values()]
            res["resourceTemplates"] = [tpl.to_wire() for tpl in self._templates.values()]
        if "prompts" in caps:
            res["prompts"] = [prompt.to_wire() for prompt, _ in self._prompts.values()]
        if self.instructions:
            res["instructions"] = self.instructions
        return self._with_list_meta(res)

    def _handle_tools_list(self) -> dict[str, Any]:
        if not self._tools:
            raise JsonRpcError(METHOD_NOT_FOUND, "Method not found: tools/list")
        return self._with_list_meta({"tools": [t.to_wire() for t, _ in self._tools.values()]})

    def _handle_tools_call(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if not self._tools:
            raise JsonRpcError(METHOD_NOT_FOUND, "Method not found: tools/call")
        name = params.get("name")
        if not isinstance(name, str) or not name.strip():
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: missing tool name")
        raw_args = params.get("arguments", {})
        if not isinstance(raw_args, Mapping):
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: arguments must be an object")
        entry = self._tools.get(name)
        if entry is None:
            raise JsonRpcError(INVALID_PARAMS, f"Unknown tool: {name}", {"name": name})
        tool, handler = entry
        validate_object_schema(tool.input_schema, raw_args)
        return _format_tool_output(tool, handler(dict(raw_args)))

    def _handle_resources_list(self) -> dict[str, Any]:
        if not self._resources and not self._templates:
            raise JsonRpcError(METHOD_NOT_FOUND, "Method not found: resources/list")
        return self._with_list_meta(
            {"resources": [r.to_wire() for r, _ in self._resources.values()]}
        )

    def _handle_templates_list(self) -> dict[str, Any]:
        if not self._resources and not self._templates:
            raise JsonRpcError(METHOD_NOT_FOUND, "Method not found: resources/templates/list")
        return self._with_list_meta(
            {"resourceTemplates": [tpl.to_wire() for tpl in self._templates.values()]}
        )

    def _handle_resources_read(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if not self._resources and not self._templates:
            raise JsonRpcError(METHOD_NOT_FOUND, "Method not found: resources/read")
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: missing resource uri")
        entry = self._resources.get(uri)
        if entry is None:
            code = (
                INVALID_PARAMS
                if self.revision == REVISION_2026_07_28
                else LEGACY_RESOURCE_NOT_FOUND
            )
            raise JsonRpcError(code, f"Resource not found: {uri}", {"uri": uri})
        resource, handler = entry
        return self._with_list_meta(
            _format_resource_output(uri, resource.mime_type, handler(uri))
        )

    def _handle_prompts_list(self) -> dict[str, Any]:
        if not self._prompts:
            raise JsonRpcError(METHOD_NOT_FOUND, "Method not found: prompts/list")
        return self._with_list_meta({"prompts": [p.to_wire() for p, _ in self._prompts.values()]})

    def _handle_prompts_get(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if not self._prompts:
            raise JsonRpcError(METHOD_NOT_FOUND, "Method not found: prompts/get")
        name = params.get("name")
        if not isinstance(name, str) or not name.strip():
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: missing prompt name")
        raw_args = params.get("arguments", {})
        if raw_args is None:
            raw_args = {}
        if not isinstance(raw_args, Mapping):
            raise JsonRpcError(INVALID_PARAMS, "Invalid params: arguments must be an object")
        entry = self._prompts.get(name)
        if entry is None:
            raise JsonRpcError(INVALID_PARAMS, f"Unknown prompt: {name}", {"name": name})
        prompt, handler = entry
        args: dict[str, str] = {}
        for key, val in raw_args.items():
            if not isinstance(val, str):
                raise JsonRpcError(INVALID_PARAMS, f"Prompt argument {key!r} must be a string")
            args[str(key)] = val
        for arg in prompt.arguments:
            if arg.required and (arg.name not in args or not args[arg.name].strip()):
                raise JsonRpcError(
                    INVALID_PARAMS,
                    f"Missing required prompt argument: {arg.name}",
                    {"argument": arg.name},
                )
        return _format_prompt_output(prompt.description, handler(args))

    def _accepts_handshake_revisions(self) -> bool:
        if self.revision != REVISION_2026_07_28:
            return True
        return any(v != REVISION_2026_07_28 for v in self.supported_versions)

    def _is_stateless_request(
        self, method: str, params: Mapping[str, Any], legacy: bool | None = None
    ) -> bool:
        if self.revision != REVISION_2026_07_28:
            return False
        meta = params.get("_meta")
        if isinstance(meta, Mapping) and META_PROTOCOL_VERSION in meta:
            return True
        if method == "server/discover" or not self._accepts_handshake_revisions():
            return True
        # A request without _meta is legacy only for a client that opened
        # with initialize; anything else is a modern request missing _meta.
        opened = self._legacy_opened if legacy is None else legacy
        return not (method == "initialize" or opened)

    def _unsupported_version(self, meta: Mapping[str, Any]) -> JsonRpcError | None:
        requested = meta.get(META_PROTOCOL_VERSION)
        if not isinstance(requested, str) or requested in self.supported_versions:
            return None
        return JsonRpcError(
            UNSUPPORTED_PROTOCOL_VERSION,
            "Unsupported protocol version",
            {"supported": list(self.supported_versions), "requested": requested},
        )

    def request_meta_error(
        self, method: str, params: Mapping[str, Any], *, legacy: bool | None = None
    ) -> JsonRpcError | None:
        """Return the error for a 2026-07-28 request whose _meta is unusable.

        A request is held to the stateless revision when its ``_meta`` names a
        protocol version, when it is ``server/discover``, when the server
        declares no handshake revision, or when the client did not open with
        ``initialize`` (``legacy`` says so per request; ``None`` uses this
        server's own record of an ``initialize``). Incomplete ``_meta`` is
        -32602; a version the server does not implement is -32022.
        """
        if not self._is_stateless_request(method, params, legacy):
            return None
        raw_meta = params.get("_meta")
        meta: Mapping[str, Any] = raw_meta if isinstance(raw_meta, Mapping) else {}
        unsupported = self._unsupported_version(meta)
        if unsupported is not None:
            return unsupported
        missing = []
        if not isinstance(meta.get(META_PROTOCOL_VERSION), str):
            missing.append(META_PROTOCOL_VERSION)
        if not isinstance(meta.get(META_CLIENT_CAPABILITIES), Mapping):
            missing.append(META_CLIENT_CAPABILITIES)
        if not missing:
            return None
        return JsonRpcError(
            INVALID_PARAMS,
            "Invalid params: _meta is missing " + ", ".join(missing),
            {"missing": missing},
        )

    def _stamp_result(self, result: dict[str, Any]) -> None:
        """Add the 2026-07-28 resultType and the serverInfo _meta to a result."""
        result.setdefault("resultType", "complete")
        raw_meta = result.get("_meta")
        meta = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
        meta.setdefault(META_SERVER_INFO, {"name": self.name, "version": self.version})
        result["_meta"] = meta

    def _respond(
        self, req_id: Any, method: str, params: Mapping[str, Any], legacy: bool | None
    ) -> dict[str, Any]:
        try:
            target = self._route(method, params)
            meta_err = self.request_meta_error(method, params, legacy=legacy)
            if meta_err is not None:
                raise meta_err
            result = target()
            if self._is_stateless_request(method, params, legacy):
                self._stamp_result(result)
            elif method == "initialize" and legacy is None:
                self._legacy_opened = True
            return _rpc_result(req_id, result)
        except JsonRpcError as exc:
            return _rpc_error(req_id, exc.code, exc.message, exc.data)
        except Exception as exc:  # noqa: BLE001
            return _rpc_error(req_id, INTERNAL_ERROR, f"Internal error: {exc}")

    def _route(
        self, method: str, params: Mapping[str, Any]
    ) -> Callable[[], dict[str, Any]]:
        routes: dict[str, Callable[[], dict[str, Any]]] = {
            "initialize": lambda: self._handle_initialize(params),
            "ping": lambda: {},
            "server/discover": self._handle_discover,
            "tools/list": self._handle_tools_list,
            "tools/call": lambda: self._handle_tools_call(params),
            "resources/list": self._handle_resources_list,
            "resources/templates/list": self._handle_templates_list,
            "resources/read": lambda: self._handle_resources_read(params),
            "prompts/list": self._handle_prompts_list,
            "prompts/get": lambda: self._handle_prompts_get(params),
        }
        if method in _HANDSHAKE_METHODS and not self._accepts_handshake_revisions():
            # Removed in 2026-07-28; only a server still declaring an older
            # revision in supportedVersions may answer them.
            routes.pop(method)
        target = routes.get(method)
        if target is None:
            raise JsonRpcError(METHOD_NOT_FOUND, f"Method not found: {method}")
        return target

    def handle_request(self, req: Any, *, legacy: bool | None = None) -> dict[str, Any] | None:
        """Dispatch a decoded JSON-RPC 2.0 request dict; returns None for notifications.

        ``legacy`` tells a 2026-07-28 server whether a request without
        ``_meta`` comes from a client that opened with ``initialize``. Leave it
        ``None`` when this server is the whole connection (stdio, in-process):
        the server then remembers its own ``initialize``.
        """
        if not isinstance(req, Mapping):
            return _rpc_error(None, INVALID_REQUEST, "Invalid Request")
        has_id = "id" in req
        req_id = req.get("id")
        method = req.get("method")
        if not _is_valid_envelope(req) or not isinstance(method, str):
            return _rpc_error(req_id, INVALID_REQUEST, "Invalid Request")
        raw_params = req.get("params")
        if raw_params is not None and not isinstance(raw_params, Mapping):
            if not has_id:
                return None
            return _rpc_error(req_id, INVALID_PARAMS, "Invalid params: expected object")
        params: Mapping[str, Any] = raw_params if raw_params is not None else {}
        if not has_id:
            return None
        if method == "notifications/initialized":
            return _rpc_result(req_id, {})
        return self._respond(req_id, method, params, legacy)

    def handle_json(self, raw: bytes | str) -> str | None:
        """Parse and dispatch a raw JSON-RPC 2.0 payload; returns None for notifications."""
        try:
            text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
            decoded = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return json.dumps(_rpc_error(None, PARSE_ERROR, "Parse error"))
        response = self.handle_request(decoded)
        return json.dumps(response) if response is not None else None

    def handle_http(
        self, raw: bytes | str, *, origin: str | None = None
    ) -> tuple[int, str | None]:
        """Validate HTTP Origin (when configured) and dispatch a Streamable HTTP payload."""
        if self.origin_guard is not None and not self.origin_guard.is_allowed(origin):
            body = json.dumps(_rpc_error(None, INVALID_REQUEST, "Forbidden Origin"))
            return 403, body
        response_json = self.handle_json(raw)
        if response_json is None:
            return 202, None
        return 200, response_json
