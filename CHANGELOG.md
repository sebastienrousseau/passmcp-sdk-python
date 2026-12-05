<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

All notable changes to passmcp-sdk-python are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions are
[Semantic Versioning](https://semver.org/) shaped.

**This repository carries passmcp's version.** It is in lockstep with
[passmcp](https://github.com/sebastienrousseau/passmcp) ([ADR 0013](https://github.com/sebastienrousseau/passmcp/blob/main/docs/adr/0013-language-sdks-are-apache-satellites.md)):
it starts at `Status: Unreleased` on `feat/v0.0.10` and joins the family
release stream with its first signed tag.

## [Unreleased]

## [0.0.11] - 2026-12-03

### Added

- **RFC 9728 metadata served by `StreamableHttpHandler`**: pass
  `protected_resource_metadata=ProtectedResourceMetadata(...)` and the handler
  answers `GET` at the document's well-known paths without credentials or an
  Origin check, and its `401` challenge points at it unless
  `resource_metadata_url` names another location. The document is validated
  when the handler is built. Before, a protected server's own challenge named
  a URL the handler refused with `401`, so clients could not discover its
  authorization server.
  `ProtectedResourceMetadata.to_json()` serializes the document.
- **PyPI publishing**: a `v*` tag now also builds the `passmcp-sdk` sdist
  and wheel and publishes them to PyPI with trusted publishing (no stored
  token), from the `pypi` job of `release.yml` in the `pypi` environment.
  The sdist carries `testdata/`, `examples/` and `fuzz/`, so its test suite
  runs from the unpacked archive; the wheel holds only the package.
- **Fuzzing with ClusterFuzzLite**: Atheris targets for JSON-RPC dispatch,
  the Streamable HTTP handler and the OAuth parsers (`fuzz/`), built with
  OSS-Fuzz's Python builder and run for five minutes on every pull request.
  `make test` replays their seed corpora without Atheris. CI-only: the package
  still has no dependencies ([ADR 0002](docs/adr/0002-ci-fuzzing-and-provenance-dependencies.md)).

### Fixed

- **Request `_meta` is required on `2026-07-28`**: a request that names
  `io.modelcontextprotocol/protocolVersion` in `params._meta`, any
  `server/discover`, and every request to a server that declares no older
  revision must also carry `io.modelcontextprotocol/clientCapabilities`, or it
  is refused with `-32602` (HTTP `400`). `McpClient` now sends both keys on
  every request.
- **Legacy semantics only after `initialize`**: a server that still declares
  2025-era revisions served any request without `_meta` as handshake-era
  traffic, so a modern client that forgot its `_meta` got an answer instead of
  an error. As the 2026-07-28 versioning page requires, only a client that
  opened with `initialize` gets legacy semantics: on stdio the server remembers
  its `initialize`; over HTTP every POST but `initialize` must name its version
  in `MCP-Protocol-Version` (missing: `400` with `-32020`), and a 2025-era
  version there selects legacy semantics for that request. Another client's
  `initialize` never opens the era for a request. A version the server does not
  implement, in the header or in `_meta`, gets `-32022`
  (`UNSUPPORTED_PROTOCOL_VERSION`, HTTP `400`) with `supported` and `requested`
  in its data. `HttpClientTransport` built for a 2025-era revision now sends
  `MCP-Protocol-Version` after `initialize`, as 2025-06-18 requires.
- **Removed methods**: `initialize` and `ping` answer `-32601` when the server
  declares only `2026-07-28` in `supportedVersions`; unknown and removed methods
  are `-32601` before `_meta` is judged.
- **`resultType` and `serverInfo` on every result**: results to `2026-07-28`
  requests carry `resultType: "complete"` (a handler's own value, such as
  `"input_required"`, is kept) and `io.modelcontextprotocol/serverInfo` in
  `_meta`. `server/discover` no longer answers the undefined `"discover"`.
- **SEP-2549 cache hints everywhere they apply**: `server/discover` and
  `resources/read` now carry `ttlMs` and `cacheScope` too, and a server built
  without `CacheHints` emits `ttlMs: 0`, `cacheScope: "private"` instead of
  nothing. Hints merge into an existing `_meta` instead of replacing it.
- **`Mcp-Name` header**: `StreamableHttpHandler` refuses an `Mcp-Name` that
  disagrees with the body's `name` or `uri` (including the `=?base64?...?=`
  form) with `-32020` and HTTP `400`; `HttpClientTransport` sends it on
  `tools/call`, `prompts/get` and `resources/read`.
- **Malformed input is an error, not an exception**: an `Mcp-Name` whose
  `=?base64?...?=` sentinel holds non-ASCII characters raised `ValueError`
  out of `StreamableHttpHandler.handle` (it is now a `-32020` mismatch); a
  request target `urlsplit` cannot parse raised out of the RFC 9728 metadata
  route on a handler built with `protected_resource_metadata`; and a URL with
  a malformed bracketed host raised `ValueError` instead of `OAuthError` from
  the RFC 9728 and RFC 8414 helpers. Found by the new fuzz targets.
- **Exact issuer comparison**: `validate_authorization_server_metadata` compares
  the issuer as an exact string, no longer trimming trailing slashes (RFC 8414
  section 3.3, RFC 9207).

### Security

- **Release provenance**: each GitHub release now attaches the source archive
  (`passmcp-sdk-python-X.Y.Z.tar.gz`) and its SLSA build provenance
  (`.tar.gz.intoto.jsonl`); verify with
  `gh attestation verify <archive> --owner sebastienrousseau`.

## [0.0.10] - 2026-11-13

### Added

- **Initial Python MCP client and server core (`passmcp-sdk`)** covering MCP
  revisions `2025-06-18`, `2025-11-25`, and `2026-07-28`: capability-gated
  JSON-RPC 2.0 dispatch (`initialize`, `ping`, stateless `server/discover`,
  `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`,
  `resources/read`, `prompts/list`, `prompts/get`), JSON Schema `inputSchema`
  validation with `structuredContent` support, SEP-2164 unknown-resource errors
  (`-32602` with `error.data.uri` on `2026-07-28`), SEP-2549 list cache hints
  (`ttlMs`, `cacheScope`, and `_meta`), strict HTTP `Origin` validation, and
  read-only-by-default client tool execution policy (`readOnlyHint: true`).
- **Stdio and Streamable HTTP transports** (`serve_stdio`, `StdioTransport`,
  `StreamableHttpHandler`, WSGI/`BaseHTTPRequestHandler` adapters, and
  `HttpClientTransport`) supporting child-process pipes, `2026-07-28` mirrored
  header validation (`-32020`), `404` unknown-method framing, Bearer token
  challenges, and `Mcp-Session-Id` lifecycle on handshake revisions, plus a
  runnable `examples/stdio_server.py` clearing `passmcp check --stdio` at
  `100/100` (`A`, `0` failures, `0` warnings).
- **OAuth 2.1 + S256 PKCE and metadata discovery** (`generate_pkce_verifier`,
  `compute_s256_challenge`, `verify_s256`, `WWW-Authenticate` Bearer challenge
  builder/parser, RFC 9728 Protected Resource Metadata URL derivation and
  resource-binding validation, and RFC 8414 Authorization Server Metadata
  validation).
- **Offline `passmcp` attestation verifier** for `https://in-toto.io/Statement/v1`
  statements carrying `https://satellion.com/attestation/mcp-evaluation/v1`,
  recomputing SHA-256 and SHA-512 over the canonical target descriptor
  (`transport + "\n" + trim(endpoint)`) and verifying verdict counts, rubric
  presence, `covers(transport, endpoint)`, and `verdict_for(check_id)` against
  `passmcp-reporting`'s fixture.
