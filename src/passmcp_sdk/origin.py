# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""HTTP Origin allowlist for Streamable HTTP MCP endpoints."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit


def _normalize_origin(origin: str) -> str:
    trimmed = origin.strip()
    if not trimmed or trimmed.lower() == "null":
        raise ValueError("Origin must be an explicit http(s) origin, not empty or 'null'")
    parts = urlsplit(trimmed)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ValueError(f"Invalid HTTP Origin: {origin!r}")
    if parts.path not in {"", "/"} or parts.query or parts.fragment:
        raise ValueError(f"Origin must not carry path, query, or fragment: {origin!r}")
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


class OriginGuard:
    """Strict HTTP Origin allowlist validator for Streamable HTTP MCP endpoints."""

    def __init__(
        self,
        allowed_origins: Iterable[str] = (),
        *,
        allow_missing_origin: bool = True,
    ) -> None:
        self._allowed = frozenset(_normalize_origin(item) for item in allowed_origins)
        self._allow_missing = allow_missing_origin

    @property
    def allowed_origins(self) -> frozenset[str]:
        return self._allowed

    def is_allowed(self, origin: str | None) -> bool:
        """Return True iff the HTTP Origin header value is permitted."""
        if origin is None:
            return self._allow_missing
        try:
            normalized = _normalize_origin(origin)
        except ValueError:
            return False
        return normalized in self._allowed

    def check(self, origin: str | None) -> None:
        """Raise PermissionError when the HTTP Origin header is disallowed."""
        if not self.is_allowed(origin):
            raise PermissionError(f"Forbidden HTTP Origin: {origin!r}")
