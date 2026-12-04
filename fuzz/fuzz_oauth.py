# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""Fuzz the OAuth parsers and validators: bad input is an OAuthError, nothing else.

The first byte picks the parser; the rest is its input.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from contextlib import suppress

from passmcp_sdk.oauth import (
    OAuthError,
    authorization_server_metadata_url,
    parse_bearer_challenge,
    protected_resource_metadata_urls,
    validate_authorization_server_metadata,
    validate_protected_resource_metadata,
)

_TARGETS: tuple[Callable[[bytes], object], ...] = (
    lambda raw: parse_bearer_challenge(raw.decode("utf-8", "replace")),
    lambda raw: validate_protected_resource_metadata(raw, "https://mcp.example.com/mcp"),
    lambda raw: validate_authorization_server_metadata(raw, "https://auth.example.com"),
    validate_authorization_server_metadata,
    lambda raw: protected_resource_metadata_urls(raw.decode("utf-8", "replace")),
    lambda raw: authorization_server_metadata_url(raw.decode("utf-8", "replace")),
)


def TestOneInput(data: bytes) -> None:
    if not data:
        return
    target = _TARGETS[data[0] % len(_TARGETS)]
    # Rejecting bad input with OAuthError is the contract; any other
    # exception escapes and is a finding.
    with suppress(OAuthError):
        target(data[1:])


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
