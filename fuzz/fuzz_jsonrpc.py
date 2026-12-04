# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""Fuzz McpServer.handle_json: any bytes get one well-formed reply or none.

The target runs under Atheris in ClusterFuzzLite and, without Atheris, as a
seed-corpus replay in `make check` (tests/test_fuzz_corpus.py).
"""

from __future__ import annotations

import json
import sys

from passmcp_sdk import McpServer, Prompt, PromptArgument, Resource, Tool


def _server() -> McpServer:
    srv = McpServer(name="fuzz", version="0.0.0")
    schema = {"type": "object", "properties": {"text": {"type": "string"}}}
    srv.register_tool(Tool(name="echo", read_only_hint=True, input_schema=schema), lambda _a: "ok")
    srv.register_resource(Resource(uri="fuzz://r", name="r"), lambda _u: "r")
    prompt = Prompt(name="p", arguments=(PromptArgument(name="who", required=True),))
    srv.register_prompt(prompt, lambda _a: "hi")
    return srv


def TestOneInput(data: bytes) -> None:
    # A fresh server per input: an initialize in one input must not change
    # how the next is answered, or a crash would not reproduce alone.
    out = _server().handle_json(data)
    if out is None:
        return
    resp = json.loads(out)
    if resp.get("jsonrpc") != "2.0" or ("result" in resp) == ("error" in resp):
        raise AssertionError(f"malformed JSON-RPC response: {out[:200]}")


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
