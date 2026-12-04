<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Development

Local equivalents of every CI gate for `passmcp-sdk-python` (Python 3.11+).

## Gates

| Gate | Command |
|---|---|
| Full check suite | `make check` |
| Unit & conformance tests | `make test` |
| Linter / static analysis | `make lint` |
| REUSE / SPDX compliance | `reuse lint` |
| Ecosystem manifest check | `make family` |
| Lockstep version check | `make lockstep` |
| Runnable example | `make example` |

## Fuzzing

`fuzz/` holds three Atheris targets: JSON-RPC dispatch
(`fuzz_jsonrpc.py`), the Streamable HTTP handler (`fuzz_http_handler.py`)
and the OAuth parsers (`fuzz_oauth.py`). ClusterFuzzLite builds and runs
them on every pull request into `main` (`.github/workflows/cflite_pr.yml`,
five minutes, AddressSanitizer). The decision is recorded in
[ADR 0002](docs/adr/0002-ci-fuzzing-and-provenance-dependencies.md).

`make test` replays each seed corpus in `fuzz/corpus/<target>/` without
Atheris. When fuzzing finds a crash, add the input to that corpus as
`crash_<what>` with a regression test in `tests/test_fuzz_regressions.py`.

To build the targets the way CI does (Docker; the image is x86-64):

```sh
docker build --platform linux/amd64 -f .clusterfuzzlite/Dockerfile -t passmcp-sdk-python-cfl .
docker run --rm --platform linux/amd64 -e SANITIZER=address -e FUZZING_LANGUAGE=python \
  -e ARCHITECTURE=x86_64 -e FUZZING_ENGINE=libfuzzer -v "$PWD/build/cfl:/out" \
  passmcp-sdk-python-cfl compile
```
