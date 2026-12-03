<!-- SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 0002 - CI-only dependencies for fuzzing, release provenance and PyPI

**Status:** Accepted · **Date:** 2026-12-02

## Context

The package has no runtime dependencies and keeps it that way. Two
capabilities need code we do not write. The first is coverage-guided
fuzzing of the parsers that read untrusted input: JSON-RPC frames, HTTP
requests and headers, and OAuth metadata. The second is signed build
provenance for release archives. Building either in-house would mean
writing a coverage-guided fuzzing engine or a Sigstore signing client,
which is exactly the kind of security-sensitive code the portfolio rule
(`~/Code/AGENTS.md` §11.3) says to take from an audited source.

## Decision

The maintainer approved these dependencies on 2026-12-02. All of them
run only in CI: none is a runtime, build or test dependency of the
package, and none enters a lockfile users resolve.

| Dependency | Used by | Publisher | Pinned as |
|---|---|---|---|
| Atheris (coverage-guided Python fuzzer) | `fuzz/fuzz_*.py` under ClusterFuzzLite | Google | Shipped in the builder image below; never installed by `make check` |
| ClusterFuzzLite `build_fuzzers` and `run_fuzzers` actions | `.github/workflows/cflite_pr.yml` | Google | Commit `884713a6c30a92e5e8544c39945cd7cb630abcd1` (tag `v1`) |
| `gcr.io/oss-fuzz-base/base-builder-python` | `.clusterfuzzlite/Dockerfile` | Google (OSS-Fuzz) | Image digest; Dependabot proposes updates |
| `actions/attest-build-provenance` | `.github/workflows/release.yml` | GitHub | Commit `4d101475d8b20a2381f78447822ac1eab6504dd8` (v4.2.2) |
| `pypa/gh-action-pypi-publish` (trusted publishing to PyPI) | `.github/workflows/release.yml`, job `pypi` | PyPA | Commit `7245906fb61fa33a13554f9d5fb856fe61758086` (v1.14.3) |
| setuptools (the build backend `pyproject.toml` already names) | `.github/workflows/release.yml`, job `pypi` | PyPA | `requirements-release.txt`, version and SHA-256 |

ClusterFuzzLite is preferred over a fuzzer we run ourselves because it is
Google's recommended path for fuzzing in CI. OpenSSF Scorecard's Fuzzing
check recognises it, and it uses the same OSS-Fuzz toolchain that a later
OSS-Fuzz integration would use. The seed corpus in `fuzz/corpus/` is
replayed without Atheris by `tests/test_fuzz_corpus.py`, so the targets
stay importable and every past crasher stays fixed on each `make check`.

The GitHub Advisory Database listed no advisories for `atheris` (pip),
`actions/attest-build-provenance` or `google/clusterfuzzlite` (actions)
when this was recorded. It lists two for `pypa/gh-action-pypi-publish`,
both fixed in the pinned v1.14.3: GHSA-5xjx-3w67-w9x9 (critical, a revoked
CA in the Sigstore chain, fixed in 1.14.3) and GHSA-vxmw-7h4f-hqxh (low,
expression injection, fixed in 1.13.0).

PyPI publishing (approved the same day) uses trusted publishing: the
`pypi` job in `release.yml` runs only on a `v*` tag push, after the
release job has verified the tag, in the `pypi` environment with
`id-token: write`. No PyPI token is stored. The sdist and wheel are built
by calling setuptools' PEP 517 hooks directly, so no build frontend is
added.

## Consequences

- The ClusterFuzzLite actions run the Docker images
  `gcr.io/oss-fuzz-base/clusterfuzzlite-{build,run}-fuzzers:v1`. Their
  `action.yml` names those images by the mutable `v1` tag, so pinning the
  action commit does not pin the images. This is accepted because the job
  has only `contents: read` and no secrets beyond the read-only
  `GITHUB_TOKEN`.
- Fuzzing runs for five minutes on pull requests into `main`. It is not
  a required check.
- No approval here extends to another dependency.
