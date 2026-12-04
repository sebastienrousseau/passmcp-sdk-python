# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

"""Replay every fuzz target's seed corpus without Atheris.

ClusterFuzzLite fuzzes these targets in CI; this keeps them importable and
keeps every seed, including past crashers, passing on each `make check`.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

FUZZ = Path(__file__).resolve().parent.parent / "fuzz"
TARGETS = sorted(p.stem for p in FUZZ.glob("fuzz_*.py"))


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, FUZZ / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_target_has_a_seed_corpus() -> None:
    assert TARGETS == ["fuzz_http_handler", "fuzz_jsonrpc", "fuzz_oauth"]
    for name in TARGETS:
        assert any((FUZZ / "corpus" / name).iterdir()), name


@pytest.mark.parametrize("name", TARGETS)
def test_seed_corpus_replays(name: str) -> None:
    target = _load(name).TestOneInput
    for seed in sorted((FUZZ / "corpus" / name).iterdir()):
        target(seed.read_bytes())
