#!/bin/bash -eu
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# Bundle each Atheris target with its seed corpus. The SDK has no runtime
# dependencies, so PyInstaller reads it straight from src/ and nothing is
# installed with pip.
for fuzzer in fuzz/fuzz_*.py; do
  name=$(basename "${fuzzer}" .py)
  compile_python_fuzzer "${fuzzer}" --paths src
  (cd "fuzz/corpus/${name}" && zip -q -r "${OUT}/${name}_seed_corpus.zip" .)
done
