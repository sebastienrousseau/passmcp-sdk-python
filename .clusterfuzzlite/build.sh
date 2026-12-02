#!/bin/bash -eu
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastian.rousseau@gmail.com>
# SPDX-License-Identifier: Apache-2.0

# Install the SDK (it has no runtime dependencies), then bundle each Atheris
# target with its seed corpus.
python3 -m pip install --no-deps .
for fuzzer in fuzz/fuzz_*.py; do
  name=$(basename "${fuzzer}" .py)
  compile_python_fuzzer "${fuzzer}"
  (cd "fuzz/corpus/${name}" && zip -q -r "${OUT}/${name}_seed_corpus.zip" .)
done
