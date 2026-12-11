# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# OSS-Fuzz's Python builder ships Atheris and compile_python_fuzzer. Pinned
# by digest so a re-pushed :latest cannot change what CI builds; Dependabot
# (docker ecosystem, .clusterfuzzlite) proposes digest updates.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:cf91ac02d2834df5c3d83f6bd90df052603a8bdbb3520702851eecad26d0c7b5
COPY . $SRC/passmcp-sdk-python
WORKDIR $SRC/passmcp-sdk-python
COPY .clusterfuzzlite/build.sh $SRC/
