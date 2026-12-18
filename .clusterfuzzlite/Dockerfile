# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# OSS-Fuzz's Python builder ships Atheris and compile_python_fuzzer. Pinned
# by digest so a re-pushed :latest cannot change what CI builds; Dependabot
# (docker ecosystem, .clusterfuzzlite) proposes digest updates.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:9916fa3d1ec93eec1b84decf5532027126e7c43db0d983d4d46bd84e323e4f79
COPY . $SRC/passmcp-sdk-python
WORKDIR $SRC/passmcp-sdk-python
COPY .clusterfuzzlite/build.sh $SRC/
