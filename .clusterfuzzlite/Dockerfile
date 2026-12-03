# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# OSS-Fuzz's Python builder ships Atheris and compile_python_fuzzer. Pinned
# by digest so a re-pushed :latest cannot change what CI builds; Dependabot
# (docker ecosystem, .clusterfuzzlite) proposes digest updates.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:29c5f0e277a3f17bb6f401c046a8f0e232d1fbf87a87e27481d6374c3b242671
COPY . $SRC/passmcp-sdk-python
WORKDIR $SRC/passmcp-sdk-python
COPY .clusterfuzzlite/build.sh $SRC/
