# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# OSS-Fuzz's Python builder ships Atheris and compile_python_fuzzer. Pinned
# by digest so a re-pushed :latest cannot change what CI builds; Dependabot
# (docker ecosystem, .clusterfuzzlite) proposes digest updates.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:305dcef4d002898941a92580ab0014cacecf6a6ea368abc9a9707cbf979e1c9d
COPY . $SRC/passmcp-sdk-python
WORKDIR $SRC/passmcp-sdk-python
COPY .clusterfuzzlite/build.sh $SRC/
