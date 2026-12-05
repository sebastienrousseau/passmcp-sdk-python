# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: Apache-2.0

# OSS-Fuzz's Python builder ships Atheris and compile_python_fuzzer. Pinned
# by digest so a re-pushed :latest cannot change what CI builds; Dependabot
# (docker ecosystem, .clusterfuzzlite) proposes digest updates.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:496810e9b6b45ac80906a2af3dba161307fb28ad068d4026fd00a827882a4a32
COPY . $SRC/passmcp-sdk-python
WORKDIR $SRC/passmcp-sdk-python
COPY .clusterfuzzlite/build.sh $SRC/
