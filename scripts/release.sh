#!/bin/bash

# Copyright Istio Authors

#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.

set -e
set +x

WD=$(dirname "$0")
WD=$(cd "$WD" || exit; pwd)

case $(uname -m) in
  x86_64) export ARCH=amd64;;
  aarch64) export ARCH=arm64 ;;
  *) echo "unsupported architecture"; exit 1;;
esac

if [[ "$ARCH" == "arm64" ]]; then
  # jemalloc fixes its page size at build time and fails to start on kernels
  # with larger pages. arm64 kernels can use 4K, 16K or 64K pages, so build
  # for 64K, which also works on the smaller ones.
  # See https://github.com/istio/ztunnel/issues/2231
  export JEMALLOC_SYS_WITH_LG_PAGE=16
fi

if [[ "$TLS_MODE" == "boring" ]]; then
  if [[ "$ARCH" == "arm64" ]]; then
    # TODO(https://github.com/istio/ztunnel/issues/357) clean up this hack
    sed -i 's/x86_64/arm64/g' .cargo/config.toml
  fi
  cargo auditable build --release --no-default-features -F tls-boring -F jemalloc
elif [[ "$TLS_MODE" == "aws-lc" ]]; then
  cargo auditable build --release --no-default-features -F tls-aws-lc -F jemalloc
elif [[ "$TLS_MODE" == "openssl" ]]; then
  cargo auditable build --release --no-default-features -F tls-openssl -F jemalloc
else
  cargo auditable build --release
fi

SHA="$(git rev-parse --verify HEAD)"
BINARY_PREFIX=${BINARY_PREFIX:-"ztunnel"}
RELEASE_NAME="${BINARY_PREFIX}-${SHA}-${ARCH}"
ls -lh "${WD}/../out/rust/release/ztunnel"
DEST="${DEST:-gs://istio-build/ztunnel}"
if [[ "$CI" == "" && "$DEST" == "gs://istio-build/ztunnel" ]]; then
  echo "Outside of CI, DEST must be explicitly set"
  exit 1
fi
# FIXME(sjinxuan) get ridof this once we fully migrate to AWS.
if [[ -z "${AWS_CONTAINER_CREDENTIALS_FULL_URI}" ]]; then
    gsutil cp "${WD}/../out/rust/release/ztunnel" "${DEST}/${RELEASE_NAME}"
fi

R2_DEST="${DEST/gs:\/\//s3:\/\/}"
ENDPOINT=$(echo "${CF_CREDENTIALS}" | jq -r '.endpoint')
R2_REGION=$(echo "${CF_CREDENTIALS}" | jq -r '.region')
AWS_ACCESS_KEY_ID=$(echo "${CF_CREDENTIALS}" | jq -r '.access_key') \
    AWS_SECRET_ACCESS_KEY=$(echo "${CF_CREDENTIALS}" | jq -r '.secret_key') \
    AWS_SESSION_TOKEN=$(echo "${CF_CREDENTIALS}" | jq -r '.session_token') \
    AWS_REGION="${R2_REGION}" \
    aws s3 cp "${WD}/../out/rust/release/ztunnel" \
    "${R2_DEST}/${RELEASE_NAME}" \
    --endpoint-url "${ENDPOINT}"
