#!/usr/bin/env bash

set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
image="${1:-ghcr.io/daelmaselli/imageria}"

source "$root/devel/image-metadata.sh"
imageria_build_metadata "$root"
if [[ "$IMAGERIA_DIRTY" != false ]]; then
  echo 'Development images must be built from a clean, committed checkout.' >&2
  exit 2
fi

exec docker buildx build "$root" \
  --platform linux/amd64,linux/arm64 \
  --push \
  --tag "${image}:dev-${IMAGERIA_REVISION}" \
  --tag "${image}:devel" \
  --build-arg "IMAGERIA_VERSION=${IMAGERIA_VERSION}" \
  --build-arg "IMAGERIA_REVISION=${IMAGERIA_REVISION}" \
  --build-arg "IMAGERIA_DIRTY=${IMAGERIA_DIRTY}"
