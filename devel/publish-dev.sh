#!/usr/bin/env bash

set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
image="${1:-ghcr.io/daelmaselli/imageria}"

source "$root/devel/image-metadata.sh"
imageria_build_metadata "$root"

exec docker buildx build "$root" \
  --platform linux/amd64,linux/arm64 \
  --push \
  --tag "${image}:devel" \
  --build-arg "IMAGERIA_VERSION=${IMAGERIA_VERSION}" \
  --build-arg "IMAGERIA_REVISION=${IMAGERIA_REVISION}" \
  --build-arg "IMAGERIA_DIRTY=${IMAGERIA_DIRTY}"
