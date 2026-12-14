#!/usr/bin/env bash

set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
source "$root/devel/image-metadata.sh"
imageria_build_metadata "$root"
exec docker compose -f docker-compose.yml -f docker-compose.dev.yml build "$@"
