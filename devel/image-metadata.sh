#!/usr/bin/env bash

set -euo pipefail

imageria_build_metadata() {
  local root="$1"
  local revision tag dirty base_version
  revision="$(git -C "$root" rev-parse --short=12 HEAD)"
  dirty=false
  if [[ -n "$(git -C "$root" status --porcelain)" ]]; then
    dirty=true
  fi

  if [[ "$dirty" == false ]] && tag="$(git -C "$root" describe --tags --exact-match --match 'v[0-9]*' HEAD 2>/dev/null)" && [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    IMAGERIA_VERSION="${tag#v}"
  else
    base_version="$(tr -d '\r\n' < "$root/VERSION")"
    IMAGERIA_VERSION="${base_version}-dev+${revision}"
    if [[ "$dirty" == true ]]; then
      IMAGERIA_VERSION+=".dirty"
    fi
  fi

  export IMAGERIA_VERSION
  export IMAGERIA_REVISION="$revision"
  export IMAGERIA_DIRTY="$dirty"
}
