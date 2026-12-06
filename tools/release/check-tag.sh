#!/usr/bin/env bash
# Refuses a tag that is not vX.Y.Z or vX.Y.Z-rc.N, or whose commit is not on main.
set -euo pipefail
tag="${1:?usage: check-tag.sh <tag>}"
if ! [[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$ ]]; then
  echo "check-tag: $tag is not vX.Y.Z or vX.Y.Z-rc.N" >&2
  exit 1
fi
if ! git merge-base --is-ancestor "$tag^{commit}" origin/main; then
  echo "check-tag: the commit of $tag is not on main" >&2
  exit 1
fi
