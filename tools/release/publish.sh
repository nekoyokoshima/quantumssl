#!/usr/bin/env bash
# Names the tested image and publishes the draft release (after the approval):
#   tools/release/publish.sh <tag> <folder with the release files> <image> <sha256:...>
# The draft must hold exactly the tested files: a published release is immutable.
set -euo pipefail
tag="${1:?usage: publish.sh <tag> <release files> <image> <digest>}"
files="${2:?}"
image="${3:?}"
digest="${4:?}"
repo=nekoyokoshima/quantumssl
version="${tag#v}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail() { echo "publish: FAILED: $*" >&2; exit 1; }

[ "$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft)" = true ] || fail "$tag is not a draft"
gh release download "$tag" --repo "$repo" --dir "$tmp"
diff <(cd "$files" && ls -1) <(cd "$tmp" && ls -1) || fail "the draft does not have exactly the tested files"
for f in "$files"/*; do cmp -s "$f" "$tmp/$(basename "$f")" || fail "$(basename "$f") in the draft is not the tested file"; done

names=("$version")
case "$version" in *-*) ;; *) names+=(latest) ;; esac # a pre-release never becomes latest
for n in "${names[@]}"; do
  docker buildx imagetools create --tag "$image:$n" "$image@$digest"
  got="$(docker buildx imagetools inspect "$image:$n" --format '{{.Manifest.Digest}}')"
  [ "$got" = "$digest" ] || fail "$image:$n is $got, not the tested $digest"
done
gh release edit "$tag" --repo "$repo" --draft=false
[ "$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft)" = false ] || fail "$tag is still a draft"
echo "published $tag and $image@$digest (${names[*]})"
