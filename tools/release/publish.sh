#!/usr/bin/env bash
# Publishes the draft release and names the tested image (after approval 2):
#   tools/release/publish.sh <tag> <folder with the tested files> <image> <sha256:...>
# 1. the draft must hold exactly the tested files;
# 2. publish it: from now on the release is immutable;
# 3. download it again: it must be immutable and still hold exactly the tested files;
# 4. only then give the image its version, and "latest" if this is the highest final version.
# It can be run again after a failure: an already published release is checked, not published twice.
set -euo pipefail
tag="${1:?usage: publish.sh <tag> <tested files> <image> <digest>}"
files="${2:?}"
image="${3:?}"
digest="${4:?}"
repo=nekoyokoshima/quantumssl
version="${tag#v}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail() {
  echo "publish: FAILED: $*" >&2
  exit 1
}

# same_files <folder>: the release has exactly the tested files, byte for byte.
same_files() {
  local f
  mkdir "$1"
  gh release download "$tag" --repo "$repo" --dir "$1" || return 1
  diff <(cd "$files" && find . -type f | LC_ALL=C sort) <(cd "$1" && find . -type f | LC_ALL=C sort) >&2 || return 1
  for f in "$files"/*; do cmp "$f" "$1/$(basename "$f")" >&2 || return 1; done
}
is_draft() { gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft; }

# A final version is the highest if no published final version is above it. A pre-release never is.
highest=false
if [[ "$version" != *-* ]]; then
  published="$(gh api --paginate "repos/$repo/releases?per_page=100" --jq '.[] | select((.draft or .prerelease) | not) | .tag_name')"
  top="$(printf '%s\n' "$published" "$tag" | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)"
  if [ "$top" = "$tag" ]; then highest=true; fi
fi

same_files "$tmp/before" || fail "$tag does not hold exactly the tested files; nothing was published"
draft="$(is_draft)"
case "$draft" in
true) gh release edit "$tag" --repo "$repo" --draft=false --latest="$highest" >/dev/null || fail "$tag could not be published" ;;
false) echo "publish: $tag is already published; checking it" ;;
*) fail "$tag: draft is '$draft'" ;;
esac

draft="$(is_draft)"
[ "$draft" = false ] || fail "$tag is still a draft"
immutable="$(gh api "repos/$repo/releases/tags/$tag" --jq .immutable)"
[ "$immutable" = true ] || fail "$tag is published but not immutable"
same_files "$tmp/after" || fail "$tag IS PUBLISHED with other files than the tested ones: warn the users and delete the release"
echo "publish: $tag is public, immutable and holds exactly the tested files"

names=("$version")
if [ "$highest" = true ]; then names+=(latest); fi
for n in "${names[@]}"; do
  docker buildx imagetools create --tag "$image:$n" "$image@$digest"
  got="$(docker buildx imagetools inspect "$image:$n" --format '{{.Manifest.Digest}}')"
  [ "$got" = "$digest" ] || fail "$image:$n is $got, not the tested $digest"
done
echo "publish: $image@$digest is now: ${names[*]}"
