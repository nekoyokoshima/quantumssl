#!/usr/bin/env bash
# Writes .release-notes/CHANGELOG.md: the commits since the previous v* tag; for a final version, since
# the previous final version, so its notes do not stop at the last -rc. GoReleaser runs it
# before every build (its own changelog does not exist in snapshot mode), uses it as the text of
# the GitHub release, and adds it to checksums.txt and to the release's files.
set -euo pipefail
cd "$(dirname "$0")/../.."
version="${1:?usage: changelog.sh <version>}"
mkdir -p .release-notes
match=(--match 'v*')
if [[ "$version" != *-* ]]; then match+=(--exclude '*-*'); fi
prev="$(git describe --tags --abbrev=0 "${match[@]}" 'HEAD^' 2>/dev/null || true)"
{
  echo "# QuantumSSL $version"
  echo
  if [ -n "$prev" ]; then echo "Changes since $prev:"; else echo "First release. Changes:"; fi
  echo
  git log --reverse --no-merges --abbrev=12 --format='- %s (%h)' "${prev:+$prev..}HEAD"
} >.release-notes/CHANGELOG.md
