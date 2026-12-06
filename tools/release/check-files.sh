#!/usr/bin/env bash
# Refuses a folder that is not exactly the release of a tag: file names with another version (review
# 7, R7-F1), a missing or an extra file, a hash that differs, or a Linux binary that reports another
# version or commit.
#   tools/release/check-files.sh <tag> <folder> [commit]
# Other files that GoReleaser leaves in dist/ (its metadata and unpacked binaries) are ignored.
set -euo pipefail
tag="${1:?usage: check-files.sh <tag> <folder> [commit]}"
dir="${2:?}"
commit="${3:-}"
version="${tag#v}"
fail() {
  echo "check-files: FAILED: $*" >&2
  exit 1
}
sums() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

want=(CHANGELOG.md)
for t in darwin_amd64.tar.gz darwin_arm64.tar.gz linux_amd64.tar.gz linux_arm64.tar.gz windows_amd64.zip windows_arm64.zip; do
  want+=("quantumssl_${version}_$t" "quantumssl_${version}_$t.sbom.json")
done
listed="$(sed -E 's/^[0-9a-f]{64}  //' "$dir/checksums.txt" | LC_ALL=C sort)"
[ "$listed" = "$(printf '%s\n' "${want[@]}" | LC_ALL=C sort)" ] || fail "checksums.txt does not list exactly the files of $version: $(tr '\n' ' ' <<<"$listed")"
found="$(cd "$dir" && find . -maxdepth 1 -type f \( -name 'quantumssl_*' -o -name '*.md' \) | sed 's|^\./||' | LC_ALL=C sort)"
[ "$found" = "$listed" ] || fail "the folder does not hold exactly the files of $version: $(tr '\n' ' ' <<<"$found")"
(cd "$dir" && sums -c checksums.txt >/dev/null) || fail "a file does not match checksums.txt"

# The binary for this machine, where there is one (the release runs on Linux).
if [ "$(uname -s)" = Linux ]; then
  case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) fail "no binary for $(uname -m)" ;; esac
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  tar -xzf "$dir/quantumssl_${version}_linux_$arch.tar.gz" -C "$tmp" quantumssl
  says="$("$tmp/quantumssl" version | head -1)"
  case "$says" in
  "QuantumSSL $version (commit $commit"*) ;;
  *) fail "the binary says: $says" ;;
  esac
fi
echo "check-files: the ${#want[@]} files are exactly those of $version"
