#!/usr/bin/env bash
# Writes dist/image, the build context of the Dockerfile, from the release files in dist/:
#   linux/<arch>/quantumssl   the binary out of the released archive
#   downloads/                every release file, for the portal's Downloads page
#   licenses/  data/          the licence files; an empty data folder
set -euo pipefail
cd "$(dirname "$0")/../.."
out=dist/image
rm -rf "$out"
mkdir -p "$out/downloads" "$out/licenses" "$out/data"

(cd dist && if command -v sha256sum >/dev/null; then sha256sum -c --quiet --ignore-missing checksums.txt; else shasum -a 256 -c --quiet --ignore-missing checksums.txt; fi)
while read -r _ name; do
  src="dist/$name"
  [ "$name" = CHANGELOG.md ] && src=.release-notes/CHANGELOG.md
  cp "$src" "$out/downloads/"
done <dist/checksums.txt
cp dist/checksums.txt "$out/downloads/"
# A snapshot has no signature.
if [ -f dist/checksums.txt.sigstore.json ]; then cp dist/checksums.txt.sigstore.json "$out/downloads/"; fi

for arch in amd64 arm64; do
  mkdir -p "$out/linux/$arch"
  tar -xzf "$out"/downloads/quantumssl_*_linux_"$arch".tar.gz -C "$out/linux/$arch" quantumssl
done
cp LICENSE NOTICE THIRD_PARTY_NOTICES.md "$out/licenses/"
find "$out" -type f -exec chmod 0644 {} +
chmod 0755 "$out"/linux/*/quantumssl
