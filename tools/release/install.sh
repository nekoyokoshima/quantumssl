#!/usr/bin/env bash
# Installs the release tools (GoReleaser, syft, cosign) into a folder, by fixed version and SHA-256:
#   tools/release/install.sh .release-tools
# Used by the release workflow and `make snapshot`, instead of third-party actions. A file whose
# hash differs is never unpacked or run. To update: take a release at least 7 days old, verify the
# publisher's signature on its checksums file (commands at the end), and change version and hashes.
set -euo pipefail

GORELEASER=2.20.3 # 2026-11-20
SYFT=1.57.2       # 2026-11-16
COSIGN=3.1.6      # 2026-11-25

dest="${1:?usage: install.sh <folder>}"
mkdir -p "$dest"
dest="$(cd "$dest" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

case "$(uname -s)/$(uname -m)" in
Linux/x86_64)
  gr=Linux_x86_64 gr_sum=a36d5d7d07a5e538e052cef2a9f93f1cd4af493cf5a3712b9177c1ebe360f0e7
  sy=linux_amd64 sy_sum=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
  co=linux-amd64 co_sum=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
  ;;
Linux/aarch64)
  gr=Linux_arm64 gr_sum=cfce0afc7bcc14447df211cc10c0012cfc395646070bcf23e840b16cbce6d204
  sy=linux_arm64 sy_sum=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
  co=linux-arm64 co_sum=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
  ;;
Darwin/arm64)
  gr=Darwin_arm64 gr_sum=c1423474ab35ab6d7669d87d403dc9ddebf6013a11d3de7309ba840765a19af1
  sy=darwin_arm64 sy_sum=38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224
  co=darwin-arm64 co_sum=0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba
  ;;
*)
  echo "install.sh: no pinned tools for $(uname -s)/$(uname -m)" >&2
  exit 1
  ;;
esac

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# fetch <url> <sha256> <file>
fetch() {
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --max-time 300 -o "$3" "$1"
  local got
  got="$(sha256 "$3")"
  if [ "$got" != "$2" ]; then
    echo "install.sh: $1 has SHA-256 $got, expected $2" >&2
    exit 1
  fi
}

gh=https://github.com
fetch "$gh/goreleaser/goreleaser/releases/download/v$GORELEASER/goreleaser_$gr.tar.gz" "$gr_sum" "$tmp/goreleaser.tar.gz"
fetch "$gh/anchore/syft/releases/download/v$SYFT/syft_${SYFT}_$sy.tar.gz" "$sy_sum" "$tmp/syft.tar.gz"
fetch "$gh/sigstore/cosign/releases/download/v$COSIGN/cosign-$co" "$co_sum" "$tmp/cosign"
tar -xzf "$tmp/goreleaser.tar.gz" -C "$tmp" goreleaser
tar -xzf "$tmp/syft.tar.gz" -C "$tmp" syft
install -m 0755 "$tmp/goreleaser" "$tmp/syft" "$tmp/cosign" "$dest/"
echo "installed goreleaser $GORELEASER, syft $SYFT and cosign $COSIGN in $dest"

# The hashes above were taken from these files, whose signatures were verified on 2026-12-06:
#   cosign verify-blob cosign_checksums.txt --bundle cosign_checksums.txt.sigstore.json \
#     --certificate-identity keyless@projectsigstore.iam.gserviceaccount.com \
#     --certificate-oidc-issuer https://accounts.google.com
#   cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json   (GoReleaser)
#     --certificate-identity https://github.com/goreleaser/goreleaser/.github/workflows/release.yml@refs/tags/v2.20.3
#     --certificate-oidc-issuer https://token.actions.githubusercontent.com
#   cosign verify-blob syft_1.57.2_checksums.txt --bundle syft_1.57.2_checksums.txt.sigstore.json
#     --certificate-identity https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main
#     --certificate-oidc-issuer https://token.actions.githubusercontent.com
