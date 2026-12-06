#!/usr/bin/env bash
# Verifies a release the way a user does (the commands of the portal's Downloads page), and that
# the same commands refuse a changed file and another identity:
#   tools/release/verify.sh <tag> <folder with the release files> <image@sha256:...>
# Needs cosign, and gh logged in (GH_TOKEN).
set -euo pipefail
tag="${1:?usage: verify.sh <tag> <release files> <image@digest>}"
files="${2:?}"
image="${3:?}"
repo=nekoyokoshima/quantumssl
issuer=https://token.actions.githubusercontent.com
identity="https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail() { echo "verify: FAILED: $*" >&2; exit 1; }
ok() { echo "verify: $*"; }

blob() { # blob <file> <identity>
  cosign verify-blob "$1" --bundle "$files/checksums.txt.sigstore.json" --certificate-identity "$2" --certificate-oidc-issuer "$issuer"
}
blob "$files/checksums.txt" "$identity" || fail "the signature of checksums.txt"
(cat "$files/checksums.txt" && echo) >"$tmp/changed.txt"
if blob "$tmp/changed.txt" "$identity" 2>/dev/null; then fail "a changed checksums.txt was accepted"; fi
if blob "$files/checksums.txt" "${identity/release.yml/ci.yml}" 2>/dev/null; then fail "another workflow's identity was accepted"; fi
ok "checksums.txt is signed by the release workflow on $tag; a changed file and another identity are refused"

(cd "$files" && if command -v sha256sum >/dev/null; then sha256sum -c --quiet checksums.txt; else shasum -a 256 -c --quiet checksums.txt; fi) || fail "a file does not match checksums.txt"
ok "all $(wc -l <"$files/checksums.txt" | tr -d ' ') files match checksums.txt"

cosign verify "$image" --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" >/dev/null || fail "the image's signature"
if cosign verify "$image" --certificate-identity "${identity/release.yml/ci.yml}" --certificate-oidc-issuer "$issuer" >/dev/null 2>&1; then fail "another identity was accepted for the image"; fi
ok "the image is signed by the release workflow on $tag"

for f in "$files"/quantumssl_*.tar.gz "$files"/quantumssl_*.zip; do
  gh attestation verify "$f" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" >/dev/null || fail "no provenance for $(basename "$f")"
done
gh attestation verify "oci://$image" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --source-ref "refs/tags/$tag" >/dev/null || fail "no provenance for the image"
gh attestation verify "oci://$image" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --predicate-type https://spdx.dev/Document/v2.3 >/dev/null || fail "no SBOM for the image"
ok "build provenance for the six archives and the image; an SBOM for the image"
