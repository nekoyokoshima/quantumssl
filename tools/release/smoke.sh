#!/usr/bin/env bash
# Runs a built image as it runs in production (read-only root, no capabilities, not root, public
# mode) and checks it against the release files:
#   tools/release/smoke.sh <image> <folder with the release files> [--signed]
set -euo pipefail
image="${1:?usage: smoke.sh <image> <release files> [--signed]}"
files="$(cd "${2:?}" && pwd)"
signed="${3:-}"
name="quantumssl-smoke-$$"
port="${SMOKE_PORT:-18080}"
base="http://localhost:$port"
tmp="$(mktemp -d)"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
fail() {
  echo "smoke: FAILED: $*" >&2
  docker logs "$name" 2>&1 | tail -20 >&2 || true
  exit 1
}
ok() { echo "smoke: $*"; }

version="$(sed -nE 's/^[0-9a-f]{64}  quantumssl_(.+)_linux_amd64\.tar\.gz$/\1/p' "$files/checksums.txt")"
says="$(docker run --rm "$image" version | head -1)"
[ -n "$version" ] && [[ "$says" == "QuantumSSL $version (commit "* ]] || fail "the image says: $says, the files are $version"
[ "$(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$image")" = "$version" ] || fail "the version label"
ok "version $version"

[ "$(docker image inspect -f '{{.Config.User}}' "$image")" = "65532:65532" ] || fail "the image does not run as 65532"
if docker run --rm --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then fail "the image has a shell"; fi
ok "runs as 65532, no shell"

token="$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 48 || true)"
[ "${#token}" = 48 ] || fail "no random token"
# Public mode needs the operator's own pages: without them the portal must not start.
if docker run --rm -e QUANTUMSSL_ADMIN_TOKEN="$token" -e QUANTUMSSL_MODE=public -e QUANTUMSSL_PUBLIC_HOSTNAME=localhost \
  -e QUANTUMSSL_ADMIN_CIDRS=127.0.0.0/8 "$image" serve >"$tmp/nopages.log" 2>&1; then fail "public mode started without pages"; fi
grep -q "QUANTUMSSL_PAGES_DIR is required" "$tmp/nopages.log" || fail "the message about the missing pages: $(tail -3 "$tmp/nopages.log")"
mkdir "$tmp/pages"
for p in about privacy terms opt-out; do echo "<h1>Smoke test $p</h1>" >"$tmp/pages/$p.html"; done
chmod 755 "$tmp" "$tmp/pages" && chmod 644 "$tmp"/pages/*
ok "public mode refuses to start without the operator's pages"

QUANTUMSSL_ADMIN_TOKEN="$token" docker run -d --name "$name" --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m -v "$name":/var/lib/quantumssl -p "127.0.0.1:$port:8080" \
  -e QUANTUMSSL_ADMIN_TOKEN -e QUANTUMSSL_MODE=public -e QUANTUMSSL_PUBLIC_HOSTNAME=localhost \
  -v "$tmp/pages":/srv/pages:ro -e QUANTUMSSL_PAGES_DIR=/srv/pages \
  -e QUANTUMSSL_ADMIN_CIDRS=127.0.0.0/8 --health-interval 1s "$image" >/dev/null

state=starting
for _ in $(seq 1 40); do
  state="$(docker inspect -f '{{.State.Health.Status}}' "$name")"
  [ "$state" = starting ] || break
  sleep 1
done
[ "$state" = healthy ] || fail "health check: $state"
ok "healthy on a read-only root filesystem"

page="$tmp/downloads.html"
curl -fsS -o "$page" "$base/downloads"
grep -q 'Not available: the file does not match' "$page" && fail "a file does not match checksums.txt"
grep -q '>Not published<' "$page" && fail "a target has no archive"
n=0
while read -r sum file; do
  grep -q "href=\"/downloads/$file\"" "$page" || fail "$file is not on the Downloads page"
  curl -fsS -o "$tmp/file" "$base/downloads/$file"
  cmp -s "$tmp/file" "$files/$file" || fail "$file differs from the release file"
  got="$( (sha256sum "$tmp/file" 2>/dev/null || shasum -a 256 "$tmp/file") | cut -d' ' -f1)"
  [ "$got" = "$sum" ] || fail "$file does not have the SHA-256 of checksums.txt"
  n=$((n + 1))
done <"$files/checksums.txt"
for t in linux_amd64.tar.gz linux_arm64.tar.gz darwin_amd64.tar.gz darwin_arm64.tar.gz windows_amd64.zip windows_arm64.zip; do
  grep -q "_$t\"" "$page" || fail "no archive for $t"
done
curl -fsS "$base/downloads/checksums.txt" | cmp -s - "$files/checksums.txt" || fail "checksums.txt differs"
if [ "$signed" = --signed ]; then
  curl -fsS "$base/downloads/checksums.txt.sigstore.json" | cmp -s - "$files/checksums.txt.sigstore.json" || fail "the signature bundle differs"
  grep -q 'cosign verify-blob' "$page" || fail "the page does not show how to verify the signature"
fi
ok "the Downloads page serves all $n release files, byte for byte"

docker cp -q "$name":/usr/local/bin/quantumssl "$tmp/quantumssl"
arch="$(docker image inspect -f '{{.Architecture}}' "$image")"
tar -xzOf "$files"/quantumssl_*_linux_"$arch".tar.gz quantumssl | cmp -s - "$tmp/quantumssl" || fail "the binary is not the one in the archive"
for f in LICENSE NOTICE THIRD_PARTY_NOTICES.md; do docker cp -q "$name":/usr/share/doc/quantumssl/$f "$tmp/$f" || fail "no $f"; done
ok "the binary is the released $arch binary; the licence files are there"

docker logs "$name" >"$tmp/log" 2>&1
grep -q "$token" "$tmp/log" && fail "the admin token is in the log"
docker stop -t 35 "$name" >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = 0 ] || fail "it did not stop cleanly"
ok "stops cleanly, no token in the log"
