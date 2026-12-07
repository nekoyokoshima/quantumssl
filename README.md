# QuantumSSL

Post-quantum readiness, graded.

QuantumSSL grades TLS endpoints and certificates against NSA advisory PP-26-4956, "Immediate Actions to Push Toward Post-Quantum". It uses the SSL Labs rating method, adapted to that advisory; [`RATING_GUIDE.md`](RATING_GUIDE.md) explains every rule. You get a letter grade, what lowered it, and what to change.

It is one program: a command-line tool for macOS, Windows and Linux, and a web portal (`quantumssl serve`).

Output is advisory. It is not a compliance certification.

## Install

Download the archive for your system from the [releases page](https://github.com/nekoyokoshima/quantumssl/releases), check it, and unpack it. It holds one program and the licence files; nothing is installed.

`checksums.txt` is signed by this repository's release workflow. Check it with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/), with the release's tag at the end of the identity, and go on only if it prints "Verified OK":

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity https://github.com/nekoyokoshima/quantumssl/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

sha256sum -c --ignore-missing checksums.txt    # macOS: shasum -a 256 -c --ignore-missing checksums.txt
```

The programs are not signed by Apple or Microsoft. macOS may refuse to start one that a browser downloaded: after the checks above, run `xattr -d com.apple.quarantine quantumssl`. On Windows, choose "More info" and "Run anyway".

The web portal is also a container image, `ghcr.io/nekoyokoshima/quantumssl`. `deploy/compose.yaml` is an example for a public server. Behind Nginx Proxy Manager and a CDN it also needs `deploy/npm-advanced.conf`: without it visitors can forge their address. A public portal needs four pages of your own (about, privacy, terms and opt-out; `QUANTUMSSL_PAGES_DIR`) and does not start without them.

To build from source you need Go 1.27.4 or later and no C compiler:

```sh
git clone https://github.com/nekoyokoshima/quantumssl
cd quantumssl
CGO_ENABLED=0 go build -o quantumssl ./cmd/quantumssl
```

## Use

```sh
# Grade a TLS server. Scan only systems you are authorised to test.
quantumssl tls --i-am-authorized www.example.com

# Grade certificate files or directories (PEM, DER, .p7b; .p12 with QUANTUMSSL_P12_PASSWORD set)
quantumssl cert server-chain.pem
quantumssl cert --hostname www.example.com --ca-bundle private-roots.pem certs/

# Write every report format to a folder
quantumssl cert --profile nist --out reports/ chain.pem

# In CI: exit 1 if any grade is worse than B
quantumssl cert --fail-on grade:B chain.pem

# The web portal, on this machine only
QUANTUMSSL_AUTH_MODE=none QUANTUMSSL_LISTEN=127.0.0.1:8080 QUANTUMSSL_DATA_DIR=./data \
  QUANTUMSSL_ALLOWED_TARGETS=example.com quantumssl serve
```

- **Profiles:** `cnsa2` (default; strict CNSA 2.0 for National Security Systems) or `nist` (NIST FIPS 203/204/205 and IR 8547).
- **Formats:** `text` on a terminal, `json` when piped, `md`, `html` or `pdf`.
- **API:** the portal's JSON API needs a token from its administrator. It is described in [`internal/server/openapi/openapi.json`](internal/server/openapi/openapi.json) (OpenAPI 3.1).
- **Exit codes:** `0` OK, `1` `--fail-on` triggered, `2` processing error, `3` invalid input.

Give it only certificates. If a file also contains a private key, the command-line tool ignores the key and never prints or stores it. The portal never stores private keys.

The scanner only reads: it connects, records what the server offers and disconnects.

## Development

`make check` runs the checks CI runs on every push. `CLAUDE.md` lists the other commands, and `testenv/README.md` describes the integration test servers.

Comments in the code cite `SPEC`, `docs/…`, `spec/…` and decision numbers such as `D-101`. Those are the maintainer's design notes, which are not part of this repository.

To report a vulnerability, see `SECURITY.md`.

## Licence

Copyright 2026 Keith Goodlip. Licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`). Third-party licences are in `THIRD_PARTY_NOTICES.md`.

QuantumSSL is an independent project. It is not affiliated with or endorsed by the NSA, NIST or Qualys SSL Labs.
