# testenv: integration test servers

OpenSSL test servers for the `integration` build tag (SPEC §11, docs/DECISIONS.md D-073). Every server listens on **127.0.0.1 only**; integration tests refuse any other address.

```bash
make testenv-up        # PKI + the twelve CI servers (Alpine 3.24, OpenSSL 3.5.10)
make integration       # go test -race -tags integration ./...
make testenv-legacy    # optional: also S5 (SSL 3.0), compiled from source, local only
make record            # re-record internal/tlsprobe/testdata/captures (needs testenv-legacy)
make testenv-down
```

- **PKI.** `testenv/gen` (`go run testenv/gen/main.go -out testenv/pki`) writes the CA roots, chains, private keys and the RFC 5114 DH parameters. `testenv/pki/` is gitignored and regenerated on every `make testenv-up`. Its keys exist only for these local servers. Certificates are valid relative to the run, so "expired" stays expired. The S12 hierarchy is also valid from before 1 February 2027 to after 1 June 2027, so it can be assessed on both sides of 15 March 2027 with `--as-of` (D-089). Trust anchor for scans: `--ca-bundle testenv/pki/roots.pem`. Every leaf carries an OCSP URL under `.invalid`, which is never contacted, except S11.
- **Images.** `openssl/` is Alpine's packaged OpenSSL 3.5 LTS, with nothing compiled, so CI stays light. `legacy/` compiles OpenSSL 3.5.10 from the release tarball (SHA-256 pinned) with SSL 3.0 enabled. It is in the compose profile `legacy`, is never built in CI, and its handshake bytes are replayed by the unit tests.

## Servers and expected grades

Grades come from `quantumssl tls --ca-bundle testenv/pki/roots.pem` and are checked by `internal/cli/tls_integration_test.go`.

| # | Port | Configuration | `cnsa2` | `nist` | Covers |
|---|---|---|---|---|---|
| S1 | 44301 | TLS 1.3 only, SecP384r1MLKEM1024 only, TLS_AES_256_GCM_SHA384, RSA 3072 chain (SHA-384) | 89, **A** | 92, **A** | §11 row 1, guide §7 ex. 2 |
| S2 | 44302 | TLS 1.3, X25519MLKEM768 + x25519, AES-256-GCM, P-384 chain (ecdsa-SHA384, D-018) | 80, R7 R8, **A-** | 86, R7, **A-** | §11 row 2, ex. 5 |
| S3 | 44303 | TLS 1.2 + 1.3, x25519 + P-256, AES-128/256-GCM + ChaCha20, RSA 2048 leaf (SHA-256) | 62.5, R6, **C** | 75, R6, **B** | §11 row 3, ex. 1 |
| S4 | 44304 | TLS 1.0-1.3, SecP384r1MLKEM1024 + P-384, AES-256 only, RSA 3072 | 72 (B), R3 R7, **C** | 76 (B), R3 R7, **C** | §11 row 4: R3 lowers the grade |
| S5 | 44305 | SSL 3.0-TLS 1.2, P-256, AES256-SHA + ECDHE-AES256-GCM, RSA 2048 (legacy profile) | **F** (R1) | **F** (R1) | §11 row 5 |
| S6 | 44306 | S1 with an expired leaf | **F** (89 if valid) | **F** (92) | §11 row 6 |
| S7 | 44307 | S1 with a self-signed leaf | **T** (89 if trusted) | **T** (92) | §11 row 7 |
| S8 | 44308 | TLS 1.3, MLKEM1024 only, AES-256-GCM only, ML-DSA-87 chain | 100, **A+** | 100, **A+** | ex. 4, the CNSA 2.0 TLS profile |
| S9 | 44309 | TLS 1.2 only, DHE with the RFC 5114 §2.3 group (IKE group 24), RSA 3072 | 63, R5 R6 R12, **C** | 63, R5 R6 R12, **C** | fixed-subgroup DH detection |
| S10 | 44310 | S1 with 0-RTT early data (16384 bytes) | 89, R14, **A-** | 92, R14, **A-** | R14 detection |
| S11 | 44311 | S1 without an OCSP URL or CRL distribution point | 89, R13, **A-** | 92, R13, **A-** | R13 |
| S12 | 44312 | S1 with an ECDSA P-256 intermediate (own RSA 3072 root, a private anchor) | 85, R9, **B** | 92, **A** | R15 private branch: no cap before or after 15 March 2027 (`--as-of`), `browser_trust` finding and warning (D-083) |
| S13 | 44313 | S8 plus a second certificate, RSA 3072 (`-dcert`) | 100, **A+** (ML-DSA chain) | 100, **A+** (Chrome's chain = ML-DSA) | D-070/D-085: one chain per client; the RSA chain is reported under "Also served" |

R15's public branch (cap B, then T from 15 March 2027) needs a chain to a Chrome Root Store root, which no local server can have. It is tested with a real P-256 Chrome Root Store root in `internal/certs` and `internal/cli` (`TestR15_PublicRootUpload`, `TestAsOf_R15`).

The OpenSSH and strongSwan rows of SPEC §11 arrive with their scanners in Phase 5.

## Not covered here

- **SSL 2.0**: no OpenSSL since 1.1.0 can serve it. The parser is unit-tested on hand-built bytes.
- **STARTTLS**: `openssl s_server` has no server-side STARTTLS. All six protocols are unit-tested against in-process fakes.
- **Kyber draft groups and the extra IANA hybrids (D-002)**: OpenSSL 3.5 does not serve them. They are unit-tested against the simulated server.
