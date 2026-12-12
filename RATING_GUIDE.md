# QuantumSSL rating guide

How QuantumSSL grades a TLS server or an uploaded certificate.

The method is the one of the [SSL Labs SSL Server Rating Guide](https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide) (version 2009r), adapted to NSA advisory PP-26-4956, "Immediate Actions to Push Toward Post-Quantum". The four steps, the letter thresholds and the rule "zero in one category means zero overall" are the same. The scoring tables are different, so that readiness for post-quantum cryptography decides the grade. In this guide, "§" with a number means a section of the advisory.

This guide describes **rating version 1.3.1**. The rules are data in the program: [`internal/rating/rating.yaml`](internal/rating/rating.yaml). Every result names the rules that applied to it, with their sources.

Grades are advisory. They are not a compliance certification. QuantumSSL is not affiliated with or endorsed by the NSA, NIST, Google, Microsoft, Apple, Mozilla or Qualys SSL Labs.

**Two profiles.** You choose what to grade against:

| Profile | Measures against |
|---|---|
| `cnsa2` | CNSA 2.0, the NSA's suite for US National Security Systems. The strict one |
| `nist` | NIST's post-quantum standards (FIPS 203, 204 and 205) and NIST IR 8547 |

## 1. Method

1. **Certificate inspection.** Is the certificate valid and trusted? Some failures decide the grade on their own (section 2).
2. **Category scores.** Four categories get 0 to 100 points each (section 3).
3. **Combination.** The weighted sum is the score. A zero in any category makes the whole score zero. The score gives a letter:

| Score | Grade |
|---|---|
| 80 or more | A |
| 65 or more | B |
| 50 or more | C |
| 35 or more | D |
| 20 or more | E |
| less than 20 | F |

4. **Rules.** Caps and a bonus for what numbers cannot express (section 4). A cap only lowers a grade. Only the A+ rule raises one.

Two more grades stand outside this order: **T** (not trusted) and **M** (the certificate is for another name). The result then also shows the grade the server would have had otherwise, as "if trusted". If several apply, F comes before T, and T before M.

**The baseline grade.** Every result for a server also shows a grade made with the original SSL Labs tables, so you can see "classical TLS: A, post-quantum readiness: C". It uses their tables and certificate inspection only, without their later caps, so the real SSL Labs grade may be lower.

## 2. Certificate inspection

| Condition | Result |
|---|---|
| The name does not match (only when a host name is known) | M |
| Self-signed, unknown CA, or another error in the chain | T |
| A SHA-1 signature in the chain, except a root's signature on itself | T |
| Not yet valid, or expired | F |
| Revoked (only when revocation was checked) | F |
| An MD2 or MD5 signature | F |
| An insecure key: RSA or DSA below 2048 bits, elliptic curves below 224 bits, or a known weak key | F |
| From 15 March 2027: a CA with an ECDSA P-256 key in a publicly trusted chain (rule R15) | T |

Private CAs are legitimate. You can supply your own trust anchors, and a chain that ends at one counts as trusted. The report says which one was used.

An ECDSA P-256 key in the server's own certificate is a finding in both profiles, because Chrome and Microsoft urge moving away from it, and Apple urges CAs to stop issuing such certificates. It does not change the score by itself.

## 3. Category scores

| Category | Weight | Advisory |
|---|---|---|
| Protocol support | 25% | §2 |
| Key exchange | 30% | §2, §5, Appendix |
| Authentication (certificate keys and signatures) | 20% | §1, §3, §4 |
| Cipher strength | 25% | Appendix |

SSL Labs has three categories. The advisory treats certificates as actions of their own, so authentication is a category here. Otherwise a server's old certificate would not show in its grade.

### 3.1 Protocol support

The score of the best version plus the score of the worst, divided by 2.

| Protocol | Score |
|---|---|
| TLS 1.3 | 100 |
| TLS 1.2 | 80 |
| TLS 1.1, TLS 1.0 | 20 |
| SSL 3.0, SSL 2.0 | 0 |

TLS 1.3 is the goal; TLS 1.2 is allowed for the time being (§2).

### 3.2 Key exchange

The score of the best accepted group plus the score of the worst, divided by 2. The worst one counts on purpose: the advisory says not to leave non-post-quantum defaults in place (§5). "Accepted" means that the server uses the group when it is the only one offered. The key exchange of TLS 1.2 counts as a group too.

| Key exchange | `cnsa2` | `nist` |
|---|---|---|
| MLKEM1024 (the only group of the CNSA 2.0 TLS profile) | 100 | 100 |
| SecP384r1MLKEM1024 (a hybrid that the advisory allows, but not in that profile) | 90 | 100 |
| X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM1024X448, curveSM2MLKEM768 | 80 | 100 |
| MLKEM512, SecP256r1MLKEM512, MLKEM512X25519 | 70 | 90 |
| ECDHE with P-384 or P-521; DHE or RSA key transport with 3072 bits or more | 60 | 60 |
| ECDHE with x25519, x448 or P-256; DHE or RSA key transport with 2048 to 3071 bits; the old Kyber drafts, which count as classical | 40 | 60 |
| DHE or RSA key transport with 1024 to 2047 bits; DH groups with a fixed small subgroup; brainpool and other curves | 20 | 20 |
| Anonymous, export or NULL key exchange; less than 1024 bits; a known weak key | 0 | 0 |

### 3.3 Authentication

The lower of two scores: the key in the server's certificate, and the weakest signature in the chain. A root's signature on itself does not count. A signature made with RSA or ECDSA scores no higher than the key that made it.

| Key | `cnsa2` | `nist` |
|---|---|---|
| ML-DSA-87 | 100 | 100 |
| ML-DSA-65, ML-DSA-44, SLH-DSA, their pre-hash forms, LMS/HSS, XMSS | 80 | 100 |
| Composite ML-DSA | 80 | 80 |
| ECDSA P-384 or P-521; RSA with 3072 bits or more | 60 | 60 |
| RSA with 2048 to 3071 bits; ECDSA P-256; Ed25519; Ed448 | 40 | 60 |
| DSA; other curves | 20 | 20 |
| RSA below 2048 bits; a known weak key | 0 | 0 |

| Signature | `cnsa2` | `nist` |
|---|---|---|
| ML-DSA-87 | 100 | 100 |
| ML-DSA-65, ML-DSA-44, SLH-DSA, their pre-hash forms, LMS/HSS, XMSS | 80 | 100 |
| Composite ML-DSA | 80 | 80 |
| RSA or ECDSA with SHA-384 or SHA-512 | 60 | 60 |
| RSA or ECDSA with SHA-256 or SHA-224; Ed25519; Ed448 | 40 | 60 |
| DSA; anything with SHA-1 | 20 | 20 |
| MD2, MD5 | 0 | 0 |

### 3.4 Cipher strength

The score of the strongest cipher plus the score of the weakest, divided by 2.

| Cipher | `cnsa2` | `nist` |
|---|---|---|
| AES-256-GCM | 100 | 100 |
| AES-256-CBC, AES-256-CCM, Camellia-256, ARIA-256 | 80 | 100 |
| ChaCha20-Poly1305 (not a NIST standard) | 80 | 80 |
| AES-128, Camellia-128, ARIA-128, SEED, Ascon-AEAD128 | 60 | 80 |
| 3DES, RC4, IDEA, DES, export ciphers | 20 | 20 |
| NULL (no encryption) | 0 | 0 |

## 4. Rules

They apply after the letter. If several caps apply, the lowest one counts. The result shows each with its reason.

| Rule | Condition | Effect | Source |
|---|---|---|---|
| R1 | SSL 2.0 or SSL 3.0 is accepted | F | SSL Labs; §2 |
| R2 | Anonymous, NULL or export suites are accepted | F | SSL Labs |
| R3 | TLS 1.0 or TLS 1.1 is accepted | C at most | §2 |
| R4 | RC4 or 3DES is accepted | C at most | Appendix |
| R5 | A key exchange with a score of 20 or less is accepted | B at most | §2 |
| R6 | No post-quantum key exchange is accepted | B at most | §2 |
| R7 | Post-quantum key exchange is accepted, but classical groups too | A- at most | §5 |
| R8 | Post-quantum key exchange is accepted, but only groups with a score below 90 in the profile, such as X25519MLKEM768 under `cnsa2` | A- at most | §2, Appendix |
| R9 | `cnsa2`: the server's certificate or an intermediate uses DSA, EdDSA, pairing-based cryptography, or a curve other than P-384 and P-521. `nist`: DSA, pairing-based cryptography, or a curve that is not from NIST | B at most | §1 |
| R10 | The root of trust is RSA 2048. Under `cnsa2` also any other root below RSA 3072 or P-384, such as P-256 | A- at most | §3 |
| R11 | The root of trust is weaker than RSA 2048 | C at most | §3 |
| R12 | TLS 1.3 is not supported | B at most | §2 |
| R13 | The server's certificate names neither a CRL nor an OCSP address | A- at most | CNSA 2.0 TLS profile |
| R14 | The server offers 0-RTT (early data) | A- at most | CNSA 2.0 TLS profile |
| R15 | A CA in the chain, intermediate or root, has an ECDSA P-256 key (below) | B at most, then T | Chrome, Microsoft and Apple |
| A+ | The grade is A and no cap applied; only TLS 1.3; every accepted group scores 100; every cipher is AES-256-GCM; the key and every signature in the chain score 100; the chain is trusted; nothing was left unchecked | A+ | Appendix; CNSA 2.0 TLS profile |

Under `cnsa2`, A+ means exactly the CNSA 2.0 TLS profile: MLKEM1024, AES-256-GCM and ML-DSA-87, and nothing else.

Expect most servers to get a B or a C under `cnsa2` today. Most servers do not offer post-quantum key exchange yet.

**R15: browsers and P-256.** From 15 March 2027, 00:00 UTC, Chrome blocks certificates whose chain to a root in Chrome's root store relies on a CA certificate with an ECDSA P-256 key. Chrome says the date may move earlier. Microsoft Edge does the same by that day, and Apple blocks all CA certificates with such a key in its root programme on that day. Firefox has announced no date.
- **Publicly trusted chain:** until that day B at most, with the days that are left. From that day on T, and the "if trusted" grade stays at B at most. Whether a chain is public is decided with a copy of Chrome's root store in the program. An unknown root counts as public.
- **Private CA:** no cap, before or after the date. Chrome's rule does not cover private CAs, Apple's covers only CAs in its programme, and Microsoft does not say. You get a finding and a warning instead.
- If the CA keys are not known, R15 does not apply, but there is no A+.
- **Two earlier dates** are shown and change no grade: from 15 January 2027 Apple forbids CAs to sign server certificates with a P-256 key, and on 23 February 2027 Windows stops trusting P-256 root certificates.

Sources, all of December 2026: the [Chrome Root Program's notice](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) (3 December), [Google's announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (updated 11 December), [Microsoft Edge's announcement](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) (4 December), [Microsoft's root programme](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md) (4 December), [Apple's root programme policy 2.1](https://github.com/apple/apple-root-program/blob/main/policy.md) (10 December) and [Mozilla's post](https://blog.mozilla.org/en/mozilla/post-quantum-transition/) (3 December).

## 5. Uploaded certificates

A certificate has no protocols and no ciphers, so it gets a grade of its own on the same scale.

1. Certificate inspection as in section 2. The name is checked only if you enter one.
2. The score is the authentication score (3.3). If you upload only the server's certificate, its chain cannot be judged. If only the issuer is missing, the trust is "unknown" and not T: the certificate is graded normally, but cannot get an A+.
3. R9 and R15 always apply; R10 and R11 apply when the root is known. R13 is a finding and not a cap.
4. A+ needs an A without caps, a score of 100 for the key and every signature, and a trusted chain.

## 6. The six actions of the advisory

Below the grade, every result shows the advisory's six actions with a status and what was found:

1. Inventory: protocols, groups, ciphers, keys and signatures.
2. TLS 1.3 with an approved profile.
3. Roots of trust.
4. Certificates and signatures with approved algorithms.
5. Post-quantum cryptography is on, and no other defaults are left on.
6. Whether mitigation is needed.

## 7. Examples

| Server | `cnsa2` | `nist` |
|---|---|---|
| TLS 1.2 and 1.3; x25519 and P-256; AES-128-GCM, AES-256-GCM and ChaCha20; RSA 2048, signed with SHA-256 | 62.5 points: **C** | 75 points: **B** |
| TLS 1.3 only; SecP384r1MLKEM1024 only; AES-256-GCM only; RSA 3072, signed with SHA-384; RSA 3072 root | 89 points: **A** | 92 points: **A** |
| The same with ML-DSA-87 for all keys and signatures | 97 points: **A** (a hybrid group, so no A+) | 100 points: **A+** |
| TLS 1.3 only; MLKEM1024 only; AES-256-GCM only; ML-DSA-87 for all keys and signatures | 100 points: **A+** | 100 points: **A+** |
| TLS 1.3; X25519MLKEM768 and x25519; AES-256-GCM; P-384, signed with SHA-384 | **A-** at most (R7, R8) | **A-** at most (R7) |
| Any server that accepts SSL 3.0 | **F** | **F** |
| The second server, with a P-256 intermediate and a public root, before 15 March 2027 | **B** (R9, R15) | **B** (R15) |
| The same from 15 March 2027 on | **T**, "if trusted" B | **T**, "if trusted" B |
| The same with a private CA | **B** (R9), with a warning | **A**, with a warning |

The certificates in these examples name a CRL or OCSP address, and the servers do not offer 0-RTT.
