# Test TLS servers for the integration suite: Alpine's packaged OpenSSL 3.5 LTS (DECISIONS D-061).
# Verified 2026-12-04: Alpine 3.24 ships OpenSSL 3.5.10 with ML-KEM, the RFC 10024 hybrids and
# ML-DSA, and allows TLS 1.0 at @SECLEVEL=0. No compiling, so CI stays light.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

RUN apk add --no-cache openssl \
    && openssl version | grep -q '^OpenSSL 3\.5\.' \
    && adduser -D -H -u 10001 tls

USER 10001
ENTRYPOINT ["openssl"]
