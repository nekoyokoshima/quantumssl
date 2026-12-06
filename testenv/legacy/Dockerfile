# SSL 3.0 test server (testenv S5), LOCAL USE ONLY: compose profile "legacy" (DECISIONS D-061).
# Packaged OpenSSL builds have no SSL 3.0, so this compiles OpenSSL 3.5 LTS from the pinned source
# tarball with SSL 3.0 enabled. CI never builds it (it takes minutes to compile): the unit tests
# replay the handshake bytes recorded from it (internal/tlsprobe/testdata/captures/ssl3).
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build

ARG OPENSSL_VERSION=3.5.10
# From the OpenSSL release's .sha256 file, checked against the download on 2026-12-04.
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

RUN apk add --no-cache build-base perl linux-headers
WORKDIR /src
RUN wget -q "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
    && echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c - \
    && tar xzf "openssl-${OPENSSL_VERSION}.tar.gz"
WORKDIR /src/openssl-${OPENSSL_VERSION}
RUN ./Configure enable-ssl3 enable-ssl3-method enable-weak-ssl-ciphers no-shared no-docs no-tests \
        -static --prefix=/opt/openssl --openssldir=/opt/openssl \
    && make -j"$(nproc)" build_programs \
    && ./apps/openssl version | grep -q "^OpenSSL ${OPENSSL_VERSION} " \
    && cp apps/openssl /openssl

FROM scratch
COPY --from=build /openssl /openssl
USER 10001
ENTRYPOINT ["/openssl"]
