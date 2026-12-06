# The QuantumSSL portal. Built from the released static binaries, never from source: nothing is
# compiled or run here (no RUN), so both architectures build anywhere without emulation.
# The build context is dist/image, written by tools/release/image-context.sh.
#   make image         both architectures from a local snapshot build
#
# Base: no shell, no package manager; CA certificates and the user nonroot (65532). Its signature
# was verified on 2026-12-06 (identity keyless@distroless.iam.gserviceaccount.com).
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG TARGETPLATFORM
ARG VERSION
ARG REVISION
ARG IMAGE=ghcr.io/nekoyokoshima/quantumssl

LABEL org.opencontainers.image.title="QuantumSSL" \
      org.opencontainers.image.description="Grades TLS endpoints and certificates for post-quantum readiness" \
      org.opencontainers.image.source="https://github.com/nekoyokoshima/quantumssl" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"

COPY $TARGETPLATFORM/quantumssl /usr/local/bin/quantumssl
COPY licenses/ /usr/share/doc/quantumssl/
# The release files, served by the portal's Downloads page.
COPY downloads/ /srv/downloads/
# The only writable folder: an empty one owned by the user, so a new named volume is writable.
COPY --chown=65532:65532 data/ /var/lib/quantumssl/

ENV QUANTUMSSL_DOCKER_IMAGE=$IMAGE:$VERSION

USER 65532:65532
EXPOSE 8080
VOLUME /var/lib/quantumssl
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/quantumssl", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/quantumssl"]
CMD ["serve"]
