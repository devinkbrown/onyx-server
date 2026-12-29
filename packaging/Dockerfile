# Onyx Server — minimal, reproducible container image.
#
# The daemon is a single static musl binary (x86_64-linux-musl for amd64,
# aarch64-linux-musl for arm64) with ZERO external dependencies, so the runtime
# image is just the binary + a quickstart config. The binary's provenance is
# anchored by dist/SHA256SUMS — anyone can rebuild it and confirm it
# byte-for-byte with `packaging/verify-release.sh`.
#
#   1. Build a release candidate:     packaging/release.sh
#      Verify independent rebuild:   packaging/verify-release.sh dist/SHA256SUMS
#   2. Build the image:               docker build -f packaging/Dockerfile -t onyx-server:latest .
#   3. Run it:                        docker run --read-only --cap-drop=ALL --security-opt=no-new-privileges -p 6667:6667 -p 8080:8080 -v onyx-server:/data onyx-server:latest
#
# The node's sovereign identity key + account store live in /data — mount a
# volume to persist them across restarts. Point the Onyx web client at
# ws://<host>:8080 (build Onyx with VITE_IRC_WS, or use a hosted client).
#
# Only /data needs to be writable. Configuration lives beside the generated
# node key there; a read-only /etc config would prevent first-boot identity
# persistence. Named volumes inherit these initial contents. Bind mounts must
# be provisioned with private configuration/state owned by uid/gid 10001.
FROM alpine:3.20 AS binary-select

ARG TARGETARCH=amd64
COPY dist/ /dist/
RUN set -eu; \
    case "${TARGETARCH}" in \
        amd64) target="x86_64-linux-musl" ;; \
        arm64) target="aarch64-linux-musl" ;; \
        *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 2 ;; \
    esac; \
    set -- /dist/onyx-server-*-"${target}"; \
    if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then \
        echo "expected exactly one dist/onyx-server-*-${target} artifact" >&2; \
        exit 1; \
    fi; \
    cp "$1" /tmp/onyx-server; \
    chmod 0755 /tmp/onyx-server

FROM alpine:3.20

LABEL org.opencontainers.image.title="onyx-server" \
      org.opencontainers.image.description="onyx-server pure-Zig IRC/IRCX daemon" \
      org.opencontainers.image.source="https://github.com/devinkbrown/onyx-server" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

RUN adduser -D -u 10001 onyx-server \
    && mkdir -p /data \
    && chown onyx-server:onyx-server /data \
    && chmod 0700 /data

# The reproducible artifact produced by packaging/release.sh.
COPY --from=binary-select /tmp/onyx-server /usr/local/bin/onyx-server
COPY --chown=10001:10001 packaging/onyx-server.quickstart.toml /data/onyx-server.toml
RUN chmod 0600 /data/onyx-server.toml

USER 10001:10001
WORKDIR /data

# 6667 = plaintext IRC · 8080 = browser WebSocket (Onyx). Add TLS (6697/wss) via
# a production config with real certs.
EXPOSE 6667 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/onyx-server", "--version"]

ENTRYPOINT ["/usr/local/bin/onyx-server"]
CMD ["/data/onyx-server.toml"]
