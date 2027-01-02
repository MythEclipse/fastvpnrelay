# syntax=docker/dockerfile:1
# Single-stage runtime image packaging the static musl binaries built once per
# architecture by release.yml (linux/amd64 + linux/arm64). No toolchain here.
FROM alpine:3.21

ARG TARGETARCH

LABEL org.opencontainers.image.title="fastvpnrelay"

RUN apk add --no-cache ca-certificates \
    && addgroup -S fastvpnrelay \
    && adduser -S -G fastvpnrelay -h /app -s /sbin/nologin fastvpnrelay \
    && mkdir -p /app/storage /var/lib/fastvpnrelay /etc/fastvpnrelay \
    && chown -R fastvpnrelay:fastvpnrelay /app /var/lib/fastvpnrelay

WORKDIR /app

COPY --chmod=0755 ${TARGETARCH}/fastvpnrelay /usr/local/bin/fastvpnrelay
COPY public ./public
COPY resources ./resources
COPY fastvpnrelay.toml /etc/fastvpnrelay/config.toml
COPY profiles /etc/fastvpnrelay/profiles

ENV FASTVPNRELAY_CONFIG=/etc/fastvpnrelay/config.toml \
    FASTVPNRELAY_PUBLIC_LISTEN=0.0.0.0:18443 \
    FASTVPNRELAY_LOCAL_LISTEN=127.0.0.1:18890 \
    FASTVPNRELAY_ADMIN_LISTEN=127.0.0.1:18900 \
    FASTVPNRELAY_VPN_PROFILES_DIR=/etc/fastvpnrelay/profiles \
    APP_ENV=production \
    APP_DEBUG=false \
    RUST_LOG=fastvpnrelay=info,app=info

USER fastvpnrelay
EXPOSE 18443

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:18900/health"]

ENTRYPOINT ["/usr/local/bin/fastvpnrelay"]
CMD ["serve"]
