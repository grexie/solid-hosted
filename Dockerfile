# syntax=docker/dockerfile:1.7
# Multi-target ARM64 (AWS Graviton / ECS Fargate) build for `solid-hosted`.
# Build with:
#   docker buildx build --platform linux/arm64 --target daemon -t <repo>/solid-daemon:latest .
#   docker buildx build --platform linux/arm64 --target egress -t <repo>/solid-egress:latest .
#   docker buildx build --platform linux/arm64 --target vnet   -t <repo>/solid-vnet:latest .

FROM --platform=linux/arm64 rust:1-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
      pkg-config libssl-dev cmake clang lld git ca-certificates \
    && ln -sf /usr/bin/ld.lld /usr/bin/ld \
    && ln -sf /usr/bin/ld.lld /usr/bin/aarch64-linux-gnu-ld \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build/solid-hosted
COPY Cargo.toml /build/solid-hosted/Cargo.toml
COPY crates /build/solid-hosted/crates

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/build/solid-hosted/target \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=1 \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=64 \
    CARGO_PROFILE_RELEASE_LTO=false \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    cargo build --release -j 1 --bin solid-daemon --bin solid-bastion --bin solid-vnet \
    && cp /build/solid-hosted/target/release/solid-daemon /usr/local/bin/solid-daemon \
    && cp /build/solid-hosted/target/release/solid-bastion /usr/local/bin/solid-bastion \
    && cp /build/solid-hosted/target/release/solid-vnet /usr/local/bin/solid-vnet

# --- Target 1: AWS ECS Fargate ARM64 multi-tenant daemon (`solid-daemon`) ---
FROM --platform=linux/arm64 debian:bookworm-slim AS daemon
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /usr/sbin/nologin solid
COPY --from=builder /usr/local/bin/solid-daemon /usr/local/bin/solid-daemon
USER solid
ENV PORT=8080
ENV RUST_LOG=info
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/readyz || exit 1
ENTRYPOINT ["/usr/local/bin/solid-daemon"]

# --- Target 2: Dedicated Zero-Trust External Egress Proxy (`solid-egress`) ---
FROM --platform=linux/arm64 debian:bookworm-slim AS egress
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /usr/sbin/nologin solid
COPY --from=builder /usr/local/bin/solid-bastion /usr/local/bin/solid-bastion
USER solid
ENV EGRESS_ONLY=true
ENV EGRESS_BIND=0.0.0.0:8444
ENV RUST_LOG=info
EXPOSE 8444
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/solid-bastion"]

# --- Target 3: Central Stack Virtual Network Router (`solid-vnet`) ---
FROM --platform=linux/arm64 debian:bookworm-slim AS vnet
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -s /usr/sbin/nologin solid
COPY --from=builder /usr/local/bin/solid-vnet /usr/local/bin/solid-vnet
USER solid
ENV VNET_BIND=0.0.0.0:8445
ENV RUST_LOG=info
EXPOSE 8445
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8445/readyz || exit 1
ENTRYPOINT ["/usr/local/bin/solid-vnet"]
