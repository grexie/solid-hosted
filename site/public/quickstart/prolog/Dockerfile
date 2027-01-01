# syntax=docker/dockerfile:1.7
FROM ghcr.io/grexie/solid-builder:0.9 AS builder
WORKDIR /app
COPY . .

# Compile ahead of time (.cwasm embedded) and package a signed self-booting executable.
# Signing key is passed via a BuildKit secret mount so private keys never enter image layers.
RUN --mount=type=secret,id=solid_signing_key,required=false \
    mkdir -p /out && \
    solid build --typescript server.ts --link prolog:rules.pl --precompile -o app.solid && \
    if [ -s /run/secrets/solid_signing_key ]; then \
      solid pkg app.solid -o /out/solid-app --sign-key "$(tr -d '\r\n' < /run/secrets/solid_signing_key)"; \
    else \
      solid pkg app.solid -o /out/solid-app; \
    fi

FROM ghcr.io/grexie/solid-runtime:0.9
COPY --from=builder --chown=65532:65532 /out/solid-app /app/solid-app
EXPOSE 8080
ENTRYPOINT ["/app/solid-app"]
