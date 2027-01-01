# Solid Hosted

Multi-tenant hosting runtime, control plane, zero-trust egress proxy, virtual network router, immutable release distribution, and BYO S3 storage adapter for portable [Solid](https://github.com/grexie/solid) WASI Preview 2 (`.solid`) applications.

## Workspace Crates

- `crates/solid-daemon` — Multi-tenant Wasmtime/Solid HTTP & WebSocket runtime, Passkey/WebAuthn & MCP control plane, metered billing, free health sidecars, multi-provider webhooks, `ws://health.solid.internal/` live event stream, hardened playground sandbox, and Cloudflare for SaaS custom-hostname integration.
- `crates/solid-bastion` — Dedicated zero-trust external egress proxy (`solid-egress`) isolating guest outbound traffic from host/VPC metadata endpoints.
- `crates/solid-vnet` — Stack virtual network router (`solid-vnet`) for private service-to-service communication across `solid-stack.yml` deployments.
- `crates/solid-hosted-common` — Shared tenant registry, tier quotas, billing ledger, stack definitions, and Cloudflare for SaaS state machine.
- `crates/solid-hosted-s3` — S3 artefact store for `.solid` bundles and precompiled `.cwasm` caches.
- `crates/solid-hosted-dynamodb` — Cost-controlled DynamoDB control plane and subscription-tier tenant DB buckets.
- `crates/solid-hosted-egress` — Authenticated egress tunnel client/policy crate.
- `crates/solid-storage` — Bring-Your-Own S3-compatible VFS mount adapter (`solid-storage`).

## Versioned Immutable Downloads (`https://solid.grexie.com/downloads/`)

Every downloadable CLI archive, language plugin, plugin bundle, composable platform packaging plugin (`pkg-<platform>.solid-plugin`), browser Wasm compiler, checksum file, and Ed25519 signature carries its release version in its filename and is served with `Cache-Control: public, max-age=31536000, immutable` from write-once S3 storage:

- Discovery pointer: `https://solid.grexie.com/downloads/latest.json` (`Cache-Control: public, max-age=60, must-revalidate`)
- Installer script: `https://solid.grexie.com/install.sh` (`Cache-Control: public, max-age=60, must-revalidate`, supports `SOLID_VERSION=<ver>` / `--version <ver>`, `--platforms <csv>`, and `--from <dir>`)
- Versioned filenames (using `0.9.2` as an example):
  - `solid-{linux,darwin}-{amd64,arm64}-0.9.2.tar.gz`
  - `solid-pkg-{linux,darwin,windows}-{amd64,arm64}-0.9.2.tar.gz`
  - `solid-plugins-0.9.2.tar.gz`
  - `solid-plugin-<lang>-0.9.2.solid-plugin`
  - `solid-compiler-<lang>-0.9.2.wasm`
  - `SHA256SUMS-0.9.2.txt` and `SHA256SUMS-0.9.2.txt.sig`

## Building & Testing

```bash
cargo test --workspace
```

Site and ECS deployments are gated on green CI for the exact target commit SHA via `scripts/ci-release-gate.sh`, `scripts/deploy-site.sh`, and `scripts/deploy-ecs.sh`.

Build ARM64 container targets (`daemon`, `egress`, `vnet`):

```bash
docker buildx build --platform linux/arm64 --target daemon -t solid-daemon:latest .
docker buildx build --platform linux/arm64 --target egress -t solid-egress:latest .
docker buildx build --platform linux/arm64 --target vnet   -t solid-vnet:latest .
```

## Configuration

All runtime credentials and infrastructure identifiers are injected via environment variables / AWS Secrets Manager (see [`deploy/cloudformation.yaml`](deploy/cloudformation.yaml)):

- `ADMIN_API_TOKEN`, `EGRESS_SHARED_SECRET`, `VNET_SHARED_SECRET`
- `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, optional `STRIPE_PRICE_BASE_MONTHLY`, `STRIPE_PRICE_BASE_ANNUAL`, `STRIPE_PRICE_CREDITS_<USD>`, `STRIPE_PRODUCT_CREDITS`
- `CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_FALLBACK_ORIGIN`
- `SOLID_PUBLIC_URL`, `SOLID_PUBLIC_APP_DOMAIN`, `WEBAUTHN_RP_ID`

## Licence

MIT — see [`LICENSE`](LICENSE).
