# Solid Hosted

Multi-tenant hosting runtime, control plane, zero-trust egress proxy, virtual network router, and BYO S3 storage adapter for portable [Solid](https://github.com/grexie/solid) WASI Preview 2 (`.solid`) applications.

## Workspace Crates

- `crates/solid-daemon` — Multi-tenant Wasmtime/Solid HTTP & WebSocket runtime, Passkey/WebAuthn & MCP control plane, metered billing, and Cloudflare for SaaS custom-hostname integration.
- `crates/solid-bastion` — Dedicated zero-trust external egress proxy (`solid-egress`) isolating guest outbound traffic from host/VPC metadata endpoints.
- `crates/solid-vnet` — Stack virtual network router (`solid-vnet`) for private service-to-service communication across `solid-stack.yml` deployments.
- `crates/solid-hosted-common` — Shared tenant registry, tier quotas, billing ledger, stack definitions, and Cloudflare for SaaS state machine.
- `crates/solid-hosted-s3` — S3 artifact store for `.solid` bundles and precompiled `.cwasm` caches.
- `crates/solid-hosted-dynamodb` — Cost-controlled DynamoDB control plane and subscription-tier tenant DB buckets.
- `crates/solid-hosted-egress` — Authenticated egress tunnel client/policy crate.
- `crates/solid-storage` — Bring-Your-Own S3-compatible VFS mount adapter (`solid-storage`).

## Building & Testing

```bash
cargo test
```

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

## License

MIT — see [`LICENSE`](LICENSE).
