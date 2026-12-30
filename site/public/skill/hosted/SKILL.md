---
name: solid-hosted
description: Deploy, manage, scale, and debug portable `.solid` WASI Preview 2 applications on Solid Hosted (`https://solid.grexie.com`) using the Streamable HTTP MCP server (`/mcp`), Passkey-minted per-user tokens, Base Package or Pay-As-You-Go Stripe billing, BYO S3 `solid-storage`, public & write-only secret Org/App env vars, Cloudflare for SaaS custom domains, Lambda-model WebSockets, and multi-user Org RBAC.
---

# Solid Hosted — Agent Deployment & Management Skill

**Production Endpoint:** `https://solid.grexie.com`  
**MCP Server (Streamable HTTP JSON-RPC 2.0):** `https://solid.grexie.com/mcp`  
**Passkey Console (No Email / No Password):** `https://solid.grexie.com/console/`  
**Open-Source Solid Runtime Skill:** `https://solid.grexie.com/skill/SKILL.md`

---

## 1. Authentication (Passkey-Only & Per-User MCP Tokens)

Solid Hosted uses **WebAuthn Passkeys exclusively** (no email addresses, no passwords).

1. A user creates an **Organisation** (choosing any `org_name` and `username` — usernames are unique within an organisation and do **not** need to be unique across organisations) or accepts a one-time Passkey invite link (`https://solid.grexie.com/console/?invite=inv_...`) issued by an Org `Owner` or `Manager`.
2. Inside the Passkey Console (`MCP` tab), each enabled user mints their own personal scoped bearer token (`sh_live_...`).
3. Every MCP request enforces that user's exact `OrgRole` (`owner`, `manager`, `developer`, `viewer`) and `enabled` flag. Disabling or resetting a user immediately revokes their Passkeys, sessions, and MCP tokens.

### Connecting an AI Agent to the MCP Server

```json
{
  "mcpServers": {
    "solid-hosted": {
      "url": "https://solid.grexie.com/mcp",
      "headers": {
        "Authorization": "Bearer sh_live_YOUR_PASSKEY_MINTED_TOKEN"
      }
    }
  }
}
```

---

## 2. Pricing & Billing (Zero Free Tier — 100% Paid Up Front via Stripe)

Solid Hosted has **no free tier** and **no surprise bills** (hard-stop cleanly at `402 Payment Required` when balance hits zero):

| Plan | Price | Included / Metering |
|---|---|---|
| **Base Package** *(scales by app count)* | **\$10 / year per app** (1+ apps) or **\$1 / month per app** (5 app minimum) | 50M fuel/mo, 10 MB `solid:db` DynamoDB included allocation (overage billed per MB/month from overage credits), 1 GiB egress/mo, S3 stack volumes & BYO S3 `solid-storage`, 1 Cloudflare for SaaS custom domain, remote `solid-debug` per app. |
| **Overage Credit Packs** *(add-on)* | **\$5 / \$25 / \$100 / \$500 / \$1,000 / \$5,000** (never expire) | Automatically drawn down when a Base app exceeds its monthly allowance (including `solid:db` MB/month storage above 10 MB) so traffic never throttles abruptly. |
| **Pay-As-You-Go** *(prepaid credits only)* | **\$0** base subscription; load **\$10 / \$25 / \$50 / \$100 / \$500 / \$1,000 / \$5,000** credits | Deploy unlimited apps & stacks; metered per unit: \$0.0002 / 1M fuel, \$0.015 / MiB egress, \$0.05 / 1k RCU, \$0.25 / 1k WCU, \$0.0025 / MB-month `solid:db` storage (after 10 MB/app included), \$0.15 / mo custom domain. |

---

## 3. MCP Tools (`POST https://solid.grexie.com/mcp`)

| Tool | Min Role | Purpose |
|---|---|---|
| `solid_hosted_account_status` | `viewer` | Inspect org billing mode, paid Base app slots, prepaid credits, your role, and org env vars. |
| `solid_hosted_list_apps` | `viewer` | List org apps, domains, release SHA-256, env var views, and `solid-storage` S3 mounts. |
| `solid_hosted_create_app` | `developer` | Provision a paid app on `https://<slug>.grexie.dev` (or pass `"auto"` / omit `name` for a random 3-word name like `fast-wired-panda.grexie.dev`). |
| `solid_hosted_delete_app` | `developer` | Request deletion of a standalone `.solid` app (frees its Base App slot & removes domains). Always returns a 15-minute Passkey `approval_url` — requires explicit human WebAuthn Passkey confirmation before deletion occurs. Pass `approval_id` to poll status. |
| `solid_hosted_create_deploy_upload` | `developer` | Mint a short-lived single-use direct binary upload URL (`POST`/`PUT` up to 32 MiB via `curl --data-binary @app.solid`) — **recommended for all `.solid` artifacts > 64 KB** so binaries never bloat MCP JSON. |
| `solid_hosted_deploy_solid` | `developer` | Deploy a `.solid` artifact via inline `solid_base64` (small files), `solid_url` (`https://...`), or `create_upload_url: true` to mint a direct binary upload ticket. |
| `solid_hosted_set_app_env` | `developer` | Set/delete **public** (`secret: false`) or **write-only secret** (`secret: true`) app env vars (overrides org env vars). |
| `solid_hosted_set_org_env` | `manager` | Set/delete **public** or **write-only secret** org-level env vars inherited by all org apps. |
| `solid_hosted_mount_storage` | `developer` | Mount a **Bring-Your-Own S3-compatible bucket** (AWS S3, Cloudflare R2, MinIO, B2, Spaces) as a writable VFS (`solid-storage`). |
| `solid_hosted_add_custom_domain` | `developer` | Attach a custom domain via **Cloudflare for SaaS** (`delegated_dcv`, `http`, or `txt`; 15 certs/min guardrail). |
| `solid_hosted_manage_users` | `manager` | `list`, `invite` (username + role → one-time Passkey signup URL), `reset` (revoke & re-issue Passkey URL), `set_enabled`, `set_role`. |
| `solid_hosted_debug_metrics` | `viewer` | Fetch live remote `solid-debug` metrics and recent trace events for an app. |
| `solid_hosted_create_checkout` | `manager` | Generate a live Stripe Checkout URL for Base App slots or prepaid overage / PAYG credits. |
| `solid_hosted_list_stacks` | `viewer` | List all deployed `solid-stack.yml` stacks, services, virtual networks, S3 volumes, and `grexie.dev` public URLs. |
| `solid_hosted_deploy_stack` | `developer` | Atomically deploy/update a `solid-stack.yml` stack (inline `services_artifacts` or `create_upload_urls: true` for large binaries). Rolls back cleanly as one unit on any failure. |
| `solid_hosted_commit_stack_deploy` | `developer` | Atomically commit a staged stack deploy transaction (`tx_id`) after uploading all service `.solid` binaries (or roll back completely on error). |
| `solid_hosted_abort_stack_deploy` | `developer` | Explicitly abort and roll back a staged stack deploy transaction (`tx_id`). |
| `solid_hosted_delete_stack` | `developer` | Atomically delete a deployed stack and all of its services. |

---

## 4. Platform Capabilities for Guest `.solid` Apps

### Environment Variables (Public vs Write-Only Secrets)
- Organisation-level env vars are inherited by every app in the org; per-app env vars override org keys of the same name.
- **Public (`secret: false`):** Readable and editable later via Console, REST API, and MCP.
- **Secret (`secret: true`):** Write-only — once stored, `value` is **never** returned (`null`) by any API or MCP tool, while injected cleanly into the Wasm worker's `WasiCtx` environment at execution time.

### `solid-storage` — Bring Your Own S3 / R2 Writable VFS
Attach any S3-compatible bucket to `/data`, `/uploads`, or any non-root path:
- Supports AWS S3, Cloudflare R2 (`region: "auto"`), MinIO (`force_path_style: true`), Backblaze B2, Tigris, Wasabi, and DigitalOcean Spaces.
- Guest Wasm code simply uses standard `std::fs` (`wasip2` filesystem) against `/data/...` with write-through durability across stateless auto-scaling ECS Fargate replicas.
- Private VPC / RFC1918 / IMDS / ECS metadata custom endpoints are strictly blocked (SSRF protection).

### Lambda-Model WebSockets (`$connect` / `$message` / `$disconnect`)
Clients can upgrade any route (`wss://<slug>.grexie.dev/ws`) without holding Wasm instances open indefinitely:
- `solid-daemon` holds idle WebSocket connections in Rust/Tokio (~a few KB per socket) and answers RFC 6455 `Ping`/`Pong` frames on the host with **zero Wasm fuel**.
- Discrete lifecycle events invoke your precompiled `.csolid` `wasi:http/incoming-handler` ephemerally:
  - `POST /_solid/ws/connect?connection_id=<id>&path=<orig_path>` — return `401`/`403` to reject; `200` to accept.
  - `POST /_solid/ws/message?connection_id=<id>&opcode=text|binary` — request body is the client frame; non-empty `200` response body is sent back as a frame (set `X-Solid-Ws-Broadcast: true` to broadcast to all connected clients of the app).
  - `POST /_solid/ws/disconnect?connection_id=<id>` — invoked on close for state cleanup in `solid:db`.

### Multi-Service Stacks (`solid-stack.yml` / `solid-stack.yaml`)
- Declare `networks`, `volumes`, `services`, `env_files` (first = least precedence, commentable/expandable `.env`), and expandable `environment` (expands `env_files` first, then system env vars).
- **`default` network** exposes attached services publicly with collision-free random 3-word hostnames on `grexie.dev` (e.g. `https://fast-wired-panda.grexie.dev`); all other named networks remain internal-only and are routed by the central `solid-vnet` service (first network listed has least precedence for naming).
- **Public `bind` / `ports`** only permit port `80`, which automatically routes to a TLS bind (`443` / `308 Permanent Redirect` to `https://`); arbitrary non-80 public ports and loopback binds on hosted stacks are rejected (loopback binds like `127.0.0.1:8080` remain allowed for local `solid run`).
- **Stack volumes** provision S3 folders under `solid-hosted-stack-volumes/<username>/<stack-id>/<volume-name>` mounted into service VFS paths with Docker-style `:ro` support.
- Run locally with `solid run solid-stack.yml` or deploy atomically from CLI with `solid deploy` (browser Passkey OAuth 2.1 + PKCE) or MCP (`solid_hosted_deploy_stack`).

### End-to-End Agent Deployment Workflow
1. Build your `.solid` bundle locally using the open-source `solid` CLI (`solid pkg --bundle solid.toml -o app.solid`).
2. Call `solid_hosted_account_status` to confirm paid app slots or prepaid PAYG credits (if zero, call `solid_hosted_create_checkout` and send the Stripe Checkout URL to the user).
3. Call `solid_hosted_create_app` -> `solid_hosted_set_app_env` -> (optional) `solid_hosted_mount_storage` -> `solid_hosted_create_deploy_upload` and upload the binary with `curl -fsS -X POST -H 'Content-Type: application/octet-stream' --data-binary @app.solid '<upload_url>'` (or `solid_hosted_deploy_solid` with inline `solid_base64` for small files).
4. Verify live on `https://<slug>.grexie.dev` (using your custom slug or automatic three-word alias like `fast-wired-panda.grexie.dev`) and inspect telemetry with `solid_hosted_debug_metrics`.
