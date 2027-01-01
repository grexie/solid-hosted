---
name: solid-hosted
description: Deploy, manage, scale, and debug portable `.solid` WASI Preview 2 applications on Solid Hosted (`https://solid.grexie.com`) using one-click Passkey OAuth 2.1 MCP onboarding (`/mcp`), the automatic 40-day free Starter trial, prepaid Starter/Pro/Scale packages and per-app slot assignment, BYO S3 `solid-storage`, public & write-only secret Org/App env vars, Cloudflare for SaaS custom domains, Lambda-model WebSockets, and multi-user Org RBAC.
---

# Solid Hosted — Agent Deployment & Management Skill

**5-Minute Quickstart:** `https://solid.grexie.com/quickstart`  
**Production Endpoint:** `https://solid.grexie.com`  
**MCP Server (Streamable HTTP JSON-RPC 2.0, OAuth 2.1 + PKCE):** `https://solid.grexie.com/mcp`  
**Passkey Console (No Email / No Password):** `https://solid.grexie.com/console/`  
**Open-Source Solid Runtime Skill:** `https://solid.grexie.com/skill/SKILL.md`  
**Canonical Hosted App Domain:** `https://<slug>.grexie.dev`

---

## 1. Default Onboarding: One-Click MCP Passkey OAuth 2.1 Sign-Up

Solid Hosted uses **WebAuthn Passkeys exclusively** (no email addresses, no passwords). Every new account **automatically receives one free Starter package slot for 40 days from sign-up**, with **no payment card required**.

### Recommended Flow (Zero Manual Token Copying)
1. Add the unauthenticated MCP server URL **`https://solid.grexie.com/mcp`** to your AI client:
   - **Cursor:** `cursor://anysphere.cursor-deeplink/mcp/install?name=solid-hosted&config=eyJ1cmwiOiJodHRwczovL3NvbGlkLmdyZXhpZS5jb20vbWNwIn0=`
   - **VS Code:** `vscode:mcp/install?%7B%22name%22%3A%22solid-hosted%22%2C%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fsolid.grexie.com%2Fmcp%22%7D`
   - **Claude Code:** `claude mcp add --transport http solid-hosted https://solid.grexie.com/mcp` (or add `https://solid.grexie.com/mcp` as a Custom Connector in Claude Desktop)
   - **Antigravity:** Plugins → MCP Servers → `+ Custom` → `https://solid.grexie.com/mcp` (or `"serverUrl": "https://solid.grexie.com/mcp"` in `mcp_config.json`)
2. When the client connects to `/mcp`, Solid Hosted advertises standard MCP OAuth 2.1 discovery (`/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`) with Dynamic Client Registration (`/oauth/register`) and required PKCE (`S256`).
3. The browser opens the single-step Passkey sign-up / sign-in page (with pre-filled editable default organisation and user names). **One Passkey ceremony** creates the account, automatically assigns the **40-day Starter (trial) slot** (default `*.grexie.dev` subdomain only), mints a trial-scoped MCP credential, and binds it back to the agent automatically.
4. **Existing users** can sign in with their existing Passkey on the same page to connect their existing organisation without creating a second account or restarting/extending their trial.
5. **Fallback for clients without automatic OAuth 2.1:** Call the narrowly scoped unauthenticated `solid_hosted_start_signup` tool on `https://solid.grexie.com/mcp` to obtain a short-lived, single-use browser Passkey sign-up link bound to your session, and show it to the user.
6. **Secondary fallback (manual token):** Users can still mint a personal scoped token (`sh_live_...`) inside `https://solid.grexie.com/console/#mcp` and pass `Authorization: Bearer sh_live_...`. Never log, commit, or embed real tokens in prompts or configs.

### Token Scope, Revocation & 3-Month Inactivity Policy
- Trial-scoped OAuth tokens may create/deploy/update/inspect the user's single trial app and read trial/account status; they cannot manage organisation users, access other apps, or trigger billing purchases.
- Users can view and revoke connected MCP agents at any time in Console → MCP & Agents; disabling or resetting a user immediately revokes all Passkeys, sessions, and MCP/API tokens.
- **Automatic 3-month inactivity termination:** All MCP connections, API keys, OAuth tokens, and dynamic OAuth client registrations inactive for **3 months (90 days)** are automatically terminated and removed.

---

## 2. Pricing, Automatic 40-Day Trial & Per-App Packages

Every new account automatically includes **one free Starter slot for 40 days from sign-up** (no card required, no automatic charge, 7-day post-expiry grace period). There is **no permanent free tier** and **no surprise bills**.

| Package | Annual (1+ slot) | Monthly ($5/mo min combined) | Fuel / mo | `solid:db` | Egress / mo | Custom Domains |
|---|---|---|---|---|---|---|
| **Starter (trial)** — 40 days from sign-up | Free | Free | 10M | 10 MB | 256 MiB | **0** (`*.grexie.dev` only) |
| **Starter** | **$10 / yr** | **$1 / mo** | 10M | 10 MB | 256 MiB | **1** |
| **Pro** | **$30 / yr** | **$3 / mo** | 50M | 50 MB | 1 GiB | **1** + `solid-debug` |
| **Scale** | **$100 / yr** | **$10 / mo** | 200M | 250 MB | 5 GiB | **3** + `solid-debug` |
| **Base (legacy)** | Existing subscriptions only until renewal | Existing only | 50M | Legacy allowance | 1 GiB | 1 |

- **Custom domains on trial:** Custom-domain setup (`solid_hosted_add_custom_domain`, Console, CLI, REST, stacks) is **blocked server-side for trial apps**. Trial apps serve on `https://<slug>.grexie.dev`. Moving the app to paid Starter (1 domain), Pro (1 domain), or Scale (3 domains) unlocks custom domains automatically.
- **Mixed slots & free reassignment:** Organisations may buy mixed tiers in one Stripe Checkout (e.g. 3 Starter + 2 Pro meets the 5-slot monthly minimum) and assign, swap, or unassign slots between apps for free.
- **Base (legacy):** No longer available to new customers. Existing Base subscriptions retain their terms until period end, then the owner chooses Starter, Pro, or Scale (never auto-renewed at old price or auto-upgraded without consent).
- **Apps without a package (org fallback):** Configurable per organisation as **Hard stop** (default) or **Use Pay-As-You-Go credits** ($0.0002 / 1M fuel, $0.015 / MiB egress, $0.05 / 1k RCU, $0.25 / 1k WCU, $0.0025 / MB-month `solid:db`, $0.15 / mo custom domain).
- **Organisation-wide Overage Packs:** Non-expiring packs ($5 / $25 / $100 / $500 / $1,000 / $5,000) shared across all paid packaged apps (trial slots never draw paid credits automatically).

### Public Visitor 503 vs Authenticated Owner 402/429
- **Public app visitors** receive a neutral, self-contained **503 Service Unavailable** page (or JSON with `Accept: application/json`, plus `Retry-After` where a monthly or short-term limit resets) consuming **zero Wasm fuel** whenever a trial has ended, an app has no active plan, or a usage cap is reached.
- **Authenticated owners** (Console, REST management API, CLI, MCP) receive **402 Payment Required** (or **429 Too Many Requests** for short-term throughput limits) with exact structured diagnostics (`trial_ended`, `no_active_plan`, `payg_capacity_exhausted`, `fuel_limit_reached`, `egress_limit_reached`, `db_throughput_limit_reached`, `db_storage_limit_reached`).

---

## 3. MCP Tools (`POST https://solid.grexie.com/mcp`)

| Tool | Min Role | Purpose |
|---|---|---|
| `solid_hosted_start_signup` | *(unauthenticated)* | Fallback for non-OAuth MCP clients: mints a short-lived, single-use Passkey sign-up link bound to `Mcp-Session-Id`. |
| `solid_hosted_account_status` | `viewer` | Inspect org packages, active 40-day trial status & expiry date, usage/caps, fallback policy (`hard_stop` vs `payg_credits`), prepaid/overage credits, legacy Base renewal notices, and org env vars. |
| `solid_hosted_list_packages` | `viewer` | List package catalogue (Starter, Pro, Scale), org slot inventory, per-slot usage, expiry dates, trial flag, and app assignments. |
| `solid_hosted_assign_package` | `developer` | Assign an available slot (or tier) to an app, or swap slots between two apps (free, preserves app usage/URL/data). |
| `solid_hosted_unassign_package` | `developer` | Remove a package slot from an app (applies org fallback policy: hard stop or PAYG). |
| `solid_hosted_set_org_fallback` | `manager` | Set the org-level "Apps without a package" policy (`hard_stop` or `payg_credits`). |
| `solid_hosted_list_apps` | `viewer` | List org apps, domains, assigned package slot, unavailability diagnostics, release SHA-256, env var views, and `solid-storage` S3 mounts. |
| `solid_hosted_create_app` | `developer` | Provision an app on `https://<slug>.grexie.dev` (auto-binds to an available paid slot or the automatic 40-day Starter trial slot; omit `name` or pass `"auto"` for a 3-word alias). |
| `solid_hosted_delete_app` | `developer` | Request deletion of a standalone `.solid` app (always returns a 15-minute Passkey `approval_url` requiring explicit human Passkey confirmation). |
| `solid_hosted_create_deploy_upload` | `developer` | Mint a short-lived single-use direct binary upload URL (`POST`/`PUT` up to 32 MiB via `curl --data-binary @app.solid`) — **recommended for all `.solid` artefacts > 64 KB**. |
| `solid_hosted_deploy_solid` | `developer` | Deploy a `.solid` artefact via inline `solid_base64`, `solid_url`, or `create_upload_url: true`. Gated by the app's health sidecar (if attached) with automatic rollback on failure. |
| `solid_hosted_deploy_health_sidecar` | `developer` | Deploy or update a **free** health sidecar (`.solid` component, 10M gas/call, mounts target app at `http://sidecar/`) via `solid_base64`, `solid_url`, or `create_upload_url: true`. |
| `solid_hosted_delete_health_sidecar` | `developer` | Remove the optional health sidecar from an app. |
| `solid_hosted_get_app_health` | `viewer` | Query live health sidecar status (`healthy` / `issue` / `unknown` / `none`), cadence, last probe detail, rollback info, `app_name`, `urls`, and redacted webhook provider lists (`webhooks`, `org_health_webhooks`, showing `webhook_id`, `name`, `url`, `header_names`, and `secret_set`) for an `app_id`, `stack_id`, or the whole org (pass `run_check: true` as Developer+ for an immediate free probe). |
| `solid_hosted_set_health_webhook` | `developer` | Add or update an HTTPS webhook provider (up to 16 providers per scope, with optional `name`, write-only custom headers, and optional HMAC secret) on an entire organisation (`org: true`), a single app (`app_id`), or a stack (`stack_id`). Adding a new URL appends another provider without overwriting existing ones. |
| `solid_hosted_delete_health_webhook` | `developer` | Delete a specific webhook provider (by `webhook_id`, `url`, or `name`) — or all webhooks (`all: true`) — from an organisation (`org: true`), an app (`app_id`), or a stack (`stack_id`), leaving other configured providers untouched. |
| `solid_hosted_set_health_stream` | `developer` | Enable or disable the virtual `ws://health.solid.internal/` live event stream (and `http://health.solid.internal/snapshot` / `/events`) on an app (optionally also toggling `allow_egress_tunnel` so a status page can monitor external web services as well). |
| `solid_hosted_create_webhook_token` | `developer` | Mint a short-lived ephemeral Bearer API key (`sh_wh_...`, default 15 minutes / `900s`, max `900s`) strictly scoped to `webhooks:write` for this organisation only — ideal for registering webhooks with secret headers from local shell environment variables without those secrets ever passing through chat or MCP arguments. |
| `solid_hosted_revoke_webhook_token` | `developer` | Immediately revoke an ephemeral webhook API key minted by `solid_hosted_create_webhook_token` by `token_id`. |
| `solid_hosted_set_app_env` | `developer` | Set/delete **public** (`secret: false`) or **write-only secret** (`secret: true`) app env vars (overrides org env vars). |
| `solid_hosted_set_org_env` | `manager` | Set/delete **public** or **write-only secret** org-level env vars inherited by all org apps. |
| `solid_hosted_mount_storage` | `developer` | Mount a **Bring-Your-Own S3-compatible bucket** (AWS S3, R2, MinIO, B2, Spaces) as a writable VFS (`solid-storage`). |
| `solid_hosted_add_custom_domain` | `developer` | Attach a custom domain via **Cloudflare for SaaS** (`delegated_dcv`, `http`, or `txt`). Blocked for trial apps; unlocked on paid Starter (1), Pro (1), or Scale (3). |
| `solid_hosted_set_default_domain_routing` | `developer` | Disable or re-enable direct routing on the app's default `*.grexie.dev` / `*.solid.grexie.com` subdomain; when disabled, requests 308-redirect straight to an active custom domain (zero fuel). |
| `solid_hosted_manage_users` | `manager` | `list`, `invite`, `reset`, `set_enabled`, `set_role`. |
| `solid_hosted_debug_metrics` | `viewer` | Fetch live remote `solid-debug` metrics and recent trace events for an app. |
| `solid_hosted_create_checkout` | `manager` | Generate a Stripe Checkout URL for mixed Starter/Pro/Scale slot quantities (annual 1+ or monthly $5/mo min combined) or prepaid/overage credit packs. **Never call or purchase without explicit user approval.** |
| `solid_hosted_list_stacks` | `viewer` | List deployed `solid-stack.yml` stacks, services, virtual networks, S3 volumes, and `grexie.dev` URLs. |
| `solid_hosted_deploy_stack` | `developer` | Atomically deploy/update a `solid-stack.yml` stack (respects slot limits; cannot exceed the 1-slot trial cap). |
| `solid_hosted_commit_stack_deploy` | `developer` | Commit a staged stack deploy transaction (`tx_id`). |
| `solid_hosted_abort_stack_deploy` | `developer` | Abort and roll back a staged stack deploy transaction (`tx_id`). |
| `solid_hosted_delete_stack` | `developer` | Atomically delete a deployed stack and its services. |

---

## 4. Solid Stacks (`solid-stack.yml` — Atomic Multi-Service Deployments & Private `solid-vnet`)

Solid Stacks let you compose multiple `.solid` services, private internal virtual networks, and persistent shared S3 volumes in a single `solid-stack.yml` (or `solid-stack.yaml`) manifest — identical locally (`solid run solid-stack.yml`) and in the cloud (`solid deploy` or MCP `solid_hosted_deploy_stack`).

```yaml
name: my-platform
networks:
  default: {}                    # Public HTTPS via *.grexie.dev (port 80 routes to TLS)
  internal:
    internal: true               # Private solid-vnet only (never exposed publicly)
volumes:
  shared_data: {}                # Platform-managed S3 volume mounted into services
services:
  gateway:
    solid: ./gateway.solid
    networks: [default, internal]
    volumes: ["shared_data:/data:ro"]
    secrets: ["SESSION_KEY"]
  worker:
    solid: ./worker.solid
    networks: [internal]
    volumes: ["shared_data:/data"]
```

### Key Stack Guarantees
- **Private virtual networking (`solid-vnet`):** Services sharing a named network call each other directly by service name or `hostname` (e.g. `http://worker/jobs`) over `solid-vnet`, with YAML network order defining precedence (first = least precedence). Services attached only to `internal: true` networks are never exposed publicly.
- **Platform-managed S3 stack volumes:** Top-level `volumes:` are provisioned under `solid-hosted-stack-volumes/<user>/<stack-id>/<volume>` and mounted as standard WASI Preview 2 filesystems (`:ro` supported).
- **Two-phase atomic staging & rollback:** Call `solid_hosted_deploy_stack` with `create_upload_urls: true` to open a transaction (`tx_id`) and mint per-service upload tickets, upload each `.solid` binary, then call `solid_hosted_commit_stack_deploy` (or `solid_hosted_abort_stack_deploy`). **A stack deployment is only made live when all sidecar-equipped services pass health checks** — if any service fails, the **entire stack rolls back atomically** to its previous version.

---

## 5. Free Health Sidecars & Live Health / Deployment Webhooks

Any standalone app or stack service can be assigned an optional **free** health sidecar at any time via Console, REST (`/api/apps/:id/health-sidecar`), or MCP (`solid_hosted_deploy_health_sidecar`).

- **100% Free & Strictly Isolated:** Zero subscription cost and zero fuel/egress/DB billing deductions (both the sidecar and its probe calls to the app are free). Each sidecar invocation is capped at **10M gas (fuel)**, **16 MiB memory**, and **5s timeout**, and mounts **only** the target app at **`http://sidecar/`** (all other hosts, HTTPS, raw TCP, and metadata IPs are strictly denied).
- **Sidecar Contract:** Solid invokes HTTP sidecars with `GET /health` (headers `X-Solid-Health-Trigger`, `X-Solid-App-Id`, `X-Solid-Release-Sha256`, `X-Solid-Attempt`; env `SOLID_SIDECAR_URL=http://sidecar/`). Return HTTP `2xx` for **Healthy** (or non-`2xx` / JSON `{"healthy":false,"detail":"..."}` for **Issue**). CLI sidecars are also supported (exit 0 = Healthy).
- **Deployment Gating & Atomic Rollback:** When a sidecar is deployed for an app, new releases never reach public traffic until the sidecar returns healthy. Solid probes the staged candidate release immediately and retries up to **12 times with automatic backoff** (capped at 15s). If all retries fail, the deployment — including the **entire stack** if the app belongs to a stack — is **rolled back automatically** to the previous version.
- **Steady-State Monitoring Cadence by Tier (Cluster-Distributed & Strictly Deduplicated):**
  - **Starter / Trial Starter:** once per hour (`3600s`)
  - **Pro / Base (legacy):** once per minute (`60s`)
  - **Scale:** every `15s`
  - Health checks are automatically Rendezvous-sharded across all live ECS cluster nodes and guarded by an atomic per-app DynamoDB lease so load spreads across the cluster while **strictly one** check executes per app per interval (zero duplication even during rolling deploys or Spot scaling).
- **Webhooks (Multiple Providers per Organisation, App & Stack, with Write-Only Custom Headers & Optional HMAC Signing):**
  - Configure up to **16 independent webhook providers** per organisation, per app, and per stack (e.g. an AI alert routine + Slack + PagerDuty + Discord) via Console, REST (`/api/org/health-webhooks`, `/api/apps/:id/health-webhooks`, `/api/stacks/:id/health-webhooks`, or singular `/health-webhook`), or MCP (`solid_hosted_set_health_webhook` to add/update, `solid_hosted_delete_health_webhook` to remove a specific provider by `webhook_id`, `url`, or `name`).
  - **Write-only headers:** Custom HTTP headers (e.g. `Authorization: Bearer ...`, `X-API-Key`) and the optional HMAC secret (`X-Solid-Health-Signature`) are encrypted at rest with AES-256-GCM and **never returned in plaintext** — `solid_hosted_get_app_health` returns only `webhook_id`, `name`, `url`, `header_names`, and `secret_set: true`.
  - **Organisation-wide webhooks (`POST /api/org/health-webhooks` / `PUT /api/org/health-webhook` or `org: true`):** Every configured org provider receives events for all standalone apps and stacks in the organisation (deduplicated by URL with any per-app/per-stack webhook). Every event payload includes `org_id`, `org_name`, `app_id`, `app_name`, `domains`, and `urls` (`["https://..."]`).
  - **Supported Events:**
    - **Deployments:** `deployment.activated`, `stack.deployment.activated` (never fired for failed/rolled-back candidates during deployment).
    - **Live Health Transitions:** `app.health.issue`, `app.health.recovered`, `stack.health.issue`, `stack.health.recovered` (apps in a stack always deliver **one aggregated webhook for the entire stack**).
    - **Daily Organisation Health Reminder:** `org.health.daily_digest` (delivered once per 24 hours to the org webhook whenever at least one app in the organisation has no health sidecar configured or is currently failing, listing `failing_apps` and `unconfigured_apps` with `app_id`, `app_name`, `domains`, and `urls`; silent when all apps are configured and healthy).
    - **App Lifecycle Events:** `app.created`, `app.package_changed` (slot assigned/unassigned), `app.funds_exhausted` (rate-limited to at most once per 6 hours per app when billing funds or package quota are exhausted), and `app.deleted`.

### Configuring Webhooks Without Passing Secrets Through Chat (Ephemeral Webhook Key)

When a webhook requires a secret header stored in a local environment variable (e.g. `$WEBHOOK_SECRET`) that must **never** appear in chat or MCP tool arguments:

1. **Mint a 15-minute `webhooks:write` key via MCP** (`solid_hosted_create_webhook_token`) and save the result directly to a private temporary file (`chmod 600`), optionally narrowing to a single `app_id` or `stack_id`. The key can **only** set or clear health webhooks in this organisation and self-revoke (all other REST routes and `/mcp` return `403`).
2. **Register the webhook from your shell** reading the secret straight from the environment:

```bash
# Add (or update by URL/webhook_id) an organisation-wide webhook provider
curl -fsS -X POST "https://solid.grexie.com/api/org/health-webhooks" \
  -H "Authorization: Bearer ${SOLID_WEBHOOK_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "$(jq -nc --arg name "health-alerts" --arg url "$WEBHOOK_URL" --arg auth "Bearer ${WEBHOOK_SECRET}" \
        '{name: $name, url: $url, headers: {Authorization: $auth}}')"

# Add (or update) a per-app webhook provider (repeat with a different URL for additional providers)
curl -fsS -X POST "https://solid.grexie.com/api/apps/${APP_ID}/health-webhooks" \
  -H "Authorization: Bearer ${SOLID_WEBHOOK_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "$(jq -nc --arg name "slack" --arg url "$WEBHOOK_URL" --arg auth "Bearer ${WEBHOOK_SECRET}" \
        '{name: $name, url: $url, headers: {Authorization: $auth}}')"

# Add (or update) a per-stack webhook provider
curl -fsS -X POST "https://solid.grexie.com/api/stacks/${STACK_ID}/health-webhooks" \
  -H "Authorization: Bearer ${SOLID_WEBHOOK_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "$(jq -nc --arg name "pagerduty" --arg url "$WEBHOOK_URL" --arg auth "Bearer ${WEBHOOK_SECRET}" \
        '{name: $name, url: $url, headers: {Authorization: $auth}}')"

# Delete one specific provider by webhook_id (returned above) without affecting other providers:
curl -fsS -X DELETE "https://solid.grexie.com/api/org/health-webhooks/${WEBHOOK_ID}" \
  -H "Authorization: Bearer ${SOLID_WEBHOOK_TOKEN}"
```

(`PUT /api/org/health-webhook`, `PUT /api/apps/${APP_ID}/health-webhook`, and `PUT /api/stacks/${STACK_ID}/health-webhook` are accepted as aliases; `DELETE` without a `:webhook_id` or body clears all webhooks on that scope.)

3. **Immediately revoke the ephemeral key when finished** (or call MCP `solid_hosted_revoke_webhook_token` with `token_id`):

```bash
curl -fsS -X POST "https://solid.grexie.com/api/webhooks/tokens/revoke" \
  -H "Authorization: Bearer ${SOLID_WEBHOOK_TOKEN}"
```

4. **Verify without leaking values:** Call `solid_hosted_get_app_health` — confirm `webhook.header_names` (or `org_health_webhook.header_names`) includes `"Authorization"`.

### Live WebSocket Health & Lifecycle Stream (`ws://health.solid.internal/`)

Any Solid Hosted app (for example, a live status page) can opt in to **`ws://health.solid.internal/`** via the Console UI (App → Enable `ws://health.solid.internal/` live event stream), REST (`PUT /api/apps/:id/health-stream` or `PUT /api/apps/:id/settings`), or MCP (`solid_hosted_set_health_stream`).

- **Real-time Org & App Events Over WebSocket:** Connecting to `ws://health.solid.internal/` (optional query params `?scope=org|app`, `?snapshot=1|0`, `?replay=N`, `?events=ev1,ev2`) immediately delivers an `org.health.snapshot` JSON frame with all apps, domains, URLs, release SHAs, and health statuses in the organisation (strictly org-isolated, zero secrets), followed by every live webhook event across the cluster (`app.health.issue`, `app.health.recovered`, `stack.health.*`, `deployment.activated`, `stack.deployment.activated`, `app.created`, `app.package_changed`, `app.funds_exhausted`, `app.deleted`, `org.health.daily_digest`).
- **HTTP Snapshot & Recent Event Ring:** When enabled, `GET http://health.solid.internal/snapshot` returns the current org/app status JSON and `GET http://health.solid.internal/events?limit=50` returns the recent 64-event ring buffer (ideal for SSR status pages).
- **Zero-Boilerplate Browser Push (Lambda WebSocket Bridge):** In an opted-in app's `$connect` (`onWsConnect`) handler, returning header `X-Solid-WS-Health-Stream: 1` (or calling `POST http://health.solid.internal/subscribe?connection_id=<id>`) automatically subscribes that visitor's browser WebSocket to the initial snapshot and every live cluster-wide event — without needing a long-running background worker.
- **Monitor External Services Too:** Enabling `ws://health.solid.internal/` works seamlessly alongside external outbound HTTP egress (`allow_egress_tunnel: true`, toggleable in Console or `solid_hosted_set_health_stream`), so a Solid status page app can stream Solid Hosted health & deployment events whilst also polling external non-Solid APIs and websites via `fetch()`.

---

## 6. End-to-End Agent Deployment Workflow (Trial-First)

1. **Connect via MCP OAuth 2.1:** Point your client to `https://solid.grexie.com/mcp`. If unauthenticated, let the OAuth 2.1 flow open the single-step Passkey sign-up/sign-in page (or call `solid_hosted_start_signup` if your client lacks OAuth).
2. **Inspect slots before creating an app:** Call `solid_hosted_account_status` and `solid_hosted_list_packages`. New accounts automatically have **1 free Starter (trial) slot** expiring 40 days after sign-up — do **not** send the user to checkout when a trial slot or free paid slot is available, and **never** purchase packages or credits without explicit user approval.
3. **Build locally:** Compile your app with the `solid` CLI (e.g. `solid build --typescript . -o app.solid` for single-component quickstart apps, or `solid pkg --bundle solid.toml -o app.solid` for multi-VFS bundles).
4. **Create & deploy:** Call `solid_hosted_create_app` → (optional) `solid_hosted_set_app_env` / `solid_hosted_mount_storage` → `solid_hosted_create_deploy_upload` and upload via `curl -fsS -X POST -H 'Content-Type: application/octet-stream' --data-binary @app.solid '<upload_url>'`.
5. **Verify & report:** Fetch `https://<slug>.grexie.dev/` to confirm HTTP 200 and expected output, then report the live URL, the exact trial end date (sign-up + 40 days), that trial apps use the default `*.grexie.dev` subdomain, and that after the trial the user can assign a paid Starter ($10/yr or $1/mo), Pro ($30/yr or $3/mo), or Scale ($100/yr or $10/mo) package in the console to keep the app running and unlock custom domains.
