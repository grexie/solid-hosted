# Request Header Policy (`solid-daemon`)

`solid-daemon` forwards all end-to-end HTTP request headers (including custom headers, repeated header lines, `Accept`, `Accept-Encoding`, `Content-Type`, `Origin`, conditional/`Range` headers, tenant webhook signatures such as `Stripe-Signature`, app-owned `Authorization`, and non-Solid `Cookie` values) to tenant `wasi:http/incoming-handler` components, **except** the headers below which remain internal to the host.

All matching is case-insensitive. Header names must be valid RFC 9110 tokens and values must not contain control characters (except HTAB). Total forwarded headers are bounded at 128 lines and 32 KiB (returning HTTP `431` if exceeded).

## Excluded Headers (Host-Internal)

| Category | Header(s) | Reason |
|---|---|---|
| Routing authority | `host`, pseudo-headers (`:*`) | Host controls tenant routing and sends `Host: localhost` to the guest. |
| Hop-by-hop & framing | `connection`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `proxy-connection`, `te`, `trailer`, `transfer-encoding`, `upgrade`, `content-length`, `expect` | Host manages connection lifecycle (`Connection: close`) and computes exact `Content-Length`. |
| Dynamic `Connection` nominations | Any comma-separated token named in incoming `Connection` header(s) | Per RFC 9110 §7.6.1, nominated hop-by-hop headers are stripped before forwarding. |
| Proxy / client identity | `cf-connecting-ip`, `cf-connecting-ipv6`, `true-client-ip`, `x-real-ip`, `x-forwarded-for`, `x-forwarded-host`, `x-forwarded-port`, `x-forwarded-proto`, `forwarded` | Stripped from client input to prevent IP spoofing; `solid-daemon` derives the verified client IP from trusted VPC/ALB peer + verified Cloudflare edge CIDR ranges and injects a single host-verified `x-solid-client-ip` header. |
| Reserved Solid metadata | `x-solid-*` | Reserved for platform control/metadata (`x-solid-hosted`, `x-solid-tunnel`, `x-solid-tenant`, `x-solid-egress-auth`, `x-solid-sni`, `x-solid-ws-*`, `x-solid-client-ip`). Client-supplied `x-solid-*` headers are always stripped before the host injects `x-solid-client-ip`. |
| WebSocket handshake | `sec-websocket-key`, `sec-websocket-accept`, `sec-websocket-version`, `sec-websocket-extensions`, `sec-websocket-protocol` | Terminated on host (see below). |

## Platform Handler Scoping (`Stripe-Signature`)

`Stripe-Signature` is **not** excluded from tenant requests. Solid's built-in billing webhook handler (`/api/billing/webhook`) only intercepts requests on the platform host (`WEBAUTHN_RP_ID` / `SOLID_PUBLIC_URL` host, default `solid.grexie.com`, plus loopback `localhost`/`127.0.0.1`/`[::1]`). A `POST /api/billing/webhook` (or any other webhook path) on a tenant origin is routed directly to that tenant with its `Stripe-Signature` header preserved verbatim.

## Selective Credential & Cookie Stripping

- **`Authorization`:** Stripped when the scheme is `Bearer` (case-insensitive) and the token matches `ADMIN_API_TOKEN`, the tenant's `debug_token` (constant-time compare), or carries Solid's reserved prefixes (`sh_live_` MCP tokens or `dbg_` debug tokens). All other `Authorization` headers (app JWTs, `Basic`, `Digest`, etc.) pass through unchanged.
- **`Cookie`:** Only the `solid_session` crumb (case-insensitive name match) is stripped from each `Cookie` header line. All app-owned cookies remain intact and in order. If a `Cookie` line contains only `solid_session`, that line is dropped.

## WebSocket Handling (`ws.rs`)

WebSocket upgrades are terminated directly on the host using the Lambda-model lifecycle (`POST /_solid/ws/connect`, `POST /_solid/ws/message`, `POST /_solid/ws/disconnect`):

- **`$connect`:** Receives the same filtered end-to-end application headers from the upgrade request (including `Origin`, custom/duplicate headers, app-owned `Authorization`, and non-Solid `Cookie` values). All host-controlled handshake fields (`Upgrade`, `Connection` and its nominated tokens, `Sec-WebSocket-*`), routing/proxy headers, `x-solid-*`, and platform credentials/cookies remain stripped. Over-limit headers fail closed with HTTP `431` before upgrading.
- **`$message` and `$disconnect`:** The filtered header list is dropped immediately after `$connect` returns; upgrade headers are **not** retained in memory or replayed on subsequent `$message` or `$disconnect` callbacks.

## Response Policy & Isolation

Guest response header forwarding (`is_forwarded_guest_header`) allows `cache-control`, `content-encoding`, `content-security-policy`, `permissions-policy`, `strict-transport-security`, `cross-origin-opener-policy`, `cross-origin-resource-policy`, `vary`, `etag`, `last-modified`, `location`, `x-powered-by`, `www-authenticate`, `mcp-session-id`, `retry-after`, `x-ratelimit-*`, and the anonymous credential-free CORS headers (`access-control-allow-origin`, `access-control-allow-methods`, `access-control-allow-headers`, `access-control-max-age`, `access-control-expose-headers`). `access-control-allow-credentials` is intentionally **never** forwarded so wildcard origins can never be paired with credentials. `solid-daemon` does not cache tenant HTTP responses — only HMAC-authenticated compiled `.cwasm` artifacts keyed by `(tenant_id, sha256)` (`release_cache`) — and builds each guest request in an isolated per-request buffer over a fresh loopback connection so headers cannot leak across requests or tenants.
