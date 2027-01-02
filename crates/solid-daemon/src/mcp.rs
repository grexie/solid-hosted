//! Streamable HTTP JSON-RPC 2.0 Model Context Protocol (MCP) Server (`POST /mcp`).
//!
//! Each enabled user in an Organisation connects AI agents using their Passkey-minted OAuth 2.1
//! bearer token (`Authorization: Bearer sh_live_...`), Passkey session cookie, or a fallback
//! `Mcp-Session-Id` bound via `solid_hosted_start_signup`. Every tool enforces that user's exact
//! `OrgRole` (Owner / Manager / Developer / Viewer), OAuth scopes, `trial_scoped` single-app
//! isolation, and `enabled` flag.

use crate::api::{packages_overview_json, safe_app_json_with_status};
use crate::stripe::{CheckoutRequest, PackageCheckoutItem};
use crate::{AppAvailability, SolidDaemon};
use base64::Engine as _;
use bytes::Bytes;
use solid_hosted_common::{
    generate_unique_public_hostname, now_epoch_s, public_app_base_domain, render_env_views,
    AppsWithoutPackagePolicy, AuthContext, DcvValidationMethod, EnvVarEntry, OrgRole, PackageTier,
    S3MountConfig, SubscriptionTier, TenantRecord,
};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub fn discovery_json() -> serde_json::Value {
    serde_json::json!({
        "name": "solid-hosted",
        "version": env!("CARGO_PKG_VERSION"),
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": "streamable-http",
        "endpoint": "https://solid.grexie.com/mcp",
        "auth": "OAuth 2.1 + PKCE with one-click Passkey sign-up (40-day Starter trial, no card required), Passkey-minted Bearer token, or fallback solid_hosted_start_signup tool",
        "skill": "https://solid.grexie.com/skill/hosted/SKILL.md",
        "runtime_skill": "https://solid.grexie.com/skill/SKILL.md"
    })
}

/// Unauthenticated MCP fallback handler for MCP clients that cannot initiate standard OAuth 2.1
/// automatically. Permits ONLY `initialize`, `notifications/initialized`, `ping`, `tools/list`
/// (returning ONLY `solid_hosted_start_signup`), and `tools/call(solid_hosted_start_signup)`.
/// Returns `None` for any other method/tool so the caller receives HTTP 401 with RFC 9728 metadata.
pub async fn try_handle_unauthenticated_mcp_jsonrpc(
    daemon: &SolidDaemon,
    _headers: &hyper::HeaderMap,
    raw_body: &[u8],
    client_ip: IpAddr,
) -> Option<(u16, serde_json::Value, Option<String>)> {
    let Ok(req) = serde_json::from_slice::<serde_json::Value>(raw_body) else {
        return None;
    };
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

    // CLOUD-002: NEVER accept, echo, or bind an unauthenticated client-supplied `Mcp-Session-Id`!
    match method {
        "initialize" => {
            let sid = format!("mcpsess_{}", crate::passkey::PasskeyAuth::random_hex(16));
            Some((
                200,
                rpc_ok(
                    id,
                    serde_json::json!({
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": { "tools": { "listChanged": true } },
                        "serverInfo": { "name": "solid-hosted", "version": env!("CARGO_PKG_VERSION") },
                        "instructions": "Not yet signed in. Call `solid_hosted_start_signup` to generate a one-click Passkey sign-up link (includes a free 40-day Starter trial, no credit card required) and ask the user to open it in their browser."
                    }),
                ),
                Some(sid),
            ))
        }
        "notifications/initialized" | "ping" => Some((200, rpc_ok(id, serde_json::json!({})), None)),
        "tools/list" => Some((
            200,
            rpc_ok(
                id,
                serde_json::json!({
                    "tools": [{
                        "name": "solid_hosted_start_signup",
                        "description": "Start one-click Passkey sign-up (or sign-in) for Solid Hosted. Returns a browser URL for the user to create their account with a free 40-day Starter trial (no credit card required) plus a single-use (poll_id, poll_token) pair. After the user finishes in the browser, pass both `poll_id` and `poll_token` to claim a freshly minted authenticated Mcp-Session-Id.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "client_name": { "type": "string", "description": "Display name of this AI agent (e.g. Claude, Cursor, Antigravity)" },
                                "poll_id": { "type": "string", "description": "Optional poll_id returned by a previous call to check whether Passkey sign-up is complete and claim the session" },
                                "poll_token": { "type": "string", "description": "Single-use server-generated exchange secret returned alongside poll_id; required whenever poll_id is provided" }
                            }
                        }
                    }]
                }),
            ),
            None,
        )),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(serde_json::Value::Null);
            let tool = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if tool != "solid_hosted_start_signup" {
                return None;
            }
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));

            if let Some(poll_id) = args
                .get("poll_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let Some(poll_token) = args
                    .get("poll_token")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    let err_val = serde_json::json!({
                        "status": "invalid_poll_token",
                        "message": "poll_token is required alongside poll_id to poll or claim this sign-up session."
                    });
                    return Some((
                        200,
                        rpc_ok(
                            id,
                            serde_json::json!({
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&err_val).unwrap() }],
                                "structuredContent": err_val,
                                "isError": true
                            }),
                        ),
                        None,
                    ));
                };

                match crate::oauth::claim_completed_signup_ticket(daemon, poll_id, poll_token).await {
                    crate::oauth::ClaimSignupOutcome::Claimed { session_id } => {
                        let status_val = serde_json::json!({
                            "status": "connected",
                            "session_id": session_id,
                            "message": "Passkey sign-up complete and a fresh authenticated MCP session has been minted. Include this Mcp-Session-Id header on subsequent tool calls."
                        });
                        return Some((
                            200,
                            rpc_ok(
                                id,
                                serde_json::json!({
                                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&status_val).unwrap() }],
                                    "structuredContent": status_val,
                                    "isError": false
                                }),
                            ),
                            Some(session_id),
                        ));
                    }
                    crate::oauth::ClaimSignupOutcome::Pending(ticket) => {
                        let status_val = serde_json::json!({
                            "status": "pending",
                            "signup_url": format!("{}/oauth/signup?ticket={}", crate::oauth::public_base_url(), ticket.ticket_id),
                            "poll_id": ticket.poll_id,
                            "expires_at_epoch_s": ticket.expires_at_epoch_s
                        });
                        return Some((
                            200,
                            rpc_ok(
                                id,
                                serde_json::json!({
                                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&status_val).unwrap() }],
                                    "structuredContent": status_val,
                                    "isError": false
                                }),
                            ),
                            None,
                        ));
                    }
                    crate::oauth::ClaimSignupOutcome::InvalidPollToken => {
                        let err_val = serde_json::json!({
                            "status": "invalid_poll_token",
                            "message": "Invalid poll_token for this sign-up ticket."
                        });
                        return Some((
                            200,
                            rpc_ok(
                                id,
                                serde_json::json!({
                                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&err_val).unwrap() }],
                                    "structuredContent": err_val,
                                    "isError": true
                                }),
                            ),
                            None,
                        ));
                    }
                    crate::oauth::ClaimSignupOutcome::NotFoundOrExpired
                    | crate::oauth::ClaimSignupOutcome::AlreadyClaimed => {
                        let err_val = serde_json::json!({
                            "status": "expired",
                            "message": "Sign-up ticket expired, was already claimed, or was not found. Call solid_hosted_start_signup again."
                        });
                        return Some((
                            200,
                            rpc_ok(
                                id,
                                serde_json::json!({
                                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&err_val).unwrap() }],
                                    "structuredContent": err_val,
                                    "isError": false
                                }),
                            ),
                            None,
                        ));
                    }
                    crate::oauth::ClaimSignupOutcome::StorageError => {
                        let err_val = serde_json::json!({
                            "status": "error",
                            "message": "Temporary control-plane storage error while claiming sign-up session; please retry."
                        });
                        return Some((
                            200,
                            rpc_ok(
                                id,
                                serde_json::json!({
                                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&err_val).unwrap() }],
                                    "structuredContent": err_val,
                                    "isError": true
                                }),
                            ),
                            None,
                        ));
                    }
                }
            }

            if !daemon.oauth.allow_register(client_ip) {
                return Some((
                    200,
                    rpc_ok(
                        id,
                        serde_json::json!({
                            "content": [{ "type": "text", "text": "Too many sign-up link requests; please wait a moment and try again." }],
                            "isError": true
                        }),
                    ),
                    None,
                ));
            }

            let client_name = args
                .get("client_name")
                .and_then(|v| v.as_str())
                .unwrap_or("AI Agent")
                .to_string();
            let (ticket, poll_token) = match crate::oauth::create_signup_ticket(daemon, client_name).await {
                Ok(v) => v,
                Err(msg) => {
                    return Some((
                        200,
                        rpc_ok(
                            id,
                            serde_json::json!({
                                "content": [{ "type": "text", "text": msg }],
                                "isError": true
                            }),
                        ),
                        None,
                    ));
                }
            };
            let signup_url = format!(
                "{}/oauth/signup?ticket={}",
                crate::oauth::public_base_url(),
                ticket.ticket_id
            );
            let out = serde_json::json!({
                "status": "pending",
                "signup_url": signup_url,
                "poll_id": ticket.poll_id,
                "poll_token": poll_token,
                "expires_at_epoch_s": ticket.expires_at_epoch_s,
                "trial_days": daemon.config.trial_config.duration_days,
                "instructions": "Ask the user to open signup_url in their browser to create a Solid Hosted account with a Passkey (includes one free Starter slot for 40 days, no credit card required). Keep poll_token private and call solid_hosted_start_signup with both poll_id and poll_token once the user completes sign-up to claim your freshly minted Mcp-Session-Id. Never ask the user to paste tokens into chat."
            });
            Some((
                200,
                rpc_ok(
                    id,
                    serde_json::json!({
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&out).unwrap() }],
                        "structuredContent": out,
                        "isError": false
                    }),
                ),
                None,
            ))
        }
        _ => None,
    }
}

pub async fn handle_mcp_jsonrpc(
    daemon: &SolidDaemon,
    ctx: &AuthContext,
    raw_body: &[u8],
) -> (u16, serde_json::Value) {
    Box::pin(handle_mcp_jsonrpc_inner(daemon, ctx, raw_body)).await
}

async fn handle_mcp_jsonrpc_inner(
    daemon: &SolidDaemon,
    ctx: &AuthContext,
    raw_body: &[u8],
) -> (u16, serde_json::Value) {
    let Ok(req) = serde_json::from_slice::<serde_json::Value>(raw_body) else {
        return (
            400,
            rpc_err(serde_json::Value::Null, -32700, "Parse error: invalid JSON"),
        );
    };
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

    match method {
        "initialize" => (
            200,
            rpc_ok(
                id,
                serde_json::json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": { "listChanged": true } },
                    "serverInfo": { "name": "solid-hosted", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": format!(
                        "Authenticated as '{}' ({:?}) in organisation '{}'. New accounts include a free 40-day Starter trial (1 app slot on *.grexie.dev, no credit card required). Paid Starter ($10/yr), Pro ($30/yr) and Scale ($100/yr) package slots unlock custom domains and higher allowances.",
                        ctx.user.username, ctx.user.role, ctx.org.handle
                    )
                }),
            ),
        ),
        "notifications/initialized" | "ping" => (200, rpc_ok(id, serde_json::json!({}))),
        "tools/list" => (
            200,
            rpc_ok(id, serde_json::json!({ "tools": tool_definitions() })),
        ),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(serde_json::Value::Null);
            let tool = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            match execute_tool(daemon, ctx, tool, args).await {
                Ok(val) => (
                    200,
                    rpc_ok(
                        id,
                        serde_json::json!({
                            "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap() }],
                            "structuredContent": val,
                            "isError": false
                        }),
                    ),
                ),
                Err(msg) => (
                    200,
                    rpc_ok(
                        id,
                        serde_json::json!({
                            "content": [{ "type": "text", "text": msg }],
                            "isError": true
                        }),
                    ),
                ),
            }
        }
        other => (
            200,
            rpc_err(id, -32601, &format!("Method not found: {other}")),
        ),
    }
}

fn required_scope_for_tool(tool: &str, args: &serde_json::Value) -> Option<&'static str> {
    match tool {
        "solid_hosted_account_status"
        | "solid_hosted_list_apps"
        | "solid_hosted_list_packages"
        | "solid_hosted_list_stacks"
        | "solid_hosted_get_app_health" => Some("apps:read"),
        "solid_hosted_debug_metrics" => Some("debug:read"),
        "solid_hosted_create_app"
        | "solid_hosted_assign_package"
        | "solid_hosted_unassign_package"
        | "solid_hosted_set_health_webhook"
        | "solid_hosted_delete_health_webhook"
        | "solid_hosted_set_health_stream"
        | "solid_hosted_create_webhook_token"
        | "solid_hosted_revoke_webhook_token"
        | "solid_hosted_delete_app"
        | "solid_hosted_delete_stack" => Some("apps:write"),
        "solid_hosted_create_deploy_upload"
        | "solid_hosted_deploy_solid"
        | "solid_hosted_deploy_health_sidecar"
        | "solid_hosted_delete_health_sidecar"
        | "solid_hosted_deploy_stack"
        | "solid_hosted_commit_stack_deploy"
        | "solid_hosted_abort_stack_deploy" => Some("apps:deploy"),
        "solid_hosted_set_app_env" => Some("env:app"),
        "solid_hosted_set_org_env" => Some("env:org"),
        "solid_hosted_mount_storage" => Some("storage:write"),
        "solid_hosted_add_custom_domain"
        | "solid_hosted_verify_custom_domain"
        | "solid_hosted_set_default_domain_routing" => {
            Some("domains:write")
        }
        "solid_hosted_manage_users" => {
            if args["action"].as_str().unwrap_or("list") == "list" {
                Some("apps:read")
            } else {
                Some("users:manage")
            }
        }
        "solid_hosted_create_checkout" | "solid_hosted_set_org_fallback" => {
            Some("billing:checkout")
        }
        _ => None,
    }
}

async fn execute_tool(
    daemon: &SolidDaemon,
    ctx: &AuthContext,
    tool: &str,
    args: serde_json::Value,
) -> Result<serde_json::Value, String> {
    if let Some(req_scope) = required_scope_for_tool(tool, &args) {
        if !ctx.has_scope(req_scope) {
            return Err(format!(
                "insufficient_scope: OAuth/MCP token lacks required scope '{req_scope}'"
            ));
        }
    }
    let now_s = now_epoch_s();

    match tool {
        "solid_hosted_account_status" => {
            let org = daemon.fresh_org_with_live_balance(&ctx.org).await;
            let pkg_overview = packages_overview_json(daemon, &org, now_s);
            let mut app_diagnostics = Vec::new();
            for tid in &org.owned_tenants {
                if ctx.trial_scoped {
                    if let Some(ref b) = ctx.bound_app_id {
                        if b != tid {
                            continue;
                        }
                    }
                }
                if let Some(t) = daemon.registry.get_tenant(tid) {
                    if let AppAvailability::Unavailable { diagnostic, .. } =
                        daemon.evaluate_app_availability(&t, None, now_s)
                    {
                        app_diagnostics.push(serde_json::to_value(diagnostic).unwrap());
                    }
                }
            }
            Ok(serde_json::json!({
                "org_id": org.account_id,
                "org_name": org.handle,
                "user": {
                    "user_id": ctx.user.user_id,
                    "username": ctx.user.username,
                    "role": ctx.user.role,
                    "enabled": ctx.user.enabled
                },
                "trial_scoped_credential": ctx.trial_scoped,
                "bound_app_id": ctx.bound_app_id,
                "billing_mode": org.billing_mode,
                "paid_app_slots": org.paid_app_slots,
                "available_free_slots": org.available_free_slots(now_s),
                "used_apps": org.owned_tenants.len(),
                "apps_without_package": org.apps_without_package,
                "prepaid_usd": format!("{:.4}", org.prepaid_usd()),
                "prepaid_microcents": org.prepaid_microcents,
                "trial_granted": org.trial_granted,
                "trial": pkg_overview["trial"],
                "package_slots": pkg_overview["slots"],
                "unavailable_apps": app_diagnostics,
                "org_env_vars": if ctx.trial_scoped { serde_json::json!([]) } else { serde_json::to_value(render_env_views(&org.env_vars)).unwrap() },
                "stripe_configured": daemon.stripe.is_configured()
            }))
        }

        "solid_hosted_list_packages" => {
            let org = daemon.fresh_org_with_live_balance(&ctx.org).await;
            Ok(packages_overview_json(daemon, &org, now_s))
        }

        "solid_hosted_assign_package" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err(
                    "forbidden: Developer, Manager, or Owner role required to assign package slots"
                        .into(),
                );
            }
            let app_id = args["app_id"]
                .as_str()
                .ok_or("missing required parameter 'app_id'")?;
            ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let remove_excess = args["remove_excess_domains"].as_bool().unwrap_or(false);
            let swap_with = args["swap_with_app_id"].as_str();
            let slot_id = args["slot_id"].as_str().filter(|s| !s.trim().is_empty());
            let tier = match args.get("tier").and_then(|v| v.as_str()) {
                Some(t) => Some(
                    serde_json::from_value::<PackageTier>(serde_json::json!(t)).map_err(|_| {
                        "invalid tier (expected trial_starter, starter, pro, scale, or base_legacy)"
                    })?,
                ),
                None => None,
            };
            let actor = Some((ctx.user.user_id.as_str(), ctx.user.username.as_str()));
            daemon
                .assign_app_package(
                    &ctx.org.account_id,
                    app_id,
                    slot_id,
                    tier,
                    swap_with,
                    remove_excess,
                    actor,
                    now_s,
                )
                .await
                .map_err(|(_, msg)| msg)
        }

        "solid_hosted_unassign_package" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err(
                    "forbidden: Developer, Manager, or Owner role required to unassign package slots"
                        .into(),
                );
            }
            let app_id = args["app_id"]
                .as_str()
                .ok_or("missing required parameter 'app_id'")?;
            ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let actor = Some((ctx.user.user_id.as_str(), ctx.user.username.as_str()));
            daemon
                .unassign_app_package(&ctx.org.account_id, app_id, actor, now_s)
                .await
                .map_err(|(_, msg)| msg)
        }

        "solid_hosted_set_org_fallback" => {
            if ctx.trial_scoped {
                return Err(
                    "forbidden: trial-scoped agent credentials cannot change organisation billing settings."
                        .into(),
                );
            }
            if !ctx.user.role.can_manage_billing() {
                return Err("forbidden: Owner or Manager role required".into());
            }
            let raw = args["apps_without_package"]
                .as_str()
                .ok_or("missing required parameter 'apps_without_package' ('hard_stop' or 'payg_credits')")?;
            let policy: AppsWithoutPackagePolicy =
                serde_json::from_value(serde_json::json!(raw)).map_err(|_| {
                    "invalid apps_without_package (expected 'hard_stop' or 'payg_credits')"
                })?;
            let actor = Some((ctx.user.user_id.as_str(), ctx.user.username.as_str()));
            let updated = daemon
                .set_org_fallback_policy(&ctx.org.account_id, policy, actor, now_s)
                .await
                .map_err(|(_, msg)| msg)?;
            Ok(serde_json::json!({
                "org_id": updated.account_id,
                "apps_without_package": updated.apps_without_package,
                "prepaid_microcents": updated.prepaid_microcents,
                "prepaid_usd": format!("{:.2}", updated.prepaid_usd())
            }))
        }

        "solid_hosted_list_apps" => {
            let org = daemon
                .accounts
                .get_account(&ctx.org.account_id)
                .unwrap_or_else(|| ctx.org.clone());
            let apps: Vec<serde_json::Value> = org
                .owned_tenants
                .iter()
                .filter(|tid| {
                    !ctx.trial_scoped
                        || ctx
                            .bound_app_id
                            .as_deref()
                            .map(|b| b == tid.as_str())
                            .unwrap_or(true)
                })
                .filter_map(|tid| daemon.registry.get_tenant(tid))
                .map(|t| safe_app_json_with_status(daemon, &org, t, now_s))
                .collect();
            Ok(serde_json::json!({ "apps": apps }))
        }

        "solid_hosted_create_app" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err(
                    "forbidden: Developer, Manager, or Owner role required to create apps".into(),
                );
            }
            if ctx.trial_scoped && ctx.bound_app_id.is_some() {
                return Err(
                    "forbidden: this trial-scoped agent credential is already bound to a trial app and cannot create additional apps."
                        .into(),
                );
            }
            let org = daemon
                .accounts
                .get_account(&ctx.org.account_id)
                .ok_or("organisation not found")?;
            org.can_create_app_at(now_s)?;

            let preferred_tier = args
                .get("preferred_tier")
                .and_then(|v| v.as_str())
                .and_then(|s| serde_json::from_value::<PackageTier>(serde_json::json!(s)).ok());

            let raw_name = args["name"].as_str().unwrap_or("").trim();
            let (slug, domain) = if raw_name.is_empty()
                || raw_name.eq_ignore_ascii_case("auto")
                || raw_name.eq_ignore_ascii_case("random")
            {
                let host = generate_unique_public_hostname(&daemon.registry, &HashSet::new());
                let s = host.split('.').next().unwrap_or("app").to_string();
                (s, host)
            } else {
                let slug: String = raw_name
                    .to_ascii_lowercase()
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .collect();
                let slug = slug.trim_matches('-').to_string();
                if slug.len() < 2 || slug.len() > 40 {
                    return Err("app name must be 2..40 URL-safe characters".into());
                }
                let domain = format!("{slug}.{}", public_app_base_domain());
                if daemon.registry.resolve_domain(&domain).is_some() {
                    return Err(format!("subdomain '{domain}' is already taken"));
                }
                (slug, domain)
            };
            let tenant_id = format!("app_{}_{}", slug, crate::passkey::PasskeyAuth::random_hex(4));
            if let Err(e) = daemon
                .claim_domain_globally(&domain, &tenant_id, Some(&org.account_id), true)
                .await
            {
                return Err(e.to_string());
            }
            let allow_egress = args["allow_egress_tunnel"].as_bool().unwrap_or(false);
            let enable_health_ws = args["enable_health_ws_endpoint"].as_bool().unwrap_or(false);
            let mut rec = TenantRecord {
                tenant_id: tenant_id.clone(),
                tier: SubscriptionTier::Starter,
                subscription_active: true,
                prepaid_microcents: 0,
                domains: vec![domain.clone()],
                pending_domains: Vec::new(),
                active_release_sha256: None,
                debug_token: format!("dbg_{}", crate::passkey::PasskeyAuth::random_hex(16)),
                allow_egress_tunnel: allow_egress,
                enable_health_ws_endpoint: enable_health_ws,
                period_egress_bytes: 0,
                owner_account_id: Some(org.account_id.clone()),
                storage_mounts: Vec::new(),
                env_vars: BTreeMap::new(),
                period_start_epoch_s: now_s,
                ..TenantRecord::default()
            };
            if let Some(store) = &daemon.control_store {
                let (updated_org, updated_rec) = store
                    .create_app_with_slot_atomic(&org.account_id, &rec, preferred_tier)
                    .await
                    .map_err(|e| e.to_string())?;
                rec = updated_rec;
                daemon.accounts.upsert_account(updated_org);
                daemon
                    .registry
                    .try_upsert_tenant(rec.clone())
                    .map_err(|e| e.to_string())?;
            } else {
                let (_, assigned_slot) = daemon.accounts.try_attach_new_tenant_with_slot(
                    &org.account_id,
                    &tenant_id,
                    preferred_tier,
                    now_s,
                )?;
                if let Some(slot) = assigned_slot {
                    rec.assigned_slot_id = Some(slot.slot_id);
                    rec.assigned_package_tier = Some(slot.tier);
                }
                if let Err(e) = daemon.registry.try_upsert_tenant(rec.clone()) {
                    let _ = daemon.accounts.detach_tenant(&org.account_id, &tenant_id);
                    return Err(e.to_string());
                }
            }
            if ctx.trial_scoped {
                if let Some(ref hash) = ctx.token_sha256 {
                    if let Some(bound_tok) = daemon.accounts.bind_mcp_token_app(hash, &tenant_id) {
                        if let Some(store) = &daemon.control_store {
                            let _ = store.save_mcp_token(&bound_tok).await;
                        }
                    }
                }
            }
            crate::health_sidecar::notify_app_lifecycle(
                daemon,
                &rec,
                "app.created",
                serde_json::json!({
                    "source": "mcp",
                    "assigned_slot_id": rec.assigned_slot_id,
                    "assigned_package_tier": rec.assigned_package_tier,
                }),
            )
            .await;
            Ok(serde_json::json!({
                "app_id": tenant_id,
                "url": format!("https://{domain}"),
                "domains": rec.domains,
                "assigned_slot_id": rec.assigned_slot_id,
                "assigned_package_tier": rec.assigned_package_tier,
                "status": "provisioned"
            }))
        }

        "solid_hosted_create_deploy_upload" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required to deploy".into());
            }
            let app_id = args["app_id"]
                .as_str()
                .ok_or("missing required parameter 'app_id'")?;
            ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let ttl_seconds = args["ttl_seconds"].as_u64().unwrap_or(300);
            Ok(daemon.deploy_upload_ticket_response(app_id, ttl_seconds))
        }

        "solid_hosted_deploy_solid" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required to deploy".into());
            }
            let app_id = args["app_id"]
                .as_str()
                .ok_or("missing required parameter 'app_id'")?;
            ensure_owns_app_for_ctx(daemon, ctx, app_id)?;

            if args.get("create_upload_url").and_then(|v| v.as_bool()) == Some(true)
                || args
                    .get("solid_base64")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().eq_ignore_ascii_case("create_upload_url"))
                    .unwrap_or(false)
            {
                let ttl_seconds = args["ttl_seconds"].as_u64().unwrap_or(300);
                return Ok(daemon.deploy_upload_ticket_response(app_id, ttl_seconds));
            }

            let b64_or_url = args
                .get("solid_url")
                .and_then(|v| v.as_str())
                .or_else(|| args["solid_base64"].as_str())
                .ok_or("missing required parameter 'solid_base64', 'solid_url', or 'create_upload_url'")?
                .trim();
            let bytes = if b64_or_url.starts_with("https://") {
                fetch_solid_https_url(b64_or_url)
                    .await
                    .map_err(|e| format!("failed to fetch solid artifact URL: {e}"))?
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(b64_or_url)
                    .map_err(|e| format!("invalid base64 payload: {e}"))?
            };
            let sha = daemon
                .deploy_release(app_id, Bytes::from(bytes))
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "app_id": app_id,
                "sha256": sha,
                "precompiled_csolid": true,
                "status": "deployed"
            }))
        }

        "solid_hosted_set_app_env" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"].as_str().ok_or("missing 'app_id'")?;
            let mut rec = ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let key = validate_env_key(args["key"].as_str().ok_or("missing 'key'")?)?;
            let secret = args["secret"].as_bool().unwrap_or(false);
            match args.get("value").and_then(|v| v.as_str()) {
                Some(val) => {
                    rec.env_vars.insert(
                        key,
                        EnvVarEntry {
                            value: val.to_string(),
                            secret,
                            value_sealed: Some(false),
                        },
                    );
                }
                None => {
                    rec.env_vars.remove(&key);
                }
            }
            if let Some(store) = &daemon.control_store {
                store
                    .save_tenant(&rec)
                    .await
                    .map_err(|e| format!("temporary control-plane store error: {e}"))?;
            }
            daemon.registry.upsert_tenant(rec.clone());
            Ok(serde_json::json!({
                "app_id": app_id,
                "env_vars": render_env_views(&rec.env_vars)
            }))
        }

        "solid_hosted_set_org_env" => {
            if ctx.trial_scoped {
                return Err(
                    "forbidden: trial-scoped agent credentials cannot modify organisation environment variables."
                        .into(),
                );
            }
            if !ctx.user.role.can_manage_org_env() {
                return Err("forbidden: Owner or Manager role required to manage org env vars".into());
            }
            let key = validate_env_key(args["key"].as_str().ok_or("missing 'key'")?)?;
            let secret = args["secret"].as_bool().unwrap_or(false);
            let entry = args
                .get("value")
                .and_then(|v| v.as_str())
                .map(|s| EnvVarEntry {
                    value: s.to_string(),
                    secret,
                    value_sealed: Some(false),
                });
            let org = if let Some(store) = &daemon.control_store {
                let updated = store
                    .update_account_env_atomic(&ctx.org.account_id, &key, entry)
                    .await
                    .map_err(|e| format!("temporary control-plane store error: {e}"))?
                    .ok_or("organisation not found")?;
                daemon.accounts.upsert_account(updated.clone());
                updated
            } else {
                daemon
                    .accounts
                    .set_org_env(&ctx.org.account_id, key, entry)
                    .ok_or("organisation not found")?
            };
            Ok(serde_json::json!({
                "org_id": org.account_id,
                "org_env_vars": render_env_views(&org.env_vars)
            }))
        }

        "solid_hosted_mount_storage" => {
            if ctx.trial_scoped {
                return Err(
                    "forbidden: trial-scoped agent credentials cannot configure external storage mounts."
                        .into(),
                );
            }
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"].as_str().ok_or("missing 'app_id'")?;
            let mut rec = ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let mount = S3MountConfig {
                mount_path: args["mount_path"].as_str().unwrap_or("/data").to_string(),
                bucket: args["bucket"].as_str().ok_or("missing 'bucket'")?.to_string(),
                prefix: args["prefix"].as_str().unwrap_or("").to_string(),
                endpoint_url: args["endpoint_url"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.to_string()),
                region: args["region"].as_str().unwrap_or("auto").to_string(),
                access_key_id: args["access_key_id"]
                    .as_str()
                    .ok_or("missing 'access_key_id'")?
                    .to_string(),
                secret_access_key: args["secret_access_key"]
                    .as_str()
                    .ok_or("missing 'secret_access_key'")?
                    .to_string(),
                secret_access_key_sealed: Some(false),
                force_path_style: args["force_path_style"].as_bool().unwrap_or(false),
                readonly: args["readonly"].as_bool().unwrap_or(false),
            };
            solid_storage::validate_s3_mount(&mount)
                .await
                .map_err(|e| e.to_string())?;
            rec.storage_mounts.retain(|m| m.mount_path != mount.mount_path);
            let view = mount.public_view();
            rec.storage_mounts.push(mount);
            if let Some(store) = &daemon.control_store {
                store
                    .save_tenant(&rec)
                    .await
                    .map_err(|e| format!("temporary control-plane store error: {e}"))?;
            }
            daemon.registry.upsert_tenant(rec.clone());
            Ok(serde_json::json!({
                "app_id": app_id,
                "mounted": view
            }))
        }

        "solid_hosted_add_custom_domain" => {
            if ctx.trial_scoped {
                return Err(
                    "Trial apps use only the default *.grexie.dev subdomain. Move this app to a paid Starter, Pro or Scale package to unlock custom domains."
                        .into(),
                );
            }
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"].as_str().ok_or("missing 'app_id'")?;
            let rec = ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let hostname = args["hostname"].as_str().ok_or("missing 'hostname'")?;
            let method = match args["validation_method"].as_str().unwrap_or("delegated_dcv") {
                "http" => DcvValidationMethod::Http,
                "txt" => DcvValidationMethod::Txt,
                _ => DcvValidationMethod::DelegatedDcv,
            };
            let ch = daemon
                .register_pending_custom_domain(rec, &ctx.org.account_id, hostname, method)
                .await
                .map_err(|(_, msg)| msg)?;
            let mut val = serde_json::to_value(&ch).unwrap();
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "promoted".to_string(),
                    serde_json::Value::Bool(ch.is_active_and_verified()),
                );
                obj.insert(
                    "automatic_promotion".to_string(),
                    serde_json::Value::Bool(daemon.cloudflare_api.is_some()),
                );
            }
            Ok(val)
        }

        "solid_hosted_verify_custom_domain" => {
            if ctx.trial_scoped {
                return Err(
                    "Trial-scoped agent credentials cannot verify or modify custom domains."
                        .into(),
                );
            }
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"].as_str().ok_or("missing 'app_id'")?;
            let rec = ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let filter_host = args
                .get("hostname")
                .and_then(|v| v.as_str())
                .map(solid_hosted_common::normalize_domain_key)
                .filter(|s| !s.is_empty());
            let targets: Vec<String> = if let Some(h) = filter_host {
                let belongs = rec
                    .pending_domains
                    .iter()
                    .chain(rec.domains.iter())
                    .any(|d| solid_hosted_common::normalize_domain_key(d) == h);
                if !belongs {
                    return Err(format!("domain '{h}' is not attached to app '{app_id}'"));
                }
                vec![h]
            } else {
                rec.pending_domains
                    .iter()
                    .map(|d| solid_hosted_common::normalize_domain_key(d))
                    .filter(|s| !s.is_empty())
                    .collect()
            };
            let mut promoted = Vec::new();
            let mut errors = Vec::new();
            for host in targets {
                match daemon.sync_custom_hostname_from_cloudflare(&host).await {
                    Ok(Some((_, true))) => promoted.push(host),
                    Ok(_) => {}
                    Err(e) => errors.push(serde_json::json!({
                        "hostname": host,
                        "error": e.to_string()
                    })),
                }
            }
            let latest = daemon.registry.get_tenant(&rec.tenant_id).unwrap_or(rec);
            Ok(serde_json::json!({
                "app_id": latest.tenant_id,
                "cloudflare_sync_configured": daemon.cloudflare_api.is_some(),
                "domains": latest.domains,
                "pending_domains": latest.pending_domains,
                "promoted": promoted,
                "custom_hostnames": daemon.cloudflare_saas.list_for_tenant(&latest.tenant_id),
                "errors": errors
            }))
        }

        "solid_hosted_set_default_domain_routing" => {
            if ctx.trial_scoped {
                return Err(
                    "Trial-scoped agent credentials cannot modify default-domain routing settings."
                        .into(),
                );
            }
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"].as_str().ok_or("missing 'app_id'")?;
            let mut rec = ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let enabled = args["default_domain_routing_enabled"].as_bool();
            let expose_hdr = args["expose_solid_hosted_header"].as_bool();
            let target_raw = args["target_domain"]
                .as_str()
                .or_else(|| args["redirect_to"].as_str())
                .map(str::trim);
            if enabled.is_some() || target_raw.is_some() {
                let disable_direct = match (enabled, target_raw) {
                    (Some(true), _) => false,
                    (Some(false), _) => true,
                    (None, Some("")) => false,
                    (None, Some(_)) => true,
                    (None, None) => false,
                };
                if !disable_direct {
                    rec.redirect_default_domain_to = None;
                } else {
                    let active_custom = rec.active_custom_domains();
                    if active_custom.is_empty() {
                        return Err(
                            "Attach and verify at least one active custom domain before disabling direct default-subdomain routing."
                                .into(),
                        );
                    }
                    let chosen = match target_raw
                        .map(solid_hosted_common::normalize_domain_key)
                        .filter(|s| !s.is_empty())
                    {
                        Some(dom) => {
                            if !active_custom.iter().any(|d| d == &dom) {
                                return Err(format!(
                                    "Target redirect domain '{dom}' must be an active, verified custom domain on this app."
                                ));
                            }
                            dom
                        }
                        None => active_custom[0].clone(),
                    };
                    rec.redirect_default_domain_to = Some(chosen);
                }
            }
            if let Some(v) = expose_hdr {
                rec.expose_solid_hosted_header = v;
            }
            if let Some(store) = &daemon.control_store {
                store
                    .save_tenant(&rec)
                    .await
                    .map_err(|e| format!("failed to persist default-domain routing: {e}"))?;
            }
            daemon.registry.upsert_tenant(rec.clone());
            let target = rec.active_default_domain_redirect_target();
            Ok(serde_json::json!({
                "app_id": rec.tenant_id,
                "default_domain_routing_enabled": target.is_none(),
                "redirect_default_domain_to": target,
                "expose_solid_hosted_header": rec.expose_solid_hosted_header
            }))
        }

        "solid_hosted_manage_users" => {
            if ctx.trial_scoped {
                return Err(
                    "forbidden: trial-scoped agent credentials cannot view or manage organisation members."
                        .into(),
                );
            }
            let action = args["action"].as_str().unwrap_or("list");
            if action == "list" {
                let users = daemon.accounts.list_org_users(&ctx.org.account_id);
                return Ok(serde_json::json!({ "users": users }));
            }
            if !ctx.user.role.can_manage_users() {
                return Err("forbidden: Owner or Manager role required to manage users".into());
            }
            match action {
                "invite" => {
                    let username = args["username"].as_str().ok_or("missing 'username'")?;
                    let role = parse_role(args["role"].as_str().unwrap_or("developer"))?;
                    if !ctx.user.role.can_manage_target_role(role) {
                        return Err(format!(
                            "forbidden: {:?} cannot invite role {:?}",
                            ctx.user.role, role
                        ));
                    }
                    let (user, inv, url) = daemon
                        .passkey
                        .prepare_invite_user(&ctx.org.account_id, username, role, &daemon.accounts)
                        .map_err(|e| e.to_string())?;
                    if let Some(store) = &daemon.control_store {
                        store
                            .save_user(&user)
                            .await
                            .map_err(|e| format!("temporary auth store error: {e}"))?;
                        store
                            .save_invite(&inv)
                            .await
                            .map_err(|e| format!("temporary auth store error: {e}"))?;
                    }
                    daemon.accounts.upsert_user(user.clone());
                    daemon.accounts.upsert_invite(inv.clone());
                    Ok(serde_json::json!({
                        "user": user,
                        "passkey_signup_url": url,
                        "expires_at_epoch_s": inv.expires_at_epoch_s
                    }))
                }
                "reset" => {
                    let uid = args["user_id"].as_str().ok_or("missing 'user_id'")?;
                    let target = daemon
                        .accounts
                        .get_user(uid)
                        .filter(|u| u.org_id == ctx.org.account_id)
                        .ok_or("user not found in your organisation")?;
                    if !ctx.user.role.can_manage_target_role(target.role) {
                        return Err("forbidden: insufficient role to reset this user".into());
                    }
                    let (removed_creds, revoked_tokens, updated_user, inv, url) = daemon
                        .passkey
                        .prepare_reset_user_passkey(&target, &daemon.accounts);
                    if let Some(store) = &daemon.control_store {
                        if let Some(ref u) = updated_user {
                            store
                                .save_user(u)
                                .await
                                .map_err(|e| format!("temporary auth store error: {e}"))?;
                        }
                        store
                            .delete_sessions_for_user(&target.user_id)
                            .await
                            .map_err(|e| format!("temporary auth store error: {e}"))?;
                        for cid in &removed_creds {
                            store
                                .delete_credential(cid)
                                .await
                                .map_err(|e| format!("temporary auth store error: {e}"))?;
                        }
                        for tok in &revoked_tokens {
                            store
                                .save_mcp_token(tok)
                                .await
                                .map_err(|e| format!("temporary auth store error: {e}"))?;
                        }
                        store
                            .save_invite(&inv)
                            .await
                            .map_err(|e| format!("temporary auth store error: {e}"))?;
                    }
                    for cid in &removed_creds {
                        daemon.accounts.remove_credential(cid);
                    }
                    daemon.accounts.remove_sessions_for_user(&target.user_id);
                    for tok in &revoked_tokens {
                        daemon
                            .oauth
                            .unbind_mcp_session_by_token_sha256(&tok.token_sha256);
                        daemon.accounts.upsert_mcp_token(tok.clone());
                    }
                    if let Some(u) = updated_user {
                        daemon.accounts.upsert_user(u);
                    }
                    daemon.accounts.upsert_invite(inv);
                    Ok(serde_json::json!({
                        "user_id": target.user_id,
                        "username": target.username,
                        "revoked_passkeys": removed_creds.len(),
                        "revoked_mcp_tokens": revoked_tokens.len(),
                        "passkey_signup_url": url
                    }))
                }
                "set_enabled" | "set_role" => {
                    let uid = args["user_id"].as_str().ok_or("missing 'user_id'")?;
                    let mut target = daemon
                        .accounts
                        .get_user(uid)
                        .filter(|u| u.org_id == ctx.org.account_id)
                        .ok_or("user not found in your organisation")?;
                    if !ctx.user.role.can_manage_target_role(target.role) {
                        return Err("forbidden: insufficient role to modify this user".into());
                    }
                    if let Some(en) = args.get("enabled").and_then(|v| v.as_bool()) {
                        if target.user_id == ctx.user.user_id && !en {
                            return Err("cannot disable yourself".into());
                        }
                        if !en && target.enabled {
                            target.auth_epoch = target.auth_epoch.saturating_add(1).max(1);
                        }
                        target.enabled = en;
                    }
                    if let Some(rstr) = args.get("role").and_then(|v| v.as_str()) {
                        let new_role = parse_role(rstr)?;
                        if !ctx.user.role.can_manage_target_role(new_role) {
                            return Err("forbidden: cannot grant role higher than allowed".into());
                        }
                        target.role = new_role;
                    }
                    if let Some(store) = &daemon.control_store {
                        store
                            .save_user(&target)
                            .await
                            .map_err(|e| format!("temporary auth store error: {e}"))?;
                        if !target.enabled {
                            store
                                .delete_sessions_for_user(&target.user_id)
                                .await
                                .map_err(|e| format!("temporary auth store error: {e}"))?;
                        }
                    }
                    daemon.accounts.upsert_user(target.clone());
                    if !target.enabled {
                        daemon.accounts.remove_sessions_for_user(&target.user_id);
                    }
                    Ok(serde_json::json!({ "user": target }))
                }
                other => Err(format!("unknown user management action '{other}'")),
            }
        }

        "solid_hosted_debug_metrics" => {
            let app_id = args["app_id"].as_str().ok_or("missing 'app_id'")?;
            let rec = ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let rt = daemon.get_or_init_tenant_runtime(&rec);
            let quotas = daemon.effective_quotas_for_tenant(&rec);
            let effective_pkg = daemon.effective_package_tier_for_tenant(&rec);
            let db_usage = rt.db.usage().await;
            let availability = match daemon.evaluate_app_availability(&rec, None, now_s) {
                AppAvailability::Available => serde_json::json!({ "available": true }),
                AppAvailability::Unavailable { diagnostic, .. } => {
                    serde_json::to_value(diagnostic).unwrap()
                }
            };
            Ok(serde_json::json!({
                "app_id": app_id,
                "availability": availability,
                "effective_package_tier": effective_pkg,
                "runtime_quotas": quotas,
                "metrics": rt.debug_hub.metrics(),
                "recent_events": rt.debug_hub.recent_events(0, 50),
                "db_usage": {
                    "rcu_consumed": db_usage.rcu_consumed,
                    "wcu_consumed": db_usage.wcu_consumed,
                    "storage_bytes": db_usage.storage_bytes,
                    "storage_mb": format!("{:.4}", db_usage.storage_mb()),
                    "included_mb": quotas.included_db_storage_bytes / (1024 * 1024),
                    "overage_mb_billed": rec.db_storage_mb_billed
                }
            }))
        }

        "solid_hosted_list_stacks" => {
            let stacks: Vec<serde_json::Value> = daemon
                .stacks
                .list_for_org(&ctx.org.account_id)
                .iter()
                .map(|s| crate::stacks::stack_detail_json(s, daemon))
                .collect();
            Ok(serde_json::json!({ "stacks": stacks }))
        }

        "solid_hosted_deploy_stack" => {
            let req: crate::stacks::StackDeployRequest = serde_json::from_value(args)
                .map_err(|e| format!("invalid stack deploy arguments: {e}"))?;
            crate::stacks::deploy_stack_oneshot(daemon, ctx, req)
                .await
                .map_err(|e| e.to_string())
        }

        "solid_hosted_commit_stack_deploy" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let tx_id = args["tx_id"]
                .as_str()
                .ok_or("missing required parameter 'tx_id'")?;
            let summary = crate::stacks::commit_stack_tx(daemon, &ctx.org.account_id, tx_id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(summary).unwrap())
        }

        "solid_hosted_abort_stack_deploy" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let tx_id = args["tx_id"]
                .as_str()
                .ok_or("missing required parameter 'tx_id'")?;
            let cleaned = crate::stacks::abort_stack_tx(daemon, &ctx.org.account_id, tx_id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "aborted": true,
                "tx_id": tx_id,
                "rolled_back_staged_releases": cleaned
            }))
        }

        "solid_hosted_delete_app" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            if let Some(approval_id) = args["approval_id"].as_str().filter(|s| !s.trim().is_empty())
            {
                let Some(approval) = daemon.load_delete_app_approval(approval_id.trim()).await else {
                    return Err(format!("delete approval '{approval_id}' not found"));
                };
                if approval.org_id != ctx.org.account_id {
                    return Err("forbidden: delete approval belongs to another organisation".into());
                }
                return Ok(daemon.delete_approval_json(&approval));
            }
            let app_id = args["app_id"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or("missing required parameter 'app_id' (or 'approval_id' to check status)")?;
            ensure_owns_app_for_ctx(daemon, ctx, app_id.trim())?;
            let approval = daemon
                .create_delete_app_approval(ctx, app_id.trim(), "mcp")
                .await
                .map_err(|e| e.to_string())?;
            let mut out = daemon.delete_approval_json(&approval);
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "message".into(),
                    serde_json::json!(
                        "Passkey approval required: ask the user to open `approval_url` in their browser and confirm deletion with their WebAuthn Passkey. Apps are never deleted directly over MCP."
                    ),
                );
            }
            Ok(out)
        }

        "solid_hosted_deploy_health_sidecar" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("missing required parameter 'app_id'")?;
            ensure_owns_app_for_ctx(daemon, ctx, app_id)?;

            if args["create_upload_url"].as_bool().unwrap_or(false) {
                let ttl = args["ttl_seconds"].as_u64().unwrap_or(300);
                let scope = format!("sidecar:{app_id}");
                let (ticket, exp, ttl_eff) = daemon.mint_deploy_upload_ticket(&scope, ttl);
                let base = crate::oauth::public_base_url();
                let upload_url =
                    format!("{base}/api/apps/{app_id}/health-sidecar/upload/{ticket}");
                return Ok(serde_json::json!({
                    "app_id": app_id,
                    "upload_url": upload_url,
                    "method": "POST",
                    "content_type": "application/octet-stream",
                    "expires_at_epoch_s": exp,
                    "expires_in_seconds": ttl_eff,
                    "max_bytes": 16 * 1024 * 1024,
                    "single_use": true,
                    "free": true,
                    "curl_example": format!("curl -fsS -X POST -H 'Content-Type: application/octet-stream' --data-binary @sidecar.solid '{upload_url}'")
                }));
            }

            let solid_bytes: Vec<u8> = if let Some(url) = args["solid_url"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                fetch_solid_https_url(url).await?
            } else if let Some(b64) = args["solid_base64"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| format!("invalid base64 solid_base64: {e}"))?
            } else {
                return Err(
                    "provide 'solid_base64', 'solid_url', or 'create_upload_url: true'".into(),
                );
            };

            let (sha, _) = crate::health_sidecar::deploy_health_sidecar(
                daemon,
                app_id,
                bytes::Bytes::from(solid_bytes),
            )
            .await
            .map_err(|e| e.to_string())?;
            let health = daemon
                .registry
                .get_tenant(app_id)
                .map(|r| crate::health_sidecar::health_state_json(daemon, &r))
                .unwrap_or(serde_json::Value::Null);
            Ok(serde_json::json!({
                "status": "deployed",
                "app_id": app_id,
                "health_sidecar_sha256": sha,
                "free": true,
                "health": health
            }))
        }

        "solid_hosted_delete_health_sidecar" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("missing required parameter 'app_id'")?;
            ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let removed = crate::health_sidecar::delete_health_sidecar(daemon, app_id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "app_id": app_id,
                "removed": removed
            }))
        }

        "solid_hosted_get_app_health" => {
            let run_check = args["run_check"].as_bool().unwrap_or(false);
            if run_check && !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required for run_check".into());
            }

            if let Some(app_id) = args["app_id"].as_str().map(str::trim).filter(|s| !s.is_empty())
            {
                ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
                let outcome = if run_check {
                    let (_, out) = crate::health_sidecar::run_manual_health_check(daemon, app_id)
                        .await
                        .map_err(|e| e.to_string())?;
                    Some(out)
                } else {
                    None
                };
                let rec = daemon
                    .registry
                    .get_tenant(app_id)
                    .ok_or_else(|| format!("app '{app_id}' not found"))?;
                let org_webhooks = daemon
                    .accounts
                    .get_account(&ctx.org.account_id)
                    .map(|acc| acc.health_webhook_views())
                    .unwrap_or_default();
                return Ok(serde_json::json!({
                    "app_id": app_id,
                    "app_name": crate::health_sidecar::app_display_name(&rec),
                    "domains": rec.domains,
                    "urls": crate::health_sidecar::app_urls(&rec),
                    "release_sha256": rec.active_release_sha256,
                    "health": crate::health_sidecar::health_state_json(daemon, &rec),
                    "org_health_webhook": org_webhooks.first(),
                    "org_health_webhooks": org_webhooks,
                    "check_outcome": outcome,
                }));
            }

            if let Some(stack_ref) = args["stack_id"]
                .as_str()
                .or_else(|| args["stack_name"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let stack = daemon
                    .stacks
                    .get_stack(stack_ref)
                    .filter(|s| s.org_id == ctx.org.account_id)
                    .or_else(|| daemon.stacks.find_by_org_and_name(&ctx.org.account_id, stack_ref))
                    .ok_or_else(|| format!("stack '{stack_ref}' not found"))?;
                let mut services = serde_json::Map::new();
                let mut any_issue = false;
                let mut any_sidecar = false;
                for (svc_name, svc) in &stack.services {
                    if run_check {
                        if let Some(t) = daemon.registry.get_tenant(&svc.tenant_id) {
                            if t.health_sidecar_sha256.is_some()
                                && t.active_release_sha256.is_some()
                            {
                                let _ = crate::health_sidecar::run_manual_health_check(
                                    daemon,
                                    &svc.tenant_id,
                                )
                                .await;
                            }
                        }
                    }
                    if let Some(t) = daemon.registry.get_tenant(&svc.tenant_id) {
                        if t.health_sidecar_sha256.is_some() {
                            any_sidecar = true;
                            if t.health_state.status == solid_hosted_common::AppHealthStatus::Issue
                            {
                                any_issue = true;
                            }
                        }
                        services.insert(
                            svc_name.clone(),
                            serde_json::json!({
                                "app_id": svc.tenant_id,
                                "release_sha256": t.active_release_sha256,
                                "health": crate::health_sidecar::health_state_json(daemon, &t),
                            }),
                        );
                    }
                }
                let overall = if !any_sidecar {
                    "none"
                } else if any_issue {
                    "issue"
                } else {
                    "healthy"
                };
                return Ok(serde_json::json!({
                    "stack_id": stack.stack_id,
                    "stack_name": stack.name,
                    "version": stack.version,
                    "status": overall,
                    "health_webhook": stack.health_webhook_views().into_iter().next(),
                    "health_webhooks": stack.health_webhook_views(),
                    "services": services,
                }));
            }

            // Org-wide health summary across all visible apps
            let org_wh_views = daemon
                .accounts
                .get_account(&ctx.org.account_id)
                .map(|a| a.health_webhook_views())
                .unwrap_or_default();
            let apps: Vec<serde_json::Value> = daemon
                .registry
                .list_tenants()
                .into_iter()
                .filter(|t| {
                    t.owner_account_id.as_deref() == Some(ctx.org.account_id.as_str())
                        && ctx.can_access_app(&t.tenant_id).is_ok()
                })
                .map(|t| {
                    serde_json::json!({
                        "app_id": t.tenant_id,
                        "app_name": crate::health_sidecar::app_display_name(&t),
                        "domains": t.domains,
                        "urls": crate::health_sidecar::app_urls(&t),
                        "stack_id": t.stack_id,
                        "stack_service": t.stack_service,
                        "release_sha256": t.active_release_sha256,
                        "health": crate::health_sidecar::health_state_json(daemon, &t),
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "org_id": ctx.org.account_id,
                "org_health_webhook": org_wh_views.first(),
                "org_health_webhooks": org_wh_views,
                "apps": apps,
            }))
        }

        "solid_hosted_set_health_webhook" | "solid_hosted_delete_health_webhook" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let is_delete_tool = tool == "solid_hosted_delete_health_webhook";
            let action_delete = is_delete_tool
                || args["clear"].as_bool().unwrap_or(false)
                || args["action"]
                    .as_str()
                    .map(|a| a.eq_ignore_ascii_case("delete") || a.eq_ignore_ascii_case("remove"))
                    .unwrap_or(false);
            let target_org = args["org"].as_bool().unwrap_or(false)
                || args["scope"]
                    .as_str()
                    .map(|s| s.eq_ignore_ascii_case("org"))
                    .unwrap_or(false);
            let raw_url = args["url"].as_str().map(str::trim).unwrap_or("");
            let req_webhook_id = args["webhook_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let req_name = args["name"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let delete_all = args["all"].as_bool().unwrap_or(false);

            enum McpWhOp {
                Upsert(solid_hosted_common::HealthWebhookConfig),
                Remove(Option<String>),
            }

            let op = if action_delete {
                let selector = req_webhook_id
                    .or_else(|| (!raw_url.is_empty()).then_some(raw_url))
                    .or(req_name)
                    .map(str::to_string);
                if selector.is_none() && !delete_all {
                    return Err(
                        "provide 'webhook_id', 'url', or 'name' to delete a specific webhook, or pass 'all': true to remove all webhooks on this scope"
                            .into(),
                    );
                }
                McpWhOp::Remove(selector)
            } else if raw_url.is_empty() {
                return Err(
                    "webhook 'url' is required to add or update a webhook; use solid_hosted_delete_health_webhook to remove webhooks"
                        .into(),
                );
            } else {
                let clean_name = crate::health_sidecar::validate_webhook_name(req_name)?;
                let mut headers_map = BTreeMap::new();
                if let Some(obj) = args["headers"].as_object() {
                    for (k, v) in obj {
                        let s = v.as_str().ok_or_else(|| {
                            format!("webhook header '{k}' value must be a string")
                        })?;
                        headers_map.insert(k.clone(), s.to_string());
                    }
                }
                let secret = args["secret"].as_str();
                let allow_lb = daemon
                    .allow_loopback_health_webhooks
                    .load(std::sync::atomic::Ordering::Relaxed);
                let mut cfg = crate::health_sidecar::validate_health_webhook_config(
                    raw_url,
                    &headers_map,
                    secret,
                    allow_lb,
                )
                .await?;
                cfg.name = clean_name;
                if let Some(wid) = req_webhook_id {
                    cfg.webhook_id = wid.to_string();
                }
                McpWhOp::Upsert(cfg)
            };

            if target_org {
                if ctx.bound_app_id.is_some() {
                    return Err("forbidden: single-app connection cannot configure organisation-wide webhooks".into());
                }
                let mut saved_view = None;
                let mut removed_views = Vec::new();
                let updated_org = if let Some(store) = &daemon.control_store {
                    let mut saved_out = None;
                    let mut removed_out = Vec::new();
                    let acc = store
                        .update_account_cas(&ctx.org.account_id, |acc| {
                            match &op {
                                McpWhOp::Upsert(cfg) => {
                                    let saved = acc
                                        .upsert_health_webhook(cfg.clone())
                                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                                    saved_out = Some(saved.public_view());
                                }
                                McpWhOp::Remove(sel) => {
                                    removed_out = acc
                                        .remove_health_webhook(sel.as_deref())
                                        .iter()
                                        .map(|w| w.public_view())
                                        .collect();
                                }
                            }
                            Ok(())
                        })
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or("organisation not found")?;
                    saved_view = saved_out;
                    removed_views = removed_out;
                    acc
                } else {
                    let mut acc = daemon
                        .accounts
                        .get_account(&ctx.org.account_id)
                        .ok_or("organisation not found")?;
                    match op {
                        McpWhOp::Upsert(cfg) => {
                            saved_view = Some(acc.upsert_health_webhook(cfg)?.public_view());
                        }
                        McpWhOp::Remove(sel) => {
                            removed_views = acc
                                .remove_health_webhook(sel.as_deref())
                                .iter()
                                .map(|w| w.public_view())
                                .collect();
                        }
                    }
                    acc
                };
                let views = updated_org.health_webhook_views();
                daemon.accounts.upsert_account(updated_org);
                return Ok(serde_json::json!({
                    "org_id": ctx.org.account_id,
                    "webhook": saved_view.or_else(|| views.first().cloned()),
                    "webhooks": views,
                    "removed_count": removed_views.len(),
                    "removed": removed_views,
                }));
            }

            if let Some(stack_ref) = args["stack_id"]
                .as_str()
                .or_else(|| args["stack_name"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let mut stack = daemon
                    .stacks
                    .get_stack(stack_ref)
                    .filter(|s| s.org_id == ctx.org.account_id)
                    .or_else(|| daemon.stacks.find_by_org_and_name(&ctx.org.account_id, stack_ref))
                    .ok_or_else(|| format!("stack '{stack_ref}' not found"))?;
                let mut saved_view = None;
                let mut removed_views = Vec::new();
                match op {
                    McpWhOp::Upsert(cfg) => {
                        saved_view = Some(stack.upsert_health_webhook(cfg)?.public_view());
                    }
                    McpWhOp::Remove(sel) => {
                        removed_views = stack
                            .remove_health_webhook(sel.as_deref())
                            .iter()
                            .map(|w| w.public_view())
                            .collect();
                    }
                }
                stack.updated_at_epoch_s = now_epoch_s();
                daemon.stacks.upsert_stack(stack.clone());
                if let Some(store) = &daemon.control_store {
                    store.save_stack(&stack).await.map_err(|e| e.to_string())?;
                }
                let views = stack.health_webhook_views();
                return Ok(serde_json::json!({
                    "stack_id": stack.stack_id,
                    "stack_name": stack.name,
                    "webhook": saved_view.or_else(|| views.first().cloned()),
                    "webhooks": views,
                    "removed_count": removed_views.len(),
                    "removed": removed_views,
                }));
            }

            let app_id = args["app_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("provide 'org': true, 'app_id', or 'stack_id'/'stack_name'")?;
            ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let mut rec = daemon
                .registry
                .get_tenant(app_id)
                .ok_or_else(|| format!("app '{app_id}' not found"))?;
            let mut saved_view = None;
            let mut removed_views = Vec::new();
            match op {
                McpWhOp::Upsert(cfg) => {
                    saved_view = Some(rec.upsert_health_webhook(cfg)?.public_view());
                }
                McpWhOp::Remove(sel) => {
                    removed_views = rec
                        .remove_health_webhook(sel.as_deref())
                        .iter()
                        .map(|w| w.public_view())
                        .collect();
                }
            }
            daemon.registry.upsert_tenant(rec.clone());
            if let Some(store) = &daemon.control_store {
                store.save_tenant(&rec).await.map_err(|e| e.to_string())?;
            }
            let views = rec.health_webhook_views();
            Ok(serde_json::json!({
                "app_id": app_id,
                "webhook": saved_view.or_else(|| views.first().cloned()),
                "webhooks": views,
                "removed_count": removed_views.len(),
                "removed": removed_views,
            }))
        }

        "solid_hosted_set_health_stream" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("missing required parameter 'app_id'")?;
            ensure_owns_app_for_ctx(daemon, ctx, app_id)?;
            let enabled = args["enabled"]
                .as_bool()
                .ok_or("missing required boolean parameter 'enabled'")?;
            let mut rec = daemon
                .registry
                .get_tenant(app_id)
                .ok_or_else(|| format!("app '{app_id}' not found"))?;
            rec.enable_health_ws_endpoint = enabled;
            if let Some(eg) = args.get("allow_egress_tunnel").and_then(|v| v.as_bool()) {
                rec.allow_egress_tunnel = eg;
            }
            daemon.registry.upsert_tenant(rec.clone());
            if let Some(store) = &daemon.control_store {
                store.save_tenant(&rec).await.map_err(|e| e.to_string())?;
            }
            Ok(serde_json::json!({
                "app_id": app_id,
                "enable_health_ws_endpoint": rec.enable_health_ws_endpoint,
                "allow_egress_tunnel": rec.allow_egress_tunnel,
                "endpoints": rec.enable_health_ws_endpoint.then(|| serde_json::json!({
                    "websocket": "ws://health.solid.internal/",
                    "snapshot_http": "http://health.solid.internal/snapshot",
                    "events_http": "http://health.solid.internal/events",
                    "connect_header": "X-Solid-WS-Health-Stream: 1"
                }))
            }))
        }

        "solid_hosted_create_webhook_token" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("Forbidden: Developer, Manager, or Owner role required.".into());
            }
            let ttl_seconds = args
                .get("ttl_seconds")
                .and_then(|v| v.as_u64())
                .unwrap_or(900)
                .clamp(60, 900);
            let req_app_id = args
                .get("app_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let req_stack_id = args
                .get("stack_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if req_app_id.is_some() && req_stack_id.is_some() {
                return Err("Pass either 'app_id' or 'stack_id', not both.".into());
            }

            let bound_target: Option<String> = if let Some(aid) = req_app_id {
                let rec = daemon
                    .registry
                    .get_tenant(aid)
                    .ok_or_else(|| format!("App '{aid}' not found"))?;
                if rec.owner_account_id.as_deref() != Some(ctx.org.account_id.as_str()) {
                    return Err("Forbidden: app belongs to another organisation.".into());
                }
                ctx.can_access_app(aid)?;
                Some(aid.to_string())
            } else if let Some(sid) = req_stack_id {
                if ctx.bound_app_id.is_some() {
                    return Err(
                        "Forbidden: this connection is bound to a single app and cannot target a stack."
                            .into(),
                    );
                }
                let stack = daemon
                    .stacks
                    .get_stack(sid)
                    .filter(|s| s.org_id == ctx.org.account_id)
                    .or_else(|| daemon.stacks.find_by_org_and_name(&ctx.org.account_id, sid))
                    .ok_or_else(|| format!("Stack '{sid}' not found"))?;
                Some(format!("stack:{}", stack.stack_id))
            } else {
                // Inherit any single-app binding from a trial-scoped caller; otherwise org-wide webhook scope.
                ctx.bound_app_id.clone()
            };

            let raw_token = format!("sh_wh_{}", crate::passkey::PasskeyAuth::random_hex(32));
            let token_sha256 = crate::passkey::PasskeyAuth::sha256_hex(&raw_token);
            let token_id = format!("tok_wh_{}", crate::passkey::PasskeyAuth::random_hex(8));
            let expires_at = now_s.saturating_add(ttl_seconds);
            let token_rec = solid_hosted_common::McpTokenRecord {
                token_id: token_id.clone(),
                token_sha256: token_sha256.clone(),
                account_id: ctx.org.account_id.clone(),
                user_id: ctx.user.user_id.clone(),
                name: format!("ephemeral-webhook-{}", &token_id[7..15]),
                scopes: vec![crate::api::SCOPE_WEBHOOKS_WRITE.to_string()],
                created_at_epoch_s: now_s,
                revoked: false,
                auth_epoch: ctx.user.auth_epoch,
                expires_at_epoch_s: expires_at,
                last_used_at: Some(now_s as i64),
                trial_scoped: ctx.trial_scoped,
                client_name: Some("ephemeral-webhook-key".to_string()),
                bound_client_id: None,
                bound_app_id: bound_target.clone(),
            };
            if let Some(store) = &daemon.control_store {
                store
                    .save_mcp_token(&token_rec)
                    .await
                    .map_err(|e| format!("Failed to persist ephemeral webhook key: {e:#}"))?;
            }
            daemon.accounts.upsert_mcp_token(token_rec);

            let base_url = crate::oauth::public_base_url();
            let bound_stack_id = bound_target
                .as_deref()
                .and_then(|b| b.strip_prefix("stack:"))
                .map(str::to_string);
            let bound_app_id_out = if bound_stack_id.is_some() {
                None
            } else {
                bound_target
            };
            Ok(serde_json::json!({
                "token_id": token_id,
                "token": raw_token,
                "token_type": "Bearer",
                "org_id": ctx.org.account_id,
                "scopes": [crate::api::SCOPE_WEBHOOKS_WRITE],
                "ttl_seconds": ttl_seconds,
                "expires_at_epoch_s": expires_at,
                "bound_app_id": bound_app_id_out,
                "bound_stack_id": bound_stack_id,
                "endpoints": {
                    "add_org_webhook": format!("POST {base_url}/api/org/health-webhooks"),
                    "set_org_webhook": format!("PUT {base_url}/api/org/health-webhook"),
                    "delete_org_webhook": format!("DELETE {base_url}/api/org/health-webhooks/{{webhook_id}}"),
                    "clear_org_webhooks": format!("DELETE {base_url}/api/org/health-webhook"),
                    "add_app_webhook": format!("POST {base_url}/api/apps/{{app_id}}/health-webhooks"),
                    "set_app_webhook": format!("PUT {base_url}/api/apps/{{app_id}}/health-webhook"),
                    "delete_app_webhook": format!("DELETE {base_url}/api/apps/{{app_id}}/health-webhooks/{{webhook_id}}"),
                    "clear_app_webhooks": format!("DELETE {base_url}/api/apps/{{app_id}}/health-webhook"),
                    "add_stack_webhook": format!("POST {base_url}/api/stacks/{{stack_id}}/health-webhooks"),
                    "set_stack_webhook": format!("PUT {base_url}/api/stacks/{{stack_id}}/health-webhook"),
                    "delete_stack_webhook": format!("DELETE {base_url}/api/stacks/{{stack_id}}/health-webhooks/{{webhook_id}}"),
                    "clear_stack_webhooks": format!("DELETE {base_url}/api/stacks/{{stack_id}}/health-webhook"),
                    "revoke_self": format!("POST {base_url}/api/webhooks/tokens/revoke"),
                },
                "revoke_tool": "solid_hosted_revoke_webhook_token",
                "note": "Strictly scoped to setting or clearing health webhooks in this organisation only. Revoke immediately when finished via solid_hosted_revoke_webhook_token or POST /api/webhooks/tokens/revoke."
            }))
        }
        "solid_hosted_revoke_webhook_token" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("Forbidden: Developer, Manager, or Owner role required.".into());
            }
            let token_id = args["token_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("missing token_id")?;
            // CLOUD-009: Enforce RBAC + strict `["webhooks:write"]` scope without mutating local
            // state until DynamoDB persistence succeeds.
            let revoked = match daemon
                .accounts
                .prepare_revoke_webhook_token_checked(ctx, token_id)
            {
                Ok(Some(rec)) => rec,
                Ok(None) => {
                    return Err(format!(
                        "Webhook token '{token_id}' not found in your organisation."
                    ));
                }
                Err(msg) => return Err(msg.to_string()),
            };
            if let Some(store) = &daemon.control_store {
                store
                    .delete_mcp_token(&revoked.token_sha256)
                    .await
                    .map_err(|e| format!("Failed to revoke token in control store: {e:#}"))?;
            }
            daemon
                .oauth
                .unbind_mcp_session_by_token_sha256(&revoked.token_sha256);
            daemon.accounts.remove_mcp_token(&revoked.token_sha256);
            Ok(serde_json::json!({
                "revoked": true,
                "token_id": token_id
            }))
        }
        "solid_hosted_delete_stack" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            if let Some(approval_id) = args["approval_id"].as_str().filter(|s| !s.trim().is_empty())
            {
                let Some(approval) = daemon.load_delete_app_approval(approval_id.trim()).await else {
                    return Err(format!("delete approval '{approval_id}' not found"));
                };
                if approval.org_id != ctx.org.account_id {
                    return Err("forbidden: delete approval belongs to another organisation".into());
                }
                return Ok(daemon.delete_approval_json(&approval));
            }
            let stack_id = args["stack_id"]
                .as_str()
                .or_else(|| args["name"].as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or("missing required parameter 'stack_id' or 'name' (or 'approval_id' to check status)")?;
            let approval = daemon
                .create_delete_stack_approval(ctx, stack_id.trim(), "mcp")
                .await
                .map_err(|e| e.to_string())?;
            let mut out = daemon.delete_approval_json(&approval);
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "message".into(),
                    serde_json::json!(
                        "Passkey approval required: ask the user to open `approval_url` in their browser and confirm stack deletion with their WebAuthn Passkey. Stacks are never deleted directly over MCP."
                    ),
                );
            }
            Ok(out)
        }

        "solid_hosted_create_checkout" => {
            if ctx.trial_scoped {
                return Err(
                    "forbidden: trial-scoped agent credentials cannot initiate billing or checkout."
                        .into(),
                );
            }
            if !ctx.user.role.can_manage_billing() {
                return Err("forbidden: Owner or Manager role required for billing checkout".into());
            }
            let items: Vec<PackageCheckoutItem> = args
                .get("items")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let req = CheckoutRequest {
                kind: args["kind"].as_str().unwrap_or("packages").to_string(),
                app_count: args["app_count"].as_u64().unwrap_or(1) as u32,
                interval: args["interval"].as_str().unwrap_or("year").to_string(),
                amount_usd: args["amount_usd"].as_u64().unwrap_or(10),
                tier: args["tier"].as_str().map(String::from),
                items,
                assign_tenant_id: args["assign_tenant_id"].as_str().map(String::from),
            };
            crate::stripe::validate_checkout_request(&req)?;
            let resp = daemon
                .stripe
                .create_checkout_session(&ctx.org.account_id, &req)
                .await
                .map_err(|e| e.to_string())?;
            Ok(serde_json::to_value(resp).unwrap())
        }

        other => Err(format!("unknown tool '{other}'")),
    }
}

fn ensure_owns_app_for_ctx(
    daemon: &SolidDaemon,
    ctx: &AuthContext,
    app_id: &str,
) -> Result<TenantRecord, String> {
    let rec = daemon
        .registry
        .get_tenant(app_id)
        .ok_or_else(|| format!("app '{app_id}' not found"))?;
    if rec.owner_account_id.as_deref() != Some(ctx.org.account_id.as_str()) {
        return Err(format!(
            "forbidden: app '{app_id}' is not owned by your organisation"
        ));
    }
    ctx.can_access_app(app_id)?;
    Ok(rec)
}

pub fn validate_env_key(raw: &str) -> Result<String, String> {
    let k = raw.trim();
    if k.is_empty()
        || k.len() > 128
        || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || k.chars().next().unwrap().is_ascii_digit()
    {
        return Err(format!(
            "invalid env var key '{k}' (must match [A-Za-z_][A-Za-z0-9_]*)"
        ));
    }
    Ok(k.to_string())
}

pub fn parse_role(s: &str) -> Result<OrgRole, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "owner" => Ok(OrgRole::Owner),
        "manager" => Ok(OrgRole::Manager),
        "developer" => Ok(OrgRole::Developer),
        "viewer" => Ok(OrgRole::Viewer),
        other => Err(format!(
            "invalid role '{other}' (expected owner, manager, developer, or viewer)"
        )),
    }
}

fn rpc_ok(id: serde_json::Value, result: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_err(id: serde_json::Value, code: i32, message: &str) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn tool_definitions() -> serde_json::Value {
    serde_json::json!([
        {
            "name": "solid_hosted_account_status",
            "description": "Inspect organisation trial status, expiry and grace dates, Starter/Pro/Scale package slot inventory, org fallback policy, prepaid credits, your user role, org env var keys, and unavailability diagnostics for any stopped/limited apps.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "solid_hosted_list_packages",
            "description": "View the Starter, Pro and Scale package catalogue, your organisation's trial status, all package slots with current-period fuel/egress usage and reset times, fallback policy, and prepaid balance.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "solid_hosted_assign_package",
            "description": "Assign an active package slot (by slot_id or unassigned tier) to an app, optionally swapping atomically with another app in your organisation.",
            "inputSchema": {
                "type": "object",
                "required": ["app_id"],
                "properties": {
                    "app_id": { "type": "string" },
                    "slot_id": { "type": "string", "description": "Exact package slot ID to assign" },
                    "tier": { "type": "string", "enum": ["trial_starter", "starter", "pro", "scale", "base_legacy"], "description": "Pick an unassigned active slot of this tier" },
                    "swap_with_app_id": { "type": "string", "description": "Optional app_id currently holding slot_id to swap slots atomically" },
                    "remove_excess_domains": { "type": "boolean", "default": false, "description": "Set true to confirm removing custom domains that exceed the target tier's limit" }
                }
            }
        },
        {
            "name": "solid_hosted_unassign_package",
            "description": "Unassign an app from its current package slot (retaining slot usage and expiry; the app follows the organisation's apps_without_package fallback policy).",
            "inputSchema": {
                "type": "object",
                "required": ["app_id"],
                "properties": { "app_id": { "type": "string" } }
            }
        },
        {
            "name": "solid_hosted_set_org_fallback",
            "description": "Set the organisation fallback policy for apps without an assigned active package slot: 'hard_stop' (default) or 'payg_credits' (Owner/Manager only).",
            "inputSchema": {
                "type": "object",
                "required": ["apps_without_package"],
                "properties": {
                    "apps_without_package": { "type": "string", "enum": ["hard_stop", "payg_credits"] }
                }
            }
        },
        {
            "name": "solid_hosted_list_apps",
            "description": "List all .solid apps owned by your organisation with domains, assigned package slot/tier, usage, availability diagnostic status, active release SHA-256, env keys, and solid-storage S3 mounts.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "solid_hosted_create_app",
            "description": "Provision a new .solid app on grexie.dev (pass name or omit/use 'auto' for a random three-word hostname like fast-wired-panda.grexie.dev). Uses your active 40-day Starter trial slot, paid Starter/Pro/Scale package slot, or Pay-As-You-Go fallback credits.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Optional subdomain slug or 'auto' for a random 3-word grexie.dev hostname" },
                    "allow_egress_tunnel": { "type": "boolean", "description": "Enable strictly metered zero-trust external egress" },
                    "enable_health_ws_endpoint": { "type": "boolean", "default": false, "description": "Enable the virtual ws://health.solid.internal/ live org/app health & lifecycle event stream (e.g. for a Solid status page app)." },
                    "preferred_tier": { "type": "string", "enum": ["trial_starter", "starter", "pro", "scale", "base_legacy"] }
                }
            }
        },
        {
            "name": "solid_hosted_create_deploy_upload",
            "description": "Mint a short-lived, single-use direct binary upload URL (POST/PUT up to 32 MiB via curl --data-binary @app.solid) to deploy a .solid artifact or multi-VFS bundle without base64-encoding large binaries over MCP.",
            "inputSchema": {
                "type": "object",
                "required": ["app_id"],
                "properties": {
                    "app_id": { "type": "string" },
                    "ttl_seconds": { "type": "integer", "minimum": 60, "maximum": 900, "default": 300 }
                }
            }
        },
        {
            "name": "solid_hosted_deploy_solid",
            "description": "Deploy a portable .solid artifact or multi-VFS .solid bundle to S3 and precompile ARM64 .csolid cache. Works on active trial and paid package apps.",
            "inputSchema": {
                "type": "object",
                "required": ["app_id"],
                "properties": {
                    "app_id": { "type": "string" },
                    "solid_base64": { "type": "string" },
                    "solid_url": { "type": "string" },
                    "create_upload_url": { "type": "boolean" },
                    "ttl_seconds": { "type": "integer", "minimum": 60, "maximum": 900, "default": 300 }
                }
            }
        },
        {
            "name": "solid_hosted_set_app_env",
            "description": "Set or delete a public (readable/editable) or secret (write-only, never readable again) env var on a specific app (overrides org env vars of the same key).",
            "inputSchema": {
                "type": "object",
                "required": ["app_id", "key"],
                "properties": {
                    "app_id": { "type": "string" },
                    "key": { "type": "string" },
                    "value": { "type": "string" },
                    "secret": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "solid_hosted_set_org_env",
            "description": "Set or delete a public or write-only secret organisation-level env var inherited by all apps in the org (Owner/Manager only).",
            "inputSchema": {
                "type": "object",
                "required": ["key"],
                "properties": {
                    "key": { "type": "string" },
                    "value": { "type": "string" },
                    "secret": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "solid_hosted_mount_storage",
            "description": "Attach a Bring-Your-Own S3-compatible bucket (AWS S3, Cloudflare R2, MinIO, B2, Spaces) as a writable VFS mount on the app container (solid-storage).",
            "inputSchema": {
                "type": "object",
                "required": ["app_id", "bucket", "access_key_id", "secret_access_key"],
                "properties": {
                    "app_id": { "type": "string" },
                    "mount_path": { "type": "string", "default": "/data" },
                    "bucket": { "type": "string" },
                    "prefix": { "type": "string" },
                    "endpoint_url": { "type": "string" },
                    "region": { "type": "string", "default": "auto" },
                    "access_key_id": { "type": "string" },
                    "secret_access_key": { "type": "string" },
                    "force_path_style": { "type": "boolean", "default": false },
                    "readonly": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "solid_hosted_add_custom_domain",
            "description": "Attach a custom domain via Cloudflare for SaaS Custom Hostnames (paid Starter: 1, Pro: 1, Scale: 3; trial apps use only *.grexie.dev). Returns live DNS verification records and automatically promotes to active routing once Cloudflare DCV and TLS are both active.",
            "inputSchema": {
                "type": "object",
                "required": ["app_id", "hostname"],
                "properties": {
                    "app_id": { "type": "string" },
                    "hostname": { "type": "string" },
                    "validation_method": { "type": "string", "enum": ["delegated_dcv", "http", "txt"] }
                }
            }
        },
        {
            "name": "solid_hosted_verify_custom_domain",
            "description": "Trigger an immediate Cloudflare for SaaS DCV/SSL status check and automatic promotion for an app's pending custom domain(s) (optional hostname filter; otherwise checks all pending domains on the app).",
            "inputSchema": {
                "type": "object",
                "required": ["app_id"],
                "properties": {
                    "app_id": { "type": "string" },
                    "hostname": { "type": "string", "description": "Optional specific custom hostname attached to this app." }
                }
            }
        },
        {
            "name": "solid_hosted_set_default_domain_routing",
            "description": "Configure app HTTP routing & response header settings: disable/re-enable direct routing on the default *.grexie.dev / *.solid.grexie.com subdomain (308-redirecting to an active custom domain with zero fuel) and/or toggle the optional X-Solid-Hosted HTTP response header (disabled by default).",
            "inputSchema": {
                "type": "object",
                "required": ["app_id"],
                "properties": {
                    "app_id": { "type": "string" },
                    "default_domain_routing_enabled": { "type": "boolean", "description": "Set false to turn off direct default-subdomain routing and 308-redirect requests to an active custom domain; set true to serve directly on the default subdomain again." },
                    "target_domain": { "type": "string", "description": "Optional active custom domain to redirect to (defaults to the first active custom domain on the app)." },
                    "expose_solid_hosted_header": { "type": "boolean", "description": "Optional: set true to include X-Solid-Hosted: ecs-fargate on HTTP responses (false/disabled by default)." }
                }
            }
        },
        {
            "name": "solid_hosted_manage_users",
            "description": "List org users or (Owner/Manager) invite a user with username + role to get a unique Passkey signup link, reset a user's Passkey, or enable/disable users.",
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["list", "invite", "reset", "set_enabled", "set_role"] },
                    "username": { "type": "string" },
                    "user_id": { "type": "string" },
                    "role": { "type": "string", "enum": ["owner", "manager", "developer", "viewer"] },
                    "enabled": { "type": "boolean" }
                }
            }
        },
        {
            "name": "solid_hosted_debug_metrics",
            "description": "Fetch live tenant-scoped remote solid-debug metrics, availability diagnostics, and recent trace events for an app.",
            "inputSchema": {
                "type": "object",
                "required": ["app_id"],
                "properties": { "app_id": { "type": "string" } }
            }
        },
        {
            "name": "solid_hosted_create_checkout",
            "description": "Create a Stripe Checkout URL to purchase Starter ($10/yr or $1/mo), Pro ($30/yr or $3/mo) or Scale ($100/yr or $10/mo) package slots (annual min 1 slot; monthly min $5/month combined across tiers) or prepaid overage/Pay-As-You-Go credit packs.",
            "inputSchema": {
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "enum": ["packages", "credits"] },
                    "interval": { "type": "string", "enum": ["year", "month"] },
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["tier", "quantity"],
                            "properties": {
                                "tier": { "type": "string", "enum": ["starter", "pro", "scale"] },
                                "quantity": { "type": "integer", "minimum": 1, "maximum": 500 }
                            }
                        }
                    },
                    "tier": { "type": "string", "enum": ["starter", "pro", "scale"] },
                    "app_count": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "assign_tenant_id": { "type": "string", "description": "Optional existing app_id (e.g. trial app) to assign the first purchased slot to in-place upon checkout completion" },
                    "amount_usd": { "type": "integer", "minimum": 5, "maximum": 10000 }
                }
            }
        },
        {
            "name": "solid_hosted_list_stacks",
            "description": "List all deployed solid-stack.yml stacks owned by your organisation, including services, internal virtual networks, S3 stack volumes, and public grexie.dev URLs.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "solid_hosted_deploy_stack",
            "description": "Atomically deploy or update a multi-service solid-stack.yml stack. Each service counts against your available package slots.",
            "inputSchema": {
                "type": "object",
                "required": ["stack_yaml"],
                "properties": {
                    "stack_yaml": { "type": "string" },
                    "name": { "type": "string" },
                    "resolved_envs": { "type": "object" },
                    "services_artifacts": { "type": "object" },
                    "create_upload_urls": { "type": "boolean" },
                    "ttl_seconds": { "type": "integer", "minimum": 60, "maximum": 900, "default": 300 }
                }
            }
        },
        {
            "name": "solid_hosted_commit_stack_deploy",
            "description": "Atomically commit a staged solid-stack deploy transaction (tx_id) after all service binaries have been uploaded.",
            "inputSchema": {
                "type": "object",
                "required": ["tx_id"],
                "properties": { "tx_id": { "type": "string" } }
            }
        },
        {
            "name": "solid_hosted_abort_stack_deploy",
            "description": "Abort and roll back a staged solid-stack deploy transaction, cleaning up all staged S3 artifacts without affecting live state.",
            "inputSchema": {
                "type": "object",
                "required": ["tx_id"],
                "properties": { "tx_id": { "type": "string" } }
            }
        },
        {
            "name": "solid_hosted_delete_app",
            "description": "Request Passkey-approved deletion of a standalone .solid app (freeing its package slot and removing its domains & release).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_id": { "type": "string" },
                    "approval_id": { "type": "string" }
                }
            }
        },
        {
            "name": "solid_hosted_deploy_health_sidecar",
            "description": "Deploy or update a FREE health sidecar (.solid WASI Preview 2 component) for any app. The sidecar mounts only the target app at http://sidecar/, is capped at 10M gas per call (free, zero billing), gates deployments (up to 12 retries with auto-backoff before public activation, rolling back the app or entire stack on failure), and runs periodically by tier (Starter: 1/hr, Pro: 1/min, Scale: 15s).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_id": { "type": "string" },
                    "solid_base64": { "type": "string", "description": "Base64-encoded .solid health sidecar component (for small artifacts)" },
                    "solid_url": { "type": "string", "description": "HTTPS URL returning the .solid health sidecar artifact" },
                    "create_upload_url": { "type": "boolean", "description": "Mint a single-use direct binary upload URL instead of base64-encoding" },
                    "ttl_seconds": { "type": "integer", "minimum": 60, "maximum": 900 }
                },
                "required": ["app_id"]
            }
        },
        {
            "name": "solid_hosted_delete_health_sidecar",
            "description": "Remove the optional health sidecar from an app.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_id": { "type": "string" }
                },
                "required": ["app_id"]
            }
        },
        {
            "name": "solid_hosted_get_app_health",
            "description": "Query live health sidecar status (healthy / issue / unknown / none), cadence, last probe detail, rollback info, and webhook config for an app_id, stack_id/stack_name, or all org apps. Pass run_check: true (Developer+) to execute an immediate free health check.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_id": { "type": "string" },
                    "stack_id": { "type": "string" },
                    "stack_name": { "type": "string" },
                    "run_check": { "type": "boolean", "default": false }
                }
            }
        },
        {
            "name": "solid_hosted_set_health_webhook",
            "description": "Add or update an HTTPS webhook provider (up to 16 providers per scope, with optional human-readable `name`, arbitrary custom write-only headers such as Authorization / X-API-Key, and optional HMAC signing secret) for the entire organisation (`org: true`), a standalone app (`app_id`), or a stack (`stack_id`/`stack_name`). Adding a new URL appends another provider without removing existing providers; passing an existing `webhook_id` or `url` updates that provider in place. Use `solid_hosted_delete_health_webhook` (or `action: \"delete\"`) to remove a specific provider.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "org": { "type": "boolean", "default": false, "description": "Set true to add/update a provider webhook on the entire organisation (receives health, deploy, daily digest & lifecycle events for every app and stack)." },
                    "app_id": { "type": "string", "description": "Standalone app ID (omit if targeting org or stack)" },
                    "stack_id": { "type": "string", "description": "Stack ID for a stack-wide provider webhook" },
                    "stack_name": { "type": "string", "description": "Stack name for a stack-wide provider webhook" },
                    "webhook_id": { "type": "string", "description": "Optional existing webhook_id to update or delete a specific provider" },
                    "name": { "type": "string", "description": "Optional human-readable provider label (e.g. 'cursor-alerts', 'slack', 'pagerduty')" },
                    "url": { "type": "string", "description": "Target HTTPS webhook URL" },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Custom HTTP headers to send with every webhook POST (stored write-only and encrypted at rest; never readable again)"
                    },
                    "secret": { "type": "string", "description": "Optional HMAC-SHA256 signing secret for X-Solid-Health-Signature" },
                    "action": { "type": "string", "enum": ["upsert", "delete"], "default": "upsert" },
                    "clear": { "type": "boolean", "default": false, "description": "Legacy shortcut: remove matching webhook_id/url/name, or clear all webhooks on this scope if omitted" }
                }
            }
        },
        {
            "name": "solid_hosted_delete_health_webhook",
            "description": "Delete a specific webhook provider (by `webhook_id`, `url`, or `name`) — or all webhooks when `all: true` — from the organisation (`org: true`), an app (`app_id`), or a stack (`stack_id`/`stack_name`), leaving other configured providers untouched.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "org": { "type": "boolean", "default": false, "description": "Set true to delete from organisation-wide webhooks" },
                    "app_id": { "type": "string", "description": "App ID to delete a webhook from" },
                    "stack_id": { "type": "string", "description": "Stack ID to delete a webhook from" },
                    "stack_name": { "type": "string", "description": "Stack name to delete a webhook from" },
                    "webhook_id": { "type": "string", "description": "Specific webhook_id (e.g. wh_...) to delete" },
                    "url": { "type": "string", "description": "Specific webhook URL to delete" },
                    "name": { "type": "string", "description": "Specific provider label to delete" },
                    "all": { "type": "boolean", "default": false, "description": "Set true to remove every webhook on this scope" }
                }
            }
        },
        {
            "name": "solid_hosted_set_health_stream",
            "description": "Enable or disable the virtual `ws://health.solid.internal/` (and `http://health.solid.internal/snapshot` / `/events`) live event endpoint on a Solid Hosted app. Connecting to `ws://health.solid.internal/` delivers live org/app webhook events (health alerts, recoveries, deployments, new apps, package changes, funds exhausted, deletions, and daily digests) plus an initial live snapshot over WebSocket — ideal for building a Solid status page app. Optionally also sets `allow_egress_tunnel` so the app can call out to external non-Solid web services at the same time.",
            "inputSchema": {
                "type": "object",
                "required": ["app_id", "enabled"],
                "properties": {
                    "app_id": { "type": "string", "description": "Target app ID" },
                    "enabled": { "type": "boolean", "description": "Set true to enable ws://health.solid.internal/ for this app, false to disable" },
                    "allow_egress_tunnel": { "type": "boolean", "description": "Optional: enable or disable external outbound HTTP egress via solid-egress so the status page app can also check external web services" }
                }
            }
        },
        {
            "name": "solid_hosted_create_webhook_token",
            "description": "Mint a short-lived ephemeral Bearer API key (default 15 minutes / 900s, max 900s) strictly scoped to setting or clearing health webhooks (`PUT`/`DELETE /api/org/health-webhook`, `/api/apps/:id/health-webhook`, and `/api/stacks/:id/health-webhook`) for this organisation only. Ideal when a local shell script needs to register webhooks using secrets from environment variables without those secrets ever passing through chat or MCP arguments. Revoke immediately when finished via `solid_hosted_revoke_webhook_token` or `POST /api/webhooks/tokens/revoke`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ttl_seconds": {
                        "type": "integer",
                        "minimum": 60,
                        "maximum": 900,
                        "default": 900,
                        "description": "Token lifetime in seconds (60-900; defaults to 900 = 15 minutes)."
                    },
                    "app_id": {
                        "type": "string",
                        "description": "Optional: restrict this ephemeral token to a single app in your organisation."
                    },
                    "stack_id": {
                        "type": "string",
                        "description": "Optional: restrict this ephemeral token to a single stack in your organisation."
                    }
                }
            }
        },
        {
            "name": "solid_hosted_revoke_webhook_token",
            "description": "Immediately revoke an ephemeral webhook API key minted by `solid_hosted_create_webhook_token`.",
            "inputSchema": {
                "type": "object",
                "required": ["token_id"],
                "properties": {
                    "token_id": { "type": "string", "description": "The token_id returned by solid_hosted_create_webhook_token." }
                }
            }
        },
        {
            "name": "solid_hosted_delete_stack",
            "description": "Request Passkey-approved atomic removal of a deployed stack and all of its services.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "stack_id": { "type": "string" },
                    "name": { "type": "string" },
                    "approval_id": { "type": "string" }
                }
            }
        }
    ])
}

/// Fetches a `.solid` artifact over HTTPS (port 443 only) with unified RFC 6890 + IPv6/NAT64/
/// 6to4/Teredo/CGNAT SSRF pinning, CRLF header-injection rejection, strict timeouts, and a hard
/// 32 MiB response body cap (SOLID-004).
pub(crate) async fn fetch_solid_https_url(raw_url: &str) -> Result<Vec<u8>, String> {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const MAX_SOLID_BYTES: usize = 32 * 1024 * 1024;

    if raw_url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("URL contains disallowed whitespace or control characters".into());
    }
    let (uri, addrs) = solid_hosted_egress::validate_external_https_443_target(raw_url)
        .await
        .map_err(|e| e.to_string())?;
    let host = uri
        .host()
        .ok_or("URL missing host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let authority = uri
        .authority()
        .map(|a| a.as_str())
        .ok_or("URL missing authority")?;
    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    if authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || path_and_query.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("URL authority or path contains disallowed characters".into());
    }

    let pinned_ip = *addrs
        .first()
        .ok_or("URL resolved to zero allowed IP addresses")?;

    if let Some(egress) = solid_storage::ByoS3EgressConfig::from_env("platform-mcp") {
        let env = solid_hosted_egress::BastionEgressEnvelope {
            tenant_id: egress.tenant_id.clone(),
            method: "GET".to_string(),
            uri: raw_url.to_string(),
            headers: vec![
                ("User-Agent".to_string(), "solid-daemon/1.0".to_string()),
                ("Accept-Encoding".to_string(), "identity".to_string()),
            ],
            body_b64: String::new(),
        };
        let payload = serde_json::to_vec(&env).map_err(|e| e.to_string())?;
        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http::<http_body_util::Full<bytes::Bytes>>();
        let proxy_req = http::Request::builder()
            .method(http::Method::POST)
            .uri(&egress.egress_url)
            .header("content-type", "application/json")
            .header("x-solid-egress-auth", &egress.shared_secret)
            .header("x-solid-tenant", &egress.tenant_id)
            .body(http_body_util::Full::new(bytes::Bytes::from(payload)))
            .map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(Duration::from_secs(30), client.request(proxy_req))
            .await
            .map_err(|_| "solid-egress request timed out".to_string())?
            .map_err(|e| format!("solid-egress unreachable: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("solid-egress rejected request: HTTP {}", resp.status()));
        }
        let max_wire = MAX_SOLID_BYTES.saturating_mul(2).saturating_add(1024 * 1024);
        let raw = solid_hosted_egress::collect_body_with_limit(resp.into_body(), max_wire)
            .await
            .map_err(|e| format!("solid-egress response error: {e}"))?;
        let reply: solid_hosted_egress::BastionEgressReply =
            serde_json::from_slice(&raw).map_err(|e| format!("invalid egress reply: {e}"))?;
        if reply.status != 200 {
            return Err(format!("HTTP {} fetching artifact URL", reply.status));
        }
        let decoded = solid_hosted_egress::hex_decode(&reply.body_b64)
            .map_err(|e| format!("invalid egress body encoding: {e}"))?;
        if decoded.len() > MAX_SOLID_BYTES {
            return Err("solid artifact exceeds 32 MiB limit".into());
        }
        return Ok(decoded);
    }

    let target = std::net::SocketAddr::new(pinned_ip, 443);

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_cfg));
    let tcp = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(target))
        .await
        .map_err(|_| "connect timed out".to_string())?
        .map_err(|e| format!("connect failed: {e}"))?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "invalid TLS server name")?;
    let mut tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: solid-daemon/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_secs(10), tls.write_all(req.as_bytes()))
        .await
        .map_err(|_| "write request timed out".to_string())?
        .map_err(|e| format!("write request failed: {e}"))?;

    let mut buf = Vec::new();
    let mut tmp = [0u8; 16384];
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let n = tls
                .read(&mut tmp)
                .await
                .map_err(|e| format!("read response failed: {e}"))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > MAX_SOLID_BYTES + 65536 {
                return Err("solid artifact exceeds 32 MiB limit".to_string());
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| "reading artifact response timed out".to_string())??;
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let header_str = String::from_utf8_lossy(&buf[..split]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);
    if status != 200 {
        return Err(format!("HTTP {status} fetching artifact URL"));
    }
    let raw_body = &buf[split + 4..];
    let body = if header_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        crate::decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    if body.len() > MAX_SOLID_BYTES {
        return Err("solid artifact exceeds 32 MiB limit".into());
    }
    Ok(body)
}
