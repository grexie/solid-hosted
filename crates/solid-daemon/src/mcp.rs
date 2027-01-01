//! Streamable HTTP JSON-RPC 2.0 Model Context Protocol (MCP) Server (`POST /mcp`).
//!
//! Each enabled user in an Organisation connects AI agents using their Passkey-minted personal
//! bearer token (`Authorization: Bearer sh_live_...`) or Passkey session cookie. Every tool
//! enforces that user's exact `OrgRole` (Owner / Manager / Developer / Viewer) and `enabled` flag.

use crate::stripe::CheckoutRequest;
use crate::SolidDaemon;
use base64::Engine as _;
use bytes::Bytes;
use solid_hosted_common::{
    generate_unique_public_hostname, public_app_base_domain, render_env_views, AuthContext,
    DcvValidationMethod, EnvVarEntry, OrgRole, S3MountConfig, SubscriptionTier, TenantRecord,
    DEFAULT_INCLUDED_DB_STORAGE_MB,
};
use std::collections::{BTreeMap, HashSet};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub fn discovery_json() -> serde_json::Value {
    serde_json::json!({
        "name": "solid-hosted",
        "version": env!("CARGO_PKG_VERSION"),
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": "streamable-http",
        "endpoint": "https://solid.grexie.com/mcp",
        "auth": "Passkey-minted Bearer token (mint at https://solid.grexie.com/console.html) or Passkey session cookie",
        "skill": "https://solid.grexie.com/skill/hosted/SKILL.md",
        "runtime_skill": "https://solid.grexie.com/skill/SKILL.md"
    })
}

pub async fn handle_mcp_jsonrpc(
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
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "solid-hosted", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": format!(
                        "Authenticated as '{}' ({:?}) in org '{}'. Zero free tier: paid Base App slots ($10/yr/app) or prepaid PAYG credits required.",
                        ctx.user.username, ctx.user.role, ctx.org.handle
                    )
                }),
            ),
        ),
        "notifications/initialized" | "ping" => (200, rpc_ok(id, serde_json::json!({}))),
        "tools/list" => (200, rpc_ok(id, serde_json::json!({ "tools": tool_definitions() }))),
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
        | "solid_hosted_list_stacks" => Some("apps:read"),
        "solid_hosted_debug_metrics" => Some("debug:read"),
        "solid_hosted_create_app"
        | "solid_hosted_delete_app"
        | "solid_hosted_delete_stack" => Some("apps:write"),
        "solid_hosted_create_deploy_upload"
        | "solid_hosted_deploy_solid"
        | "solid_hosted_deploy_stack"
        | "solid_hosted_commit_stack_deploy"
        | "solid_hosted_abort_stack_deploy" => Some("apps:deploy"),
        "solid_hosted_set_app_env" => Some("env:app"),
        "solid_hosted_set_org_env" => Some("env:org"),
        "solid_hosted_mount_storage" => Some("storage:write"),
        "solid_hosted_add_custom_domain" => Some("domains:write"),
        "solid_hosted_manage_users" => {
            if args["action"].as_str().unwrap_or("list") == "list" {
                Some("apps:read")
            } else {
                Some("users:manage")
            }
        }
        "solid_hosted_create_checkout" => Some("billing:checkout"),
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
    match tool {
        "solid_hosted_account_status" => {
            let org = daemon
                .accounts
                .get_account(&ctx.org.account_id)
                .unwrap_or_else(|| ctx.org.clone());
            Ok(serde_json::json!({
                "org_id": org.account_id,
                "org_name": org.handle,
                "user": {
                    "user_id": ctx.user.user_id,
                    "username": ctx.user.username,
                    "role": ctx.user.role,
                    "enabled": ctx.user.enabled
                },
                "billing_mode": org.billing_mode,
                "paid_app_slots": org.paid_app_slots,
                "used_apps": org.owned_tenants.len(),
                "prepaid_usd": format!("{:.4}", org.prepaid_usd()),
                "prepaid_microcents": org.prepaid_microcents,
                "org_env_vars": render_env_views(&org.env_vars),
                "stripe_configured": daemon.stripe.is_configured()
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
                .filter_map(|tid| daemon.registry.get_tenant(tid))
                .map(|t| {
                    serde_json::json!({
                        "app_id": t.tenant_id,
                        "domains": t.domains,
                        "tier": t.tier,
                        "active_release_sha256": t.active_release_sha256,
                        "allow_egress_tunnel": t.allow_egress_tunnel,
                        "env_vars": render_env_views(&t.env_vars),
                        "storage_mounts": t.storage_mounts.iter().map(|m| m.public_view()).collect::<Vec<_>>(),
                        "stack_id": t.stack_id,
                        "stack_service": t.stack_service,
                        "stack_hostname": t.stack_hostname,
                        "stack_networks": t.stack_networks,
                        "stack_volumes": t.stack_volumes,
                        "db_storage_bytes": t.db_storage_bytes,
                        "db_storage_mb": format!("{:.4}", t.db_storage_mb()),
                        "db_included_mb": DEFAULT_INCLUDED_DB_STORAGE_MB,
                        "db_overage_mb_billed": t.db_storage_mb_billed
                    })
                })
                .collect();
            Ok(serde_json::json!({ "apps": apps }))
        }

        "solid_hosted_create_app" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required to create apps".into());
            }
            let org = daemon
                .accounts
                .get_account(&ctx.org.account_id)
                .ok_or("organisation not found")?;
            org.can_create_app()?;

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
                    .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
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
            let rec = TenantRecord {
                tenant_id: tenant_id.clone(),
                tier: SubscriptionTier::Starter,
                subscription_active: true,
                // SOLID-013: Org-owned tenants draw from the single AccountRecord balance; never clone!
                prepaid_microcents: 0,
                domains: vec![domain.clone()],
                pending_domains: Vec::new(),
                active_release_sha256: None,
                debug_token: format!("dbg_{}", crate::passkey::PasskeyAuth::random_hex(16)),
                allow_egress_tunnel: allow_egress,
                period_egress_bytes: 0,
                owner_account_id: Some(org.account_id.clone()),
                storage_mounts: Vec::new(),
                env_vars: BTreeMap::new(),
                ..TenantRecord::default()
            };
            // SOLID-007: Atomic CAS slot check + tenant creation + domain lock across replicas!
            if let Some(store) = &daemon.control_store {
                let updated_org = store
                    .create_app_atomic(&org.account_id, &rec)
                    .await
                    .map_err(|e| {
                        let msg = e.to_string();
                        msg
                    })?;
                daemon.accounts.upsert_account(updated_org);
                daemon
                    .registry
                    .try_upsert_tenant(rec.clone())
                    .map_err(|e| e.to_string())?;
            } else {
                daemon
                    .accounts
                    .try_attach_new_tenant(&org.account_id, &tenant_id)?;
                if let Err(e) = daemon.registry.try_upsert_tenant(rec.clone()) {
                    let _ = daemon.accounts.detach_tenant(&org.account_id, &tenant_id);
                    return Err(e.to_string());
                }
            }
            Ok(serde_json::json!({
                "app_id": tenant_id,
                "url": format!("https://{domain}"),
                "domains": rec.domains,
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
            ensure_owns_app(daemon, &ctx.org.account_id, app_id)?;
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
            ensure_owns_app(daemon, &ctx.org.account_id, app_id)?;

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
            let mut rec = ensure_owns_app(daemon, &ctx.org.account_id, app_id)?;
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
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"].as_str().ok_or("missing 'app_id'")?;
            let mut rec = ensure_owns_app(daemon, &ctx.org.account_id, app_id)?;
            let mount = S3MountConfig {
                mount_path: args["mount_path"]
                    .as_str()
                    .unwrap_or("/data")
                    .to_string(),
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
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            let app_id = args["app_id"].as_str().ok_or("missing 'app_id'")?;
            let rec = ensure_owns_app(daemon, &ctx.org.account_id, app_id)?;
            let hostname = args["hostname"].as_str().ok_or("missing 'hostname'")?;
            let method = match args["validation_method"].as_str().unwrap_or("delegated_dcv") {
                "http" => DcvValidationMethod::Http,
                "txt" => DcvValidationMethod::Txt,
                _ => DcvValidationMethod::DelegatedDcv,
            };
            // SOLID-001: Global DynamoDB lock + reserved-domain check + PendingValidation ONLY
            // (never routes traffic in `domain_index` until Cloudflare DCV & SSL are `"active"`!).
            let ch = daemon
                .register_pending_custom_domain(rec, &ctx.org.account_id, hostname, method)
                .await
                .map_err(|(_, msg)| msg)?;
            Ok(serde_json::to_value(ch).unwrap())
        }

        "solid_hosted_manage_users" => {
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
                        return Err(format!("forbidden: {:?} cannot invite role {:?}", ctx.user.role, role));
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
            let rec = ensure_owns_app(daemon, &ctx.org.account_id, app_id)?;
            let rt = daemon.get_or_init_tenant_runtime(&rec);
            let db_usage = rt.db.usage().await;
            Ok(serde_json::json!({
                "app_id": app_id,
                "metrics": rt.debug_hub.metrics(),
                "recent_events": rt.debug_hub.recent_events(0, 50),
                "db_usage": {
                    "rcu_consumed": db_usage.rcu_consumed,
                    "wcu_consumed": db_usage.wcu_consumed,
                    "storage_bytes": db_usage.storage_bytes,
                    "storage_mb": format!("{:.4}", db_usage.storage_mb()),
                    "included_mb": DEFAULT_INCLUDED_DB_STORAGE_MB,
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

        "solid_hosted_delete_stack" => {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Err("forbidden: Developer, Manager, or Owner role required".into());
            }
            // SOLID-013: Stack deletion ALWAYS requires fresh human WebAuthn Passkey step-up approval,
            // matching single-app deletion security!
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
            if !ctx.user.role.can_manage_billing() {
                return Err("forbidden: Owner or Manager role required for billing checkout".into());
            }
            let req = CheckoutRequest {
                kind: args["kind"].as_str().unwrap_or("credits").to_string(),
                app_count: args["app_count"].as_u64().unwrap_or(1) as u32,
                interval: args["interval"].as_str().unwrap_or("year").to_string(),
                amount_usd: args["amount_usd"].as_u64().unwrap_or(10),
            };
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

fn ensure_owns_app(daemon: &SolidDaemon, org_id: &str, app_id: &str) -> Result<TenantRecord, String> {
    let rec = daemon
        .registry
        .get_tenant(app_id)
        .ok_or_else(|| format!("app '{app_id}' not found"))?;
    if rec.owner_account_id.as_deref() != Some(org_id) {
        return Err(format!("forbidden: app '{app_id}' is not owned by your organisation"));
    }
    Ok(rec)
}

pub fn validate_env_key(raw: &str) -> Result<String, String> {
    let k = raw.trim();
    if k.is_empty()
        || k.len() > 128
        || !k
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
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
            "description": "Inspect organisation billing mode (Base Package vs Pay-As-You-Go), paid app slots, prepaid credits, your user role, and org env var keys.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "solid_hosted_list_apps",
            "description": "List all .solid apps owned by your organisation with domains, active release SHA-256, env keys, and solid-storage S3 mounts.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "solid_hosted_create_app",
            "description": "Provision a new paid .solid app on grexie.dev (pass name or omit/use 'auto' for a random three-word hostname like fast-wired-panda.grexie.dev). Requires paid Base App slot or prepaid PAYG credit balance.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Optional subdomain slug or 'auto' for a random 3-word grexie.dev hostname" },
                    "allow_egress_tunnel": { "type": "boolean", "description": "Enable strictly metered zero-trust external egress" }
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
                    "ttl_seconds": { "type": "integer", "minimum": 60, "maximum": 900, "default": 300, "description": "Ticket lifetime in seconds (60..=900, default 300)" }
                }
            }
        },
        {
            "name": "solid_hosted_deploy_solid",
            "description": "Deploy a portable .solid artifact or multi-VFS .solid bundle to S3 and precompile ARM64 .csolid cache. Supports inline base64 (small artifacts), a public https:// URL via solid_url, or create_upload_url=true (recommended for artifacts >64 KB; also available via solid_hosted_create_deploy_upload).",
            "inputSchema": {
                "type": "object",
                "required": ["app_id"],
                "properties": {
                    "app_id": { "type": "string" },
                    "solid_base64": { "type": "string", "description": "Base64-encoded .solid artifact bytes (for small artifacts), an https:// URL, or 'create_upload_url' to mint a direct binary upload URL" },
                    "solid_url": { "type": "string", "description": "HTTPS URL returning raw .solid artifact bytes (SSRF-filtered, max 32 MiB)" },
                    "create_upload_url": { "type": "boolean", "description": "When true, returns a short-lived single-use direct binary upload URL instead of deploying inline" },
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
                    "value": { "type": "string", "description": "Omit to delete the variable" },
                    "secret": { "type": "boolean", "default": false, "description": "When true, stored write-only and never returned on reads" }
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
                    "value": { "type": "string", "description": "Omit to delete the variable" },
                    "secret": { "type": "boolean", "default": false, "description": "When true, stored write-only and never returned on reads" }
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
                    "endpoint_url": { "type": "string", "description": "Optional custom S3 endpoint (e.g. Cloudflare R2 URL)" },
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
            "description": "Attach a custom domain via Cloudflare for SaaS Custom Hostnames (HTTP, TXT, or Delegated DCV _acme-challenge CNAME).",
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
            "description": "Fetch live tenant-scoped remote solid-debug metrics and recent trace events for an app.",
            "inputSchema": {
                "type": "object",
                "required": ["app_id"],
                "properties": { "app_id": { "type": "string" } }
            }
        },
        {
            "name": "solid_hosted_create_checkout",
            "description": "Create a Stripe Checkout URL to purchase Base App slots ($10/yr per app) or prepaid overage / Pay-As-You-Go credit packs.",
            "inputSchema": {
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "enum": ["base_apps", "credits"] },
                    "app_count": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "interval": { "type": "string", "enum": ["year", "month"] },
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
            "description": "Atomically deploy or update a multi-service solid-stack.yml stack (networks, services, S3 volumes with ro flag, env vars, and random 3-word grexie.dev public hostnames for default-network services). Either provide services_artifacts inline/via URL for one-shot atomic deploy, or pass create_upload_urls=true to receive per-service direct binary upload URLs + tx_id and finalize atomically with solid_hosted_commit_stack_deploy. Any failure rolls back the entire stack cleanly.",
            "inputSchema": {
                "type": "object",
                "required": ["stack_yaml"],
                "properties": {
                    "stack_yaml": { "type": "string", "description": "Full solid-stack.yml / solid-stack.yaml contents" },
                    "name": { "type": "string", "description": "Optional stack name override" },
                    "resolved_envs": { "type": "object", "description": "Optional pre-expanded service env var maps (service_name -> { KEY: VAL })" },
                    "services_artifacts": { "type": "object", "description": "Map of service_name -> { solid_base64 | solid_url }" },
                    "create_upload_urls": { "type": "boolean", "description": "When true, returns tx_id and per-service single-use direct upload URLs for large binaries" },
                    "ttl_seconds": { "type": "integer", "minimum": 60, "maximum": 900, "default": 300 }
                }
            }
        },
        {
            "name": "solid_hosted_commit_stack_deploy",
            "description": "Atomically commit a staged solid-stack deploy transaction (tx_id) after all service binaries have been uploaded. Rolls back completely if any service is missing or fails validation.",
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
            "description": "Request deletion of a standalone .solid app (freeing its Base Package app slot and removing its domains & release). ALWAYS requires human WebAuthn Passkey confirmation: pass `app_id` to create a 15-minute Passkey approval URL (`approval_url`) for the user to confirm in the console, or pass `approval_id` to check whether the user has approved or cancelled deletion.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_id": { "type": "string", "description": "App ID to request Passkey-approved deletion for (e.g. 'app_...')" },
                    "approval_id": { "type": "string", "description": "Optional existing approval_id ('del_...') to poll approval/deletion status" }
                }
            }
        },
        {
            "name": "solid_hosted_delete_stack",
            "description": "Atomically remove a deployed stack and all of its services.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "stack_id": { "type": "string" },
                    "name": { "type": "string" }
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
    // Strict CRLF / HTTP request-line injection check!
    if authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || path_and_query.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("URL authority or path contains disallowed characters".into());
    }

    let pinned_ip = *addrs
        .first()
        .ok_or("URL resolved to zero allowed IP addresses")?;

    // SOLID-012: Route external `.solid` artifact downloads through zero-IAM `solid-egress`
    // (`BASTION_EGRESS_URL`) whenever configured so `solid-daemon` never opens raw external TCP/TLS!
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
    let body = if header_str.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        crate::decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    if body.len() > MAX_SOLID_BYTES {
        return Err("solid artifact exceeds 32 MiB limit".into());
    }
    Ok(body)
}
