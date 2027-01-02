//! Commercial Control Plane & Console API routes for `solid-hosted`:
//! - Passkey-only WebAuthn auth (`/api/auth/*`) — zero email, zero password, automatic 40-day Starter trial
//! - Multi-user Organisation RBAC, secure Passkey invite links, Passkey reset & enable/disable (`/api/org/*`)
//! - Organisation fallback policy (`PUT /api/org/fallback`: `hard_stop` vs `payg_credits`)
//! - Prepaid Starter / Pro / Scale package slot inventory, upgrades, downgrades, and per-app assignment
//!   (`/api/billing/packages`, `/api/billing/checkout`, `/api/billing/slots/:id/{upgrade,downgrade}`, `/api/apps/:id/package`)
//! - Organisation & App public/secret environment variables (`/api/org/env`, `/api/apps/:id/env`)
//! - Bring-Your-Own S3 `solid-storage` writable VFS mounts (`/api/apps/:id/storage`)
//! - Cloudflare for SaaS custom domains (`/api/apps/:id/domains`)
//! - Stripe Checkout & HMAC-SHA256 Webhook (`/api/billing/*`)
//! - Streamable HTTP JSON-RPC 2.0 MCP Server (`/mcp`, including unauthenticated `solid_hosted_start_signup` fallback)
//! - 3-month (90-day) inactivity termination & removal on all MCP/API tokens and OAuth clients

use crate::mcp::{
    discovery_json, handle_mcp_jsonrpc, parse_role, try_handle_unauthenticated_mcp_jsonrpc,
    validate_env_key,
};
use crate::passkey::{
    extract_cookie, LoginVerifyReq, PasskeyAuth, RegisterOptionsReq, RegisterVerifyReq,
};
use crate::stripe::{CheckoutRequest, StripeWebhookAction};
use crate::{json_resp, AppAvailability, SolidDaemon};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use solid_hosted_common::{
    generate_unique_public_hostname, now_epoch_s, public_app_base_domain, render_env_views,
    AccountRecord, AppsWithoutPackagePolicy, AuthContext, DcvValidationMethod, EnvVarEntry,
    McpAuthOutcome, McpTokenRecord, OrgUser, PackageSlotRecord, PackageTier, PasskeyInvite,
    PricingCatalog, S3MountConfig, SlotStatus, SubscriptionTier, TenantRecord,
    DEFAULT_INCLUDED_DB_STORAGE_MB, INACTIVE_CONNECTION_TTL_DAYS, SECONDS_PER_DAY,
};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

fn is_binary_deploy_route(path: &str) -> bool {
    path.starts_with("/api/apps/")
        && (path.ends_with("/deploy") || path.ends_with("/health-sidecar"))
}

fn is_csrf_exempt_route(path: &str) -> bool {
    path == "/api/billing/webhook"
        || path == "/mcp"
        || path == "/api/auth/invite-info"
        || path == "/api/auth/register/options"
        || path == "/api/auth/register/verify"
        || path == "/api/auth/login/options"
        || path == "/api/auth/login/verify"
        || (path.starts_with("/api/apps/") && path.contains("/deploy-upload/"))
        || (path.starts_with("/api/apps/") && path.contains("/health-sidecar/upload/"))
        || (path.starts_with("/api/stacks/tx/") && path.contains("/upload/"))
}

fn origin_matches_public_url(origin: &str) -> bool {
    let expected = crate::oauth::public_base_url().to_ascii_lowercase();
    let got = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    !got.is_empty() && got == expected
}

/// Enforces `SOLID-006` browser CSRF controls whenever a state-changing request relies on the
/// `solid_session` cookie (instead of an `Authorization: Bearer ...` API/MCP token).
pub(crate) fn enforce_cookie_mutation_csrf_if_cookie(
    headers: &hyper::HeaderMap,
    is_binary_deploy: bool,
) -> Result<(), hyper::Response<Full<Bytes>>> {
    let has_bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim_start().starts_with("Bearer "))
        .unwrap_or(false);
    if has_bearer {
        return Ok(());
    }
    let has_session_cookie = headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| extract_cookie(c, "solid_session"))
        .map(|t| !t.is_empty())
        .unwrap_or(false);
    if !has_session_cookie {
        return Ok(());
    }

    let origin_ok = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(origin_matches_public_url)
        .unwrap_or(false);
    if !origin_ok {
        return Err(json_resp(
            403,
            r#"{"error":"CSRF check failed: exact Origin mismatch"}"#,
        ));
    }

    let sfs_ok = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("same-origin"))
        .unwrap_or(false);
    if !sfs_ok {
        return Err(json_resp(
            403,
            r#"{"error":"CSRF check failed: Sec-Fetch-Site must be same-origin"}"#,
        ));
    }

    if is_binary_deploy {
        let custom_csrf = headers
            .get("x-solid-csrf")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        if !custom_csrf {
            return Err(json_resp(
                403,
                r#"{"error":"CSRF check failed: X-Solid-CSRF: 1 header required for binary deploy"}"#,
            ));
        }
    } else {
        let is_json = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|ct| {
                ct.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            })
            .unwrap_or(false);
        if !is_json {
            return Err(json_resp(
                415,
                r#"{"error":"Content-Type must be application/json"}"#,
            ));
        }
    }
    Ok(())
}

async fn resolve_stripe_account_id(
    daemon: &SolidDaemon,
    account_id: Option<&str>,
    customer_id: Option<&str>,
) -> Option<String> {
    if let Some(aid) = account_id.filter(|s| !s.is_empty()) {
        return Some(aid.to_string());
    }
    if let Some(cid) = customer_id.filter(|s| !s.is_empty()) {
        if let Some(acc) = daemon.accounts.find_account_by_stripe_customer(cid) {
            return Some(acc.account_id);
        }
        if let Some(store) = &daemon.control_store {
            let _ = store.hydrate_account_store(&daemon.accounts).await;
            if let Some(acc) = daemon.accounts.find_account_by_stripe_customer(cid) {
                return Some(acc.account_id);
            }
        }
    }
    None
}

async fn hydrate_invite_if_needed(daemon: &SolidDaemon, token: &str) {
    if daemon.accounts.get_invite(token).is_some() {
        return;
    }
    if let Some(store) = &daemon.control_store {
        if let Ok(Some(inv)) = store
            .load_json_item::<PasskeyInvite>(&format!("INVITE#{token}"), "INVITE")
            .await
        {
            let org_id = inv.org_id.clone();
            let user_id = inv.user_id.clone();
            daemon.accounts.upsert_invite(inv);
            if let Ok(Some(acc)) = store.load_account(&org_id).await {
                daemon.accounts.upsert_account(acc);
            }
            if let Ok(Some(u)) = store
                .load_json_item::<OrgUser>(&format!("USER#{user_id}"), "USER")
                .await
            {
                daemon.accounts.upsert_user(u);
            }
        }
    }
}

/// Attempts to handle platform API / auth / billing / MCP routes (defaulting client IP to localhost).
pub async fn maybe_handle_platform_route(
    daemon: &SolidDaemon,
    method: &hyper::Method,
    path: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
) -> Option<hyper::Response<Full<Bytes>>> {
    maybe_handle_platform_route_with_ip(
        daemon,
        method,
        path,
        headers,
        body,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    )
    .await
}

/// Attempts to handle platform API / auth / billing / MCP routes with the caller's IP address.
pub async fn maybe_handle_platform_route_with_ip(
    daemon: &SolidDaemon,
    method: &hyper::Method,
    path: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
    client_ip: IpAddr,
) -> Option<hyper::Response<Full<Bytes>>> {
    Box::pin(maybe_handle_platform_route_with_ip_inner(
        daemon, method, path, headers, body, client_ip,
    ))
    .await
}

async fn maybe_handle_platform_route_with_ip_inner(
    daemon: &SolidDaemon,
    method: &hyper::Method,
    path: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
    client_ip: IpAddr,
) -> Option<hyper::Response<Full<Bytes>>> {
    if matches!(
        method,
        &hyper::Method::POST
            | &hyper::Method::PUT
            | &hyper::Method::PATCH
            | &hyper::Method::DELETE
    ) && !is_csrf_exempt_route(path)
    {
        if let Err(resp) =
            enforce_cookie_mutation_csrf_if_cookie(headers, is_binary_deploy_route(path))
        {
            return Some(resp);
        }
    }

    // 1. MCP Server (`OPTIONS /mcp` preflight, `GET /mcp` discovery + `POST /mcp` JSON-RPC 2.0
    //    with RFC 9728 OAuth challenge AND unauthenticated `solid_hosted_start_signup` fallback)
    if path == "/mcp" {
        if method == hyper::Method::OPTIONS {
            return Some(
                hyper::Response::builder()
                    .status(204)
                    .header("allow", "GET, POST, OPTIONS")
                    .header("access-control-allow-methods", "GET, POST, OPTIONS")
                    .header(
                        "access-control-allow-headers",
                        "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
                    )
                    .header("access-control-max-age", "600")
                    .header("cache-control", "no-store")
                    .header("content-security-policy", crate::API_DEFAULT_CSP)
                    .header("x-content-type-options", "nosniff")
                    .header("x-frame-options", "DENY")
                    .header("referrer-policy", "no-referrer")
                    .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
                    .header("strict-transport-security", crate::DEFAULT_HSTS)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            );
        }
        if method == hyper::Method::GET {
            let wants_sse = headers
                .get("accept")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.contains("text/event-stream"))
                .unwrap_or(false);
            if wants_sse {
                match resolve_caller_detailed(daemon, headers).await {
                    CallerResolution::Authenticated(ctx) => {
                        if is_webhook_only_token(&ctx) {
                            return Some(json_resp(
                                403,
                                r#"{"error":"forbidden: ephemeral webhook token can only configure or clear health webhooks"}"#,
                            ));
                        }
                    }
                    CallerResolution::InactiveTerminated => {
                        return Some(crate::oauth::unauthorized_inactive_mcp_response());
                    }
                    CallerResolution::Unauthenticated => {
                        return Some(crate::oauth::unauthorized_mcp_response());
                    }
                }
            }
            return Some(json_resp(200, &discovery_json().to_string()));
        }
        if method == hyper::Method::POST {
            match resolve_caller_detailed(daemon, headers).await {
                CallerResolution::Authenticated(ctx) => {
                    if is_webhook_only_token(&ctx) {
                        return Some(json_resp(
                            403,
                            r#"{"error":"forbidden: ephemeral webhook token can only configure or clear health webhooks"}"#,
                        ));
                    }
                    let (status, val) = handle_mcp_jsonrpc(daemon, &ctx, &body).await;
                    return Some(json_resp(status, &val.to_string()));
                }
                CallerResolution::InactiveTerminated => {
                    return Some(crate::oauth::unauthorized_inactive_mcp_response());
                }
                CallerResolution::Unauthenticated => {
                    // If the caller sent an invalid/expired Bearer token or session cookie, fail closed with 401!
                    let presented_auth = headers.get("authorization").is_some();
                    if !presented_auth {
                        if let Some((status, val, maybe_sid)) =
                            try_handle_unauthenticated_mcp_jsonrpc(daemon, headers, &body, client_ip)
                                .await
                        {
                            let mut builder = hyper::Response::builder()
                                .status(status)
                                .header("content-type", "application/json; charset=utf-8")
                                .header("cache-control", "no-store")
                                .header("content-security-policy", crate::API_DEFAULT_CSP)
                                .header("x-content-type-options", "nosniff")
                                .header("x-frame-options", "DENY")
                                .header("referrer-policy", "no-referrer")
                                .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
                                .header("strict-transport-security", crate::DEFAULT_HSTS);
                            if let Some(sid) = maybe_sid {
                                builder = builder.header("mcp-session-id", sid);
                            }
                            return Some(
                                builder
                                    .body(Full::new(Bytes::from(val.to_string())))
                                    .unwrap(),
                            );
                        }
                    }
                    return Some(crate::oauth::unauthorized_mcp_response());
                }
            }
        }
    }

    // 2. Public Pricing Catalog, Packages Overview, Slot Upgrades/Downgrades, Checkout & Stripe Webhook
    if path == "/api/billing/pricing" && method == hyper::Method::GET {
        let cat = PricingCatalog::current_with_trial(
            daemon.stripe.is_configured(),
            &daemon.config.trial_config,
        );
        return Some(json_resp(200, &serde_json::to_string(&cat).unwrap()));
    }

    if path == "/api/billing/packages" && method == hyper::Method::GET {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        let now_s = now_epoch_s();
        let org = daemon.fresh_org_with_live_balance(&ctx.org).await;
        return Some(json_resp(
            200,
            &packages_overview_json(daemon, &org, now_s).to_string(),
        ));
    }

    if path == "/api/billing/webhook" && method == hyper::Method::POST {
        let sig = headers
            .get("stripe-signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let now_s = now_epoch_s();
        let ttl_s = now_s.saturating_add(90 * 24 * 3600);
        return Some(match daemon.stripe.verify_webhook_action(sig, &body) {
            Ok(Some(StripeWebhookAction::Packages(pkg))) => {
                let Some(aid) = resolve_stripe_account_id(
                    daemon,
                    Some(&pkg.account_id),
                    pkg.stripe_customer_id.as_deref(),
                )
                .await
                else {
                    return Some(json_resp(
                        500,
                        r#"{"error":"target account not found; retry later"}"#,
                    ));
                };
                let grace_days = daemon.config.trial_config.grace_days;
                let mut new_slots = Vec::new();
                for (tier, qty) in &pkg.items {
                    for _ in 0..*qty {
                        let slot_id = format!("slot_{}", PasskeyAuth::random_hex(8));
                        new_slots.push(PackageSlotRecord::new_paid(
                            &aid,
                            slot_id,
                            *tier,
                            pkg.interval,
                            pkg.stripe_subscription_id.clone(),
                            None,
                            pkg.started_at_epoch_s,
                            pkg.paid_through_epoch_s,
                            grace_days,
                        ));
                    }
                }
                if let Some(store) = &daemon.control_store {
                    match store
                        .apply_stripe_packages_atomic(
                            &pkg.event_id,
                            &aid,
                            &new_slots,
                            pkg.stripe_customer_id.as_deref(),
                            pkg.assign_tenant_id.as_deref(),
                            now_s,
                            ttl_s,
                        )
                        .await
                    {
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Applied(updated)) => {
                            if let Some(tid) = pkg.assign_tenant_id.as_deref() {
                                if let Some(slot) = updated.slot_for_tenant(tid) {
                                    if let Some(mut t) = daemon.registry.get_tenant(tid) {
                                        t.subscription_active = true;
                                        t.assigned_slot_id = Some(slot.slot_id.clone());
                                        t.assigned_package_tier = Some(slot.tier);
                                        daemon.registry.upsert_tenant(t.clone());
                                        daemon.refresh_tenant_runtime_quotas(&t);
                                    }
                                }
                            }
                            daemon.accounts.upsert_account(updated);
                            return Some(json_resp(200, r#"{"received":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Duplicate) => {
                            return Some(json_resp(200, r#"{"received":true,"duplicate":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::AccountNotFound) => {
                            return Some(json_resp(
                                500,
                                r#"{"error":"target account not found; retry later"}"#,
                            ));
                        }
                        Err(e) => {
                            tracing::error!("atomic stripe packages transaction failed: {e:#}");
                            return Some(json_resp(
                                500,
                                r#"{"error":"temporary billing persistence error"}"#,
                            ));
                        }
                    }
                }
                if let Some((updated, assigned_tid)) = daemon.accounts.apply_stripe_package_slots(
                    &pkg.event_id,
                    &aid,
                    new_slots,
                    pkg.stripe_customer_id,
                    pkg.assign_tenant_id.as_deref(),
                    now_s,
                ) {
                    if let Some(tid) = assigned_tid {
                        if let Some(slot) = updated.slot_for_tenant(&tid) {
                            if let Some(mut t) = daemon.registry.get_tenant(&tid) {
                                t.subscription_active = true;
                                t.assigned_slot_id = Some(slot.slot_id.clone());
                                t.assigned_package_tier = Some(slot.tier);
                                daemon.registry.upsert_tenant(t.clone());
                                daemon.refresh_tenant_runtime_quotas(&t);
                            }
                        }
                    }
                }
                json_resp(200, r#"{"received":true}"#)
            }
            Ok(Some(StripeWebhookAction::SubscriptionUpdated {
                event_id,
                account_id,
                stripe_customer_id,
                subscription_id,
                status,
                current_period_end,
                cancel_at_period_end,
            })) => {
                let Some(aid) = resolve_stripe_account_id(
                    daemon,
                    account_id.as_deref(),
                    stripe_customer_id.as_deref(),
                )
                .await
                else {
                    return Some(json_resp(200, r#"{"received":true,"ignored":true}"#));
                };
                let grace_days = daemon.config.trial_config.grace_days;
                if let Some(store) = &daemon.control_store {
                    match store
                        .update_stripe_subscription_atomic(
                            &event_id,
                            &aid,
                            &subscription_id,
                            &status,
                            current_period_end,
                            cancel_at_period_end,
                            grace_days,
                            ttl_s,
                        )
                        .await
                    {
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Applied(updated)) => {
                            daemon.accounts.upsert_account(updated.clone());
                            // Synchronize any tenants whose assigned slot tier rolled over on renewal (scheduled downgrade).
                            for slot in &updated.package_slots {
                                if let Some(tid) = slot.assigned_tenant_id.as_deref() {
                                    if let Some(mut t) = daemon.registry.get_tenant(tid) {
                                        if t.assigned_package_tier != Some(slot.tier) {
                                            t.assigned_package_tier = Some(slot.tier);
                                            let _ = store.save_tenant(&t).await;
                                            daemon.registry.upsert_tenant(t.clone());
                                        }
                                        daemon.refresh_tenant_runtime_quotas(&t);
                                    }
                                }
                            }
                            return Some(json_resp(200, r#"{"received":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Duplicate) => {
                            return Some(json_resp(200, r#"{"received":true,"duplicate":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::AccountNotFound) => {
                            return Some(json_resp(200, r#"{"received":true,"ignored":true}"#));
                        }
                        Err(e) => {
                            tracing::error!("atomic stripe subscription update failed: {e:#}");
                            return Some(json_resp(
                                500,
                                r#"{"error":"temporary billing persistence error"}"#,
                            ));
                        }
                    }
                }
                if let Some(mut org) = daemon.accounts.get_account(&aid) {
                    for slot in &mut org.package_slots {
                        if slot.stripe_subscription_id.as_deref() != Some(subscription_id.as_str())
                        {
                            continue;
                        }
                        slot.cancel_at_period_end = cancel_at_period_end;
                        if let Some(cpe) = current_period_end {
                            let rolled = cpe > slot.paid_through_epoch_s && slot.paid_through_epoch_s > 0;
                            slot.paid_through_epoch_s = cpe;
                            slot.grace_until_epoch_s =
                                cpe.saturating_add(grace_days.saturating_mul(SECONDS_PER_DAY));
                            if rolled {
                                if let Some(next_tier) = slot.scheduled_downgrade_tier.take() {
                                    slot.tier = next_tier;
                                }
                            }
                        }
                        slot.status = match status.as_str() {
                            "active" | "trialing" => SlotStatus::Active,
                            "past_due" | "unpaid" => SlotStatus::Grace,
                            "canceled" | "incomplete_expired" => SlotStatus::Cancelled,
                            _ => slot.status,
                        };
                    }
                    org.sync_paid_app_slots_counter(now_s);
                    daemon.accounts.upsert_account(org.clone());
                    for slot in &org.package_slots {
                        if let Some(tid) = slot.assigned_tenant_id.as_deref() {
                            if let Some(mut t) = daemon.registry.get_tenant(tid) {
                                if t.assigned_package_tier != Some(slot.tier) {
                                    t.assigned_package_tier = Some(slot.tier);
                                    daemon.registry.upsert_tenant(t.clone());
                                }
                                daemon.refresh_tenant_runtime_quotas(&t);
                            }
                        }
                    }
                }
                json_resp(200, r#"{"received":true}"#)
            }
            Ok(Some(StripeWebhookAction::Credit(credit))) => {
                if let Some(store) = &daemon.control_store {
                    match store
                        .apply_stripe_credit_atomic(
                            &credit.event_id,
                            &credit.account_id,
                            credit.add_app_slots,
                            credit.add_microcents,
                            credit.stripe_customer_id.as_deref(),
                            ttl_s,
                        )
                        .await
                    {
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Applied(updated)) => {
                            let covered = if updated.allows_payg_fallback()
                                && updated.prepaid_microcents
                                    >= solid_hosted_common::MICROCENTS_PER_USD
                            {
                                updated.owned_tenants.len()
                            } else {
                                (updated.paid_app_slots as usize).min(updated.owned_tenants.len())
                            };
                            daemon.registry.set_tenants_subscription_active(
                                &updated.owned_tenants[..covered],
                                true,
                            );
                            daemon.accounts.upsert_account(updated);
                            return Some(json_resp(200, r#"{"received":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Duplicate) => {
                            return Some(json_resp(200, r#"{"received":true,"duplicate":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::AccountNotFound) => {
                            tracing::warn!(
                                event_id = %credit.event_id,
                                account_id = %credit.account_id,
                                "stripe webhook target account not found in DynamoDB (leaving event unclaimed for safe retry)"
                            );
                            return Some(json_resp(
                                500,
                                r#"{"error":"target account not found; retry later"}"#,
                            ));
                        }
                        Err(e) => {
                            tracing::error!(
                                event_id = %credit.event_id,
                                account_id = %credit.account_id,
                                "atomic stripe credit transaction failed: {e:#}"
                            );
                            return Some(json_resp(
                                500,
                                r#"{"error":"temporary billing persistence error"}"#,
                            ));
                        }
                    }
                }
                if let Some(updated) = daemon.accounts.apply_stripe_credit(
                    &credit.event_id,
                    &credit.account_id,
                    credit.add_app_slots,
                    credit.add_microcents,
                    credit.stripe_customer_id,
                ) {
                    let covered = if updated.allows_payg_fallback()
                        && updated.prepaid_microcents >= solid_hosted_common::MICROCENTS_PER_USD
                    {
                        updated.owned_tenants.len()
                    } else {
                        (updated.paid_app_slots as usize).min(updated.owned_tenants.len())
                    };
                    daemon
                        .registry
                        .set_tenants_subscription_active(&updated.owned_tenants[..covered], true);
                }
                json_resp(200, r#"{"received":true}"#)
            }
            Ok(Some(StripeWebhookAction::RevokeSubscription {
                event_id,
                account_id,
                stripe_customer_id,
                stripe_subscription_id,
                slots_to_remove,
                mark_grace,
            })) => {
                let Some(aid) = resolve_stripe_account_id(
                    daemon,
                    account_id.as_deref(),
                    stripe_customer_id.as_deref(),
                )
                .await
                else {
                    return Some(json_resp(200, r#"{"received":true,"ignored":true}"#));
                };
                if let Some(store) = &daemon.control_store {
                    match store
                        .revoke_stripe_slots_with_sub_atomic(
                            &event_id,
                            &aid,
                            slots_to_remove,
                            stripe_subscription_id.as_deref(),
                            mark_grace,
                            ttl_s,
                        )
                        .await
                    {
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Applied(updated)) => {
                            let suspend_start = (updated.paid_app_slots as usize)
                                .min(updated.owned_tenants.len());
                            for tid in &updated.owned_tenants[suspend_start..] {
                                daemon.ws_hub.close_tenant(tid, 4002, "app temporarily unavailable");
                            }
                            daemon.registry.set_tenants_subscription_active(
                                &updated.owned_tenants[suspend_start..],
                                false,
                            );
                            daemon.accounts.upsert_account(updated);
                            return Some(json_resp(200, r#"{"received":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Duplicate) => {
                            return Some(json_resp(200, r#"{"received":true,"duplicate":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::AccountNotFound) => {
                            return Some(json_resp(200, r#"{"received":true,"ignored":true}"#));
                        }
                        Err(e) => {
                            tracing::error!("atomic stripe revocation failed: {e:#}");
                            return Some(json_resp(
                                500,
                                r#"{"error":"temporary billing persistence error"}"#,
                            ));
                        }
                    }
                }
                if let Some(updated) = daemon.accounts.revoke_stripe_slots_with_sub(
                    &event_id,
                    &aid,
                    slots_to_remove,
                    stripe_subscription_id.as_deref(),
                    mark_grace,
                ) {
                    let suspend_start =
                        (updated.paid_app_slots as usize).min(updated.owned_tenants.len());
                    for tid in &updated.owned_tenants[suspend_start..] {
                        daemon.ws_hub.close_tenant(tid, 4002, "app temporarily unavailable");
                    }
                    daemon.registry.set_tenants_subscription_active(
                        &updated.owned_tenants[suspend_start..],
                        false,
                    );
                }
                json_resp(200, r#"{"received":true}"#)
            }
            Ok(Some(StripeWebhookAction::Refund {
                event_id,
                account_id,
                stripe_customer_id,
                refund_microcents,
            })) => {
                let Some(aid) = resolve_stripe_account_id(
                    daemon,
                    account_id.as_deref(),
                    stripe_customer_id.as_deref(),
                )
                .await
                else {
                    return Some(json_resp(200, r#"{"received":true,"ignored":true}"#));
                };
                if let Some(store) = &daemon.control_store {
                    match store
                        .apply_stripe_refund_atomic(&event_id, &aid, refund_microcents, ttl_s)
                        .await
                    {
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Applied(updated)) => {
                            daemon.accounts.upsert_account(updated.clone());
                            // Synchronize any tenants whose assigned slot tier rolled over on renewal (scheduled downgrade).
                            for slot in &updated.package_slots {
                                if let Some(tid) = slot.assigned_tenant_id.as_deref() {
                                    if let Some(mut t) = daemon.registry.get_tenant(tid) {
                                        if t.assigned_package_tier != Some(slot.tier) {
                                            t.assigned_package_tier = Some(slot.tier);
                                            let _ = store.save_tenant(&t).await;
                                            daemon.registry.upsert_tenant(t.clone());
                                        }
                                        daemon.refresh_tenant_runtime_quotas(&t);
                                    }
                                }
                            }
                            return Some(json_resp(200, r#"{"received":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Duplicate) => {
                            return Some(json_resp(200, r#"{"received":true,"duplicate":true}"#));
                        }
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::AccountNotFound) => {
                            return Some(json_resp(200, r#"{"received":true,"ignored":true}"#));
                        }
                        Err(e) => {
                            tracing::error!("atomic stripe refund failed: {e:#}");
                            return Some(json_resp(
                                500,
                                r#"{"error":"temporary billing persistence error"}"#,
                            ));
                        }
                    }
                }
                let _ = daemon
                    .accounts
                    .apply_stripe_refund(&event_id, &aid, refund_microcents);
                json_resp(200, r#"{"received":true}"#)
            }
            Ok(None) => json_resp(200, r#"{"received":true,"ignored":true}"#),
            Err(e) => json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string()),
        });
    }

    if path == "/api/billing/checkout" && method == hyper::Method::POST {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        if ctx.trial_scoped {
            return Some(json_resp(
                403,
                r#"{"error":"Trial-scoped agent credentials cannot initiate billing or checkout."}"#,
            ));
        }
        if !ctx.user.role.can_manage_billing() {
            return Some(json_resp(
                403,
                r#"{"error":"Owner or Manager role required"}"#,
            ));
        }
        let Ok(req) = serde_json::from_slice::<CheckoutRequest>(&body) else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid checkout request JSON"}"#,
            ));
        };
        // Validate checkout payload FIRST (rejecting `base_apps` and invalid monthly/annual counts
        // with HTTP 400 even when Stripe secret keys are not configured!).
        if let Err(msg) = crate::stripe::validate_checkout_request(&req) {
            return Some(json_resp(
                400,
                &serde_json::json!({ "error": msg }).to_string(),
            ));
        }
        if let Some(ref tid) = req.assign_tenant_id {
            if !ctx.org.owned_tenants.iter().any(|t| t == tid) {
                return Some(json_resp(
                    403,
                    r#"{"error":"forbidden: assign_tenant_id does not belong to your organisation"}"#,
                ));
            }
        }
        return Some(
            match daemon
                .stripe
                .create_checkout_session(&ctx.org.account_id, &req)
                .await
            {
                Ok(res) => json_resp(200, &serde_json::to_string(&res).unwrap()),
                Err(e) => {
                    let status = if daemon.stripe.is_configured() { 502 } else { 503 };
                    json_resp(
                        status,
                        &serde_json::json!({
                            "stripe_configured": daemon.stripe.is_configured(),
                            "error": e.to_string()
                        })
                        .to_string(),
                    )
                }
            },
        );
    }

    if let Some(rest) = path.strip_prefix("/api/billing/slots/") {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        if ctx.trial_scoped {
            return Some(json_resp(
                403,
                r#"{"error":"Trial-scoped agent credentials cannot modify billing subscriptions."}"#,
            ));
        }
        if !ctx.user.role.can_manage_billing() {
            return Some(json_resp(
                403,
                r#"{"error":"Owner or Manager role required"}"#,
            ));
        }
        if let Some(slot_id) = rest.strip_suffix("/upgrade") {
            if method == hyper::Method::POST {
                #[derive(serde::Deserialize)]
                struct UpgradeReq {
                    target_tier: PackageTier,
                    #[serde(default)]
                    preview_only: bool,
                }
                let Ok(req) = serde_json::from_slice::<UpgradeReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid upgrade request JSON"}"#));
                };
                let actor = Some((ctx.user.user_id.as_str(), ctx.user.username.as_str()));
                return Some(
                    match daemon
                        .upgrade_package_slot(
                            &ctx.org.account_id,
                            slot_id,
                            req.target_tier,
                            req.preview_only,
                            actor,
                            now_epoch_s(),
                        )
                        .await
                    {
                        Ok(val) => json_resp(200, &val.to_string()),
                        Err((code, msg)) => {
                            json_resp(code, &serde_json::json!({"error": msg}).to_string())
                        }
                    },
                );
            }
        }
        if let Some(slot_id) = rest.strip_suffix("/downgrade") {
            if method == hyper::Method::POST {
                #[derive(serde::Deserialize)]
                struct DowngradeReq {
                    #[serde(default)]
                    target_tier: Option<PackageTier>,
                    #[serde(default)]
                    cancel: bool,
                    #[serde(default)]
                    preview_only: bool,
                }
                let Ok(req) = serde_json::from_slice::<DowngradeReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid downgrade request JSON"}"#));
                };
                let actor = Some((ctx.user.user_id.as_str(), ctx.user.username.as_str()));
                return Some(
                    match daemon
                        .downgrade_package_slot(
                            &ctx.org.account_id,
                            slot_id,
                            req.target_tier,
                            req.cancel,
                            req.preview_only,
                            actor,
                            now_epoch_s(),
                        )
                        .await
                    {
                        Ok(val) => json_resp(200, &val.to_string()),
                        Err((code, msg)) => {
                            json_resp(code, &serde_json::json!({"error": msg}).to_string())
                        }
                    },
                );
            }
        }
    }

    // 3. Passkey-Only WebAuthn Auth Routes (`/api/auth/*`)
    if path == "/api/auth/invite-info" && method == hyper::Method::POST {
        #[derive(serde::Deserialize)]
        struct Req {
            token: String,
        }
        let Ok(r) = serde_json::from_slice::<Req>(&body) else {
            return Some(json_resp(400, r#"{"error":"invalid JSON"}"#));
        };
        let Some(inv) = daemon.accounts.get_invite(r.token.trim()) else {
            return Some(json_resp(404, r#"{"error":"invite link not found"}"#));
        };
        if inv.consumed {
            return Some(json_resp(410, r#"{"error":"invite link already used"}"#));
        }
        let org_name = daemon
            .accounts
            .get_account(&inv.org_id)
            .map(|o| o.handle)
            .unwrap_or_else(|| inv.org_id.clone());
        return Some(json_resp(
            200,
            &serde_json::json!({
                "org_name": org_name,
                "username": inv.username,
                "role": inv.role,
                "expires_at_epoch_s": inv.expires_at_epoch_s
            })
            .to_string(),
        ));
    }

    if path == "/api/auth/register/options" && method == hyper::Method::POST {
        let req: RegisterOptionsReq = serde_json::from_slice(&body).unwrap_or(RegisterOptionsReq {
            org_name: None,
            username: None,
            handle: None,
            invite_token: None,
        });
        if let Some(tok) = req
            .invite_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            hydrate_invite_if_needed(daemon, tok).await;
        }
        return Some(match daemon.passkey.begin_register(req, &daemon.accounts) {
            Ok(opts) => {
                if let (Some(store), Some(ch)) = (&daemon.control_store, opts["challenge"].as_str())
                {
                    let Some(stored) = daemon.passkey.take_stored_challenge(ch, true) else {
                        return Some(json_resp(
                            500,
                            r#"{"error":"failed to prepare WebAuthn challenge"}"#,
                        ));
                    };
                    if let Err(e) = store
                        .save_json_item_with_ttl(
                            &format!("AUTH_CHALLENGE#{ch}"),
                            "CHALLENGE",
                            &stored,
                            stored.expires_at_epoch_s.saturating_add(60),
                        )
                        .await
                    {
                        tracing::error!("failed to persist register challenge to DynamoDB: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary auth store error"}"#,
                        ));
                    }
                }
                json_resp(200, &opts.to_string())
            }
            Err(e) => json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string()),
        });
    }

    if path == "/api/auth/register/verify" && method == hyper::Method::POST {
        let Ok(req) = serde_json::from_slice::<RegisterVerifyReq>(&body) else {
            return Some(json_resp(400, r#"{"error":"invalid registration payload"}"#));
        };
        if let Some(store) = &daemon.control_store {
            match store
                .consume_json_item_atomic::<crate::passkey::StoredPasskeyChallenge>(
                    &format!("AUTH_CHALLENGE#{}", req.challenge),
                    "CHALLENGE",
                )
                .await
            {
                Ok(Some(stored)) => {
                    let now_s = now_epoch_s();
                    if stored.is_register && now_s <= stored.expires_at_epoch_s {
                        daemon.passkey.restore_stored_challenge(stored);
                    } else {
                        return Some(json_resp(
                            400,
                            r#"{"error":"invalid or expired WebAuthn challenge"}"#,
                        ));
                    }
                }
                Ok(None) => {
                    return Some(json_resp(
                        400,
                        r#"{"error":"invalid or expired WebAuthn challenge"}"#,
                    ));
                }
                Err(e) => {
                    tracing::error!("register challenge atomic consume failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporary auth store error"}"#,
                    ));
                }
            }
            if !req.id.is_empty() {
                let _ = store
                    .load_credential_into_store(&req.id, &daemon.accounts)
                    .await;
            }
        }
        let mut verified = match daemon
            .passkey
            .verify_register_without_commit(req, &daemon.accounts)
        {
            Ok(v) => v,
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("conflict:") || msg.contains("already registered") {
                    409
                } else {
                    400
                };
                return Some(json_resp(
                    code,
                    &serde_json::json!({"error": msg}).to_string(),
                ));
            }
        };

        // Automatic 40-day Starter trial creation (new org registrations ONLY; invites NEVER grant a 2nd trial).
        if verified.consumed_invite.is_none() {
            if let Err((code, msg)) = daemon
                .prepare_trial_grant_for_registration(&mut verified, client_ip, now_epoch_s())
                .await
            {
                return Some(json_resp(
                    code,
                    &serde_json::json!({"error": msg}).to_string(),
                ));
            }
        }

        if let Some(store) = &daemon.control_store {
            match store.create_credential(&verified.credential).await {
                Ok(true) => {}
                Ok(false) => {
                    return Some(json_resp(
                        409,
                        r#"{"error":"passkey credential_id is already registered"}"#,
                    ));
                }
                Err(e) => {
                    tracing::error!("create_credential failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporary auth store error"}"#,
                    ));
                }
            }
            if let Some(inv) = &verified.consumed_invite {
                match store.consume_invite_atomic(&inv.token, now_epoch_s()).await {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        let _ = store
                            .delete_credential(&verified.credential.credential_id)
                            .await;
                        return Some(json_resp(
                            409,
                            r#"{"error":"invite link has already been used or expired"}"#,
                        ));
                    }
                    Err(e) => {
                        let _ = store
                            .delete_credential(&verified.credential.credential_id)
                            .await;
                        tracing::error!("atomic invite consumption failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary auth store error"}"#,
                        ));
                    }
                }
            }
            if let Err(e) = async {
                if verified.consumed_invite.is_none()
                    && !store.create_account_unique(&verified.account).await?
                {
                    anyhow::bail!("account_id collision during registration");
                }
                store.save_user(&verified.user).await?;
                store.save_session(&verified.session_record).await?;
                Ok::<(), anyhow::Error>(())
            }
            .await
            {
                let _ = store
                    .delete_credential(&verified.credential.credential_id)
                    .await;
                tracing::error!("registration persistence failed; rolled back credential: {e:#}");
                return Some(json_resp(
                    503,
                    r#"{"error":"temporary auth store error"}"#,
                ));
            }
        }
        return Some(match daemon.passkey.commit_register(verified, &daemon.accounts) {
            Ok(ok) => set_session_cookie_resp(
                &ok.session_token,
                &serde_json::json!({
                    "org": safe_org_json(&ok.account),
                    "user": ok.user
                })
                .to_string(),
            ),
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.contains("conflict:") || msg.contains("already registered") {
                    409
                } else {
                    400
                };
                json_resp(code, &serde_json::json!({"error": msg}).to_string())
            }
        });
    }

    if path == "/api/auth/login/options" && method == hyper::Method::POST {
        let opts = daemon.passkey.begin_login();
        if let (Some(store), Some(ch)) = (&daemon.control_store, opts["challenge"].as_str()) {
            let Some(stored) = daemon.passkey.take_stored_challenge(ch, false) else {
                return Some(json_resp(
                    500,
                    r#"{"error":"failed to prepare WebAuthn challenge"}"#,
                ));
            };
            if let Err(e) = store
                .save_json_item_with_ttl(
                    &format!("AUTH_CHALLENGE#{ch}"),
                    "CHALLENGE",
                    &stored,
                    stored.expires_at_epoch_s.saturating_add(60),
                )
                .await
            {
                tracing::error!("failed to persist login challenge to DynamoDB: {e:#}");
                return Some(json_resp(
                    503,
                    r#"{"error":"temporary auth store error"}"#,
                ));
            }
        }
        return Some(json_resp(200, &opts.to_string()));
    }

    if path == "/api/auth/login/verify" && method == hyper::Method::POST {
        let Ok(req) = serde_json::from_slice::<LoginVerifyReq>(&body) else {
            return Some(json_resp(400, r#"{"error":"invalid login payload"}"#));
        };
        if let Some(store) = &daemon.control_store {
            match store
                .consume_json_item_atomic::<crate::passkey::StoredPasskeyChallenge>(
                    &format!("AUTH_CHALLENGE#{}", req.challenge),
                    "CHALLENGE",
                )
                .await
            {
                Ok(Some(stored)) => {
                    let now_s = now_epoch_s();
                    if !stored.is_register && now_s <= stored.expires_at_epoch_s {
                        daemon.passkey.restore_stored_challenge(stored);
                    } else {
                        return Some(json_resp(
                            401,
                            r#"{"error":"invalid or expired WebAuthn challenge"}"#,
                        ));
                    }
                }
                Ok(None) => {
                    return Some(json_resp(
                        401,
                        r#"{"error":"invalid or expired WebAuthn challenge"}"#,
                    ));
                }
                Err(e) => {
                    tracing::error!("login challenge atomic consume failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporary auth store error"}"#,
                    ));
                }
            }
            match store
                .load_credential_into_store(&req.id, &daemon.accounts)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    return Some(json_resp(
                        401,
                        r#"{"error":"unknown or revoked passkey credential"}"#,
                    ));
                }
                Err(e) => {
                    tracing::error!("login credential strongly-consistent lookup failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporary auth store error"}"#,
                    ));
                }
            }
        }
        let verified = match daemon
            .passkey
            .verify_login_without_commit(req, &daemon.accounts)
        {
            Ok(ok) => ok,
            Err(e) => {
                return Some(json_resp(
                    401,
                    &serde_json::json!({"error": e.to_string()}).to_string(),
                ));
            }
        };
        if let Some(store) = &daemon.control_store {
            match store.save_credential(&verified.credential).await {
                Ok(true) => {}
                Ok(false) => {
                    daemon
                        .accounts
                        .remove_credential(&verified.credential.credential_id);
                    return Some(json_resp(
                        401,
                        r#"{"error":"unknown or revoked passkey credential"}"#,
                    ));
                }
                Err(e) => {
                    tracing::error!("login save_credential failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporary auth store error"}"#,
                    ));
                }
            }
            if let Err(e) = store.save_session(&verified.session_record).await {
                tracing::error!("login save_session failed: {e:#}");
                return Some(json_resp(
                    503,
                    r#"{"error":"temporary auth store error"}"#,
                ));
            }
        }
        let ok = daemon.passkey.commit_login(verified, &daemon.accounts);
        return Some(set_session_cookie_resp(
            &ok.session_token,
            &serde_json::json!({
                "org": safe_org_json(&ok.account),
                "user": ok.user
            })
            .to_string(),
        ));
    }

    if path == "/api/auth/logout" && method == hyper::Method::POST {
        if let Some(cookie) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
            if let Some(tok) = extract_cookie(cookie, "solid_session") {
                let hash = PasskeyAuth::sha256_hex(&tok);
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.delete_session(&hash).await {
                        tracing::error!("logout delete_session failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary auth store error"}"#,
                        ));
                    }
                }
                daemon.accounts.remove_session(&hash);
            }
        }
        return Some(
            hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json; charset=utf-8")
                .header("cache-control", "no-store")
                .header("content-security-policy", crate::API_DEFAULT_CSP)
                .header("x-content-type-options", "nosniff")
                .header("x-frame-options", "DENY")
                .header("referrer-policy", "no-referrer")
                .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
                .header("strict-transport-security", crate::DEFAULT_HSTS)
                .header(
                    "set-cookie",
                    "solid_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
                )
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap(),
        );
    }

    if path == "/api/auth/me" && method == hyper::Method::GET {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        let live_org = daemon.fresh_org_with_live_balance(&ctx.org).await;
        let tokens: Vec<serde_json::Value> = daemon
            .accounts
            .list_mcp_tokens_for_user(&ctx.user.user_id)
            .into_iter()
            .map(|t| mcp_token_view_json(&t))
            .collect();
        let passkey_count = daemon
            .accounts
            .credentials_for_user(&ctx.user.user_id)
            .len();
        return Some(json_resp(
            200,
            &serde_json::json!({
                "authenticated": true,
                "org": safe_org_json(&live_org),
                "user": ctx.user,
                "passkey_count": passkey_count,
                "mcp_tokens": tokens,
                "inactivity_ttl_days": INACTIVE_CONNECTION_TTL_DAYS,
                "mcp_endpoint": "https://solid.grexie.com/mcp",
                "stripe_configured": daemon.stripe.is_configured()
            })
            .to_string(),
        ));
    }

    if path == "/api/auth/mcp-tokens" && method == hyper::Method::GET {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        let tokens: Vec<serde_json::Value> = daemon
            .accounts
            .list_mcp_tokens_for_user(&ctx.user.user_id)
            .into_iter()
            .map(|t| mcp_token_view_json(&t))
            .collect();
        return Some(json_resp(
            200,
            &serde_json::json!({
                "mcp_tokens": tokens,
                "inactivity_ttl_days": INACTIVE_CONNECTION_TTL_DAYS
            })
            .to_string(),
        ));
    }

    if path == "/api/auth/mcp-tokens" && method == hyper::Method::POST {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        if ctx.trial_scoped {
            return Some(json_resp(
                403,
                r#"{"error":"Trial-scoped agent credentials cannot mint additional tokens."}"#,
            ));
        }
        #[derive(serde::Deserialize, Default)]
        struct Req {
            #[serde(default)]
            name: String,
            #[serde(default)]
            scopes: Option<Vec<String>>,
        }
        let req: Req = serde_json::from_slice(&body).unwrap_or_default();
        let (raw_token, rec) = daemon.passkey.build_mcp_token_with_scopes(
            &ctx.org.account_id,
            &ctx.user,
            req.name,
            req.scopes.as_deref(),
        );
        if let Some(store) = &daemon.control_store {
            if let Err(e) = store.save_mcp_token(&rec).await {
                tracing::error!("mcp token persistence failed: {e:#}");
                return Some(json_resp(
                    503,
                    r#"{"error":"temporary auth store error"}"#,
                ));
            }
        }
        daemon.accounts.upsert_mcp_token(rec.clone());
        return Some(json_resp(
            201,
            &serde_json::json!({
                "token_id": rec.token_id,
                "name": rec.name,
                "token": raw_token,
                "scopes": rec.scopes,
                "created_at_epoch_s": rec.created_at_epoch_s,
                "expires_at_epoch_s": rec.expires_at_epoch_s,
                "last_used_at": rec.effective_last_used_at(),
                "inactive_expires_at": rec.inactive_expires_at(),
                "inactivity_ttl_days": INACTIVE_CONNECTION_TTL_DAYS,
                "mcp_endpoint": "https://solid.grexie.com/mcp",
                "note": "Save this bearer token now; it will not be shown again."
            })
            .to_string(),
        ));
    }

    if let Some(tok_id) = path.strip_prefix("/api/auth/mcp-tokens/") {
        if method == hyper::Method::DELETE {
            let ctx = match require_caller_or_401(daemon, headers).await {
                Ok(c) => c,
                Err(r) => return Some(r),
            };
            if ctx.trial_scoped {
                return Some(json_resp(
                    403,
                    r#"{"error":"Trial-scoped agent credentials cannot manage other tokens."}"#,
                ));
            }
            return Some(match daemon.accounts.prepare_revoke_mcp_token_checked(&ctx, tok_id) {
                Ok(Some(revoked)) => {
                    if let Some(store) = &daemon.control_store {
                        if let Err(e) = store.save_mcp_token(&revoked).await {
                            tracing::error!("mcp token revocation persistence failed: {e:#}");
                            return Some(json_resp(
                                503,
                                r#"{"error":"temporary auth store error"}"#,
                            ));
                        }
                    }
                    daemon.oauth.unbind_mcp_session_by_token_sha256(&revoked.token_sha256);
                    daemon.accounts.upsert_mcp_token(revoked);
                    json_resp(200, r#"{"revoked":true}"#)
                }
                Ok(None) => json_resp(404, r#"{"error":"token not found"}"#),
                Err(msg) => json_resp(403, &serde_json::json!({"error": msg}).to_string()),
            });
        }
    }

    // 4. Organisation Fallback Setting, Users, Invites, Passkey Reset, Enable/Disable, and Org Env Vars (`/api/org/*`)
    if path == "/api/org/fallback" && (method == hyper::Method::PUT || method == hyper::Method::POST)
    {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        if ctx.trial_scoped {
            return Some(json_resp(
                403,
                r#"{"error":"Trial-scoped agent credentials cannot change organisation billing settings."}"#,
            ));
        }
        #[derive(serde::Deserialize)]
        struct FallbackReq {
            apps_without_package: AppsWithoutPackagePolicy,
        }
        let Ok(req) = serde_json::from_slice::<FallbackReq>(&body) else {
            return Some(json_resp(
                400,
                r#"{"error":"Provide apps_without_package as 'hard_stop' or 'payg_credits'."}"#,
            ));
        };
        if !ctx.user.role.can_manage_billing() {
            return Some(json_resp(
                403,
                r#"{"error":"Owner or Manager role required"}"#,
            ));
        }
        let actor = Some((ctx.user.user_id.as_str(), ctx.user.username.as_str()));
        return Some(
            match daemon
                .set_org_fallback_policy(
                    &ctx.org.account_id,
                    req.apps_without_package,
                    actor,
                    now_epoch_s(),
                )
                .await
            {
                Ok(updated) => json_resp(
                    200,
                    &serde_json::json!({
                        "org_id": updated.account_id,
                        "apps_without_package": updated.apps_without_package,
                        "prepaid_microcents": updated.prepaid_microcents,
                        "prepaid_usd": format!("{:.2}", updated.prepaid_usd()),
                    })
                    .to_string(),
                ),
                Err((code, msg)) => {
                    json_resp(code, &serde_json::json!({"error": msg}).to_string())
                }
            },
        );
    }

    if path == "/api/org/users" && method == hyper::Method::GET {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        if ctx.trial_scoped {
            return Some(json_resp(
                403,
                r#"{"error":"Trial-scoped agent credentials cannot access organisation member lists."}"#,
            ));
        }
        let users = daemon.accounts.list_org_users(&ctx.org.account_id);
        return Some(json_resp(
            200,
            &serde_json::json!({ "users": users }).to_string(),
        ));
    }

    if path == "/api/org/users/invite" && method == hyper::Method::POST {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        if ctx.trial_scoped {
            return Some(json_resp(
                403,
                r#"{"error":"Trial-scoped agent credentials cannot manage organisation members."}"#,
            ));
        }
        if !ctx.user.role.can_manage_users() {
            return Some(json_resp(
                403,
                r#"{"error":"Owner or Manager role required"}"#,
            ));
        }
        #[derive(serde::Deserialize)]
        struct Req {
            username: String,
            #[serde(default = "default_dev")]
            role: String,
        }
        fn default_dev() -> String {
            "developer".into()
        }
        let Ok(req) = serde_json::from_slice::<Req>(&body) else {
            return Some(json_resp(400, r#"{"error":"invalid invite JSON"}"#));
        };
        let role = match parse_role(&req.role) {
            Ok(r) => r,
            Err(e) => return Some(json_resp(400, &serde_json::json!({"error": e}).to_string())),
        };
        if !ctx.user.role.can_manage_target_role(role) {
            return Some(json_resp(
                403,
                r#"{"error":"insufficient role to assign this access level"}"#,
            ));
        }
        return Some(
            match daemon.passkey.prepare_invite_user(
                &ctx.org.account_id,
                &req.username,
                role,
                &daemon.accounts,
            ) {
                Ok((user, inv, url)) => {
                    if let Some(store) = &daemon.control_store {
                        if let Err(e) = async {
                            store.save_user(&user).await?;
                            store.save_invite(&inv).await?;
                            Ok::<(), anyhow::Error>(())
                        }
                        .await
                        {
                            tracing::error!("org user invite persistence failed: {e:#}");
                            return Some(json_resp(
                                503,
                                r#"{"error":"temporary auth store error"}"#,
                            ));
                        }
                    }
                    daemon.accounts.upsert_user(user.clone());
                    daemon.accounts.upsert_invite(inv.clone());
                    json_resp(
                        201,
                        &serde_json::json!({
                            "user": user,
                            "passkey_signup_url": url,
                            "expires_at_epoch_s": inv.expires_at_epoch_s
                        })
                        .to_string(),
                    )
                }
                Err(e) => json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string()),
            },
        );
    }

    if let Some(rest) = path.strip_prefix("/api/org/users/") {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        if ctx.trial_scoped {
            return Some(json_resp(
                403,
                r#"{"error":"Trial-scoped agent credentials cannot manage organisation members."}"#,
            ));
        }
        if !ctx.user.role.can_manage_users() {
            return Some(json_resp(
                403,
                r#"{"error":"Owner or Manager role required"}"#,
            ));
        }
        if let Some(uid) = rest.strip_suffix("/reset") {
            if method == hyper::Method::POST {
                let Some(target) = daemon
                    .accounts
                    .get_user(uid)
                    .filter(|u| u.org_id == ctx.org.account_id)
                else {
                    return Some(json_resp(404, r#"{"error":"user not found"}"#));
                };
                if !ctx.user.role.can_manage_target_role(target.role) {
                    return Some(json_resp(
                        403,
                        r#"{"error":"insufficient role to reset user"}"#,
                    ));
                }
                let (removed_creds, revoked_tokens, updated_user, inv, url) = daemon
                    .passkey
                    .prepare_reset_user_passkey(&target, &daemon.accounts);
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = async {
                        if let Some(ref u) = updated_user {
                            store.save_user(u).await?;
                        }
                        store.delete_sessions_for_user(&target.user_id).await?;
                        for cid in &removed_creds {
                            store.delete_credential(cid).await?;
                        }
                        for tok in &revoked_tokens {
                            store.save_mcp_token(tok).await?;
                        }
                        store.save_invite(&inv).await?;
                        Ok::<(), anyhow::Error>(())
                    }
                    .await
                    {
                        tracing::error!("user passkey reset persistence failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary auth store error"}"#,
                        ));
                    }
                }
                for cid in &removed_creds {
                    daemon.accounts.remove_credential(cid);
                }
                daemon.accounts.remove_sessions_for_user(&target.user_id);
                for tok in &revoked_tokens {
                    daemon.oauth.unbind_mcp_session_by_token_sha256(&tok.token_sha256);
                    daemon.accounts.upsert_mcp_token(tok.clone());
                }
                if let Some(u) = updated_user {
                    daemon.accounts.upsert_user(u);
                }
                daemon.accounts.upsert_invite(inv);
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "user_id": target.user_id,
                        "username": target.username,
                        "revoked_passkeys": removed_creds.len(),
                        "revoked_mcp_tokens": revoked_tokens.len(),
                        "passkey_signup_url": url
                    })
                    .to_string(),
                ));
            }
        }
        if method == hyper::Method::PATCH {
            let Some(mut target) = daemon
                .accounts
                .get_user(rest)
                .filter(|u| u.org_id == ctx.org.account_id)
            else {
                return Some(json_resp(404, r#"{"error":"user not found"}"#));
            };
            if !ctx.user.role.can_manage_target_role(target.role) {
                return Some(json_resp(
                    403,
                    r#"{"error":"insufficient role to modify user"}"#,
                ));
            }
            #[derive(serde::Deserialize)]
            struct PatchUser {
                enabled: Option<bool>,
                role: Option<String>,
            }
            let Ok(patch) = serde_json::from_slice::<PatchUser>(&body) else {
                return Some(json_resp(400, r#"{"error":"invalid JSON"}"#));
            };
            if let Some(en) = patch.enabled {
                if target.user_id == ctx.user.user_id && !en {
                    return Some(json_resp(
                        400,
                        r#"{"error":"cannot disable your own account"}"#,
                    ));
                }
                if !en && target.enabled {
                    target.auth_epoch = target.auth_epoch.saturating_add(1).max(1);
                }
                target.enabled = en;
            }
            if let Some(rstr) = patch.role {
                let new_role = match parse_role(&rstr) {
                    Ok(r) => r,
                    Err(e) => {
                        return Some(json_resp(400, &serde_json::json!({"error": e}).to_string()))
                    }
                };
                if !ctx.user.role.can_manage_target_role(new_role) {
                    return Some(json_resp(
                        403,
                        r#"{"error":"cannot assign role above your level"}"#,
                    ));
                }
                target.role = new_role;
            }
            if let Some(store) = &daemon.control_store {
                if let Err(e) = async {
                    store.save_user(&target).await?;
                    if !target.enabled {
                        store.delete_sessions_for_user(&target.user_id).await?;
                    }
                    Ok::<(), anyhow::Error>(())
                }
                .await
                {
                    tracing::error!("user patch persistence failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporary auth store error"}"#,
                    ));
                }
            }
            daemon.accounts.upsert_user(target.clone());
            if !target.enabled {
                daemon.accounts.remove_sessions_for_user(&target.user_id);
            }
            return Some(json_resp(200, &serde_json::to_string(&target).unwrap()));
        }
    }

    // Organisation-level environment variables (public & write-only secret)
    if path == "/api/org/env" {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        if ctx.trial_scoped {
            return Some(json_resp(
                403,
                r#"{"error":"Trial-scoped agent credentials cannot access organisation environment variables."}"#,
            ));
        }
        if method == hyper::Method::GET {
            return Some(json_resp(
                200,
                &serde_json::json!({ "env_vars": render_env_views(&ctx.org.env_vars) }).to_string(),
            ));
        }
        if method == hyper::Method::PUT || method == hyper::Method::POST {
            if !ctx.user.role.can_manage_org_env() {
                return Some(json_resp(
                    403,
                    r#"{"error":"Owner or Manager role required"}"#,
                ));
            }
            #[derive(serde::Deserialize)]
            struct EnvReq {
                key: String,
                value: Option<String>,
                #[serde(default)]
                secret: bool,
            }
            let Ok(req) = serde_json::from_slice::<EnvReq>(&body) else {
                return Some(json_resp(400, r#"{"error":"invalid env JSON"}"#));
            };
            let key = match validate_env_key(&req.key) {
                Ok(k) => k,
                Err(e) => return Some(json_resp(400, &serde_json::json!({"error": e}).to_string())),
            };
            let entry = req.value.map(|v| EnvVarEntry {
                value: v,
                secret: req.secret,
                value_sealed: Some(false),
            });
            let updated = if let Some(store) = &daemon.control_store {
                match store
                    .update_account_env_atomic(&ctx.org.account_id, &key, entry)
                    .await
                {
                    Ok(Some(acc)) => {
                        daemon.accounts.upsert_account(acc.clone());
                        acc
                    }
                    Ok(None) => return Some(json_resp(404, r#"{"error":"org not found"}"#)),
                    Err(e) => {
                        tracing::error!("org env persistence failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary control-plane store error"}"#,
                        ));
                    }
                }
            } else {
                let Some(acc) = daemon.accounts.set_org_env(&ctx.org.account_id, key, entry) else {
                    return Some(json_resp(404, r#"{"error":"org not found"}"#));
                };
                acc
            };
            return Some(json_resp(
                200,
                &serde_json::json!({ "env_vars": render_env_views(&updated.env_vars) }).to_string(),
            ));
        }
    }

    // 5. Organisation Apps, Package Assignment, Availability Diagnostics, Deploy, Env, Storage, Domains (`/api/apps/*`)
    if path == "/api/apps" {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        let now_s = now_epoch_s();
        if method == hyper::Method::GET {
            let org = daemon
                .accounts
                .get_account(&ctx.org.account_id)
                .unwrap_or_else(|| ctx.org.clone());
            let apps: Vec<serde_json::Value> = org
                .owned_tenants
                .iter()
                .filter(|tid| !ctx.trial_scoped || ctx.bound_app_id.as_deref().map(|b| b == tid.as_str()).unwrap_or(true))
                .filter_map(|tid| daemon.registry.get_tenant(tid))
                .map(|t| safe_app_json_with_status(daemon, &org, t, now_s))
                .collect();
            return Some(json_resp(
                200,
                &serde_json::json!({ "apps": apps }).to_string(),
            ));
        }
        if method == hyper::Method::POST {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Some(json_resp(
                    403,
                    r#"{"error":"Developer, Manager, or Owner role required"}"#,
                ));
            }
            if ctx.trial_scoped && ctx.bound_app_id.is_some() {
                return Some(json_resp(
                    403,
                    r#"{"error":"This trial-scoped agent credential is already bound to a trial app and cannot create additional apps."}"#,
                ));
            }
            if let Err(msg) = ctx.org.can_create_app_at(now_s) {
                return Some(json_resp(402, &serde_json::json!({"error": msg}).to_string()));
            }
            #[derive(serde::Deserialize)]
            struct CreateApp {
                #[serde(default)]
                name: String,
                #[serde(default)]
                allow_egress_tunnel: bool,
                #[serde(default)]
                preferred_tier: Option<PackageTier>,
            }
            let Ok(req) = serde_json::from_slice::<CreateApp>(&body) else {
                return Some(json_resp(400, r#"{"error":"invalid JSON"}"#));
            };
            let raw_name = req.name.trim();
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
                    return Some(json_resp(
                        400,
                        r#"{"error":"name must be 2..40 URL-safe characters"}"#,
                    ));
                }
                let domain = format!("{slug}.{}", public_app_base_domain());
                if daemon.registry.resolve_domain(&domain).is_some() {
                    return Some(json_resp(409, r#"{"error":"subdomain already taken"}"#));
                }
                (slug, domain)
            };
            let app_id = format!("app_{}_{}", slug, PasskeyAuth::random_hex(4));
            if let Err(e) = daemon
                .claim_domain_globally(&domain, &app_id, Some(&ctx.org.account_id), true)
                .await
            {
                return Some(json_resp(
                    409,
                    &serde_json::json!({"error": e.to_string()}).to_string(),
                ));
            }
            let mut rec = TenantRecord {
                tenant_id: app_id.clone(),
                tier: SubscriptionTier::Starter,
                subscription_active: true,
                prepaid_microcents: 0,
                domains: vec![domain.clone()],
                pending_domains: Vec::new(),
                active_release_sha256: None,
                debug_token: format!("dbg_{}", PasskeyAuth::random_hex(16)),
                allow_egress_tunnel: req.allow_egress_tunnel,
                period_egress_bytes: 0,
                owner_account_id: Some(ctx.org.account_id.clone()),
                storage_mounts: Vec::new(),
                env_vars: BTreeMap::new(),
                period_start_epoch_s: now_s,
                ..TenantRecord::default()
            };
            let updated_org = if let Some(store) = &daemon.control_store {
                match store
                    .create_app_with_slot_atomic(&ctx.org.account_id, &rec, req.preferred_tier)
                    .await
                {
                    Ok((org, updated_rec)) => {
                        rec = updated_rec;
                        daemon.accounts.upsert_account(org.clone());
                        if let Err(e) = daemon.registry.try_upsert_tenant(rec.clone()) {
                            return Some(json_resp(
                                409,
                                &serde_json::json!({"error": e.to_string()}).to_string(),
                            ));
                        }
                        org
                    }
                    Err(e) => {
                        let _ = store.release_domain_lock(&domain, &app_id).await;
                        let msg = e.to_string();
                        let code = if msg.contains("payment required") { 402 } else { 409 };
                        return Some(json_resp(
                            code,
                            &serde_json::json!({"error": msg}).to_string(),
                        ));
                    }
                }
            } else {
                match daemon.accounts.try_attach_new_tenant_with_slot(
                    &ctx.org.account_id,
                    &app_id,
                    req.preferred_tier,
                    now_s,
                ) {
                    Ok((org, assigned_slot)) => {
                        if let Some(slot) = assigned_slot {
                            rec.assigned_slot_id = Some(slot.slot_id);
                            rec.assigned_package_tier = Some(slot.tier);
                        }
                        if let Err(e) = daemon.registry.try_upsert_tenant(rec.clone()) {
                            let _ = daemon.accounts.detach_tenant(&ctx.org.account_id, &app_id);
                            return Some(json_resp(
                                409,
                                &serde_json::json!({"error": e.to_string()}).to_string(),
                            ));
                        }
                        org
                    }
                    Err(msg) => {
                        return Some(json_resp(
                            402,
                            &serde_json::json!({"error": msg}).to_string(),
                        ));
                    }
                }
            };
            // Auto-bind trial-scoped MCP credential to its first created app!
            if ctx.trial_scoped {
                if let Some(ref hash) = ctx.token_sha256 {
                    if let Some(bound_tok) = daemon.accounts.bind_mcp_token_app(hash, &app_id) {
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
                    "source": "console_api",
                    "assigned_slot_id": rec.assigned_slot_id,
                    "assigned_package_tier": rec.assigned_package_tier,
                }),
            )
            .await;
            return Some(json_resp(
                201,
                &safe_app_json_with_status(daemon, &updated_org, rec, now_s).to_string(),
            ));
        }
    }

    if let Some(rest) = path.strip_prefix("/api/apps/") {
        let (app_id, sub) = rest.split_once('/').unwrap_or((rest, ""));

        if let Some(ticket) = sub.strip_prefix("health-sidecar/upload/") {
            if method == hyper::Method::POST || method == hyper::Method::PUT {
                if ticket.is_empty() || ticket.contains('/') {
                    return Some(json_resp(
                        401,
                        r#"{"error":"invalid health sidecar upload ticket"}"#,
                    ));
                }
                let scope = format!("sidecar:{app_id}");
                if let Err((status, msg)) = daemon
                    .verify_and_consume_deploy_upload_ticket_async(&scope, ticket)
                    .await
                {
                    return Some(json_resp(
                        status,
                        &serde_json::json!({"error": msg}).to_string(),
                    ));
                }
                if body.is_empty() {
                    return Some(json_resp(
                        400,
                        r#"{"error":"empty health sidecar .solid upload body"}"#,
                    ));
                }
                if daemon.registry.get_tenant(app_id).is_none() && daemon.control_store.is_some() {
                    daemon.sync_tenants_from_control_plane().await;
                }
                if daemon.registry.get_tenant(app_id).is_none() {
                    return Some(json_resp(404, r#"{"error":"app not found"}"#));
                }
                return Some(
                    match crate::health_sidecar::deploy_health_sidecar(daemon, app_id, body).await {
                        Ok((sha, _)) => {
                            let health = daemon
                                .registry
                                .get_tenant(app_id)
                                .map(|r| crate::health_sidecar::health_state_json(daemon, &r))
                                .unwrap_or(serde_json::Value::Null);
                            json_resp(
                                200,
                                &serde_json::json!({
                                    "app_id": app_id,
                                    "health_sidecar_sha256": sha,
                                    "free": true,
                                    "status": "deployed",
                                    "health": health
                                })
                                .to_string(),
                            )
                        }
                        Err(e) => {
                            json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string())
                        }
                    },
                );
            }
        }

        if let Some(ticket) = sub.strip_prefix("deploy-upload/") {
            if method == hyper::Method::POST || method == hyper::Method::PUT {
                if ticket.is_empty() || ticket.contains('/') {
                    return Some(json_resp(401, r#"{"error":"invalid deploy upload ticket"}"#));
                }
                if let Err((status, msg)) = daemon
                    .verify_and_consume_deploy_upload_ticket_async(app_id, ticket)
                    .await
                {
                    return Some(json_resp(
                        status,
                        &serde_json::json!({"error": msg}).to_string(),
                    ));
                }
                if body.is_empty() {
                    return Some(json_resp(400, r#"{"error":"empty .solid upload body"}"#));
                }
                if daemon.registry.get_tenant(app_id).is_none() && daemon.control_store.is_some() {
                    daemon.sync_tenants_from_control_plane().await;
                }
                if daemon.registry.get_tenant(app_id).is_none() {
                    return Some(json_resp(404, r#"{"error":"app not found"}"#));
                }
                return Some(match daemon.deploy_release(app_id, body).await {
                    Ok(sha) => json_resp(
                        200,
                        &serde_json::json!({
                            "app_id": app_id,
                            "sha256": sha,
                            "precompiled_csolid": true,
                            "status": "deployed"
                        })
                        .to_string(),
                    ),
                    Err(e) => {
                        json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string())
                    }
                });
            }
        }

        let is_webhook_mut_route = (sub == "health-webhook"
            || sub == "health-webhooks"
            || sub.starts_with("health-webhook/")
            || sub.starts_with("health-webhooks/"))
            && matches!(
                method,
                &hyper::Method::PUT | &hyper::Method::POST | &hyper::Method::DELETE
            );
        let ctx = if is_webhook_mut_route {
            match require_webhook_caller_or_401(daemon, headers).await {
                Ok(c) => c,
                Err(r) => return Some(r),
            }
        } else {
            match require_caller_or_401(daemon, headers).await {
                Ok(c) => c,
                Err(r) => return Some(r),
            }
        };
        let Some(mut rec) = daemon.registry.get_tenant(app_id) else {
            return Some(json_resp(404, r#"{"error":"app not found"}"#));
        };
        if rec.owner_account_id.as_deref() != Some(ctx.org.account_id.as_str()) {
            return Some(json_resp(403, r#"{"error":"forbidden"}"#));
        }
        if let Err(msg) = ctx.can_access_app(app_id) {
            return Some(json_resp(403, &serde_json::json!({"error": msg}).to_string()));
        }

        match (sub, method) {
            ("health", &hyper::Method::GET) => {
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "app_id": app_id,
                        "health": crate::health_sidecar::health_state_json(daemon, &rec),
                    })
                    .to_string(),
                ));
            }
            ("health/check", &hyper::Method::POST) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Developer, Manager, or Owner role required"}"#,
                    ));
                }
                return Some(
                    match crate::health_sidecar::run_manual_health_check(daemon, app_id).await {
                        Ok((_, outcome)) => {
                            let health = daemon
                                .registry
                                .get_tenant(app_id)
                                .map(|r| crate::health_sidecar::health_state_json(daemon, &r))
                                .unwrap_or(serde_json::Value::Null);
                            json_resp(
                                200,
                                &serde_json::json!({
                                    "app_id": app_id,
                                    "outcome": outcome,
                                    "health": health,
                                })
                                .to_string(),
                            )
                        }
                        Err(e) => {
                            json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string())
                        }
                    },
                );
            }
            ("health-sidecar", &hyper::Method::POST) | ("health-sidecar", &hyper::Method::PUT) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Developer, Manager, or Owner role required"}"#,
                    ));
                }
                let content_type = headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let solid_bytes: Bytes = if content_type.contains("application/json") {
                    #[derive(serde::Deserialize, Default)]
                    struct SidecarJsonReq {
                        #[serde(default)]
                        solid_base64: Option<String>,
                        #[serde(default)]
                        solid_url: Option<String>,
                        #[serde(default)]
                        create_upload_url: bool,
                        #[serde(default)]
                        ttl_seconds: Option<u64>,
                    }
                    let Ok(req) = serde_json::from_slice::<SidecarJsonReq>(&body) else {
                        return Some(json_resp(
                            400,
                            r#"{"error":"invalid health-sidecar JSON body"}"#,
                        ));
                    };
                    if req.create_upload_url {
                        let scope = format!("sidecar:{app_id}");
                        let (ticket, exp, ttl) = daemon
                            .mint_deploy_upload_ticket(&scope, req.ttl_seconds.unwrap_or(300));
                        let base = crate::oauth::public_base_url();
                        let upload_url =
                            format!("{base}/api/apps/{app_id}/health-sidecar/upload/{ticket}");
                        return Some(json_resp(
                            200,
                            &serde_json::json!({
                                "app_id": app_id,
                                "upload_url": upload_url,
                                "method": "POST",
                                "content_type": "application/octet-stream",
                                "expires_at_epoch_s": exp,
                                "expires_in_seconds": ttl,
                                "max_bytes": 16 * 1024 * 1024,
                                "single_use": true,
                                "free": true
                            })
                            .to_string(),
                        ));
                    }
                    if let Some(url) = req.solid_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        match crate::mcp::fetch_solid_https_url(url).await {
                            Ok(raw) => Bytes::from(raw),
                            Err(msg) => {
                                return Some(json_resp(
                                    400,
                                    &serde_json::json!({"error": msg}).to_string(),
                                ))
                            }
                        }
                    } else if let Some(b64) = req.solid_base64.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64) {
                            Ok(raw) => Bytes::from(raw),
                            Err(e) => {
                                return Some(json_resp(
                                    400,
                                    &serde_json::json!({"error": format!("invalid base64: {e}")})
                                        .to_string(),
                                ))
                            }
                        }
                    } else {
                        return Some(json_resp(
                            400,
                            r#"{"error":"provide raw .solid bytes, solid_base64, solid_url, or create_upload_url: true"}"#,
                        ));
                    }
                } else {
                    if body.is_empty() {
                        return Some(json_resp(
                            400,
                            r#"{"error":"empty health sidecar .solid upload body"}"#,
                        ));
                    }
                    body
                };
                return Some(
                    match crate::health_sidecar::deploy_health_sidecar(daemon, app_id, solid_bytes)
                        .await
                    {
                        Ok((sha, _)) => {
                            let health = daemon
                                .registry
                                .get_tenant(app_id)
                                .map(|r| crate::health_sidecar::health_state_json(daemon, &r))
                                .unwrap_or(serde_json::Value::Null);
                            json_resp(
                                200,
                                &serde_json::json!({
                                    "app_id": app_id,
                                    "health_sidecar_sha256": sha,
                                    "free": true,
                                    "status": "deployed",
                                    "health": health
                                })
                                .to_string(),
                            )
                        }
                        Err(e) => {
                            json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string())
                        }
                    },
                );
            }
            ("health-sidecar", &hyper::Method::DELETE) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Developer, Manager, or Owner role required"}"#,
                    ));
                }
                return Some(
                    match crate::health_sidecar::delete_health_sidecar(daemon, app_id).await {
                        Ok(removed) => json_resp(
                            200,
                            &serde_json::json!({
                                "app_id": app_id,
                                "removed": removed,
                            })
                            .to_string(),
                        ),
                        Err(e) => {
                            json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string())
                        }
                    },
                );
            }
            ("health-webhook", &hyper::Method::PUT)
            | ("health-webhook", &hyper::Method::POST)
            | ("health-webhooks", &hyper::Method::PUT)
            | ("health-webhooks", &hyper::Method::POST) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Developer, Manager, or Owner role required"}"#,
                    ));
                }
                #[derive(serde::Deserialize, Default)]
                struct WebhookReq {
                    #[serde(default)]
                    webhook_id: Option<String>,
                    #[serde(default)]
                    name: Option<String>,
                    #[serde(default)]
                    url: Option<String>,
                    #[serde(default)]
                    headers: BTreeMap<String, String>,
                    #[serde(default)]
                    secret: Option<String>,
                    #[serde(default)]
                    clear: bool,
                    #[serde(default)]
                    all: bool,
                }
                if body.iter().all(|b| b.is_ascii_whitespace()) {
                    return Some(json_resp(
                        400,
                        r#"{"error":"request body is required; provide {\"url\":\"https://...\"} to add or update a webhook, or use DELETE to remove webhooks"}"#,
                    ));
                }
                let Ok(req) = serde_json::from_slice::<WebhookReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid health webhook JSON"}"#));
                };
                let raw_url = req.url.as_deref().map(str::trim).unwrap_or("");
                let saved_view = if req.clear {
                    let selector = req
                        .webhook_id
                        .as_deref()
                        .or(req.name.as_deref())
                        .or((!raw_url.is_empty()).then_some(raw_url))
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if selector.is_none() && !req.all {
                        return Some(json_resp(
                            400,
                            r#"{"error":"provide webhook_id, name, or url to remove a specific webhook, or pass \"all\": true (or use DELETE) to remove all webhooks"}"#,
                        ));
                    }
                    let _ = rec.remove_health_webhook(selector);
                    None
                } else if raw_url.is_empty() {
                    return Some(json_resp(
                        400,
                        r#"{"error":"webhook url is required; use DELETE /api/apps/:id/health-webhooks/:webhook_id (or DELETE /api/apps/:id/health-webhooks) to remove webhooks"}"#,
                    ));
                } else {
                    let clean_name = match crate::health_sidecar::validate_webhook_name(
                        req.name.as_deref(),
                    ) {
                        Ok(n) => n,
                        Err(msg) => {
                            return Some(json_resp(
                                400,
                                &serde_json::json!({"error": msg}).to_string(),
                            ))
                        }
                    };
                    let allow_lb = daemon
                        .allow_loopback_health_webhooks
                        .load(std::sync::atomic::Ordering::Relaxed);
                    match crate::health_sidecar::validate_health_webhook_config(
                        req.url.as_deref().unwrap_or(""),
                        &req.headers,
                        req.secret.as_deref(),
                        allow_lb,
                    )
                    .await
                    {
                        Ok(mut cfg) => {
                            cfg.name = clean_name;
                            if let Some(wid) = req
                                .webhook_id
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                cfg.webhook_id = wid.to_string();
                            }
                            match rec.upsert_health_webhook(cfg) {
                                Ok(saved) => Some(saved.public_view()),
                                Err(msg) => {
                                    return Some(json_resp(
                                        400,
                                        &serde_json::json!({"error": msg}).to_string(),
                                    ))
                                }
                            }
                        }
                        Err(msg) => {
                            return Some(json_resp(
                                400,
                                &serde_json::json!({"error": msg}).to_string(),
                            ))
                        }
                    }
                };
                daemon.registry.upsert_tenant(rec.clone());
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_tenant(&rec).await {
                        return Some(json_resp(
                            500,
                            &serde_json::json!({"error": e.to_string()}).to_string(),
                        ));
                    }
                }
                let views = rec.health_webhook_views();
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "app_id": app_id,
                        "webhook": saved_view.or_else(|| views.first().cloned()),
                        "webhooks": views,
                    })
                    .to_string(),
                ));
            }
            (sub_del, &hyper::Method::DELETE)
                if sub_del == "health-webhook"
                    || sub_del == "health-webhooks"
                    || sub_del.starts_with("health-webhook/")
                    || sub_del.starts_with("health-webhooks/") =>
            {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Developer, Manager, or Owner role required"}"#,
                    ));
                }
                #[derive(serde::Deserialize, Default)]
                struct DeleteWebhookReq {
                    #[serde(default)]
                    webhook_id: Option<String>,
                    #[serde(default)]
                    url: Option<String>,
                    #[serde(default)]
                    name: Option<String>,
                }
                let parsed = serde_json::from_slice::<DeleteWebhookReq>(&body).unwrap_or_default();
                let path_sel = sub_del
                    .strip_prefix("health-webhooks/")
                    .or_else(|| sub_del.strip_prefix("health-webhook/"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.contains('/'));
                let selector = path_sel
                    .or_else(|| parsed.webhook_id.as_deref())
                    .or_else(|| parsed.url.as_deref())
                    .or_else(|| parsed.name.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let removed = rec.remove_health_webhook(selector);
                daemon.registry.upsert_tenant(rec.clone());
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_tenant(&rec).await {
                        return Some(json_resp(
                            500,
                            &serde_json::json!({"error": e.to_string()}).to_string(),
                        ));
                    }
                }
                let views = rec.health_webhook_views();
                let removed_views: Vec<_> = removed.iter().map(|w| w.public_view()).collect();
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "app_id": app_id,
                        "removed_count": removed_views.len(),
                        "removed": removed_views,
                        "webhook": views.first(),
                        "webhooks": views,
                    })
                    .to_string(),
                ));
            }
            ("availability", &hyper::Method::GET) => {
                let now_s = now_epoch_s();
                return Some(match daemon.evaluate_app_availability(&rec, None, now_s) {
                    AppAvailability::Available => json_resp(
                        200,
                        &serde_json::json!({
                            "app_id": app_id,
                            "available": true
                        })
                        .to_string(),
                    ),
                    AppAvailability::Unavailable { diagnostic, .. } => json_resp(
                        diagnostic.http_status,
                        &serde_json::to_string(&diagnostic).unwrap(),
                    ),
                });
            }
            ("package", &hyper::Method::POST) | ("package", &hyper::Method::PUT) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Developer, Manager, or Owner role required"}"#,
                    ));
                }
                #[derive(serde::Deserialize, Default)]
                struct AssignPkgReq {
                    #[serde(default)]
                    slot_id: Option<String>,
                    #[serde(default)]
                    tier: Option<PackageTier>,
                    #[serde(default)]
                    mode: Option<String>,
                    #[serde(default)]
                    swap_with_app_id: Option<String>,
                    #[serde(default)]
                    remove_excess_domains: bool,
                }
                let Ok(req) = serde_json::from_slice::<AssignPkgReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid package assignment JSON"}"#));
                };
                let actor = Some((ctx.user.user_id.as_str(), ctx.user.username.as_str()));
                let now_s = now_epoch_s();
                let wants_unassign = matches!(
                    req.mode.as_deref().map(str::trim),
                    Some("payg") | Some("unassign") | Some("none")
                ) || (req.slot_id.is_none() && req.tier.is_none());
                if wants_unassign {
                    return Some(
                        match daemon
                            .unassign_app_package(&ctx.org.account_id, app_id, actor, now_s)
                            .await
                        {
                            Ok(val) => json_resp(200, &val.to_string()),
                            Err((code, msg)) => {
                                json_resp(code, &serde_json::json!({"error": msg}).to_string())
                            }
                        },
                    );
                }
                return Some(
                    match daemon
                        .assign_app_package(
                            &ctx.org.account_id,
                            app_id,
                            req.slot_id.as_deref(),
                            req.tier,
                            req.swap_with_app_id.as_deref(),
                            req.remove_excess_domains,
                            actor,
                            now_s,
                        )
                        .await
                    {
                        Ok(val) => json_resp(200, &val.to_string()),
                        Err((code, msg)) => {
                            json_resp(code, &serde_json::json!({"error": msg}).to_string())
                        }
                    },
                );
            }
            ("deploy-upload", &hyper::Method::POST) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize, Default)]
                struct TicketReq {
                    ttl_seconds: Option<u64>,
                }
                let req: TicketReq = serde_json::from_slice(&body).unwrap_or_default();
                let resp =
                    daemon.deploy_upload_ticket_response(app_id, req.ttl_seconds.unwrap_or(300));
                return Some(json_resp(200, &resp.to_string()));
            }
            ("deploy", &hyper::Method::POST) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                return Some(match daemon.deploy_release(app_id, body).await {
                    Ok(sha) => json_resp(
                        200,
                        &serde_json::json!({
                            "app_id": app_id,
                            "sha256": sha,
                            "precompiled_csolid": true
                        })
                        .to_string(),
                    ),
                    Err(e) => {
                        json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string())
                    }
                });
            }
            ("env", &hyper::Method::GET) => {
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "app_id": app_id,
                        "env_vars": render_env_views(&rec.env_vars),
                        "inherited_org_env_vars": render_env_views(&ctx.org.env_vars)
                    })
                    .to_string(),
                ));
            }
            ("env", &hyper::Method::PUT) | ("env", &hyper::Method::POST) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize)]
                struct EnvReq {
                    key: String,
                    value: Option<String>,
                    #[serde(default)]
                    secret: bool,
                }
                let Ok(req) = serde_json::from_slice::<EnvReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid env JSON"}"#));
                };
                let key = match validate_env_key(&req.key) {
                    Ok(k) => k,
                    Err(e) => {
                        return Some(json_resp(400, &serde_json::json!({"error": e}).to_string()))
                    }
                };
                match req.value {
                    Some(v) => {
                        rec.env_vars.insert(
                            key,
                            EnvVarEntry {
                                value: v,
                                secret: req.secret,
                                value_sealed: Some(false),
                            },
                        );
                    }
                    None => {
                        rec.env_vars.remove(&key);
                    }
                }
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_tenant(&rec).await {
                        tracing::error!("app env persistence failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary control-plane store error"}"#,
                        ));
                    }
                }
                daemon.registry.upsert_tenant(rec.clone());
                return Some(json_resp(
                    200,
                    &serde_json::json!({ "env_vars": render_env_views(&rec.env_vars) }).to_string(),
                ));
            }
            ("storage", &hyper::Method::GET) => {
                let views: Vec<_> = rec.storage_mounts.iter().map(|m| m.public_view()).collect();
                return Some(json_resp(
                    200,
                    &serde_json::json!({ "storage_mounts": views }).to_string(),
                ));
            }
            ("storage", &hyper::Method::POST) | ("storage", &hyper::Method::PUT) => {
                if ctx.trial_scoped {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Trial-scoped agent credentials cannot configure external storage mounts."}"#,
                    ));
                }
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                let Ok(mut cfg) = serde_json::from_slice::<S3MountConfig>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid S3MountConfig JSON"}"#));
                };
                cfg.secret_access_key_sealed = Some(false);
                if let Err(e) = solid_storage::validate_s3_mount(&cfg).await {
                    return Some(json_resp(
                        400,
                        &serde_json::json!({"error": e.to_string()}).to_string(),
                    ));
                }
                rec.storage_mounts.retain(|m| m.mount_path != cfg.mount_path);
                let view = cfg.public_view();
                rec.storage_mounts.push(cfg);
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_tenant(&rec).await {
                        tracing::error!("app storage mount persistence failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary control-plane store error"}"#,
                        ));
                    }
                }
                daemon.registry.upsert_tenant(rec.clone());
                return Some(json_resp(
                    200,
                    &serde_json::json!({ "mounted": view }).to_string(),
                ));
            }
            ("storage", &hyper::Method::DELETE) => {
                if ctx.trial_scoped {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Trial-scoped agent credentials cannot modify external storage mounts."}"#,
                    ));
                }
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize)]
                struct Del {
                    mount_path: String,
                }
                let Ok(del) = serde_json::from_slice::<Del>(&body) else {
                    return Some(json_resp(400, r#"{"error":"provide mount_path"}"#));
                };
                rec.storage_mounts.retain(|m| m.mount_path != del.mount_path);
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_tenant(&rec).await {
                        tracing::error!("app storage unmount persistence failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary control-plane store error"}"#,
                        ));
                    }
                }
                daemon.registry.upsert_tenant(rec.clone());
                return Some(json_resp(200, r#"{"removed":true}"#));
            }
            ("domains", &hyper::Method::POST) => {
                if ctx.trial_scoped {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Trial apps use only the default *.grexie.dev subdomain. Move this app to a paid Starter, Pro or Scale package to unlock custom domains."}"#,
                    ));
                }
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize)]
                struct DomReq {
                    hostname: String,
                    #[serde(default = "def_dcv")]
                    validation_method: DcvValidationMethod,
                }
                fn def_dcv() -> DcvValidationMethod {
                    DcvValidationMethod::DelegatedDcv
                }
                let Ok(req) = serde_json::from_slice::<DomReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid JSON"}"#));
                };
                return Some(
                    match daemon
                        .register_pending_custom_domain(
                            rec,
                            &ctx.org.account_id,
                            &req.hostname,
                            req.validation_method,
                        )
                        .await
                    {
                        Ok(ch) => json_resp(201, &serde_json::to_string(&ch).unwrap()),
                        Err((code, msg)) => {
                            json_resp(code, &serde_json::json!({"error": msg}).to_string())
                        }
                    },
                );
            }
            ("domains", &hyper::Method::DELETE) => {
                if ctx.trial_scoped {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Trial-scoped agent credentials cannot modify custom domains."}"#,
                    ));
                }
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize)]
                struct DelDomReq {
                    hostname: String,
                }
                let Ok(req) = serde_json::from_slice::<DelDomReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"provide hostname"}"#));
                };
                let clean = solid_hosted_common::normalize_domain_key(&req.hostname);
                if clean.is_empty() {
                    return Some(json_resp(400, r#"{"error":"hostname must not be empty"}"#));
                }
                if !solid_hosted_common::is_custom_domain_hostname(&clean) {
                    return Some(json_resp(
                        400,
                        r#"{"error":"Cannot remove the app's default hosted subdomain."}"#,
                    ));
                }
                let had_active = rec
                    .domains
                    .iter()
                    .any(|d| solid_hosted_common::normalize_domain_key(d) == clean);
                let had_pending = rec
                    .pending_domains
                    .iter()
                    .any(|d| solid_hosted_common::normalize_domain_key(d) == clean);
                if !had_active && !had_pending {
                    return Some(json_resp(
                        404,
                        r#"{"error":"domain is not attached to this app"}"#,
                    ));
                }
                rec.domains
                    .retain(|d| solid_hosted_common::normalize_domain_key(d) != clean);
                rec.pending_domains
                    .retain(|d| solid_hosted_common::normalize_domain_key(d) != clean);
                rec.reconcile_default_domain_redirect();
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_tenant(&rec).await {
                        tracing::error!("custom domain removal persistence failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary control-plane store error"}"#,
                        ));
                    }
                    let _ = store.release_domain_lock(&clean, &rec.tenant_id).await;
                    let _ = store.delete_custom_hostname(&clean).await;
                }
                daemon
                    .cleanup_cloudflare_custom_hostname_best_effort(&clean)
                    .await;
                daemon.cloudflare_saas.remove_record(&clean);
                daemon.registry.upsert_tenant(rec.clone());
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "removed": true,
                        "hostname": clean,
                        "domains": rec.domains,
                        "pending_domains": rec.pending_domains,
                        "default_domain_routing_enabled": rec.active_default_domain_redirect_target().is_none(),
                        "redirect_default_domain_to": rec.active_default_domain_redirect_target()
                    })
                    .to_string(),
                ));
            }
            ("domains/verify", &hyper::Method::POST) => {
                if ctx.trial_scoped {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Trial-scoped agent credentials cannot modify custom domains."}"#,
                    ));
                }
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize, Default)]
                struct VerifyDomReq {
                    #[serde(default)]
                    hostname: Option<String>,
                }
                let req: VerifyDomReq = if body.is_empty() {
                    VerifyDomReq::default()
                } else {
                    match serde_json::from_slice(&body) {
                        Ok(v) => v,
                        Err(_) => return Some(json_resp(400, r#"{"error":"invalid JSON"}"#)),
                    }
                };
                let targets: Vec<String> = if let Some(h) = req
                    .hostname
                    .as_deref()
                    .map(solid_hosted_common::normalize_domain_key)
                    .filter(|s| !s.is_empty())
                {
                    let belongs = rec
                        .pending_domains
                        .iter()
                        .chain(rec.domains.iter())
                        .any(|d| solid_hosted_common::normalize_domain_key(d) == h);
                    if !belongs {
                        return Some(json_resp(
                            404,
                            r#"{"error":"domain is not attached to this app"}"#,
                        ));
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
                let custom_hostnames = daemon.cloudflare_saas.list_for_tenant(&latest.tenant_id);
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "app_id": latest.tenant_id,
                        "cloudflare_sync_configured": daemon.cloudflare_api.is_some(),
                        "domains": latest.domains,
                        "pending_domains": latest.pending_domains,
                        "promoted": promoted,
                        "custom_hostnames": custom_hostnames,
                        "errors": errors
                    })
                    .to_string(),
                ));
            }
            ("domains/default-routing", &hyper::Method::PUT)
            | ("domains/default-routing", &hyper::Method::POST) => {
                if ctx.trial_scoped {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Trial-scoped agent credentials cannot modify domain routing settings."}"#,
                    ));
                }
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize, Default)]
                struct DefaultRoutingReq {
                    /// Set `false` to disable direct routing on the default `*.grexie.dev` /
                    /// `*.solid.grexie.com` subdomain and 308-redirect requests to a custom domain.
                    #[serde(default)]
                    default_domain_routing_enabled: Option<bool>,
                    /// Optional explicit active custom domain to redirect to (defaults to first active custom domain).
                    #[serde(default)]
                    target_domain: Option<String>,
                    /// Shorthand alias: `Some("example.com")` redirects to that domain; `Some("")` re-enables direct routing.
                    #[serde(default)]
                    redirect_to: Option<String>,
                }
                let Ok(req) = serde_json::from_slice::<DefaultRoutingReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid default-routing JSON"}"#));
                };

                let disable_direct = match (
                    req.default_domain_routing_enabled,
                    req.redirect_to.as_deref().map(str::trim),
                ) {
                    (Some(true), _) => false,
                    (Some(false), _) => true,
                    (None, Some("")) => false,
                    (None, Some(_)) => true,
                    (None, None) => req
                        .target_domain
                        .as_deref()
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false),
                };

                if !disable_direct {
                    rec.redirect_default_domain_to = None;
                } else {
                    let active_custom = rec.active_custom_domains();
                    if active_custom.is_empty() {
                        return Some(json_resp(
                            400,
                            r#"{"error":"Attach and verify at least one active custom domain before disabling direct default-subdomain routing."}"#,
                        ));
                    }
                    let requested = req
                        .target_domain
                        .as_deref()
                        .or(req.redirect_to.as_deref())
                        .map(solid_hosted_common::normalize_domain_key)
                        .filter(|s| !s.is_empty());
                    let chosen = match requested {
                        Some(ref dom) => {
                            if !active_custom.iter().any(|d| d == dom) {
                                return Some(json_resp(
                                    400,
                                    &serde_json::json!({
                                        "error": format!("Target redirect domain '{dom}' must be an active, verified custom domain on this app."),
                                        "active_custom_domains": active_custom
                                    })
                                    .to_string(),
                                ));
                            }
                            dom.clone()
                        }
                        None => active_custom[0].clone(),
                    };
                    rec.redirect_default_domain_to = Some(chosen);
                }

                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_tenant(&rec).await {
                        tracing::error!("default domain routing update failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary control-plane store error"}"#,
                        ));
                    }
                }
                daemon.registry.upsert_tenant(rec.clone());
                let target = rec.active_default_domain_redirect_target();
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "app_id": rec.tenant_id,
                        "default_domain_routing_enabled": target.is_none(),
                        "redirect_default_domain_to": target
                    })
                    .to_string(),
                ));
            }
            ("settings", &hyper::Method::PUT)
            | ("settings", &hyper::Method::PATCH)
            | ("settings", &hyper::Method::POST) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize, Default)]
                struct AppSettingsReq {
                    #[serde(default)]
                    expose_solid_hosted_header: Option<bool>,
                    #[serde(default)]
                    enable_health_ws_endpoint: Option<bool>,
                    #[serde(default)]
                    allow_egress_tunnel: Option<bool>,
                }
                let Ok(req) = serde_json::from_slice::<AppSettingsReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid app settings JSON"}"#));
                };
                if let Some(v) = req.expose_solid_hosted_header {
                    rec.expose_solid_hosted_header = v;
                }
                if let Some(v) = req.enable_health_ws_endpoint {
                    rec.enable_health_ws_endpoint = v;
                }
                if let Some(v) = req.allow_egress_tunnel {
                    rec.allow_egress_tunnel = v;
                }
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_tenant(&rec).await {
                        tracing::error!("app settings update failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary control-plane store error"}"#,
                        ));
                    }
                }
                daemon.registry.upsert_tenant(rec.clone());
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "app_id": rec.tenant_id,
                        "expose_solid_hosted_header": rec.expose_solid_hosted_header,
                        "enable_health_ws_endpoint": rec.enable_health_ws_endpoint,
                        "allow_egress_tunnel": rec.allow_egress_tunnel,
                        "health_stream_endpoint": rec.enable_health_ws_endpoint.then_some("ws://health.solid.internal/")
                    })
                    .to_string(),
                ));
            }
            ("health-stream", &hyper::Method::PUT)
            | ("health-stream", &hyper::Method::POST) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize, Default)]
                struct HealthStreamReq {
                    enabled: bool,
                    #[serde(default)]
                    allow_egress_tunnel: Option<bool>,
                }
                let Ok(req) = serde_json::from_slice::<HealthStreamReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid health stream JSON"}"#));
                };
                rec.enable_health_ws_endpoint = req.enabled;
                if let Some(eg) = req.allow_egress_tunnel {
                    rec.allow_egress_tunnel = eg;
                }
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_tenant(&rec).await {
                        tracing::error!("health stream update failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary control-plane store error"}"#,
                        ));
                    }
                }
                daemon.registry.upsert_tenant(rec.clone());
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "app_id": rec.tenant_id,
                        "enable_health_ws_endpoint": rec.enable_health_ws_endpoint,
                        "allow_egress_tunnel": rec.allow_egress_tunnel,
                        "endpoints": rec.enable_health_ws_endpoint.then(|| serde_json::json!({
                            "websocket": "ws://health.solid.internal/",
                            "snapshot_http": "http://health.solid.internal/snapshot",
                            "events_http": "http://health.solid.internal/events",
                            "connect_header": "X-Solid-WS-Health-Stream: 1"
                        }))
                    })
                    .to_string(),
                ));
            }
            ("debug/metrics", &hyper::Method::GET) => {
                let rt = daemon.get_or_init_tenant_runtime(&rec);
                let quotas = daemon.effective_quotas_for_tenant(&rec);
                let effective_pkg = daemon.effective_package_tier_for_tenant(&rec);
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "effective_package_tier": effective_pkg,
                        "runtime_quotas": quotas,
                        "metrics": rt.debug_hub.metrics(),
                        "recent_events": rt.debug_hub.recent_events(0, 50)
                    })
                    .to_string(),
                ));
            }
            ("", &hyper::Method::DELETE) => {
                return Some(json_resp(
                    403,
                    r#"{"error":"Deleting an app requires fresh WebAuthn Passkey approval. Initiate via POST /api/apps/<app_id>/delete/request or confirm with your Passkey in the Solid Hosted console."}"#,
                ));
            }
            ("delete/request", &hyper::Method::POST) => {
                let source = if headers.get("authorization").is_some() {
                    "mcp"
                } else {
                    "dashboard"
                };
                return Some(
                    match daemon.create_delete_app_approval(&ctx, app_id, source).await {
                        Ok(approval) => {
                            json_resp(201, &daemon.delete_approval_json(&approval).to_string())
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let code = if msg.starts_with("forbidden") {
                                403
                            } else if msg.contains("not found") {
                                404
                            } else {
                                400
                            };
                            json_resp(code, &serde_json::json!({"error": msg}).to_string())
                        }
                    },
                );
            }
            _ => {}
        }
    }

    // 5b. Passkey-Gated App Deletion Approvals (used by BOTH dashboard and MCP approval links)
    if let Some(rest) = path.strip_prefix("/api/delete-approvals/") {
        let (approval_id, sub) = rest.split_once('/').unwrap_or((rest, ""));
        if !approval_id.is_empty() {
            if sub.is_empty() && method == hyper::Method::GET {
                let Some(approval) = daemon.load_delete_app_approval(approval_id).await else {
                    return Some(json_resp(404, r#"{"error":"delete approval not found"}"#));
                };
                let Some(ctx) = resolve_caller(daemon, headers).await else {
                    return Some(json_resp(
                        200,
                        &serde_json::json!({
                            "approval_id": approval.approval_id,
                            "status": "auth_required",
                            "message": "Sign in with your Passkey to review and confirm this app deletion request."
                        })
                        .to_string(),
                    ));
                };
                if approval.org_id != ctx.org.account_id {
                    return Some(json_resp(403, r#"{"error":"forbidden"}"#));
                }
                return Some(json_resp(
                    200,
                    &daemon.delete_approval_json(&approval).to_string(),
                ));
            }

            let ctx = match require_caller_or_401(daemon, headers).await {
                Ok(c) => c,
                Err(r) => return Some(r),
            };
            match (sub, method) {
                ("options", &hyper::Method::POST) => {
                    return Some(
                        match daemon.begin_delete_app_passkey_options(&ctx, approval_id).await {
                            Ok(opts) => json_resp(200, &opts.to_string()),
                            Err(e) => {
                                let msg = e.to_string();
                                let code = if msg.starts_with("forbidden") {
                                    403
                                } else if msg.contains("not found") {
                                    404
                                } else {
                                    400
                                };
                                json_resp(code, &serde_json::json!({"error": msg}).to_string())
                            }
                        },
                    );
                }
                ("confirm", &hyper::Method::POST) => {
                    let Ok(req) = serde_json::from_slice::<LoginVerifyReq>(&body) else {
                        return Some(json_resp(
                            400,
                            r#"{"error":"invalid WebAuthn assertion JSON"}"#,
                        ));
                    };
                    return Some(
                        match daemon
                            .confirm_delete_app_with_passkey(&ctx, approval_id, &req)
                            .await
                        {
                            Ok(res) => json_resp(200, &res.to_string()),
                            Err(e) => {
                                let msg = e.to_string();
                                let code = if msg.starts_with("forbidden") {
                                    403
                                } else if msg.contains("not found") {
                                    404
                                } else {
                                    400
                                };
                                json_resp(code, &serde_json::json!({"error": msg}).to_string())
                            }
                        },
                    );
                }
                ("cancel", &hyper::Method::POST) => {
                    return Some(
                        match daemon.cancel_delete_app_approval(&ctx, approval_id).await {
                            Ok(res) => json_resp(200, &res.to_string()),
                            Err(e) => {
                                let msg = e.to_string();
                                let code = if msg.starts_with("forbidden") {
                                    403
                                } else if msg.contains("not found") {
                                    404
                                } else {
                                    400
                                };
                                json_resp(code, &serde_json::json!({"error": msg}).to_string())
                            }
                        },
                    );
                }
                _ => {}
            }
        }
    }

    // 6. Multi-Service Stacks (`solid-stack.yml` atomic deploy / rollback / S3 volumes / vnet)
    if path == "/api/stacks" {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        if method == hyper::Method::GET {
            let stacks: Vec<serde_json::Value> = daemon
                .stacks
                .list_for_org(&ctx.org.account_id)
                .iter()
                .map(|s| crate::stacks::stack_detail_json(s, daemon))
                .collect();
            return Some(json_resp(
                200,
                &serde_json::json!({ "stacks": stacks }).to_string(),
            ));
        }
    }

    if path == "/api/stacks/deploy/prepare" && method == hyper::Method::POST {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        let Ok(req) = serde_json::from_slice::<crate::stacks::StackDeployRequest>(&body) else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid StackDeployRequest JSON"}"#,
            ));
        };
        return Some(match crate::stacks::prepare_stack_deploy(daemon, &ctx, req).await {
            Ok((_, info)) => json_resp(200, &info.to_string()),
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.starts_with("forbidden") || msg.contains("Trial apps use only") {
                    403
                } else if msg.contains("payment required") {
                    402
                } else {
                    400
                };
                json_resp(code, &serde_json::json!({"error": msg}).to_string())
            }
        });
    }

    if path == "/api/stacks/deploy" && method == hyper::Method::POST {
        let ctx = match require_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        let Ok(req) = serde_json::from_slice::<crate::stacks::StackDeployRequest>(&body) else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid StackDeployRequest JSON"}"#,
            ));
        };
        return Some(match crate::stacks::deploy_stack_oneshot(daemon, &ctx, req).await {
            Ok(val) => json_resp(200, &val.to_string()),
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.starts_with("forbidden") || msg.contains("Trial apps use only") {
                    403
                } else if msg.contains("payment required") {
                    402
                } else {
                    400
                };
                json_resp(code, &serde_json::json!({"error": msg}).to_string())
            }
        });
    }

    if let Some(rest) = path.strip_prefix("/api/stacks/tx/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 4 && parts[1] == "upload" {
            if method == hyper::Method::POST || method == hyper::Method::PUT {
                let (tx_id, svc_name, ticket) = (parts[0], parts[2], parts[3]);
                if let Err((status, msg)) =
                    crate::stacks::verify_stack_upload_ticket(daemon, tx_id, svc_name, ticket).await
                {
                    return Some(json_resp(
                        status,
                        &serde_json::json!({"error": msg}).to_string(),
                    ));
                }
                if body.is_empty() {
                    return Some(json_resp(400, r#"{"error":"empty .solid upload body"}"#));
                }
                return Some(
                    match crate::stacks::stage_stack_service_binary(daemon, tx_id, svc_name, body)
                        .await
                    {
                        Ok(sha) => json_resp(
                            200,
                            &serde_json::json!({
                                "tx_id": tx_id,
                                "service": svc_name,
                                "sha256": sha,
                                "status": "staged"
                            })
                            .to_string(),
                        ),
                        Err(e) => json_resp(
                            400,
                            &serde_json::json!({"error": e.to_string()}).to_string(),
                        ),
                    },
                );
            }
        }

        if parts.len() == 2 && parts[1] == "commit" && method == hyper::Method::POST {
            let ctx = match require_caller_or_401(daemon, headers).await {
                Ok(c) => c,
                Err(r) => return Some(r),
            };
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
            }
            return Some(
                match crate::stacks::commit_stack_tx(daemon, &ctx.org.account_id, parts[0]).await {
                    Ok(summary) => json_resp(200, &serde_json::to_string(&summary).unwrap()),
                    Err(e) => {
                        let msg = e.to_string();
                        let code = if msg.contains("forbidden") {
                            403
                        } else if msg.contains("payment required") {
                            402
                        } else {
                            400
                        };
                        json_resp(code, &serde_json::json!({"error": msg}).to_string())
                    }
                },
            );
        }

        if parts.len() == 2 && parts[1] == "abort" && method == hyper::Method::POST {
            let ctx = match require_caller_or_401(daemon, headers).await {
                Ok(c) => c,
                Err(r) => return Some(r),
            };
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
            }
            return Some(
                match crate::stacks::abort_stack_tx(daemon, &ctx.org.account_id, parts[0]).await {
                    Ok(cleaned) => json_resp(
                        200,
                        &serde_json::json!({
                            "aborted": true,
                            "tx_id": parts[0],
                            "rolled_back_staged_releases": cleaned
                        })
                        .to_string(),
                    ),
                    Err(e) => {
                        let msg = e.to_string();
                        let code = if msg.starts_with("forbidden") { 403 } else { 400 };
                        json_resp(code, &serde_json::json!({"error": msg}).to_string())
                    }
                },
            );
        }
    }

    if let Some(rest) = path.strip_prefix("/api/stacks/") {
        if let Some(stack_ref) = rest.strip_suffix("/health") {
            if !stack_ref.is_empty() && !stack_ref.contains('/') && method == hyper::Method::GET {
                let ctx = match require_caller_or_401(daemon, headers).await {
                    Ok(c) => c,
                    Err(r) => return Some(r),
                };
                let Some(stack) = daemon
                    .stacks
                    .get_stack(stack_ref)
                    .filter(|s| s.org_id == ctx.org.account_id)
                    .or_else(|| daemon.stacks.find_by_org_and_name(&ctx.org.account_id, stack_ref))
                else {
                    return Some(json_resp(404, r#"{"error":"stack not found"}"#));
                };
                let mut services = serde_json::Map::new();
                let mut any_issue = false;
                let mut any_sidecar = false;
                for (svc_name, svc) in &stack.services {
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
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "stack_id": stack.stack_id,
                        "name": stack.name,
                        "version": stack.version,
                        "status": overall,
                        "health_webhook": stack.health_webhook_views().into_iter().next(),
                        "health_webhooks": stack.health_webhook_views(),
                        "services": services,
                    })
                    .to_string(),
                ));
            }
        }
        let stack_wh_match: Option<(&str, Option<&str>)> =
            if let Some(sr) = rest.strip_suffix("/health-webhook") {
                Some((sr, None))
            } else if let Some(sr) = rest.strip_suffix("/health-webhooks") {
                Some((sr, None))
            } else if let Some((sr, wid)) = rest.split_once("/health-webhooks/") {
                Some((sr, Some(wid)))
            } else if let Some((sr, wid)) = rest.split_once("/health-webhook/") {
                Some((sr, Some(wid)))
            } else {
                None
            };
        if let Some((stack_ref, path_wid)) = stack_wh_match {
            if !stack_ref.is_empty()
                && !stack_ref.contains('/')
                && path_wid.map(|w| !w.is_empty() && !w.contains('/')).unwrap_or(true)
            {
                let ctx = match require_webhook_caller_or_401(daemon, headers).await {
                    Ok(c) => c,
                    Err(r) => return Some(r),
                };
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(
                        403,
                        r#"{"error":"Developer, Manager, or Owner role required"}"#,
                    ));
                }
                let Some(mut stack) = daemon
                    .stacks
                    .get_stack(stack_ref)
                    .filter(|s| s.org_id == ctx.org.account_id)
                    .or_else(|| daemon.stacks.find_by_org_and_name(&ctx.org.account_id, stack_ref))
                else {
                    return Some(json_resp(404, r#"{"error":"stack not found"}"#));
                };
                if let Some(bound) = ctx.bound_app_id.as_deref() {
                    let expected = format!("stack:{}", stack.stack_id);
                    if bound != expected {
                        return Some(json_resp(
                            403,
                            r#"{"error":"forbidden: token is bound to a different app or stack"}"#,
                        ));
                    }
                }
                let mut saved_view = None;
                let mut removed_views = Vec::new();
                if method == hyper::Method::DELETE {
                    #[derive(serde::Deserialize, Default)]
                    struct DelReq {
                        #[serde(default)]
                        webhook_id: Option<String>,
                        #[serde(default)]
                        url: Option<String>,
                        #[serde(default)]
                        name: Option<String>,
                    }
                    let parsed = serde_json::from_slice::<DelReq>(&body).unwrap_or_default();
                    let selector = path_wid
                        .or_else(|| parsed.webhook_id.as_deref())
                        .or_else(|| parsed.url.as_deref())
                        .or_else(|| parsed.name.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    removed_views = stack
                        .remove_health_webhook(selector)
                        .iter()
                        .map(|w| w.public_view())
                        .collect();
                } else if (method == hyper::Method::PUT || method == hyper::Method::POST)
                    && path_wid.is_none()
                {
                    #[derive(serde::Deserialize, Default)]
                    struct StackWebhookReq {
                        #[serde(default)]
                        webhook_id: Option<String>,
                        #[serde(default)]
                        name: Option<String>,
                        #[serde(default)]
                        url: Option<String>,
                        #[serde(default)]
                        headers: BTreeMap<String, String>,
                        #[serde(default)]
                        secret: Option<String>,
                        #[serde(default)]
                        clear: bool,
                        #[serde(default)]
                        all: bool,
                    }
                    if body.iter().all(|b| b.is_ascii_whitespace()) {
                        return Some(json_resp(
                            400,
                            r#"{"error":"request body is required; provide {\"url\":\"https://...\"} to add or update a webhook, or use DELETE to remove webhooks"}"#,
                        ));
                    }
                    let Ok(req) = serde_json::from_slice::<StackWebhookReq>(&body) else {
                        return Some(json_resp(400, r#"{"error":"invalid health webhook JSON"}"#));
                    };
                    let raw_url = req.url.as_deref().map(str::trim).unwrap_or("");
                    if req.clear {
                        let selector = req
                            .webhook_id
                            .as_deref()
                            .or(req.name.as_deref())
                            .or((!raw_url.is_empty()).then_some(raw_url))
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if selector.is_none() && !req.all {
                            return Some(json_resp(
                                400,
                                r#"{"error":"provide webhook_id, name, or url to remove a specific webhook, or pass \"all\": true (or use DELETE) to remove all webhooks"}"#,
                            ));
                        }
                        removed_views = stack
                            .remove_health_webhook(selector)
                            .iter()
                            .map(|w| w.public_view())
                            .collect();
                    } else if raw_url.is_empty() {
                        return Some(json_resp(
                            400,
                            r#"{"error":"webhook url is required; use DELETE /api/stacks/:id/health-webhooks/:webhook_id (or DELETE /api/stacks/:id/health-webhooks) to remove webhooks"}"#,
                        ));
                    } else {
                        let clean_name = match crate::health_sidecar::validate_webhook_name(
                            req.name.as_deref(),
                        ) {
                            Ok(n) => n,
                            Err(msg) => {
                                return Some(json_resp(
                                    400,
                                    &serde_json::json!({"error": msg}).to_string(),
                                ))
                            }
                        };
                        let allow_lb = daemon
                            .allow_loopback_health_webhooks
                            .load(std::sync::atomic::Ordering::Relaxed);
                        match crate::health_sidecar::validate_health_webhook_config(
                            req.url.as_deref().unwrap_or(""),
                            &req.headers,
                            req.secret.as_deref(),
                            allow_lb,
                        )
                        .await
                        {
                            Ok(mut cfg) => {
                                cfg.name = clean_name;
                                if let Some(wid) = req
                                    .webhook_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    cfg.webhook_id = wid.to_string();
                                }
                                match stack.upsert_health_webhook(cfg) {
                                    Ok(saved) => saved_view = Some(saved.public_view()),
                                    Err(msg) => {
                                        return Some(json_resp(
                                            400,
                                            &serde_json::json!({"error": msg}).to_string(),
                                        ))
                                    }
                                }
                            }
                            Err(msg) => {
                                return Some(json_resp(
                                    400,
                                    &serde_json::json!({"error": msg}).to_string(),
                                ))
                            }
                        }
                    }
                } else {
                    return Some(json_resp(405, r#"{"error":"method not allowed"}"#));
                }
                stack.updated_at_epoch_s = now_epoch_s();
                daemon.stacks.upsert_stack(stack.clone());
                if let Some(store) = &daemon.control_store {
                    if let Err(e) = store.save_stack(&stack).await {
                        return Some(json_resp(
                            500,
                            &serde_json::json!({"error": e.to_string()}).to_string(),
                        ));
                    }
                }
                let views = stack.health_webhook_views();
                return Some(json_resp(
                    200,
                    &serde_json::json!({
                        "stack_id": stack.stack_id,
                        "name": stack.name,
                        "webhook": saved_view.or_else(|| views.first().cloned()),
                        "webhooks": views,
                        "removed_count": removed_views.len(),
                        "removed": removed_views,
                    })
                    .to_string(),
                ));
            }
        }
        if let Some(stack_ref) = rest.strip_suffix("/delete/request") {
            if !stack_ref.is_empty() && !stack_ref.contains('/') && method == hyper::Method::POST {
                let ctx = match require_caller_or_401(daemon, headers).await {
                    Ok(c) => c,
                    Err(r) => return Some(r),
                };
                let source = if headers.get("authorization").is_some() {
                    "mcp"
                } else {
                    "dashboard"
                };
                return Some(
                    match daemon
                        .create_delete_stack_approval(&ctx, stack_ref, source)
                        .await
                    {
                        Ok(approval) => {
                            json_resp(201, &daemon.delete_approval_json(&approval).to_string())
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let code = if msg.starts_with("forbidden") {
                                403
                            } else if msg.contains("not found") {
                                404
                            } else {
                                400
                            };
                            json_resp(code, &serde_json::json!({"error": msg}).to_string())
                        }
                    },
                );
            }
        }
        let stack_ref = rest;
        if !stack_ref.is_empty() && !stack_ref.contains('/') {
            let ctx = match require_caller_or_401(daemon, headers).await {
                Ok(c) => c,
                Err(r) => return Some(r),
            };
            if method == hyper::Method::GET {
                let found = daemon
                    .stacks
                    .get_stack(stack_ref)
                    .filter(|s| s.org_id == ctx.org.account_id)
                    .or_else(|| {
                        daemon
                            .stacks
                            .find_by_org_and_name(&ctx.org.account_id, stack_ref)
                    });
                return Some(match found {
                    Some(s) => {
                        json_resp(200, &crate::stacks::stack_detail_json(&s, daemon).to_string())
                    }
                    None => json_resp(404, r#"{"error":"stack not found"}"#),
                });
            }
            if method == hyper::Method::DELETE {
                return Some(json_resp(
                    403,
                    r#"{"error":"Deleting a stack requires fresh WebAuthn Passkey approval. Initiate via POST /api/stacks/<stack_id>/delete/request or confirm with your Passkey in the Solid Hosted console."}"#,
                ));
            }
        }
    }

    // Organisation-wide multi-provider health & lifecycle webhooks:
    // - `POST`/`PUT /api/org/health-webhook` or `/api/org/health-webhooks` (add or update a provider)
    // - `DELETE /api/org/health-webhook` or `/api/org/health-webhooks` or `/api/org/health-webhooks/:webhook_id`
    // Accepts normal org callers (Developer+) AND org-scoped ephemeral `webhooks:write` tokens.
    let org_wh_path_wid: Option<Option<&str>> =
        if path == "/api/org/health-webhook" || path == "/api/org/health-webhooks" {
            Some(None)
        } else if let Some(wid) = path
            .strip_prefix("/api/org/health-webhooks/")
            .or_else(|| path.strip_prefix("/api/org/health-webhook/"))
            .filter(|w| !w.is_empty() && !w.contains('/'))
        {
            Some(Some(wid))
        } else {
            None
        };
    if let Some(path_wid) = org_wh_path_wid {
        if matches!(
            method,
            &hyper::Method::PUT | &hyper::Method::POST | &hyper::Method::DELETE
        ) {
            let ctx = match require_webhook_caller_or_401(daemon, headers).await {
                Ok(c) => c,
                Err(r) => return Some(r),
            };
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Some(json_resp(
                    403,
                    r#"{"error":"Developer, Manager, or Owner role required"}"#,
                ));
            }
            if ctx.bound_app_id.is_some() {
                return Some(json_resp(
                    403,
                    r#"{"error":"forbidden: single-app or single-stack scoped token cannot modify organisation-wide webhooks"}"#,
                ));
            }

            enum OrgWhOp {
                Upsert(solid_hosted_common::HealthWebhookConfig),
                Remove(Option<String>),
            }

            let op = if method == hyper::Method::DELETE {
                #[derive(serde::Deserialize, Default)]
                struct DelReq {
                    #[serde(default)]
                    webhook_id: Option<String>,
                    #[serde(default)]
                    url: Option<String>,
                    #[serde(default)]
                    name: Option<String>,
                }
                let parsed = serde_json::from_slice::<DelReq>(&body).unwrap_or_default();
                let sel = path_wid
                    .or_else(|| parsed.webhook_id.as_deref())
                    .or_else(|| parsed.url.as_deref())
                    .or_else(|| parsed.name.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                OrgWhOp::Remove(sel)
            } else if path_wid.is_none() {
                #[derive(serde::Deserialize, Default)]
                struct OrgWebhookReq {
                    #[serde(default)]
                    webhook_id: Option<String>,
                    #[serde(default)]
                    name: Option<String>,
                    #[serde(default)]
                    url: Option<String>,
                    #[serde(default)]
                    headers: BTreeMap<String, String>,
                    #[serde(default)]
                    secret: Option<String>,
                    #[serde(default)]
                    clear: bool,
                    #[serde(default)]
                    all: bool,
                }
                if body.iter().all(|b| b.is_ascii_whitespace()) {
                    return Some(json_resp(
                        400,
                        r#"{"error":"request body is required; provide {\"url\":\"https://...\"} to add or update a webhook, or use DELETE to remove webhooks"}"#,
                    ));
                }
                let Ok(req) = serde_json::from_slice::<OrgWebhookReq>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid health webhook JSON"}"#));
                };
                let raw_url = req.url.as_deref().map(str::trim).unwrap_or("");
                if req.clear {
                    let sel = req
                        .webhook_id
                        .as_deref()
                        .or(req.name.as_deref())
                        .or((!raw_url.is_empty()).then_some(raw_url))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    if sel.is_none() && !req.all {
                        return Some(json_resp(
                            400,
                            r#"{"error":"provide webhook_id, name, or url to remove a specific webhook, or pass \"all\": true (or use DELETE) to remove all webhooks"}"#,
                        ));
                    }
                    OrgWhOp::Remove(sel)
                } else if raw_url.is_empty() {
                    return Some(json_resp(
                        400,
                        r#"{"error":"webhook url is required; use DELETE /api/org/health-webhooks/:webhook_id (or DELETE /api/org/health-webhooks) to remove webhooks"}"#,
                    ));
                } else {
                    let clean_name = match crate::health_sidecar::validate_webhook_name(
                        req.name.as_deref(),
                    ) {
                        Ok(n) => n,
                        Err(e) => {
                            return Some(json_resp(
                                400,
                                &serde_json::json!({"error": e}).to_string(),
                            ));
                        }
                    };
                    let allow_lb = daemon
                        .allow_loopback_health_webhooks
                        .load(std::sync::atomic::Ordering::Relaxed);
                    match crate::health_sidecar::validate_health_webhook_config(
                        raw_url,
                        &req.headers,
                        req.secret.as_deref(),
                        allow_lb,
                    )
                    .await
                    {
                        Ok(mut cfg) => {
                            cfg.name = clean_name;
                            if let Some(wid) = req
                                .webhook_id
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                cfg.webhook_id = wid.to_string();
                            }
                            OrgWhOp::Upsert(cfg)
                        }
                        Err(e) => {
                            return Some(json_resp(
                                400,
                                &serde_json::json!({"error": e}).to_string(),
                            ));
                        }
                    }
                }
            } else {
                return Some(json_resp(405, r#"{"error":"method not allowed"}"#));
            };

            let mut saved_view = None;
            let mut removed_views = Vec::new();
            let updated_org = if let Some(store) = &daemon.control_store {
                let mut saved_out = None;
                let mut removed_out = Vec::new();
                let res = store
                    .update_account_cas(&ctx.org.account_id, |acc| {
                        match &op {
                            OrgWhOp::Upsert(cfg) => {
                                let saved = acc
                                    .upsert_health_webhook(cfg.clone())
                                    .map_err(|e| anyhow::anyhow!("validation:{e}"))?;
                                saved_out = Some(saved.public_view());
                            }
                            OrgWhOp::Remove(sel) => {
                                removed_out = acc
                                    .remove_health_webhook(sel.as_deref())
                                    .iter()
                                    .map(|w| w.public_view())
                                    .collect();
                            }
                        }
                        Ok(())
                    })
                    .await;
                saved_view = saved_out;
                removed_views = removed_out;
                match res {
                    Ok(Some(acc)) => acc,
                    Ok(None) => return Some(json_resp(404, r#"{"error":"organisation not found"}"#)),
                    Err(e) => {
                        let msg = e.to_string();
                        if let Some(val_err) = msg.strip_prefix("validation:") {
                            return Some(json_resp(
                                400,
                                &serde_json::json!({"error": val_err}).to_string(),
                            ));
                        }
                        tracing::error!("save org health webhook failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"Temporary control-plane persistence error."}"#,
                        ));
                    }
                }
            } else {
                let Some(mut acc) = daemon.accounts.get_account(&ctx.org.account_id) else {
                    return Some(json_resp(404, r#"{"error":"organisation not found"}"#));
                };
                match op {
                    OrgWhOp::Upsert(cfg) => match acc.upsert_health_webhook(cfg) {
                        Ok(saved) => saved_view = Some(saved.public_view()),
                        Err(e) => {
                            return Some(json_resp(
                                400,
                                &serde_json::json!({"error": e}).to_string(),
                            ));
                        }
                    },
                    OrgWhOp::Remove(sel) => {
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
            return Some(json_resp(
                200,
                &serde_json::json!({
                    "org_id": ctx.org.account_id,
                    "webhook": saved_view.or_else(|| views.first().cloned()),
                    "webhooks": views,
                    "removed_count": removed_views.len(),
                    "removed": removed_views,
                })
                .to_string(),
            ));
        }
    }

    // Ephemeral webhook token revocation (self-revoke with the ephemeral Bearer token itself,
    // or revoke by `token_id` as an authenticated org member).
    if (path == "/api/webhooks/tokens/revoke" && method == hyper::Method::POST)
        || (path == "/api/webhooks/tokens/current" && method == hyper::Method::DELETE)
    {
        let ctx = match require_webhook_caller_or_401(daemon, headers).await {
            Ok(c) => c,
            Err(r) => return Some(r),
        };
        #[derive(serde::Deserialize, Default)]
        struct RevokeReq {
            #[serde(default)]
            token_id: Option<String>,
        }
        let parsed = serde_json::from_slice::<RevokeReq>(&body).unwrap_or_default();
        let target_token_id = if is_webhook_only_token(&ctx) {
            match ctx.token_id.clone() {
                Some(tid) => tid,
                None => return Some(json_resp(400, r#"{"error":"no active token to revoke"}"#)),
            }
        } else if let Some(tid) = parsed
            .token_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            tid.to_string()
        } else {
            return Some(json_resp(400, r#"{"error":"token_id is required"}"#));
        };

        // CLOUD-009: Enforce RBAC (`prepare_revoke_mcp_token_checked`) AND strict
        // `["webhooks:write"]` scope on the target token before mutating DynamoDB or RAM!
        let revoked_rec = match daemon
            .accounts
            .prepare_revoke_webhook_token_checked(&ctx, &target_token_id)
        {
            Ok(Some(rec)) => rec,
            Ok(None) => return Some(json_resp(404, r#"{"error":"webhook token not found"}"#)),
            Err(msg) => {
                return Some(json_resp(
                    403,
                    &serde_json::json!({ "error": msg }).to_string(),
                ));
            }
        };
        if let Some(store) = &daemon.control_store {
            if let Err(e) = store.delete_mcp_token(&revoked_rec.token_sha256).await {
                tracing::error!("delete_mcp_token during webhook token revoke failed: {e:#}");
                return Some(json_resp(
                    503,
                    r#"{"error":"Temporary control-plane persistence error while revoking token."}"#,
                ));
            }
        }
        daemon
            .oauth
            .unbind_mcp_session_by_token_sha256(&revoked_rec.token_sha256);
        daemon.accounts.remove_mcp_token(&revoked_rec.token_sha256);
        return Some(json_resp(
            200,
            &serde_json::json!({
                "revoked": true,
                "token_id": target_token_id
            })
            .to_string(),
        ));
    }

    None
}

pub const SCOPE_WEBHOOKS_WRITE: &str = "webhooks:write";

/// Returns `true` when `ctx` was authenticated via a narrow ephemeral webhook token
/// (`scopes == ["webhooks:write"]`). Such tokens are strictly isolated to health-webhook
/// configuration/clearing endpoints and self-revocation.
pub(crate) fn is_webhook_only_token(ctx: &AuthContext) -> bool {
    match ctx.scopes.as_deref() {
        Some(scopes) if !scopes.is_empty() => scopes.iter().all(|s| s == SCOPE_WEBHOOKS_WRITE),
        _ => false,
    }
}

/// Detailed authentication resolution distinguishing normal unauthenticated requests from
/// connections terminated due to 3 months (90 days) of inactivity.
pub enum CallerResolution {
    Authenticated(AuthContext),
    InactiveTerminated,
    Unauthenticated,
}

async fn require_caller_or_401(
    daemon: &SolidDaemon,
    headers: &hyper::HeaderMap,
) -> Result<AuthContext, hyper::Response<Full<Bytes>>> {
    match resolve_caller_detailed(daemon, headers).await {
        CallerResolution::Authenticated(ctx) => {
            if is_webhook_only_token(&ctx) {
                return Err(json_resp(
                    403,
                    r#"{"error":"forbidden: ephemeral webhook token can only configure or clear health webhooks"}"#,
                ));
            }
            Ok(ctx)
        }
        CallerResolution::InactiveTerminated => Err(json_resp(
            401,
            r#"{"error":"This connection was terminated after 3 months of inactivity. Please reconnect.","code":"connection_inactive_terminated"}"#,
        )),
        CallerResolution::Unauthenticated => Err(json_resp(401, r#"{"error":"unauthorised"}"#)),
    }
}

async fn require_webhook_caller_or_401(
    daemon: &SolidDaemon,
    headers: &hyper::HeaderMap,
) -> Result<AuthContext, hyper::Response<Full<Bytes>>> {
    match resolve_caller_detailed(daemon, headers).await {
        CallerResolution::Authenticated(ctx) => Ok(ctx),
        CallerResolution::InactiveTerminated => Err(json_resp(
            401,
            r#"{"error":"This connection was terminated after 3 months of inactivity. Please reconnect.","code":"connection_inactive_terminated"}"#,
        )),
        CallerResolution::Unauthenticated => Err(json_resp(401, r#"{"error":"unauthorised"}"#)),
    }
}

async fn validate_mcp_token_hash_at(
    daemon: &SolidDaemon,
    hash: &str,
    now_s: u64,
) -> CallerResolution {
    if let Some(store) = &daemon.control_store {
        let locally_known = daemon.accounts.has_mcp_token(hash);
        if !locally_known && (daemon.is_auth_miss_cached(hash) || !daemon.allow_auth_ddb_lookup())
        {
            return CallerResolution::Unauthenticated;
        }
        match store.load_mcp_token_into_store(hash, &daemon.accounts).await {
            Ok(true) => {}
            Ok(false) => {
                daemon.record_auth_miss(hash);
                return CallerResolution::Unauthenticated;
            }
            Err(e) => {
                tracing::warn!("strongly-consistent MCP token validation failed: {e:#}");
                return CallerResolution::Unauthenticated;
            }
        }
    }
    match daemon.accounts.resolve_mcp_auth_checked(hash, now_s) {
        McpAuthOutcome::Valid {
            ctx,
            should_persist_touch,
            updated_token,
        } => {
            if should_persist_touch {
                if let Some(store) = &daemon.control_store {
                    let _ = store.save_mcp_token_touch(&updated_token).await;
                }
            }
            if let Some(ref cid) = updated_token.bound_client_id {
                crate::oauth::touch_oauth_client_if_dynamic(daemon, cid, now_s).await;
            }
            CallerResolution::Authenticated(ctx)
        }
        McpAuthOutcome::InactiveExpired { removed_token } => {
            daemon
                .oauth
                .unbind_mcp_session_by_token_sha256(&removed_token.token_sha256);
            if let Some(store) = &daemon.control_store {
                let _ = store.delete_mcp_token(&removed_token.token_sha256).await;
            }
            if let Some(ref cid) = removed_token.bound_client_id {
                if !daemon.accounts.has_active_tokens_for_client(cid, now_s) {
                    daemon.oauth.remove_client(cid);
                    if let Some(store) = &daemon.control_store {
                        let _ = store.delete_oauth_client(cid).await;
                    }
                }
            }
            CallerResolution::InactiveTerminated
        }
        McpAuthOutcome::Invalid => CallerResolution::Unauthenticated,
    }
}

pub async fn resolve_caller_detailed(
    daemon: &SolidDaemon,
    headers: &hyper::HeaderMap,
) -> CallerResolution {
    resolve_caller_detailed_at(daemon, headers, now_epoch_s()).await
}

pub async fn resolve_caller_detailed_at(
    daemon: &SolidDaemon,
    headers: &hyper::HeaderMap,
    now_s: u64,
) -> CallerResolution {
    // 1. Bearer token (`Authorization: Bearer sh_live_...` for MCP / OAuth / API connections)
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(raw) = auth.strip_prefix("Bearer ").map(str::trim) {
            if !raw.is_empty() && raw.len() <= 256 {
                let hash = PasskeyAuth::sha256_hex(raw);
                return validate_mcp_token_hash_at(daemon, &hash, now_s).await;
            }
        }
    }
    // 2. Passkey HttpOnly session cookie (`solid_session=ss_...`)
    if let Some(cookie) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        if let Some(raw) = extract_cookie(cookie, "solid_session") {
            if !raw.is_empty() && raw.len() <= 256 {
                let hash = PasskeyAuth::sha256_hex(&raw);
                if let Some(store) = &daemon.control_store {
                    let locally_known = daemon.accounts.has_session(&hash);
                    if !locally_known
                        && (daemon.is_auth_miss_cached(&hash) || !daemon.allow_auth_ddb_lookup())
                    {
                        return CallerResolution::Unauthenticated;
                    }
                    match store.load_session_into_store(&hash, &daemon.accounts).await {
                        Ok(true) => {
                            if let Some(ctx) = daemon.accounts.resolve_session(&hash) {
                                return CallerResolution::Authenticated(ctx);
                            }
                            return CallerResolution::Unauthenticated;
                        }
                        Ok(false) => {
                            daemon.record_auth_miss(&hash);
                            return CallerResolution::Unauthenticated;
                        }
                        Err(e) => {
                            tracing::warn!("strongly-consistent session validation failed: {e:#}");
                            return CallerResolution::Unauthenticated;
                        }
                    }
                } else if let Some(ctx) = daemon.accounts.resolve_session(&hash) {
                    return CallerResolution::Authenticated(ctx);
                }
            }
        }
    }
    // 3. Fallback MCP session header (`Mcp-Session-Id`) bound via `solid_hosted_start_signup`
    //    (CLOUD-002: strictly server-minted `mcpsess_<hex>` only, bound after single-use poll_token exchange)
    if let Some(sid) = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| crate::oauth::is_valid_server_mcp_session_id(s))
    {
        if let Some(hash) = crate::oauth::resolve_mcp_session_token_sha256(daemon, sid).await {
            return validate_mcp_token_hash_at(daemon, &hash, now_s).await;
        }
    }
    CallerResolution::Unauthenticated
}

pub async fn resolve_caller(
    daemon: &SolidDaemon,
    headers: &hyper::HeaderMap,
) -> Option<AuthContext> {
    match resolve_caller_detailed(daemon, headers).await {
        CallerResolution::Authenticated(ctx) if !is_webhook_only_token(&ctx) => Some(ctx),
        _ => None,
    }
}

pub(crate) fn mcp_token_view_json(t: &McpTokenRecord) -> serde_json::Value {
    serde_json::json!({
        "token_id": t.token_id,
        "name": t.name,
        "client_name": t.client_name,
        "scopes": t.scopes,
        "trial_scoped": t.trial_scoped,
        "bound_client_id": t.bound_client_id,
        "bound_app_id": t.bound_app_id,
        "created_at_epoch_s": t.created_at_epoch_s,
        "expires_at_epoch_s": t.expires_at_epoch_s,
        "last_used_at": t.effective_last_used_at(),
        "inactive_expires_at": t.inactive_expires_at(),
        "inactivity_ttl_days": INACTIVE_CONNECTION_TTL_DAYS
    })
}

pub(crate) fn slot_view_json(slot: &PackageSlotRecord, now_s: u64) -> serde_json::Value {
    let a = slot.tier.allowance();
    let status = slot.effective_status(now_s);
    let rem_fuel = a.included_fuel_per_month.saturating_sub(slot.period_fuel_consumed);
    let rem_egress = a
        .included_egress_bytes_per_month
        .saturating_sub(slot.period_egress_bytes);
    serde_json::json!({
        "slot_id": slot.slot_id,
        "tier": slot.tier,
        "tier_name": a.display_name,
        "interval": slot.interval,
        "status": status,
        "is_trial": slot.tier.is_trial(),
        "assigned_app_id": slot.assigned_tenant_id,
        "started_at_epoch_s": slot.started_at_epoch_s,
        "paid_through_epoch_s": slot.paid_through_epoch_s,
        "grace_until_epoch_s": slot.grace_until_epoch_s,
        "period_start_epoch_s": slot.period_start_epoch_s,
        "next_reset_epoch_s": slot.next_period_reset_epoch_s(now_s),
        "period_fuel_consumed": slot.period_fuel_consumed,
        "remaining_fuel": rem_fuel,
        "included_fuel_per_month": a.included_fuel_per_month,
        "period_egress_bytes": slot.period_egress_bytes,
        "remaining_egress_bytes": rem_egress,
        "included_egress_bytes_per_month": a.included_egress_bytes_per_month,
        "included_db_storage_bytes": a.included_db_storage_bytes,
        "max_custom_domains": a.max_custom_domains,
        "scheduled_downgrade_tier": slot.scheduled_downgrade_tier,
        "cancel_at_period_end": slot.cancel_at_period_end,
    })
}

pub(crate) fn packages_overview_json(
    daemon: &SolidDaemon,
    org: &AccountRecord,
    now_s: u64,
) -> serde_json::Value {
    let catalog = PricingCatalog::current_with_trial(
        daemon.stripe.is_configured(),
        &daemon.config.trial_config,
    );
    let slots: Vec<serde_json::Value> = org
        .package_slots
        .iter()
        .map(|s| slot_view_json(s, now_s))
        .collect();
    let trial_json = org.trial_slot().map(|s| slot_view_json(s, now_s));
    serde_json::json!({
        "org_id": org.account_id,
        "org_name": org.handle,
        "catalog": catalog,
        "trial_granted": org.trial_granted,
        "signup_at_epoch_s": org.signup_at_epoch_s,
        "trial": trial_json,
        "slots": slots,
        "available_free_slots": org.available_free_slots(now_s),
        "legacy_base_slots": org.unmodeled_legacy_base_slots(now_s),
        "apps_without_package": org.apps_without_package,
        "prepaid_microcents": org.prepaid_microcents,
        "prepaid_usd": format!("{:.2}", org.prepaid_usd()),
        "audit_log": org.audit_log
    })
}

pub(crate) fn safe_org_json(org: &AccountRecord) -> serde_json::Value {
    let now_s = now_epoch_s();
    let slots: Vec<serde_json::Value> = org
        .package_slots
        .iter()
        .map(|s| slot_view_json(s, now_s))
        .collect();
    let trial = org.trial_slot().map(|s| slot_view_json(s, now_s));
    serde_json::json!({
        "org_id": org.account_id,
        "org_name": org.handle,
        "billing_mode": org.billing_mode,
        "paid_app_slots": org.paid_app_slots,
        "available_free_slots": org.available_free_slots(now_s),
        "used_apps": org.owned_tenants.len(),
        "prepaid_microcents": org.prepaid_microcents,
        "prepaid_usd": format!("{:.2}", org.prepaid_usd()),
        "apps_without_package": org.apps_without_package,
        "trial_granted": org.trial_granted,
        "signup_at_epoch_s": org.signup_at_epoch_s,
        "trial": trial,
        "package_slots": slots,
        "env_vars": render_env_views(&org.env_vars),
        "created_at_epoch_s": org.created_at_epoch_s
    })
}

pub(crate) fn safe_app_json_with_status(
    daemon: &SolidDaemon,
    org: &AccountRecord,
    t: TenantRecord,
    now_s: u64,
) -> serde_json::Value {
    let db_storage_mb = t.db_storage_mb();
    let slot = org.slot_for_tenant(&t.tenant_id);
    let included_db_mb = slot
        .map(|s| s.tier.allowance().included_db_storage_bytes / (1024 * 1024))
        .unwrap_or(DEFAULT_INCLUDED_DB_STORAGE_MB);
    let availability = daemon.evaluate_app_availability(&t, None, now_s);
    let (avail_str, diag_val) = match availability {
        AppAvailability::Available => ("available", serde_json::Value::Null),
        AppAvailability::Unavailable { diagnostic, .. } => (
            "unavailable",
            serde_json::to_value(diagnostic).unwrap_or(serde_json::Value::Null),
        ),
    };
    let custom_hostnames = daemon.cloudflare_saas.list_for_tenant(&t.tenant_id);
    serde_json::json!({
        "app_id": t.tenant_id,
        "domains": t.domains,
        "pending_domains": t.pending_domains,
        "custom_hostnames": custom_hostnames,
        "default_domain_routing_enabled": t.active_default_domain_redirect_target().is_none(),
        "redirect_default_domain_to": t.active_default_domain_redirect_target(),
        "expose_solid_hosted_header": t.expose_solid_hosted_header,
        "enable_health_ws_endpoint": t.enable_health_ws_endpoint,
        "tier": t.tier,
        "assigned_slot_id": slot.map(|s| s.slot_id.as_str()).or(t.assigned_slot_id.as_deref()),
        "assigned_package_tier": slot.map(|s| s.tier).or(t.assigned_package_tier),
        "runtime_quotas": t.effective_quotas_with_account(Some(org), now_s),
        "package_slot": slot.map(|s| slot_view_json(s, now_s)),
        "subscription_active": t.subscription_active,
        "availability": avail_str,
        "unavailability_diagnostic": diag_val,
        "active_release_sha256": t.active_release_sha256,
        "allow_egress_tunnel": t.allow_egress_tunnel,
        "period_start_epoch_s": t.period_start_epoch_s,
        "period_fuel_consumed": t.period_fuel_consumed,
        "period_egress_bytes": t.period_egress_bytes,
        "env_vars": render_env_views(&t.env_vars),
        "storage_mounts": t.storage_mounts.iter().map(|m| m.public_view()).collect::<Vec<_>>(),
        "stack_id": t.stack_id,
        "stack_service": t.stack_service,
        "stack_hostname": t.stack_hostname,
        "stack_networks": t.stack_networks,
        "stack_volumes": t.stack_volumes,
        "db_storage_bytes": t.db_storage_bytes,
        "db_storage_mb": format!("{db_storage_mb:.4}"),
        "db_included_mb": included_db_mb,
        "db_overage_mb_billed": t.db_storage_mb_billed,
        "health_sidecar_sha256": t.health_sidecar_sha256,
        "health": crate::health_sidecar::health_state_json(daemon, &t)
    })
}

fn set_session_cookie_resp(session_token: &str, json_body: &str) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(200)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .header("content-security-policy", crate::API_DEFAULT_CSP)
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
        .header("strict-transport-security", crate::DEFAULT_HSTS)
        .header(
            "set-cookie",
            format!(
                "solid_session={session_token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=2592000"
            ),
        )
        .body(Full::new(Bytes::from(json_body.as_bytes().to_vec())))
        .unwrap()
}

pub async fn collect_body_bounded(
    body: hyper::body::Incoming,
    max_bytes: usize,
) -> Result<Bytes, ()> {
    let mut out = Vec::new();
    let mut b = body;
    while let Some(frame) = b.frame().await {
        let Ok(f) = frame else {
            return Err(());
        };
        if let Some(d) = f.data_ref() {
            if out.len() + d.len() > max_bytes {
                return Err(());
            }
            out.extend_from_slice(d);
        }
    }
    Ok(Bytes::from(out))
}
