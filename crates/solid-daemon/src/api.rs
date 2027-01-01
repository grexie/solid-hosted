//! Commercial Control Plane & Console API routes for `solid-hosted`:
//! - Passkey-only WebAuthn auth (`/api/auth/*`) — zero email, zero password
//! - Multi-user Organisation RBAC, secure Passkey invite links, Passkey reset & enable/disable (`/api/org/*`)
//! - Organisation & App public/secret environment variables (`/api/org/env`, `/api/apps/:id/env`)
//! - Bring-Your-Own S3 `solid-storage` writable VFS mounts (`/api/apps/:id/storage`)
//! - Cloudflare for SaaS custom domains (`/api/apps/:id/domains`)
//! - Stripe Checkout & HMAC-SHA256 Webhook (`/api/billing/*`)
//! - Streamable HTTP JSON-RPC 2.0 MCP Server (`/mcp`)

use crate::mcp::{discovery_json, handle_mcp_jsonrpc, parse_role, validate_env_key};
use crate::passkey::{extract_cookie, LoginVerifyReq, PasskeyAuth, RegisterOptionsReq, RegisterVerifyReq};
use crate::stripe::{CheckoutRequest, StripeWebhookAction};
use crate::{json_resp, SolidDaemon};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use solid_hosted_common::{
    generate_unique_public_hostname, now_epoch_s, public_app_base_domain, render_env_views,
    AuthContext, DcvValidationMethod, EnvVarEntry, OrgUser, PasskeyInvite, PricingCatalog,
    S3MountConfig, SubscriptionTier, TenantRecord, DEFAULT_INCLUDED_DB_STORAGE_MB,
};
use std::collections::{BTreeMap, HashSet};

fn is_binary_deploy_route(path: &str) -> bool {
    path.starts_with("/api/apps/") && path.ends_with("/deploy")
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

/// Attempts to handle platform API / auth / billing / MCP routes.
/// Returns `Some(response)` if handled, or `None` to fall through to tenant domain routing.
pub async fn maybe_handle_platform_route(
    daemon: &SolidDaemon,
    method: &hyper::Method,
    path: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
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
    // 1. MCP Server (`GET /mcp` discovery + `POST /mcp` JSON-RPC 2.0 with RFC 9728 OAuth challenge)
    if path == "/mcp" {
        if method == hyper::Method::GET {
            let wants_sse = headers
                .get("accept")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.contains("text/event-stream"))
                .unwrap_or(false);
            if wants_sse && resolve_caller(daemon, headers).await.is_none() {
                return Some(crate::oauth::unauthorized_mcp_response());
            }
            return Some(json_resp(200, &discovery_json().to_string()));
        }
        if method == hyper::Method::POST {
            let Some(ctx) = resolve_caller(daemon, headers).await else {
                return Some(crate::oauth::unauthorized_mcp_response());
            };
            let (status, val) = handle_mcp_jsonrpc(daemon, &ctx, &body).await;
            return Some(json_resp(status, &val.to_string()));
        }
    }

    // 2. Public Pricing Catalog & Stripe Webhook
    if path == "/api/billing/pricing" && method == hyper::Method::GET {
        let cat = PricingCatalog::current(daemon.stripe.is_configured());
        return Some(json_resp(200, &serde_json::to_string(&cat).unwrap()));
    }

    if path == "/api/billing/webhook" && method == hyper::Method::POST {
        let sig = headers
            .get("stripe-signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ttl_s = now_epoch_s().saturating_add(90 * 24 * 3600);
        return Some(match daemon.stripe.verify_webhook_action(sig, &body) {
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
                            let covered = if updated.prepaid_microcents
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
                    let covered = if updated.prepaid_microcents
                        >= solid_hosted_common::MICROCENTS_PER_USD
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
                slots_to_remove,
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
                        .revoke_stripe_slots_atomic(&event_id, &aid, slots_to_remove, ttl_s)
                        .await
                    {
                        Ok(solid_hosted_dynamodb::StripeApplyOutcome::Applied(updated)) => {
                            let suspend_start = (updated.paid_app_slots as usize)
                                .min(updated.owned_tenants.len());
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
                if let Some(updated) = daemon
                    .accounts
                    .revoke_stripe_slots(&event_id, &aid, slots_to_remove)
                {
                    let suspend_start =
                        (updated.paid_app_slots as usize).min(updated.owned_tenants.len());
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
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"sign in with your Passkey first"}"#));
        };
        if !ctx.user.role.can_manage_billing() {
            return Some(json_resp(403, r#"{"error":"Owner or Manager role required"}"#));
        }
        let Ok(req) = serde_json::from_slice::<CheckoutRequest>(&body) else {
            return Some(json_resp(400, r#"{"error":"invalid checkout request JSON"}"#));
        };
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
        if let Some(tok) = req.invite_token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            hydrate_invite_if_needed(daemon, tok).await;
        }
        return Some(match daemon.passkey.begin_register(req, &daemon.accounts) {
            Ok(opts) => {
                // SOLID-012: In cluster mode, move challenge OUT of local RAM into DynamoDB
                // (never keeping a local copy that could be replayed after Replica B consumes it!).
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
        // SOLID-012: In cluster mode, DynamoDB `consume_json_item_atomic` is the SOLE source of
        // truth — Ok(None) rejects immediately (400) and Err(_) fails closed (503), NEVER falling
        // through to local RAM!
        if let Some(store) = &daemon.control_store {
            match store
                .consume_json_item_atomic::<crate::passkey::StoredPasskeyChallenge>(
                    &format!("AUTH_CHALLENGE#{}", req.challenge),
                    "CHALLENGE",
                )
                .await
            {
                Ok(Some(stored)) => {
                    let now_s = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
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
            // Keyed O(1) check if credential_id already exists on another replica!
            if !req.id.is_empty() {
                let _ = store
                    .load_credential_into_store(&req.id, &daemon.accounts)
                    .await;
            }
        }
        // SOLID-012: Verify registration WITHOUT mutating local `daemon.accounts` first, then
        // enforce DynamoDB unique credential_id (`attribute_not_exists(pk)`) BEFORE committing
        // any account/user/credential/session locally!
        let verified = match daemon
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
                        let _ = store.delete_credential(&verified.credential.credential_id).await;
                        return Some(json_resp(
                            409,
                            r#"{"error":"invite link has already been used or expired"}"#,
                        ));
                    }
                    Err(e) => {
                        let _ = store.delete_credential(&verified.credential.credential_id).await;
                        tracing::error!("atomic invite consumption failed: {e:#}");
                        return Some(json_resp(
                            503,
                            r#"{"error":"temporary auth store error"}"#,
                        ));
                    }
                }
            }
            if let Err(e) = async {
                if verified.consumed_invite.is_none() {
                    if !store.create_account_unique(&verified.account).await? {
                        anyhow::bail!("account_id collision during registration");
                    }
                }
                store.save_user(&verified.user).await?;
                store.save_session(&verified.session_record).await?;
                Ok::<(), anyhow::Error>(())
            }
            .await
            {
                let _ = store.delete_credential(&verified.credential.credential_id).await;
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
                    let now_s = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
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
            // SOLID-003: ALWAYS perform a strongly consistent (`consistent_read(true)`) DynamoDB
            // lookup of `CRED#` and `USER#` on login — NEVER trust a stale local cache hit!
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
            // SOLID-003 & SOLID-006: Conditional `attribute_exists(pk)` update prevents
            // resurrecting a concurrently revoked Passkey; propagate all DDB errors BEFORE RAM commit!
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
                .header(
                    "set-cookie",
                    "solid_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
                )
                .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                .unwrap(),
        );
    }

    if path == "/api/auth/me" && method == hyper::Method::GET {
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"authenticated":false}"#));
        };
        let tokens: Vec<serde_json::Value> = daemon
            .accounts
            .list_mcp_tokens_for_user(&ctx.user.user_id)
            .into_iter()
            .map(|t| {
                serde_json::json!({
                    "token_id": t.token_id,
                    "name": t.name,
                    "scopes": t.scopes,
                    "created_at_epoch_s": t.created_at_epoch_s
                })
            })
            .collect();
        let passkey_count = daemon
            .accounts
            .credentials_for_user(&ctx.user.user_id)
            .len();
        return Some(json_resp(
            200,
            &serde_json::json!({
                "authenticated": true,
                "org": safe_org_json(&ctx.org),
                "user": ctx.user,
                "passkey_count": passkey_count,
                "mcp_tokens": tokens,
                "mcp_endpoint": "https://solid.grexie.com/mcp",
                "stripe_configured": daemon.stripe.is_configured()
            })
            .to_string(),
        ));
    }

    if path == "/api/auth/mcp-tokens" && method == hyper::Method::POST {
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
        };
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
                "mcp_endpoint": "https://solid.grexie.com/mcp",
                "note": "Save this bearer token now; it will not be shown again."
            })
            .to_string(),
        ));
    }

    if let Some(tok_id) = path.strip_prefix("/api/auth/mcp-tokens/") {
        if method == hyper::Method::DELETE {
            let Some(ctx) = resolve_caller(daemon, headers).await else {
                return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
            };
            // SOLID-013 & SOLID-006: Check RBAC, persist revocation to DynamoDB BEFORE mutating RAM!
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
                    daemon.accounts.upsert_mcp_token(revoked);
                    json_resp(200, r#"{"revoked":true}"#)
                }
                Ok(None) => json_resp(404, r#"{"error":"token not found"}"#),
                Err(msg) => json_resp(403, &serde_json::json!({"error": msg}).to_string()),
            });
        }
    }

    // 4. Organisation Users, Invites, Passkey Reset, Enable/Disable, and Org Env Vars (`/api/org/*`)
    if path == "/api/org/users" && method == hyper::Method::GET {
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
        };
        let users = daemon.accounts.list_org_users(&ctx.org.account_id);
        return Some(json_resp(
            200,
            &serde_json::json!({ "users": users }).to_string(),
        ));
    }

    if path == "/api/org/users/invite" && method == hyper::Method::POST {
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
        };
        if !ctx.user.role.can_manage_users() {
            return Some(json_resp(403, r#"{"error":"Owner or Manager role required"}"#));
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
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
        };
        if !ctx.user.role.can_manage_users() {
            return Some(json_resp(403, r#"{"error":"Owner or Manager role required"}"#));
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
                    return Some(json_resp(403, r#"{"error":"insufficient role to reset user"}"#));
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
                return Some(json_resp(403, r#"{"error":"insufficient role to modify user"}"#));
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
                    return Some(json_resp(400, r#"{"error":"cannot disable your own account"}"#));
                }
                if !en && target.enabled {
                    target.auth_epoch = target.auth_epoch.saturating_add(1).max(1);
                }
                target.enabled = en;
            }
            if let Some(rstr) = patch.role {
                let new_role = match parse_role(&rstr) {
                    Ok(r) => r,
                    Err(e) => return Some(json_resp(400, &serde_json::json!({"error": e}).to_string())),
                };
                if !ctx.user.role.can_manage_target_role(new_role) {
                    return Some(json_resp(403, r#"{"error":"cannot assign role above your level"}"#));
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
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
        };
        if method == hyper::Method::GET {
            return Some(json_resp(
                200,
                &serde_json::json!({ "env_vars": render_env_views(&ctx.org.env_vars) }).to_string(),
            ));
        }
        if method == hyper::Method::PUT || method == hyper::Method::POST {
            if !ctx.user.role.can_manage_org_env() {
                return Some(json_resp(403, r#"{"error":"Owner or Manager role required"}"#));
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

    // 5. Organisation Apps, Deploy, Env Vars, BYO S3 `solid-storage`, Domains (`/api/apps/*`)
    if path == "/api/apps" {
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
        };
        if method == hyper::Method::GET {
            let apps: Vec<serde_json::Value> = ctx
                .org
                .owned_tenants
                .iter()
                .filter_map(|tid| daemon.registry.get_tenant(tid))
                .map(safe_app_json)
                .collect();
            return Some(json_resp(200, &serde_json::json!({ "apps": apps }).to_string()));
        }
        if method == hyper::Method::POST {
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Some(json_resp(403, r#"{"error":"Developer, Manager, or Owner role required"}"#));
            }
            if let Err(msg) = ctx.org.can_create_app() {
                return Some(json_resp(402, &serde_json::json!({"error": msg}).to_string()));
            }
            #[derive(serde::Deserialize)]
            struct CreateApp {
                #[serde(default)]
                name: String,
                #[serde(default)]
                allow_egress_tunnel: bool,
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
                    .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
                    .collect();
                let slug = slug.trim_matches('-').to_string();
                if slug.len() < 2 || slug.len() > 40 {
                    return Some(json_resp(400, r#"{"error":"name must be 2..40 URL-safe characters"}"#));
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
                return Some(json_resp(409, &serde_json::json!({"error": e.to_string()}).to_string()));
            }
            let rec = TenantRecord {
                tenant_id: app_id.clone(),
                tier: SubscriptionTier::Starter,
                subscription_active: true,
                // SOLID-013: Org-owned tenants debit the single shared org prepaid balance; never clone!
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
                ..TenantRecord::default()
            };
            // SOLID-007: Atomic CAS slot check + tenant creation + domain lock across replicas!
            if let Some(store) = &daemon.control_store {
                match store.create_app_atomic(&ctx.org.account_id, &rec).await {
                    Ok(updated_org) => {
                        daemon.accounts.upsert_account(updated_org);
                        if let Err(e) = daemon.registry.try_upsert_tenant(rec.clone()) {
                            return Some(json_resp(
                                409,
                                &serde_json::json!({"error": e.to_string()}).to_string(),
                            ));
                        }
                    }
                    Err(e) => {
                        let _ = store.release_domain_lock(&domain, &app_id).await;
                        let msg = e.to_string();
                        let code = if msg.contains("payment required") { 402 } else { 409 };
                        return Some(json_resp(code, &serde_json::json!({"error": msg}).to_string()));
                    }
                }
            } else {
                if let Err(msg) = daemon
                    .accounts
                    .try_attach_new_tenant(&ctx.org.account_id, &app_id)
                {
                    return Some(json_resp(402, &serde_json::json!({"error": msg}).to_string()));
                }
                if let Err(e) = daemon.registry.try_upsert_tenant(rec.clone()) {
                    let _ = daemon.accounts.detach_tenant(&ctx.org.account_id, &app_id);
                    return Some(json_resp(
                        409,
                        &serde_json::json!({"error": e.to_string()}).to_string(),
                    ));
                }
            }
            return Some(json_resp(201, &safe_app_json(rec).to_string()));
        }
    }

    if let Some(rest) = path.strip_prefix("/api/apps/") {
        let (app_id, sub) = rest.split_once('/').unwrap_or((rest, ""));

        // Pre-authorized single-use binary upload endpoint (`POST` or `PUT` `/api/apps/<id>/deploy-upload/<ticket>`).
        // Authenticated cryptographically by an app-scoped short-lived HMAC-SHA256 ticket minted via
        // `solid_hosted_create_deploy_upload` (MCP) or `POST /api/apps/<id>/deploy-upload`.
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

        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
        };
        let Some(mut rec) = daemon.registry.get_tenant(app_id) else {
            return Some(json_resp(404, r#"{"error":"app not found"}"#));
        };
        if rec.owner_account_id.as_deref() != Some(ctx.org.account_id.as_str()) {
            return Some(json_resp(403, r#"{"error":"forbidden"}"#));
        }

        match (sub, method) {
            ("deploy-upload", &hyper::Method::POST) => {
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                #[derive(serde::Deserialize, Default)]
                struct TicketReq {
                    ttl_seconds: Option<u64>,
                }
                let req: TicketReq = serde_json::from_slice(&body).unwrap_or_default();
                let resp = daemon.deploy_upload_ticket_response(app_id, req.ttl_seconds.unwrap_or(300));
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
                    Err(e) => json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string()),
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
                    Err(e) => return Some(json_resp(400, &serde_json::json!({"error": e}).to_string())),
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
                if !ctx.user.role.can_deploy_and_edit_apps() {
                    return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
                }
                let Ok(mut cfg) = serde_json::from_slice::<S3MountConfig>(&body) else {
                    return Some(json_resp(400, r#"{"error":"invalid S3MountConfig JSON"}"#));
                };
                cfg.secret_access_key_sealed = Some(false);
                if let Err(e) = solid_storage::validate_s3_mount(&cfg).await {
                    return Some(json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string()));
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
                return Some(json_resp(200, &serde_json::json!({ "mounted": view }).to_string()));
            }
            ("storage", &hyper::Method::DELETE) => {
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
                // SOLID-001: Global DynamoDB lock + reserved-domain check + PendingValidation ONLY!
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
            ("debug/metrics", &hyper::Method::GET) => {
                let rt = daemon.get_or_init_tenant_runtime(&rec);
                return Some(json_resp(
                    200,
                    &serde_json::json!({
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
                        Ok(approval) => json_resp(201, &daemon.delete_approval_json(&approval).to_string()),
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
                return Some(json_resp(200, &daemon.delete_approval_json(&approval).to_string()));
            }

            let Some(ctx) = resolve_caller(daemon, headers).await else {
                return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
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
                        return Some(json_resp(400, r#"{"error":"invalid WebAuthn assertion JSON"}"#));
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
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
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
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
        };
        let Ok(req) = serde_json::from_slice::<crate::stacks::StackDeployRequest>(&body) else {
            return Some(json_resp(400, r#"{"error":"invalid StackDeployRequest JSON"}"#));
        };
        return Some(match crate::stacks::prepare_stack_deploy(daemon, &ctx, req).await {
            Ok((_, info)) => json_resp(200, &info.to_string()),
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.starts_with("forbidden") {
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
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
        };
        let Ok(req) = serde_json::from_slice::<crate::stacks::StackDeployRequest>(&body) else {
            return Some(json_resp(400, r#"{"error":"invalid StackDeployRequest JSON"}"#));
        };
        return Some(match crate::stacks::deploy_stack_oneshot(daemon, &ctx, req).await {
            Ok(val) => json_resp(200, &val.to_string()),
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.starts_with("forbidden") {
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
                        Err(e) => {
                            json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string())
                        }
                    },
                );
            }
        }

        if parts.len() == 2 && parts[1] == "commit" && method == hyper::Method::POST {
            let Some(ctx) = resolve_caller(daemon, headers).await else {
                return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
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
            let Some(ctx) = resolve_caller(daemon, headers).await else {
                return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
            };
            if !ctx.user.role.can_deploy_and_edit_apps() {
                return Some(json_resp(403, r#"{"error":"Developer+ role required"}"#));
            }
            // SOLID-013: Enforce strict org ownership on abort_stack_tx!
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
        if let Some(stack_ref) = rest.strip_suffix("/delete/request") {
            if !stack_ref.is_empty() && !stack_ref.contains('/') && method == hyper::Method::POST {
                let Some(ctx) = resolve_caller(daemon, headers).await else {
                    return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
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
            let Some(ctx) = resolve_caller(daemon, headers).await else {
                return Some(json_resp(401, r#"{"error":"unauthorized"}"#));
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
                    Some(s) => json_resp(200, &crate::stacks::stack_detail_json(&s, daemon).to_string()),
                    None => json_resp(404, r#"{"error":"stack not found"}"#),
                });
            }
            if method == hyper::Method::DELETE {
                // SOLID-013: Stack deletion requires fresh WebAuthn Passkey step-up approval!
                return Some(json_resp(
                    403,
                    r#"{"error":"Deleting a stack requires fresh WebAuthn Passkey approval. Initiate via POST /api/stacks/<stack_id>/delete/request or confirm with your Passkey in the Solid Hosted console."}"#,
                ));
            }
        }
    }

    None
}

pub async fn resolve_caller(daemon: &SolidDaemon, headers: &hyper::HeaderMap) -> Option<AuthContext> {
    // SOLID-003 & SOLID-013:
    // - NEVER trigger a full-table DynamoDB `Scan` (`hydrate_account_store`) on auth requests.
    // - When `control_store` is configured, ALWAYS validate the presented MCP token or session
    //   cookie + its owning `OrgUser` via strongly consistent (`consistent_read(true)`) primary-table
    //   `GetItem` so logged-out sessions, revoked tokens, disabled users, and role demotions take
    //   effect IMMEDIATELY across all ECS replicas (zero stale cache bypass / zero zombie sessions!).
    // 1. Check Bearer token (`Authorization: Bearer sh_live_...` for per-user Passkey MCP connection)
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(raw) = auth.strip_prefix("Bearer ").map(str::trim) {
            if !raw.is_empty() && raw.len() <= 256 {
                let hash = PasskeyAuth::sha256_hex(raw);
                if let Some(store) = &daemon.control_store {
                    let locally_known = daemon.accounts.has_mcp_token(&hash);
                    if !locally_known
                        && (daemon.is_auth_miss_cached(&hash) || !daemon.allow_auth_ddb_lookup())
                    {
                        return None;
                    }
                    match store
                        .load_mcp_token_into_store(&hash, &daemon.accounts)
                        .await
                    {
                        Ok(true) => {
                            if let Some(ctx) = daemon.accounts.resolve_mcp_auth(&hash) {
                                return Some(ctx);
                            }
                            return None;
                        }
                        Ok(false) => {
                            daemon.record_auth_miss(&hash);
                            return None;
                        }
                        Err(e) => {
                            tracing::warn!("strongly-consistent MCP token validation failed: {e:#}");
                            return None;
                        }
                    }
                } else if let Some(ctx) = daemon.accounts.resolve_mcp_auth(&hash) {
                    return Some(ctx);
                }
            }
        }
    }
    // 2. Check Passkey HttpOnly session cookie (`solid_session=ss_...`)
    if let Some(cookie) = headers.get("cookie").and_then(|v| v.to_str().ok()) {
        if let Some(raw) = extract_cookie(cookie, "solid_session") {
            if !raw.is_empty() && raw.len() <= 256 {
                let hash = PasskeyAuth::sha256_hex(&raw);
                if let Some(store) = &daemon.control_store {
                    let locally_known = daemon.accounts.has_session(&hash);
                    if !locally_known
                        && (daemon.is_auth_miss_cached(&hash) || !daemon.allow_auth_ddb_lookup())
                    {
                        return None;
                    }
                    match store.load_session_into_store(&hash, &daemon.accounts).await {
                        Ok(true) => {
                            if let Some(ctx) = daemon.accounts.resolve_session(&hash) {
                                return Some(ctx);
                            }
                            return None;
                        }
                        Ok(false) => {
                            daemon.record_auth_miss(&hash);
                            return None;
                        }
                        Err(e) => {
                            tracing::warn!("strongly-consistent session validation failed: {e:#}");
                            return None;
                        }
                    }
                } else if let Some(ctx) = daemon.accounts.resolve_session(&hash) {
                    return Some(ctx);
                }
            }
        }
    }
    None
}

fn safe_org_json(org: &solid_hosted_common::AccountRecord) -> serde_json::Value {
    serde_json::json!({
        "org_id": org.account_id,
        "org_name": org.handle,
        "billing_mode": org.billing_mode,
        "paid_app_slots": org.paid_app_slots,
        "used_apps": org.owned_tenants.len(),
        "prepaid_microcents": org.prepaid_microcents,
        "prepaid_usd": format!("{:.2}", org.prepaid_usd()),
        "env_vars": render_env_views(&org.env_vars),
        "created_at_epoch_s": org.created_at_epoch_s
    })
}

fn safe_app_json(t: TenantRecord) -> serde_json::Value {
    let db_storage_mb = t.db_storage_mb();
    serde_json::json!({
        "app_id": t.tenant_id,
        "domains": t.domains,
        "pending_domains": t.pending_domains,
        "tier": t.tier,
        "subscription_active": t.subscription_active,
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
        "db_storage_mb": format!("{db_storage_mb:.4}"),
        "db_included_mb": DEFAULT_INCLUDED_DB_STORAGE_MB,
        "db_overage_mb_billed": t.db_storage_mb_billed
    })
}

fn set_session_cookie_resp(session_token: &str, json_body: &str) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(200)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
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
