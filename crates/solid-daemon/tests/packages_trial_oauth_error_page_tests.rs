//! End-to-end integration tests covering:
//! 1. Automatic 40-day Starter free trial, day-30 period reset, day-40 grace, day-47 purge,
//!    anti-duplicate-trial & IP/global abuse limits, pre-launch account preservation.
//! 2. Prepaid Starter / Pro / Scale package slot inventory, mixed Stripe checkout (annual min 1,
//!    monthly min $5/month combined across tiers), disabling new Base purchases, legacy Base preservation,
//!    assign/reassign/swap/unassign, anti-reset usage tracking, prorated upgrade, scheduled
//!    downgrade, org fallback (`hard_stop` vs `payg_credits`), in-place upgrades, and stack slot counting.
//! 3. Custom-domain enforcement across REST, MCP, stacks, and request-path (trial = 0, Starter = 1,
//!    Pro = 1, Scale = 3, downgrade protection).
//! 4. One-click MCP Passkey OAuth 2.1 onboarding: DCR + `claude://`, CIMD + SSRF rejection,
//!    PKCE S256, replay protection, trial-scoped token isolation, existing-user sign-in without
//!    duplicate trial, token revocation, and unauthenticated `solid_hosted_start_signup` fallback.
//! 5. Public 503 unavailable error page: all 3 cases (HTML, JSON, HEAD, WS 503, custom domain,
//!    Retry-After rules, banned-terms grep, XSS host escaping, zero Wasm invocation, owner 402/429).
//! 6. Production bugfixes: 64 MiB download & S3 object limits + `solid-official` billing exemption.
//! 7. 3-month (90-day) inactivity termination & removal for MCP/API tokens and dynamic OAuth clients.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http::HeaderValue;
use http_body_util::BodyExt;
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use solid_daemon::api::{self, CallerResolution};
use solid_daemon::error_page::{
    self, PublicUnavailableKind, UsageLimitSubtype, BANNED_PUBLIC_TERMS,
};
use solid_daemon::mcp::handle_mcp_jsonrpc;
use solid_daemon::oauth::{self, OAuthClient};
use solid_daemon::passkey::PasskeyAuth;
use solid_daemon::stacks;
use solid_daemon::{
    AppAvailability, DaemonConfig, InMemoryLedgerSink, SolidDaemon, MAX_GUEST_RESPONSE_BYTES,
};
use solid_hosted_common::{
    now_epoch_s, AccountRecord, AppDiagnosticCode, AuthContext, BillingMode, McpTokenRecord,
    OrgRole, OrgUser, PackageSlotRecord, PackageTier, SlotInterval, SubscriptionTier,
    TenantRecord, TenantRegistry, TrialConfig, INACTIVE_CONNECTION_TTL_DAYS,
    INACTIVE_CONNECTION_TTL_SECS, MICROCENTS_PER_USD, SECONDS_PER_DAY,
};
use solid_hosted_s3::InMemoryArtifactRepo;
use solid_pkg::SolidArtifact;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

fn build_test_solid(wat_src: &str, name: &str) -> Bytes {
    let art = SolidArtifact::build_from_bytes(wat_src.as_bytes(), name, None, None).unwrap();
    Bytes::from(art.to_bytes().expect("serialize .solid"))
}

fn new_test_daemon(webhook_secret: Option<&str>, trial_cfg: TrialConfig) -> SolidDaemon {
    let mut cfg = DaemonConfig {
        admin_token: "test-admin-secret-0123456789abcdef".into(),
        vnet_shared_secret: "test-vnet-secret-0123456789abcdef".into(),
        trial_config: trial_cfg,
        ..DaemonConfig::default()
    };
    cfg.billing_exempt_tenants = HashSet::from(["solid-official".to_string()]);
    let mut d = SolidDaemon::new(
        cfg,
        TenantRegistry::new(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();
    if let Some(wh) = webhook_secret {
        d.stripe = solid_daemon::stripe::StripeClient::new(
            None,
            Some(wh.to_string()),
            "https://solid.grexie.com".to_string(),
        );
    }
    d
}

fn sign_stripe_webhook(secret: &str, payload: &str) -> hyper::HeaderMap {
    let ts = now_epoch_s();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{ts}.{payload}").as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    let mut hdr = hyper::HeaderMap::new();
    hdr.insert(
        "stripe-signature",
        HeaderValue::from_str(&format!("t={ts},v1={sig}")).unwrap(),
    );
    hdr
}

/// Builds a valid CBOR attestationObject with an ES256 P-256 COSE public key and UP|UV|AT flags.
fn build_es256_attestation_object(
    rp_id: &str,
    cred_id: &[u8],
    vk: &p256::ecdsa::VerifyingKey,
) -> Vec<u8> {
    let pt = vk.to_encoded_point(false);
    let x = pt.x().expect("x coord");
    let y = pt.y().expect("y coord");

    let mut cose = Vec::new();
    cose.push(0xa5); // map(5)
    cose.extend_from_slice(&[0x01, 0x02]); // kty: EC2
    cose.extend_from_slice(&[0x03, 0x26]); // alg: -7 (ES256)
    cose.extend_from_slice(&[0x20, 0x01]); // crv: P-256
    cose.extend_from_slice(&[0x21, 0x58, 0x20]);
    cose.extend_from_slice(x);
    cose.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose.extend_from_slice(y);

    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(0x45); // UP | UV | AT
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose);

    let mut att = vec![0xa1]; // map(1)
    att.push(0x68);
    att.extend_from_slice(b"authData");
    if auth_data.len() < 256 {
        att.push(0x58);
        att.push(auth_data.len() as u8);
    } else {
        att.push(0x59);
        att.extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
    }
    att.extend_from_slice(&auth_data);
    att
}

async fn resp_json(resp: hyper::Response<http_body_util::Full<Bytes>>) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}): {}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

fn cookie_csrf_headers(cookie_val: &str) -> hyper::HeaderMap {
    let mut h = hyper::HeaderMap::new();
    h.insert(
        "cookie",
        HeaderValue::from_str(&format!("solid_session={cookie_val}")).unwrap(),
    );
    h.insert("origin", HeaderValue::from_static("https://solid.grexie.com"));
    h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    h.insert("content-type", HeaderValue::from_static("application/json"));
    h
}

fn extract_set_cookie_session(resp: &hyper::Response<http_body_util::Full<Bytes>>) -> String {
    let sc = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("set-cookie header present");
    sc.split(';')
        .next()
        .unwrap()
        .strip_prefix("solid_session=")
        .expect("solid_session cookie")
        .to_string()
}

async fn register_via_api(
    daemon: &SolidDaemon,
    org_name: &str,
    username: &str,
    cred_raw: &[u8],
    ip: IpAddr,
) -> (u16, Option<String>, serde_json::Value) {
    let opts_resp = api::maybe_handle_platform_route_with_ip(
        daemon,
        &hyper::Method::POST,
        "/api/auth/register/options",
        &hyper::HeaderMap::new(),
        Bytes::from(serde_json::json!({ "org_name": org_name, "username": username }).to_string()),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(opts_resp.status(), 200);
    let opts = resp_json(opts_resp).await;
    let challenge = opts["challenge"].as_str().unwrap().to_string();

    let sk = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let att_obj = build_es256_attestation_object(daemon.passkey.rp_id(), cred_raw, sk.verifying_key());
    let client_data = serde_json::json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": "https://solid.grexie.com"
    })
    .to_string();
    let verify_body = serde_json::json!({
        "challenge": challenge,
        "id": B64U.encode(cred_raw),
        "client_data_json": B64U.encode(client_data.as_bytes()),
        "attestation_object": B64U.encode(&att_obj),
        "label": "Test Key"
    })
    .to_string();

    let ver_resp = api::maybe_handle_platform_route_with_ip(
        daemon,
        &hyper::Method::POST,
        "/api/auth/register/verify",
        &hyper::HeaderMap::new(),
        Bytes::from(verify_body),
        ip,
    )
    .await
    .unwrap();
    let status = ver_resp.status().as_u16();
    let sess = if status == 200 {
        Some(extract_set_cookie_session(&ver_resp))
    } else {
        None
    };
    let val = resp_json(ver_resp).await;
    (status, sess, val)
}

#[tokio::test]
async fn auto_40_day_trial_signup_day30_reset_day40_grace_day47_purge_and_abuse_limits() {
    let mut trial_cfg = TrialConfig::default();
    trial_cfg.max_signups_per_ip_per_day = 2;
    trial_cfg.max_active_global = 3;
    let daemon = new_test_daemon(None, trial_cfg);

    let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let (st, sess_opt, body) = register_via_api(&daemon, "Acme Trial", "alice", b"trial-cred-1", ip1).await;
    assert_eq!(st, 200, "unexpected signup response: {body}");
    let sess = sess_opt.unwrap();
    let org_id = body["org"]["org_id"].as_str().unwrap().to_string();
    assert_eq!(body["org"]["trial_granted"], true);
    assert_eq!(body["org"]["apps_without_package"], "hard_stop");
    let trial = &body["org"]["trial"];
    assert_eq!(trial["tier"], "trial_starter");
    assert_eq!(trial["status"], "active");
    assert_eq!(trial["included_fuel_per_month"], 10_000_000);
    assert_eq!(trial["included_db_storage_bytes"], 10 * 1024 * 1024);
    assert_eq!(trial["included_egress_bytes_per_month"], 256 * 1024 * 1024);
    assert_eq!(trial["max_custom_domains"], 0);
    let signup_ts = body["org"]["signup_at_epoch_s"].as_u64().unwrap();
    assert_eq!(trial["paid_through_epoch_s"].as_u64().unwrap(), signup_ts + 40 * SECONDS_PER_DAY);
    assert_eq!(trial["grace_until_epoch_s"].as_u64().unwrap(), signup_ts + 47 * SECONDS_PER_DAY);

    // Create and deploy an app seamlessly on the trial slot without any card/checkout!
    let create_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"name":"trial-hello"}"#),
    )
    .await
    .unwrap();
    assert_eq!(create_resp.status(), 201);
    let app_json = resp_json(create_resp).await;
    let app_id = app_json["app_id"].as_str().unwrap().to_string();
    let app_host = app_json["domains"][0].as_str().unwrap().to_string();
    assert_eq!(app_json["assigned_package_tier"], "trial_starter");

    let solid = build_test_solid(r#"(module (func (export "run") (nop)))"#, "trial-hello");
    daemon.deploy_release(&app_id, solid).await.unwrap();
    let live_resp = daemon.execute_tenant_http(&app_host, "GET", "/").await;
    assert_eq!(live_resp.status(), 200);

    // Trial org with 1 trial slot cannot create a 2nd app (402).
    let second_app = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"name":"trial-second"}"#),
    )
    .await
    .unwrap();
    assert_eq!(second_app.status(), 402);

    // Trial slot NEVER auto-consumes purchased org overage credits!
    {
        let mut org = daemon.accounts.get_account(&org_id).unwrap();
        org.prepaid_microcents = 500_000_000; // $5.00 credits sitting on org
        org.package_slots[0].period_fuel_consumed = 10_000_000; // trial fuel exhausted
        daemon.accounts.upsert_account(org);
        let mut t = daemon.registry.get_tenant(&app_id).unwrap();
        t.period_fuel_consumed = 10_000_000;
        t.app_period_covered_fuel = 10_000_000;
        daemon.registry.upsert_tenant(t);
    }
    let trial_exhausted_resp = daemon.execute_tenant_http(&app_host, "GET", "/").await;
    assert_eq!(trial_exhausted_resp.status(), 503);
    // Org prepaid credits MUST remain 100% untouched!
    assert_eq!(
        daemon.accounts.get_account(&org_id).unwrap().prepaid_microcents,
        500_000_000,
        "trial slot must NEVER auto-consume purchased org credits"
    );

    // Monthly allowance resets at day 30 from sign-up (second period runs day 30..40, no reset after day 30).
    let day30 = signup_ts + 30 * SECONDS_PER_DAY;
    {
        let mut org = daemon.accounts.get_account(&org_id).unwrap();
        assert!(org.package_slots[0].maybe_reset_period(day30));
        assert_eq!(org.package_slots[0].period_fuel_consumed, 0);
        assert_eq!(org.package_slots[0].next_period_reset_epoch_s(day30), None);
        daemon.accounts.upsert_account(org);
    }

    // At day 40: sweep moves trial to Grace, stops app, retains bundle/config/hostname.
    let day40 = signup_ts + 40 * SECONDS_PER_DAY;
    let rep40 = daemon.sweep_expired_slots_and_trials_at(day40).await;
    assert_eq!(rep40.moved_to_grace, 1);
    assert_eq!(rep40.purged_trial_apps, 0);
    let tenant_grace = daemon.registry.get_tenant(&app_id).expect("app retained during 7-day grace");
    assert!(!tenant_grace.subscription_active);
    assert!(tenant_grace.active_release_sha256.is_some());
    match daemon.evaluate_app_availability(&tenant_grace, None, day40) {
        AppAvailability::Unavailable { public_kind, diagnostic } => {
            assert!(matches!(public_kind, PublicUnavailableKind::TrialEnded));
            assert_eq!(diagnostic.code, AppDiagnosticCode::TrialEnded);
            assert_eq!(diagnostic.http_status, 402);
        }
        AppAvailability::Available => panic!("expected trial_ended unavailability at day 40"),
    }

    // At day 47 (grace ended): permanently purges expired trial app (never touching BYO S3 buckets!),
    // while retaining anti-duplicate-trial claims!
    let day47 = signup_ts + 47 * SECONDS_PER_DAY;
    let rep47 = daemon.sweep_expired_slots_and_trials_at(day47).await;
    assert_eq!(rep47.expired_slots, 1);
    assert_eq!(rep47.purged_trial_apps, 1);
    assert!(daemon.registry.get_tenant(&app_id).is_none());

    // Inviting another member into the org MUST NOT grant a second trial!
    let inv_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/org/users/invite",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"username":"bob","role":"developer"}"#),
    )
    .await
    .unwrap();
    assert_eq!(inv_resp.status(), 201);
    assert_eq!(
        daemon.accounts.get_account(&org_id).unwrap().package_slots.len(),
        1,
        "inviting members must never grant a second trial slot"
    );

    // IP daily rate limit (max_signups_per_ip_per_day = 2): 2nd signup from ip1 succeeds, 3rd gets 429!
    let (st2, _, _) = register_via_api(&daemon, "Org Two", "u2", b"trial-cred-2", ip1).await;
    assert_eq!(st2, 200);
    let (st3, _, err3) = register_via_api(&daemon, "Org Three", "u3", b"trial-cred-3", ip1).await;
    assert_eq!(st3, 429, "3rd signup from same IP must hit daily rate limit: {err3}");

    // Global active trial cap (`max_active_global = 3`): distinct IPs fill up to 3 active trials,
    // and the 4th org signs up WITHOUT a free trial slot (`trial_granted == false`).
    let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 30));
    let ip4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 40));
    // Currently org 1 expired at day 47, org 2 is active (count = 1). Add 2 more active -> count = 3.
    let (s_a, _, b_a) = register_via_api(&daemon, "Cap A", "ua", b"cap-cred-a", ip2).await;
    assert_eq!(s_a, 200);
    assert_eq!(b_a["org"]["trial_granted"], true);
    let (s_b, _, b_b) = register_via_api(&daemon, "Cap B", "ub", b"cap-cred-b", ip3).await;
    assert_eq!(s_b, 200);
    assert_eq!(b_b["org"]["trial_granted"], true);
    let (s_c, _, b_c) = register_via_api(&daemon, "Cap C", "uc", b"cap-cred-c", ip4).await;
    assert_eq!(s_c, 200);
    assert_eq!(
        b_c["org"]["trial_granted"], false,
        "global active trial ceiling must prevent granting additional free trials"
    );
}

#[tokio::test]
async fn starter_pro_scale_slots_stripe_checkout_base_rejection_assign_swap_antireset_and_fallback() {
    let wh_secret = "whsec_pkg_test_123";
    let daemon = new_test_daemon(Some(wh_secret), TrialConfig::default());
    let now_s = now_epoch_s();

    // Seed org with an active trial + an app in grace to test in-place upgrade, checkout, assign/swap,
    // anti-reset, and fallback policies.
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    let (st, sess_opt, body) = register_via_api(&daemon, "Pkg Org", "owner", b"pkg-cred-1", ip).await;
    assert_eq!(st, 200);
    let sess = sess_opt.unwrap();
    let org_id = body["org"]["org_id"].as_str().unwrap().to_string();
    let trial_slot_id = body["org"]["trial"]["slot_id"].as_str().unwrap().to_string();
    let trial_orig_expiry = body["org"]["trial"]["paid_through_epoch_s"].as_u64().unwrap();

    // 1. Checkout validation: reject legacy `base_apps` (HTTP 400), reject monthly < $5/mo combined (HTTP 400),
    //    accept monthly >= $5/mo combined (2 Starter + 1 Pro = $5/mo, and 1 Scale = $10/mo -> hits 503 only because Stripe secret key is unset, not 400!).
    let base_rej = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/billing/checkout",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"kind":"base_apps","app_count":1,"interval":"year"}"#),
    )
    .await
    .unwrap();
    assert_eq!(base_rej.status(), 400);
    let base_err = resp_json(base_rej).await;
    assert!(base_err["error"].as_str().unwrap().contains("packages"));

    // 1 Starter ($1) + 1 Pro ($3) = $4/mo < $5/mo minimum -> HTTP 400
    let monthly_4usd = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/billing/checkout",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"kind":"packages","interval":"month","items":[{"tier":"starter","quantity":1},{"tier":"pro","quantity":1}]}"#),
    )
    .await
    .unwrap();
    assert_eq!(monthly_4usd.status(), 400);

    // 2 Starter ($2) + 1 Pro ($3) = $5/mo -> passes validation (503 only because live Stripe key is unset)!
    let monthly_5usd = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/billing/checkout",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"kind":"packages","interval":"month","items":[{"tier":"starter","quantity":2},{"tier":"pro","quantity":1}]}"#),
    )
    .await
    .unwrap();
    assert_eq!(monthly_5usd.status(), 503);

    // 1 Scale ($10/mo) -> passes validation (503 only because live Stripe key is unset)!
    let monthly_scale = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/billing/checkout",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"kind":"packages","interval":"month","items":[{"tier":"scale","quantity":1}]}"#),
    )
    .await
    .unwrap();
    assert_eq!(monthly_scale.status(), 503);

    // 2. Create a trial app & simulate it stopped in grace period before purchasing paid slots via Stripe webhook.
    let app1_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"name":"in-place-app"}"#),
    )
    .await
    .unwrap();
    assert_eq!(app1_resp.status(), 201);
    let app1_json = resp_json(app1_resp).await;
    let app1_id = app1_json["app_id"].as_str().unwrap().to_string();
    let app1_host = app1_json["domains"][0].as_str().unwrap().to_string();
    daemon
        .deploy_release(&app1_id, build_test_solid(r#"(module (func (export "run") (nop)))"#, "a1"))
        .await
        .unwrap();
    {
        let mut t = daemon.registry.get_tenant(&app1_id).unwrap();
        t.subscription_active = false; // simulate stopped during grace
        daemon.registry.upsert_tenant(t);
    }

    // Deliver Stripe webhook purchasing 1 Starter + 1 Pro + 1 Scale with `assign_tenant_id = app1_id`!
    let wh_payload = serde_json::json!({
        "id": "evt_pkg_mixed_1",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "payment_status": "paid",
                "currency": "usd",
                "customer": "cus_pkg_1",
                "subscription": "sub_pkg_1",
                "amount_total": 14000,
                "metadata": {
                    "account_id": org_id,
                    "kind": "packages",
                    "interval": "year",
                    "items_json": r#"[{"tier":"starter","quantity":1},{"tier":"pro","quantity":1},{"tier":"scale","quantity":1}]"#,
                    "assign_tenant_id": app1_id
                }
            }
        }
    })
    .to_string();
    let wh_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_stripe_webhook(wh_secret, &wh_payload),
        Bytes::from(wh_payload.clone()),
    )
    .await
    .unwrap();
    assert_eq!(wh_resp.status(), 200);

    // Duplicate webhook delivery MUST be idempotent (zero duplicate slots)!
    let wh_dup = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_stripe_webhook(wh_secret, &wh_payload),
        Bytes::from(wh_payload),
    )
    .await
    .unwrap();
    assert_eq!(wh_dup.status(), 200);

    let org_after = daemon.accounts.get_account(&org_id).unwrap();
    // 1 trial + 3 paid = 4 slots total!
    assert_eq!(org_after.package_slots.len(), 4);
    // In-place upgrade restored app1 automatically, preserved hostname/release, and released trial slot WITHOUT extending its 40-day expiry!
    let app1_now = daemon.registry.get_tenant(&app1_id).unwrap();
    assert!(app1_now.subscription_active);
    assert_eq!(app1_now.domains[0], app1_host);
    assert_eq!(app1_now.assigned_package_tier, Some(PackageTier::Starter));
    let trial_slot_now = org_after.slot_by_id(&trial_slot_id).unwrap();
    assert!(trial_slot_now.assigned_tenant_id.is_none());
    assert_eq!(trial_slot_now.paid_through_epoch_s, trial_orig_expiry);

    // 3. Create app2 (gets Pro slot) & test atomic swap + cross-org rejection + anti-reset usage tracking!
    let app2_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"name":"swap-target","preferred_tier":"pro"}"#),
    )
    .await
    .unwrap();
    assert_eq!(app2_resp.status(), 201);
    let app2_id = resp_json(app2_resp).await["app_id"].as_str().unwrap().to_string();
    let app1_slot = daemon.accounts.get_account(&org_id).unwrap().slot_for_tenant(&app1_id).unwrap().slot_id.clone();
    let app2_slot = daemon.accounts.get_account(&org_id).unwrap().slot_for_tenant(&app2_id).unwrap().slot_id.clone();

    // Seed 8M covered fuel usage on app1 & its Starter slot before swapping.
    {
        let mut org = daemon.accounts.get_account(&org_id).unwrap();
        org.slot_by_id_mut(&app1_slot).unwrap().period_fuel_consumed = 8_000_000;
        daemon.accounts.upsert_account(org);
        let mut t = daemon.registry.get_tenant(&app1_id).unwrap();
        t.period_fuel_consumed = 8_000_000;
        t.app_period_covered_fuel = 8_000_000;
        daemon.registry.upsert_tenant(t);
    }

    // Atomic swap: move app1 onto app2's Pro slot and app2 onto app1's Starter slot in one call!
    let swap_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/apps/{app1_id}/package"),
        &cookie_csrf_headers(&sess),
        Bytes::from(
            serde_json::json!({ "slot_id": app2_slot, "swap_with_app_id": app2_id }).to_string(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(swap_resp.status(), 200);
    let org_swapped = daemon.accounts.get_account(&org_id).unwrap();
    assert_eq!(org_swapped.slot_for_tenant(&app1_id).unwrap().slot_id, app2_slot);
    assert_eq!(org_swapped.slot_for_tenant(&app2_id).unwrap().slot_id, app1_slot);
    // Anti-reset check: app1_slot STILL retains its 8M consumed fuel (never reset on swap!),
    // AND app1 still retains its 8M `app_period_covered_fuel`!
    assert_eq!(org_swapped.slot_by_id(&app1_slot).unwrap().period_fuel_consumed, 8_000_000);
    assert_eq!(daemon.registry.get_tenant(&app1_id).unwrap().app_period_covered_fuel, 8_000_000);

    // Cross-org assignment MUST be rejected!
    let (_, sess_other_opt, _) = register_via_api(
        &daemon,
        "Other Org",
        "eve",
        b"other-cred-1",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
    )
    .await;
    let sess_other = sess_other_opt.unwrap();
    let xorg_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/apps/{app1_id}/package"),
        &cookie_csrf_headers(&sess_other),
        Bytes::from(serde_json::json!({ "slot_id": app2_slot }).to_string()),
    )
    .await
    .unwrap();
    assert_eq!(xorg_resp.status(), 403);

    // 4. Prorated upgrade preview & apply (`Starter -> Pro`), plus scheduled period-end downgrade!
    let up_prev = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/billing/slots/{app1_slot}/upgrade"),
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"target_tier":"pro","preview_only":true}"#),
    )
    .await
    .unwrap();
    assert_eq!(up_prev.status(), 200);
    let up_prev_json = resp_json(up_prev).await;
    assert_eq!(up_prev_json["preview"], true);
    assert!(up_prev_json["upgrade"]["prorated_cents"].as_u64().unwrap() > 0);

    let up_do = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/billing/slots/{app1_slot}/upgrade"),
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"target_tier":"pro","preview_only":false}"#),
    )
    .await
    .unwrap();
    assert_eq!(up_do.status(), 200);
    assert_eq!(
        daemon.accounts.get_account(&org_id).unwrap().slot_by_id(&app1_slot).unwrap().tier,
        PackageTier::Pro
    );

    let down_do = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/billing/slots/{app1_slot}/downgrade"),
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"target_tier":"starter","cancel":false,"preview_only":false}"#),
    )
    .await
    .unwrap();
    assert_eq!(down_do.status(), 200);
    let slot_after_down = daemon.accounts.get_account(&org_id).unwrap().slot_by_id(&app1_slot).unwrap().clone();
    // Stays Pro until renewal; downgrade scheduled for period end!
    assert_eq!(slot_after_down.tier, PackageTier::Pro);
    assert_eq!(slot_after_down.scheduled_downgrade_tier, Some(PackageTier::Starter));

    // 5. Unassign app1 + fallback policy (`hard_stop` default stops it; `payg_credits` with credits restores it!)
    let unassign = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/apps/{app1_id}/package"),
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"mode":"unassign"}"#),
    )
    .await
    .unwrap();
    assert_eq!(unassign.status(), 200);
    assert!(!daemon.registry.get_tenant(&app1_id).unwrap().subscription_active);
    assert_eq!(daemon.execute_tenant_http(&app1_host, "GET", "/").await.status(), 503);

    // Fund org with $5 credits & switch fallback to `payg_credits` -> app1 is automatically restored!
    {
        let mut org = daemon.accounts.get_account(&org_id).unwrap();
        org.prepaid_microcents = 5 * MICROCENTS_PER_USD;
        daemon.accounts.upsert_account(org);
    }
    let fb = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::PUT,
        "/api/org/fallback",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"apps_without_package":"payg_credits"}"#),
    )
    .await
    .unwrap();
    assert_eq!(fb.status(), 200);
    assert!(daemon.registry.get_tenant(&app1_id).unwrap().subscription_active);
    assert_eq!(daemon.execute_tenant_http(&app1_host, "GET", "/").await.status(), 200);

    // 6. Multi-service stack counts each service against available slots (trial-only org with 1 slot blocked on 2 services!)
    let (_, sess_stack_opt, body_stack) = register_via_api(
        &daemon,
        "Trial Stack Org",
        "stuser",
        b"stack-trial-cred",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
    )
    .await;
    let _ = body_stack;
    let sess_stack = sess_stack_opt.unwrap();
    let two_svc_yaml = r#"
name: two-svc
services:
  web:
    solid: ./web.solid
  api:
    solid: ./api.solid
"#;
    let stack_prep = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/stacks/deploy/prepare",
        &cookie_csrf_headers(&sess_stack),
        Bytes::from(serde_json::json!({ "stack_yaml": two_svc_yaml, "create_upload_urls": true }).to_string()),
    )
    .await
    .unwrap();
    assert_eq!(
        stack_prep.status(),
        402,
        "trial org with 1 slot MUST be rejected when deploying a 2-service stack"
    );

    // 7. Legacy Base customer preservation: existing BaseLegacy slot keeps 50M fuel, 10MB db, 1GiB egress, 1 domain
    let legacy_org = AccountRecord {
        account_id: "org_legacy_base".into(),
        handle: "Legacy Co".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 1,
        package_slots: vec![PackageSlotRecord::new_paid(
            "org_legacy_base",
            "slot_legacy_1".into(),
            PackageTier::BaseLegacy,
            SlotInterval::Year,
            Some("sub_legacy_1".into()),
            None,
            now_s,
            now_s + 365 * SECONDS_PER_DAY,
            7,
        )],
        ..AccountRecord::default()
    };
    daemon.accounts.upsert_account(legacy_org);
    let sub_upd = serde_json::json!({
        "id": "evt_legacy_upd_1",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": "sub_legacy_1",
                "status": "active",
                "current_period_end": now_s + 400 * SECONDS_PER_DAY,
                "cancel_at_period_end": false,
                "metadata": { "account_id": "org_legacy_base" }
            }
        }
    })
    .to_string();
    let upd_r = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_stripe_webhook(wh_secret, &sub_upd),
        Bytes::from(sub_upd),
    )
    .await
    .unwrap();
    assert_eq!(upd_r.status(), 200);
    assert_eq!(
        daemon.accounts.get_account("org_legacy_base").unwrap().package_slots[0].tier,
        PackageTier::BaseLegacy,
        "BaseLegacy must NEVER be auto-converted without customer choice"
    );
}

#[tokio::test]
async fn custom_domain_enforcement_across_trial_paid_rest_mcp_stacks_and_downgrade() {
    let daemon = new_test_daemon(None, TrialConfig::default());
    let now_s = now_epoch_s();
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55));

    let (st, sess_opt, body) = register_via_api(&daemon, "Domain Org", "domowner", b"dom-cred-1", ip).await;
    assert_eq!(st, 200);
    let sess = sess_opt.unwrap();
    let org_id = body["org"]["org_id"].as_str().unwrap().to_string();
    let trial_slot_id = body["org"]["trial"]["slot_id"].as_str().unwrap().to_string();

    // Create trial app
    let app_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps",
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"name":"dom-trial"}"#),
    )
    .await
    .unwrap();
    assert_eq!(app_resp.status(), 201);
    let app_id = resp_json(app_resp).await["app_id"].as_str().unwrap().to_string();

    // 1. REST blocks custom domain on trial app BEFORE registering any Cloudflare record!
    let rest_dom = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/apps/{app_id}/domains"),
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"hostname":"trial.example.org"}"#),
    )
    .await
    .unwrap();
    assert_eq!(rest_dom.status(), 402);
    let rest_err = resp_json(rest_dom).await["error"].as_str().unwrap().to_string();
    assert!(rest_err.contains("*.grexie.dev"));
    assert!(rest_err.contains("Starter, Pro or Scale"));
    assert!(daemon.cloudflare_saas.get_record("trial.example.org").is_none());

    // 2. MCP blocks custom domain on trial app!
    let org = daemon.accounts.get_account(&org_id).unwrap();
    let user = daemon.accounts.list_org_users(&org_id).into_iter().next().unwrap();
    let ctx = AuthContext::from_session(org.clone(), user.clone());
    let (_, mcp_dom) = handle_mcp_jsonrpc(
        &daemon,
        &ctx,
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "solid_hosted_add_custom_domain", "arguments": { "app_id": app_id, "hostname": "mcp-trial.example.org" } }
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(mcp_dom["result"]["isError"], true);
    assert!(mcp_dom["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("*.grexie.dev"));

    // 3. Stacks block custom domains on trial slot BEFORE staging!
    let stack_with_cd = r#"
name: trial-cd-stack
services:
  web:
    solid: ./web.solid
    domains:
      - stack-trial.example.org
"#;
    // Unassign trial app first so 1 trial slot is free for the stack
    let _ = daemon
        .unassign_app_package(&org_id, &app_id, None, now_s)
        .await;
    let stack_err = stacks::prepare_stack_deploy(
        &daemon,
        &ctx,
        stacks::StackDeployRequest {
            stack_yaml: stack_with_cd.into(),
            name: None,
            resolved_envs: HashMap::new(),
            services_artifacts: HashMap::new(),
            create_upload_urls: true,
            ttl_seconds: None,
        },
    )
    .await
    .unwrap_err();
    assert!(stack_err.to_string().contains("*.grexie.dev"));

    // 4. Add paid Starter (1 domain), Pro (1 domain), and Scale (3 domains) slots and verify limits!
    {
        let mut o = daemon.accounts.get_account(&org_id).unwrap();
        o.package_slots.push(PackageSlotRecord::new_paid(
            &org_id,
            "slot_starter_cd".into(),
            PackageTier::Starter,
            SlotInterval::Year,
            None,
            None,
            now_s,
            now_s + 365 * SECONDS_PER_DAY,
            7,
        ));
        o.package_slots.push(PackageSlotRecord::new_paid(
            &org_id,
            "slot_pro_cd".into(),
            PackageTier::Pro,
            SlotInterval::Year,
            None,
            None,
            now_s,
            now_s + 365 * SECONDS_PER_DAY,
            7,
        ));
        o.package_slots.push(PackageSlotRecord::new_paid(
            &org_id,
            "slot_scale_cd".into(),
            PackageTier::Scale,
            SlotInterval::Year,
            None,
            None,
            now_s,
            now_s + 365 * SECONDS_PER_DAY,
            7,
        ));
        daemon.accounts.upsert_account(o);
    }

    // Move app to Starter -> 1st custom domain succeeds, 2nd rejected!
    daemon
        .assign_app_package(&org_id, &app_id, Some("slot_starter_cd"), None, None, false, None, now_s)
        .await
        .unwrap();
    let d1 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/apps/{app_id}/domains"),
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"hostname":"one.example.org"}"#),
    )
    .await
    .unwrap();
    assert_eq!(d1.status(), 201);
    let d2 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/apps/{app_id}/domains"),
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"hostname":"two.example.org"}"#),
    )
    .await
    .unwrap();
    assert_eq!(d2.status(), 402);

    // Move app to Scale -> up to 3 custom domains allowed, 4th rejected!
    daemon
        .assign_app_package(&org_id, &app_id, Some("slot_scale_cd"), None, None, false, None, now_s)
        .await
        .unwrap();
    for h in ["two.example.org", "three.example.org"] {
        let r = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            &format!("/api/apps/{app_id}/domains"),
            &cookie_csrf_headers(&sess),
            Bytes::from(serde_json::json!({ "hostname": h }).to_string()),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), 201, "expected 201 for {h}");
    }
    let d4 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/apps/{app_id}/domains"),
        &cookie_csrf_headers(&sess),
        Bytes::from(r#"{"hostname":"four.example.org"}"#),
    )
    .await
    .unwrap();
    assert_eq!(d4.status(), 402);

    // Downgrading Scale (3 domains) -> Pro (1 domain) is blocked (409) without explicit `remove_excess_domains: true`!
    let blocked_down = daemon
        .assign_app_package(&org_id, &app_id, Some("slot_pro_cd"), None, None, false, None, now_s)
        .await;
    assert_eq!(blocked_down.unwrap_err().0, 409);

    // Confirming `remove_excess_domains: true` trims domains to 1 and succeeds!
    daemon
        .assign_app_package(&org_id, &app_id, Some("slot_pro_cd"), None, None, true, None, now_s)
        .await
        .unwrap();
    assert_eq!(daemon.registry.get_tenant(&app_id).unwrap().custom_domain_count(), 1);

    // Even if a custom domain somehow sits on a tenant moved back to TrialStarter, request-path MUST NEVER serve it!
    daemon
        .sync_custom_hostname_dcv_status("one.example.org", "active", "active")
        .await
        .unwrap();
    {
        let mut org = daemon.accounts.get_account(&org_id).unwrap();
        org.unassign_tenant_slot(&app_id);
        org.slot_by_id_mut(&trial_slot_id).unwrap().assigned_tenant_id = Some(app_id.clone());
        daemon.accounts.upsert_account(org);
    }
    let custom_on_trial = daemon.execute_tenant_http("one.example.org", "GET", "/").await;
    assert_eq!(custom_on_trial.status(), 503);
}

#[tokio::test]
async fn one_click_mcp_passkey_oauth_dcr_cimd_trial_scoped_and_fallback_signup() {
    let daemon = new_test_daemon(None, TrialConfig::default());
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));

    // 1. Metadata advertises CIMD support.
    let meta_resp = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::GET,
        "/.well-known/oauth-authorization-server",
        "",
        &hyper::HeaderMap::new(),
        Bytes::new(),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(meta_resp.status(), 200);
    assert_eq!(resp_json(meta_resp).await["client_id_metadata_document_supported"], true);

    // 2. CIMD SSRF protection rejects private/metadata URLs!
    assert!(oauth::fetch_cimd_client("https://127.0.0.1/client.json").await.is_err());
    assert!(oauth::fetch_cimd_client("https://169.254.169.254/latest/meta-data").await.is_err());

    // 3. DCR with `claude://` redirect scheme succeeds!
    let reg_resp = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/register",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"client_name":"Claude Desktop","redirect_uris":["claude://oauth/callback"]}"#),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(reg_resp.status(), 201);
    let reg_json = resp_json(reg_resp).await;
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();
    assert_eq!(reg_json["inactivity_ttl_days"], 90);

    // 4. `GET /oauth/authorize` renders British English one-click Passkey onboarding UI with strict CSP!
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge_s256 = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let auth_q = format!(
        "response_type=code&client_id={client_id}&redirect_uri=claude%3A%2F%2Foauth%2Fcallback&state=st_abc&code_challenge={challenge_s256}&code_challenge_method=S256"
    );
    let auth_resp = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::GET,
        "/oauth/authorize",
        &auth_q,
        &hyper::HeaderMap::new(),
        Bytes::new(),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(auth_resp.status(), 200);
    let csp = auth_resp.headers().get("content-security-policy").unwrap().to_str().unwrap();
    assert!(!csp.contains("unsafe-inline"));
    let html = String::from_utf8(auth_resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains(r#"lang="en-GB""#));
    assert!(html.contains("Create account &amp; connect with Passkey"));
    assert!(html.contains("Sign in with existing Passkey"));
    assert!(html.contains("40 days"));

    // 5. One-click Passkey signup: failed attestation leaves ZERO partial account/trial!
    let opts_r = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/signup/options",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "client_id": client_id,
                "redirect_uri": "claude://oauth/callback",
                "state": "st_abc",
                "code_challenge": challenge_s256,
                "code_challenge_method": "S256"
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(opts_r.status(), 200);
    let opts_j = resp_json(opts_r).await;
    let bad_ver = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/signup/verify",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "challenge": opts_j["challenge"],
                "id": "bad",
                "client_data_json": "e30",
                "attestation_object": "oA"
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(bad_ver.status(), 400);
    assert!(daemon.accounts.list_accounts().is_empty(), "failed signup must leave zero partial accounts");

    // 6. Valid one-click Passkey signup creates account + 40d trial + returns redirect_to with auth code!
    let opts2 = resp_json(
        oauth::maybe_handle_oauth_route_with_ip(
            &daemon,
            &hyper::Method::POST,
            "/oauth/signup/options",
            "",
            &hyper::HeaderMap::new(),
            Bytes::from(
                serde_json::json!({
                    "client_id": client_id,
                    "redirect_uri": "claude://oauth/callback",
                    "state": "st_ok",
                    "code_challenge": challenge_s256,
                    "code_challenge_method": "S256",
                    "org_name": "OneClick Studio",
                    "username": "tim"
                })
                .to_string(),
            ),
            ip,
        )
        .await
        .unwrap(),
    )
    .await;
    let ch2 = opts2["challenge"].as_str().unwrap().to_string();
    let sk = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let cred_raw = b"oauth-oneclick-cred-1";
    let att_obj = build_es256_attestation_object(daemon.passkey.rp_id(), cred_raw, sk.verifying_key());
    let cd = serde_json::json!({
        "type": "webauthn.create",
        "challenge": ch2,
        "origin": "https://solid.grexie.com"
    })
    .to_string();
    let ver2 = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/signup/verify",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "challenge": ch2,
                "id": B64U.encode(cred_raw),
                "client_data_json": B64U.encode(cd.as_bytes()),
                "attestation_object": B64U.encode(&att_obj)
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(ver2.status(), 200);
    let owner_sess = extract_set_cookie_session(&ver2);
    let ver2_j = resp_json(ver2).await;
    let org_id = ver2_j["org_id"].as_str().unwrap().to_string();
    let redir = ver2_j["redirect_to"].as_str().unwrap().to_string();
    assert!(redir.starts_with("claude://oauth/callback?code="));
    let auth_code = redir
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    // Token exchange with wrong PKCE verifier consumes code & fails!
    // First test valid exchange, then test replay fails!
    let tok_resp = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/token",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "grant_type": "authorization_code",
                "code": auth_code,
                "client_id": client_id,
                "redirect_uri": "claude://oauth/callback",
                "code_verifier": verifier
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(tok_resp.status(), 200);
    let tok_j = resp_json(tok_resp).await;
    assert_eq!(tok_j["trial_scoped"], true);
    let access_token = tok_j["access_token"].as_str().unwrap().to_string();

    // Code replay MUST be rejected!
    let replay_r = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/token",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "grant_type": "authorization_code",
                "code": auth_code,
                "client_id": client_id,
                "redirect_uri": "claude://oauth/callback",
                "code_verifier": verifier
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(replay_r.status(), 400);

    // 7. Trial-scoped token can create 1 app (auto-bound) but CANNOT manage users, billing, domains, or 2nd app!
    let mut bearer_hdrs = hyper::HeaderMap::new();
    bearer_hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {access_token}")).unwrap(),
    );

    let mcp_create1 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/mcp",
        &bearer_hdrs,
        Bytes::from(
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "solid_hosted_create_app", "arguments": { "name": "agent-trial-1" } }
            })
            .to_string(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(mcp_create1.status(), 200);
    let c1_j = resp_json(mcp_create1).await;
    assert_eq!(c1_j["result"]["isError"], false);
    let bound_app_id = c1_j["result"]["structuredContent"]["app_id"].as_str().unwrap().to_string();

    // Blocked actions for trial-scoped credential:
    for (tool, args) in [
        ("solid_hosted_create_app", serde_json::json!({ "name": "agent-trial-2" })),
        ("solid_hosted_create_checkout", serde_json::json!({ "kind": "packages", "tier": "starter" })),
        ("solid_hosted_manage_users", serde_json::json!({ "action": "invite", "username": "eve" })),
        ("solid_hosted_add_custom_domain", serde_json::json!({ "app_id": bound_app_id, "hostname": "a.example.org" })),
        ("solid_hosted_set_org_env", serde_json::json!({ "key": "SECRET", "value": "x" })),
    ] {
        let r = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            "/mcp",
            &bearer_hdrs,
            Bytes::from(
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": { "name": tool, "arguments": args }
                })
                .to_string(),
            ),
        )
        .await
        .unwrap();
        let j = resp_json(r).await;
        assert_eq!(j["result"]["isError"], true, "trial-scoped token MUST NOT be allowed to call {tool}");
    }

    // Existing user approving via `/oauth/approve` connects WITHOUT granting a duplicate trial!
    let approve_r = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/approve",
        "",
        &cookie_csrf_headers(&owner_sess),
        Bytes::from(
            serde_json::json!({
                "client_id": client_id,
                "redirect_uri": "claude://oauth/callback",
                "state": "st_existing",
                "code_challenge": challenge_s256,
                "code_challenge_method": "S256"
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(approve_r.status(), 200);
    assert_eq!(daemon.accounts.get_account(&org_id).unwrap().package_slots.len(), 1);

    // Token revocation via `DELETE /api/auth/mcp-tokens/:id` immediately revokes!
    let list_toks = resp_json(
        api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::GET,
            "/api/auth/mcp-tokens",
            &cookie_csrf_headers(&owner_sess),
            Bytes::new(),
        )
        .await
        .unwrap(),
    )
    .await;
    let tok_id = list_toks["mcp_tokens"][0]["token_id"].as_str().unwrap().to_string();
    assert_eq!(list_toks["mcp_tokens"][0]["bound_app_id"], bound_app_id);
    assert_eq!(list_toks["mcp_tokens"][0]["inactivity_ttl_days"], 90);
    let del_r = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::DELETE,
        &format!("/api/auth/mcp-tokens/{tok_id}"),
        &cookie_csrf_headers(&owner_sess),
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(del_r.status(), 200);
    let after_rev = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/mcp",
        &bearer_hdrs,
        Bytes::from(r#"{"jsonrpc":"2.0","id":9,"method":"tools/list"}"#),
    )
    .await
    .unwrap();
    assert_eq!(after_rev.status(), 401);

    // 8. Unauthenticated MCP fallback (`solid_hosted_start_signup` ONLY; blocks everything else with 401!)
    let unauth_list = api::maybe_handle_platform_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/mcp",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(unauth_list.status(), 200);
    let ul_j = resp_json(unauth_list).await;
    let tools = ul_j["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["name"], "solid_hosted_start_signup");

    // Calling any non-signup tool unauthenticated returns 401 with RFC 9728 WWW-Authenticate!
    let unauth_apps = api::maybe_handle_platform_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/mcp",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"solid_hosted_list_apps","arguments":{}}}"#),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(unauth_apps.status(), 401);
    assert!(unauth_apps
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("oauth-protected-resource"));

    // Start fallback signup -> returns ticket URL + single-use (poll_id, poll_token) and NO pre-bound Mcp-Session-Id!
    let start_r = api::maybe_handle_platform_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/mcp",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"solid_hosted_start_signup","arguments":{"client_name":"Fallback Agent"}}}"#),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(start_r.status(), 200);
    assert!(
        start_r.headers().get("mcp-session-id").is_none(),
        "start_signup must not pre-bind an Mcp-Session-Id before exchange"
    );
    let start_j = resp_json(start_r).await;
    let sc = &start_j["result"]["structuredContent"];
    let signup_url = sc["signup_url"].as_str().unwrap().to_string();
    let poll_id = sc["poll_id"].as_str().unwrap().to_string();
    let poll_token = sc["poll_token"].as_str().unwrap().to_string();
    let ticket_id = signup_url.split("ticket=").nth(1).unwrap().to_string();

    // Complete ticket with existing user Passkey session via `/oauth/approve` (no duplicate trial!)
    let comp_r = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/approve",
        "",
        &cookie_csrf_headers(&owner_sess),
        Bytes::from(serde_json::json!({ "ticket": ticket_id }).to_string()),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(comp_r.status(), 200);

    // Exchange `(poll_id, poll_token)` once to claim a freshly minted authenticated `Mcp-Session-Id`!
    let claim_r = api::maybe_handle_platform_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/mcp",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {
                    "name": "solid_hosted_start_signup",
                    "arguments": {
                        "poll_id": poll_id,
                        "poll_token": poll_token
                    }
                }
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(claim_r.status(), 200);
    let sid = claim_r
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(sid.starts_with("mcpsess_"));
    let claim_j = resp_json(claim_r).await;
    assert_eq!(claim_j["result"]["structuredContent"]["status"], "connected");
    assert_eq!(claim_j["result"]["structuredContent"]["session_id"], sid);

    // Subsequent MCP request with the freshly minted `Mcp-Session-Id` is now authenticated!
    let mut sid_hdrs = hyper::HeaderMap::new();
    sid_hdrs.insert("mcp-session-id", HeaderValue::from_str(&sid).unwrap());
    let bound_status = api::maybe_handle_platform_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/mcp",
        &sid_hdrs,
        Bytes::from(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"solid_hosted_account_status","arguments":{}}}"#),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(bound_status.status(), 200);
    let bs_j = resp_json(bound_status).await;
    assert_eq!(bs_j["result"]["isError"], false);
    assert_eq!(bs_j["result"]["structuredContent"]["org_id"], org_id);
}

#[tokio::test]
async fn public_503_unavailable_error_page_all_cases_security_ws_and_owner_diagnostics() {
    let daemon = new_test_daemon(None, TrialConfig::default());
    let now_s = now_epoch_s();

    // Register org with expired trial app & custom domain test app.
    let mut org = AccountRecord {
        account_id: "org_err503".into(),
        handle: "Private Secret Corp".into(),
        prepaid_microcents: 0,
        owned_tenants: vec!["app_503_trial".into()],
        trial_granted: true,
        signup_at_epoch_s: now_s.saturating_sub(42 * SECONDS_PER_DAY),
        package_slots: vec![PackageSlotRecord::new_trial(
            "org_err503",
            "slot_503_t".into(),
            now_s.saturating_sub(42 * SECONDS_PER_DAY),
            &TrialConfig::default(),
        )],
        ..AccountRecord::default()
    };
    org.package_slots[0].assigned_tenant_id = Some("app_503_trial".into());
    let owner = OrgUser {
        user_id: "usr_503".into(),
        org_id: "org_err503".into(),
        username: "owner".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: now_s,
        auth_epoch: 1,
    };
    daemon.accounts.upsert_account(org.clone());
    daemon.accounts.upsert_user(owner.clone());
    let (owner_tok, _) = daemon
        .passkey
        .mint_mcp_token("org_err503", &owner, "owner".into(), &daemon.accounts);

    // Register tenant WITHOUT deploying any Wasm -> verify zero Wasm invocation / zero JIT / zero fuel!
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_503_trial".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["expired-demo.grexie.dev".into()],
        owner_account_id: Some("org_err503".into()),
        assigned_slot_id: Some("slot_503_t".into()),
        assigned_package_tier: Some(PackageTier::TrialStarter),
        ..TenantRecord::default()
    });

    // 1. HTML public response for TrialEnded -> HTTP 503, zero banned terms, zero org/pricing leakage, zero Wasm!
    let html_resp = daemon
        .execute_tenant_http("expired-demo.grexie.dev", "GET", "/")
        .await;
    assert_eq!(html_resp.status(), 503);
    assert_eq!(daemon.jit_compilation_count(), 0);
    assert_eq!(
        daemon.registry.get_tenant("app_503_trial").unwrap().period_fuel_consumed,
        0
    );
    assert!(html_resp.headers().get("retry-after").is_none());
    assert_eq!(html_resp.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(html_resp.headers().get("x-robots-tag").unwrap(), "noindex");
    assert_eq!(html_resp.headers().get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(html_resp.headers().get("vary").unwrap(), "Accept");
    assert_eq!(html_resp.headers().get("cache-control").unwrap(), "no-store");
    assert!(html_resp.headers().get("x-solid-request-id").is_some());
    let mut header_dump = String::new();
    for (k, v) in html_resp.headers() {
        header_dump.push_str(k.as_str());
        header_dump.push(':');
        header_dump.push_str(v.to_str().unwrap_or(""));
        header_dump.push('\n');
    }
    let html_body = String::from_utf8(html_resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html_body.contains(r#"lang="en-GB""#));
    assert!(html_body.contains("This app&#39;s trial period has ended") || html_body.contains("This app's trial period has ended"));
    assert!(html_body.contains("https://solid.grexie.com/console/"));
    assert!(html_body.contains("Open Solid console"));
    assert!(!html_body.contains("Private Secret Corp"));
    assert!(!html_body.contains("trial_ended"));
    for banned in BANNED_PUBLIC_TERMS {
        assert!(!html_body.to_ascii_lowercase().contains(banned), "banned term '{banned}' in HTML");
        assert!(!header_dump.to_ascii_lowercase().contains(banned), "banned term '{banned}' in headers");
    }

    // 2. JSON Accept negotiation -> HTTP 503 with exact §16.4 schema!
    let mut json_hdrs = hyper::HeaderMap::new();
    json_hdrs.insert("accept", HeaderValue::from_static("application/json"));
    let json_r = daemon
        .execute_tenant_http_with_headers(
            "expired-demo.grexie.dev",
            "GET",
            "/",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &json_hdrs,
            &[],
        )
        .await;
    assert_eq!(json_r.status(), 503);
    let json_body_str = String::from_utf8(json_r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let j: serde_json::Value = serde_json::from_str(&json_body_str).unwrap();
    assert_eq!(j["error"]["code"], "app_temporarily_unavailable");
    assert_eq!(j["error"]["host"], "expired-demo.grexie.dev");
    assert_eq!(j["error"]["console_url"], "https://solid.grexie.com/console/");
    for banned in BANNED_PUBLIC_TERMS {
        assert!(!json_body_str.to_ascii_lowercase().contains(banned));
    }

    // 3. HEAD returns 503 + headers with EMPTY body!
    let head_r = daemon
        .execute_tenant_http("expired-demo.grexie.dev", "HEAD", "/")
        .await;
    assert_eq!(head_r.status(), 503);
    assert!(head_r.into_body().collect().await.unwrap().to_bytes().is_empty());

    // 4. WebSocket upgrade returns HTTP 503 end-to-end!
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let d_srv = daemon.clone();
        let srv = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let svc = hyper::service::service_fn(move |req| {
                let d = d_srv.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(d.handle_http_with_peer(req, peer.ip()).await)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .with_upgrades()
                .await;
        });
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            b"GET /ws HTTP/1.1\r\nHost: expired-demo.grexie.dev\r\nUpgrade: websocket\r\nConnection: Upgrade, close\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
        s.shutdown().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let ws_raw = String::from_utf8_lossy(&buf);
        assert!(
            ws_raw.starts_with("HTTP/1.1 503"),
            "expected HTTP/1.1 503 on WS upgrade for unavailable app, got: {ws_raw}"
        );
        let _ = srv.await;
    }

    // 5. Authenticated owner API returns 402 with exact diagnostic code (`trial_ended`)!
    let mut own_hdrs = hyper::HeaderMap::new();
    own_hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {owner_tok}")).unwrap(),
    );
    let diag_r = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::GET,
        "/api/apps/app_503_trial/availability",
        &own_hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(diag_r.status(), 402);
    let diag_j = resp_json(diag_r).await;
    assert_eq!(diag_j["code"], "trial_ended");

    // 6. Retry-After omitted when trial ends BEFORE monthly reset, and set to 15 on throughput!
    let no_retry_trial = error_page::build_unavailable_response_at(
        PublicUnavailableKind::UsageLimitReached(UsageLimitSubtype::MonthlyAllowance {
            retry_after_secs: None,
        }),
        "custom.example.com",
        "GET",
        None,
        now_s,
        None,
    );
    assert_eq!(no_retry_trial.status(), 503);
    assert!(no_retry_trial.headers().get("retry-after").is_none());

    let throughput_r = error_page::build_unavailable_response_at(
        PublicUnavailableKind::UsageLimitReached(UsageLimitSubtype::ShortTermThroughput),
        "custom.example.com",
        "GET",
        None,
        now_s,
        None,
    );
    assert_eq!(throughput_r.status(), 503);
    assert_eq!(throughput_r.headers().get("retry-after").unwrap(), "15");
}

#[tokio::test]
async fn production_bugfixes_64mib_download_and_solid_official_billing_exemption() {
    // 1. 64 MiB download & S3 object limits raised cleanly!
    assert_eq!(MAX_GUEST_RESPONSE_BYTES, 64 * 1024 * 1024);
    assert_eq!(solid_storage::MAX_OBJECT_BYTES, 64 * 1024 * 1024);
    assert_eq!(solid_storage::RO_CACHE_MAX_BYTES, 128 * 1024 * 1024);
    assert_eq!(solid_storage::MAX_TOTAL_HANDLE_BYTES, 128 * 1024 * 1024);

    // 2. `solid-official` is exempt from synchronous billing debits even under burst traffic
    //    and exhausted fuel/zero prepaid balance!
    let daemon = new_test_daemon(None, TrialConfig::default());
    assert!(daemon.is_billing_exempt("solid-official"));
    assert!(!daemon.is_billing_exempt("regular-tenant"));

    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "solid-official".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        period_fuel_consumed: 999_999_999, // well past 50M
        period_egress_bytes: 99_000_000_000,
        domains: vec!["solid.grexie.com".into()],
        ..TenantRecord::default()
    });
    let solid = build_test_solid(r#"(module (func (export "run") (nop)))"#, "docs");
    daemon.deploy_release("solid-official", solid).await.unwrap();

    // Burst 16 concurrent requests against `solid-official` -> ALL return 200 (zero 503 billing CAS errors)!
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let d = daemon.clone();
        set.spawn(async move { d.execute_tenant_http("solid.grexie.com", "GET", "/").await.status().as_u16() });
    }
    while let Some(res) = set.join_next().await {
        assert_eq!(res.unwrap(), 200);
    }
}

#[tokio::test]
async fn inactive_mcp_and_api_connections_terminated_and_removed_after_90_days() {
    assert_eq!(INACTIVE_CONNECTION_TTL_DAYS, 90);
    assert_eq!(INACTIVE_CONNECTION_TTL_SECS, 90 * 24 * 60 * 60);

    let daemon = new_test_daemon(None, TrialConfig::default());
    let t0: u64 = 1_750_000_000;

    // Seed an org with BOTH a paid slot (for long-lived API/OAuth token) and a 40-day trial org.
    let org_paid = AccountRecord {
        account_id: "org_inact_paid".into(),
        handle: "Active Paid Org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 2,
        package_slots: vec![PackageSlotRecord::new_paid(
            "org_inact_paid",
            "slot_ip_1".into(),
            PackageTier::Starter,
            SlotInterval::Year,
            None,
            None,
            t0,
            t0 + 365 * SECONDS_PER_DAY,
            7,
        )],
        created_at_epoch_s: t0,
        signup_at_epoch_s: t0,
        ..AccountRecord::default()
    };
    let user_paid = OrgUser {
        user_id: "usr_inact_paid".into(),
        org_id: "org_inact_paid".into(),
        username: "tim".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: t0,
        auth_epoch: 1,
    };
    daemon.accounts.upsert_account(org_paid);
    daemon.accounts.upsert_user(user_paid.clone());

    // Register two dynamic OAuth clients: one idle (created at t0), one active (created at t0, used at day 50).
    let idle_client = OAuthClient {
        client_id: "cid_idle_90d".into(),
        client_name: "Idle Agent".into(),
        redirect_uris: vec!["claude://cb".into()],
        created_at_epoch_s: t0,
        expires_at_epoch_s: t0 + 90 * SECONDS_PER_DAY,
        last_used_at: None, // never used -> defaults to created_at_epoch_s
        is_cimd: false,
    };
    let active_client = OAuthClient {
        client_id: "cid_active_90d".into(),
        client_name: "Active Agent".into(),
        redirect_uris: vec!["claude://cb".into()],
        created_at_epoch_s: t0,
        expires_at_epoch_s: t0 + 90 * SECONDS_PER_DAY,
        last_used_at: Some(t0 as i64),
        is_cimd: false,
    };
    daemon.oauth.upsert_client(idle_client);
    daemon.oauth.upsert_client(active_client);

    // 1. Token never used (`last_used_at: None`, `created_at_epoch_s: t0`, hard expiry 365d) bound to `cid_idle_90d`:
    let raw_idle_tok = "sh_live_idle_never_used_token_001";
    let idle_hash = PasskeyAuth::sha256_hex(raw_idle_tok);
    daemon.accounts.upsert_mcp_token(McpTokenRecord {
        token_id: "tok_idle_1".into(),
        token_sha256: idle_hash.clone(),
        account_id: "org_inact_paid".into(),
        user_id: "usr_inact_paid".into(),
        name: "Idle API Token".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: t0,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: t0 + 365 * SECONDS_PER_DAY,
        last_used_at: None,
        trial_scoped: false,
        client_name: Some("Idle Agent".into()),
        bound_client_id: Some("cid_idle_90d".into()),
        bound_app_id: None,
    });

    // At day 90: auth check IMMEDIATELY rejects with InactiveTerminated AND removes token + orphaned dynamic OAuth client!
    let day90 = t0 + 90 * SECONDS_PER_DAY;
    let mut idle_hdrs = hyper::HeaderMap::new();
    idle_hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {raw_idle_tok}")).unwrap(),
    );
    match api::resolve_caller_detailed_at(&daemon, &idle_hdrs, day90).await {
        CallerResolution::InactiveTerminated => {}
        _ => panic!("expected InactiveTerminated at day 90 for never-used token"),
    }
    assert!(
        !daemon.accounts.has_mcp_token(&idle_hash),
        "inactive token MUST be automatically removed on auth check"
    );
    assert!(
        daemon.oauth.get_client_at("cid_idle_90d", day90).is_none(),
        "associated dynamic OAuth client with zero active tokens MUST be removed"
    );

    // Also verify HTTP 401 message returned by `/api/auth/me` and `/mcp` when a live token is >= 90d inactive!
    let now_s = now_epoch_s();
    let stale_now_raw = "sh_live_stale_90d_live_clock_002";
    let stale_now_hash = PasskeyAuth::sha256_hex(stale_now_raw);
    daemon.accounts.upsert_mcp_token(McpTokenRecord {
        token_id: "tok_stale_live".into(),
        token_sha256: stale_now_hash.clone(),
        account_id: "org_inact_paid".into(),
        user_id: "usr_inact_paid".into(),
        name: "Stale Token".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: now_s.saturating_sub(120 * SECONDS_PER_DAY),
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: now_s + 200 * SECONDS_PER_DAY,
        last_used_at: Some(now_s.saturating_sub(91 * SECONDS_PER_DAY) as i64),
        ..McpTokenRecord::default()
    });
    let mut stale_hdrs = hyper::HeaderMap::new();
    stale_hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {stale_now_raw}")).unwrap(),
    );
    let me_401 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::GET,
        "/api/auth/me",
        &stale_hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(me_401.status(), 401);
    let me_401_j = resp_json(me_401).await;
    assert!(me_401_j["error"].as_str().unwrap().contains("3 months of inactivity"));
    assert!(!daemon.accounts.has_mcp_token(&stale_now_hash));

    // 2. Active use within 90 days updates `last_used_at` and keeps connection alive past day 90!
    let raw_active_tok = "sh_live_active_token_kept_alive_003";
    let active_hash = PasskeyAuth::sha256_hex(raw_active_tok);
    daemon.accounts.upsert_mcp_token(McpTokenRecord {
        token_id: "tok_active_1".into(),
        token_sha256: active_hash.clone(),
        account_id: "org_inact_paid".into(),
        user_id: "usr_inact_paid".into(),
        name: "Active MCP Connection".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: t0,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: t0 + 365 * SECONDS_PER_DAY,
        last_used_at: Some(t0 as i64),
        trial_scoped: false,
        client_name: Some("Active Agent".into()),
        bound_client_id: Some("cid_active_90d".into()),
        bound_app_id: None,
    });
    let mut active_hdrs = hyper::HeaderMap::new();
    active_hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {raw_active_tok}")).unwrap(),
    );

    // Used on day 50 -> touches `last_used_at` to day 50 & extends dynamic OAuth client TTL to day 140!
    let day50 = t0 + 50 * SECONDS_PER_DAY;
    assert!(matches!(
        api::resolve_caller_detailed_at(&daemon, &active_hdrs, day50).await,
        CallerResolution::Authenticated(_)
    ));
    let touched = daemon.accounts.get_mcp_token(&active_hash).unwrap();
    assert_eq!(touched.last_used_at, Some(day50 as i64));
    assert_eq!(touched.inactive_expires_at(), (day50 + 90 * SECONDS_PER_DAY) as i64);

    // Still alive on day 100 (even though > 90 days after creation, only 50 days since last use)!
    let day100 = t0 + 100 * SECONDS_PER_DAY;
    assert!(matches!(
        api::resolve_caller_detailed_at(&daemon, &active_hdrs, day100).await,
        CallerResolution::Authenticated(_)
    ));

    // 3. Active use NEVER bypasses a shorter hard expiry (e.g. 40-day trial)!
    let org_trial = AccountRecord {
        account_id: "org_inact_trial".into(),
        handle: "Trial Org".into(),
        trial_granted: true,
        signup_at_epoch_s: t0,
        created_at_epoch_s: t0,
        package_slots: vec![PackageSlotRecord::new_trial(
            "org_inact_trial",
            "slot_it_1".into(),
            t0,
            &TrialConfig::default(),
        )],
        ..AccountRecord::default()
    };
    let user_trial = OrgUser {
        user_id: "usr_inact_trial".into(),
        org_id: "org_inact_trial".into(),
        username: "trialowner".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: t0,
        auth_epoch: 1,
    };
    daemon.accounts.upsert_account(org_trial);
    daemon.accounts.upsert_user(user_trial);
    let raw_trial_tok = "sh_live_trial_hard_exp_40d_004";
    let trial_hash = PasskeyAuth::sha256_hex(raw_trial_tok);
    daemon.accounts.upsert_mcp_token(McpTokenRecord {
        token_id: "tok_trial_40d".into(),
        token_sha256: trial_hash.clone(),
        account_id: "org_inact_trial".into(),
        user_id: "usr_inact_trial".into(),
        name: "Trial Agent".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: t0,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: t0 + 40 * SECONDS_PER_DAY, // 40-day hard expiry
        last_used_at: Some(t0 as i64),
        trial_scoped: true,
        ..McpTokenRecord::default()
    });
    let mut trial_hdrs = hyper::HeaderMap::new();
    trial_hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {raw_trial_tok}")).unwrap(),
    );
    // Used on day 20 -> succeeds, `last_used_at` updates, `inactive_expires_at` STILL capped at day 40!
    let day20 = t0 + 20 * SECONDS_PER_DAY;
    assert!(matches!(
        api::resolve_caller_detailed_at(&daemon, &trial_hdrs, day20).await,
        CallerResolution::Authenticated(_)
    ));
    let trial_rec = daemon.accounts.get_mcp_token(&trial_hash).unwrap();
    assert_eq!(trial_rec.last_used_at, Some(day20 as i64));
    assert_eq!(trial_rec.inactive_expires_at(), (t0 + 40 * SECONDS_PER_DAY) as i64);
    // At day 40: STILL rejected despite recent use on day 20!
    let day40 = t0 + 40 * SECONDS_PER_DAY;
    assert!(matches!(
        api::resolve_caller_detailed_at(&daemon, &trial_hdrs, day40).await,
        CallerResolution::Unauthenticated
    ));

    // 4. Background sweep removes inactive API tokens, MCP OAuth tokens, and dynamic OAuth clients
    //    (>= 90 days) while keeping active ones intact!
    let raw_sweep_api = "sh_live_sweep_api_inactive_005";
    let sweep_api_hash = PasskeyAuth::sha256_hex(raw_sweep_api);
    let raw_sweep_oauth = "sh_live_sweep_oauth_inactive_006";
    let sweep_oauth_hash = PasskeyAuth::sha256_hex(raw_sweep_oauth);
    daemon.accounts.upsert_mcp_token(McpTokenRecord {
        token_id: "tok_sweep_api".into(),
        token_sha256: sweep_api_hash.clone(),
        account_id: "org_inact_paid".into(),
        user_id: "usr_inact_paid".into(),
        name: "Old API Key".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: t0,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: t0 + 365 * SECONDS_PER_DAY,
        last_used_at: Some((t0 + 5 * SECONDS_PER_DAY) as i64),
        ..McpTokenRecord::default()
    });
    daemon.accounts.upsert_mcp_token(McpTokenRecord {
        token_id: "tok_sweep_oauth".into(),
        token_sha256: sweep_oauth_hash.clone(),
        account_id: "org_inact_paid".into(),
        user_id: "usr_inact_paid".into(),
        name: "Old OAuth Agent".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: t0,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: t0 + 365 * SECONDS_PER_DAY,
        last_used_at: None,
        bound_client_id: Some("cid_sweep_old".into()),
        ..McpTokenRecord::default()
    });
    daemon.oauth.upsert_client(OAuthClient {
        client_id: "cid_sweep_old".into(),
        client_name: "Dormant DCR Client".into(),
        redirect_uris: vec!["cursor://cb".into()],
        created_at_epoch_s: t0,
        expires_at_epoch_s: t0 + 90 * SECONDS_PER_DAY,
        last_used_at: Some(t0 as i64),
        is_cimd: false,
    });

    // Sweep at day 100 (`active_tok` was just used on day 100; `sweep_api` idle 95d; `sweep_oauth` & `cid_sweep_old` idle 100d):
    let (removed_toks, removed_clients) = daemon.sweep_inactive_connections_at(day100).await;
    assert_eq!(removed_toks, 2, "sweep must remove both inactive API & OAuth tokens");
    assert_eq!(removed_clients, 1, "sweep must remove dormant dynamic OAuth client");
    assert!(!daemon.accounts.has_mcp_token(&sweep_api_hash));
    assert!(!daemon.accounts.has_mcp_token(&sweep_oauth_hash));
    assert!(daemon.oauth.get_client_at("cid_sweep_old", day100).is_none());
    // Active token & active OAuth client MUST remain intact!
    assert!(daemon.accounts.has_mcp_token(&active_hash));
    assert!(daemon.oauth.get_client_at("cid_active_90d", day100).is_some());

    // 5. Console API (`/api/auth/me` & `/api/auth/mcp-tokens`) exposes `last_used_at`, `inactive_expires_at`, and `inactivity_ttl_days: 90`!
    let live_tok_raw = "sh_live_console_view_007";
    let live_tok_hash = PasskeyAuth::sha256_hex(live_tok_raw);
    daemon.accounts.upsert_mcp_token(McpTokenRecord {
        token_id: "tok_view_1".into(),
        token_sha256: live_tok_hash,
        account_id: "org_inact_paid".into(),
        user_id: "usr_inact_paid".into(),
        name: "Console Visible Token".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: now_s,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: now_s + 365 * SECONDS_PER_DAY,
        last_used_at: Some(now_s as i64),
        ..McpTokenRecord::default()
    });
    let mut live_hdrs = hyper::HeaderMap::new();
    live_hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {live_tok_raw}")).unwrap(),
    );
    let me_ok = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::GET,
        "/api/auth/me",
        &live_hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(me_ok.status(), 200);
    let me_j = resp_json(me_ok).await;
    assert_eq!(me_j["inactivity_ttl_days"], 90);
    let tok_view = me_j["mcp_tokens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["token_id"] == "tok_view_1")
        .expect("tok_view_1 present in /api/auth/me");
    assert!(tok_view["last_used_at"].as_i64().unwrap() >= now_s as i64);
    assert_eq!(
        tok_view["inactive_expires_at"].as_i64().unwrap(),
        tok_view["last_used_at"].as_i64().unwrap() + INACTIVE_CONNECTION_TTL_SECS
    );
    assert_eq!(tok_view["inactivity_ttl_days"], 90);
}

#[tokio::test]
async fn assigned_package_tier_enforces_pro_and_scale_runtime_quotas_without_moving_db_bucket() {
    use solid_db::{Item, KeyValue};

    let daemon = new_test_daemon(None, TrialConfig::default());
    let now_s = now_epoch_s();

    let org = AccountRecord {
        account_id: "org_quota_sync".into(),
        handle: "Quota Sync Org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 3,
        prepaid_microcents: 500_000_000, // $5.00 prepaid credits
        owned_tenants: vec!["app_quota_heavy".into(), "app_quota_swap".into()],
        package_slots: vec![
            PackageSlotRecord::new_paid(
                "org_quota_sync",
                "slot_q_starter".into(),
                PackageTier::Starter,
                SlotInterval::Year,
                None,
                None,
                now_s - 60,
                now_s + 365 * SECONDS_PER_DAY,
                7,
            ),
            PackageSlotRecord::new_paid(
                "org_quota_sync",
                "slot_q_pro".into(),
                PackageTier::Pro,
                SlotInterval::Year,
                None,
                None,
                now_s - 60,
                now_s + 365 * SECONDS_PER_DAY,
                7,
            ),
            PackageSlotRecord::new_paid(
                "org_quota_sync",
                "slot_q_scale".into(),
                PackageTier::Scale,
                SlotInterval::Year,
                None,
                None,
                now_s - 60,
                now_s + 365 * SECONDS_PER_DAY,
                7,
            ),
        ],
        created_at_epoch_s: now_s - 60,
        signup_at_epoch_s: now_s - 60,
        ..AccountRecord::default()
    };
    let owner = OrgUser {
        user_id: "usr_quota_owner".into(),
        org_id: "org_quota_sync".into(),
        username: "tim".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: now_s - 60,
        auth_epoch: 1,
    };
    daemon.accounts.upsert_account(org);
    daemon.accounts.upsert_user(owner);

    // Seed two apps created with default storage bucket `tier: SubscriptionTier::Starter` (matching
    // every real production app created via Console / MCP / Stacks).
    let app_a = "app_quota_heavy";
    let app_b = "app_quota_swap";
    for (tid, dom) in [(app_a, "heavy.grexie.dev"), (app_b, "swap.grexie.dev")] {
        daemon.registry.upsert_tenant(TenantRecord {
            tenant_id: tid.into(),
            tier: SubscriptionTier::Starter,
            subscription_active: true,
            owner_account_id: Some("org_quota_sync".into()),
            domains: vec![dom.into()],
            ..TenantRecord::default()
        });
    }

    // 1. Assign app_a to Starter slot and write a real `solid:db` item into its storage bucket.
    daemon
        .assign_app_package(
            "org_quota_sync",
            app_a,
            Some("slot_q_starter"),
            None,
            None,
            false,
            None,
            now_s,
        )
        .await
        .unwrap();
    let rec_starter = daemon.registry.get_tenant(app_a).unwrap();
    assert_eq!(rec_starter.tier, SubscriptionTier::Starter);
    assert_eq!(
        daemon.effective_package_tier_for_tenant(&rec_starter),
        Some(PackageTier::Starter)
    );
    let q_starter = daemon.effective_quotas_for_tenant(&rec_starter);
    assert_eq!(q_starter.max_fuel_per_request, 10_000_000);
    assert_eq!(q_starter.db_max_rcu_per_sec, 10.0);
    assert_eq!(q_starter.db_max_wcu_per_sec, 5.0);

    // Persist a `solid:db` item while on Starter.
    let starter_provider = daemon
        .db_buckets
        .get(&SubscriptionTier::Starter)
        .unwrap()
        .clone();
    let scoped_table = format!("{app_a}__keys");
    starter_provider
        .put_item(
            &scoped_table,
            &Item {
                pk: "pq".into(),
                sk: Some("v1".into()),
                attributes_json: r#"{"ok":true}"#.into(),
            },
        )
        .await
        .unwrap();

    // Deploy a Wasm app whose loop consumes ~20M fuel (exceeds Starter's 10M, fits well inside Pro's 50M).
    let heavy_wat = r#"
        (module
            (memory 1)
            (func (export "run")
                (local $i i32)
                (local.set $i (i32.const 3500000))
                (loop $l
                    (i32.store (i32.const 0) (local.get $i))
                    (local.set $i (i32.sub (local.get $i) (i32.const 1)))
                    (br_if $l (local.get $i))
                )
            )
        )
    "#;
    let heavy_solid = build_test_solid(heavy_wat, "heavy-pq");
    daemon.deploy_release(app_a, heavy_solid).await.unwrap();

    // On Starter (10M fuel/req), the ~20M fuel request MUST hit `OutOfFuel`!
    let r_starter = daemon
        .execute_tenant_http("heavy.grexie.dev", "GET", "/")
        .await;
    let j_starter = resp_json(r_starter).await;
    assert_eq!(
        j_starter["outcome"].as_str(),
        Some("OutOfFuel"),
        "Starter 10M fuel limit must halt ~20M fuel workload with OutOfFuel, got {j_starter}"
    );

    // 2. Reassign app_a to the Pro slot -> MUST enforce Pro quotas (50M fuel, 250 RCU/s, 125 WCU/s)
    //    immediately while keeping `rec.tier == Starter` so its `solid:db` data is NOT orphaned!
    daemon
        .assign_app_package(
            "org_quota_sync",
            app_a,
            Some("slot_q_pro"),
            None,
            None,
            false,
            None,
            now_s,
        )
        .await
        .unwrap();
    let rec_pro = daemon.registry.get_tenant(app_a).unwrap();
    assert_eq!(
        rec_pro.tier,
        SubscriptionTier::Starter,
        "storage bucket affinity must stay fixed"
    );
    assert_eq!(rec_pro.assigned_package_tier, Some(PackageTier::Pro));
    assert_eq!(
        daemon.effective_package_tier_for_tenant(&rec_pro),
        Some(PackageTier::Pro)
    );
    let q_pro = daemon.effective_quotas_for_tenant(&rec_pro);
    assert_eq!(q_pro.max_fuel_per_request, 50_000_000);
    assert_eq!(q_pro.max_timeout_ms, 10_000);
    assert_eq!(q_pro.max_memory_bytes, 64 * 1024 * 1024);
    assert_eq!(q_pro.db_max_rcu_per_sec, 250.0);
    assert_eq!(q_pro.db_max_wcu_per_sec, 125.0);
    assert_eq!(q_pro.max_queue_depth, 256);
    assert_eq!(q_pro.max_concurrent_workers, 64);

    // Now the exact same ~20M fuel workload MUST complete cleanly under Pro (50M fuel/req)!
    let r_pro = daemon
        .execute_tenant_http("heavy.grexie.dev", "GET", "/")
        .await;
    assert_eq!(r_pro.status().as_u16(), 200);
    let j_pro = resp_json(r_pro).await;
    assert_eq!(
        j_pro["outcome"].as_str(),
        Some("Completed"),
        "Pro 50M fuel limit must complete ~20M fuel workload, got {j_pro}"
    );
    assert!(
        j_pro["fuel_consumed"].as_u64().unwrap_or(0) > 10_000_000,
        "expected workload to actually consume >10M fuel under Pro, got {j_pro}"
    );

    // Verify the `solid:db` item written while on Starter is STILL present on the same bucket table!
    let got_item = daemon
        .db_buckets
        .get(&rec_pro.tier)
        .unwrap()
        .get_item(
            &scoped_table,
            &KeyValue {
                pk: "pq".into(),
                sk: Some("v1".into()),
            },
            true,
        )
        .await
        .unwrap();
    assert!(
        got_item.is_some(),
        "solid:db data must never be orphaned on package upgrade"
    );

    // 3. Assign app_b to Scale slot -> verify Scale quotas (100M fuel/req, 500 RCU/s, 250 WCU/s, 64 MiB pool cap).
    daemon
        .assign_app_package(
            "org_quota_sync",
            app_b,
            Some("slot_q_scale"),
            None,
            None,
            false,
            None,
            now_s,
        )
        .await
        .unwrap();
    let rec_scale = daemon.registry.get_tenant(app_b).unwrap();
    let q_scale = daemon.effective_quotas_for_tenant(&rec_scale);
    assert_eq!(q_scale.max_fuel_per_request, 100_000_000);
    assert_eq!(q_scale.max_timeout_ms, 15_000);
    assert_eq!(q_scale.max_memory_bytes, 64 * 1024 * 1024);
    assert_eq!(q_scale.db_max_rcu_per_sec, 500.0);
    assert_eq!(q_scale.db_max_wcu_per_sec, 250.0);
    assert_eq!(q_scale.max_queue_depth, 512);
    assert_eq!(q_scale.max_concurrent_workers, 128);

    // 4. Swap app_a onto app_b's Scale slot -> app_a gets Scale, app_b gets Pro!
    daemon
        .assign_app_package(
            "org_quota_sync",
            app_a,
            Some("slot_q_scale"),
            None,
            Some(app_b),
            false,
            None,
            now_s,
        )
        .await
        .unwrap();
    let rec_a_after_swap = daemon.registry.get_tenant(app_a).unwrap();
    let rec_b_after_swap = daemon.registry.get_tenant(app_b).unwrap();
    assert_eq!(
        daemon
            .effective_quotas_for_tenant(&rec_a_after_swap)
            .max_fuel_per_request,
        100_000_000
    );
    assert_eq!(
        daemon
            .effective_quotas_for_tenant(&rec_b_after_swap)
            .max_fuel_per_request,
        50_000_000
    );

    // 5. Upgrade app_b's Pro slot in-place to Scale -> app_b immediately gets Scale quotas!
    daemon
        .upgrade_package_slot(
            "org_quota_sync",
            "slot_q_pro",
            PackageTier::Scale,
            false,
            None,
            now_s,
        )
        .await
        .unwrap();
    let rec_b_upgraded = daemon.registry.get_tenant(app_b).unwrap();
    assert_eq!(
        daemon
            .effective_quotas_for_tenant(&rec_b_upgraded)
            .max_fuel_per_request,
        100_000_000
    );

    // 6. Unassign app_a -> reverts cleanly to Starter fallback quotas (no stale Scale quotas!).
    daemon
        .unassign_app_package("org_quota_sync", app_a, None, now_s)
        .await
        .unwrap();
    let rec_a_unassigned = daemon.registry.get_tenant(app_a).unwrap();
    assert_eq!(
        daemon.effective_package_tier_for_tenant(&rec_a_unassigned),
        None
    );
    assert_eq!(
        daemon
            .effective_quotas_for_tenant(&rec_a_unassigned)
            .max_fuel_per_request,
        10_000_000
    );
}

#[derive(Default)]
struct MockCloudflareApi {
    records: std::sync::Mutex<HashMap<String, solid_daemon::cloudflare_api::CloudflareHostnameSnapshot>>,
    create_calls: std::sync::Mutex<Vec<String>>,
    get_calls: std::sync::Mutex<Vec<String>>,
    delete_calls: std::sync::Mutex<Vec<String>>,
}

impl MockCloudflareApi {
    fn set_snapshot(&self, snap: solid_daemon::cloudflare_api::CloudflareHostnameSnapshot) {
        self.records
            .lock()
            .unwrap()
            .insert(snap.hostname.to_ascii_lowercase(), snap);
    }
}

#[async_trait::async_trait]
impl solid_daemon::cloudflare_api::CloudflareSaasApi for MockCloudflareApi {
    fn zone_id(&self) -> &str {
        "zone_test_grexie"
    }

    async fn create_custom_hostname(
        &self,
        hostname: &str,
        _method: solid_hosted_common::DcvValidationMethod,
    ) -> anyhow::Result<solid_daemon::cloudflare_api::CloudflareHostnameSnapshot> {
        let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.create_calls.lock().unwrap().push(host.clone());
        let mut map = self.records.lock().unwrap();
        if let Some(existing) = map.get(&host).cloned() {
            return Ok(existing);
        }
        let snap = solid_daemon::cloudflare_api::CloudflareHostnameSnapshot {
            cf_id: format!("cf-uuid-{}", host.replace('.', "-")),
            hostname: host.clone(),
            status: "pending".into(),
            ssl_status: "pending_validation".into(),
            ownership_txt_name: Some(format!("_cf-custom-hostname.{host}")),
            ownership_txt_value: Some(format!("tok-{host}")),
            ssl_txt_name: Some(format!("_acme-challenge.{host}")),
            ssl_txt_value: Some("dcv-tok-1".into()),
            verification_errors: Vec::new(),
        };
        map.insert(host, snap.clone());
        Ok(snap)
    }

    async fn get_custom_hostname_by_name(
        &self,
        hostname: &str,
    ) -> anyhow::Result<Option<solid_daemon::cloudflare_api::CloudflareHostnameSnapshot>> {
        let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.get_calls.lock().unwrap().push(host.clone());
        Ok(self.records.lock().unwrap().get(&host).cloned())
    }

    async fn delete_custom_hostname(&self, cf_id: &str) -> anyhow::Result<()> {
        self.delete_calls.lock().unwrap().push(cf_id.to_string());
        self.records
            .lock()
            .unwrap()
            .retain(|_, v| v.cf_id != cf_id);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_domains_auto_provision_poll_and_promote_when_cloudflare_active() {
    use solid_daemon::cloudflare_api::CloudflareHostnameSnapshot;
    use solid_hosted_common::{CustomHostnameStatus, DcvValidationMethod};

    let mock_cf = Arc::new(MockCloudflareApi::default());
    let now_s = now_epoch_s();

    let registry = TenantRegistry::new();
    let daemon = SolidDaemon::new(
        DaemonConfig::default(),
        registry.clone(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap()
    .with_cloudflare_api(mock_cf.clone());

    let org = AccountRecord {
        account_id: "org_cf_auto".into(),
        handle: "cfauto".into(),
        billing_mode: BillingMode::BaseApps,
        prepaid_microcents: 500_000_000,
        owned_tenants: vec!["app_cf_main".into(), "app_cf_legacy".into()],
        package_slots: vec![
            PackageSlotRecord {
                slot_id: "slot_cf_scale".into(),
                org_id: "org_cf_auto".into(),
                tier: PackageTier::Scale,
                interval: SlotInterval::Year,
                status: solid_hosted_common::SlotStatus::Active,
                assigned_tenant_id: Some("app_cf_main".into()),
                started_at_epoch_s: now_s,
                period_start_epoch_s: now_s,
                paid_through_epoch_s: now_s + 365 * SECONDS_PER_DAY,
                grace_until_epoch_s: 0,
                stripe_subscription_id: None,
                stripe_item_id: None,
                scheduled_downgrade_tier: None,
                cancel_at_period_end: false,
                period_fuel_consumed: 0,
                period_egress_bytes: 0,
            },
            PackageSlotRecord {
                slot_id: "slot_cf_pro".into(),
                org_id: "org_cf_auto".into(),
                tier: PackageTier::Pro,
                interval: SlotInterval::Year,
                status: solid_hosted_common::SlotStatus::Active,
                assigned_tenant_id: Some("app_cf_legacy".into()),
                started_at_epoch_s: now_s,
                period_start_epoch_s: now_s,
                paid_through_epoch_s: now_s + 365 * SECONDS_PER_DAY,
                grace_until_epoch_s: 0,
                stripe_subscription_id: None,
                stripe_item_id: None,
                scheduled_downgrade_tier: None,
                cancel_at_period_end: false,
                period_fuel_consumed: 0,
                period_egress_bytes: 0,
            },
        ],
        ..AccountRecord::default()
    };
    daemon.accounts.upsert_account(org.clone());

    let user = OrgUser {
        user_id: "usr_cf_auto".into(),
        org_id: org.account_id.clone(),
        username: "tim".into(),
        role: OrgRole::Owner,
        enabled: true,
        auth_epoch: 0,
        created_at_epoch_s: now_s,
    };
    daemon.accounts.upsert_user(user.clone());
    let ctx = AuthContext {
        org: org.clone(),
        user: user.clone(),
        scopes: Some(vec![
            "apps:read".into(),
            "apps:write".into(),
            "domains:write".into(),
        ]),
        trial_scoped: false,
        bound_app_id: None,
        bound_client_id: None,
        token_id: None,
        token_sha256: None,
    };

    let solid_bytes =
        Bytes::from(SolidArtifact::build_from_bytes(b"(module (func (export \"run\") (nop)))", "ok", None, None).unwrap().to_bytes().unwrap());

    registry.upsert_tenant(TenantRecord {
        tenant_id: "app_cf_main".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["cf-main.grexie.dev".into()],
        owner_account_id: Some(org.account_id.clone()),
        assigned_slot_id: Some("slot_cf_scale".into()),
        assigned_package_tier: Some(PackageTier::Scale),
        ..TenantRecord::default()
    });
    daemon.deploy_release("app_cf_main", solid_bytes.clone()).await.unwrap();

    // Pre-existing legacy pending domain (simulates `bounty.fortitude.grexie.com` already active in Cloudflare!)
    registry.upsert_tenant(TenantRecord {
        tenant_id: "app_cf_legacy".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["cf-legacy.grexie.dev".into()],
        pending_domains: vec!["bounty.fortitude.example.com".into()],
        owner_account_id: Some(org.account_id.clone()),
        assigned_slot_id: Some("slot_cf_pro".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });
    daemon.deploy_release("app_cf_legacy", solid_bytes).await.unwrap();
    mock_cf.set_snapshot(CloudflareHostnameSnapshot {
        cf_id: "88b7402e-e395-4356-a9d4-3c0c8d2f8c2b".into(),
        hostname: "bounty.fortitude.example.com".into(),
        status: "active".into(),
        ssl_status: "active".into(),
        ownership_txt_name: Some("_cf-custom-hostname.bounty.fortitude.example.com".into()),
        ownership_txt_value: Some("88b7402e-e395-4356-a9d4-3c0c8d2f8c2b".into()),
        ssl_txt_name: None,
        ssl_txt_value: None,
        verification_errors: Vec::new(),
    });

    // 1. Register a brand-new custom domain -> automatically calls Cloudflare API and returns TXT value,
    //    but stays in `pending_domains` while Cloudflare is pending/pending_validation (HTTP 404).
    let rec_main = daemon.registry.get_tenant("app_cf_main").unwrap();
    let ch = daemon
        .register_pending_custom_domain(
            rec_main,
            &org.account_id,
            "app.auto-promote.example.com",
            DcvValidationMethod::DelegatedDcv,
        )
        .await
        .unwrap();
    assert_eq!(ch.status, CustomHostnameStatus::PendingValidation);
    assert_eq!(
        ch.cloudflare_id.as_deref(),
        Some("cf-uuid-app-auto-promote-example-com")
    );
    assert_eq!(
        ch.txt_value.as_deref(),
        Some("tok-app.auto-promote.example.com")
    );
    assert_eq!(
        daemon
            .execute_tenant_http("app.auto-promote.example.com", "GET", "/")
            .await
            .status()
            .as_u16(),
        404
    );

    // 2. First automatic poll sweep:
    //    - `bounty.fortitude.example.com` (pre-existing pending domain already active in CF) auto-promotes!
    //    - `app.auto-promote.example.com` is still pending/pending_validation -> stays pending (404).
    let polled_1 = daemon.poll_pending_custom_hostnames_once(now_s + 30).await;
    assert_eq!(polled_1, 2);
    let legacy_after = daemon.registry.get_tenant("app_cf_legacy").unwrap();
    assert!(legacy_after
        .domains
        .iter()
        .any(|d| d == "bounty.fortitude.example.com"));
    assert!(legacy_after.pending_domains.is_empty());
    assert_eq!(
        daemon
            .execute_tenant_http("bounty.fortitude.example.com", "GET", "/")
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        daemon
            .execute_tenant_http("app.auto-promote.example.com", "GET", "/")
            .await
            .status()
            .as_u16(),
        404
    );

    // 3. Partial Cloudflare activation (status=active, ssl=pending_deployment) MUST NOT promote yet!
    mock_cf.set_snapshot(CloudflareHostnameSnapshot {
        cf_id: "cf-uuid-app-auto-promote-example-com".into(),
        hostname: "app.auto-promote.example.com".into(),
        status: "active".into(),
        ssl_status: "pending_deployment".into(),
        ownership_txt_name: Some("_cf-custom-hostname.app.auto-promote.example.com".into()),
        ownership_txt_value: Some("tok-app.auto-promote.example.com".into()),
        ssl_txt_name: None,
        ssl_txt_value: None,
        verification_errors: Vec::new(),
    });
    let polled_2 = daemon.poll_pending_custom_hostnames_once(now_s + 60).await;
    assert_eq!(polled_2, 1);
    assert_eq!(
        daemon
            .cloudflare_saas
            .get_record("app.auto-promote.example.com")
            .unwrap()
            .status,
        CustomHostnameStatus::PendingIssuance
    );
    assert_eq!(
        daemon
            .execute_tenant_http("app.auto-promote.example.com", "GET", "/")
            .await
            .status()
            .as_u16(),
        404
    );

    // 4. Full Cloudflare activation (status=active AND ssl_status=active) -> auto-promotes on next poll!
    mock_cf.set_snapshot(CloudflareHostnameSnapshot {
        cf_id: "cf-uuid-app-auto-promote-example-com".into(),
        hostname: "app.auto-promote.example.com".into(),
        status: "active".into(),
        ssl_status: "active".into(),
        ownership_txt_name: Some("_cf-custom-hostname.app.auto-promote.example.com".into()),
        ownership_txt_value: Some("tok-app.auto-promote.example.com".into()),
        ssl_txt_name: None,
        ssl_txt_value: None,
        verification_errors: Vec::new(),
    });
    let polled_3 = daemon.poll_pending_custom_hostnames_once(now_s + 90).await;
    assert_eq!(polled_3, 1);
    let main_after = daemon.registry.get_tenant("app_cf_main").unwrap();
    assert!(main_after
        .domains
        .iter()
        .any(|d| d == "app.auto-promote.example.com"));
    assert!(main_after.pending_domains.is_empty());
    assert_eq!(
        daemon
            .execute_tenant_http("app.auto-promote.example.com", "GET", "/")
            .await
            .status()
            .as_u16(),
        200
    );

    // 5. Once all pending domains are promoted, even an orphaned pending `CUSTOM_HOST#` record for an
    //    already-active domain makes ZERO Cloudflare API calls on subsequent poll ticks!
    daemon.cloudflare_saas.upsert_record(solid_hosted_common::CustomHostnameRecord {
        id: "cf-ch-orphaned-hello".into(),
        cloudflare_id: None,
        tenant_id: "app_cf_main".into(),
        hostname: "cf-main.grexie.dev".into(),
        validation_method: DcvValidationMethod::Http,
        status: CustomHostnameStatus::PendingValidation,
        ssl_status: Some("pending_validation".into()),
        fallback_origin: "solid.grexie.com".into(),
        dcv_delegation_cname: None,
        txt_name: None,
        txt_value: None,
        ssl_txt_name: None,
        ssl_txt_value: None,
        verification_errors: Vec::new(),
        created_at_epoch_s: now_s,
        last_polled_epoch_s: now_s,
    });
    let gets_before = mock_cf.get_calls.lock().unwrap().len();
    let polled_4 = daemon.poll_pending_custom_hostnames_once(now_s + 120).await;
    assert_eq!(polled_4, 0);
    assert_eq!(mock_cf.get_calls.lock().unwrap().len(), gets_before);

    // 6. MCP `solid_hosted_verify_custom_domain` promotes a newly-active domain on demand without waiting for poll!
    let rec_main2 = daemon.registry.get_tenant("app_cf_main").unwrap();
    daemon
        .register_pending_custom_domain(
            rec_main2,
            &org.account_id,
            "instant.auto-promote.example.com",
            DcvValidationMethod::Txt,
        )
        .await
        .unwrap();
    mock_cf.set_snapshot(CloudflareHostnameSnapshot {
        cf_id: "cf-uuid-instant-auto-promote-example-com".into(),
        hostname: "instant.auto-promote.example.com".into(),
        status: "active".into(),
        ssl_status: "active".into(),
        ownership_txt_name: None,
        ownership_txt_value: None,
        ssl_txt_name: None,
        ssl_txt_value: None,
        verification_errors: Vec::new(),
    });
    let verify_call = serde_json::json!({
        "jsonrpc": "2.0", "id": 11, "method": "tools/call",
        "params": {
            "name": "solid_hosted_verify_custom_domain",
            "arguments": { "app_id": "app_cf_main" }
        }
    });
    let (_, mcp_res) =
        handle_mcp_jsonrpc(&daemon, &ctx, &serde_json::to_vec(&verify_call).unwrap()).await;
    assert_ne!(mcp_res["result"]["isError"], true);
    let content_text = mcp_res["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(content_text).unwrap();
    assert_eq!(parsed["promoted"], serde_json::json!(["instant.auto-promote.example.com"]));
    assert_eq!(
        daemon
            .execute_tenant_http("instant.auto-promote.example.com", "GET", "/")
            .await
            .status()
            .as_u16(),
        200
    );

    // 7. Removing a custom domain cleans up the Cloudflare Custom Hostname best-effort!
    daemon
        .cleanup_cloudflare_custom_hostname_best_effort("instant.auto-promote.example.com")
        .await;
    assert!(mock_cf
        .delete_calls
        .lock()
        .unwrap()
        .iter()
        .any(|id| id == "cf-uuid-instant-auto-promote-example-com"));
}

#[tokio::test]
async fn web_001_all_oauth_and_auth_cookie_responses_emit_all_six_security_headers() {
    let daemon = new_test_daemon(None, TrialConfig::default());
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));

    let assert_all_six_headers =
        |label: &str, resp: &hyper::Response<http_body_util::Full<Bytes>>, require_no_store: bool| {
            let h = resp.headers();
            assert!(
                h.get("content-security-policy")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false),
                "{label} missing Content-Security-Policy"
            );
            assert_eq!(
                h.get("x-content-type-options").and_then(|v| v.to_str().ok()),
                Some("nosniff"),
                "{label} missing X-Content-Type-Options: nosniff"
            );
            assert_eq!(
                h.get("x-frame-options").and_then(|v| v.to_str().ok()),
                Some("DENY"),
                "{label} missing X-Frame-Options: DENY"
            );
            assert_eq!(
                h.get("referrer-policy").and_then(|v| v.to_str().ok()),
                Some("no-referrer"),
                "{label} missing Referrer-Policy: no-referrer"
            );
            assert_eq!(
                h.get("permissions-policy").and_then(|v| v.to_str().ok()),
                Some("camera=(), microphone=(), geolocation=(), payment=()"),
                "{label} missing Permissions-Policy"
            );
            assert_eq!(
                h.get("strict-transport-security")
                    .and_then(|v| v.to_str().ok()),
                Some("max-age=31536000; includeSubDomains"),
                "{label} missing Strict-Transport-Security"
            );
            if require_no_store {
                assert_eq!(
                    h.get("cache-control").and_then(|v| v.to_str().ok()),
                    Some("no-store"),
                    "{label} missing Cache-Control: no-store"
                );
            }
        };

    // 1. Static OAuth assets (`GET /oauth/authorize.js` & `GET /oauth/authorize.css`)
    let js_r = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::GET,
        "/oauth/authorize.js",
        "",
        &hyper::HeaderMap::new(),
        Bytes::new(),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(js_r.status(), 200);
    assert_all_six_headers("GET /oauth/authorize.js", &js_r, false);

    let css_r = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::GET,
        "/oauth/authorize.css",
        "",
        &hyper::HeaderMap::new(),
        Bytes::new(),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(css_r.status(), 200);
    assert_all_six_headers("GET /oauth/authorize.css", &css_r, false);

    // 2. Register DCR client and check `GET /oauth/authorize` + `POST /oauth/signup/verify` (OAuth mode)
    let dcr_r = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/register",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"client_name":"Header Test Agent","redirect_uris":["claude://oauth/callback"]}"#),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(dcr_r.status(), 201);
    let client_id = resp_json(dcr_r).await["client_id"].as_str().unwrap().to_string();
    let verifier = "header-test-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
    let challenge_s256 = B64U.encode(Sha256::digest(verifier.as_bytes()));

    let auth_get = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::GET,
        "/oauth/authorize",
        &format!(
            "response_type=code&client_id={client_id}&redirect_uri=claude%3A%2F%2Foauth%2Fcallback&state=st1&code_challenge={challenge_s256}&code_challenge_method=S256"
        ),
        &hyper::HeaderMap::new(),
        Bytes::new(),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(auth_get.status(), 200);
    assert_all_six_headers("GET /oauth/authorize", &auth_get, true);

    let oauth_opts = resp_json(
        oauth::maybe_handle_oauth_route_with_ip(
            &daemon,
            &hyper::Method::POST,
            "/oauth/signup/options",
            "",
            &hyper::HeaderMap::new(),
            Bytes::from(
                serde_json::json!({
                    "client_id": client_id,
                    "redirect_uri": "claude://oauth/callback",
                    "state": "st1",
                    "code_challenge": challenge_s256,
                    "code_challenge_method": "S256",
                    "org_name": "Header OAuth Org",
                    "username": "alice"
                })
                .to_string(),
            ),
            ip,
        )
        .await
        .unwrap(),
    )
    .await;
    let ch_oauth = oauth_opts["challenge"].as_str().unwrap().to_string();
    let sk1 = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let cred1 = b"web001-oauth-cred-1";
    let att1 = build_es256_attestation_object(daemon.passkey.rp_id(), cred1, sk1.verifying_key());
    let cd1 = serde_json::json!({
        "type": "webauthn.create",
        "challenge": ch_oauth,
        "origin": "https://solid.grexie.com"
    })
    .to_string();
    let ver_oauth = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/signup/verify",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "challenge": ch_oauth,
                "id": B64U.encode(cred1),
                "client_data_json": B64U.encode(cd1.as_bytes()),
                "attestation_object": B64U.encode(&att1)
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(ver_oauth.status(), 200);
    assert!(ver_oauth.headers().get("set-cookie").is_some());
    assert_all_six_headers("POST /oauth/signup/verify (oauth)", &ver_oauth, true);

    // 3. Fallback ticket signup: `GET /oauth/signup` + `POST /oauth/signup/verify` (ticket mode)
    let start_r = api::maybe_handle_platform_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/mcp",
        &hyper::HeaderMap::new(),
        Bytes::from(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"solid_hosted_start_signup","arguments":{"client_name":"Header Ticket Agent"}}}"#,
        ),
        ip,
    )
    .await
    .unwrap();
    let signup_url = resp_json(start_r).await["result"]["structuredContent"]["signup_url"]
        .as_str()
        .unwrap()
        .to_string();
    let ticket_id = signup_url.split("ticket=").nth(1).unwrap().to_string();

    let signup_get = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::GET,
        "/oauth/signup",
        &format!("ticket={ticket_id}"),
        &hyper::HeaderMap::new(),
        Bytes::new(),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(signup_get.status(), 200);
    assert_all_six_headers("GET /oauth/signup", &signup_get, true);

    let ticket_opts = resp_json(
        oauth::maybe_handle_oauth_route_with_ip(
            &daemon,
            &hyper::Method::POST,
            "/oauth/signup/options",
            "",
            &hyper::HeaderMap::new(),
            Bytes::from(
                serde_json::json!({
                    "ticket": ticket_id,
                    "org_name": "Header Ticket Org",
                    "username": "bob"
                })
                .to_string(),
            ),
            ip,
        )
        .await
        .unwrap(),
    )
    .await;
    let ch_ticket = ticket_opts["challenge"].as_str().unwrap().to_string();
    let sk2 = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let cred2 = b"web001-ticket-cred-2";
    let att2 = build_es256_attestation_object(daemon.passkey.rp_id(), cred2, sk2.verifying_key());
    let cd2 = serde_json::json!({
        "type": "webauthn.create",
        "challenge": ch_ticket,
        "origin": "https://solid.grexie.com"
    })
    .to_string();
    let ver_ticket = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/signup/verify",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "challenge": ch_ticket,
                "id": B64U.encode(cred2),
                "client_data_json": B64U.encode(cd2.as_bytes()),
                "attestation_object": B64U.encode(&att2)
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(ver_ticket.status(), 200);
    assert!(ver_ticket.headers().get("set-cookie").is_some());
    assert_all_six_headers("POST /oauth/signup/verify (ticket)", &ver_ticket, true);

    // 4. `POST /api/auth/register/verify` (`set_session_cookie_resp`) & `POST /api/auth/logout`
    let reg_opts = resp_json(
        api::maybe_handle_platform_route_with_ip(
            &daemon,
            &hyper::Method::POST,
            "/api/auth/register/options",
            &hyper::HeaderMap::new(),
            Bytes::from(r#"{"org_name":"Header Reg Org","username":"carol"}"#),
            ip,
        )
        .await
        .unwrap(),
    )
    .await;
    let ch_reg = reg_opts["challenge"].as_str().unwrap().to_string();
    let sk3 = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let cred3 = b"web001-reg-cred-3";
    let att3 = build_es256_attestation_object(daemon.passkey.rp_id(), cred3, sk3.verifying_key());
    let cd3 = serde_json::json!({
        "type": "webauthn.create",
        "challenge": ch_reg,
        "origin": "https://solid.grexie.com"
    })
    .to_string();
    let reg_ver = api::maybe_handle_platform_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/api/auth/register/verify",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "challenge": ch_reg,
                "id": B64U.encode(cred3),
                "client_data_json": B64U.encode(cd3.as_bytes()),
                "attestation_object": B64U.encode(&att3)
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(reg_ver.status(), 200);
    let sess_tok = extract_set_cookie_session(&reg_ver);
    assert_all_six_headers("POST /api/auth/register/verify", &reg_ver, true);

    let logout_r = api::maybe_handle_platform_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/api/auth/logout",
        &cookie_csrf_headers(&sess_tok),
        Bytes::from("{}"),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(logout_r.status(), 200);
    assert!(logout_r.headers().get("set-cookie").is_some());
    assert_all_six_headers("POST /api/auth/logout", &logout_r, true);
}
