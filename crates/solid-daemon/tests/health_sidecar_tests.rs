//! End-to-end integration tests for:
//! 1. Free per-app Health Sidecars (zero fuel/billing deduction, 10M gas limit cap).
//! 2. Pre-activation deployment health gate with up to 12 auto-backoff retries & automatic rollback
//!    to the previous release (with ZERO webhooks fired for unhealthy deployment candidates).
//! 3. Post-activation deployment webhooks (`deployment.activated`, `stack.deployment.activated`)
//!    with custom headers + HMAC-SHA256 signature verification.
//! 4. Stack deployment atomic health gating: ALL sidecar-equipped services must pass before ANY
//!    service goes live; if ANY service fails, the ENTIRE stack rolls back cleanly with ZERO webhooks;
//!    on success, ONE single aggregated webhook is delivered for the entire stack.
//! 5. Tier-based periodic health checks (Starter 1/hr, Pro 1/min, Scale 15s) and live post-deployment
//!    health transition webhooks (`app.health.issue` / `app.health.recovered` / `stack.health.issue` /
//!    `stack.health.recovered`, single aggregated webhook per stack).
//! 6. MCP tools (`solid_hosted_deploy_health_sidecar`, `solid_hosted_get_app_health`,
//!    `solid_hosted_set_health_webhook`, `solid_hosted_delete_health_sidecar`,
//!    `solid_hosted_set_default_domain_routing`) + AES-256-GCM encryption/redaction of webhook secrets
//!    and custom header values.
//! 7. Default-domain (`*.grexie.dev` / `*.solid.grexie.com`) direct routing toggle -> HTTP 308
//!    redirect to active custom domain (zero Wasm fuel) + custom domain removal & safe reconciliation.

use base64::Engine as _;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::BodyExt;
use sha2::Sha256;
use solid_daemon::api;
use solid_daemon::health_sidecar;
use solid_daemon::mcp::handle_mcp_jsonrpc;
use solid_daemon::stacks;
use solid_daemon::{DaemonConfig, InMemoryLedgerSink, SolidDaemon};
use solid_hosted_common::secrets::SecretsCipher;
use solid_hosted_common::{
    health_check_interval_secs_for_tier, now_epoch_s, AccountRecord, AppHealthStatus, AuthContext,
    BillingMode, HealthWebhookConfig, HealthWebhookHeader, OrgRole, OrgUser, PackageSlotRecord,
    PackageTier, SlotInterval, SubscriptionTier, TenantRecord, TenantRegistry,
    HEALTH_SIDECAR_DEPLOY_MAX_RETRIES, HEALTH_SIDECAR_MAX_FUEL_PER_CALL, MICROCENTS_PER_USD,
    SECONDS_PER_DAY,
};
use solid_hosted_s3::InMemoryArtifactRepo;
use solid_pkg::SolidArtifact;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

fn build_test_solid(wat_src: &str, name: &str) -> Bytes {
    let art = SolidArtifact::build_from_bytes(wat_src.as_bytes(), name, None, None).unwrap();
    Bytes::from(art.to_bytes().expect("serialize .solid"))
}

const APP_V1_WAT: &str = r#"(module (func (export "run") (nop)))"#;
const APP_V2_WAT: &str = r#"(module (func (export "run") (nop) (nop)))"#;
const SIDECAR_HEALTHY_WAT: &str = r#"(module (func (export "run") (nop)))"#;
const SIDECAR_UNHEALTHY_WAT: &str = r#"(module (func (export "run") (unreachable)))"#;
const SIDECAR_INFINITE_LOOP_WAT: &str = r#"(module (func (export "run") (loop $l (br $l))))"#;

fn new_test_daemon() -> SolidDaemon {
    let mut cfg = DaemonConfig {
        admin_token: "test-admin-secret-0123456789abcdef".into(),
        vnet_shared_secret: "test-vnet-secret-0123456789abcdef".into(),
        ..DaemonConfig::default()
    };
    cfg.billing_exempt_tenants = HashSet::from(["solid-official".to_string()]);
    let daemon = SolidDaemon::new(
        cfg,
        TenantRegistry::new(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();
    daemon.set_allow_loopback_health_webhooks_for_tests(true);
    daemon.set_health_deploy_backoff_for_tests(vec![
        Duration::from_millis(1);
        HEALTH_SIDECAR_DEPLOY_MAX_RETRIES as usize
    ]);
    daemon
}

fn seed_org_and_owner(daemon: &SolidDaemon, org_id: &str, slots: Vec<(PackageTier, &str)>) -> AuthContext {
    let now = now_epoch_s();
    let package_slots = slots
        .iter()
        .map(|(tier, slot_id)| {
            PackageSlotRecord::new_paid(
                org_id,
                (*slot_id).to_string(),
                *tier,
                SlotInterval::Year,
                None,
                None,
                now,
                now + 365 * SECONDS_PER_DAY,
                7,
            )
        })
        .collect();
    let org = AccountRecord {
        account_id: org_id.to_string(),
        handle: "Test Org".to_string(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: slots.len() as u32,
        prepaid_microcents: 100 * MICROCENTS_PER_USD,
        package_slots,
        ..AccountRecord::default()
    };
    let user = OrgUser {
        user_id: format!("usr_{org_id}"),
        org_id: org_id.to_string(),
        username: "tim".to_string(),
        role: OrgRole::Owner,
        enabled: true,
        auth_epoch: 1,
        created_at_epoch_s: now,
    };
    daemon.accounts.upsert_account(org.clone());
    daemon.accounts.upsert_user(user.clone());
    AuthContext::from_session(org, user)
}

#[derive(Debug, Clone)]
struct CapturedWebhook {
    headers: HashMap<String, String>,
    body: String,
    json: serde_json::Value,
}

async fn spawn_webhook_receiver() -> (String, Arc<Mutex<Vec<CapturedWebhook>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<CapturedWebhook>::new()));
    let store = captured.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let store = store.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                            let mut cl = 0usize;
                            for line in hdr_str.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        cl = v.trim().parse::<usize>().unwrap_or(0);
                                    }
                                }
                            }
                            expected_total = Some(pos + 4 + cl);
                        }
                    }
                    if let Some(tot) = expected_total {
                        if buf.len() >= tot {
                            break;
                        }
                    }
                }
                if let Some(hend) = header_end {
                    let hdr_str = String::from_utf8_lossy(&buf[..hend - 4]);
                    let mut headers = HashMap::new();
                    for line in hdr_str.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let body = String::from_utf8_lossy(&buf[hend..]).to_string();
                    let json = serde_json::from_str(&body).unwrap_or(serde_json::Value::Null);
                    store.lock().await.push(CapturedWebhook {
                        headers,
                        body,
                        json,
                    });
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });

    (format!("http://127.0.0.1:{}/hook", addr.port()), captured)
}

async fn call_mcp(daemon: &SolidDaemon, ctx: &AuthContext, tool: &str, args: serde_json::Value) -> (u16, serde_json::Value) {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": args }
    });
    handle_mcp_jsonrpc(daemon, ctx, body.to_string().as_bytes()).await
}

fn parse_mcp_tool_json(resp: &serde_json::Value) -> serde_json::Value {
    assert!(
        resp.get("error").is_none(),
        "unexpected JSON-RPC error: {resp}"
    );
    let result = &resp["result"];
    assert_ne!(
        result["isError"].as_bool(),
        Some(true),
        "unexpected MCP tool error: {result}"
    );
    let text = result["content"][0]["text"].as_str().expect("tool text");
    serde_json::from_str(text).expect("tool JSON text")
}

// ============================================================================
// 1. Free sidecar (zero billing) & strict 10M gas limit cap
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn free_sidecar_zero_billing_and_10m_gas_cap() {
    let daemon = new_test_daemon();
    let ctx = seed_org_and_owner(&daemon, "org_free", vec![(PackageTier::Starter, "slot_s1")]);

    let mut rec = TenantRecord {
        tenant_id: "app_free_sidecar".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 25 * MICROCENTS_PER_USD,
        domains: vec!["free-sc.grexie.dev".into()],
        owner_account_id: Some(ctx.org.account_id.clone()),
        assigned_slot_id: Some("slot_s1".into()),
        assigned_package_tier: Some(PackageTier::Starter),
        ..TenantRecord::default()
    };
    daemon.registry.upsert_tenant(rec.clone());
    daemon
        .deploy_release("app_free_sidecar", build_test_solid(APP_V1_WAT, "v1"))
        .await
        .unwrap();

    rec = daemon.registry.get_tenant("app_free_sidecar").unwrap();
    let fuel_before = rec.period_fuel_consumed;
    let prepaid_before = rec.prepaid_microcents;

    // Deploy healthy sidecar -> probes immediately, reports Healthy, consumes 0 billable fuel/credits.
    let (sc_sha, state) = health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_free_sidecar",
        build_test_solid(SIDECAR_HEALTHY_WAT, "sc_ok"),
    )
    .await
    .unwrap();
    assert_eq!(sc_sha.len(), 64);
    assert_eq!(state.status, AppHealthStatus::Healthy);

    let after_ok = daemon.registry.get_tenant("app_free_sidecar").unwrap();
    assert_eq!(after_ok.period_fuel_consumed, fuel_before);
    assert_eq!(after_ok.prepaid_microcents, prepaid_before);
    let org_after = daemon.accounts.get_account("org_free").unwrap();
    assert_eq!(org_after.prepaid_microcents, 100 * MICROCENTS_PER_USD);

    // Deploy infinite-loop sidecar -> must hit the 10M gas cap cleanly, report Issue, and still be FREE.
    let (_, loop_state) = health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_free_sidecar",
        build_test_solid(SIDECAR_INFINITE_LOOP_WAT, "sc_loop"),
    )
    .await
    .unwrap();
    assert_eq!(loop_state.status, AppHealthStatus::Issue);
    assert!(
        loop_state
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("10M gas"),
        "expected 10M gas limit message, got: {:?}",
        loop_state.detail
    );
    assert!(loop_state.last_fuel_consumed <= HEALTH_SIDECAR_MAX_FUEL_PER_CALL);

    let after_loop = daemon.registry.get_tenant("app_free_sidecar").unwrap();
    assert_eq!(
        after_loop.period_fuel_consumed, fuel_before,
        "out-of-fuel sidecar must still charge 0 tenant fuel"
    );
    assert_eq!(after_loop.prepaid_microcents, prepaid_before);
}

// ============================================================================
// 2. Deployment health gating, 12 retries, automatic rollback, & webhook rules
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_app_deploy_gate_rollback_and_webhook_semantics() {
    let daemon = new_test_daemon();
    let (hook_url, captured) = spawn_webhook_receiver().await;
    let ctx = seed_org_and_owner(&daemon, "org_gate", vec![(PackageTier::Pro, "slot_p1")]);

    let mut wh_headers = BTreeMap::new();
    wh_headers.insert("Authorization".to_string(), "Bearer super-secret-token".to_string());
    wh_headers.insert("X-Env".to_string(), "production".to_string());
    let wh_cfg = health_sidecar::validate_health_webhook_config(
        &hook_url,
        &wh_headers,
        Some("hmac-signing-key-123"),
        true,
    )
    .await
    .unwrap();

    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_gated".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["gated.grexie.dev".into()],
        owner_account_id: Some(ctx.org.account_id.clone()),
        assigned_slot_id: Some("slot_p1".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        health_webhook: Some(wh_cfg),
        ..TenantRecord::default()
    });

    // Attach healthy sidecar BEFORE first deploy.
    health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_gated",
        build_test_solid(SIDECAR_HEALTHY_WAT, "sc_ok"),
    )
    .await
    .unwrap();

    // Deploy v1 -> passes health gate, activates publicly, and fires `deployment.activated` webhook.
    let v1_sha = daemon
        .deploy_release("app_gated", build_test_solid(APP_V1_WAT, "app_v1"))
        .await
        .unwrap();
    let rec_v1 = daemon.registry.get_tenant("app_gated").unwrap();
    assert_eq!(rec_v1.active_release_sha256.as_deref(), Some(v1_sha.as_str()));
    assert_eq!(rec_v1.health_state.status, AppHealthStatus::Healthy);

    // Wait briefly for webhook delivery & verify custom headers + HMAC-SHA256 signature.
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let hooks = captured.lock().await;
        assert_eq!(hooks.len(), 1, "expected 1 deployment.activated webhook");
        let h = &hooks[0];
        assert_eq!(h.json["event"], "deployment.activated");
        assert_eq!(h.json["app_id"], "app_gated");
        assert_eq!(h.json["release_sha256"], v1_sha);
        assert_eq!(
            h.headers.get("authorization").map(String::as_str),
            Some("Bearer super-secret-token")
        );
        assert_eq!(
            h.headers.get("x-env").map(String::as_str),
            Some("production")
        );
        assert_eq!(
            h.headers.get("x-solid-event").map(String::as_str),
            Some("deployment.activated")
        );
        // Verify timestamped HMAC-SHA256 signature (`t=<ts>,v1=<hex>`)!
        let ts_hdr = h
            .headers
            .get("x-solid-timestamp")
            .expect("missing X-Solid-Timestamp");
        let sig_hdr = h
            .headers
            .get("x-solid-health-signature")
            .expect("missing HMAC signature");
        let mut mac = HmacSha256::new_from_slice(b"hmac-signing-key-123").unwrap();
        mac.update(format!("{ts_hdr}.").as_bytes());
        mac.update(h.body.as_bytes());
        let expected_sig = format!("t={ts_hdr},v1={}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(sig_hdr, &expected_sig);
    }

    // Clear captured webhooks, swap sidecar to failing (unhealthy) one, then deploy v2!
    // Note: swapping sidecar on a live app triggers immediate probe -> 1 live `app.health.issue` webhook;
    // clear captured hooks right after so we assert ZERO webhooks are sent during the failed v2 deploy!
    health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_gated",
        build_test_solid(SIDECAR_UNHEALTHY_WAT, "sc_fail"),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    captured.lock().await.clear();

    // Deploy v2 -> must retry 12 times (13 total attempts), FAIL, ROLL BACK to v1, and fire ZERO webhooks!
    let deploy_err = daemon
        .deploy_release("app_gated", build_test_solid(APP_V2_WAT, "app_v2"))
        .await
        .unwrap_err();
    assert!(
        deploy_err.to_string().contains("rolled back") && deploy_err.to_string().contains("13 attempts"),
        "expected rollback after 13 attempts (1 initial + 12 retries), got: {deploy_err}"
    );

    let rec_after = daemon.registry.get_tenant("app_gated").unwrap();
    assert_eq!(
        rec_after.active_release_sha256.as_deref(),
        Some(v1_sha.as_str()),
        "active release MUST remain rolled back on v1"
    );
    assert!(
        rec_after.health_state.last_rollback_release_sha256.is_some(),
        "last rollback SHA should be recorded"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        captured.lock().await.len(),
        0,
        "MUST NOT call webhook for unhealthy candidate during deployment!"
    );
}

// ============================================================================
// 3. Stack atomic health gate: ALL services must pass, full-stack rollback,
//    and ONE aggregated webhook per stack!
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_deploy_atomic_health_gate_full_rollback_and_single_webhook() {
    let daemon = new_test_daemon();
    let (hook_url, captured) = spawn_webhook_receiver().await;
    let ctx = seed_org_and_owner(
        &daemon,
        "org_stack",
        vec![
            (PackageTier::Scale, "slot_sc1"),
            (PackageTier::Scale, "slot_sc2"),
        ],
    );

    let stack_yaml = r#"
version: "1"
name: demo-stack
services:
  gateway:
    build: .
    networks: [default]
  worker:
    build: .
    networks: [default]
"#;

    // 1. Initial stack deploy (v1 for both gateway and worker — no sidecars yet) succeeds.
    let v1_gw = build_test_solid(APP_V1_WAT, "gw_v1");
    let v1_wk = build_test_solid(APP_V1_WAT, "wk_v1");
    let mut b64_v1 = HashMap::new();
    b64_v1.insert(
        "gateway".to_string(),
        stacks::ServiceArtifactInput {
            solid_base64: Some(base64::engine::general_purpose::STANDARD.encode(&v1_gw)),
            solid_url: None,
        },
    );
    b64_v1.insert(
        "worker".to_string(),
        stacks::ServiceArtifactInput {
            solid_base64: Some(base64::engine::general_purpose::STANDARD.encode(&v1_wk)),
            solid_url: None,
        },
    );
    let deploy_v1 = stacks::deploy_stack_oneshot(
        &daemon,
        &ctx,
        stacks::StackDeployRequest {
            stack_yaml: stack_yaml.to_string(),
            name: None,
            resolved_envs: HashMap::new(),
            services_artifacts: b64_v1,
            create_upload_urls: false,
            ttl_seconds: None,
        },
    )
    .await
    .unwrap();
    let stack_id = deploy_v1["stack_id"].as_str().unwrap().to_string();
    let stack_v1 = daemon.stacks.get_stack(&stack_id).unwrap();
    let gw_id = stack_v1.services["gateway"].tenant_id.clone();
    let wk_id = stack_v1.services["worker"].tenant_id.clone();
    let gw_v1_sha = daemon
        .registry
        .get_tenant(&gw_id)
        .unwrap()
        .active_release_sha256
        .unwrap();
    let wk_v1_sha = daemon
        .registry
        .get_tenant(&wk_id)
        .unwrap()
        .active_release_sha256
        .unwrap();

    // Configure ONE stack webhook via MCP (with custom header) + deploy healthy sidecar on gateway
    // and UNHEALTHY sidecar on worker!
    let (_, wh_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_set_health_webhook",
        serde_json::json!({
            "stack_id": stack_id,
            "url": hook_url,
            "headers": { "X-Stack-Token": "stk-secret-42" }
        }),
    )
    .await;
    parse_mcp_tool_json(&wh_resp);

    health_sidecar::deploy_health_sidecar(
        &daemon,
        &gw_id,
        build_test_solid(SIDECAR_HEALTHY_WAT, "gw_sc_ok"),
    )
    .await
    .unwrap();
    health_sidecar::deploy_health_sidecar(
        &daemon,
        &wk_id,
        build_test_solid(SIDECAR_UNHEALTHY_WAT, "wk_sc_fail"),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    captured.lock().await.clear();

    // 2. Deploy v2 of BOTH services: gateway passes, worker fails -> ENTIRE stack MUST roll back
    //    (gateway MUST stay on v1 too!) and ZERO webhooks may be fired!
    let v2_gw = build_test_solid(APP_V2_WAT, "gw_v2");
    let v2_wk = build_test_solid(APP_V2_WAT, "wk_v2");
    let mut b64_v2 = HashMap::new();
    b64_v2.insert(
        "gateway".to_string(),
        stacks::ServiceArtifactInput {
            solid_base64: Some(base64::engine::general_purpose::STANDARD.encode(&v2_gw)),
            solid_url: None,
        },
    );
    b64_v2.insert(
        "worker".to_string(),
        stacks::ServiceArtifactInput {
            solid_base64: Some(base64::engine::general_purpose::STANDARD.encode(&v2_wk)),
            solid_url: None,
        },
    );
    let err = stacks::deploy_stack_oneshot(
        &daemon,
        &ctx,
        stacks::StackDeployRequest {
            stack_yaml: stack_yaml.to_string(),
            name: None,
            resolved_envs: HashMap::new(),
            services_artifacts: b64_v2.clone(),
            create_upload_urls: false,
            ttl_seconds: None,
        },
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("worker") && err.to_string().contains("health sidecar"),
        "expected worker sidecar failure error, got: {err}"
    );

    assert_eq!(daemon.stacks.get_stack(&stack_id).unwrap().version, 1);
    assert_eq!(
        daemon
            .registry
            .get_tenant(&gw_id)
            .unwrap()
            .active_release_sha256
            .as_deref(),
        Some(gw_v1_sha.as_str()),
        "gateway MUST remain rolled back on v1 when worker fails health check"
    );
    assert_eq!(
        daemon
            .registry
            .get_tenant(&wk_id)
            .unwrap()
            .active_release_sha256
            .as_deref(),
        Some(wk_v1_sha.as_str()),
        "worker MUST remain rolled back on v1"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        captured.lock().await.len(),
        0,
        "ZERO webhooks may fire when a stack deployment fails health checks"
    );

    // 3. Fix worker's sidecar to healthy, then re-deploy v2 -> ALL services pass, stack commits v2
    //    atomically, and EXACTLY ONE `stack.deployment.activated` webhook fires for the entire stack!
    health_sidecar::deploy_health_sidecar(
        &daemon,
        &wk_id,
        build_test_solid(SIDECAR_HEALTHY_WAT, "wk_sc_ok"),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    captured.lock().await.clear();

    let deploy_v2 = stacks::deploy_stack_oneshot(
        &daemon,
        &ctx,
        stacks::StackDeployRequest {
            stack_yaml: stack_yaml.to_string(),
            name: None,
            resolved_envs: HashMap::new(),
            services_artifacts: b64_v2,
            create_upload_urls: false,
            ttl_seconds: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(deploy_v2["version"], 2);
    assert_ne!(
        daemon
            .registry
            .get_tenant(&gw_id)
            .unwrap()
            .active_release_sha256
            .as_deref(),
        Some(gw_v1_sha.as_str())
    );
    assert_ne!(
        daemon
            .registry
            .get_tenant(&wk_id)
            .unwrap()
            .active_release_sha256
            .as_deref(),
        Some(wk_v1_sha.as_str())
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    let hooks = captured.lock().await;
    assert_eq!(
        hooks.len(),
        1,
        "stack deployment MUST deliver ONE single aggregated webhook for the entire stack"
    );
    assert_eq!(hooks[0].json["event"], "stack.deployment.activated");
    assert_eq!(hooks[0].json["stack_id"], stack_id);
    assert_eq!(hooks[0].json["version"], 2);
    assert!(hooks[0].json["services"]["gateway"].is_object());
    assert!(hooks[0].json["services"]["worker"].is_object());
    assert_eq!(
        hooks[0].headers.get("x-stack-token").map(String::as_str),
        Some("stk-secret-42")
    );
}

// ============================================================================
// 4. Periodic tier cadences (Starter 1h, Pro 1m, Scale 15s) & live health webhooks
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn periodic_tier_cadences_and_live_health_webhooks() {
    assert_eq!(health_check_interval_secs_for_tier(Some(PackageTier::Starter)), 3600);
    assert_eq!(health_check_interval_secs_for_tier(Some(PackageTier::TrialStarter)), 3600);
    assert_eq!(health_check_interval_secs_for_tier(None), 3600);
    assert_eq!(health_check_interval_secs_for_tier(Some(PackageTier::Pro)), 60);
    assert_eq!(health_check_interval_secs_for_tier(Some(PackageTier::BaseLegacy)), 60);
    assert_eq!(health_check_interval_secs_for_tier(Some(PackageTier::Scale)), 15);

    let daemon = new_test_daemon();
    let (hook_url, captured) = spawn_webhook_receiver().await;
    let ctx = seed_org_and_owner(
        &daemon,
        "org_cadence",
        vec![
            (PackageTier::Starter, "s1"),
            (PackageTier::Pro, "p1"),
            (PackageTier::Scale, "sc1"),
        ],
    );

    let wh_cfg = health_sidecar::validate_health_webhook_config(&hook_url, &BTreeMap::new(), None, true)
        .await
        .unwrap();

    for (tid, tier, slot, dom) in [
        ("app_starter_c", PackageTier::Starter, "s1", "st-c.grexie.dev"),
        ("app_pro_c", PackageTier::Pro, "p1", "pr-c.grexie.dev"),
        ("app_scale_c", PackageTier::Scale, "sc1", "sc-c.grexie.dev"),
    ] {
        daemon.registry.upsert_tenant(TenantRecord {
            tenant_id: tid.into(),
            tier: SubscriptionTier::Starter,
            subscription_active: true,
            domains: vec![dom.into()],
            owner_account_id: Some(ctx.org.account_id.clone()),
            assigned_slot_id: Some(slot.into()),
            assigned_package_tier: Some(tier),
            health_webhook: Some(wh_cfg.clone()),
            ..TenantRecord::default()
        });
        daemon
            .deploy_release(tid, build_test_solid(APP_V1_WAT, tid))
            .await
            .unwrap();
        health_sidecar::deploy_health_sidecar(
            &daemon,
            tid,
            build_test_solid(SIDECAR_HEALTHY_WAT, &format!("{tid}_sc")),
        )
        .await
        .unwrap();
    }

    let t0 = now_epoch_s() + 10_000;
    for tid in ["app_starter_c", "app_pro_c", "app_scale_c"] {
        let mut r = daemon.registry.get_tenant(tid).unwrap();
        r.health_state.last_checked_at_epoch_s = t0;
        r.health_state.status = AppHealthStatus::Healthy;
        daemon.registry.upsert_tenant(r);
    }

    // At t0 + 10s: none due yet.
    assert_eq!(health_sidecar::run_periodic_health_checks_once(&daemon, t0 + 10).await, 0);
    // At t0 + 15s: ONLY Scale is due (1 checked).
    assert_eq!(health_sidecar::run_periodic_health_checks_once(&daemon, t0 + 15).await, 1);
    // At t0 + 60s: Pro (60s) AND Scale (45s since last) are due (2 checked).
    assert_eq!(health_sidecar::run_periodic_health_checks_once(&daemon, t0 + 60).await, 2);
    // At t0 + 3600s: Starter (3600s), Pro, and Scale are all due (3 checked).
    assert_eq!(health_sidecar::run_periodic_health_checks_once(&daemon, t0 + 3600).await, 3);

    // Simulate live app transitioning Healthy -> Issue on periodic probe -> fires `app.health.issue`!
    tokio::time::sleep(Duration::from_millis(80)).await;
    captured.lock().await.clear();

    // Replace Scale app's sidecar with failing sidecar WITHOUT immediate webhook by resetting state to Healthy,
    // then running periodic check to verify `app.health.issue` fires cleanly!
    health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_scale_c",
        build_test_solid(SIDECAR_UNHEALTHY_WAT, "sc_fail"),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let hooks = captured.lock().await;
        assert!(
            hooks.iter().any(|h| h.json["event"] == "app.health.issue" && h.json["app_id"] == "app_scale_c"),
            "expected live app.health.issue webhook"
        );
    }

    // Now simulate recovery: swap back to healthy sidecar and run periodic check -> `app.health.recovered`!
    captured.lock().await.clear();
    let mut rec = daemon.registry.get_tenant("app_scale_c").unwrap();
    rec.health_state.status = AppHealthStatus::Issue;
    rec.health_state.last_checked_at_epoch_s = t0;
    daemon.registry.upsert_tenant(rec);
    // Swap sidecar binary cleanly via deploy_health_sidecar -> probes live -> transitions Issue -> Healthy!
    let (ok_sha, _) = health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_scale_c",
        build_test_solid(SIDECAR_HEALTHY_WAT, "sc_ok_rec"),
    )
    .await
    .unwrap();
    assert_eq!(ok_sha.len(), 64);
    // Force one periodic transition from Issue -> Healthy directly to verify periodic recovery webhook too:
    let mut rec2 = daemon.registry.get_tenant("app_scale_c").unwrap();
    rec2.health_state.status = AppHealthStatus::Issue;
    rec2.health_state.last_checked_at_epoch_s = t0;
    daemon.registry.upsert_tenant(rec2);
    captured.lock().await.clear();
    assert!(health_sidecar::run_periodic_health_checks_once(&daemon, t0 + 10_000).await >= 1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let hooks = captured.lock().await;
        assert!(
            hooks
                .iter()
                .any(|h| h.json["event"] == "app.health.recovered" && h.json["app_id"] == "app_scale_c"),
            "expected app.health.recovered webhook on periodic recovery, got: {hooks:?}"
        );
    }
}

// ============================================================================
// 5. MCP tools & AES-256-GCM sealing/redaction of webhook headers & secrets
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_sidecar_webhook_tools_and_encryption_redaction() {
    let daemon = new_test_daemon();
    let ctx = seed_org_and_owner(&daemon, "org_mcp", vec![(PackageTier::Pro, "slot_mp1")]);

    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_mcp_hc".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["mcp-hc.grexie.dev".into()],
        owner_account_id: Some(ctx.org.account_id.clone()),
        assigned_slot_id: Some("slot_mp1".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });
    daemon
        .deploy_release("app_mcp_hc", build_test_solid(APP_V1_WAT, "v1"))
        .await
        .unwrap();

    // 1. Deploy sidecar via MCP inline base64
    let sc_b64 = base64::engine::general_purpose::STANDARD
        .encode(build_test_solid(SIDECAR_HEALTHY_WAT, "mcp_sc"));
    let (_, resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_deploy_health_sidecar",
        serde_json::json!({ "app_id": "app_mcp_hc", "solid_base64": sc_b64 }),
    )
    .await;
    let out = parse_mcp_tool_json(&resp);
    assert_eq!(out["free"], true);
    assert_eq!(out["health"]["status"], "healthy");
    assert_eq!(out["health"]["check_interval_secs"], 60);

    // 2. Configure webhook with custom Authorization header + secret via MCP
    let (_, wh_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_set_health_webhook",
        serde_json::json!({
            "app_id": "app_mcp_hc",
            "url": "http://127.0.0.1:18443/solid",
            "headers": {
                "Authorization": "Bearer top-secret-xyz",
                "X-Tenant-Tag": "alpha-secret"
            },
            "secret": "whsec_very_secret_signing_key"
        }),
    )
    .await;
    let wh_out = parse_mcp_tool_json(&wh_resp);
    let wh_str = wh_out.to_string();
    assert!(!wh_str.contains("top-secret-xyz"), "header secret must NEVER be echoed");
    assert!(!wh_str.contains("whsec_very_secret"), "HMAC secret must NEVER be echoed");
    assert_eq!(wh_out["webhook"]["secret_set"], true);

    // 3. Query health via MCP (including run_check: true)
    let (_, q_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_get_app_health",
        serde_json::json!({ "app_id": "app_mcp_hc", "run_check": true }),
    )
    .await;
    let q_out = parse_mcp_tool_json(&q_resp);
    assert_eq!(q_out["health"]["status"], "healthy");
    assert_eq!(q_out["health"]["sidecar_deployed"], true);
    assert!(!q_out.to_string().contains("top-secret-xyz"));

    // 4. Verify SecretsCipher AES-256-GCM sealing & unsealing of webhook headers & secret!
    let cipher = SecretsCipher::from_key_material("test-master-key-for-health-webhooks").unwrap();
    let rec = daemon.registry.get_tenant("app_mcp_hc").unwrap();
    let sealed_rec = cipher.seal_tenant_record(&rec).unwrap();
    let sealed_json = serde_json::to_string(&sealed_rec).unwrap();
    assert!(
        !sealed_json.contains("top-secret-xyz")
            && !sealed_json.contains("alpha-secret")
            && !sealed_json.contains("whsec_very_secret"),
        "sealed DynamoDB JSON MUST NOT contain plaintext webhook header values or HMAC secret!"
    );
    let unsealed_rec = cipher.unseal_tenant_record(&sealed_rec).unwrap();
    let unsealed_wh: HealthWebhookConfig = unsealed_rec.health_webhook.unwrap();
    assert_eq!(
        unsealed_wh.secret.as_deref(),
        Some("whsec_very_secret_signing_key")
    );
    assert!(unsealed_wh.headers.iter().any(|(name, h): (&String, &HealthWebhookHeader)| {
        name == "Authorization" && h.value == "Bearer top-secret-xyz"
    }));

    // 5. Delete sidecar via MCP
    let (_, del_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_delete_health_sidecar",
        serde_json::json!({ "app_id": "app_mcp_hc" }),
    )
    .await;
    let del_out = parse_mcp_tool_json(&del_resp);
    assert_eq!(del_out["removed"], true);
    assert!(daemon
        .registry
        .get_tenant("app_mcp_hc")
        .unwrap()
        .health_sidecar_sha256
        .is_none());
}

// ============================================================================
// 6. Default-domain redirect (308 to custom domain, zero fuel) & domain removal
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_domain_redirect_and_custom_domain_removal() {
    let daemon = new_test_daemon();
    let mut ctx = seed_org_and_owner(&daemon, "org_redir", vec![(PackageTier::Scale, "slot_r1")]);
    ctx.org.package_slots[0].assigned_tenant_id = Some("app_redir".into());
    daemon.accounts.upsert_account(ctx.org.clone());

    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_redir".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec![
            "my-site.grexie.dev".into(),
            "example.org".into(),
            "www.example.org".into(),
        ],
        owner_account_id: Some(ctx.org.account_id.clone()),
        assigned_slot_id: Some("slot_r1".into()),
        assigned_package_tier: Some(PackageTier::Scale),
        ..TenantRecord::default()
    });
    daemon
        .deploy_release("app_redir", build_test_solid(APP_V1_WAT, "site"))
        .await
        .unwrap();

    // Initially, default subdomain serves HTTP 200 directly and X-Solid-Hosted header is DISABLED by default.
    let ok_before = daemon
        .execute_tenant_http("my-site.grexie.dev", "GET", "/docs?page=2")
        .await;
    assert_eq!(ok_before.status().as_u16(), 200);
    assert!(
        ok_before.headers().get("x-solid-hosted").is_none(),
        "X-Solid-Hosted response header must be disabled by default"
    );

    // Enabling X-Solid-Hosted via MCP emits `x-solid-hosted: ecs-fargate`; disabling removes it again.
    let (_, hdr_on) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_set_default_domain_routing",
        serde_json::json!({
            "app_id": "app_redir",
            "expose_solid_hosted_header": true
        }),
    )
    .await;
    assert_eq!(parse_mcp_tool_json(&hdr_on)["expose_solid_hosted_header"], true);
    let with_hdr = daemon
        .execute_tenant_http("my-site.grexie.dev", "GET", "/")
        .await;
    assert_eq!(
        with_hdr.headers().get("x-solid-hosted").and_then(|v| v.to_str().ok()),
        Some("ecs-fargate")
    );
    let (_, hdr_off) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_set_default_domain_routing",
        serde_json::json!({
            "app_id": "app_redir",
            "expose_solid_hosted_header": false
        }),
    )
    .await;
    assert_eq!(parse_mcp_tool_json(&hdr_off)["expose_solid_hosted_header"], false);
    let without_hdr = daemon
        .execute_tenant_http("my-site.grexie.dev", "GET", "/")
        .await;
    assert!(without_hdr.headers().get("x-solid-hosted").is_none());

    // Disable direct default-subdomain routing via MCP targeting `example.org`.
    let (_, set_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_set_default_domain_routing",
        serde_json::json!({
            "app_id": "app_redir",
            "default_domain_routing_enabled": false,
            "target_domain": "example.org"
        }),
    )
    .await;
    let set_out = parse_mcp_tool_json(&set_resp);
    assert_eq!(set_out["default_domain_routing_enabled"], false);
    assert_eq!(set_out["redirect_default_domain_to"], "example.org");

    let fuel_before = daemon
        .registry
        .get_tenant("app_redir")
        .unwrap()
        .period_fuel_consumed;

    // Request to naked `my-site.grexie.dev/docs?page=2` -> 308 Permanent Redirect to `https://example.org/docs?page=2` with 0 fuel!
    let redir = daemon
        .execute_tenant_http("my-site.grexie.dev", "GET", "/docs?page=2")
        .await;
    assert_eq!(redir.status().as_u16(), 308);
    assert_eq!(
        redir.headers().get("location").unwrap().to_str().unwrap(),
        "https://example.org/docs?page=2"
    );
    assert_eq!(
        daemon
            .registry
            .get_tenant("app_redir")
            .unwrap()
            .period_fuel_consumed,
        fuel_before,
        "default-domain redirect must consume zero Wasm fuel"
    );

    // Guard against protocol-relative `//evil.com/x` open redirect!
    let redir_safe = daemon
        .execute_tenant_http("my-site.grexie.dev", "GET", "//evil.com/pwn")
        .await;
    assert_eq!(redir_safe.status().as_u16(), 308);
    assert_eq!(
        redir_safe
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        "https://example.org/evil.com/pwn"
    );

    // Requests arriving on the custom domain itself still serve HTTP 200 normally!
    let custom_ok = daemon
        .execute_tenant_http("example.org", "GET", "/docs?page=2")
        .await;
    assert_eq!(custom_ok.status().as_u16(), 200);

    // Mint bearer token to test REST `DELETE /api/apps/app_redir/domains`.
    let raw_tok = "solid_mcp_test_redir_tok_123456";
    let tok_rec = solid_hosted_common::McpTokenRecord {
        token_id: "tok_redir".into(),
        token_sha256: solid_daemon::passkey::PasskeyAuth::sha256_hex(raw_tok),
        account_id: ctx.org.account_id.clone(),
        user_id: ctx.user.user_id.clone(),
        name: "test".into(),
        scopes: vec!["*".into()],
        created_at_epoch_s: now_epoch_s(),
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: now_epoch_s() + 3600,
        last_used_at: None,
        trial_scoped: false,
        client_name: None,
        bound_client_id: None,
        bound_app_id: None,
    };
    daemon.accounts.upsert_mcp_token(tok_rec);

    let mut hdrs = hyper::HeaderMap::new();
    hdrs.insert("authorization", format!("Bearer {raw_tok}").parse().unwrap());
    hdrs.insert("content-type", "application/json".parse().unwrap());

    // Attempting to delete the default `*.grexie.dev` subdomain is rejected with 400!
    let del_def = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::DELETE,
        "/api/apps/app_redir/domains",
        &hdrs,
        Bytes::from(r#"{"hostname":"my-site.grexie.dev"}"#),
    )
    .await
    .unwrap();
    assert_eq!(del_def.status().as_u16(), 400);

    // Delete `example.org` -> automatically reconciles redirect target to remaining active custom domain `www.example.org`!
    let del_c1 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::DELETE,
        "/api/apps/app_redir/domains",
        &hdrs,
        Bytes::from(r#"{"hostname":"example.org"}"#),
    )
    .await
    .unwrap();
    assert_eq!(del_c1.status().as_u16(), 200);
    let body_c1 = del_c1.into_body().collect().await.unwrap().to_bytes();
    let json_c1: serde_json::Value = serde_json::from_slice(&body_c1).unwrap();
    assert_eq!(json_c1["redirect_default_domain_to"], "www.example.org");

    // Delete `www.example.org` (last custom domain) -> cleanly clears redirect and re-enables direct serving!
    let del_c2 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::DELETE,
        "/api/apps/app_redir/domains",
        &hdrs,
        Bytes::from(r#"{"hostname":"www.example.org"}"#),
    )
    .await
    .unwrap();
    assert_eq!(del_c2.status().as_u16(), 200);
    let body_c2 = del_c2.into_body().collect().await.unwrap().to_bytes();
    let json_c2: serde_json::Value = serde_json::from_slice(&body_c2).unwrap();
    assert_eq!(json_c2["default_domain_routing_enabled"], true);
    assert!(json_c2["redirect_default_domain_to"].is_null());

    // Naked default subdomain serves HTTP 200 directly again!
    let ok_again = daemon
        .execute_tenant_http("my-site.grexie.dev", "GET", "/")
        .await;
    assert_eq!(ok_again.status().as_u16(), 200);
}
