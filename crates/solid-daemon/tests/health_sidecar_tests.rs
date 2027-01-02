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
    let unsealed_wh: HealthWebhookConfig =
        unsealed_rec.all_health_webhooks().into_iter().next().unwrap();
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

// ============================================================================
// 7. Ephemeral webhook API keys: strict `webhooks:write` scope, org/binding
//    isolation, write-only headers, self-revoke, MCP revoke & expiry
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ephemeral_webhook_token_scoping_revocation_and_write_only_headers() {
    let daemon = new_test_daemon();
    let (hook_url, captured) = spawn_webhook_receiver().await;

    let ctx_a = seed_org_and_owner(
        &daemon,
        "org_ephem_a",
        vec![(PackageTier::Pro, "slot_ea1"), (PackageTier::Pro, "slot_ea2")],
    );
    let ctx_b = seed_org_and_owner(&daemon, "org_ephem_b", vec![(PackageTier::Pro, "slot_eb1")]);

    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_grexie-web_a1b2c3d4".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["grexie-web.grexie.dev".into(), "web.example.com".into()],
        owner_account_id: Some(ctx_a.org.account_id.clone()),
        assigned_slot_id: Some("slot_ea1".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_other-org_deadbeef".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["other-org.grexie.dev".into()],
        owner_account_id: Some(ctx_b.org.account_id.clone()),
        assigned_slot_id: Some("slot_eb1".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });

    // 1. Mint an org-scoped ephemeral webhook token via MCP (default 15 minutes / 900s)
    let (status_mint, mint_resp) = call_mcp(
        &daemon,
        &ctx_a,
        "solid_hosted_create_webhook_token",
        serde_json::json!({ "name": "alert-routine-setup" }),
    )
    .await;
    assert_eq!(status_mint, 200);
    let minted = parse_mcp_tool_json(&mint_resp);
    let raw_key = minted["token"].as_str().expect("token string").to_string();
    let token_id = minted["token_id"].as_str().expect("token_id").to_string();
    assert!(raw_key.starts_with("sh_wh_"), "ephemeral token prefix should be sh_wh_");
    assert_eq!(minted["ttl_seconds"], 900);
    assert_eq!(minted["scopes"], serde_json::json!(["webhooks:write"]));
    assert_eq!(minted["org_id"], "org_ephem_a");

    let mut ephem_hdrs = hyper::HeaderMap::new();
    ephem_hdrs.insert("authorization", format!("Bearer {raw_key}").parse().unwrap());
    ephem_hdrs.insert("content-type", "application/json".parse().unwrap());

    // 2. Verify strict least-privilege: ephemeral token MUST get 403 on ALL non-webhook endpoints & /mcp!
    for (method, path, body) in [
        (hyper::Method::GET, "/api/apps", ""),
        (hyper::Method::POST, "/api/apps", r#"{"name":"sneaky"}"#),
        (hyper::Method::GET, "/api/auth/me", ""),
        (hyper::Method::GET, "/api/auth/mcp-tokens", ""),
        (hyper::Method::GET, "/api/org/users", ""),
        (hyper::Method::GET, "/api/stacks", ""),
        (hyper::Method::GET, "/api/apps/app_grexie-web_a1b2c3d4/health", ""),
        (hyper::Method::PUT, "/api/org/env", r#"{"key":"FOO","value":"bar","secret":false}"#),
        (hyper::Method::POST, "/mcp", r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#),
    ] {
        let resp = api::maybe_handle_platform_route(
            &daemon,
            &method,
            path,
            &ephem_hdrs,
            Bytes::from(body),
        )
        .await
        .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            403,
            "ephemeral webhook key MUST be rejected with 403 on {method} {path}"
        );
    }

    // 3. Cross-org isolation: cannot configure another org's app webhook (403)
    let cross_org = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::PUT,
        "/api/apps/app_other-org_deadbeef/health-webhook",
        &ephem_hdrs,
        Bytes::from(serde_json::json!({ "url": hook_url }).to_string()),
    )
    .await
    .unwrap();
    assert_eq!(cross_org.status().as_u16(), 403);

    // 4. Configure per-app webhook AND org-wide webhook with secret Bearer header using the ephemeral key!
    let set_app = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::PUT,
        "/api/apps/app_grexie-web_a1b2c3d4/health-webhook",
        &ephem_hdrs,
        Bytes::from(
            serde_json::json!({
                "url": hook_url,
                "headers": {
                    "Authorization": "Bearer routine_super_secret_999"
                }
            })
            .to_string(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(set_app.status().as_u16(), 200);
    let set_app_body = set_app.into_body().collect().await.unwrap().to_bytes();
    assert!(
        !String::from_utf8_lossy(&set_app_body).contains("routine_super_secret_999"),
        "REST webhook response must NEVER echo write-only header values"
    );

    let set_org = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::PUT,
        "/api/org/health-webhook",
        &ephem_hdrs,
        Bytes::from(
            serde_json::json!({
                "url": hook_url,
                "headers": {
                    "Authorization": "Bearer org_routine_secret_888"
                }
            })
            .to_string(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(set_org.status().as_u16(), 200);
    let set_org_body = set_org.into_body().collect().await.unwrap().to_bytes();
    assert!(!String::from_utf8_lossy(&set_org_body).contains("org_routine_secret_888"));

    // Verify `solid_hosted_get_app_health` reports header names but NEVER values, and exposes org_health_webhook!
    let (_, h_resp) = call_mcp(
        &daemon,
        &ctx_a,
        "solid_hosted_get_app_health",
        serde_json::json!({ "app_id": "app_grexie-web_a1b2c3d4" }),
    )
    .await;
    let h_json = parse_mcp_tool_json(&h_resp);
    let h_str = h_json.to_string();
    assert!(!h_str.contains("routine_super_secret_999"));
    assert!(!h_str.contains("org_routine_secret_888"));
    assert_eq!(
        h_json["health"]["webhook"]["header_names"],
        serde_json::json!(["Authorization"])
    );
    assert_eq!(
        h_json["org_health_webhook"]["header_names"],
        serde_json::json!(["Authorization"])
    );

    // Verify AES-256-GCM sealing of AccountRecord.health_webhook!
    let cipher = SecretsCipher::from_key_material("org-wh-master-key-test").unwrap();
    let acc_live = daemon.accounts.get_account("org_ephem_a").unwrap();
    let sealed_acc = cipher.seal_account_record(&acc_live).unwrap();
    assert!(!serde_json::to_string(&sealed_acc)
        .unwrap()
        .contains("org_routine_secret_888"));
    let unsealed_acc = cipher.unseal_account_record(&sealed_acc).unwrap();
    assert_eq!(
        unsealed_acc
            .all_health_webhooks()
            .into_iter()
            .next()
            .unwrap()
            .headers["Authorization"]
            .value,
        "Bearer org_routine_secret_888"
    );

    // 5. Clear app webhook (so org webhook alone handles deliveries) then self-revoke the ephemeral key!
    let del_app_wh = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::DELETE,
        "/api/apps/app_grexie-web_a1b2c3d4/health-webhook",
        &ephem_hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(del_app_wh.status().as_u16(), 200);

    let rev_self = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/webhooks/tokens/revoke",
        &ephem_hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(rev_self.status().as_u16(), 200);

    // Immediately after self-revoke, using the token returns 401!
    let after_rev = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::PUT,
        "/api/org/health-webhook",
        &ephem_hdrs,
        Bytes::from(serde_json::json!({ "url": hook_url }).to_string()),
    )
    .await
    .unwrap();
    assert_eq!(after_rev.status().as_u16(), 401);

    // 6. Mint an app-bound ephemeral token and test binding restriction + MCP revoke!
    let (_, mint2) = call_mcp(
        &daemon,
        &ctx_a,
        "solid_hosted_create_webhook_token",
        serde_json::json!({
            "app_id": "app_grexie-web_a1b2c3d4",
            "ttl_seconds": 300
        }),
    )
    .await;
    let m2 = parse_mcp_tool_json(&mint2);
    let raw_key2 = m2["token"].as_str().unwrap().to_string();
    let tok_id2 = m2["token_id"].as_str().unwrap().to_string();
    assert_ne!(tok_id2, token_id);
    let mut h2 = hyper::HeaderMap::new();
    h2.insert("authorization", format!("Bearer {raw_key2}").parse().unwrap());
    h2.insert("content-type", "application/json".parse().unwrap());

    // App-bound token CANNOT touch org-level webhook (403)
    let org_denied = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::PUT,
        "/api/org/health-webhook",
        &h2,
        Bytes::from(serde_json::json!({ "url": hook_url }).to_string()),
    )
    .await
    .unwrap();
    assert_eq!(org_denied.status().as_u16(), 403);

    // Revoke via MCP tool -> immediate 401!
    let (_, mcp_rev) = call_mcp(
        &daemon,
        &ctx_a,
        "solid_hosted_revoke_webhook_token",
        serde_json::json!({ "token_id": tok_id2 }),
    )
    .await;
    assert_eq!(parse_mcp_tool_json(&mcp_rev)["revoked"], true);
    let post_mcp_rev = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::DELETE,
        "/api/apps/app_grexie-web_a1b2c3d4/health-webhook",
        &h2,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(post_mcp_rev.status().as_u16(), 401);

    // 7. Verify org webhook actually receives deployment.activated with Authorization header, app_name & urls!
    captured.lock().await.clear();
    daemon
        .deploy_release("app_grexie-web_a1b2c3d4", build_test_solid(APP_V1_WAT, "web"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let hooks = captured.lock().await;
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].json["event"], "deployment.activated");
    assert_eq!(hooks[0].json["org_id"], "org_ephem_a");
    assert_eq!(hooks[0].json["app_id"], "app_grexie-web_a1b2c3d4");
    assert_eq!(hooks[0].json["app_name"], "grexie-web");
    assert_eq!(
        hooks[0].json["urls"],
        serde_json::json!(["https://grexie-web.grexie.dev", "https://web.example.com"])
    );
    assert_eq!(
        hooks[0].headers.get("authorization").map(String::as_str),
        Some("Bearer org_routine_secret_888")
    );
}

// ============================================================================
// 8. Org-wide daily health digest (unconfigured/failing) & app lifecycle webhooks
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn org_daily_health_digest_and_app_lifecycle_webhooks() {
    let daemon = new_test_daemon();
    let (hook_url, captured) = spawn_webhook_receiver().await;
    let ctx = seed_org_and_owner(
        &daemon,
        "org_life",
        vec![
            (PackageTier::Pro, "slot_l1"),
            (PackageTier::Starter, "slot_l2"),
            (PackageTier::Scale, "slot_l3"),
        ],
    );

    // Set org-wide webhook via MCP (`org: true`)
    let (_, wh_set) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_set_health_webhook",
        serde_json::json!({
            "org": true,
            "url": hook_url,
            "headers": { "Authorization": "Bearer org-digest-secret" }
        }),
    )
    .await;
    let wh_set_json = parse_mcp_tool_json(&wh_set);
    assert_eq!(wh_set_json["org_id"], "org_life");
    assert_eq!(wh_set_json["webhook"]["url"], hook_url);

    // 1. Create an app via MCP -> fires `app.created` with app_id, app_name, domains, urls!
    captured.lock().await.clear();
    let (_, created_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_create_app",
        serde_json::json!({ "name": "alpha-service" }),
    )
    .await;
    let created = parse_mcp_tool_json(&created_resp);
    let app_id = created["app_id"].as_str().unwrap().to_string();
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let hooks = captured.lock().await;
        assert!(
            hooks.iter().any(|h| {
                h.json["event"] == "app.created"
                    && h.json["app_id"] == app_id
                    && h.json["app_name"] == "alpha-service"
                    && h.json["urls"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|u| u.as_str().unwrap().starts_with("https://alpha-service."))
            }),
            "expected app.created webhook, got: {hooks:?}"
        );
    }

    // 2. Deploy the app -> fires `deployment.activated`
    captured.lock().await.clear();
    daemon
        .deploy_release(&app_id, build_test_solid(APP_V1_WAT, "alpha"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        captured
            .lock()
            .await
            .iter()
            .any(|h| h.json["event"] == "deployment.activated" && h.json["app_id"] == app_id)
    );

    // 3. Unassign & reassign package slot -> fires `app.package_changed`
    captured.lock().await.clear();
    daemon
        .unassign_app_package(&ctx.org.account_id, &app_id, None, now_epoch_s())
        .await
        .unwrap();
    daemon
        .assign_app_package(
            &ctx.org.account_id,
            &app_id,
            None,
            Some(PackageTier::Scale),
            None,
            false,
            None,
            now_epoch_s(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let hooks = captured.lock().await;
        assert!(hooks.iter().any(|h| {
            h.json["event"] == "app.package_changed" && h.json["details"]["action"] == "unassigned"
        }));
        assert!(hooks.iter().any(|h| {
            h.json["event"] == "app.package_changed" && h.json["details"]["action"] == "assigned"
        }));
    }

    // 4. Funds exhausted lifecycle webhook + 6-hour cooldown deduplication!
    captured.lock().await.clear();
    let rec_now = daemon.registry.get_tenant(&app_id).unwrap();
    let t_funds = now_epoch_s() + 50_000;
    assert!(
        health_sidecar::notify_app_funds_exhausted(
            &daemon,
            &rec_now,
            "metering_limit_or_funds_exhausted",
            "Prepaid balance exhausted",
            t_funds,
        )
        .await
    );
    // Immediate repeat within 6h cooldown MUST be suppressed!
    assert!(
        !health_sidecar::notify_app_funds_exhausted(
            &daemon,
            &rec_now,
            "metering_limit_or_funds_exhausted",
            "Prepaid balance exhausted",
            t_funds + 60,
        )
        .await
    );
    // After 6h cooldown expires, fires again!
    assert!(
        health_sidecar::notify_app_funds_exhausted(
            &daemon,
            &rec_now,
            "metering_limit_or_funds_exhausted",
            "Still out of funds",
            t_funds + health_sidecar::FUNDS_ALERT_COOLDOWN_SECS,
        )
        .await
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let hooks = captured.lock().await;
        let funds_ev: Vec<_> = hooks
            .iter()
            .filter(|h| h.json["event"] == "app.funds_exhausted")
            .collect();
        assert_eq!(funds_ev.len(), 2, "expected 2 funds_exhausted events (cooldown respected)");
        assert_eq!(funds_ev[0].json["app_name"], "alpha-service");
    }

    // 5. Daily org health digest (`org.health.daily_digest`):
    //    `app_id` has NO health sidecar (unconfigured); add a 2nd app with a FAILING sidecar,
    //    and a 3rd app with a HEALTHY sidecar!
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_broken-api_11223344".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["broken-api.grexie.dev".into()],
        owner_account_id: Some(ctx.org.account_id.clone()),
        assigned_slot_id: Some("slot_l2".into()),
        assigned_package_tier: Some(PackageTier::Starter),
        ..TenantRecord::default()
    });
    daemon
        .deploy_release("app_broken-api_11223344", build_test_solid(APP_V1_WAT, "brk"))
        .await
        .unwrap();
    health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_broken-api_11223344",
        build_test_solid(SIDECAR_UNHEALTHY_WAT, "brk_sc"),
    )
    .await
    .unwrap();

    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_good-api_55667788".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["good-api.grexie.dev".into()],
        owner_account_id: Some(ctx.org.account_id.clone()),
        assigned_slot_id: Some("slot_l1".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });
    daemon
        .deploy_release("app_good-api_55667788", build_test_solid(APP_V1_WAT, "gd"))
        .await
        .unwrap();
    health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_good-api_55667788",
        build_test_solid(SIDECAR_HEALTHY_WAT, "gd_sc"),
    )
    .await
    .unwrap();

    captured.lock().await.clear();
    let day1 = now_epoch_s() + 100_000;
    assert_eq!(
        health_sidecar::maybe_send_org_daily_health_digests(&daemon, day1).await,
        1
    );
    // Calling again 1 hour later MUST NOT re-send!
    assert_eq!(
        health_sidecar::maybe_send_org_daily_health_digests(&daemon, day1 + 3_600).await,
        0
    );
    // Calling again 24 hours later MUST send!
    assert_eq!(
        health_sidecar::maybe_send_org_daily_health_digests(
            &daemon,
            day1 + health_sidecar::ORG_HEALTH_DIGEST_INTERVAL_SECS
        )
        .await,
        1
    );

    tokio::time::sleep(Duration::from_millis(60)).await;
    {
        let hooks = captured.lock().await;
        let digests: Vec<_> = hooks
            .iter()
            .filter(|h| h.json["event"] == "org.health.daily_digest")
            .collect();
        assert_eq!(digests.len(), 2);
        let d = &digests[0].json;
        assert_eq!(d["org_id"], "org_life");
        assert_eq!(d["total_apps"], 3);
        assert_eq!(d["healthy_count"], 1);
        assert_eq!(d["failing_count"], 1);
        assert_eq!(d["unconfigured_count"], 1);
        assert_eq!(d["failing_apps"][0]["app_name"], "broken-api");
        assert_eq!(
            d["failing_apps"][0]["urls"],
            serde_json::json!(["https://broken-api.grexie.dev"])
        );
        assert_eq!(d["unconfigured_apps"][0]["app_name"], "alpha-service");
    }

    // 6. When EVERY app is configured and healthy, daily digest stays completely silent!
    health_sidecar::deploy_health_sidecar(
        &daemon,
        &app_id,
        build_test_solid(SIDECAR_HEALTHY_WAT, "a_sc"),
    )
    .await
    .unwrap();
    health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_broken-api_11223344",
        build_test_solid(SIDECAR_HEALTHY_WAT, "b_sc_ok"),
    )
    .await
    .unwrap();
    let day3 = day1 + 2 * health_sidecar::ORG_HEALTH_DIGEST_INTERVAL_SECS;
    assert_eq!(
        health_sidecar::maybe_send_org_daily_health_digests(&daemon, day3).await,
        0,
        "daily digest MUST stay silent when all apps are configured and healthy"
    );
}

// ============================================================================
// 9. Cluster-distributed, strictly deduplicated health checks across replicas
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cluster_distributed_health_checks_shard_evenly_and_never_duplicate() {
    let shared_leases = Arc::new(std::sync::Mutex::new(HashMap::<String, (u64, u64)>::new()));
    let shared_artifacts = Arc::new(InMemoryArtifactRepo::new());

    // Build 4 simulated ECS replicas sharing artifacts and the atomic lease store.
    let mut nodes = Vec::new();
    for _ in 0..4 {
        let mut d = SolidDaemon::new(
            DaemonConfig::default(),
            TenantRegistry::new(),
            shared_artifacts.clone(),
            SolidDaemon::default_sqlite_buckets().unwrap(),
            None,
            Arc::new(InMemoryLedgerSink::default()),
        )
        .unwrap();
        d.set_health_deploy_backoff_for_tests(vec![Duration::from_millis(1)]);
        d.set_allow_loopback_health_webhooks_for_tests(true);
        d.set_shared_health_leases_for_tests(shared_leases.clone());
        nodes.push(d);
    }

    let all_replica_ids: Vec<String> = nodes.iter().map(|n| n.replica_id.clone()).collect();
    for n in &nodes {
        n.set_cluster_replicas(all_replica_ids.clone());
    }

    // Seed 16 standalone Scale apps on ALL 4 nodes (mirroring synced DynamoDB state).
    let app_solid = build_test_solid(APP_V1_WAT, "dist_app");
    let sc_solid = build_test_solid(SIDECAR_HEALTHY_WAT, "dist_sc");
    let mut app_ids = Vec::new();
    for i in 0..16usize {
        let tid = format!("app_cluster_{i:02}");
        app_ids.push(tid.clone());
        // Stage release + sidecar once via node 0 into shared_artifacts, then mirror records to all nodes.
        nodes[0].registry.upsert_tenant(TenantRecord {
            tenant_id: tid.clone(),
            tier: SubscriptionTier::Pro,
            subscription_active: true,
            domains: vec![format!("c{i:02}.grexie.dev")],
            assigned_package_tier: Some(PackageTier::Scale),
            ..TenantRecord::default()
        });
        nodes[0]
            .deploy_release(&tid, app_solid.clone())
            .await
            .unwrap();
        health_sidecar::deploy_health_sidecar(&nodes[0], &tid, sc_solid.clone())
            .await
            .unwrap();
        let synced = nodes[0].registry.get_tenant(&tid).unwrap();
        for n in &nodes {
            let mut copy = synced.clone();
            copy.health_state.last_checked_at_epoch_s = 0;
            n.registry.upsert_tenant(copy);
        }
    }

    // 1. Run periodic sweep on ALL 4 nodes for the same timestamp `t0`:
    //    - Total checks across the entire cluster MUST equal exactly 16 (ZERO duplicates!)
    //    - Work MUST be distributed across multiple nodes (never all 16 on 1 node!).
    let t0 = now_epoch_s() + 200_000;
    let mut per_node_counts = Vec::new();
    for n in &nodes {
        let c = health_sidecar::run_periodic_health_checks_once(n, t0).await;
        per_node_counts.push(c);
    }
    let total_t0: usize = per_node_counts.iter().sum();
    assert_eq!(
        total_t0, 16,
        "exactly 1 health check per app across cluster; got per_node={per_node_counts:?}"
    );
    let active_nodes = per_node_counts.iter().filter(|&&c| c > 0).count();
    assert!(
        active_nodes >= 2,
        "health checks MUST be distributed across cluster nodes, not all on one node: {per_node_counts:?}"
    );
    assert!(
        *per_node_counts.iter().max().unwrap() < 16,
        "no single node should run all 16 health checks: {per_node_counts:?}"
    );

    // 2. Re-running ALL 4 nodes at `t0 + 5` (same 15s window) MUST execute 0 checks!
    let mut repeat_total = 0usize;
    for n in &nodes {
        repeat_total += health_sidecar::run_periodic_health_checks_once(n, t0 + 5).await;
    }
    assert_eq!(repeat_total, 0, "no duplicate checks within the same interval");

    // 3. Single-app rotation over consecutive intervals: across 20 Scale buckets, multiple
    //    distinct cluster nodes execute checks for `app_cluster_00`, strictly once per bucket!
    let mut owners_seen = std::collections::HashSet::new();
    for step in 1..=20u64 {
        let bucket = (t0 + step * 15) / 15;
        let owner =
            health_sidecar::select_health_owner_replica(&all_replica_ids, "app:app_cluster_00", bucket)
                .unwrap()
                .to_string();
        owners_seen.insert(owner);
    }
    assert!(
        owners_seen.len() >= 2,
        "even a single app should rotate across cluster nodes over consecutive intervals: {owners_seen:?}"
    );

    // 4. Split-brain / rolling-deploy deduplication: deliberately give Node 0 and Node 1
    //    stale single-node peer lists so BOTH believe they own all 16 apps at `t1 = t0 + 30`!
    //    Atomic health check leasing MUST STILL guarantee total checks == 16 (ZERO duplicates)!
    nodes[0].set_cluster_replicas(vec![nodes[0].replica_id.clone()]);
    nodes[1].set_cluster_replicas(vec![nodes[1].replica_id.clone()]);
    let t1 = t0 + 30;
    let (c0, c1) = tokio::join!(
        health_sidecar::run_periodic_health_checks_once(&nodes[0], t1),
        health_sidecar::run_periodic_health_checks_once(&nodes[1], t1),
    );
    assert_eq!(
        c0 + c1,
        16,
        "split-brain replicas MUST NOT duplicate health checks (c0={c0}, c1={c1})"
    );

    // 5. Failover when Node 0 leaves the cluster (Spot drain): remaining 3 nodes seamlessly
    //    cover all 16 apps at `t2 = t0 + 60` with zero missed checks and zero duplicates!
    let surviving_ids: Vec<String> = all_replica_ids[1..].to_vec();
    for n in &nodes[1..] {
        n.set_cluster_replicas(surviving_ids.clone());
    }
    let t2 = t0 + 60;
    let mut failover_counts = Vec::new();
    for n in &nodes[1..] {
        failover_counts.push(health_sidecar::run_periodic_health_checks_once(n, t2).await);
    }
    let failover_total: usize = failover_counts.iter().sum();
    assert_eq!(
        failover_total, 16,
        "surviving 3 nodes must cover all 16 apps after node departure: {failover_counts:?}"
    );
    assert!(
        failover_counts.iter().filter(|&&c| c > 0).count() >= 2,
        "failover checks must remain distributed across surviving nodes: {failover_counts:?}"
    );
}

// ============================================================================
// 10. Multi-provider webhooks per app AND per org (add / deliver / delete)
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_provider_webhooks_per_app_and_org_add_deliver_and_delete() {
    let daemon = new_test_daemon();
    let (org_hook_a, org_cap_a) = spawn_webhook_receiver().await;
    let (org_hook_b, org_cap_b) = spawn_webhook_receiver().await;
    let (app_hook_c, app_cap_c) = spawn_webhook_receiver().await;
    let (app_hook_d, app_cap_d) = spawn_webhook_receiver().await;

    let ctx = seed_org_and_owner(&daemon, "org_multi_wh", vec![(PackageTier::Pro, "slot_m1")]);
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_multi-svc_12345678".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["multi-svc.grexie.dev".into()],
        owner_account_id: Some(ctx.org.account_id.clone()),
        assigned_slot_id: Some("slot_m1".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });

    // Mint an ephemeral `webhooks:write` key to test multi-provider REST add & delete too!
    let (_, mint_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_create_webhook_token",
        serde_json::json!({}),
    )
    .await;
    let raw_key = parse_mcp_tool_json(&mint_resp)["token"]
        .as_str()
        .unwrap()
        .to_string();
    let mut ephem_hdrs = hyper::HeaderMap::new();
    ephem_hdrs.insert("authorization", format!("Bearer {raw_key}").parse().unwrap());
    ephem_hdrs.insert("content-type", "application/json".parse().unwrap());

    // 1. Add TWO distinct org-level providers (Provider A via MCP, Provider B via REST POST /api/org/health-webhooks)
    let (_, org_a_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_set_health_webhook",
        serde_json::json!({
            "org": true,
            "name": "cursor-alerts",
            "url": org_hook_a,
            "headers": { "Authorization": "Bearer secret-org-a" }
        }),
    )
    .await;
    let org_a_json = parse_mcp_tool_json(&org_a_resp);
    let org_a_id = org_a_json["webhook"]["webhook_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(org_a_json["webhooks"].as_array().unwrap().len(), 1);

    let org_b_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/org/health-webhooks",
        &ephem_hdrs,
        Bytes::from(
            serde_json::json!({
                "name": "slack-ops",
                "url": org_hook_b,
                "headers": { "Authorization": "Bearer secret-org-b" }
            })
            .to_string(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(org_b_resp.status().as_u16(), 200);
    let org_b_json: serde_json::Value =
        serde_json::from_slice(&org_b_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let org_b_id = org_b_json["webhook"]["webhook_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        org_b_json["webhooks"].as_array().unwrap().len(),
        2,
        "adding a second org provider must keep the first provider"
    );

    // 2. Add TWO distinct app-level providers (Provider C via MCP, Provider D via REST POST /api/apps/:id/health-webhooks)
    let (_, app_c_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_set_health_webhook",
        serde_json::json!({
            "app_id": "app_multi-svc_12345678",
            "name": "pagerduty",
            "url": app_hook_c,
            "headers": { "X-Provider-Key": "pd-secret-c" }
        }),
    )
    .await;
    let app_c_json = parse_mcp_tool_json(&app_c_resp);
    let app_c_id = app_c_json["webhook"]["webhook_id"]
        .as_str()
        .unwrap()
        .to_string();

    let app_d_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps/app_multi-svc_12345678/health-webhooks",
        &ephem_hdrs,
        Bytes::from(
            serde_json::json!({
                "name": "discord",
                "url": app_hook_d,
                "headers": { "X-Provider-Key": "disc-secret-d" }
            })
            .to_string(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(app_d_resp.status().as_u16(), 200);
    let app_d_json: serde_json::Value =
        serde_json::from_slice(&app_d_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let app_d_id = app_d_json["webhook"]["webhook_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(app_d_json["webhooks"].as_array().unwrap().len(), 2);

    // Verify `solid_hosted_get_app_health` lists all providers with redacted header names only!
    let (_, h_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_get_app_health",
        serde_json::json!({ "app_id": "app_multi-svc_12345678" }),
    )
    .await;
    let h_json = parse_mcp_tool_json(&h_resp);
    let h_str = h_json.to_string();
    assert!(!h_str.contains("secret-org-a") && !h_str.contains("secret-org-b"));
    assert!(!h_str.contains("pd-secret-c") && !h_str.contains("disc-secret-d"));
    assert_eq!(h_json["org_health_webhooks"].as_array().unwrap().len(), 2);
    assert_eq!(h_json["health"]["webhooks"].as_array().unwrap().len(), 2);

    // Verify AES-256-GCM sealing covers ALL providers in `health_webhooks` on both Account & Tenant!
    let cipher = SecretsCipher::from_key_material("multi-wh-cipher-key-test").unwrap();
    let sealed_org = cipher
        .seal_account_record(&daemon.accounts.get_account("org_multi_wh").unwrap())
        .unwrap();
    let sealed_org_str = serde_json::to_string(&sealed_org).unwrap();
    assert!(!sealed_org_str.contains("secret-org-a") && !sealed_org_str.contains("secret-org-b"));
    let unsealed_org = cipher.unseal_account_record(&sealed_org).unwrap();
    assert_eq!(unsealed_org.all_health_webhooks().len(), 2);
    assert_eq!(
        unsealed_org.all_health_webhooks()[1].headers["Authorization"].value,
        "Bearer secret-org-b"
    );

    // 3. Deploy the app -> ALL FOUR distinct provider endpoints receive `deployment.activated`!
    daemon
        .deploy_release("app_multi-svc_12345678", build_test_solid(APP_V1_WAT, "m1"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(org_cap_a.lock().await.len(), 1);
    assert_eq!(org_cap_b.lock().await.len(), 1);
    assert_eq!(app_cap_c.lock().await.len(), 1);
    assert_eq!(app_cap_d.lock().await.len(), 1);
    assert_eq!(
        org_cap_a.lock().await[0].headers.get("authorization").map(String::as_str),
        Some("Bearer secret-org-a")
    );
    assert_eq!(
        org_cap_b.lock().await[0].headers.get("authorization").map(String::as_str),
        Some("Bearer secret-org-b")
    );
    assert_eq!(
        app_cap_c.lock().await[0].headers.get("x-provider-key").map(String::as_str),
        Some("pd-secret-c")
    );
    assert_eq!(
        app_cap_d.lock().await[0].headers.get("x-provider-key").map(String::as_str),
        Some("disc-secret-d")
    );

    // 4. Daily org health digest delivers to BOTH org providers!
    org_cap_a.lock().await.clear();
    org_cap_b.lock().await.clear();
    assert_eq!(
        health_sidecar::maybe_send_org_daily_health_digests(&daemon, now_epoch_s() + 300_000).await,
        1
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(org_cap_a.lock().await.len(), 1);
    assert_eq!(org_cap_b.lock().await.len(), 1);
    assert_eq!(org_cap_a.lock().await[0].json["event"], "org.health.daily_digest");
    assert_eq!(org_cap_b.lock().await[0].json["event"], "org.health.daily_digest");

    // 5. Delete Provider A from org via MCP `solid_hosted_delete_health_webhook` AND delete Provider D
    //    from app via REST `DELETE /api/apps/:id/health-webhooks/:webhook_id` (using ephemeral key).
    //    Only Provider B (org) and Provider C (app) remain!
    let (_, del_org_a) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_delete_health_webhook",
        serde_json::json!({ "org": true, "webhook_id": org_a_id }),
    )
    .await;
    let del_org_json = parse_mcp_tool_json(&del_org_a);
    assert_eq!(del_org_json["removed_count"], 1);
    assert_eq!(del_org_json["webhooks"].as_array().unwrap().len(), 1);
    assert_eq!(del_org_json["webhooks"][0]["webhook_id"], org_b_id);

    let del_app_d = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::DELETE,
        &format!("/api/apps/app_multi-svc_12345678/health-webhooks/{app_d_id}"),
        &ephem_hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(del_app_d.status().as_u16(), 200);
    let del_app_json: serde_json::Value =
        serde_json::from_slice(&del_app_d.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(del_app_json["removed_count"], 1);
    assert_eq!(del_app_json["webhooks"].as_array().unwrap().len(), 1);
    assert_eq!(del_app_json["webhooks"][0]["webhook_id"], app_c_id);

    // 6. Redeploy app -> ONLY surviving Provider B (org) and Provider C (app) receive the event!
    org_cap_a.lock().await.clear();
    org_cap_b.lock().await.clear();
    app_cap_c.lock().await.clear();
    app_cap_d.lock().await.clear();
    daemon
        .deploy_release("app_multi-svc_12345678", build_test_solid(APP_V2_WAT, "m2"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(org_cap_a.lock().await.len(), 0, "deleted org provider A must not receive events");
    assert_eq!(org_cap_b.lock().await.len(), 1, "remaining org provider B must receive events");
    assert_eq!(app_cap_c.lock().await.len(), 1, "remaining app provider C must receive events");
    assert_eq!(app_cap_d.lock().await.len(), 0, "deleted app provider D must not receive events");
}

// ============================================================================
// 11. Opt-in `ws://health.solid.internal/` & `http://health.solid.internal/`
//     live event stream (status pages) + external egress coexistence + mesh
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_internal_ws_stream_delivers_live_events_snapshot_and_allows_external_egress() {
    use solid_core::{NetworkTunnel, TunnelHttpRequest, TunnelHttpResponse};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct ExternalStubTunnel;
    #[async_trait::async_trait]
    impl NetworkTunnel for ExternalStubTunnel {
        async fn send_http(&self, req: TunnelHttpRequest) -> anyhow::Result<TunnelHttpResponse> {
            Ok(TunnelHttpResponse {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body: Bytes::from(
                    serde_json::json!({
                        "external_service": true,
                        "uri": req.uri,
                        "status": "operational"
                    })
                    .to_string(),
                ),
            })
        }
    }

    let daemon = new_test_daemon();
    let ctx_a = seed_org_and_owner(
        &daemon,
        "org_status_a",
        vec![(PackageTier::Pro, "slot_sa1"), (PackageTier::Pro, "slot_sa2")],
    );
    let ctx_b = seed_org_and_owner(&daemon, "org_status_b", vec![(PackageTier::Pro, "slot_sb1")]);

    // Status page app in Org A (default: enable_health_ws_endpoint = false)
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_status-page_11111111".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["status.example.com".into()],
        owner_account_id: Some(ctx_a.org.account_id.clone()),
        assigned_slot_id: Some("slot_sa1".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });
    // Monitored app in Org A (NO external HTTPS webhooks configured!)
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_billing-api_22222222".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["billing.example.com".into()],
        owner_account_id: Some(ctx_a.org.account_id.clone()),
        assigned_slot_id: Some("slot_sa2".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });
    // Separate app in Org B (must NEVER leak into Org A's stream!)
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_secret-org-b_33333333".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["orgb.grexie.dev".into()],
        owner_account_id: Some(ctx_b.org.account_id.clone()),
        assigned_slot_id: Some("slot_sb1".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });

    // 1. Disabled by default: both `ws://health.solid.internal/` and `http://health.solid.internal/snapshot` MUST fail!
    let disabled_tunnel = solid_daemon::ws::WsControlTunnel::new(
        "app_status-page_11111111".into(),
        daemon.ws_hub.clone(),
        Some(Arc::new(ExternalStubTunnel)),
    )
    .with_health_stream(daemon.clone(), Some(ctx_a.org.account_id.clone()), false);
    assert!(
        disabled_tunnel
            .connect_tcp("health.solid.internal", 80)
            .await
            .is_err(),
        "ws://health.solid.internal/ must be denied until explicitly enabled"
    );
    let snap_403 = disabled_tunnel
        .send_http(TunnelHttpRequest {
            method: "GET".into(),
            uri: "http://health.solid.internal/snapshot".into(),
            headers: vec![],
            body: Bytes::new(),
        })
        .await
        .unwrap();
    assert_eq!(snap_403.status, 403);

    // 2. Enable via MCP `solid_hosted_set_health_stream` (together with `allow_egress_tunnel: true`!)
    let (st, mcp_out) = call_mcp(
        &daemon,
        &ctx_a,
        "solid_hosted_set_health_stream",
        serde_json::json!({
            "app_id": "app_status-page_11111111",
            "enabled": true,
            "allow_egress_tunnel": true
        }),
    )
    .await;
    assert_eq!(st, 200);
    let enabled_json = parse_mcp_tool_json(&mcp_out);
    assert_eq!(enabled_json["enable_health_ws_endpoint"], true);
    assert_eq!(enabled_json["allow_egress_tunnel"], true);
    assert_eq!(
        enabled_json["endpoints"]["websocket"],
        "ws://health.solid.internal/"
    );

    let enabled_tunnel = solid_daemon::ws::WsControlTunnel::new(
        "app_status-page_11111111".into(),
        daemon.ws_hub.clone(),
        Some(Arc::new(ExternalStubTunnel)),
    )
    .with_health_stream(daemon.clone(), Some(ctx_a.org.account_id.clone()), true);

    // 3. Connect an RFC 6455 WebSocket client to `ws://health.solid.internal/`!
    let mut stream = enabled_tunnel
        .connect_tcp("health.solid.internal", 80)
        .await
        .expect("connect ws://health.solid.internal/");
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let upgrade_req = format!(
        "GET / HTTP/1.1\r\nHost: health.solid.internal\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(upgrade_req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    // Read 101 Switching Protocols response + leftover frame bytes
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let hdr_str = std::str::from_utf8(&buf[..hdr_end]).unwrap();
    assert!(hdr_str.starts_with("HTTP/1.1 101"), "{hdr_str}");
    let expected_accept = solid_daemon::ws::compute_ws_accept(ws_key);
    assert!(hdr_str.contains(&expected_accept), "{hdr_str}");
    let mut pending = buf[hdr_end..].to_vec();

    // Helper to read one unmasked server RFC 6455 text frame from `(pending, stream)`
    async fn read_next_json_frame(
        pending: &mut Vec<u8>,
        stream: &mut Box<dyn solid_core::TunnelStream>,
    ) -> serde_json::Value {
        let mut tmp = [0u8; 4096];
        loop {
            if pending.len() >= 2 {
                let len0 = (pending[1] & 0x7F) as usize;
                let (hdr_len, payload_len) = if len0 < 126 {
                    (2, len0)
                } else if len0 == 126 && pending.len() >= 4 {
                    (4, u16::from_be_bytes([pending[2], pending[3]]) as usize)
                } else if len0 == 127 && pending.len() >= 10 {
                    (
                        10,
                        u64::from_be_bytes(pending[2..10].try_into().unwrap()) as usize,
                    )
                } else {
                    (usize::MAX, 0)
                };
                if hdr_len != usize::MAX && pending.len() >= hdr_len + payload_len {
                    let payload = pending[hdr_len..hdr_len + payload_len].to_vec();
                    pending.drain(..hdr_len + payload_len);
                    return serde_json::from_slice(&payload).unwrap();
                }
            }
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .expect("timed out waiting for ws://health.solid.internal/ frame")
                .unwrap();
            assert!(n > 0, "ws://health.solid.internal/ stream closed unexpectedly");
            pending.extend_from_slice(&tmp[..n]);
        }
    }

    // 3a. First frame is the live `org.health.snapshot` containing ONLY Org A's apps (never Org B)!
    let snap_frame = read_next_json_frame(&mut pending, &mut stream).await;
    assert_eq!(snap_frame["event"], "org.health.snapshot");
    assert_eq!(snap_frame["org_id"], "org_status_a");
    let snap_apps = snap_frame["apps"].as_array().unwrap();
    assert_eq!(snap_apps.len(), 2);
    assert!(
        !snap_frame.to_string().contains("app_secret-org-b_33333333"),
        "Org B apps MUST NEVER appear in Org A's snapshot"
    );

    // 3b. Register an inbound browser client on the status page app and subscribe via `POST http://health.solid.internal/subscribe`!
    let (browser_tx, mut browser_rx) = tokio::sync::mpsc::channel(16);
    daemon
        .ws_hub
        .register("app_status-page_11111111", "ws_visitor_1", browser_tx);
    let sub_resp = enabled_tunnel
        .send_http(TunnelHttpRequest {
            method: "POST".into(),
            uri: "http://health.solid.internal/subscribe?connection_id=ws_visitor_1".into(),
            headers: vec![],
            body: Bytes::new(),
        })
        .await
        .unwrap();
    assert_eq!(sub_resp.status, 200);
    // Browser client immediately receives snapshot frame too!
    let browser_snap = browser_rx.recv().await.unwrap();
    if let solid_daemon::ws::OutboundWsFrame::Text(b) = browser_snap {
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["event"], "org.health.snapshot");
    } else {
        panic!("expected text frame on subscribed browser websocket");
    }

    // 4. Trigger Org B deployment -> must NOT leak to Org A!
    daemon
        .deploy_release("app_secret-org-b_33333333", build_test_solid(APP_V1_WAT, "b1"))
        .await
        .unwrap();

    // 5. Trigger Org A deployment (`deployment.activated`) AND failing health sidecar (`app.health.issue`)
    //    AND new app creation (`app.created`) — even with ZERO external HTTPS webhooks configured!
    daemon
        .deploy_release("app_billing-api_22222222", build_test_solid(APP_V1_WAT, "a1"))
        .await
        .unwrap();
    let f1 = read_next_json_frame(&mut pending, &mut stream).await;
    assert_eq!(f1["event"], "deployment.activated");
    assert_eq!(f1["app_id"], "app_billing-api_22222222");
    assert_eq!(f1["app_name"], "billing-api");
    assert_eq!(f1["urls"], serde_json::json!(["https://billing.example.com"]));

    // Subscribed browser client ALSO received `deployment.activated`!
    let b_ev1 = browser_rx.recv().await.unwrap();
    if let solid_daemon::ws::OutboundWsFrame::Text(b) = b_ev1 {
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["event"], "deployment.activated");
        assert_eq!(v["app_id"], "app_billing-api_22222222");
    } else {
        panic!("expected text frame");
    }

    health_sidecar::deploy_health_sidecar(
        &daemon,
        "app_billing-api_22222222",
        build_test_solid(SIDECAR_UNHEALTHY_WAT, "fail_sc"),
    )
    .await
    .unwrap();
    let f2 = read_next_json_frame(&mut pending, &mut stream).await;
    assert_eq!(f2["event"], "app.health.issue");
    assert_eq!(f2["app_id"], "app_billing-api_22222222");

    // 6. Verify cross-replica mesh delivery (`deliver_health_event_locally` as invoked by `/v1/internal/ws/health-event`)!
    health_sidecar::deliver_health_event_locally(
        &daemon,
        "org_status_a",
        &serde_json::json!({
            "event": "app.created",
            "org_id": "org_status_a",
            "app_id": "app_new-svc_99999999",
            "app_name": "new-svc",
            "urls": ["https://new-svc.grexie.dev"]
        }),
    );
    let f3 = read_next_json_frame(&mut pending, &mut stream).await;
    assert_eq!(f3["event"], "app.created");
    assert_eq!(f3["app_name"], "new-svc");

    // 7. Verify HTTP snapshot & recent events ring (`http://health.solid.internal/snapshot` & `/events`)
    let http_events = enabled_tunnel
        .send_http(TunnelHttpRequest {
            method: "GET".into(),
            uri: "http://health.solid.internal/events?limit=10".into(),
            headers: vec![],
            body: Bytes::new(),
        })
        .await
        .unwrap();
    assert_eq!(http_events.status, 200);
    let ev_json: serde_json::Value = serde_json::from_slice(&http_events.body).unwrap();
    assert!(ev_json["events"].as_array().unwrap().len() >= 3);

    // 8. Verify external non-Solid web service calls STILL work through the same tunnel (not restricted to Solid apps!)
    let ext_resp = enabled_tunnel
        .send_http(TunnelHttpRequest {
            method: "GET".into(),
            uri: "https://status.external-service.example/health".into(),
            headers: vec![],
            body: Bytes::new(),
        })
        .await
        .unwrap();
    assert_eq!(ext_resp.status, 200);
    let ext_json: serde_json::Value = serde_json::from_slice(&ext_resp.body).unwrap();
    assert_eq!(ext_json["external_service"], true);
    assert_eq!(ext_json["status"], "operational");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_put_rejects_without_deleting_webhooks_and_self_revoke_routes_over_http() {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use solid_hosted_common::StackRecord;
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (hook_url, _cap) = spawn_webhook_receiver().await;
    let daemon = new_test_daemon();

    let ctx = seed_org_and_owner(&daemon, "org_guard", vec![(PackageTier::Pro, "slot_guard_1")]);
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_guard-svc_11112222".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["guard-svc.grexie.dev".into()],
        owner_account_id: Some(ctx.org.account_id.clone()),
        assigned_slot_id: Some("slot_guard_1".into()),
        assigned_package_tier: Some(PackageTier::Pro),
        ..TenantRecord::default()
    });
    daemon.stacks.upsert_stack(StackRecord {
        stack_id: "stk_guard_1".into(),
        name: "guard-stack".into(),
        org_id: ctx.org.account_id.clone(),
        owner_username: ctx.user.username.clone(),
        networks: vec!["default".into()],
        public_networks: vec!["default".into()],
        volumes: vec![],
        services: BTreeMap::new(),
        topology: Default::default(),
        version: 1,
        created_at_epoch_s: 1_700_000_000,
        updated_at_epoch_s: 1_700_000_000,
        health_webhook: None,
        health_webhooks: vec![],
    });

    // Start a REAL HTTP listener forwarding through `daemon.handle_http_with_peer(...)` so
    // `is_platform_api_path` and full request dispatch are exercised end-to-end (catching 405s!).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let d_srv = daemon.clone();
    let srv_handle = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let d = d_srv.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let d = d.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            d.handle_http_with_peer(req, peer.ip()).await,
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    async fn send_raw_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        bearer: &str,
        body: &str,
    ) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\n\
             Host: solid.grexie.com\r\n\
             Authorization: Bearer {bearer}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (status, resp_body.to_string())
    }

    // Mint an ephemeral `webhooks:write` key via MCP
    let (st, mint_resp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_create_webhook_token",
        serde_json::json!({ "ttl_seconds": 300 }),
    )
    .await;
    assert_eq!(st, 200);
    let raw_key = parse_mcp_tool_json(&mint_resp)["token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Configure org, app, and stack webhooks via real HTTP
    let valid_payload = serde_json::json!({
        "name": "grok-bot-solid-outreach",
        "url": hook_url,
        "headers": { "Authorization": "Bearer live-secret-123" }
    })
    .to_string();
    for path in [
        "/api/org/health-webhook",
        "/api/apps/app_guard-svc_11112222/health-webhook",
        "/api/stacks/stk_guard_1/health-webhook",
    ] {
        let (code, body) = send_raw_http(addr, "PUT", path, &raw_key, &valid_payload).await;
        assert_eq!(code, 200, "PUT {path} failed: {body}");
    }
    assert_eq!(
        daemon
            .accounts
            .get_account("org_guard")
            .unwrap()
            .all_health_webhooks()
            .len(),
        1
    );
    assert_eq!(
        daemon
            .registry
            .get_tenant("app_guard-svc_11112222")
            .unwrap()
            .all_health_webhooks()
            .len(),
        1
    );
    assert_eq!(
        daemon
            .stacks
            .get_stack("stk_guard_1")
            .unwrap()
            .all_health_webhooks()
            .len(),
        1
    );

    // 2. Empty body, whitespace, `{}`, `{"url":""}`, and `{"clear":true}` (without selector or `all:true`)
    //    MUST return 400 and MUST NOT delete any configured webhook on org, app, or stack!
    for path in [
        "/api/org/health-webhook",
        "/api/org/health-webhooks",
        "/api/apps/app_guard-svc_11112222/health-webhook",
        "/api/stacks/stk_guard_1/health-webhook",
    ] {
        for bad_body in ["", "   ", "{}", r#"{"url":""}"#, r#"{"clear":true}"#] {
            let (code, body) = send_raw_http(addr, "PUT", path, &raw_key, bad_body).await;
            assert_eq!(
                code, 400,
                "PUT {path} with body {bad_body:?} must return 400, got {code}: {body}"
            );
        }
    }
    assert_eq!(
        daemon
            .accounts
            .get_account("org_guard")
            .unwrap()
            .all_health_webhooks()
            .len(),
        1,
        "org webhook MUST survive rejected empty/malformed PUT requests"
    );
    assert_eq!(
        daemon
            .registry
            .get_tenant("app_guard-svc_11112222")
            .unwrap()
            .all_health_webhooks()
            .len(),
        1,
        "app webhook MUST survive rejected empty/malformed PUT requests"
    );
    assert_eq!(
        daemon
            .stacks
            .get_stack("stk_guard_1")
            .unwrap()
            .all_health_webhooks()
            .len(),
        1,
        "stack webhook MUST survive rejected empty/malformed PUT requests"
    );

    // Also verify MCP `solid_hosted_set_health_webhook` with omitted/empty `url` rejects instead of wiping!
    let (_st, err_mcp) = call_mcp(
        &daemon,
        &ctx,
        "solid_hosted_set_health_webhook",
        serde_json::json!({ "org": true }),
    )
    .await;
    assert_eq!(err_mcp["result"]["isError"], true);
    assert_eq!(
        daemon
            .accounts
            .get_account("org_guard")
            .unwrap()
            .all_health_webhooks()
            .len(),
        1
    );

    // 3. `POST /api/webhooks/tokens/revoke` over the REAL HTTP server MUST return 200 (NEVER 405!)
    //    and immediately revoke the ephemeral key!
    let (rev_code, rev_body) =
        send_raw_http(addr, "POST", "/api/webhooks/tokens/revoke", &raw_key, "").await;
    assert_eq!(
        rev_code, 200,
        "POST /api/webhooks/tokens/revoke over HTTP must return 200 (not 405), got {rev_code}: {rev_body}"
    );
    let rev_json: serde_json::Value = serde_json::from_str(&rev_body).unwrap();
    assert_eq!(rev_json["revoked"], true);

    // Calling revoke again or configuring a webhook with the revoked token MUST return 401!
    let (after_code, _) =
        send_raw_http(addr, "PUT", "/api/org/health-webhook", &raw_key, &valid_payload).await;
    assert_eq!(after_code, 401);

    srv_handle.abort();
}

/// Cross-crate regression test for `CLOUD-003`:
/// Exercises `solid-daemon::health_sidecar::deliver_health_webhook` envelope serialization
/// over real HTTP into `solid-bastion::build_egress_outbound_request` decoding & header filtering.
/// Ensures:
/// 1. `body_b64` is hex-encoded (matching `solid-bastion`'s `hex_decode`), NEVER Base64.
/// 2. All 6 allowlisted webhook headers (`x-solid-event`, `x-solid-timestamp`,
///    `x-solid-health-signature`, `x-solid-app-id`, `x-solid-stack-id`, `x-solid-org-id`)
///    survive bastion filtering with a verifiable HMAC-SHA256 signature over the decoded payload.
/// 3. Internal control/routing `x-solid-*` headers remain stripped on webhook AND tenant egress.
/// 4. Non-2xx bastion proxy responses fail cleanly before JSON parsing.
#[tokio::test]
async fn cloud_003_cross_crate_webhook_egress_hex_encoding_and_bastion_header_allowlist() {
    use http_body_util::{BodyExt as _, Full};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use solid_hosted_egress::{BastionEgressEnvelope, BastionEgressReply};

    let egress_secret = "test-egress-shared-secret-0123456789abcdef";

    #[derive(Debug, Clone)]
    struct DecodedOutbound {
        method: String,
        uri: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }
    let decoded_capture = Arc::new(Mutex::new(Vec::<DecodedOutbound>::new()));
    let force_status = Arc::new(std::sync::atomic::AtomicU16::new(200));

    // Spawn a real HTTP mock bastion egress proxy backed by `solid_bastion`'s ACTUAL
    // `verify_egress_auth` and `build_egress_outbound_request` functions!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bastion_addr = listener.local_addr().unwrap();
    let cap_srv = decoded_capture.clone();
    let st_srv = force_status.clone();
    let srv_handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cap = cap_srv.clone();
            let force = st_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let cap = cap.clone();
                    let force = force.clone();
                    async move {
                        let auth = req
                            .headers()
                            .get("x-solid-egress-auth")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !solid_bastion::verify_egress_auth(auth, egress_secret) {
                            return Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(401)
                                    .body(Full::new(Bytes::from_static(b"unauthorized")))
                                    .unwrap(),
                            );
                        }
                        let forced = force.load(std::sync::atomic::Ordering::Relaxed);
                        if forced != 200 {
                            return Ok(hyper::Response::builder()
                                .status(forced)
                                .body(Full::new(Bytes::from_static(b"egress blocked by policy")))
                                .unwrap());
                        }
                        let raw = req.into_body().collect().await.unwrap().to_bytes();
                        let mut env: BastionEgressEnvelope =
                            serde_json::from_slice(&raw).expect("valid BastionEgressEnvelope");
                        // Inject internal control/routing `x-solid-*` headers into the envelope
                        // to prove `solid-bastion` still strips them even on webhook deliveries!
                        env.headers.push((
                            "X-Solid-Egress-Auth".to_string(),
                            "leaked-internal-secret".to_string(),
                        ));
                        env.headers
                            .push(("X-Solid-Tenant".to_string(), "internal-tenant".to_string()));
                        env.headers
                            .push(("X-Solid-Client-IP".to_string(), "10.0.0.1".to_string()));
                        env.headers
                            .push(("X-Solid-SNI".to_string(), "internal.mesh".to_string()));
                        env.headers.push((
                            "X-Solid-Ws-Mesh-Auth".to_string(),
                            "leaked-vnet-secret".to_string(),
                        ));
                        env.headers
                            .push(("X-Solid-Evil".to_string(), "drop-me".to_string()));

                        let out_req = match solid_bastion::build_egress_outbound_request(env) {
                            Ok(r) => r,
                            Err((code, msg)) => {
                                return Ok(hyper::Response::builder()
                                    .status(code)
                                    .body(Full::new(Bytes::from(msg)))
                                    .unwrap());
                            }
                        };
                        let method = out_req.method().to_string();
                        let uri = out_req.uri().to_string();
                        let mut hdrs = HashMap::new();
                        for (k, v) in out_req.headers() {
                            hdrs.insert(
                                k.as_str().to_ascii_lowercase(),
                                v.to_str().unwrap().to_string(),
                            );
                        }
                        let body = out_req.into_body().collect().await.unwrap().to_bytes().to_vec();
                        cap.lock().await.push(DecodedOutbound {
                            method,
                            uri,
                            headers: hdrs,
                            body,
                        });
                        let reply = BastionEgressReply {
                            status: 202,
                            headers: vec![("content-type".into(), "application/json".into())],
                            body_b64: solid_hosted_egress::hex_encode(br#"{"ok":true}"#),
                        };
                        Ok(hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(serde_json::to_vec(&reply).unwrap())))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Configure daemon with `bastion_egress_url` pointing at our mock bastion proxy.
    let mut cfg = DaemonConfig {
        admin_token: "test-admin-secret-0123456789abcdef".into(),
        vnet_shared_secret: "test-vnet-secret-0123456789abcdef".into(),
        bastion_egress_url: Some(format!("http://{bastion_addr}/egress")),
        bastion_egress_secret: egress_secret.into(),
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

    let mut custom_hdrs = BTreeMap::new();
    custom_hdrs.insert(
        "Authorization".to_string(),
        HealthWebhookHeader {
            value: "Bearer receiver-api-key".to_string(),
            value_sealed: None,
        },
    );
    custom_hdrs.insert(
        "X-Custom-Routing".to_string(),
        HealthWebhookHeader {
            value: "ops-pager".to_string(),
            value_sealed: None,
        },
    );
    let wh = HealthWebhookConfig {
        webhook_id: "wh_c003".into(),
        name: Some("Prod Receiver".into()),
        url: "https://hooks.example.com/solid/webhook".into(),
        headers: custom_hdrs,
        secret: Some("webhook-hmac-secret-xyz".into()),
        secret_sealed: None,
    };

    // Exercise all three webhook scope headers: App, Stack, Org!
    for (event_name, scope_hdr, scope_val) in [
        ("deployment.activated", "X-Solid-App-Id", "app_c003_1"),
        ("stack.deployment.activated", "X-Solid-Stack-Id", "stk_c003_1"),
        ("org.funds.exhausted", "X-Solid-Org-Id", "org_c003_1"),
    ] {
        let payload = serde_json::json!({
            "event": event_name,
            "scope": scope_val,
            "healthy": true,
        });
        let status = health_sidecar::deliver_health_webhook(
            &daemon,
            &wh,
            event_name,
            (scope_hdr, scope_val),
            &payload,
        )
        .await
        .expect("deliver_health_webhook via bastion egress must succeed");
        assert_eq!(status, 202);
    }

    let captured = decoded_capture.lock().await.clone();
    assert_eq!(captured.len(), 3);
    for (idx, (event_name, scope_hdr, scope_val)) in [
        ("deployment.activated", "x-solid-app-id", "app_c003_1"),
        ("stack.deployment.activated", "x-solid-stack-id", "stk_c003_1"),
        ("org.funds.exhausted", "x-solid-org-id", "org_c003_1"),
    ]
    .iter()
    .enumerate()
    {
        let out = &captured[idx];
        assert_eq!(out.method, "POST");
        assert_eq!(out.uri, "https://hooks.example.com/solid/webhook");

        // Decoded JSON body matches exact payload!
        let parsed: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(parsed["event"], *event_name);
        assert_eq!(parsed["scope"], *scope_val);

        // Allowlisted webhook headers & custom headers MUST survive!
        assert_eq!(
            out.headers.get("x-solid-event").map(String::as_str),
            Some(*event_name)
        );
        assert_eq!(
            out.headers.get(*scope_hdr).map(String::as_str),
            Some(*scope_val)
        );
        assert_eq!(
            out.headers.get("authorization").map(String::as_str),
            Some("Bearer receiver-api-key")
        );
        assert_eq!(
            out.headers.get("x-custom-routing").map(String::as_str),
            Some("ops-pager")
        );

        // HMAC-SHA256 signature verifies against decoded body bytes + X-Solid-Timestamp!
        let ts = out
            .headers
            .get("x-solid-timestamp")
            .expect("X-Solid-Timestamp must be preserved");
        let sig = out
            .headers
            .get("x-solid-health-signature")
            .expect("X-Solid-Health-Signature must be preserved");
        let mut mac = HmacSha256::new_from_slice(b"webhook-hmac-secret-xyz").unwrap();
        mac.update(format!("{ts}.").as_bytes());
        mac.update(&out.body);
        let expected_sig = format!("t={ts},v1={}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(sig, &expected_sig);

        // Internal control/routing `x-solid-*` headers MUST STILL be stripped!
        for stripped in [
            "x-solid-egress-auth",
            "x-solid-tenant",
            "x-solid-client-ip",
            "x-solid-sni",
            "x-solid-ws-mesh-auth",
            "x-solid-evil",
        ] {
            assert!(
                !out.headers.contains_key(stripped),
                "internal header {stripped} MUST be stripped by solid-bastion"
            );
        }
    }

    // Non-webhook tenant egress MUST STILL strip ALL `x-solid-*` headers (including x-solid-event)!
    let tenant_req = solid_bastion::build_egress_outbound_request(BastionEgressEnvelope {
        tenant_id: "app_normal_tenant".into(),
        method: "POST".into(),
        uri: "https://api.example.com/v1".into(),
        headers: vec![
            ("X-Solid-Event".into(), "spoofed".into()),
            ("X-Solid-Health-Signature".into(), "spoofed".into()),
            ("X-Solid-Egress-Auth".into(), "secret".into()),
            ("X-App-Custom".into(), "ok".into()),
        ],
        body_b64: solid_hosted_egress::hex_encode(b"hello"),
    })
    .unwrap();
    assert!(tenant_req.headers().get("x-solid-event").is_none());
    assert!(tenant_req.headers().get("x-solid-health-signature").is_none());
    assert!(tenant_req.headers().get("x-solid-egress-auth").is_none());
    assert_eq!(tenant_req.headers().get("x-app-custom").unwrap(), "ok");

    // Non-2xx bastion proxy response MUST return an explicit HTTP status error (not a JSON parse error)!
    force_status.store(403, std::sync::atomic::Ordering::Relaxed);
    let err = health_sidecar::deliver_health_webhook(
        &daemon,
        &wh,
        "app.health.issue",
        ("X-Solid-App-Id", "app_c003_1"),
        &serde_json::json!({ "event": "app.health.issue" }),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("HTTP 403"),
        "expected HTTP 403 proxy error before JSON parsing, got: {err}"
    );

    srv_handle.abort();
}
