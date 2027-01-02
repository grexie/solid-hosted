//! End-to-end tests for `solid-hosted`:
//! 1. Zero free tier: unpaid tenant rejected with 402 Payment Required.
//! 2. `.csolid` hot path: deploy precompiles once (jit=1), subsequent executions reuse `.csolid` (jit stays 1, cache hits increase).
//! 3. Per-tenant bounded queue: burst overflow returns 429 without blocking sibling tenants.
//! 4. Zero-trust egress: private/RFC1918/IMDS/ECS metadata/VPC IPs strictly blocked; prepaid egress quota hard-stops at zero.
//! 5. AWS Fargate Spot graceful drain: flips `/readyz` to 503 and flushes buffered usage deltas to ledger sink.

use bytes::Bytes;
use solid_daemon::{DaemonConfig, InMemoryLedgerSink, SolidDaemon};
use solid_hosted_common::{SubscriptionTier, TenantRecord, TenantRegistry};
use solid_hosted_egress::is_forbidden_egress_ip;
use solid_hosted_s3::InMemoryArtifactRepo;
use solid_pkg::SolidArtifact;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

fn build_test_solid(wat: &str, name: &str) -> Bytes {
    let art = SolidArtifact::build_from_bytes(wat.as_bytes(), name, None, None).unwrap();
    Bytes::from(art.to_bytes().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_csolid_hot_path_zero_free_tier_and_spot_drain() {
    let registry = TenantRegistry::new();
    let artifacts = Arc::new(InMemoryArtifactRepo::new());
    let ledger = Arc::new(InMemoryLedgerSink::default());
    let buckets = SolidDaemon::default_sqlite_buckets().unwrap();

    let daemon = SolidDaemon::new(
        DaemonConfig::default(),
        registry.clone(),
        artifacts,
        buckets,
        None,
        ledger.clone(),
    )
    .unwrap();

    // 1. Unpaid tenant must return public HTTP 503 Service Unavailable (zero Wasm invocation, zero billing leakage!).
    registry.upsert_tenant(TenantRecord {
        tenant_id: "unpaid-1".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: false,
        prepaid_microcents: 0,
        domains: vec!["unpaid.solid.grexie.com".into()],
        active_release_sha256: None,
        debug_token: "tok-unpaid".into(),
        allow_egress_tunnel: false,
        period_egress_bytes: 0,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });
    assert!(!registry.is_registered_paid_domain("unpaid.solid.grexie.com"));
    let resp_503 = daemon
        .execute_tenant_http("unpaid.solid.grexie.com", "GET", "/")
        .await;
    assert_eq!(resp_503.status().as_u16(), 503);

    // 2. Paid tenant deploys `.solid` -> precompiled `.csolid` once, then zero JIT on requests!
    registry.upsert_tenant(TenantRecord {
        tenant_id: "paid-starter".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 100_000_000, // $1.00 prepaid overage credit
        domains: vec!["demo.solid.grexie.com".into()],
        active_release_sha256: None,
        debug_token: "tok-paid".into(),
        allow_egress_tunnel: true,
        period_egress_bytes: 0,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });
    assert!(registry.is_registered_paid_domain("demo.solid.grexie.com"));

    let solid_bytes = build_test_solid(r#"(module (func (export "run") (nop)))"#, "demo");
    let sha = daemon
        .deploy_release("paid-starter", solid_bytes)
        .await
        .unwrap();
    assert_eq!(sha.len(), 64);
    assert_eq!(daemon.jit_compilation_count(), 1);

    for _ in 0..3 {
        let r = daemon
            .execute_tenant_http("demo.solid.grexie.com", "GET", "/")
            .await;
        assert_eq!(r.status().as_u16(), 200);
    }
    // Still only 1 JIT compilation (at deploy); all 3 requests hit `.csolid` cache!
    assert_eq!(daemon.jit_compilation_count(), 1);
    assert!(daemon.csolid_cache_hit_count() >= 3);

    // 3. Fargate Spot SIGTERM graceful drain flushes usage ledger and rejects new requests with 503.
    let flushed_count = daemon.begin_spot_drain(Duration::from_secs(2)).await.unwrap();
    assert_eq!(flushed_count, 1);
    assert!(daemon.is_draining());
    let flushed = ledger.flushed.lock().unwrap();
    assert_eq!(flushed[0].tenant_id, "paid-starter");
    assert_eq!(flushed[0].requests, 3);

    let resp_503 = daemon
        .execute_tenant_http("demo.solid.grexie.com", "GET", "/")
        .await;
    assert_eq!(resp_503.status().as_u16(), 503);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hosted_bounded_queue_429_and_sibling_isolation() {
    let registry = TenantRegistry::new();
    let artifacts = Arc::new(InMemoryArtifactRepo::new());
    let ledger = Arc::new(InMemoryLedgerSink::default());
    let buckets = SolidDaemon::default_sqlite_buckets().unwrap();

    let daemon = SolidDaemon::new(
        DaemonConfig::default(),
        registry.clone(),
        artifacts,
        buckets,
        None,
        ledger,
    )
    .unwrap();

    // Noisy tenant A runs a slow loop (hits fuel limit), saturating its bounded queue.
    // Give tenant A prepaid credits so monthly fuel limits don't trigger 503 mid-burst before 429.
    registry.upsert_tenant(TenantRecord {
        tenant_id: "noisy-a".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 100_000_000,
        domains: vec!["a.solid.grexie.com".into()],
        active_release_sha256: None,
        debug_token: "tok-a".into(),
        allow_egress_tunnel: false,
        period_egress_bytes: 0,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });
    registry.upsert_tenant(TenantRecord {
        tenant_id: "sibling-b".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        domains: vec!["b.solid.grexie.com".into()],
        active_release_sha256: None,
        debug_token: "tok-b".into(),
        allow_egress_tunnel: false,
        period_egress_bytes: 0,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });

    let slow_loop = build_test_solid(
        r#"(module (func (export "run") (loop $l (br $l))))"#,
        "slow",
    );
    let fast_ok = build_test_solid(r#"(module (func (export "run") (nop)))"#, "fast");
    daemon.deploy_release("noisy-a", slow_loop).await.unwrap();
    daemon.deploy_release("sibling-b", fast_ok).await.unwrap();

    // Fire 256 concurrent requests at tenant A (Starter queue depth = 48) via a barrier so they burst together.
    let barrier = Arc::new(tokio::sync::Barrier::new(256));
    let mut handles = Vec::new();
    for _ in 0..256 {
        let d = daemon.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            d.execute_tenant_http("a.solid.grexie.com", "GET", "/")
                .await
                .status()
                .as_u16()
        }));
    }

    // Sibling B must immediately succeed with 200 OK while A is flooded!
    let b_resp = daemon
        .execute_tenant_http("b.solid.grexie.com", "GET", "/")
        .await;
    assert_eq!(b_resp.status().as_u16(), 200);

    let mut got_429 = 0usize;
    let mut statuses = std::collections::BTreeMap::<u16, usize>::new();
    for h in handles {
        let code = h.await.unwrap();
        *statuses.entry(code).or_default() += 1;
        if code == 429 {
            got_429 += 1;
        }
    }
    assert!(
        got_429 > 0,
        "expected burst traffic exceeding tenant A bounded queue to receive 429; statuses={statuses:?}"
    );
}

#[test]
fn hosted_zero_trust_egress_ip_blocking_and_prepaid_hard_stop() {
    // Must block all VPC, Docker, loopback, link-local, AWS IMDS, ECS metadata, CGNAT, and IPv6 ULA IPs.
    for forbidden in [
        "127.0.0.1",
        "10.0.1.5",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.10",
        "169.254.169.254", // AWS IMDS
        "169.254.170.2",   // ECS Task Metadata
        "100.64.0.1",      // CGNAT
        "::1",
        "fc00::1",
        "fe80::1",
    ] {
        let ip: IpAddr = forbidden.parse().unwrap();
        assert!(
            is_forbidden_egress_ip(ip),
            "expected {forbidden} to be blocked"
        );
    }

    // Public global IP is allowed through bastion egress proxy.
    assert!(!is_forbidden_egress_ip("1.1.1.1".parse().unwrap()));

    // Prepaid egress hard-stop test: tenant with 0 prepaid credit cannot exceed included allowance.
    let reg = TenantRegistry::new();
    let starter_cap = SubscriptionTier::Starter.quotas().included_egress_bytes;
    reg.upsert_tenant(TenantRecord {
        tenant_id: "t1".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        domains: vec!["t1.solid.grexie.com".into()],
        active_release_sha256: None,
        debug_token: "d".into(),
        allow_egress_tunnel: true,
        period_egress_bytes: starter_cap,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });
    assert!(reg.authorize_and_charge_egress("t1", 4096).is_err());
}

#[tokio::test]
async fn hosted_mcp_org_rbac_public_secret_env_and_storage_mount() {
    use solid_daemon::mcp::handle_mcp_jsonrpc;
    use solid_hosted_common::{AccountRecord, AuthContext, BillingMode, OrgRole, OrgUser};
    use std::collections::BTreeMap;

    let daemon = SolidDaemon::new(
        DaemonConfig::default(),
        TenantRegistry::new(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();

    let org = AccountRecord {
        account_id: "org_demo".into(),
        handle: "Acme Org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 2,
        prepaid_microcents: 0,
        owned_tenants: vec![],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    let owner = OrgUser {
        user_id: "usr_owner".into(),
        org_id: "org_demo".into(),
        username: "tim".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    let viewer = OrgUser {
        user_id: "usr_viewer".into(),
        org_id: "org_demo".into(),
        username: "guest".into(),
        role: OrgRole::Viewer,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    daemon.accounts.upsert_account(org.clone());
    daemon.accounts.upsert_user(owner.clone());
    daemon.accounts.upsert_user(viewer.clone());

    let owner_ctx = AuthContext::from_session(org.clone(), owner);
    let viewer_ctx = AuthContext::from_session(org, viewer);

    // 1. Owner sets a public org env var + a write-only secret org env var via MCP
    let set_pub = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "solid_hosted_set_org_env", "arguments": { "key": "PUBLIC_API", "value": "https://api.example.com", "secret": false } }
    });
    let (_, r1) = handle_mcp_jsonrpc(&daemon, &owner_ctx, set_pub.to_string().as_bytes()).await;
    assert_eq!(r1["result"]["isError"], false);

    let set_sec = serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "solid_hosted_set_org_env", "arguments": { "key": "DB_MASTER_KEY", "value": "top-secret-xyz", "secret": true } }
    });
    let (_, r2) = handle_mcp_jsonrpc(&daemon, &owner_ctx, set_sec.to_string().as_bytes()).await;
    let views = r2["result"]["structuredContent"]["org_env_vars"].as_array().unwrap();
    let pub_v = views.iter().find(|v| v["key"] == "PUBLIC_API").unwrap();
    let sec_v = views.iter().find(|v| v["key"] == "DB_MASTER_KEY").unwrap();
    assert_eq!(pub_v["value"], "https://api.example.com");
    assert_eq!(pub_v["secret"], false);
    // Secret value MUST NEVER be readable once set!
    assert!(sec_v["value"].is_null());
    assert_eq!(sec_v["secret"], true);

    // 2. Viewer cannot create apps or set org env vars (RBAC enforced)
    let bad_create = serde_json::json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": { "name": "solid_hosted_create_app", "arguments": { "name": "viewer-nope" } }
    });
    let (_, r3) = handle_mcp_jsonrpc(&daemon, &viewer_ctx, bad_create.to_string().as_bytes()).await;
    assert_eq!(r3["result"]["isError"], true);

    // 3. Owner creates app and mounts BYO S3 bucket via solid-storage MCP tool
    let create_req = serde_json::json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": { "name": "solid_hosted_create_app", "arguments": { "name": "my-store" } }
    });
    let (_, r4) = handle_mcp_jsonrpc(&daemon, &owner_ctx, create_req.to_string().as_bytes()).await;
    let app_id = r4["result"]["structuredContent"]["app_id"].as_str().unwrap().to_string();

    let mount_req = serde_json::json!({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {
            "name": "solid_hosted_mount_storage",
            "arguments": {
                "app_id": app_id,
                "mount_path": "/data",
                "bucket": "my-r2-bucket",
                "region": "auto",
                "access_key_id": "AKIA_TEST_KEY_1234",
                "secret_access_key": "never-echoed-secret"
            }
        }
    });
    let (_, r5) = handle_mcp_jsonrpc(&daemon, &owner_ctx, mount_req.to_string().as_bytes()).await;
    assert_eq!(r5["result"]["isError"], false);
    assert_eq!(r5["result"]["structuredContent"]["mounted"]["mount_path"], "/data");
    assert_eq!(r5["result"]["structuredContent"]["mounted"]["readonly"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_forwards_accept_header_for_content_negotiation() {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Ok(artifact_path) = std::env::var("SOLID_TEST_STANDARDS_ARTIFACT") else {
        // Optional external component fixture; pure unit tests in solid-daemon::tests always run.
        eprintln!("skipping e2e negotiation test: SOLID_TEST_STANDARDS_ARTIFACT not set");
        return;
    };
    let solid_bytes = Bytes::from(std::fs::read(&artifact_path).expect("read .solid artifact"));
    let expected_md = std::env::var("SOLID_TEST_EXPECTED_MD")
        .ok()
        .map(|p| std::fs::read(p).expect("read expected markdown"));

    let registry = TenantRegistry::new();
    let daemon = SolidDaemon::new(
        DaemonConfig::default(),
        registry.clone(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();
    registry.upsert_tenant(TenantRecord {
        tenant_id: "standards-test".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        domains: vec!["fortitude.grexie.com".into()],
        active_release_sha256: None,
        debug_token: "tok-std".into(),
        allow_egress_tunnel: false,
        period_egress_bytes: 0,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });
    daemon
        .deploy_release("standards-test", solid_bytes)
        .await
        .unwrap();

    // Serve real hyper handle_http over loopback TCP so full header extraction runs.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let d_srv = daemon.clone();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let d = d_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let d = d.clone();
                    async move { Ok::<_, std::convert::Infallible>(d.handle_http(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    async fn raw_get(
        addr: std::net::SocketAddr,
        pq: &str,
        extra_headers: &[(&str, &str)],
    ) -> (u16, std::collections::HashMap<String, String>, Vec<u8>) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "GET {pq} HTTP/1.1\r\nHost: fortitude.grexie.com\r\nConnection: close\r\n"
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&buf[..split]);
        let mut lines = head.lines();
        let status = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let mut headers = std::collections::HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let body = &buf[split + 4..];
        let decoded = if headers
            .get("content-encoding")
            .map(|v| v.eq_ignore_ascii_case("gzip"))
            .unwrap_or(false)
        {
            use std::io::Write;
            let mut child = std::process::Command::new("gzip")
                .arg("-dc")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("spawn gzip");
            child.stdin.as_mut().unwrap().write_all(body).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "gzip decode failed");
            out.stdout
        } else {
            body.to_vec()
        };
        (status, headers, decoded)
    }

    let browser_accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

    // 1. Missing Accept -> Markdown + Vary: Accept, Accept-Encoding + private, no-store
    let (st, hdrs, md_missing) = raw_get(addr, "/specs/FIP-101.md", &[]).await;
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("text/markdown; charset=utf-8")
    );
    assert_eq!(
        hdrs.get("vary").map(String::as_str),
        Some("Accept, Accept-Encoding")
    );
    assert_eq!(
        hdrs.get("cache-control").map(String::as_str),
        Some("private, no-store")
    );
    if let Some(exp) = &expected_md {
        assert_eq!(&md_missing, exp);
    }

    // 2. Explicit Accept: text/html -> full article HTML with /reader.js (and Accept-Encoding preserved)
    let (st, hdrs, html1) = raw_get(
        addr,
        "/specs/FIP-101.md",
        &[("Accept", browser_accept), ("Accept-Encoding", "gzip")],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(hdrs.get("content-encoding").map(String::as_str), Some("gzip"));
    assert_eq!(
        hdrs.get("vary").map(String::as_str),
        Some("Accept, Accept-Encoding")
    );
    assert_eq!(
        hdrs.get("cache-control").map(String::as_str),
        Some("private, no-store")
    );
    let html1_str = String::from_utf8(html1).unwrap();
    assert!(html1_str.contains("/reader.js"));

    // 3. Consecutive different Accept values on the exact same URL: text/markdown then text/html
    let (st, hdrs, md_explicit) = raw_get(
        addr,
        "/specs/FIP-101.md",
        &[("Accept", "text/markdown"), ("Accept-Encoding", "gzip")],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("text/markdown; charset=utf-8")
    );
    assert_eq!(md_explicit, md_missing);

    let (st, hdrs, html2) =
        raw_get(addr, "/specs/FIP-101.md", &[("Accept", "text/html")]).await;
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("text/html; charset=utf-8")
    );
    assert!(String::from_utf8(html2).unwrap().contains("/reader.js"));

    // 4. Accept: */* preserves raw Markdown
    let (st, hdrs, md_star) =
        raw_get(addr, "/specs/FIP-101.md", &[("Accept", "*/*")]).await;
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("text/markdown; charset=utf-8")
    );
    assert_eq!(md_star, md_missing);

    // 5. ?raw=1 returns raw Markdown even for browser Accept: text/html
    let (st, hdrs, md_raw) = raw_get(
        addr,
        "/specs/FIP-101.md?raw=1",
        &[("Accept", browser_accept)],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("text/markdown; charset=utf-8")
    );
    assert_eq!(md_raw, md_missing);

    // 6. FRC-20.md with mixed-case Accept, custom/duplicate headers, dynamic Connection,
    //    platform auth/cookie + app auth/cookie still negotiates cleanly without cross-request leakage.
    let (st, hdrs, frc_html) = raw_get(
        addr,
        "/specs/FRC-20.md",
        &[
            ("aCcEpT", browser_accept),
            ("X-Custom-App", "one"),
            ("x-custom-app", "two"),
            ("Connection", "close, X-Hop-Only"),
            ("X-Hop-Only", "drop-me"),
            ("Authorization", "Bearer sh_live_secret_token"),
            ("Authorization", "Bearer app_jwt_ok"),
            ("Cookie", "solid_session=ss_secret; app_pref=light"),
            ("X-Solid-Spoof", "drop-me"),
        ],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("text/html; charset=utf-8")
    );
    assert!(String::from_utf8(frc_html).unwrap().contains("/reader.js"));

    // Oversized header set is rejected with 431 on an HTTP-exporting tenant before invoking the guest.
    use hyper::header::{HeaderName, HeaderValue};
    let mut huge = hyper::HeaderMap::new();
    let v = HeaderValue::from_str(&"h".repeat(4000)).unwrap();
    for i in 0..10 {
        huge.insert(
            HeaderName::from_bytes(format!("x-huge-{i}").as_bytes()).unwrap(),
            v.clone(),
        );
    }
    let resp_431 = daemon
        .execute_tenant_http_with_headers(
            "fortitude.grexie.com",
            "GET",
            "/specs/FIP-101.md",
            "127.0.0.1".parse().unwrap(),
            &huge,
            &[],
        )
        .await;
    assert_eq!(resp_431.status().as_u16(), 431);

    // Follow-up request with no Accept must NOT inherit prior Accept: text/html.
    let (st, hdrs, _frc_md) = raw_get(addr, "/specs/FRC-20.md", &[]).await;
    assert_eq!(st, 200);
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some("text/markdown; charset=utf-8")
    );

    server.abort();
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_header_limits_and_tenant_isolation() {
    use hyper::header::{HeaderName, HeaderValue};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let registry = TenantRegistry::new();
    let daemon = SolidDaemon::new(
        DaemonConfig {
            admin_token: "adm-synthetic-test-secret".into(),
            ..DaemonConfig::default()
        },
        registry.clone(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();

    registry.upsert_tenant(TenantRecord {
        tenant_id: "tenant-a".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        domains: vec!["ta.solid.grexie.com".into()],
        active_release_sha256: None,
        debug_token: "dbg_tenant_a_secret".into(),
        allow_egress_tunnel: false,
        period_egress_bytes: 0,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });
    registry.upsert_tenant(TenantRecord {
        tenant_id: "tenant-b".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        domains: vec!["tb.solid.grexie.com".into()],
        active_release_sha256: None,
        debug_token: "dbg_tenant_b_secret".into(),
        allow_egress_tunnel: false,
        period_egress_bytes: 0,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });

    let missing = daemon
        .execute_tenant_http_with_headers(
            "missing.solid.grexie.com",
            "GET",
            "/",
            "127.0.0.1".parse().unwrap(),
            &hyper::HeaderMap::new(),
            &[],
        )
        .await;
    assert_eq!(missing.status().as_u16(), 404);

    // Distinct tenant requests with synthetic platform secrets never cross-contaminate.
    let mut ha = hyper::HeaderMap::new();
    ha.insert(
        HeaderName::from_static("x-tenant-a-only"),
        HeaderValue::from_static("val-a"),
    );
    ha.insert(
        HeaderName::from_static("authorization"),
        HeaderValue::from_static("Bearer dbg_tenant_a_secret"),
    );
    let solid_a = build_test_solid(r#"(module (func (export "run") (nop)))"#, "ta");
    let solid_b = build_test_solid(r#"(module (func (export "run") (nop)))"#, "tb");
    daemon.deploy_release("tenant-a", solid_a).await.unwrap();
    daemon.deploy_release("tenant-b", solid_b).await.unwrap();

    let ra = daemon
        .execute_tenant_http_with_headers(
            "ta.solid.grexie.com",
            "GET",
            "/",
            "127.0.0.1".parse().unwrap(),
            &ha,
            &[],
        )
        .await;
    assert_eq!(ra.status().as_u16(), 200);

    let rb = daemon
        .execute_tenant_http_with_headers(
            "tb.solid.grexie.com",
            "GET",
            "/",
            "127.0.0.1".parse().unwrap(),
            &hyper::HeaderMap::new(),
            &[],
        )
        .await;
    assert_eq!(rb.status().as_u16(), 200);

    // Tenant A's debug token MUST NOT authorize Tenant B's debug endpoint via handle_http.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let d_srv = daemon.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let svc = service_fn(move |req| {
            let d = d_srv.clone();
            async move { Ok::<_, std::convert::Infallible>(d.handle_http(req).await) }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), svc)
            .await;
    });
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(
        b"GET /v1/tenants/tenant-b/debug/metrics HTTP/1.1\r\nHost: solid.grexie.com\r\nAuthorization: Bearer dbg_tenant_a_secret\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 401"),
        "expected 401 for cross-tenant debug token"
    );
    server.abort();
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_scopes_billing_webhook_and_ws_upgrade_headers() {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let registry = TenantRegistry::new();
    let daemon = SolidDaemon::new(
        DaemonConfig {
            admin_token: "adm-webhook-test".into(),
            ..DaemonConfig::default()
        },
        registry.clone(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();
    registry.upsert_tenant(TenantRecord {
        tenant_id: "ws-tenant".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        domains: vec!["ws.example.com".into()],
        active_release_sha256: None,
        debug_token: "dbg_ws_secret".into(),
        allow_egress_tunnel: false,
        period_egress_bytes: 0,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });
    let solid_ws = build_test_solid(r#"(module (func (export "run") (nop)))"#, "ws");
    daemon.deploy_release("ws-tenant", solid_ws).await.unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let d_srv = daemon.clone();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let d = d_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let d = d.clone();
                    async move { Ok::<_, std::convert::Infallible>(d.handle_http(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    async fn send_raw(addr: std::net::SocketAddr, req: &[u8]) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut tmp))
                .await
                .expect("timed out reading HTTP response")
                .unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..split]);
                let cl = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if buf.len() >= split + 4 + cl {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    // 1. POST /api/billing/webhook on platform host hits Solid's billing handler (400 bad signature).
    let plat_resp = send_raw(
        addr,
        b"POST /api/billing/webhook HTTP/1.1\r\nHost: solid.grexie.com\r\nStripe-Signature: t=1,v1=bad\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(
        plat_resp.starts_with("HTTP/1.1 400"),
        "expected platform billing webhook 400, got: {plat_resp}"
    );

    // 2. POST /api/billing/webhook on an unregistered tenant origin must NOT hit Solid's billing handler.
    let unreg_resp = send_raw(
        addr,
        b"POST /api/billing/webhook HTTP/1.1\r\nHost: tenant-hook.example.com\r\nStripe-Signature: t=1,v1=tenant\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(
        unreg_resp.starts_with("HTTP/1.1 404"),
        "expected tenant origin to bypass Solid billing webhook, got: {unreg_resp}"
    );

    // 3. POST /api/billing/webhook on a registered tenant origin routes directly to the tenant (200).
    let ten_resp = send_raw(
        addr,
        b"POST /api/billing/webhook HTTP/1.1\r\nHost: ws.example.com\r\nStripe-Signature: t=1,v1=tenant\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(
        ten_resp.starts_with("HTTP/1.1 200"),
        "expected registered tenant webhook 200, got: {ten_resp}"
    );

    // 4. WebSocket upgrade with oversized application headers fails closed with 431 before upgrading.
    let mut big_ws = String::from(
        "GET /ws HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n",
    );
    let val = "z".repeat(4000);
    for i in 0..10 {
        big_ws.push_str(&format!("X-Big-{i}: {val}\r\n"));
    }
    big_ws.push_str("\r\n");
    let ws_431 = send_raw(addr, big_ws.as_bytes()).await;
    assert!(
        ws_431.starts_with("HTTP/1.1 431"),
        "expected 431 on oversized WS upgrade headers, got: {ws_431}"
    );

    server.abort();
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_honeypot_wc_relay_cors_only_and_no_credentials() {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Ok(artifact_path) = std::env::var("SOLID_TEST_HONEYPOT_ARTIFACT") else {
        eprintln!("skipping Honeypot CORS e2e test: SOLID_TEST_HONEYPOT_ARTIFACT not set");
        return;
    };
    let solid_bytes = Bytes::from(std::fs::read(&artifact_path).expect("read honeypot .solid"));

    let registry = TenantRegistry::new();
    let daemon = SolidDaemon::new(
        DaemonConfig::default(),
        registry.clone(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();
    registry.upsert_tenant(TenantRecord {
        tenant_id: "honeypot-test".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        domains: vec!["honeypot.grexie.com".into()],
        active_release_sha256: None,
        debug_token: "dbg_hp_test".into(),
        allow_egress_tunnel: false,
        period_egress_bytes: 0,
        owner_account_id: None,
        storage_mounts: vec![],
        env_vars: Default::default(),
        ..TenantRecord::default()
    });
    daemon
        .deploy_release("honeypot-test", solid_bytes)
        .await
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let d_srv = daemon.clone();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let d = d_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let d = d.clone();
                    async move { Ok::<_, std::convert::Infallible>(d.handle_http(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    async fn req_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        origin: &str,
        body: &str,
    ) -> (u16, std::collections::HashMap<String, String>) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: honeypot.grexie.com\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&buf[..split]);
        let mut lines = head.lines();
        let status = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let mut headers = std::collections::HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        (status, headers)
    }

    for origin in ["https://vesting.fortitude.grexie.com", "https://other-dapp.example"] {
        for path in ["/api/wc/publish", "/api/wc/poll", "/api/wc/ack"] {
            let (st, hdrs) = req_http(addr, "OPTIONS", path, origin, "").await;
            assert_eq!(st, 204, "{origin} OPTIONS {path}");
            assert_eq!(hdrs.get("access-control-allow-origin").map(String::as_str), Some("*"));
            assert_eq!(hdrs.get("access-control-allow-methods").map(String::as_str), Some("POST, OPTIONS"));
            assert_eq!(hdrs.get("access-control-allow-headers").map(String::as_str), Some("Content-Type"));
            assert_eq!(hdrs.get("access-control-max-age").map(String::as_str), Some("86400"));
            assert_eq!(hdrs.get("cache-control").map(String::as_str), Some("no-store"));
            assert!(!hdrs.contains_key("access-control-allow-credentials"));
        }

        // Valid publish -> poll -> ack round-trip (synthetic encrypted payload only)
        let (st, hdrs) = req_http(
            addr,
            "POST",
            "/api/wc/publish",
            origin,
            r#"{"topic":"syn_topic_1","id":"msg_1","sender":"s1","ciphertext":"ct_opaque","ts":100}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(hdrs.get("access-control-allow-origin").map(String::as_str), Some("*"));
        assert!(!hdrs.contains_key("access-control-allow-credentials"));

        let (st, hdrs) = req_http(addr, "POST", "/api/wc/poll", origin, r#"{"topic":"syn_topic_1"}"#).await;
        assert_eq!(st, 200);
        assert_eq!(hdrs.get("access-control-allow-origin").map(String::as_str), Some("*"));
        assert!(!hdrs.contains_key("access-control-allow-credentials"));

        let (st, hdrs) = req_http(addr, "POST", "/api/wc/ack", origin, r#"{"topic":"syn_topic_1","sks":[]}"#).await;
        assert_eq!(st, 200);
        assert_eq!(hdrs.get("access-control-allow-origin").map(String::as_str), Some("*"));
        assert!(!hdrs.contains_key("access-control-allow-credentials"));

        // Invalid WC request still includes credential-free CORS
        let (st, hdrs) = req_http(addr, "POST", "/api/wc/publish", origin, r#"{"topic":"bad!"}"#).await;
        assert_eq!(st, 400);
        assert_eq!(hdrs.get("access-control-allow-origin").map(String::as_str), Some("*"));
        assert!(!hdrs.contains_key("access-control-allow-credentials"));

        // Unrelated wallet/signing/RPC/health routes MUST NOT emit Access-Control-Allow-Origin
        for (method, path) in [
            ("OPTIONS", "/api/vault/get"),
            ("POST", "/api/vault/get"),
            ("OPTIONS", "/api/rpc"),
            ("OPTIONS", "/api/fortitude"),
            ("GET", "/healthz"),
        ] {
            let (_, hdrs) = req_http(addr, method, path, origin, "{}").await;
            assert!(
                !hdrs.contains_key("access-control-allow-origin"),
                "unexpected ACAO on {method} {path} for {origin}: {hdrs:?}"
            );
            assert!(!hdrs.contains_key("access-control-allow-credentials"));
        }
    }

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosted_stack_atomic_deploy_rollback_grexie_dev_s3_volumes_and_vnet() {
    use base64::Engine as _;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use solid_daemon::{api, mcp};
    use solid_hosted_common::{AccountRecord, AuthContext, BillingMode, OrgRole, OrgUser};
    use solid_hosted_s3::ArtifactRepository;
    use solid_vnet::{StackVnetRouter, VnetRouteRequest};
    use std::collections::BTreeMap;

    let repo = Arc::new(InMemoryArtifactRepo::new());
    let daemon = SolidDaemon::new(
        DaemonConfig {
            admin_token: "adm-stack-test".into(),
            vnet_shared_secret: "vnet-secret-test".into(),
            ..DaemonConfig::default()
        },
        TenantRegistry::new(),
        repo.clone(),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();

    let org = AccountRecord {
        account_id: "org_stack".into(),
        handle: "StackOrg".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 10,
        prepaid_microcents: 500_000_000,
        owned_tenants: vec![],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    let dev = OrgUser {
        user_id: "usr_tim".into(),
        org_id: "org_stack".into(),
        username: "tim".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    daemon.accounts.upsert_account(org.clone());
    daemon.accounts.upsert_user(dev.clone());
    let ctx = AuthContext::from_session(org, dev);

    let solid_web = build_test_solid(r#"(module (func (export "run") (nop)))"#, "web");
    let solid_api_a = build_test_solid(r#"(module (func (export "run") (nop) (nop)))"#, "api_a");
    let solid_api_b = build_test_solid(r#"(module (func (export "run") (nop) (nop) (nop)))"#, "api_b");

    let stack_yaml = r#"
name: prod-mesh
networks:
  net_low: {}
  net_high: {}
  default: {}
volumes:
  shared: {}
services:
  web:
    solid: ./web.solid
    bind: "0.0.0.0:80"
    networks:
      - default
      - net_low
      - net_high
    volumes:
      - shared:/var/shared
    environment:
      MODE: "prod"
  api_old:
    solid: ./api_a.solid
    hostname: api
    networks:
      - net_low
  api_new:
    solid: ./api_b.solid
    hostname: api
    networks:
      - net_high
    volumes:
      - shared:/var/shared:ro
"#;

    // 1. Two-phase atomic deploy via MCP (`create_upload_urls: true`) + binary upload + commit!
    let prep_call = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "solid_hosted_deploy_stack",
            "arguments": {
                "stack_yaml": stack_yaml,
                "create_upload_urls": true
            }
        }
    });
    let (st, prep_res) =
        mcp::handle_mcp_jsonrpc(&daemon, &ctx, &serde_json::to_vec(&prep_call).unwrap()).await;
    assert_eq!(st, 200);
    assert_eq!(prep_res["result"]["isError"], false);
    let tx_id = prep_res["result"]["structuredContent"]["tx_id"]
        .as_str()
        .unwrap()
        .to_string();
    let upload_urls = prep_res["result"]["structuredContent"]["upload_urls"]
        .as_object()
        .unwrap();

    for (svc, bytes) in [
        ("web", solid_web.clone()),
        ("api_old", solid_api_a.clone()),
        ("api_new", solid_api_b.clone()),
    ] {
        let full_url = upload_urls[svc].as_str().unwrap();
        let path = full_url.strip_prefix("https://solid.grexie.com").unwrap();
        let resp = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            path,
            &hyper::HeaderMap::new(),
            bytes,
        )
        .await
        .expect("upload route handled");
        assert_eq!(resp.status().as_u16(), 200, "upload for {svc} failed");
    }

    // Commit atomically via MCP!
    let commit_call = serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "solid_hosted_commit_stack_deploy",
            "arguments": { "tx_id": tx_id }
        }
    });
    let (_, commit_res) =
        mcp::handle_mcp_jsonrpc(&daemon, &ctx, &serde_json::to_vec(&commit_call).unwrap()).await;
    assert_eq!(commit_res["result"]["isError"], false, "commit failed: {commit_res}");
    let sc = &commit_res["result"]["structuredContent"];
    let stack_id = sc["stack_id"].as_str().unwrap().to_string();
    assert_eq!(sc["version"], 1);

    // 2. Verify random 3-word grexie.dev public hostname ONLY on `default`-network service (`web`).
    let web_pub = sc["services"]["web"]["public_hostname"]
        .as_str()
        .expect("web must get a public grexie.dev hostname")
        .to_string();
    assert!(web_pub.ends_with(".grexie.dev"), "got {web_pub}");
    assert_eq!(
        web_pub.strip_suffix(".grexie.dev").unwrap().split('-').count(),
        3
    );
    assert_eq!(sc["services"]["web"]["public_port"], 80);
    assert_eq!(sc["services"]["web"]["tls_routed"], true);
    assert!(sc["services"]["api_old"]["public_hostname"].is_null());
    assert!(sc["services"]["api_new"]["public_hostname"].is_null());

    // Non-80 public bind and loopback bind MUST be rejected on solid-hosted!
    for bad_bind_yaml in [
        "name: bad1\nservices:\n  web:\n    solid: ./web.solid\n    bind: \"0.0.0.0:8080\"\n",
        "name: bad2\nservices:\n  web:\n    solid: ./web.solid\n    ports: [\"3000\"]\n",
        "name: bad3\nservices:\n  web:\n    solid: ./web.solid\n    bind: \"127.0.0.1:8080\"\n",
    ] {
        let bad_call = serde_json::json!({
            "jsonrpc": "2.0", "id": 99, "method": "tools/call",
            "params": {
                "name": "solid_hosted_deploy_stack",
                "arguments": { "stack_yaml": bad_bind_yaml, "create_upload_urls": true }
            }
        });
        let (_, bad_res) =
            mcp::handle_mcp_jsonrpc(&daemon, &ctx, &serde_json::to_vec(&bad_call).unwrap()).await;
        assert_eq!(bad_res["result"]["isError"], true, "expected bind rejection for {bad_bind_yaml}");
    }

    // 3. Verify S3 stack volume prefix `solid-hosted-stack-volumes/<username>/<stack-id>/<vol>` + `:ro`!
    let expected_vol_prefix = format!("solid-hosted-stack-volumes/tim/{stack_id}/shared");
    assert_eq!(
        sc["services"]["web"]["volumes"][0]["s3_prefix"].as_str(),
        Some(expected_vol_prefix.as_str())
    );
    assert_eq!(sc["services"]["web"]["volumes"][0]["readonly"], false);
    assert_eq!(
        sc["services"]["api_new"]["volumes"][0]["s3_prefix"].as_str(),
        Some(expected_vol_prefix.as_str())
    );
    assert_eq!(sc["services"]["api_new"]["volumes"][0]["readonly"], true);
    assert!(daemon.stack_volumes.has_volume(&expected_vol_prefix));

    // 4. Verify central `solid-vnet` HTTP router dispatches to `solid-daemon` `/v1/internal/stack-exec/<tid>`
    //    honoring network isolation and precedence (first = least precedence)!
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_addr = listener.local_addr().unwrap();
    let d_srv = daemon.clone();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let d = d_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let d = d.clone();
                    async move { Ok::<_, std::convert::Infallible>(d.handle_http(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let router = StackVnetRouter::new(
        daemon.stacks.clone(),
        format!("http://{daemon_addr}"),
        "vnet-secret-test",
        None,
    );

    // `web` -> `api` resolves to `api_new` (`net_high` overrides `net_low`!) and executes via daemon!
    let routed = router
        .route_request(VnetRouteRequest {
            stack_id: stack_id.clone(),
            source_service: "web".into(),
            target_host: "api".into(),
            method: "GET".into(),
            path_and_query: "/".into(),
            headers: vec![],
            body_hex: String::new(),
            hops: 0,
        })
        .await
        .unwrap();
    assert_eq!(routed.status, 200);
    assert_eq!(routed.resolved_service, "api_new");

    // `web` -> `api.net_low` explicitly targets `api_old`!
    let routed_low = router
        .route_request(VnetRouteRequest {
            stack_id: stack_id.clone(),
            source_service: "web".into(),
            target_host: "api.net_low".into(),
            method: "GET".into(),
            path_and_query: "/".into(),
            headers: vec![],
            body_hex: String::new(),
            hops: 0,
        })
        .await
        .unwrap();
    assert_eq!(routed_low.status, 200);
    assert_eq!(routed_low.resolved_service, "api_old");

    // `api_new` (only on `net_high`) CANNOT reach `api.net_low` (network isolation)!
    assert!(router
        .route_request(VnetRouteRequest {
            stack_id: stack_id.clone(),
            source_service: "api_new".into(),
            target_host: "api.net_low".into(),
            method: "GET".into(),
            path_and_query: "/".into(),
            headers: vec![],
            body_hex: String::new(),
            hops: 0,
        })
        .await
        .is_err());

    // Plain HTTP (port 80 / `X-Forwarded-Proto: http`) on a public grexie.dev stack host
    // routes to the TLS bind via 308 Permanent Redirect!
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(daemon_addr).await.unwrap();
        let req = format!(
            "GET /hello?x=1 HTTP/1.1\r\nHost: {web_pub}\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf);
        assert!(raw.starts_with("HTTP/1.1 308"), "expected 308 TLS redirect, got: {raw}");
        assert!(
            raw.to_ascii_lowercase()
                .contains(&format!("location: https://{web_pub}/hello?x=1")),
            "expected HTTPS location header, got: {raw}"
        );
    }

    // 5. Atomic rollback test: one-shot stack update where `web` is valid new solid, `api_new` is corrupt!
    let web_v1_sha = sc["services"]["web"]["release_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let web_tid = sc["services"]["web"]["app_id"]
        .as_str()
        .unwrap()
        .to_string();
    let solid_web_v2 = build_test_solid(
        r#"(module (func (export "run") (nop) (nop) (nop) (nop)))"#,
        "web_v2",
    );
    let b64 = base64::engine::general_purpose::STANDARD;
    let failing_update = serde_json::json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {
            "name": "solid_hosted_deploy_stack",
            "arguments": {
                "stack_yaml": stack_yaml,
                "services_artifacts": {
                    "web": { "solid_base64": b64.encode(&solid_web_v2) },
                    "api_new": { "solid_base64": b64.encode(b"corrupt-not-a-solid") }
                }
            }
        }
    });
    let (_, fail_res) = mcp::handle_mcp_jsonrpc(
        &daemon,
        &ctx,
        &serde_json::to_vec(&failing_update).unwrap(),
    )
    .await;
    assert_eq!(fail_res["result"]["isError"], true);

    // Live stack MUST still be v1 with `web` untouched and `web_v2` staged release cleaned up!
    assert_eq!(daemon.stacks.get_stack(&stack_id).unwrap().version, 1);
    assert_eq!(
        daemon
            .registry
            .get_tenant(&web_tid)
            .unwrap()
            .active_release_sha256
            .as_deref(),
        Some(web_v1_sha.as_str())
    );
    let web_v2_sha = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&solid_web_v2))
    };
    assert!(repo
        .get_release_object(&web_tid, &web_v2_sha, "manifest.json")
        .await
        .unwrap()
        .is_none());

    // 6. SOLID-013: Stack delete now requires Passkey step-up approval (cannot delete directly via MCP!).
    let del_call = serde_json::json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {
            "name": "solid_hosted_delete_stack",
            "arguments": { "stack_id": stack_id }
        }
    });
    let (_, del_res) =
        mcp::handle_mcp_jsonrpc(&daemon, &ctx, &serde_json::to_vec(&del_call).unwrap()).await;
    assert_eq!(del_res["result"]["isError"], false);
    assert_eq!(
        del_res["result"]["structuredContent"]["status"],
        "pending_passkey_approval"
    );
    assert_eq!(del_res["result"]["structuredContent"]["is_stack"], true);
    let approval_id = del_res["result"]["structuredContent"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    // Stack MUST remain intact until Passkey step-up is verified!
    assert!(daemon.stacks.get_stack(&stack_id).is_some());
    assert!(daemon.registry.get_tenant(&web_tid).is_some());

    // Complete Passkey step-up assertion to atomically delete stack + all 3 service tenants.
    {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
        use p256::ecdsa::signature::Signer as _;
        use sha2::{Digest, Sha256};
        use solid_hosted_common::PasskeyCredential;

        let sk = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let pub_hex = hex::encode(sk.verifying_key().to_encoded_point(false).as_bytes());
        let cred_id = B64U.encode(b"stack-del-passkey-1");
        daemon.accounts.upsert_credential(PasskeyCredential {
            credential_id: cred_id.clone(),
            account_id: "org_stack".into(),
            user_id: "usr_tim".into(),
            public_key_hex: pub_hex,
            alg: -7,
            sign_count: 1,
            label: "Touch ID".into(),
            created_at_epoch_s: 1,
        });
        let opts = daemon
            .begin_delete_app_passkey_options(&ctx, &approval_id)
            .await
            .unwrap();
        let challenge = opts["challenge"].as_str().unwrap().to_string();
        let client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://solid.grexie.com"
        })
        .to_string();
        let mut auth_data = Sha256::digest(daemon.passkey.rp_id().as_bytes()).to_vec();
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&2u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let sig: p256::ecdsa::DerSignature = sk.sign(&signed);

        let verify_req = solid_daemon::passkey::LoginVerifyReq {
            challenge,
            id: cred_id,
            client_data_json: B64U.encode(client_data.as_bytes()),
            authenticator_data: B64U.encode(&auth_data),
            signature: B64U.encode(sig.as_bytes()),
        };
        let confirmed = daemon
            .confirm_delete_app_with_passkey(&ctx, &approval_id, &verify_req)
            .await
            .unwrap();
        assert_eq!(confirmed["deleted"], true);
        assert_eq!(confirmed["is_stack"], true);
    }
    assert!(daemon.stacks.get_stack(&stack_id).is_none());
    assert!(daemon.registry.get_tenant(&web_tid).is_none());

    server.abort();
}

#[test]
fn hosted_solid_db_mb_month_metering_10mb_free_and_overage_credits() {
    use solid_hosted_common::{
        BillingError, BYTES_PER_MB, DEFAULT_INCLUDED_DB_STORAGE_MB, SECONDS_PER_BILLING_MONTH,
    };

    assert_eq!(DEFAULT_INCLUDED_DB_STORAGE_MB, 10);
    let reg = TenantRegistry::new();
    let per_mb = SubscriptionTier::Starter.quotas().microcents_per_mb_db_month;

    // App with 10 MB included free allocation + exactly 3 MB worth of prepaid overage credits.
    reg.upsert_tenant(TenantRecord {
        tenant_id: "db-app".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: per_mb * 3,
        domains: vec!["fast-wired-panda.grexie.dev".into()],
        ..TenantRecord::default()
    });

    let month_1 = SECONDS_PER_BILLING_MONTH * 100;

    // 1. Up to 10 MB is completely covered by the app's basic 10 MB free allocation (0 charge).
    let c0 = reg
        .record_db_storage_usage("db-app", 10 * BYTES_PER_MB, month_1)
        .unwrap();
    assert_eq!(c0, 0);
    assert_eq!(reg.get_tenant("db-app").unwrap().db_storage_mb_billed, 0);

    // 2. Growing to 11.2 MB crosses 2 billable overage MB (ceil(1.2) = 2) -> drawn from overage credits!
    let c1 = reg
        .record_db_storage_usage("db-app", 11 * BYTES_PER_MB + 200_000, month_1)
        .unwrap();
    assert_eq!(c1, per_mb * 2);
    let t = reg.get_tenant("db-app").unwrap();
    assert_eq!(t.db_storage_mb_billed, 2);
    assert_eq!(t.prepaid_microcents, per_mb);

    // 3. Re-recording same 11.2 MB in the same month charges 0 additional overage.
    let c2 = reg
        .record_db_storage_usage("db-app", 11 * BYTES_PER_MB + 200_000, month_1 + 3600)
        .unwrap();
    assert_eq!(c2, 0);

    // 4. Growing to 15 MB requires 3 more MB overage, but only 1 MB credit remains -> hard stop (PaymentRequired)!
    let err = reg
        .record_db_storage_usage("db-app", 15 * BYTES_PER_MB, month_1 + 7200)
        .unwrap_err();
    assert!(matches!(err, BillingError::PaymentRequired(_)));

    // 5. Rolling into next billing month resets `db_storage_mb_billed` and bills active MB/month!
    let month_2 = month_1 + SECONDS_PER_BILLING_MONTH;
    let c_next = reg
        .record_db_storage_usage("db-app", 11 * BYTES_PER_MB, month_2)
        .unwrap();
    assert_eq!(c_next, per_mb);
    assert_eq!(reg.get_tenant("db-app").unwrap().prepaid_microcents, 0);

    // UsageDelta carries exact storage bytes & MB for control-plane ledger flushing!
    let deltas = reg.drain_usage_deltas();
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0].db_storage_bytes, 11 * BYTES_PER_MB);
    assert!((deltas[0].db_storage_mb - 11.0).abs() < 1e-6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_release_load_is_singleflight_and_cancel_safe() {
    use solid_hosted_s3::ArtifactRepository;

    let registry = TenantRegistry::new();
    let artifacts = Arc::new(InMemoryArtifactRepo::new());
    let ledger = Arc::new(InMemoryLedgerSink::default());
    let buckets = SolidDaemon::default_sqlite_buckets().unwrap();

    let daemon = SolidDaemon::new(
        DaemonConfig::default(),
        registry.clone(),
        artifacts.clone(),
        buckets,
        None,
        ledger,
    )
    .unwrap();

    registry.upsert_tenant(TenantRecord {
        tenant_id: "sf-app".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        prepaid_microcents: 100_000_000,
        domains: vec!["sf-app.grexie.dev".into()],
        active_release_sha256: None,
        debug_token: "tok-sf".into(),
        ..TenantRecord::default()
    });

    let solid_bytes = build_test_solid(r#"(module (func (export "run") (nop)))"#, "sf");
    let sha = daemon.deploy_release("sf-app", solid_bytes).await.unwrap();
    assert_eq!(daemon.jit_compilation_count(), 1);

    // Simulate a cold sibling replica with a different CPU csolid cache tag (S3 cwasm miss + empty RAM LRU).
    daemon.clear_release_cache();
    artifacts
        .put_csolid(
            daemon.target_triple(),
            daemon.csolid_cache_tag(),
            &sha,
            Bytes::from_static(b"invalid-cwasm-force-recompile"),
        )
        .await
        .unwrap();

    // 1. 10 concurrent cold requests must deduplicate into ONLY ONE JIT compilation!
    let mut handles = Vec::new();
    for _ in 0..10 {
        let d = daemon.clone();
        handles.push(tokio::spawn(async move {
            d.execute_tenant_http("sf-app.grexie.dev", "GET", "/").await
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap().status().as_u16(), 200);
    }
    assert_eq!(
        daemon.jit_compilation_count(),
        2,
        "10 concurrent cold misses must trigger exactly 1 single-flight JIT compilation"
    );

    // 2. Dropping a cold caller mid-load must NOT cancel/discard the detached background loader!
    daemon.clear_release_cache();
    artifacts
        .put_csolid(
            daemon.target_triple(),
            daemon.csolid_cache_tag(),
            &sha,
            Bytes::from_static(b"invalid-cwasm-force-recompile-2"),
        )
        .await
        .unwrap();

    let d_cancel = daemon.clone();
    let cancel_handle = tokio::spawn(async move {
        let _ = d_cancel
            .execute_tenant_http("sf-app.grexie.dev", "GET", "/")
            .await;
    });
    // Yield briefly so the detached loader spawns, then cancel the HTTP request caller.
    tokio::time::sleep(Duration::from_millis(5)).await;
    cancel_handle.abort();
    let _ = cancel_handle.await;

    // Wait briefly for the detached task to finish compiling & writing `.cwasm` to S3 + RAM LRU.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while daemon.jit_compilation_count() < 3 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Subsequent request MUST succeed and reuse the compiled cache without a 4th JIT compilation!
    let r = daemon
        .execute_tenant_http("sf-app.grexie.dev", "GET", "/")
        .await;
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(
        daemon.jit_compilation_count(),
        3,
        "detached compilation must populate RAM & S3 cache even after caller cancellation"
    );
}
