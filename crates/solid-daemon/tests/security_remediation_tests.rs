//! Comprehensive security regression tests covering EVERY audit finding remediated
//! in `solid-hosted` (`SOLID-001`..`004`, `SOLID-010`..`014`, `SOLID-019`..`020`, `DOCS-014`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::HeaderValue;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use solid_daemon::mcp::handle_mcp_jsonrpc;
use solid_daemon::passkey::{self, PasskeyAuth};
use solid_daemon::playground::clamp_playground_config;
use solid_daemon::{
    api, is_cloudflare_ip, is_forwarded_guest_header, is_reserved_internal_path, mcp, oauth,
    resolve_verified_client_ip, stacks, DaemonConfig, DisabledSurfaceBackend, InMemoryLedgerSink,
    SolidDaemon, MAX_TENANT_REQUEST_BODY_BYTES,
};
use solid_hosted_common::{
    AccountRecord, AuthContext, BillingError, BillingMode, CustomHostnameStatus, OrgRole, OrgUser,
    PasskeyCredential, PasskeyInvite, S3MountConfig, SessionRecord, SubscriptionTier, TenantRecord,
    TenantRegistry,
};
use solid_hosted_egress::{
    constant_time_eq, is_forbidden_egress_ip, is_forbidden_hostname,
    validate_external_https_443_target,
};
use solid_hosted_s3::{ArtifactRepository, InMemoryArtifactRepo};
use solid_pkg::{PlaygroundSection, SolidArtifact};
use solid_ui::SurfaceBackend;
use solid_vnet::validate_vnet_path_and_query;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn build_test_solid(wat: &str, name: &str) -> Bytes {
    let art = SolidArtifact::build_from_bytes(wat.as_bytes(), name, None, None).unwrap();
    Bytes::from(art.to_bytes().unwrap())
}

fn new_test_daemon(
    admin_token: &str,
) -> (SolidDaemon, Arc<InMemoryArtifactRepo>, Arc<InMemoryLedgerSink>) {
    let repo = Arc::new(InMemoryArtifactRepo::new());
    let ledger = Arc::new(InMemoryLedgerSink::default());
    let daemon = SolidDaemon::new(
        DaemonConfig {
            admin_token: admin_token.to_string(),
            vnet_shared_secret: "test-vnet-secret-distinct-1234".to_string(),
            bastion_egress_secret: "test-egress-secret-distinct-5678".to_string(),
            ..DaemonConfig::default()
        },
        TenantRegistry::new(),
        repo.clone(),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        ledger.clone(),
    )
    .unwrap();
    (daemon, repo, ledger)
}

fn setup_org_with_owner(
    daemon: &SolidDaemon,
    org_id: &str,
    user_id: &str,
    username: &str,
    paid_slots: u32,
    prepaid_microcents: u64,
) -> (AuthContext, String, p256::ecdsa::SigningKey, String) {
    let org = AccountRecord {
        account_id: org_id.into(),
        handle: format!("{org_id}-handle"),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: paid_slots,
        prepaid_microcents,
        owned_tenants: vec![],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    let user = OrgUser {
        user_id: user_id.into(),
        org_id: org_id.into(),
        username: username.into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    let sk = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let pub_hex = hex::encode(sk.verifying_key().to_encoded_point(false).as_bytes());
    let cred_id = B64U.encode(format!("cred-{user_id}").as_bytes());
    daemon.accounts.upsert_account(org.clone());
    daemon.accounts.upsert_user(user.clone());
    daemon.accounts.upsert_credential(PasskeyCredential {
        credential_id: cred_id.clone(),
        account_id: org_id.into(),
        user_id: user_id.into(),
        public_key_hex: pub_hex,
        alg: -7,
        sign_count: 1,
        label: "Touch ID".into(),
        created_at_epoch_s: 1,
    });
    let (mcp_tok, _) =
        daemon
            .passkey
            .mint_mcp_token(org_id, &user, "owner-agent".into(), &daemon.accounts);
    (AuthContext::from_session(org, user), mcp_tok, sk, cred_id)
}

async fn spawn_daemon_http(
    daemon: SolidDaemon,
    simulated_peer: IpAddr,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let d = daemon.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let d = d.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            d.handle_http_with_peer(req, simulated_peer).await,
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    (addr, handle)
}

async fn raw_http_request(addr: SocketAddr, req_bytes: &[u8]) -> (u16, String, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(req_bytes).await.unwrap();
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
            if let Some(cl) = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())?
            }) {
                if buf.len() >= split + 4 + cl {
                    break;
                }
            }
        }
    }
    let raw = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

// ============================================================================
// SOLID-001: Cross-Tenant Custom Domain Hijacking, Reserved Domains & DCV Gating
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_001_domain_hijacking_reserved_domains_and_dcv_gating() {
    let (daemon, _, _) = new_test_daemon("adm-s001");
    let (_ctx_a, tok_a, _, _) = setup_org_with_owner(&daemon, "org_a", "usr_a", "alice", 5, 0);
    let (ctx_b, tok_b, _, _) = setup_org_with_owner(&daemon, "org_b", "usr_b", "bob", 5, 0);

    let mut hdr_a = hyper::HeaderMap::new();
    hdr_a.insert("authorization", HeaderValue::from_str(&format!("Bearer {tok_a}")).unwrap());
    let mut hdr_b = hyper::HeaderMap::new();
    hdr_b.insert("authorization", HeaderValue::from_str(&format!("Bearer {tok_b}")).unwrap());

    // Org A & Org B each create an app and deploy a valid Wasm release.
    let resp_a = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps",
        &hdr_a,
        Bytes::from(r#"{"name":"app-a"}"#),
    )
    .await
    .unwrap();
    assert_eq!(resp_a.status(), 201);
    let app_a: serde_json::Value =
        serde_json::from_slice(&resp_a.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let app_a_id = app_a["app_id"].as_str().unwrap().to_string();

    let resp_b = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps",
        &hdr_b,
        Bytes::from(r#"{"name":"app-b"}"#),
    )
    .await
    .unwrap();
    assert_eq!(resp_b.status(), 201);
    let app_b: serde_json::Value =
        serde_json::from_slice(&resp_b.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let app_b_id = app_b["app_id"].as_str().unwrap().to_string();

    let solid = build_test_solid(r#"(module (func (export "run") (nop)))"#, "ok");
    daemon.deploy_release(&app_a_id, solid.clone()).await.unwrap();
    daemon.deploy_release(&app_b_id, solid).await.unwrap();

    // 1. Reserved platform / internal hostnames MUST be rejected (403)!
    for reserved in [
        "solid.grexie.com",
        "evil.solid.grexie.com",
        "hijack.grexie.dev",
        "solid-ws.internal",
        "foo.solid-hosted.mesh",
        "metadata.internal.",
    ] {
        let r = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            &format!("/api/apps/{app_b_id}/domains"),
            &hdr_b,
            Bytes::from(serde_json::json!({ "hostname": reserved }).to_string()),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status().as_u16(),
            403,
            "expected reserved hostname {reserved} to be blocked with 403"
        );
    }

    // 2. Org A registers `victim.example.com`: stays strictly in PendingValidation (NOT routable yet!).
    let add_a = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/apps/{app_a_id}/domains"),
        &hdr_a,
        Bytes::from(r#"{"hostname":"victim.example.com","validation_method":"delegated_dcv"}"#),
    )
    .await
    .unwrap();
    assert_eq!(add_a.status(), 201);
    let rec_a = daemon.registry.get_tenant(&app_a_id).unwrap();
    assert!(rec_a.pending_domains.iter().any(|d| d == "victim.example.com"));
    assert!(!rec_a.domains.iter().any(|d| d == "victim.example.com"));
    // Unverified custom domain MUST NOT route live traffic!
    let pre_dcv = daemon.execute_tenant_http("victim.example.com", "GET", "/").await;
    assert_eq!(pre_dcv.status().as_u16(), 404);

    // 3. Org B tries to hijack `victim.example.com` via REST API -> 409 Conflict!
    let hijack_api = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/apps/{app_b_id}/domains"),
        &hdr_b,
        Bytes::from(r#"{"hostname":"victim.example.com"}"#),
    )
    .await
    .unwrap();
    assert_eq!(hijack_api.status(), 409);

    // 4. Org B tries to hijack `victim.example.com` via MCP -> isError = true!
    let hijack_mcp = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "solid_hosted_add_custom_domain",
            "arguments": { "app_id": app_b_id, "hostname": "victim.example.com" }
        }
    });
    let (_, mcp_res) =
        mcp::handle_mcp_jsonrpc(&daemon, &ctx_b, &serde_json::to_vec(&hijack_mcp).unwrap()).await;
    assert_eq!(mcp_res["result"]["isError"], true);

    // 5. Org B tries to hijack `victim.example.com` via stack YAML `domains:` -> rejected!
    let hijack_stack_yaml = r#"
name: hijack-stack
services:
  web:
    solid: ./web.solid
    domains:
      - victim.example.com
"#;
    let stack_call = serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "solid_hosted_deploy_stack",
            "arguments": { "stack_yaml": hijack_stack_yaml, "create_upload_urls": true }
        }
    });
    let (_, stack_res) =
        mcp::handle_mcp_jsonrpc(&daemon, &ctx_b, &serde_json::to_vec(&stack_call).unwrap()).await;
    assert_eq!(stack_res["result"]["isError"], true);

    // 6. Partial Cloudflare activation (cf=active, ssl=pending_validation) MUST NOT route traffic!
    let partial = daemon
        .sync_custom_hostname_dcv_status("victim.example.com", "active", "pending_validation")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(partial.status, CustomHostnameStatus::Active);
    assert_eq!(
        daemon
            .execute_tenant_http("victim.example.com", "GET", "/")
            .await
            .status()
            .as_u16(),
        404
    );

    // 7. Full Cloudflare activation (cf=active AND ssl=active) promotes domain to live routing!
    let active = daemon
        .sync_custom_hostname_dcv_status("victim.example.com", "active", "active")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.status, CustomHostnameStatus::Active);
    assert!(active.is_active_and_verified());
    assert_eq!(
        daemon
            .execute_tenant_http("victim.example.com", "GET", "/")
            .await
            .status()
            .as_u16(),
        200
    );

    // 8. TenantRegistry::try_upsert_tenant fails closed on collision & upsert_tenant never steals!
    let mut attacker_rec = daemon.registry.get_tenant(&app_b_id).unwrap();
    attacker_rec.domains.push("victim.example.com".into());
    assert!(matches!(
        daemon.registry.try_upsert_tenant(attacker_rec.clone()),
        Err(BillingError::DomainConflict { .. })
    ));
    daemon.registry.upsert_tenant(attacker_rec);
    assert_eq!(
        daemon.registry.resolve_domain("victim.example.com").unwrap().tenant_id,
        app_a_id
    );
}

// ============================================================================
// SOLID-002: OAuth XSS, Strict Non-Inline CSP, Client/Redirect/PKCE S256 & Replay
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_002_oauth_xss_csp_client_binding_pkce_s256_and_replay() {
    let (daemon, _, _) = new_test_daemon("adm-s002");
    let (_ctx, tok, _, _) = setup_org_with_owner(&daemon, "org_oa", "usr_oa", "tim", 2, 0);
    let ip: IpAddr = "198.51.100.10".parse().unwrap();

    // 1. Dynamic registration rejects invalid redirect_uri schemes (`javascript:`, non-localhost `http:`).
    let bad_reg = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/register",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"client_name":"Evil","redirect_uris":["javascript:alert(1)"]}"#),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(bad_reg.status(), 400);

    // Valid client registration succeeds with 201.
    let reg = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/register",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(
            r#"{"client_name":"Claude</script><img src=x>","redirect_uris":["https://agent.example/cb"]}"#,
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(reg.status(), 201);
    let reg_json: serde_json::Value =
        serde_json::from_slice(&reg.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    // Compute valid RFC 7636 PKCE S256 pair.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-test-verifier-1234";
    let challenge = B64U.encode(Sha256::digest(verifier.as_bytes()));

    // 2. `/oauth/authorize` rejects unregistered client_id, wrong redirect_uri, missing PKCE, and `plain` PKCE!
    for bad_qs in [
        format!("client_id=unregistered&redirect_uri=https%3A%2F%2Fagent.example%2Fcb&code_challenge={challenge}&code_challenge_method=S256"),
        format!("client_id={client_id}&redirect_uri=https%3A%2F%2Fevil.example%2Fsteal&code_challenge={challenge}&code_challenge_method=S256"),
        format!("client_id={client_id}&redirect_uri=https%3A%2F%2Fagent.example%2Fcb"),
        format!("client_id={client_id}&redirect_uri=https%3A%2F%2Fagent.example%2Fcb&code_challenge={challenge}&code_challenge_method=plain"),
    ] {
        let resp = oauth::maybe_handle_oauth_route_with_ip(
            &daemon,
            &hyper::Method::GET,
            "/oauth/authorize",
            &bad_qs,
            &hyper::HeaderMap::new(),
            Bytes::new(),
            ip,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 400, "expected 400 for query: {bad_qs}");
    }

    // 3. Valid `/oauth/authorize` with XSS payload in `scope` escapes `</script>`, enforces strict CSP,
    //    and uses external `/oauth/authorize.js` with zero `.innerHTML`!
    let xss_qs = format!(
        "client_id={client_id}&redirect_uri=https%3A%2F%2Fagent.example%2Fcb&code_challenge={challenge}&code_challenge_method=S256&scope=%3C%2Fscript%3E%3Cimg+src%3Dx+onerror%3Dalert(1)%3E"
    );
    let auth_resp = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::GET,
        "/oauth/authorize",
        &xss_qs,
        &hyper::HeaderMap::new(),
        Bytes::new(),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(auth_resp.status(), 200);
    let csp = auth_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("script-src 'self'"), "got CSP: {csp}");
    assert!(!csp.contains("unsafe-inline"), "CSP must forbid unsafe-inline: {csp}");
    let html = String::from_utf8(
        auth_resp.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
    .unwrap();
    assert!(!html.contains("OAUTH_REQ"));
    assert!(!html.contains("innerHTML"));
    assert!(!html.contains("</script><img"));
    assert!(html.contains(r#"<script src="/oauth/authorize.js" defer></script>"#));

    // Static `/oauth/authorize.js` uses `.textContent` only (zero `.innerHTML`).
    let js_resp = oauth::maybe_handle_oauth_route_with_ip(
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
    assert_eq!(js_resp.status(), 200);
    let js = String::from_utf8(
        js_resp.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
    .unwrap();
    assert!(!js.contains("innerHTML"));
    assert!(js.contains("textContent"));

    // 4. `/oauth/approve` issues code only when authenticated & params match registered client.
    let mut auth_hdr = hyper::HeaderMap::new();
    auth_hdr.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
    );
    let approve_body = serde_json::json!({
        "client_id": client_id,
        "redirect_uri": "https://agent.example/cb",
        "state": "st_123",
        "code_challenge": challenge,
        "code_challenge_method": "S256"
    });
    let app_resp = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/approve",
        "",
        &auth_hdr,
        Bytes::from(approve_body.to_string()),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(app_resp.status(), 200);
    let app_json: serde_json::Value =
        serde_json::from_slice(&app_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let redir = app_json["redirect_to"].as_str().unwrap();
    let code = redir
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    // 5. `/oauth/token` rejects wrong PKCE verifier (and consumes code once!), so let's issue a fresh code
    //    to verify exact match + single-use replay rejection!
    let app_resp2 = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/approve",
        "",
        &auth_hdr,
        Bytes::from(approve_body.to_string()),
        ip,
    )
    .await
    .unwrap();
    let app_json2: serde_json::Value =
        serde_json::from_slice(&app_resp2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let code2 = app_json2["redirect_to"]
        .as_str()
        .unwrap()
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_string();

    // Wrong verifier rejected (400).
    let wrong_pkce = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/token",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=authorization_code&code={code}&client_id={client_id}&redirect_uri=https%3A%2F%2Fagent.example%2Fcb&code_verifier=wrong-verifier-value"
        )),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(wrong_pkce.status(), 400);

    // Valid token exchange succeeds (200) with sh_live_ access_token.
    let valid_tok = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/token",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=authorization_code&code={code2}&client_id={client_id}&redirect_uri=https%3A%2F%2Fagent.example%2Fcb&code_verifier={verifier}"
        )),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(valid_tok.status(), 200);
    let tok_json: serde_json::Value =
        serde_json::from_slice(&valid_tok.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(tok_json["access_token"].as_str().unwrap().starts_with("sh_live_"));

    // Replaying the exact same auth code is strictly rejected (400)!
    let replay_tok = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/token",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=authorization_code&code={code2}&client_id={client_id}&redirect_uri=https%3A%2F%2Fagent.example%2Fcb&code_verifier={verifier}"
        )),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(replay_tok.status(), 400);

    // 6. Rate-limit on `/oauth/register` kicks in after 10 registrations/minute from the same IP (429)!
    let rl_ip: IpAddr = "198.51.100.77".parse().unwrap();
    for i in 0..10 {
        let r = oauth::maybe_handle_oauth_route_with_ip(
            &daemon,
            &hyper::Method::POST,
            "/oauth/register",
            "",
            &hyper::HeaderMap::new(),
            Bytes::from(format!(
                r#"{{"client_name":"c{i}","redirect_uris":["https://agent.example/cb"]}}"#
            )),
            rl_ip,
        )
        .await
        .unwrap();
        assert_eq!(r.status(), 201);
    }
    let rl_hit = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/register",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"client_name":"c11","redirect_uris":["https://agent.example/cb"]}"#),
        rl_ip,
    )
    .await
    .unwrap();
    assert_eq!(rl_hit.status(), 429);
}

// ============================================================================
// SOLID-003: External `/_solid/*` Spoofing Rejected Across HTTP, WS & VNet
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_003_external_solid_ws_spoofing_rejected() {
    let (daemon, _, _) = new_test_daemon("adm-s003");
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "t-ws".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["wsapp.example.com".into()],
        ..TenantRecord::default()
    });
    let solid = build_test_solid(r#"(module (func (export "run") (nop)))"#, "wsapp");
    daemon.deploy_release("t-ws", solid).await.unwrap();

    // Normalized path detector catches raw, uppercase, double-slash, percent-encoded, and traversal variants!
    for spoof in [
        "/_solid/ws/connect?connection_id=fake",
        "/_solid/ws/message?connection_id=fake",
        "/_solid/ws/disconnect?connection_id=fake",
        "//_solid/ws/connect",
        "/_SOLID/ws/connect",
        "/%5fsolid/ws/connect",
        "/%255fsolid/ws/connect",
        "/foo/../_solid/ws/connect",
        "/_solid",
    ] {
        assert!(is_reserved_internal_path(spoof), "must detect {spoof}");
        assert!(
            validate_vnet_path_and_query(spoof).is_err(),
            "solid-vnet must reject {spoof}"
        );
    }
    assert!(!is_reserved_internal_path("/api/solid/status"));

    let (addr, srv) = spawn_daemon_http(daemon, IpAddr::V4(Ipv4Addr::new(172, 31, 0, 10))).await;

    for raw_path in [
        "/_solid/ws/connect?connection_id=spoof",
        "/_solid/ws/message?connection_id=spoof",
        "/_solid/ws/disconnect?connection_id=spoof",
        "//_solid/ws/connect",
        "/%5fsolid/ws/connect",
        "/a/../_solid/ws/connect",
    ] {
        let req = format!(
            "POST {raw_path} HTTP/1.1\r\nHost: wsapp.example.com\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let (st, _, _) = raw_http_request(addr, req.as_bytes()).await;
        assert_eq!(st, 404, "external {raw_path} must return 404, got {st}");
    }

    // Normal tenant path still succeeds with 200!
    let (st_ok, _, _) = raw_http_request(
        addr,
        b"GET /hello HTTP/1.1\r\nHost: wsapp.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_ok, 200);

    // WebSocket upgrade targeting `/_solid/ws/connect` also fails closed with 404!
    let (st_ws, _, _) = raw_http_request(
        addr,
        b"GET /_solid/ws/connect HTTP/1.1\r\nHost: wsapp.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await;
    assert_eq!(st_ws, 404);

    srv.abort();
}

// ============================================================================
// SOLID-004: SSRF Blocklist (IPv6, NAT64, 6to4, Teredo, CGNAT, Trailing-Dot, CRLF)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_004_ssrf_blocklist_byo_s3_and_mcp_crlf() {
    for ip_s in [
        "169.254.169.254",
        "169.254.170.2",
        "100.64.0.1",
        "100.127.255.254",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::10.0.0.1",
        "2002:a9fe:a9fe::1",
        "2001::1",
        "fec0::1",
        "fc00::1",
        "fe80::1",
    ] {
        let ip: IpAddr = ip_s.parse().unwrap();
        assert!(is_forbidden_egress_ip(ip), "must forbid {ip_s}");
    }
    assert!(is_forbidden_hostname("metadata.google.internal."));
    assert!(is_forbidden_hostname("egress.solid-hosted.mesh."));
    assert!(is_forbidden_hostname("localhost."));

    // Strictly HTTPS port 443 validation blocks http://, non-443, and forbidden IPs!
    for bad_url in [
        "http://example.com/app.solid",
        "https://example.com:8443/app.solid",
        "https://169.254.170.2/v2/credentials",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://100.64.0.1/",
        "https://metadata.google.internal./",
    ] {
        assert!(
            validate_external_https_443_target(bad_url).await.is_err(),
            "expected {bad_url} to be rejected"
        );
    }

    // BYO S3 mount validation rejects non-HTTPS, non-443, metadata IPs, and trailing-dot internal hosts.
    for bad_ep in [
        "http://s3.amazonaws.com",
        "https://s3.amazonaws.com:8443",
        "https://169.254.170.2",
        "https://100.64.0.1",
        "https://s3.internal.",
    ] {
        let cfg = S3MountConfig {
            mount_path: "/data".into(),
            bucket: "b".into(),
            prefix: "".into(),
            endpoint_url: Some(bad_ep.into()),
            region: "us-east-1".into(),
            access_key_id: "AKIA".into(),
            secret_access_key: "SECRET".into(),
            secret_access_key_sealed: Some(false),
            force_path_style: true,
            readonly: false,
        };
        assert!(
            solid_storage::validate_s3_mount(&cfg).await.is_err(),
            "BYO S3 must reject endpoint {bad_ep}"
        );
    }

    // MCP `solid_hosted_deploy_solid(solid_url=...)` rejects CRLF injection and SSRF targets!
    let (daemon, _, _) = new_test_daemon("adm-s004");
    let (ctx, _, _, _) = setup_org_with_owner(&daemon, "org_ssrf", "usr_ssrf", "tim", 2, 0);
    let create_req = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "solid_hosted_create_app", "arguments": { "name": "ssrf-app" } }
    });
    let (_, cr) =
        mcp::handle_mcp_jsonrpc(&daemon, &ctx, &serde_json::to_vec(&create_req).unwrap()).await;
    let app_id = cr["result"]["structuredContent"]["app_id"].as_str().unwrap();

    for bad_url in [
        "https://example.com/a.solid\r\nX-Injected: evil",
        "http://example.com/a.solid",
        "https://example.com:8443/a.solid",
        "https://169.254.170.2/a.solid",
        "https://[::ffff:169.254.169.254]/a.solid",
        "https://100.64.0.1/a.solid",
    ] {
        let deploy_req = serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "solid_hosted_deploy_solid",
                "arguments": { "app_id": app_id, "solid_url": bad_url }
            }
        });
        let (_, dr) =
            mcp::handle_mcp_jsonrpc(&daemon, &ctx, &serde_json::to_vec(&deploy_req).unwrap()).await;
        assert_eq!(dr["result"]["isError"], true, "MCP solid_url must reject {bad_url}");
    }
}

// ============================================================================
// SOLID-010: Surface Disabled, Body Caps (413), and Playground Limit Clamping
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_010_surface_disabled_body_caps_and_playground_clamping() {
    // 1. DisabledSurfaceBackend refuses 4 GiB RGBA surface allocation immediately with 0 bytes allocated!
    let surf = DisabledSurfaceBackend;
    assert!(surf.create_surface("oom-bomb", 32_768, 32_768).is_err());

    // 2. Playground manifest limits are strictly clamped to tenant TierQuotas!
    let quotas = SubscriptionTier::Starter.quotas();
    let inflated = PlaygroundSection {
        enabled: true,
        max_fuel: u64::MAX,
        max_timeout_ms: 600_000,
        max_memory_bytes: 4 * 1024 * 1024 * 1024,
        max_concurrent: 999,
        allowed_modules: vec![],
    };
    let clamped = clamp_playground_config(inflated, &quotas);
    assert_eq!(clamped.max_fuel, quotas.max_fuel_per_request);
    assert_eq!(clamped.max_timeout_ms, quotas.max_timeout_ms);
    assert_eq!(clamped.max_memory_bytes, quotas.max_memory_bytes);
    assert!(clamped.max_concurrent <= quotas.max_concurrent_workers.min(16));

    // 3. Inbound POST exceeding MAX_TENANT_REQUEST_BODY_BYTES (8 MiB) returns 413 Payload Too Large!
    let (daemon, _, _) = new_test_daemon("adm-s010");
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "t-cap".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["cap.example.com".into()],
        ..TenantRecord::default()
    });
    let solid = build_test_solid(r#"(module (func (export "run") (nop)))"#, "cap");
    daemon.deploy_release("t-cap", solid).await.unwrap();

    let (addr, srv) = spawn_daemon_http(daemon, IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
    let oversized_len = MAX_TENANT_REQUEST_BODY_BYTES + 1024;
    let mut req = format!(
        "POST /upload HTTP/1.1\r\nHost: cap.example.com\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    req.resize(req.len() + oversized_len, b'A');
    let (st, _, _) = raw_http_request(addr, &req).await;
    assert_eq!(st, 413, "expected 413 Payload Too Large on >8 MiB body, got {st}");

    srv.abort();
}

// ============================================================================
// SOLID-011 & DOCS-014: Verified Client IP, Security Headers, Unshadowed /healthz
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_011_and_docs_014_verified_client_ip_headers_and_healthz() {
    // 1. Cloudflare CIDR verification + anti-spoofing client IP extraction!
    assert!(is_cloudflare_ip("162.158.10.42".parse().unwrap()));
    assert!(is_cloudflare_ip("2606:4700::1".parse().unwrap()));
    assert!(!is_cloudflare_ip("198.51.100.55".parse().unwrap()));
    assert!(!is_cloudflare_ip("172.31.0.5".parse().unwrap()));

    // Direct untrusted peer spoofing both XFF and CF-Connecting-IP -> ignored!
    let mut spoof_hdrs = hyper::HeaderMap::new();
    spoof_hdrs.insert("cf-connecting-ip", HeaderValue::from_static("1.2.3.4"));
    spoof_hdrs.insert("x-forwarded-for", HeaderValue::from_static("5.6.7.8, 162.158.10.42"));
    assert_eq!(
        resolve_verified_client_ip(&spoof_hdrs, "203.0.113.9".parse().unwrap()),
        "203.0.113.9".parse::<IpAddr>().unwrap()
    );

    // Trusted ALB VPC peer where attacker hit ALB directly (non-CF rightmost XFF) with forged CF-Connecting-IP -> returns rightmost ALB IP!
    let mut alb_direct = hyper::HeaderMap::new();
    alb_direct.insert("cf-connecting-ip", HeaderValue::from_static("8.8.8.8"));
    alb_direct.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4, 198.51.100.55"));
    assert_eq!(
        resolve_verified_client_ip(&alb_direct, "172.31.10.2".parse().unwrap()),
        "198.51.100.55".parse::<IpAddr>().unwrap()
    );

    // Trusted ALB VPC peer behind verified Cloudflare edge IP -> trusts CF-Connecting-IP!
    let mut alb_cf = hyper::HeaderMap::new();
    alb_cf.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.99"));
    alb_cf.insert("x-forwarded-for", HeaderValue::from_static("9.9.9.9, 162.158.10.42"));
    assert_eq!(
        resolve_verified_client_ip(&alb_cf, "172.31.10.2".parse().unwrap()),
        "198.51.100.99".parse::<IpAddr>().unwrap()
    );

    // 2. DOCS-014 security response headers are explicitly forwarded!
    for hdr in [
        "permissions-policy",
        "strict-transport-security",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
    ] {
        assert!(is_forwarded_guest_header(hdr), "must forward {hdr}");
    }

    // 3. `/healthz` on tenant domain routes to the tenant (NOT shadowed by daemon JIT counters)!
    let (daemon, _, _) = new_test_daemon("adm-s011");
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "t-health".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["tenant-health.example.com".into()],
        ..TenantRecord::default()
    });
    let solid = build_test_solid(r#"(module (func (export "run") (nop)))"#, "health");
    daemon.deploy_release("t-health", solid).await.unwrap();

    let (addr, srv) = spawn_daemon_http(daemon, IpAddr::V4(Ipv4Addr::new(172, 31, 0, 5))).await;

    let (st_ten, _, body_ten) = raw_http_request(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: tenant-health.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_ten, 200);
    assert!(
        !body_ten.contains("jit_compilations") && !body_ten.contains("csolid_hits"),
        "tenant /healthz must not return daemon JIT counters: {body_ten}"
    );
    assert!(body_ten.contains("\"outcome\""), "expected tenant execution response: {body_ten}");

    // Internal ALB pod-IP probe `/healthz` returns minimal OK without leaking JIT counters!
    let (st_alb, _, body_alb) = raw_http_request(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 172.31.1.5:8080\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_alb, 200);
    assert!(!body_alb.contains("jit_compilations"));

    // `/_solid/healthz` is strictly blocked on public `Host: solid.grexie.com` (404)
    // and served ONLY on internal/loopback/mesh hosts (counters require valid ADMIN_API_TOKEN)!
    let (st_pub_health, _, _) = raw_http_request(
        addr,
        b"GET /_solid/healthz HTTP/1.1\r\nHost: solid.grexie.com\r\nAuthorization: Bearer adm-s011\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        st_pub_health, 404,
        "/_solid/healthz must NOT be exposed on public Host: solid.grexie.com"
    );

    let (st_unauth, _, body_unauth) = raw_http_request(
        addr,
        b"GET /_solid/healthz HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_unauth, 200);
    assert!(!body_unauth.contains("jit_compilations"));

    let (st_authed, _, body_authed) = raw_http_request(
        addr,
        b"GET /_solid/healthz HTTP/1.1\r\nHost: daemon.solid-hosted.mesh:8080\r\nAuthorization: Bearer adm-s011\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_authed, 200);
    assert!(body_authed.contains("jit_compilations"));

    srv.abort();
}

// ============================================================================
// SOLID-013: RBAC Token Revoke, Stack Abort Ownership, Passkey Stack Delete,
//            Control-Plane Isolation, Stripe Replay/Paid/Timestamp, Org Balance
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_013_rbac_stack_authz_metrics_isolation_stripe_and_org_balance() {
    let (daemon, _, _) = new_test_daemon("adm-s013");
    let (ctx_a, owner_tok_a, _, _) =
        setup_org_with_owner(&daemon, "org_13a", "usr_13a", "alice", 5, 10_000_000);
    let (ctx_b, tok_b, _, _) =
        setup_org_with_owner(&daemon, "org_13b", "usr_13b", "bob", 5, 0);

    // Add a Viewer to Org A.
    let viewer = OrgUser {
        user_id: "usr_viewer13".into(),
        org_id: "org_13a".into(),
        username: "viewer".into(),
        role: OrgRole::Viewer,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    daemon.accounts.upsert_user(viewer.clone());
    let (viewer_tok, _) =
        daemon
            .passkey
            .mint_mcp_token("org_13a", &viewer, "viewer-tok".into(), &daemon.accounts);
    let owner_tok_id = daemon
        .accounts
        .list_mcp_tokens_for_user("usr_13a")
        .into_iter()
        .next()
        .unwrap()
        .token_id;

    // 1. Viewer gets 403 trying to revoke Owner's MCP token!
    let mut viewer_hdr = hyper::HeaderMap::new();
    viewer_hdr.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {viewer_tok}")).unwrap(),
    );
    let revoke_denied = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::DELETE,
        &format!("/api/auth/mcp-tokens/{owner_tok_id}"),
        &viewer_hdr,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(revoke_denied.status(), 403);

    // 2. Org B gets 403 trying to abort Org A's staged stack transaction!
    let stack_yaml = "name: authz-stack\nservices:\n  web:\n    solid: ./web.solid\n";
    let prep_call = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "solid_hosted_deploy_stack", "arguments": { "stack_yaml": stack_yaml, "create_upload_urls": true } }
    });
    let (_, prep_res) =
        mcp::handle_mcp_jsonrpc(&daemon, &ctx_a, &serde_json::to_vec(&prep_call).unwrap()).await;
    let tx_id = prep_res["result"]["structuredContent"]["tx_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut hdr_b = hyper::HeaderMap::new();
    hdr_b.insert("authorization", HeaderValue::from_str(&format!("Bearer {tok_b}")).unwrap());
    let abort_cross = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        &format!("/api/stacks/tx/{tx_id}/abort"),
        &hdr_b,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(abort_cross.status(), 403);

    let abort_mcp_cross = serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "solid_hosted_abort_stack_deploy", "arguments": { "tx_id": tx_id } }
    });
    let (_, abort_mcp_res) =
        mcp::handle_mcp_jsonrpc(&daemon, &ctx_b, &serde_json::to_vec(&abort_mcp_cross).unwrap())
            .await;
    assert_eq!(abort_mcp_res["result"]["isError"], true);

    // 3. Direct DELETE /api/stacks/:ref returns 403 (Passkey required)!
    let mut hdr_a = hyper::HeaderMap::new();
    hdr_a.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {owner_tok_a}")).unwrap(),
    );
    let direct_del = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::DELETE,
        "/api/stacks/some-stack",
        &hdr_a,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(direct_del.status(), 403);

    // 4. Org prepaid credits are NOT cloned across multiple apps (each app gets 0; debit hits shared org balance)!
    for idx in 0..3 {
        let r = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            "/api/apps",
            &hdr_a,
            Bytes::from(format!(r#"{{"name":"org-app-{idx}"}}"#)),
        )
        .await
        .unwrap();
        assert_eq!(r.status(), 201);
        let j: serde_json::Value =
            serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let tid = j["app_id"].as_str().unwrap();
        assert_eq!(
            daemon.registry.get_tenant(tid).unwrap().prepaid_microcents,
            0,
            "org prepaid_microcents must NOT be cloned per app!"
        );
    }
    assert_eq!(
        daemon.accounts.get_account("org_13a").unwrap().prepaid_microcents,
        10_000_000
    );

    // 5. Control-plane endpoints (`/metrics`, `/v1/admin/*`, `/v1/internal/*`) are strictly restricted
    //    to internal hosts (NEVER exposed on tenant custom domains OR public `Host: solid.grexie.com`)!
    let (addr, srv) = spawn_daemon_http(daemon.clone(), IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
    for public_host in ["tenant.customer.com", "solid.grexie.com"] {
        let req_metrics = format!(
            "GET /metrics HTTP/1.1\r\nHost: {public_host}\r\nAuthorization: Bearer adm-s013\r\nConnection: close\r\n\r\n"
        );
        let (st_metrics, _, _) = raw_http_request(addr, req_metrics.as_bytes()).await;
        assert_eq!(
            st_metrics, 404,
            "/metrics must not be exposed on {public_host}"
        );
        let req_admin = format!(
            "POST /v1/admin/tenants HTTP/1.1\r\nHost: {public_host}\r\nAuthorization: Bearer adm-s013\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let (st_admin, _, _) = raw_http_request(addr, req_admin.as_bytes()).await;
        assert_eq!(
            st_admin, 404,
            "/v1/admin/* must not be exposed on {public_host}"
        );
        let req_internal = format!(
            "POST /v1/internal/ws/list HTTP/1.1\r\nHost: {public_host}\r\nX-Solid-Ws-Mesh-Auth: test-vnet-secret-distinct-1234\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let (st_internal, _, _) = raw_http_request(addr, req_internal.as_bytes()).await;
        assert_eq!(
            st_internal, 404,
            "/v1/internal/* must not be exposed on {public_host}"
        );
    }

    let (st_metrics_int, _, body_int) = raw_http_request(
        addr,
        b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nAuthorization: Bearer adm-s013\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_metrics_int, 200);
    assert!(body_int.contains("solid_hosted_tenants_total"));
    srv.abort();

    // 6. Stripe webhook timestamp window (±300s), payment_status == "paid", and replay idempotency!
    // Configure test webhook secret via helper construction on daemon's stripe client directly:
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let test_stripe = solid_daemon::stripe::StripeClient::new(
        Some("sk_test_123".into()),
        Some("whsec_test_13".into()),
        "https://solid.grexie.com".into(),
    );
    let make_sig = |ts: u64, body: &[u8]| -> String {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec_test_13").unwrap();
        mac.update(format!("{ts}.").as_bytes());
        mac.update(body);
        format!("t={ts},v1={}", hex::encode(mac.finalize().into_bytes()))
    };
    let unpaid_payload = serde_json::json!({
        "id": "evt_unpaid_1",
        "type": "checkout.session.completed",
        "data": { "object": {
            "payment_status": "unpaid",
            "metadata": { "account_id": "org_13b", "kind": "credits", "amount_usd": "50" }
        }}
    })
    .to_string();
    let sig_unpaid = make_sig(now_s, unpaid_payload.as_bytes());
    assert!(
        test_stripe
            .verify_webhook(&sig_unpaid, unpaid_payload.as_bytes())
            .unwrap()
            .is_none(),
        "unpaid checkout must NOT grant credits"
    );

    let paid_payload = serde_json::json!({
        "id": "evt_paid_1",
        "type": "checkout.session.completed",
        "data": { "object": {
            "payment_status": "paid",
            "metadata": { "account_id": "org_13b", "kind": "credits", "amount_usd": "25" }
        }}
    })
    .to_string();
    let stale_sig = make_sig(now_s.saturating_sub(600), paid_payload.as_bytes());
    assert!(
        test_stripe
            .verify_webhook(&stale_sig, paid_payload.as_bytes())
            .is_err(),
        "stale >300s Stripe webhook timestamp must fail"
    );
    let fresh_sig = make_sig(now_s, paid_payload.as_bytes());
    let ev = test_stripe
        .verify_webhook(&fresh_sig, paid_payload.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(ev.event_id, "evt_paid_1");
    assert_eq!(ev.add_microcents, 25 * 100_000_000);
    assert!(constant_time_eq(b"same-secret", b"same-secret"));
    assert!(!constant_time_eq(b"same-secret", b"diff-secret"));
}

// ============================================================================
// SOLID-014: `solid:supervisor/control` Disabled in Multi-Tenant Workers
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_014_supervisor_control_disabled_in_daemon_workers() {
    let (daemon, _, _) = new_test_daemon("adm-s014");
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "t-supctrl".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["supctrl.example.com".into()],
        ..TenantRecord::default()
    });

    // Component explicitly importing `solid:supervisor/control@0.1.0` MUST fail to instantiate in SolidDaemon!
    let evil_wat = r#"
        (component
          (import "solid:supervisor/control@0.1.0" (instance
            (export "cancel" (func (param "worker-id" u64) (result (result (error string)))))
          ))
        )
    "#;
    let solid = build_test_solid(evil_wat, "evil-supctrl");
    daemon.deploy_release("t-supctrl", solid).await.unwrap();

    let resp = daemon
        .execute_tenant_http("supctrl.example.com", "GET", "/")
        .await;
    let status = resp.status().as_u16();
    let body = String::from_utf8(
        resp.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
    .unwrap();
    assert!(
        status == 500
            || body.contains("solid:supervisor/control")
            || body.contains("Trap(")
            || body.contains("Error("),
        "component importing solid:supervisor/control@0.1.0 must fail instantiation! status={status} body={body}"
    );
    assert!(
        !body.contains("\"outcome\":\"Success\""),
        "component importing solid:supervisor/control@0.1.0 must NEVER succeed! body={body}"
    );
}

// ============================================================================
// SOLID-019 & SOLID-020: Release Cache Isolation, .cwasm HMAC, PATCH/DELETE
//                        Bodies, WS Connection Caps, and CloudFormation Hardening
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_019_and_020_cwasm_hmac_cache_isolation_patch_delete_ws_and_cfn() {
    let (daemon, repo, _) = new_test_daemon("adm-s019");

    // 1. Two tenants deploy identical `.solid` bytes -> release_cache keyed by `(tenant_id, sha256)`!
    let solid = build_test_solid(r#"(module (func (export "run") (nop)))"#, "shared");
    for (tid, dom) in [("t-a19", "a19.example.com"), ("t-b19", "b19.example.com")] {
        daemon.registry.upsert_tenant(TenantRecord {
            tenant_id: tid.into(),
            tier: SubscriptionTier::Starter,
            subscription_active: true,
            domains: vec![dom.into()],
            ..TenantRecord::default()
        });
        daemon.deploy_release(tid, solid.clone()).await.unwrap();
    }
    let sha = daemon
        .registry
        .get_tenant("t-b19")
        .unwrap()
        .active_release_sha256
        .unwrap();

    // 2. S3 `.cwasm` HMAC authentication (`SCW1`): tampering or stripping signature triggers safe recompile!
    let cwasm_raw = repo
        .get_csolid(daemon.target_triple(), daemon.csolid_cache_tag(), &sha)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&cwasm_raw[..4], b"SCW1");
    assert!(daemon.verify_cwasm_cache_entry(&sha, &cwasm_raw).is_some());

    // Tamper 1 byte of the cached `.cwasm` in S3!
    let mut tampered = cwasm_raw.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(daemon.verify_cwasm_cache_entry(&sha, &tampered).is_none());
    // Unsigned raw bytes (without SCW1 prefix) are also rejected!
    assert!(daemon
        .verify_cwasm_cache_entry(&sha, &cwasm_raw[36..])
        .is_none());

    // Write tampered `.cwasm` into S3, clear local LRU, and execute Tenant B -> safely detects bad HMAC,
    // recompiles cleanly from `entry.wasm` (incrementing `jit_compilations`), and returns 200 OK!
    repo.put_csolid(
        daemon.target_triple(),
        daemon.csolid_cache_tag(),
        &sha,
        Bytes::from(tampered),
    )
    .await
    .unwrap();
    daemon.clear_release_cache();
    let jit_before = daemon.jit_compilation_count();
    let r_recovered = daemon.execute_tenant_http("b19.example.com", "GET", "/").await;
    assert_eq!(r_recovered.status().as_u16(), 200);
    assert_eq!(daemon.jit_compilation_count(), jit_before + 1);

    // 3. PATCH and DELETE request bodies are preserved through `handle_http_with_peer` (SOLID-020)!
    let (addr, srv) = spawn_daemon_http(daemon.clone(), IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
    let _ = daemon.registry.drain_usage_deltas();
    let body_50k = "x".repeat(50_000);
    let patch_req = format!(
        "PATCH /item/1 HTTP/1.1\r\nHost: b19.example.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_50k}",
        body_50k.len()
    );
    let (st_patch, _, _) = raw_http_request(addr, patch_req.as_bytes()).await;
    assert_eq!(st_patch, 200);
    let deltas_patch = daemon.registry.drain_usage_deltas();
    let patch_fuel = deltas_patch
        .iter()
        .find(|d| d.tenant_id == "t-b19")
        .unwrap()
        .fuel_consumed;
    assert!(
        patch_fuel >= 500_000,
        "expected PATCH 50 KB body to be preserved and metered (io_fuel >= 500k), got {patch_fuel}"
    );

    let del_req = format!(
        "DELETE /item/1 HTTP/1.1\r\nHost: b19.example.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_50k}",
        body_50k.len()
    );
    let (st_del, _, _) = raw_http_request(addr, del_req.as_bytes()).await;
    assert_eq!(st_del, 200);
    let deltas_del = daemon.registry.drain_usage_deltas();
    let del_fuel = deltas_del
        .iter()
        .find(|d| d.tenant_id == "t-b19")
        .unwrap()
        .fuel_consumed;
    assert!(
        del_fuel >= 500_000,
        "expected DELETE 50 KB body to be preserved and metered (io_fuel >= 500k), got {del_fuel}"
    );

    // Oversized PATCH > 8 MiB also returns 413!
    let huge = MAX_TENANT_REQUEST_BODY_BYTES + 100;
    let mut big_patch = format!(
        "PATCH /item/1 HTTP/1.1\r\nHost: b19.example.com\r\nContent-Length: {huge}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    big_patch.resize(big_patch.len() + huge, b'Z');
    let (st_big_patch, _, _) = raw_http_request(addr, &big_patch).await;
    assert_eq!(st_big_patch, 413);
    srv.abort();

    // 4. WebSocket connection cap enforces MAX_WS_CONNS_PER_TENANT (256) cleanly!
    let hub = solid_daemon::ws::WsHub::new();
    let mut rxs = Vec::new();
    for i in 0..256 {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        assert!(hub.try_register("t-wscap", &format!("c-{i}"), tx).is_ok());
        rxs.push(rx);
    }
    let (tx_over, _rx_over) = tokio::sync::mpsc::channel(1);
    assert!(
        hub.try_register("t-wscap", "c-overflow", tx_over).is_err(),
        "257th WS connection for the same tenant must be rejected"
    );

    // 5. CloudFormation template security invariants (`deploy/cloudformation.yaml`)!
    let cfn = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/cloudformation.yaml"),
    )
    .expect("read cloudformation.yaml");
    assert!(cfn.contains("AWS::SecretsManager::Secret"));
    assert!(cfn.contains("SolidVnetTaskRole"));
    assert!(cfn.contains("SolidStackVolumesBucket"));
    assert!(cfn.contains("TimeToLiveSpecification:"));
    assert!(cfn.contains("Value: 'false'"), "ALB stickiness must be disabled");
    assert!(
        !cfn.contains("FromPort: 443, ToPort: 443, CidrIp: 0.0.0.0/0"),
        "ALB port 443 must not be open to 0.0.0.0/0"
    );
    assert!(
        !cfn.contains("Value: !Ref AdminApiToken"),
        "AdminApiToken must not be passed in plaintext ECS Environment"
    );
    assert!(
        !cfn.contains("Value: !Ref EgressSharedSecret"),
        "EgressSharedSecret must not be passed in plaintext ECS Environment"
    );
    assert!(
        !cfn.contains("Value: !Ref VnetSharedSecret"),
        "VnetSharedSecret must not be passed in plaintext ECS Environment"
    );
}

// ============================================================================
// Adversarial Re-Audit Pass 1 Regressions (Mock DynamoDB Cluster Harness)
// ============================================================================

#[derive(Default)]
struct MockDynamoState {
    items: std::collections::HashMap<(String, String), serde_json::Value>,
    /// If set, `GetItem` returns empty `{}` for `CRED#<id>` while keeping the row in `items`
    /// so `PutItem(attribute_not_exists(pk))` exercises the concurrent cross-replica race!
    hide_cred_on_get: Option<String>,
    /// If set, mutates `ACCOUNT#<id>` by adding `delta_microcents` once right before evaluating
    /// `TransactWriteItems` to simulate a concurrent Stripe webhook racing on CAS!
    inject_account_cas_bump: Option<(String, u64)>,
    /// If true, fails the next `TransactWriteItems` targeting a `STACK#` item with HTTP 500.
    fail_next_stack_tx: bool,
    /// If true, `Query` against `sk-pk-index` returns `ValidationException` (simulating a
    /// pre-migration table or backfilling GSI during a zero-downtime rolling deploy).
    disable_sk_pk_index: bool,
    /// If true, all write operations (`PutItem`, `UpdateItem`, `DeleteItem`, `TransactWriteItems`)
    /// fail with HTTP 500 `InternalServerError` (`SOLID-006`).
    fail_all_writes: bool,
    /// If set, adds `delta` bytes to `STORAGE#<prefix>` right before evaluating a
    /// `TransactWriteItems` containing a `STORAGE#` update (`SOLID-008` race test).
    inject_storage_add_before_tx: Option<(String, i64)>,
    /// If set, atomically debits `delta_microcents` from `BALANCE#<account_id>` right before
    /// evaluating the next `TransactWriteItems` (simulates a concurrent overage debit racing
    /// with a Stripe top-up, Stripe refund, or `update_account_cas`!).
    inject_balance_debit_before_tx: Option<(String, u64)>,
    get_item_count: usize,
    query_count: usize,
    scan_count: usize,
    transact_write_count: usize,
    consistent_read_count: usize,
    account_get_count: usize,
    account_put_count: usize,
    balance_get_count: usize,
    balance_update_count: usize,
    control_version_bump_count: usize,
    last_queried_sks: Vec<String>,
}

async fn spawn_mock_dynamodb() -> (
    solid_hosted_dynamodb::ControlPlaneStore,
    Arc<std::sync::Mutex<MockDynamoState>>,
    tokio::task::JoinHandle<()>,
) {
    use http_body_util::Full;

    let state = Arc::new(std::sync::Mutex::new(MockDynamoState::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st_srv = state.clone();

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = st_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let st = st.clone();
                    async move {
                        let target = req
                            .headers()
                            .get("x-amz-target")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|b| b.to_bytes())
                            .unwrap_or_default();
                        let payload: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or_default();

                        let (status, resp_json) = handle_mock_ddb_op(&st, &target, &payload);
                        let resp = hyper::Response::builder()
                            .status(status)
                            .header("content-type", "application/x-amz-json-1.0")
                            .body(Full::new(Bytes::from(resp_json.to_string())))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let creds = aws_sdk_dynamodb::config::Credentials::new(
        "test-ak",
        "test-sk",
        None,
        None,
        "mock-ddb",
    );
    let cfg = aws_sdk_dynamodb::Config::builder()
        .behavior_version_latest()
        .region(aws_sdk_dynamodb::config::Region::new("eu-west-1"))
        .credentials_provider(creds)
        .endpoint_url(format!("http://{addr}"))
        .build();
    let client = aws_sdk_dynamodb::Client::from_conf(cfg);
    let cipher = solid_hosted_common::SecretsCipher::from_key_material(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    .unwrap();
    let store = solid_hosted_dynamodb::ControlPlaneStore::new(client, "test-ctrl".to_string())
        .with_secrets_cipher(Some(Arc::new(cipher)));
    (store, state, handle)
}

fn ddb_key(obj: &serde_json::Value) -> (String, String) {
    let pk = obj["pk"]["S"].as_str().unwrap_or("").to_string();
    let sk = obj["sk"]["S"].as_str().unwrap_or("").to_string();
    (pk, sk)
}

fn eval_ddb_condition(
    existing: Option<&serde_json::Value>,
    cond: Option<&str>,
    eav: Option<&serde_json::Value>,
) -> bool {
    let Some(expr) = cond else {
        return true;
    };
    match expr {
        "attribute_not_exists(pk)" => existing.is_none(),
        "attribute_exists(pk)" => existing.is_some(),
        "attribute_exists(pk) AND size_bytes = :expected_size" => match existing {
            None => false,
            Some(row) => {
                let want = eav.and_then(|m| m[":expected_size"]["N"].as_str());
                row["size_bytes"]["N"].as_str() == want
            }
        },
        "attribute_exists(pk) AND attribute_not_exists(size_bytes)" => match existing {
            None => false,
            Some(row) => row.get("size_bytes").is_none(),
        },
        "attribute_exists(pk) AND bytes >= :abs_delta" => match existing {
            None => false,
            Some(row) => {
                let cur: i64 = row
                    .get("bytes")
                    .and_then(|v| v["N"].as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let need: i64 = eav
                    .and_then(|m| m[":abs_delta"]["N"].as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                cur >= need
            }
        },
        "attribute_not_exists(bytes) OR bytes <= :abs_delta" => match existing {
            None => true,
            Some(row) => match row.get("bytes").and_then(|v| v["N"].as_str()) {
                None => true,
                Some(s) => {
                    let cur: i64 = s.parse().unwrap_or(0);
                    let max_b: i64 = eav
                        .and_then(|m| m[":abs_delta"]["N"].as_str())
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    cur <= max_b
                }
            },
        },
        "attribute_not_exists(pk) OR tenant_id = :tid" => match existing {
            None => true,
            Some(row) => {
                let want = eav.and_then(|m| m[":tid"]["S"].as_str());
                row["tenant_id"]["S"].as_str() == want
            }
        },
        "tenant_id = :tid" => match existing {
            None => false,
            Some(row) => {
                let want = eav.and_then(|m| m[":tid"]["S"].as_str());
                row["tenant_id"]["S"].as_str() == want
            }
        },
        "attribute_exists(pk) AND record_json = :expected_json" => match existing {
            None => false,
            Some(row) => {
                let want = eav.and_then(|m| m[":expected_json"]["S"].as_str());
                row["record_json"]["S"].as_str() == want
            }
        },
        "attribute_exists(pk) AND prepaid_microcents >= :amt" => match existing {
            None => false,
            Some(row) => {
                let cur: u64 = row
                    .get("prepaid_microcents")
                    .and_then(|v| v["N"].as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let need: u64 = eav
                    .and_then(|m| m[":amt"]["N"].as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                cur >= need
            }
        },
        "attribute_exists(pk) AND prepaid_microcents <= :amt" => match existing {
            None => false,
            Some(row) => {
                let cur: u64 = row
                    .get("prepaid_microcents")
                    .and_then(|v| v["N"].as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let max_amt: u64 = eav
                    .and_then(|m| m[":amt"]["N"].as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                cur <= max_amt
            }
        },
        _ => true,
    }
}

fn apply_mock_update(
    items: &mut HashMap<(String, String), serde_json::Value>,
    key: (String, String),
    expr: &str,
    eav: Option<&serde_json::Value>,
) -> serde_json::Value {
    let row = items.entry(key.clone()).or_insert_with(|| {
        serde_json::json!({
            "pk": { "S": key.0 },
            "sk": { "S": key.1 }
        })
    });
    let Some(eav) = eav else {
        return row.clone();
    };
    let mut rest = expr.trim();
    while !rest.is_empty() {
        if let Some(after_add) = rest.strip_prefix("ADD ") {
            let (clause, next_rest) = match after_add.find(" SET ") {
                Some(idx) => (&after_add[..idx], after_add[idx + 1..].trim()),
                None => (after_add, ""),
            };
            for part in clause.split(',') {
                let toks: Vec<&str> = part.split_whitespace().collect();
                if toks.len() == 2 {
                    let attr = toks[0];
                    let val_key = toks[1];
                    let delta: i64 = eav[val_key]["N"]
                        .as_str()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let cur: i64 = row
                        .get(attr)
                        .and_then(|v| v["N"].as_str())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    row[attr] = serde_json::json!({ "N": (cur + delta).to_string() });
                }
            }
            rest = next_rest;
        } else if let Some(after_set) = rest.strip_prefix("SET ") {
            let (clause, next_rest) = match after_set.find(" ADD ") {
                Some(idx) => (&after_set[..idx], after_set[idx + 1..].trim()),
                None => (after_set, ""),
            };
            for part in clause.split(',') {
                if let Some((lhs, rhs)) = part.split_once('=') {
                    let attr = lhs.trim();
                    let rhs_trimmed = rhs.trim();
                    let toks: Vec<&str> = rhs_trimmed.split_whitespace().collect();
                    if toks.len() == 3 && (toks[1] == "+" || toks[1] == "-") {
                        let base_attr = toks[0];
                        let val_key = toks[2];
                        let cur: u64 = row
                            .get(base_attr)
                            .and_then(|v| v["N"].as_str())
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let operand: u64 = eav[val_key]["N"]
                            .as_str()
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let next = if toks[1] == "+" {
                            cur.saturating_add(operand)
                        } else {
                            cur.saturating_sub(operand)
                        };
                        row[attr] = serde_json::json!({ "N": next.to_string() });
                    } else if let Some(val) = eav.get(rhs_trimmed) {
                        row[attr] = val.clone();
                    }
                }
            }
            rest = next_rest;
        } else {
            break;
        }
    }
    row.clone()
}

fn handle_mock_ddb_op(
    state: &Arc<std::sync::Mutex<MockDynamoState>>,
    target: &str,
    payload: &serde_json::Value,
) -> (u16, serde_json::Value) {
    let mut guard = state.lock().unwrap();
    if target.ends_with(".GetItem") {
        guard.get_item_count += 1;
        if payload["ConsistentRead"].as_bool() == Some(true) {
            guard.consistent_read_count += 1;
        }
        let key = ddb_key(&payload["Key"]);
        if key.1 == "ACCOUNT" {
            guard.account_get_count += 1;
        } else if key.1 == solid_hosted_dynamodb::BALANCE_SK {
            guard.balance_get_count += 1;
        }
        if let Some(ref hide_id) = guard.hide_cred_on_get {
            if key.0 == format!("CRED#{hide_id}") {
                return (200, serde_json::json!({}));
            }
        }
        return match guard.items.get(&key) {
            Some(item) => (200, serde_json::json!({ "Item": item })),
            None => (200, serde_json::json!({})),
        };
    }
    if target.ends_with(".PutItem") {
        if guard.fail_all_writes {
            return (
                500,
                serde_json::json!({
                    "__type": "com.amazonaws.dynamodb.v20120810#InternalServerError",
                    "message": "simulated DynamoDB PutItem outage"
                }),
            );
        }
        let item = payload["Item"].clone();
        let key = ddb_key(&item);
        let cond = payload["ConditionExpression"].as_str();
        let eav = payload.get("ExpressionAttributeValues");
        if !eval_ddb_condition(guard.items.get(&key), cond, eav) {
            return (
                400,
                serde_json::json!({
                    "__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
                    "message": "The conditional request failed"
                }),
            );
        }
        if key.1 == "ACCOUNT" {
            guard.account_put_count += 1;
        }
        guard.items.insert(key, item);
        return (200, serde_json::json!({}));
    }
    if target.ends_with(".DeleteItem") {
        if guard.fail_all_writes {
            return (
                500,
                serde_json::json!({
                    "__type": "com.amazonaws.dynamodb.v20120810#InternalServerError",
                    "message": "simulated DynamoDB DeleteItem outage"
                }),
            );
        }
        let key = ddb_key(&payload["Key"]);
        let cond = payload["ConditionExpression"].as_str();
        let eav = payload.get("ExpressionAttributeValues");
        if !eval_ddb_condition(guard.items.get(&key), cond, eav) {
            return (
                400,
                serde_json::json!({
                    "__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
                    "message": "The conditional request failed"
                }),
            );
        }
        let old = guard.items.remove(&key);
        if payload["ReturnValues"].as_str() == Some("ALL_OLD") {
            if let Some(attrs) = old {
                return (200, serde_json::json!({ "Attributes": attrs }));
            }
        }
        return (200, serde_json::json!({}));
    }
    if target.ends_with(".UpdateItem") {
        if guard.fail_all_writes {
            return (
                500,
                serde_json::json!({
                    "__type": "com.amazonaws.dynamodb.v20120810#InternalServerError",
                    "message": "simulated DynamoDB UpdateItem outage"
                }),
            );
        }
        let key = ddb_key(&payload["Key"]);
        let cond = payload["ConditionExpression"].as_str();
        let expr = payload["UpdateExpression"].as_str().unwrap_or("");
        let eav = payload.get("ExpressionAttributeValues");
        if key.0 == solid_hosted_dynamodb::CONTROL_VERSION_PK
            && key.1 == solid_hosted_dynamodb::CONTROL_VERSION_SK
        {
            guard.control_version_bump_count += 1;
        } else if key.1 == solid_hosted_dynamodb::BALANCE_SK {
            guard.balance_update_count += 1;
        }
        if !eval_ddb_condition(guard.items.get(&key), cond, eav) {
            return (
                400,
                serde_json::json!({
                    "__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
                    "message": "The conditional request failed"
                }),
            );
        }
        let new_row = apply_mock_update(&mut guard.items, key, expr, eav);
        if payload["ReturnValues"].as_str() == Some("ALL_NEW") {
            return (200, serde_json::json!({ "Attributes": new_row }));
        }
        return (200, serde_json::json!({}));
    }
    if target.ends_with(".Query") {
        guard.query_count += 1;
        if payload["ConsistentRead"].as_bool() == Some(true) {
            guard.consistent_read_count += 1;
        }
        let idx = payload["IndexName"].as_str().unwrap_or("");
        let eav = payload.get("ExpressionAttributeValues");
        if idx == solid_hosted_dynamodb::SK_PK_INDEX_NAME {
            if guard.disable_sk_pk_index {
                return (
                    400,
                    serde_json::json!({
                        "__type": "com.amazonaws.dynamodb.v20120810#ValidationException",
                        "message": "The table does not have the specified index: sk-pk-index"
                    }),
                );
            }
            let want_sk = eav.and_then(|m| m[":sk"]["S"].as_str()).unwrap_or("");
            let want_pkp = eav.and_then(|m| m[":pkp"]["S"].as_str());
            guard.last_queried_sks.push(want_sk.to_string());
            let mut out = Vec::new();
            for row in guard.items.values() {
                let sk = row["sk"]["S"].as_str().unwrap_or("");
                let pk = row["pk"]["S"].as_str().unwrap_or("");
                if sk == want_sk && want_pkp.map(|p| pk.starts_with(p)).unwrap_or(true) {
                    out.push(row.clone());
                }
            }
            return (200, serde_json::json!({ "Items": out }));
        }
        let want_pk = eav.and_then(|m| m[":pk"]["S"].as_str()).unwrap_or("");
        let mut out = Vec::new();
        for row in guard.items.values() {
            if row["pk"]["S"].as_str() == Some(want_pk) {
                out.push(row.clone());
            }
        }
        return (200, serde_json::json!({ "Items": out }));
    }
    if target.ends_with(".Scan") {
        guard.scan_count += 1;
        if payload["ConsistentRead"].as_bool() == Some(true) {
            guard.consistent_read_count += 1;
        }
        let filter = payload["FilterExpression"].as_str().unwrap_or("");
        let eav = payload.get("ExpressionAttributeValues");
        let mut out = Vec::new();
        for row in guard.items.values() {
            let sk = row["sk"]["S"].as_str().unwrap_or("");
            let matches = if filter.is_empty() {
                true
            } else if filter.starts_with("sk IN (") {
                eav.and_then(|m| m.as_object())
                    .map(|obj| obj.values().any(|v| v["S"].as_str() == Some(sk)))
                    .unwrap_or(false)
            } else if let Some((_, rhs)) = filter.split_once('=') {
                let var = rhs.trim();
                eav.and_then(|m| m[var]["S"].as_str()) == Some(sk)
            } else {
                true
            };
            if matches {
                out.push(row.clone());
            }
        }
        return (200, serde_json::json!({ "Items": out }));
    }
    if target.ends_with(".TransactWriteItems") {
        guard.transact_write_count += 1;
        if guard.fail_all_writes {
            return (
                500,
                serde_json::json!({
                    "__type": "com.amazonaws.dynamodb.v20120810#InternalServerError",
                    "message": "simulated DynamoDB TransactWriteItems outage"
                }),
            );
        }
        let Some(tx_items) = payload["TransactItems"].as_array() else {
            return (400, serde_json::json!({ "message": "missing TransactItems" }));
        };
        if guard.fail_next_stack_tx
            && tx_items.iter().any(|ti| {
                ti["Put"]["Item"]["pk"]["S"]
                    .as_str()
                    .map(|s| s.starts_with("STACK#"))
                    .unwrap_or(false)
            })
        {
            guard.fail_next_stack_tx = false;
            return (
                400,
                serde_json::json!({
                    "__type": "com.amazonaws.dynamodb.v20120810#ValidationException",
                    "message": "simulated non-retryable stack commit failure"
                }),
            );
        }
        if let Some((bump_acc_id, bump_delta)) = guard.inject_account_cas_bump.take() {
            let acc_key = (format!("ACCOUNT#{bump_acc_id}"), "ACCOUNT".to_string());
            if let Some(row) = guard.items.get_mut(&acc_key) {
                if let Some(raw_json) = row["record_json"]["S"].as_str() {
                    if let Ok(mut acc) = serde_json::from_str::<AccountRecord>(raw_json) {
                        acc.prepaid_microcents = acc.prepaid_microcents.saturating_add(bump_delta);
                        row["record_json"] =
                            serde_json::json!({ "S": serde_json::to_string(&acc).unwrap() });
                    }
                }
            }
            let bal_key = (
                format!("BALANCE#{bump_acc_id}"),
                solid_hosted_dynamodb::BALANCE_SK.to_string(),
            );
            if let Some(bal_row) = guard.items.get_mut(&bal_key) {
                let cur: u64 = bal_row
                    .get("prepaid_microcents")
                    .and_then(|v| v["N"].as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                bal_row["prepaid_microcents"] =
                    serde_json::json!({ "N": cur.saturating_add(bump_delta).to_string() });
            }
        }
        if let Some((debit_acc_id, debit_amt)) = guard.inject_balance_debit_before_tx.take() {
            let bal_key = (
                format!("BALANCE#{debit_acc_id}"),
                solid_hosted_dynamodb::BALANCE_SK.to_string(),
            );
            if let Some(bal_row) = guard.items.get_mut(&bal_key) {
                let cur: u64 = bal_row
                    .get("prepaid_microcents")
                    .and_then(|v| v["N"].as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                bal_row["prepaid_microcents"] =
                    serde_json::json!({ "N": cur.saturating_sub(debit_amt).to_string() });
            }
        }
        if let Some((storage_prefix, add_bytes)) = guard.inject_storage_add_before_tx.take() {
            let key = (format!("STORAGE#{storage_prefix}"), "BYTES".to_string());
            let eav = serde_json::json!({ ":d": { "N": add_bytes.to_string() } });
            apply_mock_update(&mut guard.items, key, "ADD bytes :d", Some(&eav));
        }

        let mut reasons = Vec::with_capacity(tx_items.len());
        let mut any_failed = false;
        for ti in tx_items {
            if let Some(put) = ti.get("Put") {
                let key = ddb_key(&put["Item"]);
                let ok = eval_ddb_condition(
                    guard.items.get(&key),
                    put["ConditionExpression"].as_str(),
                    put.get("ExpressionAttributeValues"),
                );
                if !ok {
                    any_failed = true;
                    reasons.push(serde_json::json!({ "Code": "ConditionalCheckFailed" }));
                } else {
                    reasons.push(serde_json::json!({ "Code": "None" }));
                }
            } else if let Some(del) = ti.get("Delete") {
                let key = ddb_key(&del["Key"]);
                let ok = eval_ddb_condition(
                    guard.items.get(&key),
                    del["ConditionExpression"].as_str(),
                    del.get("ExpressionAttributeValues"),
                );
                if !ok {
                    any_failed = true;
                    reasons.push(serde_json::json!({ "Code": "ConditionalCheckFailed" }));
                } else {
                    reasons.push(serde_json::json!({ "Code": "None" }));
                }
            } else if let Some(upd) = ti.get("Update") {
                let key = ddb_key(&upd["Key"]);
                let ok = eval_ddb_condition(
                    guard.items.get(&key),
                    upd["ConditionExpression"].as_str(),
                    upd.get("ExpressionAttributeValues"),
                );
                if !ok {
                    any_failed = true;
                    reasons.push(serde_json::json!({ "Code": "ConditionalCheckFailed" }));
                } else {
                    reasons.push(serde_json::json!({ "Code": "None" }));
                }
            } else {
                reasons.push(serde_json::json!({ "Code": "None" }));
            }
        }
        if any_failed {
            return (
                400,
                serde_json::json!({
                    "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
                    "Message": "Transaction cancelled",
                    "CancellationReasons": reasons
                }),
            );
        }
        for ti in tx_items {
            if let Some(put) = ti.get("Put") {
                let item = put["Item"].clone();
                let key = ddb_key(&item);
                if key.1 == "ACCOUNT" {
                    guard.account_put_count += 1;
                }
                guard.items.insert(key, item);
            } else if let Some(del) = ti.get("Delete") {
                guard.items.remove(&ddb_key(&del["Key"]));
            } else if let Some(upd) = ti.get("Update") {
                let key = ddb_key(&upd["Key"]);
                if key.1 == solid_hosted_dynamodb::BALANCE_SK {
                    guard.balance_update_count += 1;
                }
                let expr = upd["UpdateExpression"].as_str().unwrap_or("");
                let eav = upd.get("ExpressionAttributeValues");
                apply_mock_update(&mut guard.items, key, expr, eav);
            }
        }
        return (200, serde_json::json!({}));
    }
    (200, serde_json::json!({}))
}

fn new_cluster_replica(
    store: solid_hosted_dynamodb::ControlPlaneStore,
    stripe_webhook_secret: Option<&str>,
) -> SolidDaemon {
    let mut daemon = SolidDaemon::new(
        DaemonConfig {
            admin_token: "adm-cluster".into(),
            vnet_shared_secret: "vnet-cluster-secret-1234".into(),
            bastion_egress_secret: "egress-cluster-secret-5678".into(),
            ..DaemonConfig::default()
        },
        TenantRegistry::new(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        Some(store),
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();
    if let Some(wh) = stripe_webhook_secret {
        daemon.stripe = solid_daemon::stripe::StripeClient::new(
            Some("sk_test_cluster".into()),
            Some(wh.to_string()),
            "https://solid.grexie.com".into(),
        );
    }
    daemon
}

fn build_es256_attestation_object(
    rp_id: &str,
    cred_id: &[u8],
    vk: &p256::ecdsa::VerifyingKey,
) -> Vec<u8> {
    let point = vk.to_encoded_point(false);
    let x = point.x().unwrap();
    let y = point.y().unwrap();
    // Minimal CBOR COSE_Key map (5 pairs): {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: bstr(x), -3: bstr(y)}
    let mut cose = Vec::new();
    cose.push(0xa5); // map(5)
    cose.extend_from_slice(&[0x01, 0x02]); // 1: 2
    cose.extend_from_slice(&[0x03, 0x26]); // 3: -7
    cose.extend_from_slice(&[0x20, 0x01]); // -1: 1
    cose.extend_from_slice(&[0x21, 0x58, 0x20]); // -2: bytes(32)
    cose.extend_from_slice(x);
    cose.extend_from_slice(&[0x22, 0x58, 0x20]); // -3: bytes(32)
    cose.extend_from_slice(y);

    let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
    auth_data.push(0x45); // UP (0x01) | UV (0x04) | AT (0x40)
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose);

    // CBOR map(1): {"authData": bstr(auth_data)}
    let mut att = vec![0xa1, 0x68];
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pass1_solid_012_cross_replica_challenge_replay_and_zero_premature_session_on_409() {
    use p256::ecdsa::signature::Signer as _;

    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica_a = new_cluster_replica(store.clone(), None);
    let replica_b = new_cluster_replica(store.clone(), None);

    // Seed an existing Passkey user in DynamoDB for login replay testing.
    let sk_login = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let pub_hex = hex::encode(sk_login.verifying_key().to_encoded_point(false).as_bytes());
    let login_cred_id = B64U.encode(b"pass1-login-cred-1");
    let org = AccountRecord {
        account_id: "org_p1_auth".into(),
        handle: "P1 Auth".into(),
        billing_mode: BillingMode::Payg,
        paid_app_slots: 0,
        prepaid_microcents: 0,
        owned_tenants: vec![],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    let user = OrgUser {
        user_id: "usr_p1_auth".into(),
        org_id: "org_p1_auth".into(),
        username: "alice".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    let cred = PasskeyCredential {
        credential_id: login_cred_id.clone(),
        account_id: "org_p1_auth".into(),
        user_id: "usr_p1_auth".into(),
        alg: -7,
        public_key_hex: pub_hex,
        sign_count: 1,
        label: "Touch ID".into(),
        created_at_epoch_s: 1,
    };
    store.save_account(&org).await.unwrap();
    store.save_user(&user).await.unwrap();
    assert!(store.create_credential(&cred).await.unwrap());

    // (a) Replica A generates login challenge -> cleared from Replica A RAM, stored in DynamoDB.
    //     Replica B consumes it (200). Replaying the exact same challenge on Replica A MUST fail with 401!
    let opts_resp = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/auth/login/options",
        &hyper::HeaderMap::new(),
        Bytes::from_static(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(opts_resp.status(), 200);
    let opts_json: serde_json::Value =
        serde_json::from_slice(&opts_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let challenge = opts_json["challenge"].as_str().unwrap().to_string();

    // Replica A MUST NOT hold a stale copy of the challenge in local RAM!
    assert!(replica_a.passkey.snapshot_stored_challenge(&challenge, false).is_none());

    let client_data = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": "https://solid.grexie.com"
    })
    .to_string();
    let mut auth_data = Sha256::digest(replica_a.passkey.rp_id().as_bytes()).to_vec();
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&2u32.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
    let sig: p256::ecdsa::DerSignature = sk_login.sign(&signed);
    let login_payload = serde_json::json!({
        "challenge": challenge,
        "id": login_cred_id,
        "client_data_json": B64U.encode(client_data.as_bytes()),
        "authenticator_data": B64U.encode(&auth_data),
        "signature": B64U.encode(sig.as_bytes()),
    })
    .to_string();

    // Replica B consumes challenge and succeeds with 200.
    let ok_b = api::maybe_handle_platform_route(
        &replica_b,
        &hyper::Method::POST,
        "/api/auth/login/verify",
        &hyper::HeaderMap::new(),
        Bytes::from(login_payload.clone()),
    )
    .await
    .unwrap();
    assert_eq!(ok_b.status(), 200);

    // Replaying on Replica A (the generator replica!) MUST be rejected with 401!
    let replay_a = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/auth/login/verify",
        &hyper::HeaderMap::new(),
        Bytes::from(login_payload),
    )
    .await
    .unwrap();
    assert_eq!(replay_a.status(), 401);

    // (b) Duplicate credential_id conflict on `save_credential_unique` returns 409 AND leaves ZERO
    //     local session / user / account in Replica A's RAM!
    let reg_opts = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/auth/register/options",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"org_name":"Race Org","username":"racer"}"#),
    )
    .await
    .unwrap();
    assert_eq!(reg_opts.status(), 200);
    let reg_opts_json: serde_json::Value =
        serde_json::from_slice(&reg_opts.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let reg_challenge = reg_opts_json["challenge"].as_str().unwrap().to_string();
    assert!(replica_a
        .passkey
        .snapshot_stored_challenge(&reg_challenge, true)
        .is_none());

    // Simulate concurrent race: `login_cred_id` already exists in DynamoDB, hide it from pre-check
    // `GetItem` so `save_credential_unique` hits `ConditionalCheckFailedException` -> 409!
    ddb_state.lock().unwrap().hide_cred_on_get = Some(login_cred_id.clone());

    let reg_client_data = serde_json::json!({
        "type": "webauthn.create",
        "challenge": reg_challenge,
        "origin": "https://solid.grexie.com"
    })
    .to_string();
    let att_obj = build_es256_attestation_object(
        replica_a.passkey.rp_id(),
        b"pass1-login-cred-1",
        sk_login.verifying_key(),
    );
    let reg_verify_body = serde_json::json!({
        "challenge": reg_challenge,
        "id": login_cred_id,
        "client_data_json": B64U.encode(reg_client_data.as_bytes()),
        "attestation_object": B64U.encode(&att_obj),
        "label": "Duplicate Key"
    })
    .to_string();

    let conflict_resp = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/auth/register/verify",
        &hyper::HeaderMap::new(),
        Bytes::from(reg_verify_body),
    )
    .await
    .unwrap();
    assert_eq!(conflict_resp.status(), 409);
    // ZERO cookie set AND ZERO local credential / account / session minted in Replica A!
    assert!(conflict_resp.headers().get("set-cookie").is_none());
    assert!(replica_a.accounts.get_credential(&login_cred_id).is_none());
    assert!(replica_a.accounts.list_accounts().is_empty());
    assert_eq!(replica_a.accounts.session_count(), 0);

    ddb_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pass1_solid_013_org_db_limit_cold_replica_stripe_cas_and_missing_account() {
    use solid_hosted_common::BYTES_PER_MB;

    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let wh_secret = "whsec_pass1_cluster";
    let cold_replica = new_cluster_replica(store.clone(), Some(wh_secret));

    // (a) Org DB 10 MiB cap regression fixed: org-owned app with tenant prepaid=0 & org prepaid=$5
    //     MUST unlock paid storage tier (> 10 MiB), AND update immediately on live top-up!
    let org_db = AccountRecord {
        account_id: "org_p1_db".into(),
        handle: "Org DB".into(),
        billing_mode: BillingMode::Payg,
        paid_app_slots: 1,
        prepaid_microcents: 0,
        owned_tenants: vec!["app_p1_db".into()],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    cold_replica.accounts.upsert_account(org_db.clone());
    let tenant_db = TenantRecord {
        tenant_id: "app_p1_db".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        owner_account_id: Some("org_p1_db".into()),
        domains: vec!["db-p1.grexie.dev".into()],
        ..TenantRecord::default()
    };
    assert_eq!(
        cold_replica.effective_db_storage_limit_for_tenant(&tenant_db),
        10 * BYTES_PER_MB
    );
    let mut topped_org = org_db;
    topped_org.prepaid_microcents = 500_000_000; // $5.00 org balance
    cold_replica.accounts.upsert_account(topped_org);
    assert_eq!(
        cold_replica.effective_db_storage_limit_for_tenant(&tenant_db),
        SubscriptionTier::Starter.quotas().db_max_storage_bytes,
        "org prepaid balance must unlock Starter DB storage above 10 MiB!"
    );

    // (b) Cold-replica Stripe webhook: seed `org_cold` ONLY in DynamoDB (NOT in cold_replica RAM!)
    let cold_org = AccountRecord {
        account_id: "org_cold".into(),
        handle: "Cold Org".into(),
        billing_mode: BillingMode::Payg,
        paid_app_slots: 0,
        prepaid_microcents: 1_000_000_000, // $10.00 initial
        owned_tenants: vec![],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    store.save_account(&cold_org).await.unwrap();
    assert!(cold_replica.accounts.get_account("org_cold").is_none());

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sign_wh = |body: &str| -> hyper::HeaderMap {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<Sha256>::new_from_slice(wh_secret.as_bytes()).unwrap();
        mac.update(format!("{now_s}.").as_bytes());
        mac.update(body.as_bytes());
        let sig = format!("t={now_s},v1={}", hex::encode(mac.finalize().into_bytes()));
        let mut h = hyper::HeaderMap::new();
        h.insert("stripe-signature", HeaderValue::from_str(&sig).unwrap());
        h
    };

    // 1. First delivery ($25 top-up) on cold replica hydrates from DynamoDB & commits atomically ($10 + $25 = $35)!
    let ev1_body = serde_json::json!({
        "id": "evt_cold_1",
        "type": "checkout.session.completed",
        "data": { "object": {
            "payment_status": "paid",
            "customer": "cus_cold_1",
            "metadata": { "account_id": "org_cold", "kind": "credits", "amount_usd": "25" }
        }}
    })
    .to_string();
    let r1 = api::maybe_handle_platform_route(
        &cold_replica,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_wh(&ev1_body),
        Bytes::from(ev1_body.clone()),
    )
    .await
    .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(
        store.load_account("org_cold").await.unwrap().unwrap().prepaid_microcents,
        3_500_000_000
    );
    assert_eq!(
        cold_replica.accounts.get_account("org_cold").unwrap().prepaid_microcents,
        3_500_000_000
    );

    // 2. Duplicate replay returns 200 duplicate=true and MUST NOT double-credit!
    let r1_dup = api::maybe_handle_platform_route(
        &cold_replica,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_wh(&ev1_body),
        Bytes::from(ev1_body),
    )
    .await
    .unwrap();
    assert_eq!(r1_dup.status(), 200);
    let dup_body = String::from_utf8(
        r1_dup.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
    .unwrap();
    assert!(dup_body.contains("\"duplicate\":true"));
    assert_eq!(
        store.load_account("org_cold").await.unwrap().unwrap().prepaid_microcents,
        3_500_000_000
    );

    // 3. Concurrent CAS conflict: another writer adds $5 ($35 -> $40) right before first CAS attempt
    //    for a $10 webhook -> CAS retries cleanly and lands on exact $50 (zero lost updates)!
    ddb_state.lock().unwrap().inject_account_cas_bump =
        Some(("org_cold".into(), 500_000_000));
    let ev2_body = serde_json::json!({
        "id": "evt_cas_2",
        "type": "checkout.session.completed",
        "data": { "object": {
            "payment_status": "paid",
            "metadata": { "account_id": "org_cold", "kind": "credits", "amount_usd": "10" }
        }}
    })
    .to_string();
    let r2 = api::maybe_handle_platform_route(
        &cold_replica,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_wh(&ev2_body),
        Bytes::from(ev2_body),
    )
    .await
    .unwrap();
    assert_eq!(r2.status(), 200);
    assert_eq!(
        store.load_account("org_cold").await.unwrap().unwrap().prepaid_microcents,
        5_000_000_000
    );

    // 4. Nonexistent account returns 500 and MUST NOT burn `STRIPE_EVENT#` so Stripe can retry safely!
    let ev_missing = serde_json::json!({
        "id": "evt_missing_1",
        "type": "checkout.session.completed",
        "data": { "object": {
            "payment_status": "paid",
            "metadata": { "account_id": "org_does_not_exist_yet", "kind": "credits", "amount_usd": "15" }
        }}
    })
    .to_string();
    let r_miss = api::maybe_handle_platform_route(
        &cold_replica,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_wh(&ev_missing),
        Bytes::from(ev_missing),
    )
    .await
    .unwrap();
    assert_eq!(r_miss.status(), 500);
    assert!(!ddb_state
        .lock()
        .unwrap()
        .items
        .contains_key(&("STRIPE_EVENT#evt_missing_1".into(), "EVENT".into())));

    ddb_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pass1_solid_002_redirect_uri_userinfo_bypass_and_cold_replica_oauth_token() {
    // (a) Strict redirect_uri validation blocks `@` userinfo bypasses, raw HTTPS IPs, and wildcards!
    for bad in [
        "http://localhost:@evil.com/cb",
        "http://localhost@evil.com/cb",
        "http://127.0.0.1:@evil.com/cb",
        "http://[::1]@evil.com/cb",
        "https://good.example@evil.com/cb",
        "http://evil.com/cb",
        "https://169.254.169.254/cb",
        "https://127.0.0.1/cb",
        "https://[::1]/cb",
        "https://metadata.google.internal/cb",
        "https://*.example.com/cb",
        "javascript:alert(1)",
    ] {
        assert!(
            !oauth::is_allowed_redirect_uri(bad),
            "redirect_uri MUST be rejected: {bad}"
        );
    }
    for good in [
        "http://localhost:8765/callback",
        "http://127.0.0.1:3000/cb",
        "http://[::1]:8080/cb",
        "https://claude.ai/api/mcp/auth_callback",
        "vscode://grexie.solid/callback",
    ] {
        assert!(
            oauth::is_allowed_redirect_uri(good),
            "valid redirect_uri MUST be accepted: {good}"
        );
    }

    // (b) Cold-replica `/oauth/token`: Replica A approves code; Cold Replica B (empty RAM!) hydrates
    //     user & org from DynamoDB and exchanges the code cleanly!
    let (store, _ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica_a = new_cluster_replica(store.clone(), None);
    let cold_b = new_cluster_replica(store.clone(), None);

    let (ctx_a, tok_a, _, _) = setup_org_with_owner(&replica_a, "org_oa_cold", "usr_oa_cold", "tim", 1, 0);
    store.save_account(&ctx_a.org).await.unwrap();
    store.save_user(&ctx_a.user).await.unwrap();
    for tok_rec in replica_a
        .accounts
        .list_mcp_tokens_for_user(&ctx_a.user.user_id)
    {
        store.save_mcp_token(&tok_rec).await.unwrap();
    }

    let ip: IpAddr = "198.51.100.44".parse().unwrap();

    // Dynamic registration rejects `http://localhost:@evil.com/cb` with 400!
    let bad_reg = oauth::maybe_handle_oauth_route_with_ip(
        &replica_a,
        &hyper::Method::POST,
        "/oauth/register",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"client_name":"Sneaky","redirect_uris":["http://localhost:@evil.com/cb"]}"#),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(bad_reg.status(), 400);

    // Register valid client on Replica A.
    let reg = oauth::maybe_handle_oauth_route_with_ip(
        &replica_a,
        &hyper::Method::POST,
        "/oauth/register",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(r#"{"client_name":"Agent","redirect_uris":["http://localhost:8765/cb"]}"#),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(reg.status(), 201);
    let reg_json: serde_json::Value =
        serde_json::from_slice(&reg.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let client_id = reg_json["client_id"].as_str().unwrap().to_string();

    let verifier = "pass1-cold-replica-pkce-verifier-0123456789abcdef";
    let challenge = B64U.encode(Sha256::digest(verifier.as_bytes()));
    let mut hdr_a = hyper::HeaderMap::new();
    hdr_a.insert("authorization", HeaderValue::from_str(&format!("Bearer {tok_a}")).unwrap());
    let approve = oauth::maybe_handle_oauth_route_with_ip(
        &replica_a,
        &hyper::Method::POST,
        "/oauth/approve",
        "",
        &hdr_a,
        Bytes::from(
            serde_json::json!({
                "client_id": client_id,
                "redirect_uri": "http://localhost:8765/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256"
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(approve.status(), 200);
    let app_json: serde_json::Value =
        serde_json::from_slice(&approve.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let code = app_json["redirect_to"]
        .as_str()
        .unwrap()
        .split("code=")
        .nth(1)
        .unwrap()
        .to_string();

    // Confirm Cold Replica B has ZERO cached user/account in local RAM before `/oauth/token`!
    assert!(cold_b.accounts.get_user("usr_oa_cold").is_none());
    assert!(cold_b.accounts.get_account("org_oa_cold").is_none());

    let tok_resp = oauth::maybe_handle_oauth_route_with_ip(
        &cold_b,
        &hyper::Method::POST,
        "/oauth/token",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from(format!(
            "grant_type=authorization_code&code={code}&client_id={client_id}&redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fcb&code_verifier={verifier}"
        )),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(tok_resp.status(), 200);
    let tok_json: serde_json::Value =
        serde_json::from_slice(&tok_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(tok_json["access_token"].as_str().unwrap().starts_with("sh_live_"));

    ddb_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pass1_solid_001_stack_lock_rollback_startup_backfill_cfn_sentinel_and_pq006() {
    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let daemon = new_cluster_replica(store.clone(), None);
    let (ctx, _, _, _) = setup_org_with_owner(&daemon, "org_p1_dom", "usr_p1_dom", "tim", 5, 0);

    // (a) Startup backfill creates missing `DOMAIN#` locks for persisted tenants & skips existing collisions!
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "legacy_t1".into(),
        owner_account_id: Some("org_p1_dom".into()),
        subscription_active: true,
        domains: vec!["legacy-one.example.com".into()],
        pending_domains: vec!["legacy-pend.example.com".into()],
        ..TenantRecord::default()
    });
    let count = daemon.backfill_domain_locks().await;
    assert_eq!(count, 2);
    assert!(ddb_state
        .lock()
        .unwrap()
        .items
        .contains_key(&("DOMAIN#legacy-one.example.com".into(), "LOCK".into())));
    assert!(ddb_state
        .lock()
        .unwrap()
        .items
        .contains_key(&("DOMAIN#legacy-pend.example.com".into(), "LOCK".into())));

    // (b) Stack commit failure midway rolls back newly claimed `DOMAIN#` locks & CF SaaS records!
    let solid = build_test_solid(r#"(module (func (export "run") (nop)))"#, "rb");
    let stack_yaml = r#"
name: rb-stack
services:
  web:
    solid: ./web.solid
    domains:
      - rollback-dom.example.com
"#;
    let b64 = base64::engine::general_purpose::STANDARD;
    ddb_state.lock().unwrap().fail_next_stack_tx = true;
    let deploy_call = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "solid_hosted_deploy_stack",
            "arguments": {
                "stack_yaml": stack_yaml,
                "services_artifacts": { "web": { "solid_base64": b64.encode(&solid) } }
            }
        }
    });
    let (_, res) =
        mcp::handle_mcp_jsonrpc(&daemon, &ctx, &serde_json::to_vec(&deploy_call).unwrap()).await;
    assert_eq!(res["result"]["isError"], true);
    // Lock MUST have been released cleanly on rollback!
    assert!(!ddb_state
        .lock()
        .unwrap()
        .items
        .contains_key(&("DOMAIN#rollback-dom.example.com".into(), "LOCK".into())));
    assert!(daemon
        .cloudflare_saas
        .get_record("rollback-dom.example.com")
        .is_none());

    // (c) CloudFormation uses non-empty `UNSET` sentinel for Secrets Manager defaults & Stripe treats UNSET as unconfigured!
    let cfn = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/cloudformation.yaml"),
    )
    .expect("read cloudformation.yaml");
    assert!(cfn.contains("Default: UNSET"));
    assert!(
        !cfn.contains("StripeSecretKey:\n    Type: String\n    NoEcho: true\n    Default: ''"),
        "StripeSecretKey must not default to empty string"
    );
    assert!(solid_daemon::stripe::StripeClient::parse_env_secret("UNSET").is_none());
    assert!(solid_daemon::stripe::StripeClient::parse_env_secret("unset").is_none());
    assert!(solid_daemon::stripe::StripeClient::parse_env_secret("   ").is_none());
    assert_eq!(
        solid_daemon::stripe::StripeClient::parse_env_secret("sk_live_abc").as_deref(),
        Some("sk_live_abc")
    );

    // (d) PQ-006: rustls `aws_lc_rs` crypto provider enables hybrid post-quantum X25519MLKEM768!
    let pq_provider = rustls::crypto::aws_lc_rs::default_provider();
    assert!(
        pq_provider
            .kx_groups
            .iter()
            .any(|g| format!("{:?}", g.name()).contains("X25519MLKEM768")),
        "expected aws-lc-rs provider to support TLS 1.3 hybrid PQ X25519MLKEM768"
    );

    ddb_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn solid_020_and_013_in_process_http_invoke_with_exact_wasmtime_fuel() {
    // 1. Source-level invariant: ZERO ephemeral `serve_http(..., "127.0.0.1:0")` calls in daemon or playground!
    let daemon_src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
    )
    .unwrap();
    let pg_src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/playground.rs"),
    )
    .unwrap();
    assert!(
        !daemon_src.contains("supervisor.serve_http("),
        "solid-daemon must execute tenant HTTP components in-process via invoke_http_request"
    );
    assert!(
        !pg_src.contains("supervisor.serve_http("),
        "playground must execute synthetic HTTP components in-process via invoke_http_request"
    );

    // 2. Build a real `wasi:http/incoming-handler` `.solid` bundle via `solid-compiler` pages builder,
    //    deploy to SolidDaemon, and invoke it in-process confirming real non-zero Wasmtime fuel metering!
    let tmp_dir = std::env::temp_dir().join(format!(
        "solid_inproc_http_test_{}",
        solid_daemon::passkey::PasskeyAuth::random_hex(6)
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(
        tmp_dir.join("index.md"),
        "# In-Process HTTP Works\n\nZero loopback TCP sockets!\n",
    )
    .unwrap();
    let out_solid = tmp_dir.join("site.solid");
    solid_compiler::pages::build_pages_bundle(
        &tmp_dir,
        Some(out_solid.clone()),
        Some("inproc-http"),
        false,
        None,
    )
    .unwrap();
    let bundle_bytes = Bytes::from(std::fs::read(&out_solid).unwrap());
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let (daemon, _, _) = new_test_daemon("adm-inproc");
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "t-inproc-http".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["inproc.example.com".into()],
        ..TenantRecord::default()
    });
    daemon
        .deploy_release("t-inproc-http", bundle_bytes)
        .await
        .unwrap();

    let _ = daemon.registry.drain_usage_deltas();
    let resp = daemon
        .execute_tenant_http("inproc.example.com", "GET", "/")
        .await;
    assert_eq!(resp.status().as_u16(), 200);
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body_bytes);
    assert!(
        html.contains("In-Process HTTP Works"),
        "expected rendered pages-server HTML, got: {html}"
    );

    // Confirm exact Wasmtime fuel was recorded (real non-zero fuel, not 0 and not hardcoded 50_000)!
    let deltas = daemon.registry.drain_usage_deltas();
    let d = deltas
        .iter()
        .find(|d| d.tenant_id == "t-inproc-http")
        .expect("usage delta recorded");
    assert_eq!(d.requests, 1);
    let io_only_fuel = (body_bytes.len() as u64).saturating_mul(10);
    assert!(
        d.fuel_consumed > io_only_fuel,
        "expected exact Wasmtime fuel_consumed > io_fuel ({io_only_fuel}), got {}",
        d.fuel_consumed
    );
}

// ============================================================================
// W4-M5 Security & Control-Plane Hardening Regression Tests
// ============================================================================

#[tokio::test]
async fn w4_m5_solid_004_vfs_cap_path_rejection_and_prefix_check() {
    let (daemon, repo, _) = new_test_daemon("adm-m5-004");
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_s004".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["s004.solid.grexie.com".into()],
        ..TenantRecord::default()
    });

    // 1. Validate release rel-path traversal / NUL / backslash rejection.
    for bad in ["../entry.wasm", "vfs/0/../secret", "vfs\\0\\a", "/leading", "a\x00b"] {
        assert!(solid_hosted_s3::validate_release_rel_path(bad).is_err());
        assert!(repo
            .put_release_object("app_s004", "deadbeef", bad, Bytes::from_static(b"x"))
            .await
            .is_err());
    }

    // 2. Build a real .solid bundle via pages builder, deploy it, and tamper manifest.json `s3_prefix`.
    let tmp_dir = std::env::temp_dir().join(format!(
        "solid_m5_004_{}",
        PasskeyAuth::random_hex(6)
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("index.md"), "# Solid 004 Test\n").unwrap();
    let out_solid = tmp_dir.join("site.solid");
    solid_compiler::pages::build_pages_bundle(
        &tmp_dir,
        Some(out_solid.clone()),
        Some("s004"),
        false,
        None,
    )
    .unwrap();
    let valid_bytes = Bytes::from(std::fs::read(&out_solid).unwrap());
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let sha = daemon.deploy_release("app_s004", valid_bytes).await.unwrap();

    // Verify >2,048 VFS files in repo `list_release_objects` fails closed!
    for i in 0..=solid_hosted_s3::MAX_RELEASE_VFS_FILES {
        repo.put_release_object("app_s004", "capsha", &format!("vfs/0/f{i}.txt"), Bytes::from_static(b"x"))
            .await
            .unwrap();
    }
    assert!(repo
        .list_release_objects("app_s004", "capsha", "vfs/0")
        .await
        .is_err());

    // Tamper `manifest.json` s3_prefix and spin up a cold replica sharing `repo`.
    let raw_manifest = repo
        .get_release_object("app_s004", &sha, "manifest.json")
        .await
        .unwrap()
        .unwrap();
    let mut mjson: serde_json::Value = serde_json::from_slice(&raw_manifest).unwrap();
    mjson["mounts"][0]["s3_prefix"] = serde_json::json!("tenants/victim/releases/evil/vfs/0");
    repo.put_release_object(
        "app_s004",
        &sha,
        "manifest.json",
        Bytes::from(serde_json::to_vec(&mjson).unwrap()),
    )
    .await
    .unwrap();

    let cold = SolidDaemon::new(
        DaemonConfig {
            admin_token: "adm-cold".into(),
            vnet_shared_secret: "test-vnet-secret-distinct-1234".into(),
            bastion_egress_secret: "test-egress-secret-distinct-5678".into(),
            ..DaemonConfig::default()
        },
        TenantRegistry::new(),
        repo.clone(),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();
    cold.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_s004".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["s004.solid.grexie.com".into()],
        active_release_sha256: Some(sha),
        ..TenantRecord::default()
    });
    let resp = cold
        .execute_tenant_http("s004.solid.grexie.com", "GET", "/")
        .await;
    assert_eq!(resp.status().as_u16(), 502);
}

#[tokio::test]
async fn w4_m5_solid_005_reset_revokes_ddb_sessions_bumps_epoch_scopes_and_invite_atomic() {
    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica_a = new_cluster_replica(store.clone(), None);
    let replica_b = new_cluster_replica(store.clone(), None);

    // Seed Org + Owner + Developer in DDB.
    let org = AccountRecord {
        account_id: "org_s005".into(),
        handle: "S005".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 3,
        prepaid_microcents: 0,
        owned_tenants: vec![],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    let owner = OrgUser {
        user_id: "usr_own_005".into(),
        org_id: "org_s005".into(),
        username: "owner".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    let dev = OrgUser {
        user_id: "usr_dev_005".into(),
        org_id: "org_s005".into(),
        username: "dev".into(),
        role: OrgRole::Developer,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    let dev_sess = SessionRecord {
        token_sha256: passkey::PasskeyAuth::sha256_hex("ss_dev_live"),
        org_id: "org_s005".into(),
        user_id: "usr_dev_005".into(),
        auth_epoch: 1,
        expires_at_epoch_s: solid_hosted_common::now_epoch_s() + 3600,
    };
    let owner_sess = SessionRecord {
        token_sha256: passkey::PasskeyAuth::sha256_hex("ss_own_live"),
        org_id: "org_s005".into(),
        user_id: "usr_own_005".into(),
        auth_epoch: 1,
        expires_at_epoch_s: solid_hosted_common::now_epoch_s() + 3600,
    };
    store.save_account(&org).await.unwrap();
    store.save_user(&owner).await.unwrap();
    store.save_user(&dev).await.unwrap();
    store.save_session(&dev_sess).await.unwrap();
    store.save_session(&owner_sess).await.unwrap();

    replica_a.accounts.upsert_account(org.clone());
    replica_a.accounts.upsert_user(owner.clone());
    replica_a.accounts.upsert_user(dev.clone());
    replica_a.accounts.insert_session(dev_sess.clone());
    replica_a.accounts.insert_session(owner_sess.clone());

    // Dev works on Replica B before reset (hydrating Replica B RAM).
    let mut dev_hdrs = hyper::HeaderMap::new();
    dev_hdrs.insert("cookie", HeaderValue::from_static("solid_session=ss_dev_live"));
    let r_ok = api::maybe_handle_platform_route(
        &replica_b,
        &hyper::Method::GET,
        "/api/auth/me",
        &dev_hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(r_ok.status(), 200);

    // Owner resets Dev on Replica A -> deletes DDB SESSION# AND bumps auth_epoch!
    let mut own_hdrs = hyper::HeaderMap::new();
    own_hdrs.insert("cookie", HeaderValue::from_static("solid_session=ss_own_live"));
    own_hdrs.insert("origin", HeaderValue::from_static("https://solid.grexie.com"));
    own_hdrs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    own_hdrs.insert("content-type", HeaderValue::from_static("application/json"));
    let reset_resp = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/org/users/usr_dev_005/reset",
        &own_hdrs,
        Bytes::from_static(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(reset_resp.status(), 200);

    // Confirm DDB session item was deleted and Replica B sees 401 after reloading from DDB!
    assert!(
        !ddb_state
            .lock()
            .unwrap()
            .items
            .contains_key(&(format!("SESSION#{}", dev_sess.token_sha256), "SESSION".into()))
    );
    replica_b.sync_tenants_from_control_plane().await;
    let r_revoked = api::maybe_handle_platform_route(
        &replica_b,
        &hyper::Method::GET,
        "/api/auth/me",
        &dev_hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(r_revoked.status(), 401);

    // Scope enforcement: limited token ("apps:read") cannot create an app via MCP!
    let (_, limited_tok) = replica_a.passkey.mint_mcp_token_with_scopes(
        "org_s005",
        &owner,
        "readonly".into(),
        Some(&["apps:read".to_string()]),
        &replica_a.accounts,
    );
    let mut limited_ctx = AuthContext::from_session(org.clone(), owner.clone());
    limited_ctx.scopes = Some(limited_tok.scopes.clone());
    let (_, rpc_denied) = handle_mcp_jsonrpc(
        &replica_a,
        &limited_ctx,
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "solid_hosted_create_app", "arguments": { "name": "scoped-deny" } }
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(rpc_denied["result"]["isError"], true);
    assert!(rpc_denied["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("insufficient_scope"));

    // Concurrent `consume_invite_atomic` succeeds strictly once!
    let inv = PasskeyInvite {
        token: "inv_race_1".into(),
        org_id: "org_s005".into(),
        user_id: "usr_dev_005".into(),
        username: "dev".into(),
        role: OrgRole::Developer,
        expires_at_epoch_s: solid_hosted_common::now_epoch_s() + 3600,
        consumed: false,
    };
    store.save_invite(&inv).await.unwrap();
    let now_s = solid_hosted_common::now_epoch_s();
    let mut futs = Vec::new();
    for _ in 0..8 {
        let s = store.clone();
        futs.push(tokio::spawn(async move {
            s.consume_invite_atomic("inv_race_1", now_s).await
        }));
    }
    let mut won = 0;
    for f in futs {
        if f.await.unwrap().unwrap().is_some() {
            won += 1;
        }
    }
    assert_eq!(won, 1, "concurrent invite consumption must succeed strictly once");
    ddb_srv.abort();
}

#[tokio::test]
async fn w4_m5_solid_006_csrf_samesite_strict_and_content_type() {
    let (daemon, _, _) = new_test_daemon("adm-m5-006");
    let (ctx, _, _, _) = setup_org_with_owner(&daemon, "org_csrf", "usr_csrf", "tim", 2, 0);
    let sess_tok = "ss_csrf_cookie_1";
    daemon.accounts.insert_session(SessionRecord {
        token_sha256: passkey::PasskeyAuth::sha256_hex(sess_tok),
        org_id: ctx.org.account_id.clone(),
        user_id: ctx.user.user_id.clone(),
        auth_epoch: ctx.user.auth_epoch,
        expires_at_epoch_s: solid_hosted_common::now_epoch_s() + 3600,
    });
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_csrf".into(),
        owner_account_id: Some(ctx.org.account_id.clone()),
        subscription_active: true,
        ..TenantRecord::default()
    });

    // Logout sets SameSite=Strict
    let mut ok_hdrs = hyper::HeaderMap::new();
    ok_hdrs.insert("cookie", HeaderValue::from_static("solid_session=ss_csrf_cookie_1"));
    ok_hdrs.insert("origin", HeaderValue::from_static("https://solid.grexie.com"));
    ok_hdrs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    ok_hdrs.insert("content-type", HeaderValue::from_static("application/json"));
    let logout_resp = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/auth/logout",
        &ok_hdrs,
        Bytes::from_static(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(logout_resp.status(), 200);
    assert!(logout_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("SameSite=Strict"));

    // Re-insert session for remaining CSRF rejections
    daemon.accounts.insert_session(SessionRecord {
        token_sha256: passkey::PasskeyAuth::sha256_hex(sess_tok),
        org_id: ctx.org.account_id.clone(),
        user_id: ctx.user.user_id.clone(),
        auth_epoch: ctx.user.auth_epoch,
        expires_at_epoch_s: solid_hosted_common::now_epoch_s() + 3600,
    });

    // Foreign Origin -> 403
    let mut bad_origin = ok_hdrs.clone();
    bad_origin.insert("origin", HeaderValue::from_static("https://evil.example"));
    let r1 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps/app_csrf/env",
        &bad_origin,
        Bytes::from_static(br#"{"key":"A","value":"1"}"#),
    )
    .await
    .unwrap();
    assert_eq!(r1.status(), 403);

    // Cross-site Sec-Fetch-Site -> 403
    let mut bad_sfs = ok_hdrs.clone();
    bad_sfs.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
    let r2 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps/app_csrf/env",
        &bad_sfs,
        Bytes::from_static(br#"{"key":"A","value":"1"}"#),
    )
    .await
    .unwrap();
    assert_eq!(r2.status(), 403);

    // text/plain Content-Type -> 415
    let mut bad_ct = ok_hdrs.clone();
    bad_ct.insert("content-type", HeaderValue::from_static("text/plain"));
    let r3 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps/app_csrf/env",
        &bad_ct,
        Bytes::from_static(br#"{"key":"A","value":"1"}"#),
    )
    .await
    .unwrap();
    assert_eq!(r3.status(), 415);

    // Binary deploy without X-Solid-CSRF: 1 -> 403
    let r4 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/apps/app_csrf/deploy",
        &ok_hdrs,
        Bytes::from_static(b"bad"),
    )
    .await
    .unwrap();
    assert_eq!(r4.status(), 403);

    // /oauth/approve with foreign Origin -> 403
    let r5 = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/approve",
        "",
        &bad_origin,
        Bytes::from_static(b"{}"),
        "127.0.0.1".parse().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(r5.status(), 403);
}

#[tokio::test]
async fn w4_m5_solid_007_atomic_metering_slot_cas_and_stripe_lifecycle() {
    let (store, _ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica = new_cluster_replica(store.clone(), Some("whsec_m5_007"));
    let (ctx, tok, _, _) =
        setup_org_with_owner(&replica, "org_s007", "usr_s007", "alice", 1, 0);
    store.save_account(&ctx.org).await.unwrap();
    store.save_user(&ctx.user).await.unwrap();
    let tok_rec = replica
        .accounts
        .list_mcp_tokens_for_user(&ctx.user.user_id)
        .into_iter()
        .next()
        .unwrap();
    store.save_mcp_token(&tok_rec).await.unwrap();

    // 1. 10 concurrent `POST /api/apps` against a 1-slot org yield 1 x 201 and 9 x 402!
    let mut bearer = hyper::HeaderMap::new();
    bearer.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
    );
    let mut tasks = Vec::new();
    for i in 0..10 {
        let rep = replica.clone();
        let hdr = bearer.clone();
        tasks.push(tokio::spawn(async move {
            let body = serde_json::json!({ "name": format!("casapp-{i}-{}", PasskeyAuth::random_hex(3)) });
            api::maybe_handle_platform_route(
                &rep,
                &hyper::Method::POST,
                "/api/apps",
                &hdr,
                Bytes::from(body.to_string()),
            )
            .await
            .unwrap()
            .status()
            .as_u16()
        }));
    }
    let mut c201 = 0;
    let mut c402 = 0;
    for t in tasks {
        match t.await.unwrap() {
            201 => c201 += 1,
            402 => c402 += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(c201, 1);
    assert_eq!(c402, 9);

    // 2. Durable METER# survives `sync_tenants_from_control_plane()`!
    let tid = replica.accounts.get_account("org_s007").unwrap().owned_tenants[0].clone();
    replica
        .registry
        .authorize_and_charge_egress_with_org(&tid, 123_456, Some(&replica.accounts))
        .unwrap();
    let deltas = replica.registry.drain_usage_deltas();
    solid_daemon::ControlPlaneLedgerSink(store.clone())
        .flush(&deltas)
        .await
        .unwrap();
    use solid_daemon::LedgerSink as _;
    replica.sync_tenants_from_control_plane().await;
    assert_eq!(
        replica.registry.get_tenant(&tid).unwrap().period_egress_bytes,
        123_456
    );

    // 3. Stripe subscription cancellation revokes paid slots atomically.
    let sub_del_payload = serde_json::json!({
        "id": "evt_cancel_007",
        "type": "customer.subscription.deleted",
        "data": { "object": { "customer": "cus_007", "metadata": { "account_id": "org_s007", "app_count": "1" } } }
    })
    .to_string();
    let ts = solid_hosted_common::now_epoch_s();
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"whsec_m5_007").unwrap();
    mac.update(format!("{ts}.{sub_del_payload}").as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    let mut wh_hdr = hyper::HeaderMap::new();
    wh_hdr.insert(
        "stripe-signature",
        HeaderValue::from_str(&format!("t={ts},v1={sig}")).unwrap(),
    );
    let wh_resp = api::maybe_handle_platform_route(
        &replica,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &wh_hdr,
        Bytes::from(sub_del_payload),
    )
    .await
    .unwrap();
    assert_eq!(wh_resp.status(), 200);
    assert_eq!(
        store.load_account("org_s007").await.unwrap().unwrap().paid_app_slots,
        0
    );
    ddb_srv.abort();
}

#[tokio::test]
async fn w4_m5_solid_008_dynamodb_transact_write_concurrent_delete_storage_bytes() {
    use solid_db::{DbProvider, Item, KeyValue, WriteOp};

    let (store, _ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    // Reuse the mock DynamoDB HTTP server for `DynamoDbBucketProvider`.
    drop(store);
    let creds = aws_sdk_dynamodb::config::Credentials::new("t", "t", None, None, "t");
    // Grab endpoint from a fresh mock DDB directly:
    ddb_srv.abort();

    let ( _ctrl, state, srv ) = spawn_mock_dynamodb().await;
    // Extract port by spawning bucket provider with same mock helper pattern:
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_srv = state.clone();
    let bucket_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = state_srv.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let st = st.clone();
                    async move {
                        let target = req
                            .headers()
                            .get("x-amz-target")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let payload: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
                        let (status, resp_json) = handle_mock_ddb_op(&st, &target, &payload);
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(status)
                                .header("content-type", "application/x-amz-json-1.0")
                                .body(Full::new(Bytes::from(resp_json.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let cfg = aws_sdk_dynamodb::config::Builder::new()
        .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
        .region(aws_sdk_dynamodb::config::Region::new("eu-west-1"))
        .credentials_provider(creds)
        .endpoint_url(format!("http://{addr}"))
        .build();
    let bucket = solid_hosted_dynamodb::DynamoDbBucketProvider::new(
        aws_sdk_dynamodb::Client::from_conf(cfg),
        "solid-bucket-starter",
    );

    let scoped = "app_008::_::users".to_string();
    let retained = Item {
        pk: "keep".into(),
        sk: Some("1".into()),
        attributes_json: "a".repeat(200 * 1024),
    };
    let victim = Item {
        pk: "victim".into(),
        sk: Some("1".into()),
        attributes_json: "b".repeat(100 * 1024),
    };
    let retained_sz = retained.byte_size() as u64;
    bucket.put_item(&scoped, &retained).await.unwrap();
    bucket.put_item(&scoped, &victim).await.unwrap();

    // 10 concurrent transact_write([Delete(victim)]) must decrement victim size strictly ONCE!
    let mut dels = Vec::new();
    for _ in 0..10 {
        let b = bucket.clone();
        let sc = scoped.clone();
        dels.push(tokio::spawn(async move {
            b.transact_write(&[(
                sc,
                WriteOp::Delete(KeyValue {
                    pk: "victim".into(),
                    sk: Some("1".into()),
                }),
            )])
            .await
        }));
    }
    for d in dels {
        d.await.unwrap().unwrap();
    }
    assert_eq!(bucket.storage_bytes("app_008::_::").await.unwrap(), retained_sz);
    bucket_srv.abort();
    srv.abort();
}

#[tokio::test]
async fn w4_m5_grok_solid_001_002_and_solid_012_hardening() {
    let (_store, _st, srv) = spawn_mock_dynamodb().await;
    // 1. Grok SOLID-001: unconfigured secrets cipher fails closed unless dev override is set,
    //    while `new_for_stacks_only` works for `solid-vnet`.
    let cfg = aws_sdk_dynamodb::config::Builder::new()
        .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
        .region(aws_sdk_dynamodb::config::Region::new("eu-west-1"))
        .credentials_provider(aws_sdk_dynamodb::config::Credentials::new("t", "t", None, None, "t"))
        .endpoint_url("http://127.0.0.1:9")
        .build();
    let ddb_cli = aws_sdk_dynamodb::Client::from_conf(cfg);
    let no_key_store = solid_hosted_dynamodb::ControlPlaneStore::new(ddb_cli.clone(), "t")
        .with_secrets_cipher(None);
    if std::env::var("SOLID_ALLOW_UNSEALED_SECRETS_DEV").ok().as_deref() != Some("1") {
        assert!(no_key_store.require_secrets_cipher().is_err());
    }
    let _vnet_store = solid_hosted_dynamodb::ControlPlaneStore::new_for_stacks_only(ddb_cli, "t");
    srv.abort();

    // 2. SOLID-012 & Grok SOLID-002:
    //    - Edge Host: localhost:8080 must NOT trigger platform routing
    //    - HEAD / on solid.grexie.com returns 200 cleanly (never 502)
    //    - CSP on solid.grexie.com includes frame-ancestors 'none' & form-action 'self'
    //    - X-Powered-By from guest is stripped!
    let (daemon, _, _) = new_test_daemon("adm-m5-012");
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "app_platform".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["solid.grexie.com".into(), "tenant.example.com".into()],
        ..TenantRecord::default()
    });
    // Build a real `wasi:http/incoming-handler` bundle for `solid.grexie.com`, deploy it,
    // and verify GET/HEAD handling, strict platform CSP, and X-Powered-By header stripping!
    assert!(!is_forwarded_guest_header("x-powered-by"));
    let tmp_dir = std::env::temp_dir().join(format!(
        "solid_m5_012_{}",
        PasskeyAuth::random_hex(6)
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("index.md"), "# Solid Platform\n").unwrap();
    let out_solid = tmp_dir.join("site.solid");
    solid_compiler::pages::build_pages_bundle(
        &tmp_dir,
        Some(out_solid.clone()),
        Some("platform-home"),
        false,
        None,
    )
    .unwrap();
    let plat_art = Bytes::from(std::fs::read(&out_solid).unwrap());
    let _ = std::fs::remove_dir_all(&tmp_dir);

    daemon
        .deploy_release("app_platform", plat_art)
        .await
        .unwrap();

    // Test GET on solid.grexie.com: CSP contains frame-ancestors 'none' & form-action 'self',
    // and X-Powered-By is stripped!
    let get_resp = daemon.execute_tenant_http("solid.grexie.com", "GET", "/").await;
    assert_eq!(get_resp.status().as_u16(), 200);
    assert!(
        get_resp.headers().get("x-powered-by").is_none(),
        "x-powered-by MUST be stripped"
    );
    let csp = get_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("frame-ancestors 'none'"), "missing frame-ancestors in CSP: {csp}");
    assert!(csp.contains("form-action 'self'"), "missing form-action in CSP: {csp}");

    // Test HEAD / on solid.grexie.com: returns 200 cleanly (never 502) with empty body!
    let head_resp = daemon
        .execute_tenant_http("solid.grexie.com", "HEAD", "/")
        .await;
    assert_eq!(head_resp.status().as_u16(), 200);
    let head_body = head_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(head_body.is_empty(), "HEAD response must have empty body");

    // Test HTTP localhost spoofing with `cf-ray` header: MUST NOT reach `/api/auth/me` (404 unregistered)!
    let (addr, http_srv) = spawn_daemon_http(daemon.clone(), "203.0.113.5".parse().unwrap()).await;
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let edge_req = hyper::Request::builder()
        .method("GET")
        .uri(format!("http://{addr}/api/auth/me"))
        .header("host", "localhost:8080")
        .header("cf-ray", "abc123")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let edge_resp = client.request(edge_req).await.unwrap();
    assert_eq!(edge_resp.status(), 404);
    http_srv.abort();
}

#[tokio::test]
async fn w4_m5_solid_013_and_cfn_iac_parity() {
    let (store, _ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica_a = new_cluster_replica(store.clone(), None);
    let replica_b = new_cluster_replica(store.clone(), None);

    let org = AccountRecord {
        account_id: "org_m5_13".into(),
        handle: "M5 13".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 4,
        prepaid_microcents: 0,
        owned_tenants: vec![],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    let owner = OrgUser {
        user_id: "usr_a13".into(),
        org_id: "org_m5_13".into(),
        username: "alice".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    let dev = OrgUser {
        user_id: "usr_b13".into(),
        org_id: "org_m5_13".into(),
        username: "bob".into(),
        role: OrgRole::Developer,
        enabled: true,
        created_at_epoch_s: 1,
        auth_epoch: 1,
    };
    store.save_account(&org).await.unwrap();
    store.save_user(&owner).await.unwrap();
    store.save_user(&dev).await.unwrap();
    replica_a.accounts.upsert_account(org.clone());
    replica_a.accounts.upsert_user(owner.clone());
    replica_a.accounts.upsert_user(dev.clone());
    replica_b.accounts.upsert_account(org.clone());
    replica_b.accounts.upsert_user(owner.clone());
    replica_b.accounts.upsert_user(dev.clone());

    let solid_bytes = build_test_solid(r#"(module (func (export "run") (nop)))"#, "web");
    let yaml = r#"
name: vol-preserve-stack
volumes:
  data: {}
services:
  web:
    solid: ./web.solid
    volumes:
      - data:/data
"#;
    let ctx_a = AuthContext::from_session(org.clone(), owner.clone());
    let (tx_id1, _) = stacks::prepare_stack_deploy(
        &replica_a,
        &ctx_a,
        stacks::StackDeployRequest {
            stack_yaml: yaml.into(),
            name: None,
            resolved_envs: HashMap::new(),
            services_artifacts: HashMap::new(),
            create_upload_urls: true,
            ttl_seconds: None,
        },
    )
    .await
    .unwrap();
    // Stage & commit on Replica B (empty RAM!) via DDB STACK_TX# persistence!
    stacks::stage_stack_service_binary(&replica_b, &tx_id1, "web", Bytes::from(solid_bytes.clone()))
        .await
        .unwrap();
    let summary1 = stacks::commit_stack_tx(&replica_b, "org_m5_13", &tx_id1)
        .await
        .unwrap();
    assert_eq!(
        summary1.services["web"].volumes[0].s3_prefix,
        format!("solid-hosted-stack-volumes/alice/{}/data", summary1.stack_id)
    );

    // Second user (bob) updates the same stack -> volume s3_prefix MUST preserve original `alice`!
    replica_a.sync_tenants_from_control_plane().await;
    let ctx_b = AuthContext::from_session(org.clone(), dev.clone());
    let (tx_id2, _) = stacks::prepare_stack_deploy(
        &replica_a,
        &ctx_b,
        stacks::StackDeployRequest {
            stack_yaml: yaml.into(),
            name: None,
            resolved_envs: HashMap::new(),
            services_artifacts: HashMap::new(),
            create_upload_urls: true,
            ttl_seconds: None,
        },
    )
    .await
    .unwrap();
    stacks::stage_stack_service_binary(&replica_a, &tx_id2, "web", Bytes::from(solid_bytes))
        .await
        .unwrap();
    let summary2 = stacks::commit_stack_tx(&replica_a, "org_m5_13", &tx_id2)
        .await
        .unwrap();
    assert_eq!(
        summary2.services["web"].volumes[0].s3_prefix,
        format!("solid-hosted-stack-volumes/alice/{}/data", summary1.stack_id)
    );

    // Prune deleted stacks in `solid-vnet::StackVnetRouter::sync_from_control_plane`:
    let vnet_router = solid_vnet::StackVnetRouter::new(
        solid_hosted_common::StackRegistry::new(),
        "http://127.0.0.1:8080",
        "secret",
        Some(store.clone()),
    );
    vnet_router.sync_from_control_plane().await;
    assert!(vnet_router.stacks.get_stack(&summary1.stack_id).is_some());
    store.delete_stack(&summary1.stack_id).await.unwrap();
    vnet_router.sync_from_control_plane().await;
    assert!(vnet_router.stacks.get_stack(&summary1.stack_id).is_none());

    // WS hub rejects > 512 KiB outbound frames
    let oversized_frame = solid_daemon::ws::OutboundWsFrame::Binary(vec![0u8; 512 * 1024 + 1]);
    assert!(!solid_daemon::ws::WsHub::is_frame_within_limit(&oversized_frame));
    assert!(!replica_a.ws_hub.send_to("t1", "c1", oversized_frame));

    // CloudFormation G1.3 / Codex AWS-04 / Grok AWS-003 IaC parity assertions:
    let cfn_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/cloudformation.yaml");
    let cfn = std::fs::read_to_string(cfn_path).unwrap();
    let vnet_role_block = cfn
        .split("SolidVnetTaskRole:")
        .nth(1)
        .unwrap()
        .split("SolidEgressTaskRole:")
        .next()
        .unwrap();
    assert!(!vnet_role_block.contains("dynamodb:Scan"));
    assert!(vnet_role_block.contains("${SolidControlTable.Arn}/index/*"));
    assert!(cfn.contains("IndexName: sk-pk-index"));
    assert!(cfn.contains("DeletionProtectionEnabled: true"));
    assert!(cfn.contains("AttributeName: ttl_epoch_s"));
    assert!(cfn.contains("routing.http.drop_invalid_header_fields.enabled"));
    assert!(cfn.contains("StatusCode: HTTP_301"));
    assert!(cfn.contains("WEBAUTHN_ORIGINS"));
    assert!(cfn.contains("CWASM_HMAC_SECRET"));
    assert!(cfn.contains("@sha256:[0-9a-f]{64}"));
    assert!(cfn.contains(
        "013969385921.dkr.ecr.eu-west-1.amazonaws.com/solid-hosted/solid-daemon@sha256:dad64259a49e78f3bf9573ccff8883d9af28af6769b2c463839054aee2fd8634"
    ));
    assert!(cfn.contains(
        "013969385921.dkr.ecr.eu-west-1.amazonaws.com/solid-hosted/solid-vnet@sha256:16e173b2d15d6758f3cca71a464fae89f79e685f8a4e0d6da8514d74ab103eb1"
    ));
    assert!(cfn.contains(
        "013969385921.dkr.ecr.eu-west-1.amazonaws.com/solid-hosted/solid-egress@sha256:6ea17c8ef86fe706b583067d18e81ac57674bd4147c452780d57483a23513c0a"
    ));
    assert_eq!(cfn.matches("ReadonlyRootFilesystem: true").count(), 3);
    assert_eq!(cfn.matches("User: '10001:10001'").count(), 3);
    assert_eq!(cfn.matches("ContainerPath: /tmp").count(), 3);
    ddb_srv.abort();
}

#[tokio::test]
async fn control_plane_sync_uses_version_gating_gsi_queries_eventual_reads_and_ttls() {
    use solid_daemon::LedgerSink as _;
    use solid_hosted_common::{
        AccountRecord, BillingMode, CustomHostnameRecord, CustomHostnameStatus,
        DcvValidationMethod, McpTokenRecord, OrgRole, OrgUser, SessionRecord, SubscriptionTier,
        TenantRecord, UsageDelta,
    };

    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica = new_cluster_replica(store.clone(), None);
    let vnet = solid_vnet::StackVnetRouter::new(
        solid_hosted_common::StackRegistry::new(),
        "http://127.0.0.1:8080",
        "secret",
        Some(store.clone()),
    );

    // Seed initial tenant + org + user + session + custom hostname + usage ledger rows + ws peer.
    let now_s = solid_hosted_common::now_epoch_s();
    let org = AccountRecord {
        account_id: "org_ctrl_opt".into(),
        handle: "opt-org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 2,
        prepaid_microcents: 0,
        owned_tenants: vec!["t_opt_1".into()],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: now_s,
        ..AccountRecord::default()
    };
    store.save_account(&org).await.unwrap();
    let user = OrgUser {
        user_id: "usr_opt_1".into(),
        org_id: "org_ctrl_opt".into(),
        username: "alice".into(),
        role: OrgRole::Owner,
        enabled: true,
        auth_epoch: 0,
        created_at_epoch_s: now_s,
    };
    store.save_user(&user).await.unwrap();

    // Session & revoked MCP token MUST always receive `ttl_epoch_s` (even if expires_at_epoch_s == 0).
    let sess_no_exp = SessionRecord {
        token_sha256: "sess_hash_opt_1".into(),
        user_id: user.user_id.clone(),
        org_id: org.account_id.clone(),
        auth_epoch: 0,
        expires_at_epoch_s: 0,
    };
    store.save_session(&sess_no_exp).await.unwrap();
    let revoked_tok = McpTokenRecord {
        token_id: "tok_opt_1".into(),
        token_sha256: "tok_hash_opt_1".into(),
        account_id: org.account_id.clone(),
        user_id: user.user_id.clone(),
        name: "revoked".into(),
        scopes: vec!["apps:read".into()],
        auth_epoch: 0,
        created_at_epoch_s: now_s,
        expires_at_epoch_s: now_s + 365 * 86_400,
        revoked: true,
        ..McpTokenRecord::default()
    };
    store.save_mcp_token(&revoked_tok).await.unwrap();

    let tenant = TenantRecord {
        tenant_id: "t_opt_1".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["opt1.grexie.dev".into()],
        owner_account_id: Some(org.account_id.clone()),
        ..TenantRecord::default()
    };
    store.save_tenant(&tenant).await.unwrap();

    let ch = CustomHostnameRecord {
        id: "ch_opt_1".into(),
        cloudflare_id: None,
        tenant_id: "t_opt_1".into(),
        hostname: "app.opt.example.com".into(),
        validation_method: DcvValidationMethod::Txt,
        status: CustomHostnameStatus::Active,
        ssl_status: Some("active".into()),
        fallback_origin: "solid.grexie.com".into(),
        dcv_delegation_cname: None,
        txt_name: None,
        txt_value: None,
        ssl_txt_name: None,
        ssl_txt_value: None,
        verification_errors: Vec::new(),
        created_at_epoch_s: now_s,
        last_polled_epoch_s: now_s,
    };
    store.save_custom_hostname(&ch).await.unwrap();

    // Flush usage deltas + meter counters + ws mesh peer heartbeat -> verify TTL attributes!
    let sink = solid_daemon::ControlPlaneLedgerSink(store.clone());
    sink.flush(&[UsageDelta {
        tenant_id: "t_opt_1".into(),
        requests: 5,
        fuel_consumed: 9001,
        egress_bytes: 4096,
        rcu_consumed: 1.0,
        wcu_consumed: 1.0,
        db_storage_bytes: 2048,
        db_storage_mb: 1.0,
        ..UsageDelta::default()
    }])
    .await
    .unwrap();
    store
        .upsert_ws_mesh_peer("rep_opt_1", "http://10.0.0.5:8080", now_s * 1000)
        .await
        .unwrap();

    {
        let st = ddb_state.lock().unwrap();
        // Verify TTLs on USAGE#, METER#, SESSION#, MCPTOKEN#, WS_MESH#PEERS:
        let usage_row = st
            .items
            .iter()
            .find(|((pk, _), _)| pk == "USAGE#t_opt_1")
            .expect("USAGE# row present")
            .1;
        assert!(usage_row["ttl_epoch_s"]["N"].as_str().is_some());
        let meter_row = st
            .items
            .get(&("METER#t_opt_1".into(), "METER".into()))
            .expect("METER# row present");
        assert!(meter_row["ttl_epoch_s"]["N"].as_str().is_some());
        let sess_row = st
            .items
            .get(&("SESSION#sess_hash_opt_1".into(), "SESSION".into()))
            .expect("SESSION# row present");
        assert!(sess_row["ttl_epoch_s"]["N"].as_str().is_some());
        let tok_row = st
            .items
            .get(&("MCPTOKEN#tok_hash_opt_1".into(), "MCPTOKEN".into()))
            .expect("MCPTOKEN# row present");
        let tok_ttl: u64 = tok_row["ttl_epoch_s"]["N"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(tok_ttl <= now_s + solid_hosted_dynamodb::REVOKED_MCP_TOKEN_TTL_SECS + 5);
        let peer_row = st
            .items
            .get(&("WS_MESH#PEERS".into(), "rep_opt_1".into()))
            .expect("WS_MESH#PEERS row present");
        assert!(peer_row["ttl_epoch_s"]["N"].as_str().is_some());
    }

    // 1. Initial sync uses ONLY `sk-pk-index` Queries (0 Scans, 0 strongly consistent reads)!
    {
        let mut st = ddb_state.lock().unwrap();
        st.get_item_count = 0;
        st.query_count = 0;
        st.scan_count = 0;
        st.consistent_read_count = 0;
        st.last_queried_sks.clear();
    }
    replica.sync_tenants_from_control_plane().await;
    vnet.sync_from_control_plane().await;
    {
        let st = ddb_state.lock().unwrap();
        assert_eq!(st.scan_count, 0, "initial sync must use sk-pk-index Query, never Scan");
        assert_eq!(st.consistent_read_count, 0, "background sync reads must be eventually consistent");
        assert!(st.query_count >= 10, "expected targeted GSI queries on initial hydration");
    }
    assert_eq!(
        replica.registry.get_tenant("t_opt_1").unwrap().period_egress_bytes,
        4096
    );
    assert!(replica.cloudflare_saas.get_record("app.opt.example.com").is_some());

    // 2. Idle background ticks: 0 Scans, 0 Queries, ONLY 1 eventually-consistent GetItem per replica!
    {
        let mut st = ddb_state.lock().unwrap();
        st.get_item_count = 0;
        st.query_count = 0;
        st.scan_count = 0;
        st.consistent_read_count = 0;
        st.last_queried_sks.clear();
    }
    replica.sync_tenants_from_control_plane().await;
    replica.sync_tenants_from_control_plane().await;
    vnet.sync_from_control_plane().await;
    {
        let st = ddb_state.lock().unwrap();
        assert_eq!(st.scan_count, 0, "idle ticks must perform 0 scans");
        assert_eq!(st.query_count, 0, "idle ticks must perform 0 queries when control_version unchanged");
        assert_eq!(st.get_item_count, 3, "each idle tick performs exactly 1 GetItem on CONTROL#VERSION");
        assert_eq!(st.consistent_read_count, 0, "version poll must be eventually consistent");
    }

    // 3. Meter-only update reloads ONLY `METER` via GSI (never tenants/stacks/accounts/hostnames)!
    sink.flush(&[UsageDelta {
        tenant_id: "t_opt_1".into(),
        requests: 1,
        fuel_consumed: 100,
        egress_bytes: 1024,
        db_storage_bytes: 4096,
        db_storage_mb: 1.0,
        ..UsageDelta::default()
    }])
    .await
    .unwrap();
    {
        let mut st = ddb_state.lock().unwrap();
        st.get_item_count = 0;
        st.query_count = 0;
        st.scan_count = 0;
        st.consistent_read_count = 0;
        st.last_queried_sks.clear();
    }
    replica.sync_tenants_from_control_plane().await;
    vnet.sync_from_control_plane().await;
    {
        let st = ddb_state.lock().unwrap();
        assert_eq!(st.scan_count, 0);
        assert_eq!(st.consistent_read_count, 0);
        assert_eq!(st.last_queried_sks, vec!["METER".to_string()], "meter update must ONLY query METER partition");
    }
    let updated_t = replica.registry.get_tenant("t_opt_1").unwrap();
    assert_eq!(updated_t.period_egress_bytes, 5120);
    assert_eq!(updated_t.db_storage_bytes, 4096);

    // 4. Deleting a tenant cleans up `METER#<tid>` and updates replica via targeted queries!
    let mut updated_org = org.clone();
    updated_org.owned_tenants.clear();
    store.delete_tenant_atomic("t_opt_1", &updated_org).await.unwrap();
    assert!(
        !ddb_state
            .lock()
            .unwrap()
            .items
            .contains_key(&("METER#t_opt_1".into(), "METER".into())),
        "deleting tenant must clean up its METER# row"
    );
    {
        let mut st = ddb_state.lock().unwrap();
        st.scan_count = 0;
        st.last_queried_sks.clear();
    }
    replica.sync_tenants_from_control_plane().await;
    assert!(replica.registry.get_tenant("t_opt_1").is_none());
    {
        let st = ddb_state.lock().unwrap();
        assert_eq!(st.scan_count, 0);
        assert!(!st.last_queried_sks.contains(&"STACK".to_string()));
        assert!(!st.last_queried_sks.contains(&"CUSTOM_HOST".to_string()));
    }

    // 5. Rolling-deploy fallback: when `sk-pk-index` is absent/backfilling, falls back cleanly
    //    to eventually-consistent Scan without failing!
    let t2 = TenantRecord {
        tenant_id: "t_opt_2".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["opt2.grexie.dev".into()],
        owner_account_id: Some(org.account_id.clone()),
        ..TenantRecord::default()
    };
    store.save_tenant(&t2).await.unwrap();
    {
        let mut st = ddb_state.lock().unwrap();
        st.disable_sk_pk_index = true;
        st.scan_count = 0;
        st.consistent_read_count = 0;
    }
    let loaded_fallback = store.load_all_tenants().await.unwrap();
    assert_eq!(loaded_fallback.len(), 1);
    assert_eq!(loaded_fallback[0].tenant_id, "t_opt_2");
    {
        let st = ddb_state.lock().unwrap();
        assert!(st.scan_count >= 1, "should fall back to scan when GSI unavailable");
        assert_eq!(st.consistent_read_count, 0, "fallback scan must be eventually consistent");
    }

    // Also verify `hydrate_account_store` falls back to a SINGLE scan (not 6 scans) when GSI unavailable:
    {
        let mut st = ddb_state.lock().unwrap();
        st.scan_count = 0;
    }
    let fresh_accounts = solid_hosted_common::AccountStore::new();
    store.hydrate_account_store(&fresh_accounts).await.unwrap();
    assert!(fresh_accounts.get_account("org_ctrl_opt").is_some());
    assert_eq!(
        ddb_state.lock().unwrap().scan_count,
        1,
        "hydrate_account_store fallback must use a single scan, not 6"
    );

    // Silence unused BillingMode import warning if unused in future refactors.
    let _ = BillingMode::BaseApps;
    ddb_srv.abort();
}

// ============================================================================
// Fortitude v0.9.2 Audit Regression Tests (SOLID-003..009, AWS-002..003)
// ============================================================================

#[tokio::test]
async fn audit_v092_solid_003_two_replica_revoked_passkey_logout_and_no_resurrection() {
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::SigningKey;

    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica_a = new_cluster_replica(store.clone(), None);
    let replica_b = new_cluster_replica(store.clone(), None);

    let sk_dev = SigningKey::from_slice(&[77u8; 32]).unwrap();
    let pub_hex = hex::encode(sk_dev.verifying_key().to_encoded_point(false).as_bytes());
    let dev_cred_id = B64U.encode(b"solid-003-dev-cred");
    let now_s = solid_hosted_common::now_epoch_s();

    let org = AccountRecord {
        account_id: "org_s003".into(),
        handle: "S003 Org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 2,
        prepaid_microcents: 0,
        owned_tenants: vec![],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: now_s,
        ..AccountRecord::default()
    };
    let owner = OrgUser {
        user_id: "usr_s003_own".into(),
        org_id: "org_s003".into(),
        username: "owner".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: now_s,
        auth_epoch: 1,
    };
    let dev = OrgUser {
        user_id: "usr_s003_dev".into(),
        org_id: "org_s003".into(),
        username: "dev".into(),
        role: OrgRole::Developer,
        enabled: true,
        created_at_epoch_s: now_s,
        auth_epoch: 1,
    };
    let dev_cred = PasskeyCredential {
        credential_id: dev_cred_id.clone(),
        account_id: "org_s003".into(),
        user_id: "usr_s003_dev".into(),
        alg: -7,
        public_key_hex: pub_hex,
        sign_count: 1,
        label: "Dev Key".into(),
        created_at_epoch_s: now_s,
    };
    let owner_sess_tok = "ss_s003_owner_tok";
    let dev_sess_tok = "ss_s003_dev_tok";
    let owner_sess = SessionRecord {
        token_sha256: PasskeyAuth::sha256_hex(owner_sess_tok),
        org_id: "org_s003".into(),
        user_id: "usr_s003_own".into(),
        auth_epoch: 1,
        expires_at_epoch_s: now_s + 3600,
    };
    let dev_sess = SessionRecord {
        token_sha256: PasskeyAuth::sha256_hex(dev_sess_tok),
        org_id: "org_s003".into(),
        user_id: "usr_s003_dev".into(),
        auth_epoch: 1,
        expires_at_epoch_s: now_s + 3600,
    };

    store.save_account(&org).await.unwrap();
    store.save_user(&owner).await.unwrap();
    store.save_user(&dev).await.unwrap();
    assert!(store.create_credential(&dev_cred).await.unwrap());
    store.save_session(&owner_sess).await.unwrap();
    store.save_session(&dev_sess).await.unwrap();
    let (dev_mcp_raw, dev_mcp_rec) = replica_a.passkey.build_mcp_token_with_scopes(
        "org_s003",
        &dev,
        "dev-cli".into(),
        None,
    );
    store.save_mcp_token(&dev_mcp_rec).await.unwrap();

    // Hydrate BOTH replicas so Replica B holds warm RAM caches of CRED#, SESSION#, MCPTOKEN#, USER#.
    replica_a.sync_tenants_from_control_plane().await;
    replica_b.sync_tenants_from_control_plane().await;
    assert!(replica_b.accounts.get_credential(&dev_cred_id).is_some());
    assert!(replica_b.accounts.has_session(&dev_sess.token_sha256));
    assert!(replica_b.accounts.has_mcp_token(&dev_mcp_rec.token_sha256));

    // (1) Zombie Logout Session: Dev logs out on Replica A -> IMMEDIATELY rejected with 401 on Replica B
    //     (BEFORE any background sync!) and evicted from Replica B RAM!
    let mut dev_cookie_hdrs = hyper::HeaderMap::new();
    dev_cookie_hdrs.insert(
        "cookie",
        HeaderValue::from_str(&format!("solid_session={dev_sess_tok}")).unwrap(),
    );
    dev_cookie_hdrs.insert("origin", HeaderValue::from_static("https://solid.grexie.com"));
    dev_cookie_hdrs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    dev_cookie_hdrs.insert("content-type", HeaderValue::from_static("application/json"));

    let logout_resp = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/auth/logout",
        &dev_cookie_hdrs,
        Bytes::from_static(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(logout_resp.status(), 200);

    // NO sync called on Replica B! Replica B MUST reject immediately with 401 via strongly consistent GetItem!
    let zombie_resp = api::maybe_handle_platform_route(
        &replica_b,
        &hyper::Method::GET,
        "/api/auth/me",
        &dev_cookie_hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        zombie_resp.status(),
        401,
        "logged-out session MUST be rejected immediately on Replica B"
    );
    assert!(
        !replica_b.accounts.has_session(&dev_sess.token_sha256),
        "stale session MUST be evicted from Replica B RAM"
    );

    // (2) Revoked Passkey Login & Zero Resurrection:
    //     Owner resets Dev's passkey on Replica A -> deletes CRED# in DDB while Replica B still has
    //     `dev_cred` cached in local RAM!
    let mut owner_hdrs = hyper::HeaderMap::new();
    owner_hdrs.insert(
        "cookie",
        HeaderValue::from_str(&format!("solid_session={owner_sess_tok}")).unwrap(),
    );
    owner_hdrs.insert("origin", HeaderValue::from_static("https://solid.grexie.com"));
    owner_hdrs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    owner_hdrs.insert("content-type", HeaderValue::from_static("application/json"));

    let reset_resp = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/org/users/usr_s003_dev/reset",
        &owner_hdrs,
        Bytes::from_static(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(reset_resp.status(), 200);

    // Confirm Replica B STILL had the revoked credential & MCP token in RAM prior to request:
    assert!(replica_b.accounts.get_credential(&dev_cred_id).is_some());

    // Immediately verify Dev's revoked MCP token is rejected with 401 on Replica B (no sync needed!):
    let mut dev_bearer = hyper::HeaderMap::new();
    dev_bearer.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {dev_mcp_raw}")).unwrap(),
    );
    let mcp_after_reset = api::maybe_handle_platform_route(
        &replica_b,
        &hyper::Method::GET,
        "/api/auth/me",
        &dev_bearer,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(mcp_after_reset.status(), 401);

    // Now attempt Passkey login on Replica B using the revoked credential!
    let opts_resp = api::maybe_handle_platform_route(
        &replica_b,
        &hyper::Method::POST,
        "/api/auth/login/options",
        &hyper::HeaderMap::new(),
        Bytes::from_static(b"{}"),
    )
    .await
    .unwrap();
    let opts_json: serde_json::Value =
        serde_json::from_slice(&opts_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let challenge = opts_json["challenge"].as_str().unwrap().to_string();

    let client_data = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": "https://solid.grexie.com"
    })
    .to_string();
    let mut auth_data = Sha256::digest(replica_b.passkey.rp_id().as_bytes()).to_vec();
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&2u32.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
    let sig: p256::ecdsa::DerSignature = sk_dev.sign(&signed);
    let login_payload = serde_json::json!({
        "challenge": challenge,
        "id": dev_cred_id,
        "client_data_json": B64U.encode(client_data.as_bytes()),
        "authenticator_data": B64U.encode(&auth_data),
        "signature": B64U.encode(sig.as_bytes()),
    })
    .to_string();

    let login_resp = api::maybe_handle_platform_route(
        &replica_b,
        &hyper::Method::POST,
        "/api/auth/login/verify",
        &hyper::HeaderMap::new(),
        Bytes::from(login_payload),
    )
    .await
    .unwrap();
    assert_eq!(
        login_resp.status(),
        401,
        "revoked passkey MUST be rejected with 401 on Replica B"
    );
    assert!(
        replica_b.accounts.get_credential(&dev_cred_id).is_none(),
        "revoked passkey MUST be evicted from Replica B RAM"
    );
    assert!(
        !ddb_state
            .lock()
            .unwrap()
            .items
            .contains_key(&(format!("CRED#{dev_cred_id}"), "CRED".into())),
        "revoked passkey MUST NEVER be resurrected in DynamoDB"
    );

    // (3) Direct conditional `save_credential` MUST refuse to resurrect a deleted credential!
    let mut bumped_cred = dev_cred.clone();
    bumped_cred.sign_count = 99;
    assert!(
        !store.save_credential(&bumped_cred).await.unwrap(),
        "save_credential(attribute_exists(pk)) must return Ok(false) on deleted cred"
    );
    assert!(
        !ddb_state
            .lock()
            .unwrap()
            .items
            .contains_key(&(format!("CRED#{dev_cred_id}"), "CRED".into())),
        "save_credential MUST NOT resurrect deleted credential"
    );

    // (4) `hydrate_account_store` performs atomic snapshot reconciliation that EVICTS deleted
    //     CRED#, SESSION#, MCPTOKEN#, and USER# items from a stale AccountStore!
    let stale = solid_hosted_common::AccountStore::new();
    stale.upsert_account(org.clone());
    stale.upsert_user(OrgUser {
        user_id: "usr_deleted_ghost".into(),
        org_id: "org_s003".into(),
        username: "ghost".into(),
        role: OrgRole::Viewer,
        enabled: true,
        created_at_epoch_s: now_s,
        auth_epoch: 1,
    });
    stale.upsert_credential(dev_cred.clone());
    stale.insert_session(dev_sess.clone());
    stale.upsert_mcp_token(solid_hosted_common::McpTokenRecord {
        token_id: "tok_ghost".into(),
        token_sha256: "ghost_hash".into(),
        account_id: "org_s003".into(),
        user_id: "usr_deleted_ghost".into(),
        name: "ghost".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: now_s,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: now_s + 3600,
        ..solid_hosted_common::McpTokenRecord::default()
    });
    store.hydrate_account_store(&stale).await.unwrap();
    assert!(stale.get_user("usr_deleted_ghost").is_none());
    assert!(stale.get_credential(&dev_cred_id).is_none());
    assert!(!stale.has_session(&dev_sess.token_sha256));
    assert!(!stale.has_mcp_token("ghost_hash"));
    assert!(stale.get_user("usr_s003_own").is_some());

    ddb_srv.abort();
}

#[test]
fn audit_v092_solid_004_playground_marker_panic_and_opaque_sandbox() {
    use solid_daemon::playground::extract_playground_dom_markers;

    // 1. Reversed markers MUST NOT panic and MUST return None!
    let reversed = "prefix __SOLID_DOM_END__ middle __SOLID_DOM_START__ suffix";
    let (out, dom) = extract_playground_dom_markers(reversed);
    assert_eq!(out, reversed);
    assert!(dom.is_none());

    // 2. End marker before start marker PLUS real end marker after start -> extracts clean HTML!
    let dup_end = "__SOLID_DOM_END__ pre __SOLID_DOM_START__<div>ok</div>__SOLID_DOM_END__ tail";
    let (out2, dom2) = extract_playground_dom_markers(dup_end);
    assert_eq!(out2, "__SOLID_DOM_END__ pre");
    assert_eq!(dom2.as_deref(), Some("<div>ok</div>"));

    // 3. Unclosed start marker + multi-byte UTF-8 -> clean None, zero panic!
    let unclosed = "hello 🚀 __SOLID_DOM_START__ <div>unclosed 🔥";
    let (out3, dom3) = extract_playground_dom_markers(unclosed);
    assert_eq!(out3, unclosed);
    assert!(dom3.is_none());

    // 4. Normal well-formed markers!
    let normal = "log line\n__SOLID_DOM_START__\n<p>hello</p>\n__SOLID_DOM_END__";
    let (out4, dom4) = extract_playground_dom_markers(normal);
    assert_eq!(out4, "log line");
    assert_eq!(dom4.as_deref(), Some("<p>hello</p>"));

    // 5. `runtime.html` & `app.js` MUST enforce opaque `sandbox=""` with ZERO `allow-same-origin`
    //    and ZERO `contentDocument` cross-boundary DOM access!
    let site_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site/public");
    let runtime_html = std::fs::read_to_string(site_dir.join("runtime.html")).unwrap();
    let app_js = std::fs::read_to_string(site_dir.join("app.js")).unwrap();
    assert!(
        runtime_html.contains(r#"id="dom-preview-frame" sandbox="""#),
        "runtime.html iframe must restore opaque sandbox=\"\""
    );
    assert!(
        !runtime_html.contains("allow-same-origin"),
        "runtime.html must NOT contain allow-same-origin"
    );
    assert!(
        app_js.contains(r#"domFrame.setAttribute("sandbox", "")"#),
        "app.js must enforce sandbox=\"\""
    );
    assert!(
        !app_js.contains("contentDocument"),
        "app.js must NOT access iframe.contentDocument"
    );
    assert!(
        !app_js.contains("allow-same-origin"),
        "app.js must NOT reference allow-same-origin"
    );
}

#[tokio::test]
async fn audit_v092_solid_005_billing_revocation_fail_closed_metering_and_overage_debit() {
    use hmac::{Hmac, Mac};
    use solid_core::{NetworkTunnel, TunnelHttpRequest};
    use solid_hosted_egress::{hex_encode, BastionEgressReply, BastionEgressTunnel};

    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let wh_secret = "whsec_solid_005";
    let replica_a = new_cluster_replica(store.clone(), Some(wh_secret));
    let replica_b = new_cluster_replica(store.clone(), Some(wh_secret));

    let org = AccountRecord {
        account_id: "org_s005_bill".into(),
        handle: "Billing Org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 1,
        prepaid_microcents: 0,
        owned_tenants: vec!["app_s005_1".into()],
        env_vars: BTreeMap::new(),
        stripe_customer_id: Some("cus_s005".into()),
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    let tenant = TenantRecord {
        tenant_id: "app_s005_1".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        prepaid_microcents: 0,
        domains: vec!["bill005.grexie.dev".into()],
        owner_account_id: Some("org_s005_bill".into()),
        ..TenantRecord::default()
    };
    store.save_account(&org).await.unwrap();
    store.save_tenant(&tenant).await.unwrap();
    replica_a.accounts.upsert_account(org.clone());
    replica_a.registry.upsert_tenant(tenant.clone());

    let solid_bytes = build_test_solid(r#"(module (func (export "run") (nop)))"#, "bill");
    replica_a
        .deploy_release("app_s005_1", solid_bytes.clone())
        .await
        .unwrap();

    // Baseline execution succeeds (200).
    let ok_resp = replica_a
        .execute_tenant_http("bill005.grexie.dev", "GET", "/")
        .await;
    assert_eq!(ok_resp.status(), 200);

    let sign_wh = |payload: &str| {
        let ts = solid_hosted_common::now_epoch_s();
        let mut mac = Hmac::<Sha256>::new_from_slice(wh_secret.as_bytes()).unwrap();
        mac.update(format!("{ts}.{payload}").as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        let mut hdr = hyper::HeaderMap::new();
        hdr.insert(
            "stripe-signature",
            HeaderValue::from_str(&format!("t={ts},v1={sig}")).unwrap(),
        );
        hdr
    };

    // (1) `customer.subscription.deleted` MUST clear `subscription_active = false` in DynamoDB AND local registry!
    let cancel_payload = serde_json::json!({
        "id": "evt_s005_cancel",
        "type": "customer.subscription.deleted",
        "data": { "object": { "customer": "cus_s005", "metadata": { "account_id": "org_s005_bill", "app_count": "1" } } }
    })
    .to_string();
    let wh_resp = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_wh(&cancel_payload),
        Bytes::from(cancel_payload),
    )
    .await
    .unwrap();
    assert_eq!(wh_resp.status(), 200);

    // Local Replica A immediately returns public HTTP 503 Service Unavailable (zero billing leakage!).
    let suspended_a = replica_a
        .execute_tenant_http("bill005.grexie.dev", "GET", "/")
        .await;
    assert_eq!(
        suspended_a.status(),
        503,
        "cancelled subscription MUST immediately block public execution with 503"
    );

    // Replica B syncs from DynamoDB -> persisted `subscription_active == false` -> ALSO 503!
    replica_b.sync_tenants_from_control_plane().await;
    assert!(
        !replica_b
            .registry
            .get_tenant("app_s005_1")
            .unwrap()
            .subscription_active,
        "subscription_active = false MUST be persisted to DynamoDB"
    );
    let suspended_b = replica_b
        .execute_tenant_http("bill005.grexie.dev", "GET", "/")
        .await;
    assert_eq!(suspended_b.status(), 503);

    // Re-activating via `checkout.session.completed` restores `subscription_active = true`,
    // and `invoice.payment_failed` clears `subscription_active = false` again!
    let renew_payload = serde_json::json!({
        "id": "evt_s005_renew",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "payment_status": "paid",
                "currency": "usd",
                "customer": "cus_s005",
                "amount_total": 1000,
                "metadata": { "account_id": "org_s005_bill", "kind": "base_apps", "app_count": "1" }
            }
        }
    })
    .to_string();
    let renew_resp = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_wh(&renew_payload),
        Bytes::from(renew_payload),
    )
    .await
    .unwrap();
    assert_eq!(renew_resp.status(), 200);
    assert!(replica_a.registry.get_tenant("app_s005_1").unwrap().subscription_active);

    let fail_payload = serde_json::json!({
        "id": "evt_s005_inv_fail",
        "type": "invoice.payment_failed",
        "data": { "object": { "customer": "cus_s005", "metadata": { "account_id": "org_s005_bill" } } }
    })
    .to_string();
    let fail_resp = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/billing/webhook",
        &sign_wh(&fail_payload),
        Bytes::from(fail_payload),
    )
    .await
    .unwrap();
    assert_eq!(fail_resp.status(), 200);
    assert!(!replica_a.registry.get_tenant("app_s005_1").unwrap().subscription_active);
    replica_b.sync_tenants_from_control_plane().await;
    assert!(!replica_b.registry.get_tenant("app_s005_1").unwrap().subscription_active);

    // (2) `record_db_metering` & availability check MUST fail closed with public HTTP 503
    //     when compute overage cannot be paid (NEVER silently swallow `Err(PaymentRequired)` and return 200!).
    let mut exhausted_t = replica_a.registry.get_tenant("app_s005_1").unwrap();
    exhausted_t.subscription_active = true;
    exhausted_t.period_fuel_consumed = 50_000_000; // included 50M fuel already exhausted, prepaid_microcents == 0!
    replica_a.registry.upsert_tenant(exhausted_t.clone());
    let overage_resp = replica_a
        .execute_tenant_http("bill005.grexie.dev", "GET", "/")
        .await;
    assert_eq!(
        overage_resp.status(),
        503,
        "exhausted allowance MUST fail closed with public 503!"
    );

    // (3) Egress overage atomically debits `ACCOUNT#.prepaid_microcents` in DynamoDB via CAS!
    let mut funded_org = store.load_account_consistent("org_s005_bill").await.unwrap().unwrap();
    funded_org.prepaid_microcents = 5_000; // 3 MiB egress costs 3 * 1500 = 4500 microcents
    store.save_account(&funded_org).await.unwrap();
    replica_a.accounts.upsert_account(funded_org.clone());

    let mut egress_t = replica_a.registry.get_tenant("app_s005_1").unwrap();
    egress_t.period_egress_bytes = SubscriptionTier::Starter.quotas().included_egress_bytes;
    replica_a.registry.upsert_tenant(egress_t);

    // Spawn mock egress proxy returning 16 bytes.
    let egress_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let egress_addr = egress_listener.local_addr().unwrap();
    let egress_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = egress_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: hyper::Request<hyper::body::Incoming>| async move {
                    let reply = BastionEgressReply {
                        status: 200,
                        headers: vec![],
                        body_b64: hex_encode(b"0123456789abcdef"),
                    };
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(serde_json::to_vec(&reply).unwrap())))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let tunnel = BastionEgressTunnel::new(
        "app_s005_1",
        format!("http://{egress_addr}/egress"),
        "egress-secret-1234",
        replica_a.registry.clone(),
    )
    .with_accounts(replica_a.accounts.clone())
    .with_overage_debitor(Arc::new(store.clone()));

    let res = tunnel
        .send_http(TunnelHttpRequest {
            method: "GET".into(),
            uri: "https://example.com/ping".into(),
            headers: vec![],
            body: Bytes::from_static(b"hello"),
        })
        .await;
    assert!(res.is_ok(), "first overage egress should succeed: {res:?}");
    // 1 MiB unit for outbound (1500) + 1 MiB unit for inbound (1500) = 3000 microcents debited atomically in DDB!
    let after_debit = store
        .load_account_consistent("org_s005_bill")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_debit.prepaid_microcents, 2_000,
        "egress overage MUST atomically debit ACCOUNT#.prepaid_microcents in DynamoDB"
    );

    // Next request needs 3000 microcents (1500 out + 1500 in), only 2000 remains -> fails closed!
    let res2 = tunnel
        .send_http(TunnelHttpRequest {
            method: "GET".into(),
            uri: "https://example.com/ping2".into(),
            headers: vec![],
            body: Bytes::from_static(b"hello"),
        })
        .await;
    assert!(
        res2.is_err(),
        "exhausted prepaid_microcents MUST reject subsequent egress overage"
    );

    // (4) CAS account mutations (`update_account_env_atomic`, `delete_tenant_atomic`) preserve
    //     concurrent Stripe credits via CAS retries instead of clobbering `prepaid_microcents`!
    ddb_state.lock().unwrap().inject_account_cas_bump = Some(("org_s005_bill".into(), 99_000));
    let before_del_bal = store
        .load_account_consistent("org_s005_bill")
        .await
        .unwrap()
        .unwrap()
        .prepaid_microcents;
    let stale_acc = funded_org.clone();
    store
        .delete_tenant_atomic("app_s005_1", &stale_acc)
        .await
        .unwrap();
    let after_del = store
        .load_account_consistent("org_s005_bill")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_del.prepaid_microcents,
        before_del_bal + 99_000,
        "delete_tenant_atomic CAS MUST preserve concurrent prepaid_microcents credit"
    );
    assert!(!after_del.owned_tenants.iter().any(|t| t == "app_s005_1"));

    egress_srv.abort();
    ddb_srv.abort();
}

#[tokio::test]
async fn audit_v092_solid_006_stack_tx_sealed_secrets_and_ddb_write_failure_503() {
    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica_a = new_cluster_replica(store.clone(), None);
    let replica_b = new_cluster_replica(store.clone(), None);

    let now_s = solid_hosted_common::now_epoch_s();
    let org = AccountRecord {
        account_id: "org_s006".into(),
        handle: "S006 Org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 4,
        prepaid_microcents: 0,
        owned_tenants: vec!["app_s006_1".into()],
        env_vars: BTreeMap::new(),
        stripe_customer_id: None,
        created_at_epoch_s: now_s,
        ..AccountRecord::default()
    };
    let owner = OrgUser {
        user_id: "usr_s006_own".into(),
        org_id: "org_s006".into(),
        username: "owner".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: now_s,
        auth_epoch: 1,
    };
    let dev = OrgUser {
        user_id: "usr_s006_dev".into(),
        org_id: "org_s006".into(),
        username: "dev".into(),
        role: OrgRole::Developer,
        enabled: true,
        created_at_epoch_s: now_s,
        auth_epoch: 1,
    };
    let owner_sess_tok = "ss_s006_owner";
    let owner_sess = SessionRecord {
        token_sha256: PasskeyAuth::sha256_hex(owner_sess_tok),
        org_id: "org_s006".into(),
        user_id: "usr_s006_own".into(),
        auth_epoch: 1,
        expires_at_epoch_s: now_s + 3600,
    };
    let (existing_tok_raw, existing_tok_rec) = replica_a.passkey.build_mcp_token_with_scopes(
        "org_s006",
        &owner,
        "existing".into(),
        None,
    );
    let _ = existing_tok_raw;
    let app = TenantRecord {
        tenant_id: "app_s006_1".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["s006.grexie.dev".into()],
        owner_account_id: Some("org_s006".into()),
        storage_mounts: vec![S3MountConfig {
            mount_path: "/data".into(),
            bucket: "bkt".into(),
            prefix: "".into(),
            endpoint_url: None,
            region: "eu-west-1".into(),
            access_key_id: "AKIAEXAMPLE123456".into(),
            secret_access_key: "super-secret-s3-key".into(),
            secret_access_key_sealed: Some(false),
            force_path_style: false,
            readonly: false,
        }],
        ..TenantRecord::default()
    };

    store.save_account(&org).await.unwrap();
    store.save_user(&owner).await.unwrap();
    store.save_user(&dev).await.unwrap();
    store.save_session(&owner_sess).await.unwrap();
    store.save_mcp_token(&existing_tok_rec).await.unwrap();
    store.save_tenant(&app).await.unwrap();
    replica_a.sync_tenants_from_control_plane().await;

    // (1) `STACK_TX#` MUST encrypt all secret env vars BEFORE writing to DynamoDB (never plaintext!)
    //     and strip raw YAML environment values from persisted manifest!
    let secret_plaintext = "super-secret-stack-token-999";
    let stack_yaml = format!(
        r#"
name: secret-stack
services:
  api:
    solid: ./api.solid
    secrets:
      - API_SECRET
    environment:
      PUBLIC_VAR: visible-ok
      API_SECRET: {secret_plaintext}
"#
    );
    let ctx = AuthContext::from_session(org.clone(), owner.clone());
    let (tx_id, _) = stacks::prepare_stack_deploy(
        &replica_a,
        &ctx,
        stacks::StackDeployRequest {
            stack_yaml: stack_yaml.clone(),
            name: None,
            resolved_envs: HashMap::new(),
            services_artifacts: HashMap::new(),
            create_upload_urls: true,
            ttl_seconds: None,
        },
    )
    .await
    .unwrap();

    // Inspect raw DynamoDB `STACK_TX#<tx_id>` item: MUST NOT contain plaintext secret!
    {
        let st = ddb_state.lock().unwrap();
        let row = st
            .items
            .get(&(format!("STACK_TX#{tx_id}"), "STACK_TX".into()))
            .expect("STACK_TX# row persisted");
        let raw_json = row["record_json"]["S"].as_str().unwrap();
        assert!(
            !raw_json.contains(secret_plaintext),
            "STACK_TX# MUST NEVER store plaintext secret in DynamoDB! got: {raw_json}"
        );
        assert!(
            raw_json.contains("enc:v1:"),
            "STACK_TX# secret must be AES-256-GCM sealed with enc:v1:"
        );
        assert!(
            raw_json.contains("visible-ok"),
            "non-secret env var should remain intact"
        );
    }

    // Stage & commit on Replica B (empty RAM) -> unseals STACK_TX# cleanly and seals TENANT#!
    let solid_bytes = build_test_solid(r#"(module (func (export "run") (nop)))"#, "api");
    stacks::stage_stack_service_binary(&replica_b, &tx_id, "api", solid_bytes)
        .await
        .unwrap();
    let summary = stacks::commit_stack_tx(&replica_b, "org_s006", &tx_id)
        .await
        .unwrap();
    let api_tid = summary.services["api"].app_id.clone();
    let committed_t = replica_b.registry.get_tenant(&api_tid).unwrap();
    assert_eq!(committed_t.env_vars["API_SECRET"].value, secret_plaintext);
    // And in DynamoDB, TENANT# is sealed with tenant AAD (zero plaintext!).
    {
        let st = ddb_state.lock().unwrap();
        let row = st
            .items
            .get(&(format!("TENANT#{api_tid}"), "META".into()))
            .unwrap();
        assert!(!row["record_json"]["S"].as_str().unwrap().contains(secret_plaintext));
    }

    // Without SecretsCipher, `prepare_stack_deploy` MUST fail closed and write ZERO items!
    let store_no_cipher = store.clone().with_secrets_cipher(None);
    let replica_no_cipher = new_cluster_replica(store_no_cipher, None);
    replica_no_cipher.accounts.upsert_account(org.clone());
    let no_cipher_res = stacks::prepare_stack_deploy(
        &replica_no_cipher,
        &ctx,
        stacks::StackDeployRequest {
            stack_yaml,
            name: Some("no-cipher-stack".into()),
            resolved_envs: HashMap::new(),
            services_artifacts: HashMap::new(),
            create_upload_urls: true,
            ttl_seconds: None,
        },
    )
    .await;
    assert!(
        no_cipher_res.is_err(),
        "STACK_TX# persistence without SecretsCipher MUST fail closed"
    );

    // (2) Mock DynamoDB write failures MUST return HTTP 503 WITHOUT mutating in-memory state!
    ddb_state.lock().unwrap().fail_all_writes = true;

    let mut hdrs = hyper::HeaderMap::new();
    hdrs.insert(
        "cookie",
        HeaderValue::from_str(&format!("solid_session={owner_sess_tok}")).unwrap(),
    );
    hdrs.insert("origin", HeaderValue::from_static("https://solid.grexie.com"));
    hdrs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    hdrs.insert("content-type", HeaderValue::from_static("application/json"));

    // POST /api/auth/mcp-tokens -> 503, token NOT added to RAM
    let pre_toks = replica_a.accounts.list_mcp_tokens_for_user("usr_s006_own").len();
    let r_mint = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/auth/mcp-tokens",
        &hdrs,
        Bytes::from_static(br#"{"name":"should-fail"}"#),
    )
    .await
    .unwrap();
    assert_eq!(r_mint.status(), 503);
    assert_eq!(
        replica_a.accounts.list_mcp_tokens_for_user("usr_s006_own").len(),
        pre_toks
    );

    // DELETE /api/auth/mcp-tokens/:id -> 503, existing token NOT revoked in RAM
    let r_rev = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::DELETE,
        &format!("/api/auth/mcp-tokens/{}", existing_tok_rec.token_id),
        &hdrs,
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(r_rev.status(), 503);
    assert_eq!(
        replica_a.accounts.list_mcp_tokens_for_user("usr_s006_own").len(),
        pre_toks
    );

    // POST /api/org/users/invite -> 503, invited user NOT added to RAM
    let r_inv = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/org/users/invite",
        &hdrs,
        Bytes::from_static(br#"{"username":"newbie","role":"viewer"}"#),
    )
    .await
    .unwrap();
    assert_eq!(r_inv.status(), 503);
    assert!(!replica_a.accounts.username_exists_in_org("org_s006", "newbie"));

    // POST /api/org/users/:uid/reset -> 503, target user auth_epoch NOT bumped in RAM
    let r_rst = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/org/users/usr_s006_dev/reset",
        &hdrs,
        Bytes::from_static(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(r_rst.status(), 503);
    assert_eq!(replica_a.accounts.get_user("usr_s006_dev").unwrap().auth_epoch, 1);

    // PATCH /api/org/users/:uid -> 503, target user NOT disabled in RAM
    let r_patch = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::PATCH,
        "/api/org/users/usr_s006_dev",
        &hdrs,
        Bytes::from_static(br#"{"enabled":false}"#),
    )
    .await
    .unwrap();
    assert_eq!(r_patch.status(), 503);
    assert!(replica_a.accounts.get_user("usr_s006_dev").unwrap().enabled);

    // PUT /api/org/env -> 503, org env NOT mutated in RAM
    let r_oenv = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::PUT,
        "/api/org/env",
        &hdrs,
        Bytes::from_static(br#"{"key":"NEW_ORG_KEY","value":"v","secret":false}"#),
    )
    .await
    .unwrap();
    assert_eq!(r_oenv.status(), 503);
    assert!(!replica_a
        .accounts
        .get_account("org_s006")
        .unwrap()
        .env_vars
        .contains_key("NEW_ORG_KEY"));

    // PUT /api/apps/:id/env -> 503, app env NOT mutated in RAM
    let r_aenv = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::PUT,
        "/api/apps/app_s006_1/env",
        &hdrs,
        Bytes::from_static(br#"{"key":"NEW_APP_KEY","value":"v","secret":false}"#),
    )
    .await
    .unwrap();
    assert_eq!(r_aenv.status(), 503);
    assert!(!replica_a
        .registry
        .get_tenant("app_s006_1")
        .unwrap()
        .env_vars
        .contains_key("NEW_APP_KEY"));

    // DELETE /api/apps/:id/storage -> 503, storage mount NOT removed in RAM
    let r_sdel = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::DELETE,
        "/api/apps/app_s006_1/storage",
        &hdrs,
        Bytes::from_static(br#"{"mount_path":"/data"}"#),
    )
    .await
    .unwrap();
    assert_eq!(r_sdel.status(), 503);
    assert_eq!(
        replica_a
            .registry
            .get_tenant("app_s006_1")
            .unwrap()
            .storage_mounts
            .len(),
        1
    );

    // POST /api/auth/logout -> 503, session NOT falsely removed in RAM
    let r_lo = api::maybe_handle_platform_route(
        &replica_a,
        &hyper::Method::POST,
        "/api/auth/logout",
        &hdrs,
        Bytes::from_static(b"{}"),
    )
    .await
    .unwrap();
    assert_eq!(r_lo.status(), 503);
    assert!(replica_a.accounts.has_session(&owner_sess.token_sha256));

    ddb_srv.abort();
}

#[tokio::test]
async fn audit_v092_solid_008_bucket_transact_quota_conditional_zero_clamp() {
    use solid_db::{DbProvider, Item, KeyValue};

    let state = Arc::new(std::sync::Mutex::new(MockDynamoState::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_srv = state.clone();
    let bucket_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = state_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let st = st.clone();
                    async move {
                        let target = req
                            .headers()
                            .get("x-amz-target")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let payload: serde_json::Value =
                            serde_json::from_slice(&body).unwrap_or(serde_json::json!({}));
                        let (status, resp_json) = handle_mock_ddb_op(&st, &target, &payload);
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(status)
                                .header("content-type", "application/x-amz-json-1.0")
                                .body(Full::new(Bytes::from(resp_json.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let creds = aws_sdk_dynamodb::config::Credentials::new("t", "t", None, None, "t");
    let cfg = aws_sdk_dynamodb::config::Builder::new()
        .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
        .region(aws_sdk_dynamodb::config::Region::new("eu-west-1"))
        .credentials_provider(creds)
        .endpoint_url(format!("http://{addr}"))
        .build();
    let bucket = solid_hosted_dynamodb::DynamoDbBucketProvider::new(
        aws_sdk_dynamodb::Client::from_conf(cfg),
        "solid-bucket-starter",
    );

    let scoped = "app_s008::_::items";
    let prefix = "app_s008::_::";
    let item = Item {
        pk: "k1".into(),
        sk: None,
        attributes_json: format!(r#"{{"payload":"{}"}}"#, "x".repeat(180)),
    };
    let item_size = item.byte_size() as u64;

    // 1. `put_item` MUST combine item write + quota ADD atomically inside `TransactWriteItems`!
    bucket.put_item(scoped, &item).await.unwrap();
    assert_eq!(state.lock().unwrap().transact_write_count, 1);
    assert_eq!(bucket.storage_bytes(prefix).await.unwrap(), item_size);

    // 2. Simulate legacy low counter (`bytes = 10` < `item_size`) + concurrent positive `+5000` ADD
    //    arriving right before the delete's `TransactWriteItems`!
    //    Conditional zero-clamp (`bytes <= :abs_delta`) MUST fail when concurrent `+5000` pushes
    //    `bytes` to `5010`, retry as `ADD bytes -item_size`, and preserve `5010 - item_size`
    //    (NEVER wiping concurrent positive `ADD` to 0!).
    {
        let mut st = state.lock().unwrap();
        st.items.insert(
            (format!("STORAGE#{prefix}"), "BYTES".into()),
            serde_json::json!({
                "pk": { "S": format!("STORAGE#{prefix}") },
                "sk": { "S": "BYTES" },
                "bytes": { "N": "10" }
            }),
        );
        st.inject_storage_add_before_tx = Some((prefix.to_string(), 5_000));
    }
    bucket
        .delete_item(scoped, &KeyValue { pk: "k1".into(), sk: None })
        .await
        .unwrap();
    assert_eq!(
        bucket.storage_bytes(prefix).await.unwrap(),
        5_010 - item_size,
        "concurrent positive ADD must NEVER be wiped by zero-clamp!"
    );

    // 3. Without a concurrent positive ADD, deleting a legacy item exceeding counter clamps cleanly to 0!
    let item2 = Item {
        pk: "k2".into(),
        sk: None,
        attributes_json: format!(r#"{{"payload":"{}"}}"#, "y".repeat(180)),
    };
    bucket.put_item(scoped, &item2).await.unwrap();
    {
        let mut st = state.lock().unwrap();
        st.items.insert(
            (format!("STORAGE#{prefix}"), "BYTES".into()),
            serde_json::json!({
                "pk": { "S": format!("STORAGE#{prefix}") },
                "sk": { "S": "BYTES" },
                "bytes": { "N": "5" }
            }),
        );
    }
    bucket
        .delete_item(scoped, &KeyValue { pk: "k2".into(), sk: None })
        .await
        .unwrap();
    assert_eq!(bucket.storage_bytes(prefix).await.unwrap(), 0);

    bucket_srv.abort();
}

#[tokio::test]
async fn audit_v092_solid_009_console_and_oauth_strict_csp_and_no_third_origin_scripts() {
    // 1. Static asset assertions on `site/public/console.html` & `site/public/posthog.js`:
    let site_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site/public");
    let console_html = std::fs::read_to_string(site_dir.join("console.html")).unwrap();
    let posthog_js = std::fs::read_to_string(site_dir.join("posthog.js")).unwrap();

    assert!(
        console_html.contains("https://hello.grexie.com/support.js"),
        "console.html should load first-party Grexie Support widget"
    );
    assert!(
        !console_html.contains("p.grexie.com"),
        "console.html MUST NOT reference p.grexie.com"
    );
    assert!(
        !console_html.contains("/posthog.js"),
        "console.html MUST NOT load /posthog.js"
    );
    assert!(
        !console_html.contains("__grexieSupportReplay"),
        "console.html MUST NOT define or reference __grexieSupportReplay"
    );
    // Only first-party https://hello.grexie.com/support.js is permitted as an external <script> on console.html!
    for line in console_html.lines() {
        if line.contains("<script") && (line.contains("https://") || line.contains("http://")) {
            assert!(
                line.contains("https://hello.grexie.com/support.js"),
                "unexpected external <script> on console.html: {line}"
            );
        }
    }
    // Plain external support link preserved!
    assert!(
        console_html.contains(
            r#"<a href="https://hello.grexie.com" target="_blank" rel="noopener noreferrer">"#
        ),
        "console.html should provide plain external support link"
    );
    // PostHog script disables session recording & external array.js loading & bails on /console + /oauth!
    assert!(posthog_js.contains("disable_session_recording = true"));
    assert!(!posthog_js.contains("startSessionRecording"));
    assert!(!posthog_js.contains("/static/array.js"));
    assert!(!posthog_js.contains("__grexieSupportReplay"));

    // 2. Unit check on `harden_platform_csp`:
    // - `/oauth/authorize` strips BOTH hello.grexie.com & p.grexie.com (`script-src 'self'`).
    // - `/console*` strips p.grexie.com & arbitrary third parties while allowing ONLY first-party hello.grexie.com.
    let permissive = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' https://hello.grexie.com https://p.grexie.com https://evil.example; connect-src 'self' https://hello.grexie.com https://p.grexie.com";
    let oauth_hardened = solid_daemon::harden_platform_csp(permissive, "/oauth/authorize");
    assert!(
        oauth_hardened.contains("script-src 'self'"),
        "missing strict script-src 'self' on /oauth/authorize: {oauth_hardened}"
    );
    assert!(
        !oauth_hardened.contains("hello.grexie.com"),
        "hello.grexie.com must be stripped on /oauth/authorize: {oauth_hardened}"
    );
    assert!(
        !oauth_hardened.contains("p.grexie.com"),
        "p.grexie.com must be stripped on /oauth/authorize: {oauth_hardened}"
    );
    assert!(oauth_hardened.contains("frame-ancestors 'none'"));

    for console_path in ["/console.html", "/console", "/console/"] {
        let hardened = solid_daemon::harden_platform_csp(permissive, console_path);
        assert!(
            hardened.contains("script-src 'self' https://hello.grexie.com"),
            "missing console support script-src on {console_path}: {hardened}"
        );
        assert!(
            hardened.contains("wss://hello.grexie.com"),
            "missing wss://hello.grexie.com connect-src on {console_path}: {hardened}"
        );
        assert!(
            !hardened.contains("p.grexie.com") && !hardened.contains("evil.example"),
            "analytics/third-party origins must be stripped on {console_path}: {hardened}"
        );
        assert!(hardened.contains("frame-ancestors 'none'"));
    }

    // 3. End-to-end daemon HTTP response check on BOTH `solid.grexie.com/console.html` AND `/oauth/authorize`!
    let (daemon, _, _) = new_test_daemon("adm-s009");
    let mut env_vars = BTreeMap::new();
    env_vars.insert(
        "CONTENT_SECURITY_POLICY".to_string(),
        solid_hosted_common::EnvVarEntry {
            value: permissive.to_string(),
            secret: false,
            value_sealed: Some(false),
        },
    );
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "solid-official".into(),
        tier: SubscriptionTier::Pro,
        subscription_active: true,
        domains: vec!["solid.grexie.com".into()],
        env_vars,
        ..TenantRecord::default()
    });
    let tmp_dir = std::env::temp_dir().join(format!("solid_s009_{}", PasskeyAuth::random_hex(6)));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("console.html"), &console_html).unwrap();
    let out_solid = tmp_dir.join("site.solid");
    solid_compiler::pages::build_pages_bundle(
        &tmp_dir,
        Some(out_solid.clone()),
        Some("solid-official"),
        false,
        None,
    )
    .unwrap();
    let bundle = Bytes::from(std::fs::read(&out_solid).unwrap());
    let _ = std::fs::remove_dir_all(&tmp_dir);
    daemon.deploy_release("solid-official", bundle).await.unwrap();

    // Check BOTH `/console.html` (canonical 308 redirect or 200) AND `/console/` (200 HTML)
    // serve strict console CSP allowing ONLY `'self'` + `hello.grexie.com` (and zero `p.grexie.com`)!
    let console_html_resp = daemon
        .execute_tenant_http("solid.grexie.com", "GET", "/console.html")
        .await;
    assert!(matches!(console_html_resp.status().as_u16(), 200 | 308));
    let console_html_csp = console_html_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        console_html_csp.contains("script-src 'self' https://hello.grexie.com"),
        "got: {console_html_csp}"
    );
    assert!(!console_html_csp.contains("p.grexie.com"), "got: {console_html_csp}");
    assert!(!console_html_csp.contains("evil.example"), "got: {console_html_csp}");

    let console_resp = daemon
        .execute_tenant_http("solid.grexie.com", "GET", "/console/")
        .await;
    assert_eq!(console_resp.status(), 200);
    let console_csp = console_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        console_csp.contains("script-src 'self' https://hello.grexie.com"),
        "got: {console_csp}"
    );
    assert!(!console_csp.contains("p.grexie.com"), "got: {console_csp}");
    assert!(!console_csp.contains("evil.example"), "got: {console_csp}");
    let console_body = String::from_utf8(
        console_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(console_body.contains("https://hello.grexie.com/support.js"));
    assert!(!console_body.contains("p.grexie.com"));

    // Check `/oauth/authorize` serves strict `script-src 'self'` with ZERO third-origin `<script>` tags!
    let reg_resp = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::POST,
        "/oauth/register",
        "",
        &hyper::HeaderMap::new(),
        Bytes::from_static(
            br#"{"client_name":"CSP Test","redirect_uris":["http://127.0.0.1:9999/cb"]}"#,
        ),
        "127.0.0.1".parse().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(reg_resp.status(), 201);
    let reg_json: serde_json::Value =
        serde_json::from_slice(&reg_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let client_id = reg_json["client_id"].as_str().unwrap();
    let verifier = "a".repeat(48);
    let challenge = B64U.encode(Sha256::digest(verifier.as_bytes()));
    let auth_resp = oauth::maybe_handle_oauth_route_with_ip(
        &daemon,
        &hyper::Method::GET,
        "/oauth/authorize",
        &format!(
            "client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&code_challenge={challenge}&code_challenge_method=S256"
        ),
        &hyper::HeaderMap::new(),
        Bytes::new(),
        "127.0.0.1".parse().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(auth_resp.status(), 200);
    let auth_csp = auth_resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(auth_csp.contains("script-src 'self'"), "got: {auth_csp}");
    assert!(!auth_csp.contains("hello.grexie.com"), "got: {auth_csp}");
    assert!(!auth_csp.contains("p.grexie.com"), "got: {auth_csp}");
    let auth_html = String::from_utf8(
        auth_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!auth_html.contains("https://hello.grexie.com"));
    assert!(!auth_html.contains("https://p.grexie.com"));
}

#[test]
fn audit_v092_aws_002_and_aws_003_cfn_hardening() {
    let cfn_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/cloudformation.yaml");
    let cfn = std::fs::read_to_string(cfn_path).unwrap();

    // AWS-002: `SolidVnetService` must have DesiredCount: 2 + On-Demand FARGATE anchor (base: 1, weight: 1) + FARGATE_SPOT!
    let vnet_svc = cfn
        .split("SolidVnetService:")
        .nth(1)
        .unwrap()
        .split("SolidDaemonScalableTarget:")
        .next()
        .unwrap();
    assert!(vnet_svc.contains("DesiredCount: 2"));
    assert!(vnet_svc.contains("CapacityProvider: FARGATE\n"));
    assert!(vnet_svc.contains("Base: 1"));
    assert!(vnet_svc.contains("CapacityProvider: FARGATE_SPOT"));
    assert!(vnet_svc.contains("AssignPublicIp: DISABLED"));

    // AWS-003: SecretsEncryptionKey MUST NOT have `Default: UNSET` and MUST require `MinLength: 32`!
    let sek_block = cfn
        .split("SecretsEncryptionKey:")
        .nth(1)
        .unwrap()
        .split("Conditions:")
        .next()
        .unwrap();
    assert!(
        !sek_block.contains("Default:"),
        "SecretsEncryptionKey must NOT have a Default value: {sek_block}"
    );
    assert!(
        sek_block.contains("MinLength: 32"),
        "SecretsEncryptionKey must enforce MinLength: 32: {sek_block}"
    );

    // All 3 task definitions drop ALL Linux capabilities and use ReadonlyRootFilesystem: true!
    assert_eq!(cfn.matches("ReadonlyRootFilesystem: true").count(), 3);
    assert_eq!(cfn.matches("Drop:\n                - ALL").count(), 3);
    // All 3 services run in private subnets with AssignPublicIp: DISABLED!
    assert_eq!(cfn.matches("AssignPublicIp: DISABLED").count(), 3);
    // All 4 DynamoDB tables enforce DeletionProtectionEnabled & PITR, plus TTL on control table!
    assert_eq!(cfn.matches("DeletionProtectionEnabled: true").count(), 4);
    assert_eq!(cfn.matches("PointInTimeRecoveryEnabled: true").count(), 4);
    assert!(cfn.contains("AttributeName: ttl_epoch_s"));
}

#[tokio::test]
async fn ddb_90_day_inactivity_cleanup_bumps_control_version_only_on_removal_and_refreshes_ttl() {
    use solid_daemon::api::{self, CallerResolution};
    use solid_daemon::oauth::OAuthClient;
    use solid_hosted_common::{
        McpTokenRecord, OrgRole, OrgUser, INACTIVE_CONNECTION_TTL_SECS, SECONDS_PER_DAY,
    };

    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica = new_cluster_replica(store.clone(), None);
    let t0 = 1_750_000_000u64;

    let org = AccountRecord {
        account_id: "org_ddb_inact".into(),
        handle: "DDB Inact".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 1,
        created_at_epoch_s: t0,
        signup_at_epoch_s: t0,
        ..AccountRecord::default()
    };
    let user = OrgUser {
        user_id: "usr_ddb_inact".into(),
        org_id: "org_ddb_inact".into(),
        username: "tim".into(),
        role: OrgRole::Owner,
        enabled: true,
        created_at_epoch_s: t0,
        auth_epoch: 1,
    };
    store.save_account(&org).await.unwrap();
    store.save_user(&user).await.unwrap();

    let raw_active = "sh_live_ddb_active_tok_001";
    let hash_active = PasskeyAuth::sha256_hex(raw_active);
    let active_tok = McpTokenRecord {
        token_id: "tok_ddb_act".into(),
        token_sha256: hash_active.clone(),
        account_id: org.account_id.clone(),
        user_id: user.user_id.clone(),
        name: "Active".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: t0,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: t0 + 365 * SECONDS_PER_DAY,
        last_used_at: Some(t0 as i64),
        bound_client_id: Some("cid_ddb_act".into()),
        ..McpTokenRecord::default()
    };
    let stale_tok = McpTokenRecord {
        token_id: "tok_ddb_stale".into(),
        token_sha256: PasskeyAuth::sha256_hex("sh_live_ddb_stale_tok_002"),
        account_id: org.account_id.clone(),
        user_id: user.user_id.clone(),
        name: "Stale".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: t0,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: t0 + 365 * SECONDS_PER_DAY,
        last_used_at: None,
        bound_client_id: Some("cid_ddb_stale".into()),
        ..McpTokenRecord::default()
    };
    store.save_mcp_token(&active_tok).await.unwrap();
    store.save_mcp_token(&stale_tok).await.unwrap();
    replica.accounts.upsert_account(org);
    replica.accounts.upsert_user(user);
    replica.accounts.upsert_mcp_token(active_tok);
    replica.accounts.upsert_mcp_token(stale_tok.clone());

    let cli_act = OAuthClient {
        client_id: "cid_ddb_act".into(),
        client_name: "Active Client".into(),
        redirect_uris: vec!["claude://cb".into()],
        created_at_epoch_s: t0,
        expires_at_epoch_s: t0 + 90 * SECONDS_PER_DAY,
        last_used_at: Some(t0 as i64),
        is_cimd: false,
    };
    let cli_stale = OAuthClient {
        client_id: "cid_ddb_stale".into(),
        client_name: "Stale Client".into(),
        redirect_uris: vec!["claude://cb".into()],
        created_at_epoch_s: t0,
        expires_at_epoch_s: t0 + 90 * SECONDS_PER_DAY,
        last_used_at: Some(t0 as i64),
        is_cimd: false,
    };
    store
        .save_json_item_with_ttl(
            "OAUTH_CLIENT#cid_ddb_act",
            "OAUTH_CLIENT",
            &cli_act,
            cli_act.expires_at_epoch_s,
        )
        .await
        .unwrap();
    store
        .save_json_item_with_ttl(
            "OAUTH_CLIENT#cid_ddb_stale",
            "OAUTH_CLIENT",
            &cli_stale,
            cli_stale.expires_at_epoch_s,
        )
        .await
        .unwrap();
    replica.oauth.upsert_client(cli_act);
    replica.oauth.upsert_client(cli_stale);

    // 1. Active use on day 50 updates `last_used_at` AND refreshes DynamoDB `ttl_epoch_s` to day 50 + 90d!
    let day50 = t0 + 50 * SECONDS_PER_DAY;
    let mut act_hdrs = hyper::HeaderMap::new();
    act_hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {raw_active}")).unwrap(),
    );
    assert!(matches!(
        api::resolve_caller_detailed_at(&replica, &act_hdrs, day50).await,
        CallerResolution::Authenticated(_)
    ));
    {
        let st = ddb_state.lock().unwrap();
        let row = st
            .items
            .get(&(format!("MCPTOKEN#{hash_active}"), "MCPTOKEN".into()))
            .expect("active MCPTOKEN# present in DDB");
        let ttl: i64 = row["ttl_epoch_s"]["N"].as_str().unwrap().parse().unwrap();
        assert_eq!(ttl, day50 as i64 + INACTIVE_CONNECTION_TTL_SECS);
    }

    // 2. Idle sweep on day 50 (zero records >= 90d inactive) MUST NOT bump CONTROL#VERSION!
    let v_before_idle = store.load_control_version().await.unwrap().unwrap_or_default();
    let (rem_t0, rem_c0) = replica.sweep_inactive_connections_at(day50).await;
    assert_eq!((rem_t0, rem_c0), (0, 0));
    let v_after_idle = store.load_control_version().await.unwrap().unwrap_or_default();
    assert_eq!(
        v_after_idle.accounts, v_before_idle.accounts,
        "idle inactivity sweep MUST NOT bump CONTROL#VERSION"
    );

    // 3. Sweep on day 95 removes `stale_tok` & `cid_ddb_stale` from DDB + RAM and bumps `accounts_version`!
    let day95 = t0 + 95 * SECONDS_PER_DAY;
    let (rem_t1, rem_c1) = replica.sweep_inactive_connections_at(day95).await;
    assert_eq!(rem_t1, 1);
    assert_eq!(rem_c1, 1);
    let v_after_purge = store.load_control_version().await.unwrap().unwrap_or_default();
    assert!(
        v_after_purge.accounts > v_after_idle.accounts,
        "inactivity sweep removing expired records MUST bump CONTROL#VERSION.accounts"
    );
    {
        let st = ddb_state.lock().unwrap();
        assert!(!st
            .items
            .contains_key(&(format!("MCPTOKEN#{}", stale_tok.token_sha256), "MCPTOKEN".into())));
        assert!(!st
            .items
            .contains_key(&("OAUTH_CLIENT#cid_ddb_stale".into(), "OAUTH_CLIENT".into())));
        assert!(st
            .items
            .contains_key(&(format!("MCPTOKEN#{hash_active}"), "MCPTOKEN".into())));
        assert!(st
            .items
            .contains_key(&("OAUTH_CLIENT#cid_ddb_act".into(), "OAUTH_CLIENT".into())));
    }

    ddb_srv.abort();
}

// ============================================================================
// Audit 2027-01-02 Remediation Regressions:
//   CLOUD-002, CLOUD-006/NEW-004/NEW-017, CLOUD-009, WEB-001
// ============================================================================

#[tokio::test]
async fn cloud_002_blocks_mcp_session_fixation_and_polls_across_replicas_via_dynamodb() {
    use solid_daemon::{api, oauth, passkey::PasskeyAuth};
    use solid_hosted_common::{AccountRecord, BillingMode, OrgRole, OrgUser, SessionRecord};

    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica_a = new_cluster_replica(store.clone(), None);
    let replica_b = new_cluster_replica(store.clone(), None);
    let replica_c = new_cluster_replica(store.clone(), None);
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    let now_s = solid_hosted_common::now_epoch_s();

    // Seed victim org + owner Passkey session in DynamoDB & Replica B.
    let org = AccountRecord {
        account_id: "org_c002".into(),
        handle: "cloud-002-org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 1,
        created_at_epoch_s: now_s,
        ..AccountRecord::default()
    };
    let owner = OrgUser {
        user_id: "usr_c002_owner".into(),
        org_id: "org_c002".into(),
        username: "victim-owner".into(),
        role: OrgRole::Owner,
        enabled: true,
        auth_epoch: 1,
        created_at_epoch_s: now_s,
    };
    store.save_account(&org).await.unwrap();
    store.save_user(&owner).await.unwrap();
    replica_a.accounts.upsert_account(org.clone());
    replica_a.accounts.upsert_user(owner.clone());
    replica_b.accounts.upsert_account(org.clone());
    replica_b.accounts.upsert_user(owner.clone());
    replica_c.accounts.upsert_account(org.clone());
    replica_c.accounts.upsert_user(owner.clone());

    let owner_sess = format!("ss_{}", PasskeyAuth::random_hex(16));
    let sess_rec = SessionRecord {
        token_sha256: PasskeyAuth::sha256_hex(&owner_sess),
        user_id: owner.user_id.clone(),
        org_id: org.account_id.clone(),
        auth_epoch: owner.auth_epoch,
        expires_at_epoch_s: now_s + 3600,
    };
    store.save_session(&sess_rec).await.unwrap();
    replica_b.accounts.insert_session(sess_rec);

    // 1. Attacker attempts to fix `Mcp-Session-Id` on `initialize` (both arbitrary and `mcpsess_`-prefixed).
    let attacker_sid_raw = "attacker-fixed-session-id";
    let attacker_sid_hex = "mcpsess_00112233445566778899aabbccddeeff";
    for fixed in [attacker_sid_raw, attacker_sid_hex] {
        let mut h = hyper::HeaderMap::new();
        h.insert("mcp-session-id", HeaderValue::from_str(fixed).unwrap());
        let init_r = api::maybe_handle_platform_route_with_ip(
            &replica_a,
            &hyper::Method::POST,
            "/mcp",
            &h,
            Bytes::from(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#),
            ip,
        )
        .await
        .unwrap();
        assert_eq!(init_r.status(), 200);
        let returned_sid = init_r
            .headers()
            .get("mcp-session-id")
            .unwrap()
            .to_str()
            .unwrap();
        assert_ne!(
            returned_sid, fixed,
            "initialize MUST ignore attacker-supplied Mcp-Session-Id"
        );
        assert!(oauth::is_valid_server_mcp_session_id(returned_sid));
    }

    // 2. Attacker calls `solid_hosted_start_signup` on Replica A with a fixed `Mcp-Session-Id` header.
    let mut fix_hdrs = hyper::HeaderMap::new();
    fix_hdrs.insert("mcp-session-id", HeaderValue::from_str(attacker_sid_hex).unwrap());
    let start_r = api::maybe_handle_platform_route_with_ip(
        &replica_a,
        &hyper::Method::POST,
        "/mcp",
        &fix_hdrs,
        Bytes::from(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"solid_hosted_start_signup","arguments":{"client_name":"Fixation Probe"}}}"#,
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(start_r.status(), 200);
    assert!(
        start_r.headers().get("mcp-session-id").is_none(),
        "start_signup MUST NOT echo or bind attacker Mcp-Session-Id"
    );
    let start_body: serde_json::Value =
        serde_json::from_slice(&start_r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let sc = &start_body["result"]["structuredContent"];
    assert_eq!(sc["status"], "pending");
    assert!(sc.get("session_id").is_none());
    let signup_url = sc["signup_url"].as_str().unwrap().to_string();
    let poll_id = sc["poll_id"].as_str().unwrap().to_string();
    let poll_token = sc["poll_token"].as_str().unwrap().to_string();
    let ticket_id = signup_url.split("ticket=").nth(1).unwrap().to_string();

    // Verify BOTH `SIGNUP_TICKET#` and `SIGNUP_POLL#` were persisted to DynamoDB (never plaintext poll_token!).
    {
        let st = ddb_state.lock().unwrap();
        assert!(st
            .items
            .contains_key(&(format!("SIGNUP_TICKET#{ticket_id}"), "SIGNUP_TICKET".into())));
        let poll_row = st
            .items
            .get(&(format!("SIGNUP_POLL#{poll_id}"), "SIGNUP_POLL".into()))
            .expect("SIGNUP_POLL#<poll_id> must be indexed in DynamoDB");
        let poll_json = poll_row["record_json"]["S"].as_str().unwrap();
        assert!(
            !poll_json.contains(&poll_token),
            "raw poll_token must never be stored in plaintext in DynamoDB"
        );
    }

    // 3. Fresh Replica B (empty RAM!) polls BEFORE approval -> MUST see `"pending"` (NOT `"expired"`!).
    let pending_r = api::maybe_handle_platform_route_with_ip(
        &replica_b,
        &hyper::Method::POST,
        "/mcp",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "solid_hosted_start_signup",
                    "arguments": { "poll_id": poll_id, "poll_token": poll_token }
                }
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    let pending_j: serde_json::Value =
        serde_json::from_slice(&pending_r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(pending_j["result"]["structuredContent"]["status"], "pending");

    // 4. Victim approves the ticket on Replica B via `/oauth/approve`.
    let mut approve_hdrs = hyper::HeaderMap::new();
    approve_hdrs.insert(
        "cookie",
        HeaderValue::from_str(&format!("solid_session={owner_sess}")).unwrap(),
    );
    approve_hdrs.insert("origin", HeaderValue::from_static("https://solid.grexie.com"));
    approve_hdrs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
    approve_hdrs.insert("content-type", HeaderValue::from_static("application/json"));
    let approve_r = oauth::maybe_handle_oauth_route_with_ip(
        &replica_b,
        &hyper::Method::POST,
        "/oauth/approve",
        "",
        &approve_hdrs,
        Bytes::from(serde_json::json!({ "ticket": ticket_id }).to_string()),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(approve_r.status(), 200);

    // 5. Attacker's pre-fixed `Mcp-Session-Id` MUST STILL BE UNAUTHENTICATED (401)!
    let hijack_r = api::maybe_handle_platform_route_with_ip(
        &replica_b,
        &hyper::Method::POST,
        "/mcp",
        &fix_hdrs,
        Bytes::from(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"solid_hosted_account_status","arguments":{}}}"#,
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(
        hijack_r.status(),
        401,
        "pre-fixed Mcp-Session-Id must NEVER be elevated after /oauth/approve"
    );

    // 6. Polling with `poll_id` WITHOUT `poll_token`, or with WRONG `poll_token`, MUST fail closed
    //    AND MUST NOT burn the valid single-use claim!
    for bad_args in [
        serde_json::json!({ "poll_id": poll_id }),
        serde_json::json!({ "poll_id": poll_id, "poll_token": "spt_wrong_secret_value" }),
    ] {
        let bad_r = api::maybe_handle_platform_route_with_ip(
            &replica_c,
            &hyper::Method::POST,
            "/mcp",
            &hyper::HeaderMap::new(),
            Bytes::from(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": { "name": "solid_hosted_start_signup", "arguments": bad_args }
                })
                .to_string(),
            ),
            ip,
        )
        .await
        .unwrap();
        assert!(bad_r.headers().get("mcp-session-id").is_none());
        let bad_j: serde_json::Value =
            serde_json::from_slice(&bad_r.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(bad_j["result"]["isError"], true);
        assert_eq!(
            bad_j["result"]["structuredContent"]["status"],
            "invalid_poll_token"
        );
    }

    // 7. Legitimate agent claims on completely fresh Replica C (empty RAM!) with `(poll_id, poll_token)` ->
    //    resolves from DynamoDB `SIGNUP_POLL#` + `SIGNUP_TICKET#` + atomic `SIGNUP_CLAIM#` and mints a
    //    brand-new CSPRNG `mcpsess_*`!
    let claim_r = api::maybe_handle_platform_route_with_ip(
        &replica_c,
        &hyper::Method::POST,
        "/mcp",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "solid_hosted_start_signup",
                    "arguments": { "poll_id": poll_id, "poll_token": poll_token }
                }
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(claim_r.status(), 200);
    let minted_sid = claim_r
        .headers()
        .get("mcp-session-id")
        .expect("claim response must emit fresh Mcp-Session-Id header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(oauth::is_valid_server_mcp_session_id(&minted_sid));
    assert_ne!(minted_sid, attacker_sid_hex);
    let claim_j: serde_json::Value =
        serde_json::from_slice(&claim_r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(claim_j["result"]["structuredContent"]["status"], "connected");
    assert_eq!(claim_j["result"]["structuredContent"]["session_id"], minted_sid);

    // 8. Replaying `(poll_id, poll_token)` a second time MUST fail (single-use atomic claim)!
    let replay_r = api::maybe_handle_platform_route_with_ip(
        &replica_a,
        &hyper::Method::POST,
        "/mcp",
        &hyper::HeaderMap::new(),
        Bytes::from(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "solid_hosted_start_signup",
                    "arguments": { "poll_id": poll_id, "poll_token": poll_token }
                }
            })
            .to_string(),
        ),
        ip,
    )
    .await
    .unwrap();
    assert!(replay_r.headers().get("mcp-session-id").is_none());
    let replay_j: serde_json::Value =
        serde_json::from_slice(&replay_r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(replay_j["result"]["structuredContent"]["status"], "expired");

    // 9. Fresh Replica A authenticates using the newly minted `Mcp-Session-Id` via DynamoDB `MCP_SESSION#`!
    let mut authed_hdrs = hyper::HeaderMap::new();
    authed_hdrs.insert("mcp-session-id", HeaderValue::from_str(&minted_sid).unwrap());
    let ok_r = api::maybe_handle_platform_route_with_ip(
        &replica_a,
        &hyper::Method::POST,
        "/mcp",
        &authed_hdrs,
        Bytes::from(
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"solid_hosted_account_status","arguments":{}}}"#,
        ),
        ip,
    )
    .await
    .unwrap();
    assert_eq!(ok_r.status(), 200);
    let ok_j: serde_json::Value =
        serde_json::from_slice(&ok_r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ok_j["result"]["isError"], false);
    assert_eq!(ok_j["result"]["structuredContent"]["org_id"], "org_c002");

    ddb_srv.abort();
}

#[tokio::test]
async fn cloud_009_webhook_revoke_rbac_scope_and_prod_secret_fail_closed() {
    use solid_daemon::{
        api, mcp, passkey::PasskeyAuth, resolve_admin_token, resolve_cwasm_hmac_secret,
        resolve_egress_shared_secret, resolve_vnet_shared_secret, validate_distinct_prod_secrets,
    };
    use solid_hosted_common::{
        AccountRecord, AuthContext, BillingMode, McpTokenRecord, OrgRole, OrgUser,
    };

    // Part A: RBAC + strict `["webhooks:write"]` scope enforcement on `/api/webhooks/tokens/revoke`
    //         and MCP `solid_hosted_revoke_webhook_token`.
    let (daemon, _, _) = new_test_daemon("adm-c009-strong-token-0123456789abcd");
    let now_s = solid_hosted_common::now_epoch_s();
    let org = AccountRecord {
        account_id: "org_c009".into(),
        handle: "cloud-009-org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 1,
        created_at_epoch_s: now_s,
        ..AccountRecord::default()
    };
    let owner = OrgUser {
        user_id: "usr_c009_owner".into(),
        org_id: "org_c009".into(),
        username: "owner".into(),
        role: OrgRole::Owner,
        enabled: true,
        auth_epoch: 1,
        created_at_epoch_s: now_s,
    };
    let dev = OrgUser {
        user_id: "usr_c009_dev".into(),
        org_id: "org_c009".into(),
        username: "dev".into(),
        role: OrgRole::Developer,
        enabled: true,
        auth_epoch: 1,
        created_at_epoch_s: now_s,
    };
    let viewer = OrgUser {
        user_id: "usr_c009_viewer".into(),
        org_id: "org_c009".into(),
        username: "viewer".into(),
        role: OrgRole::Viewer,
        enabled: true,
        auth_epoch: 1,
        created_at_epoch_s: now_s,
    };
    daemon.accounts.upsert_account(org.clone());
    daemon.accounts.upsert_user(owner.clone());
    daemon.accounts.upsert_user(dev.clone());
    daemon.accounts.upsert_user(viewer.clone());

    // Mint full-privilege MCP tokens for Owner & Viewer, plus ephemeral webhook tokens for both.
    let (owner_full_raw, owner_full_rec) = daemon.passkey.mint_mcp_token(
        &org.account_id,
        &owner,
        "owner-full".into(),
        &daemon.accounts,
    );
    let (viewer_full_raw, viewer_full_rec) = daemon.passkey.mint_mcp_token(
        &org.account_id,
        &viewer,
        "viewer-full".into(),
        &daemon.accounts,
    );
    let mint_wh_tok = |user: &OrgUser| {
        let raw = format!("sh_wh_{}", PasskeyAuth::random_hex(24));
        let rec = McpTokenRecord {
            token_id: format!("tok_wh_{}", PasskeyAuth::random_hex(6)),
            token_sha256: PasskeyAuth::sha256_hex(&raw),
            account_id: org.account_id.clone(),
            user_id: user.user_id.clone(),
            name: format!("{} webhook token", user.username),
            scopes: vec![api::SCOPE_WEBHOOKS_WRITE.to_string()],
            created_at_epoch_s: now_s,
            revoked: false,
            auth_epoch: user.auth_epoch,
            expires_at_epoch_s: now_s + 600,
            last_used_at: Some(now_s as i64),
            ..McpTokenRecord::default()
        };
        (raw, rec)
    };
    let (_owner_wh_raw, owner_wh_rec) = mint_wh_tok(&owner);
    daemon.accounts.upsert_mcp_token(owner_wh_rec.clone());
    let (viewer_wh_raw, viewer_wh_rec) = mint_wh_tok(&viewer);
    daemon.accounts.upsert_mcp_token(viewer_wh_rec.clone());

    let bearer = |tok: &str| {
        let mut h = hyper::HeaderMap::new();
        h.insert("authorization", HeaderValue::from_str(&format!("Bearer {tok}")).unwrap());
        h.insert("content-type", HeaderValue::from_static("application/json"));
        h
    };

    // 1. Viewer CANNOT revoke Owner's full-privilege MCP token -> 403!
    let r1 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/webhooks/tokens/revoke",
        &bearer(&viewer_full_raw),
        Bytes::from(serde_json::json!({ "token_id": owner_full_rec.token_id }).to_string()),
    )
    .await
    .unwrap();
    assert_eq!(r1.status(), 403);
    assert!(daemon.accounts.has_mcp_token(&owner_full_rec.token_sha256));

    // 2. Viewer CANNOT revoke Owner's ephemeral webhook token -> 403!
    let r2 = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/webhooks/tokens/revoke",
        &bearer(&viewer_full_raw),
        Bytes::from(serde_json::json!({ "token_id": owner_wh_rec.token_id }).to_string()),
    )
    .await
    .unwrap();
    assert_eq!(r2.status(), 403);
    assert!(daemon.accounts.has_mcp_token(&owner_wh_rec.token_sha256));

    // 3. Neither Viewer nor Owner can revoke a full-privilege MCP token via `/api/webhooks/tokens/revoke` -> 403!
    for (caller_tok, target_id, target_hash) in [
        (&viewer_full_raw, &viewer_full_rec.token_id, &viewer_full_rec.token_sha256),
        (&owner_full_raw, &owner_full_rec.token_id, &owner_full_rec.token_sha256),
    ] {
        let r = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            "/api/webhooks/tokens/revoke",
            &bearer(caller_tok),
            Bytes::from(serde_json::json!({ "token_id": target_id }).to_string()),
        )
        .await
        .unwrap();
        assert_eq!(
            r.status(),
            403,
            "non-webhook token must NEVER be revocable via /api/webhooks/tokens/revoke"
        );
        assert!(daemon.accounts.has_mcp_token(target_hash));
    }

    // 4. Developer CANNOT revoke Owner's ephemeral webhook token via MCP `solid_hosted_revoke_webhook_token`!
    let dev_ctx = AuthContext::from_session(org.clone(), dev.clone());
    let (_, dev_mcp_rev) = mcp::handle_mcp_jsonrpc(
        &daemon,
        &dev_ctx,
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "solid_hosted_revoke_webhook_token",
                "arguments": { "token_id": owner_wh_rec.token_id }
            }
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    assert_eq!(dev_mcp_rev["result"]["isError"], true);
    assert!(daemon.accounts.has_mcp_token(&owner_wh_rec.token_sha256));

    // 5. Ephemeral webhook token CAN self-revoke, and Owner CAN revoke Owner's webhook token -> 200!
    let r_self = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/webhooks/tokens/revoke",
        &bearer(&viewer_wh_raw),
        Bytes::new(),
    )
    .await
    .unwrap();
    assert_eq!(r_self.status(), 200);
    assert!(!daemon.accounts.has_mcp_token(&viewer_wh_rec.token_sha256));

    let r_owner = api::maybe_handle_platform_route(
        &daemon,
        &hyper::Method::POST,
        "/api/webhooks/tokens/revoke",
        &bearer(&owner_full_raw),
        Bytes::from(serde_json::json!({ "token_id": owner_wh_rec.token_id }).to_string()),
    )
    .await
    .unwrap();
    assert_eq!(r_owner.status(), 200);
    assert!(!daemon.accounts.has_mcp_token(&owner_wh_rec.token_sha256));

    // Part B: Fail-closed production secret resolvers, ALL 6 pairwise distinctness checks,
    //         and zero fallback of `cwasm_hmac_secret` to `admin_token`.
    let strong_a = "prod-secret-alpha-0123456789abcdef";
    let strong_b = "prod-secret-bravo-fedcba9876543210";
    let strong_c = "prod-secret-charlie-11223344556677";
    let strong_d = "prod-secret-delta-8899aabbccddeeff";

    // ADMIN_API_TOKEN
    assert!(resolve_admin_token(Some("UNSET"), true).is_err());
    assert!(resolve_admin_token(Some("short-token-20-chars"), true).is_err());
    assert!(resolve_admin_token(Some("thirty-one-char-prod-secret-123"), true).is_err());
    assert_eq!(resolve_admin_token(Some(strong_a), true).unwrap(), strong_a);
    assert!(resolve_admin_token(Some("UNSET"), false)
        .unwrap()
        .starts_with("ephemeral-dev-"));

    // EGRESS_SHARED_SECRET: fails closed in prod OR whenever BASTION_EGRESS_URL is set,
    // and rejects reuse of ADMIN_API_TOKEN!
    for bad in [
        None,
        Some(""),
        Some("UNSET"),
        Some("unset"),
        Some("change-me-bastion-egress-secret"),
        Some("dev-egress-shared-secret"),
        Some("too-short-24-char-secret"),
        Some("thirty-one-char-prod-secret-123"),
        Some(strong_a), // EGRESS == ADMIN
    ] {
        assert!(resolve_egress_shared_secret(bad, strong_a, true, false).is_err());
        assert!(resolve_egress_shared_secret(bad, strong_a, false, true).is_err());
    }
    assert_eq!(
        resolve_egress_shared_secret(Some(strong_b), strong_a, true, true).unwrap(),
        strong_b
    );
    assert_eq!(resolve_egress_shared_secret(None, strong_a, false, false).unwrap(), "");
    assert_eq!(
        resolve_egress_shared_secret(Some("UNSET"), strong_a, false, false).unwrap(),
        ""
    );

    // VNET_SHARED_SECRET: fails closed in prod & refuses reuse of ADMIN or EGRESS!
    for bad in [
        None,
        Some(""),
        Some("UNSET"),
        Some("dev-vnet-shared-secret"),
        Some("thirty-one-char-prod-secret-123"),
        Some(strong_a), // VNET == ADMIN
        Some(strong_b), // VNET == EGRESS
    ] {
        assert!(resolve_vnet_shared_secret(bad, strong_a, strong_b, true).is_err());
    }
    assert_eq!(
        resolve_vnet_shared_secret(Some(strong_c), strong_a, strong_b, true).unwrap(),
        strong_c
    );

    // CWASM_HMAC_SECRET: fails closed in prod, rejects `"UNSET"`, weak, AND equality with ADMIN/EGRESS/VNET!
    for bad in [
        None,
        Some(""),
        Some("UNSET"),
        Some("unset"),
        Some("short-cwasm-secret-24-ch"),
        Some("thirty-one-char-prod-secret-123"),
        Some(strong_a), // CWASM == ADMIN
        Some(strong_b), // CWASM == EGRESS
        Some(strong_c), // CWASM == VNET
    ] {
        assert!(resolve_cwasm_hmac_secret(bad, strong_a, strong_b, strong_c, true).is_err());
    }
    assert_eq!(
        resolve_cwasm_hmac_secret(Some(strong_d), strong_a, strong_b, strong_c, true)
            .unwrap()
            .as_deref(),
        Some(strong_d)
    );
    assert_eq!(
        resolve_cwasm_hmac_secret(None, strong_a, strong_b, strong_c, false).unwrap(),
        None
    );
    assert_eq!(
        resolve_cwasm_hmac_secret(Some("UNSET"), strong_a, strong_b, strong_c, false).unwrap(),
        None
    );

    // Explicit pairwise distinctness check across ALL 6 pairs of the 4 production secrets!
    assert!(validate_distinct_prod_secrets(strong_a, strong_b, strong_c, Some(strong_d), true).is_ok());
    for (adm, egr, vnt, cwm, label) in [
        (strong_a, strong_a, strong_c, Some(strong_d), "ADMIN == EGRESS"),
        (strong_a, strong_b, strong_a, Some(strong_d), "ADMIN == VNET"),
        (strong_a, strong_b, strong_c, Some(strong_a), "ADMIN == CWASM"),
        (strong_a, strong_b, strong_b, Some(strong_d), "EGRESS == VNET"),
        (strong_a, strong_b, strong_c, Some(strong_b), "EGRESS == CWASM"),
        (strong_a, strong_b, strong_c, Some(strong_c), "VNET == CWASM"),
        (strong_a, strong_b, strong_c, None, "CWASM missing"),
    ] {
        assert!(
            validate_distinct_prod_secrets(adm, egr, vnt, cwm, true).is_err(),
            "expected validate_distinct_prod_secrets to reject {label}"
        );
    }

    // SolidDaemon::cwasm_hmac_secret() MUST NEVER fall back to `admin_token` or `"UNSET"`!
    let (daemon_unset, _, _) = new_test_daemon(strong_a);
    let derived = daemon_unset.cwasm_hmac_secret();
    assert_ne!(derived, strong_a, "cwasm_hmac_secret must never fall back to admin_token");
    assert!(!derived.eq_ignore_ascii_case("UNSET"));
    assert!(derived.len() >= 32);

    let daemon_explicit_unset = SolidDaemon::new(
        DaemonConfig {
            admin_token: strong_a.into(),
            cwasm_hmac_secret: Some("UNSET".into()),
            ..DaemonConfig::default()
        },
        TenantRegistry::new(),
        Arc::new(InMemoryArtifactRepo::new()),
        SolidDaemon::default_sqlite_buckets().unwrap(),
        None,
        Arc::new(InMemoryLedgerSink::default()),
    )
    .unwrap();
    let derived_unset = daemon_explicit_unset.cwasm_hmac_secret();
    assert_ne!(derived_unset, strong_a);
    assert!(!derived_unset.eq_ignore_ascii_case("UNSET"));
}

#[tokio::test]
async fn web_001_consistent_security_headers_on_mcp_root_healthz_and_options_mcp() {
    let (daemon, _, _) = new_test_daemon("adm-web001-strong-token-0123456789ab");
    daemon.registry.upsert_tenant(TenantRecord {
        tenant_id: "solid-official".into(),
        tier: SubscriptionTier::Starter,
        subscription_active: true,
        domains: vec!["solid.grexie.com".into()],
        ..TenantRecord::default()
    });
    let solid = build_test_solid(r#"(module (func (export "run") (nop)))"#, "site");
    daemon.deploy_release("solid-official", solid).await.unwrap();

    let (addr, srv) = spawn_daemon_http(daemon, IpAddr::V4(Ipv4Addr::new(172, 31, 0, 5))).await;

    let assert_common_headers = |label: &str, hdrs: &str, expect_default_none_csp: bool| {
        let lower = hdrs.to_ascii_lowercase();
        assert!(
            lower.contains("x-frame-options: deny"),
            "{label} missing X-Frame-Options: DENY:\n{hdrs}"
        );
        assert!(
            lower.contains("referrer-policy: no-referrer"),
            "{label} missing Referrer-Policy: no-referrer:\n{hdrs}"
        );
        assert!(
            lower.contains("permissions-policy: camera=(), microphone=(), geolocation=(), payment=()"),
            "{label} missing Permissions-Policy:\n{hdrs}"
        );
        assert!(
            lower.contains("x-content-type-options: nosniff"),
            "{label} missing X-Content-Type-Options: nosniff:\n{hdrs}"
        );
        if expect_default_none_csp {
            assert!(
                lower.contains("content-security-policy: default-src 'none'"),
                "{label} missing CSP default-src 'none':\n{hdrs}"
            );
        }
    };

    // 1. `GET /mcp` -> 200 with full security headers + CSP default-src 'none'
    let (st_get_mcp, hdr_get_mcp, _) = raw_http_request(
        addr,
        b"GET /mcp HTTP/1.1\r\nHost: solid.grexie.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_get_mcp, 200);
    assert_common_headers("GET /mcp", &hdr_get_mcp, true);

    // 2. `OPTIONS /mcp` -> 204 (NOT 404!) with Allow + CORS methods/headers + full security headers
    let (st_opt_mcp, hdr_opt_mcp, _) = raw_http_request(
        addr,
        b"OPTIONS /mcp HTTP/1.1\r\nHost: solid.grexie.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_opt_mcp, 204, "OPTIONS /mcp must return 204, not 404");
    assert_common_headers("OPTIONS /mcp", &hdr_opt_mcp, true);
    let opt_lower = hdr_opt_mcp.to_ascii_lowercase();
    assert!(opt_lower.contains("allow: get, post, options"));
    assert!(opt_lower.contains("access-control-allow-methods: get, post, options"));

    // 3. `POST /mcp` unauthenticated fallback (200) and unauthorized challenge (401) -> full security headers
    let list_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let post_unauth = format!(
        "POST /mcp HTTP/1.1\r\nHost: solid.grexie.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list_body}",
        list_body.len()
    );
    let (st_post_200, hdr_post_200, _) = raw_http_request(addr, post_unauth.as_bytes()).await;
    assert_eq!(st_post_200, 200);
    assert_common_headers("POST /mcp unauth 200", &hdr_post_200, true);

    let apps_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"solid_hosted_list_apps","arguments":{}}}"#;
    let post_401 = format!(
        "POST /mcp HTTP/1.1\r\nHost: solid.grexie.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{apps_body}",
        apps_body.len()
    );
    let (st_post_401, hdr_post_401, _) = raw_http_request(addr, post_401.as_bytes()).await;
    assert_eq!(st_post_401, 401);
    assert_common_headers("POST /mcp 401", &hdr_post_401, true);

    // 4. `GET /` on `solid.grexie.com` -> 200 with Permissions-Policy, XFO, Referrer-Policy, nosniff, CSP
    let (st_root, hdr_root, _) = raw_http_request(
        addr,
        b"GET / HTTP/1.1\r\nHost: solid.grexie.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_root, 200);
    assert_common_headers("GET /", &hdr_root, false);

    // 5. `GET /healthz` on internal probe host -> 200 with full security headers
    let (st_hz, hdr_hz, _) = raw_http_request(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 172.31.1.5:8080\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(st_hz, 200);
    assert_common_headers("GET /healthz", &hdr_hz, true);

    srv.abort();
}

#[test]
fn cloud_006_new_004_new_017_cfn_vpc_cidr_minlength_exec_role_and_alb_alignment() {
    let cfn_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/cloudformation.yaml");
    let cfn = std::fs::read_to_string(cfn_path).unwrap();

    // 1. VpcCidr is parameterized and ZERO hardcoded `172.31.0.0/16` remains anywhere in the template!
    assert!(cfn.contains("  VpcCidr:\n"));
    assert!(
        !cfn.contains("172.31.0.0/16"),
        "cloudformation.yaml must not hardcode 172.31.0.0/16 in parameters or SG rules"
    );
    assert!(
        cfn.matches("CidrIp: !Ref VpcCidr").count() >= 4,
        "ALB/Daemon/Egress/Vnet SG rules must reference !Ref VpcCidr"
    );

    // 2. MinLength: 32 enforced on AdminApiToken, EgressSharedSecret, VnetSharedSecret, CwasmHmacSecret, SecretsEncryptionKey!
    for param in [
        "AdminApiToken",
        "EgressSharedSecret",
        "VnetSharedSecret",
        "CwasmHmacSecret",
        "SecretsEncryptionKey",
    ] {
        let after = cfn
            .split(&format!("  {param}:\n"))
            .nth(1)
            .unwrap_or_else(|| panic!("missing parameter {param}"));
        let block: String = after
            .lines()
            .take_while(|line| line.starts_with("    ") || line.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            block.contains("MinLength: 32"),
            "parameter {param} must enforce MinLength: 32:\n{block}"
        );
    }

    // 3. Dedicated stack-scoped `SolidHostedEcsExecRole` (never shared with `pixi` or hardcoded `solid-hosted-ecs-exec-role`)!
    assert!(cfn.contains("  SolidHostedEcsExecRole:\n"));
    assert!(cfn.contains("RoleName: !Sub '${AWS::StackName}-ecs-exec-role'"));
    assert!(
        !cfn.contains("role/solid-hosted-ecs-exec-role"),
        "task definitions must reference !GetAtt SolidHostedEcsExecRole.Arn instead of legacy shared role ARN"
    );
    assert_eq!(
        cfn.matches("ExecutionRoleArn: !GetAtt SolidHostedEcsExecRole.Arn")
            .count(),
        3
    );

    // 4. Dedicated `SolidStackVolumesBucket` with versioning + TLS-only bucket policy!
    assert!(cfn.contains("  SolidStackVolumesBucket:\n"));
    assert!(cfn.contains("  SolidStackVolumesBucketPolicy:\n"));
    assert!(cfn.contains("aws:SecureTransport: 'false'"));
    assert!(cfn.contains("SOLID_STACK_VOLUMES_BUCKET"));
    assert!(cfn.contains("Value: !Ref SolidStackVolumesBucket"));

    // 5. AssignPublicIp: DISABLED on all 3 ECS services!
    assert_eq!(cfn.matches("AssignPublicIp: DISABLED").count(), 3);

    // 6. Supports BOTH dedicated `solid-hosted-alb` (default) AND optional external ALB/TG reconciliation (`NEW-017`)!
    assert!(cfn.contains("CreateDedicatedAlb:"));
    assert!(cfn.contains("HasExternalAlbSg:"));
    assert!(cfn.contains("ExternalTargetGroupArn:"));
    assert!(cfn.contains("ExternalAlbSecurityGroupId:"));
    assert!(cfn.contains("Name: solid-hosted-alb"));
    assert!(cfn.contains("Name: solid-hosted-daemon-tg"));
    assert!(cfn.contains("SolidDaemonFromDedicatedAlbIngressRule:"));
    let ext_sg_rule = cfn
        .split("  SolidDaemonFromExternalAlbIngressRule:\n")
        .nth(1)
        .expect("missing SolidDaemonFromExternalAlbIngressRule")
        .split("\n  SolidEgressSecurityGroup:")
        .next()
        .unwrap();
    assert!(
        ext_sg_rule.contains("Condition: HasExternalAlbSg"),
        "SolidDaemonFromExternalAlbIngressRule MUST be guarded by Condition: HasExternalAlbSg:\n{ext_sg_rule}"
    );
}

// ============================================================================
// AWS DynamoDB Cost Fix Tests:
//   1. Dedicated tiny `BALANCE#<account_id>` lazy migration + zero ACCOUNT# rewrites
//   2. Atomic concurrent debits & insufficient-balance rejection without CONTROL#VERSION churn
//   3. Stripe topup / refund / save_account / update_account_cas / hydrate_account_store parity
//   4. Hourly throttle for `sweep_inactive_connections_at` inside `sweep_expired_slots_and_trials_at`
// ============================================================================

#[tokio::test]
async fn balance_item_lazy_migration_concurrent_debits_and_zero_account_rewrites() {
    use solid_hosted_common::{PackageSlotRecord, PackageTier, SlotInterval, SlotStatus};

    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let org_id = "org_legacy_300_slots";

    // Build a realistic ~150 KB legacy `ACCOUNT#` item with 300 embedded `PackageSlotRecord`s
    // and insert it directly into DynamoDB WITHOUT a `BALANCE#` item (pre-migration state!).
    let mut slots = Vec::with_capacity(300);
    for i in 0..300usize {
        let tier = match i % 3 {
            0 => PackageTier::Starter,
            1 => PackageTier::Pro,
            _ => PackageTier::Scale,
        };
        slots.push(PackageSlotRecord {
            slot_id: format!("slot_{tier:?}_{i:04}_padding_for_realistic_item_size"),
            org_id: org_id.to_string(),
            tier,
            interval: SlotInterval::Month,
            status: SlotStatus::Active,
            assigned_tenant_id: None,
            stripe_subscription_id: Some(format!("sub_1LegacyPackageSlot{i:06}")),
            stripe_item_id: Some(format!("si_1LegacyPackageSlot{i:06}")),
            started_at_epoch_s: 1_700_000_000,
            paid_through_epoch_s: 1_800_000_000,
            grace_until_epoch_s: 1_800_604_800,
            cancel_at_period_end: false,
            scheduled_downgrade_tier: None,
            period_start_epoch_s: 1_700_000_000,
            period_fuel_consumed: 0,
            period_egress_bytes: 0,
        });
    }
    let legacy_org = AccountRecord {
        account_id: org_id.into(),
        handle: "Large 300-Slot Org".into(),
        billing_mode: BillingMode::BaseApps,
        paid_app_slots: 300,
        prepaid_microcents: 50_000,
        package_slots: slots,
        created_at_epoch_s: 1,
        ..AccountRecord::default()
    };
    let legacy_json = serde_json::to_string(&legacy_org).unwrap();
    assert!(
        legacy_json.len() > 100_000,
        "test fixture should emulate large >100 KB ACCOUNT# item, got {} bytes",
        legacy_json.len()
    );
    {
        let mut st = ddb_state.lock().unwrap();
        st.items.insert(
            (format!("ACCOUNT#{org_id}"), "ACCOUNT".into()),
            serde_json::json!({
                "pk": { "S": format!("ACCOUNT#{org_id}") },
                "sk": { "S": "ACCOUNT" },
                "record_json": { "S": legacy_json }
            }),
        );
        assert!(
            !st.items
                .contains_key(&(format!("BALANCE#{org_id}"), "BALANCE".into())),
            "pre-migration state must NOT have BALANCE# yet"
        );
    }

    // 1. First debit lazily migrates `ACCOUNT#` -> `BALANCE#` (reads `ACCOUNT#` ONCE,
    //    NEVER rewrites `ACCOUNT#`, NEVER bumps `CONTROL#VERSION`!).
    let bal1 = store
        .debit_account_overage_atomic(org_id, 5_000)
        .await
        .unwrap()
        .expect("existing legacy org must return updated balance");
    assert_eq!(bal1, 45_000);
    {
        let st = ddb_state.lock().unwrap();
        assert_eq!(st.account_get_count, 1, "lazy migration reads ACCOUNT# exactly once");
        assert_eq!(st.account_put_count, 0, "debit must NEVER rewrite the 160 KB ACCOUNT# item");
        assert_eq!(
            st.control_version_bump_count, 0,
            "overage debits must NEVER bump CONTROL#VERSION"
        );
        let bal_row = st
            .items
            .get(&(format!("BALANCE#{org_id}"), "BALANCE".into()))
            .expect("BALANCE# item must now exist");
        assert_eq!(bal_row["prepaid_microcents"]["N"].as_str(), Some("45000"));
    }

    // 2. Subsequent concurrent & sequential debits hit ONLY `BALANCE#` via atomic `UpdateItem`:
    //    ZERO `ACCOUNT#` reads, ZERO `ACCOUNT#` writes, ZERO `CONTROL#VERSION` bumps!
    {
        let mut st = ddb_state.lock().unwrap();
        st.account_get_count = 0;
        st.account_put_count = 0;
        st.balance_get_count = 0;
        st.balance_update_count = 0;
        st.control_version_bump_count = 0;
    }
    let mut handles = Vec::new();
    for _ in 0..25 {
        let s = store.clone();
        handles.push(tokio::spawn(async move {
            s.debit_account_overage_atomic(org_id, 1_000).await
        }));
    }
    for h in handles {
        assert!(h.await.unwrap().unwrap().is_some());
    }
    // Plus 5 sequential debits of 2_000 each -> 45_000 - 25_000 - 10_000 = 10_000 remaining!
    for i in 1..=5u64 {
        let b = store
            .debit_account_overage_atomic(org_id, 2_000)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(b, 20_000 - i * 2_000);
    }
    {
        let st = ddb_state.lock().unwrap();
        assert_eq!(st.account_get_count, 0, "post-migration debits must perform 0 ACCOUNT# reads");
        assert_eq!(st.account_put_count, 0, "post-migration debits must perform 0 ACCOUNT# writes");
        assert_eq!(st.balance_get_count, 0, "successful debits use 0 RCU (UpdateItem ALL_NEW only)");
        assert!(st.balance_update_count >= 6);
        assert_eq!(st.control_version_bump_count, 0);
    }

    // 3. Over-budget debit fails closed immediately on `BALANCE#` (0 ACCOUNT# reads/writes, 0 version bumps!).
    {
        let mut st = ddb_state.lock().unwrap();
        st.account_get_count = 0;
        st.account_put_count = 0;
        st.balance_get_count = 0;
        st.control_version_bump_count = 0;
    }
    let err = store
        .debit_account_overage_atomic(org_id, 10_001)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("insufficient"),
        "expected insufficient credits error, got: {err}"
    );
    {
        let st = ddb_state.lock().unwrap();
        assert_eq!(st.account_get_count, 0, "insufficient debit must NEVER read 160 KB ACCOUNT#");
        assert_eq!(st.account_put_count, 0);
        assert_eq!(st.balance_get_count, 1, "probes tiny BALANCE# once to distinguish insufficient vs unmigrated");
        assert_eq!(st.control_version_bump_count, 0);
    }

    // Live balance is still exact 10_000 across all read APIs:
    assert_eq!(
        store.load_account_balance_consistent(org_id).await.unwrap(),
        Some(10_000)
    );
    assert_eq!(
        store.load_account(org_id).await.unwrap().unwrap().prepaid_microcents,
        10_000
    );
    assert_eq!(
        store.load_account_consistent(org_id).await.unwrap().unwrap().prepaid_microcents,
        10_000
    );

    // 4. Nonexistent org returns Ok(None).
    assert_eq!(
        store
            .debit_account_overage_atomic("org_missing_999", 100)
            .await
            .unwrap(),
        None
    );

    ddb_srv.abort();
}

#[tokio::test]
async fn balance_item_stripe_topup_refund_cas_save_account_and_hydration_parity() {
    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let now_s = solid_hosted_common::now_epoch_s();
    let ttl_s = now_s + 86_400;

    // 1. `create_account_unique` atomically seeds `BALANCE#` so even the first debit uses 0 ACCOUNT# reads!
    let org = AccountRecord {
        account_id: "org_bal_parity".into(),
        handle: "Balance Parity Org".into(),
        billing_mode: BillingMode::Payg,
        prepaid_microcents: 10_000,
        created_at_epoch_s: now_s,
        ..AccountRecord::default()
    };
    assert!(store.create_account_unique(&org).await.unwrap());
    assert!(!store.create_account_unique(&org).await.unwrap());
    {
        let mut st = ddb_state.lock().unwrap();
        st.account_get_count = 0;
        st.account_put_count = 0;
    }
    let after_first = store
        .debit_account_overage_atomic("org_bal_parity", 2_500)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_first, 7_500);
    {
        let st = ddb_state.lock().unwrap();
        assert_eq!(st.account_get_count, 0, "newly created org must already have BALANCE# seeded");
        assert_eq!(st.account_put_count, 0);
    }

    // 2. Concurrent debit racing with `apply_stripe_credit_atomic`:
    //    `BALANCE#` starts at 7_500; concurrent debit of 1_500 hits right before TX commit (`7_500 -> 6_000`);
    //    Stripe top-up of +20_000 MUST land on exact `6_000 + 20_000 = 26_000` (NEVER clobbering debit!).
    ddb_state.lock().unwrap().inject_balance_debit_before_tx =
        Some(("org_bal_parity".into(), 1_500));
    match store
        .apply_stripe_credit_atomic("evt_topup_race_1", "org_bal_parity", 0, 20_000, None, ttl_s)
        .await
        .unwrap()
    {
        solid_hosted_dynamodb::StripeApplyOutcome::Applied(acc) => {
            assert_eq!(
                acc.prepaid_microcents, 26_000,
                "Stripe top-up must atomically ADD on top of concurrent debit"
            );
        }
        other => panic!("expected Applied, got {other:?}"),
    }
    assert_eq!(
        store.load_account_balance_consistent("org_bal_parity").await.unwrap(),
        Some(26_000)
    );

    // 3. Concurrent debit racing with `apply_stripe_refund_atomic`:
    //    (a) Partial refund when remaining balance stays >= refund:
    //        26_000 - concurrent(1_000) - refund(5_000) = 20_000!
    ddb_state.lock().unwrap().inject_balance_debit_before_tx =
        Some(("org_bal_parity".into(), 1_000));
    match store
        .apply_stripe_refund_atomic("evt_refund_race_1", "org_bal_parity", 5_000, ttl_s)
        .await
        .unwrap()
    {
        solid_hosted_dynamodb::StripeApplyOutcome::Applied(acc) => {
            assert_eq!(acc.prepaid_microcents, 20_000);
        }
        other => panic!("expected Applied, got {other:?}"),
    }
    //    (b) Refund where concurrent debit drops balance BELOW refund amount mid-flight:
    //        20_000 -> concurrent debit(15_000) -> 5_000 < refund(10_000) -> CAS retries & clamps to 0!
    ddb_state.lock().unwrap().inject_balance_debit_before_tx =
        Some(("org_bal_parity".into(), 15_000));
    match store
        .apply_stripe_refund_atomic("evt_refund_clamp_2", "org_bal_parity", 10_000, ttl_s)
        .await
        .unwrap()
    {
        solid_hosted_dynamodb::StripeApplyOutcome::Applied(acc) => {
            assert_eq!(acc.prepaid_microcents, 0, "over-balance refund must saturate at 0");
        }
        other => panic!("expected Applied, got {other:?}"),
    }
    //    (c) Duplicate refund replay is ignored:
    assert!(matches!(
        store
            .apply_stripe_refund_atomic("evt_refund_clamp_2", "org_bal_parity", 10_000, ttl_s)
            .await
            .unwrap(),
        solid_hosted_dynamodb::StripeApplyOutcome::Duplicate
    ));

    // Top back up to 30_000 via Stripe, then debit 4_000 -> live BALANCE# = 26_000 (ACCOUNT# still says 30_000).
    assert!(matches!(
        store
            .apply_stripe_credit_atomic("evt_topup_30k", "org_bal_parity", 0, 30_000, None, ttl_s)
            .await
            .unwrap(),
        solid_hosted_dynamodb::StripeApplyOutcome::Applied(_)
    ));
    assert_eq!(
        store
            .debit_account_overage_atomic("org_bal_parity", 4_000)
            .await
            .unwrap(),
        Some(26_000)
    );

    // 4. `update_account_cas` without balance mutation MUST NOT touch or clobber `BALANCE#`:
    {
        ddb_state.lock().unwrap().balance_update_count = 0;
    }
    let cas_unchanged = store
        .update_account_cas("org_bal_parity", |acc| {
            assert_eq!(acc.prepaid_microcents, 26_000, "CAS closure must see live BALANCE#");
            acc.handle = "Renamed Parity Org".into();
            Ok(())
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cas_unchanged.prepaid_microcents, 26_000);
    assert_eq!(
        ddb_state.lock().unwrap().balance_update_count,
        0,
        "non-balance update_account_cas must NOT write BALANCE#"
    );

    // 5. `update_account_cas` WITH explicit balance delta atomically updates `BALANCE#` while
    //    preserving a concurrent debit! (26_000 - concurrent(2_000) + cas_add(5_000) = 29_000).
    ddb_state.lock().unwrap().inject_balance_debit_before_tx =
        Some(("org_bal_parity".into(), 2_000));
    let cas_added = store
        .update_account_cas("org_bal_parity", |acc| {
            acc.prepaid_microcents = acc.prepaid_microcents.saturating_add(5_000);
            Ok(())
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cas_added.prepaid_microcents, 29_000);
    assert_eq!(
        store.load_account_balance_consistent("org_bal_parity").await.unwrap(),
        Some(29_000)
    );

    // 6. `save_account`:
    //    Debit 3_000 -> BALANCE# = 26_000 while ACCOUNT# still has snapshot 31_000.
    //    Saving a stale snapshot holding old ACCOUNT# balance (31_000) MUST NOT clobber BALANCE# (26_000)!
    assert_eq!(
        store
            .debit_account_overage_atomic("org_bal_parity", 3_000)
            .await
            .unwrap(),
        Some(26_000)
    );
    let mut stale_snapshot = store.load_account_consistent("org_bal_parity").await.unwrap().unwrap();
    // Simulate a caller holding the stale pre-debit `ACCOUNT#` balance (31_000):
    let raw_acc_prepaid: u64 = {
        let st = ddb_state.lock().unwrap();
        let raw = st.items[&("ACCOUNT#org_bal_parity".into(), "ACCOUNT".into())]["record_json"]["S"]
            .as_str()
            .unwrap();
        serde_json::from_str::<AccountRecord>(raw).unwrap().prepaid_microcents
    };
    stale_snapshot.prepaid_microcents = raw_acc_prepaid;
    stale_snapshot.handle = "Stale Save Handle".into();
    store.save_account(&stale_snapshot).await.unwrap();
    assert_eq!(
        store.load_account_balance_consistent("org_bal_parity").await.unwrap(),
        Some(26_000),
        "save_account with stale ACCOUNT# balance must NEVER clobber BALANCE#"
    );

    //    Explicitly overriding `prepaid_microcents` to a brand-new value DOES sync `BALANCE#`:
    let mut explicit_override = store.load_account_consistent("org_bal_parity").await.unwrap().unwrap();
    explicit_override.prepaid_microcents = 42_000;
    store.save_account(&explicit_override).await.unwrap();
    assert_eq!(
        store.load_account_balance_consistent("org_bal_parity").await.unwrap(),
        Some(42_000)
    );
    // Debit 2_000 -> live BALANCE# = 40_000 (while ACCOUNT# stays 42_000):
    assert_eq!(
        store
            .debit_account_overage_atomic("org_bal_parity", 2_000)
            .await
            .unwrap(),
        Some(40_000)
    );

    // 7. `hydrate_account_store` overlays live `BALANCE#` on BOTH GSI path AND single-scan fallback!
    let gsi_hydrated = solid_hosted_common::AccountStore::new();
    store.hydrate_account_store(&gsi_hydrated).await.unwrap();
    assert_eq!(
        gsi_hydrated.get_account("org_bal_parity").unwrap().prepaid_microcents,
        40_000,
        "GSI hydrate_account_store must overlay live BALANCE#"
    );

    {
        let mut st = ddb_state.lock().unwrap();
        st.disable_sk_pk_index = true;
        st.scan_count = 0;
    }
    let scan_hydrated = solid_hosted_common::AccountStore::new();
    store.hydrate_account_store(&scan_hydrated).await.unwrap();
    assert_eq!(
        scan_hydrated.get_account("org_bal_parity").unwrap().prepaid_microcents,
        40_000,
        "fallback scan hydrate_account_store must overlay live BALANCE#"
    );
    assert_eq!(
        ddb_state.lock().unwrap().scan_count,
        1,
        "fallback hydrate_account_store must still use a single scan"
    );

    // 8. Legacy unmigrated account receiving a Stripe top-up atomically creates `BALANCE#` = legacy + delta!
    {
        let mut st = ddb_state.lock().unwrap();
        st.disable_sk_pk_index = false;
        let leg = AccountRecord {
            account_id: "org_legacy_topup".into(),
            handle: "Legacy Topup".into(),
            billing_mode: BillingMode::Payg,
            prepaid_microcents: 3_000,
            created_at_epoch_s: now_s,
            ..AccountRecord::default()
        };
        st.items.insert(
            ("ACCOUNT#org_legacy_topup".into(), "ACCOUNT".into()),
            serde_json::json!({
                "pk": { "S": "ACCOUNT#org_legacy_topup" },
                "sk": { "S": "ACCOUNT" },
                "record_json": { "S": serde_json::to_string(&leg).unwrap() }
            }),
        );
    }
    match store
        .apply_stripe_credit_atomic("evt_leg_topup", "org_legacy_topup", 0, 7_000, None, ttl_s)
        .await
        .unwrap()
    {
        solid_hosted_dynamodb::StripeApplyOutcome::Applied(acc) => {
            assert_eq!(acc.prepaid_microcents, 10_000);
        }
        other => panic!("expected Applied, got {other:?}"),
    }
    assert_eq!(
        store.load_account_balance_consistent("org_legacy_topup").await.unwrap(),
        Some(10_000)
    );

    ddb_srv.abort();
}

#[tokio::test]
async fn sweep_inactive_connections_throttled_to_hourly_in_periodic_sweeper() {
    use solid_hosted_common::{McpTokenRecord, SECONDS_PER_DAY};

    let (store, ddb_state, ddb_srv) = spawn_mock_dynamodb().await;
    let replica = new_cluster_replica(store.clone(), None);
    let t0 = 1_800_000_000u64;

    let stale_tok = McpTokenRecord {
        token_id: "tok_hourly_stale".into(),
        token_sha256: "hash_hourly_stale".into(),
        account_id: "org_hourly".into(),
        user_id: "usr_hourly".into(),
        name: "Dormant Token".into(),
        scopes: vec!["apps:read".into()],
        created_at_epoch_s: t0,
        revoked: false,
        auth_epoch: 1,
        expires_at_epoch_s: t0 + 365 * SECONDS_PER_DAY,
        last_used_at: Some(t0 as i64),
        bound_client_id: None,
        ..McpTokenRecord::default()
    };
    store.save_mcp_token(&stale_tok).await.unwrap();
    replica.accounts.upsert_mcp_token(stale_tok.clone());

    // First periodic sweep at day 50 runs inactivity sweep (2 GSI queries: MCPTOKEN + OAUTH_CLIENT).
    let day50 = t0 + 50 * SECONDS_PER_DAY;
    {
        let mut st = ddb_state.lock().unwrap();
        st.query_count = 0;
        st.last_queried_sks.clear();
    }
    let rep0 = replica.sweep_expired_slots_and_trials_at(day50).await;
    assert_eq!(rep0.removed_inactive_tokens, 0);
    {
        let st = ddb_state.lock().unwrap();
        assert!(st.last_queried_sks.contains(&"MCPTOKEN".to_string()));
        assert!(st.last_queried_sks.contains(&"OAUTH_CLIENT".to_string()));
    }

    // Subsequent 60s ticks within the same hour (< 3600s) MUST skip inactivity GSI queries!
    {
        let mut st = ddb_state.lock().unwrap();
        st.query_count = 0;
        st.last_queried_sks.clear();
    }
    let _ = replica.sweep_expired_slots_and_trials_at(day50 + 60).await;
    let _ = replica.sweep_expired_slots_and_trials_at(day50 + 600).await;
    let _ = replica
        .sweep_expired_slots_and_trials_at(
            day50 + solid_daemon::INACTIVE_CONNECTION_SWEEP_INTERVAL_SECS - 1,
        )
        .await;
    {
        let st = ddb_state.lock().unwrap();
        assert_eq!(
            st.query_count, 0,
            "inactivity sweep MUST NOT query MCPTOKEN/OAUTH_CLIENT more than once per hour"
        );
    }

    // Once >= 3600s has elapsed (and token is >= 90d idle), the next sweep runs & purges it!
    let day95 = t0 + 95 * SECONDS_PER_DAY;
    {
        let mut st = ddb_state.lock().unwrap();
        st.query_count = 0;
        st.last_queried_sks.clear();
    }
    let rep_hourly = replica.sweep_expired_slots_and_trials_at(day95).await;
    assert_eq!(rep_hourly.removed_inactive_tokens, 1);
    {
        let st = ddb_state.lock().unwrap();
        assert!(st.last_queried_sks.contains(&"MCPTOKEN".to_string()));
        assert!(st.last_queried_sks.contains(&"OAUTH_CLIENT".to_string()));
        assert!(!st
            .items
            .contains_key(&("MCPTOKEN#hash_hourly_stale".into(), "MCPTOKEN".into())));
    }

    ddb_srv.abort();
}
