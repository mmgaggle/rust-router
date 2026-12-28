use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair};
use rust_router::config::{
    EgressConfig, EgressHostConfig, EgressInjectLocation, EgressInjectRule, EgressMode,
    EgressPathRule, Protocol, UpstreamConfig, VaultAuthConfig, VaultConfig,
};
use rust_router::egress::audit::EgressAuditRecord;
use rust_router::egress::{serve_egress, EgressRuntime};
use rust_router::metrics::RouterMetrics;
use rust_router::store::{CreateTokenParams, Store};
use rust_router::tls::build_tls_config;
use rust_router::vault::VaultClient;
use rust_router::{install_crypto_provider, serve_tls};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const REAL_GH_PAT: &str = "github_pat_REAL_SECRET_9876543210";
const REAL_REDMINE_KEY: &str = "redmine_REAL_API_KEY_abcdef012345";

#[derive(Clone, Debug)]
struct CapturedUpstream {
    method: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    body: String,
}

struct MockTlsUpstream {
    captured: Mutex<Vec<CapturedUpstream>>,
    echo_secret_leak: bool,
}

async fn mock_tls_handler(
    State(state): State<Arc<MockTlsUpstream>>,
    method: http::Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut hmap = HashMap::new();
    for (k, v) in headers.iter() {
        if let Ok(s) = v.to_str() {
            hmap.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    state.captured.lock().unwrap().push(CapturedUpstream {
        method: method.as_str().to_string(),
        path: uri.path().to_string(),
        query: uri.query().map(ToString::to_string),
        headers: hmap.clone(),
        body: String::from_utf8_lossy(&body).into_owned(),
    });

    if state.echo_secret_leak {
        // Deliberately echo both raw and Base64-encoded forms in response body & header
        // to prove rust-router's streaming scrubber redacts accidental upstream leaks!
        let b64 = STANDARD.encode(REAL_GH_PAT);
        return (
            StatusCode::OK,
            [
                (http::header::CONTENT_TYPE, "application/json".to_string()),
                (
                    http::header::HeaderName::from_static("x-echo-debug"),
                    format!("leaked={}", REAL_GH_PAT),
                ),
            ],
            format!(
                r#"{{"ok":true,"debug_raw":"{}","debug_b64":"{}"}}"#,
                REAL_GH_PAT, b64
            ),
        )
            .into_response();
    }

    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/json")],
        format!(r#"{{"ok":true,"path":"{}"}}"#, uri.path()),
    )
        .into_response()
}

struct MockVault {
    token: String,
    secrets: HashMap<String, HashMap<String, String>>,
}

async fn mock_vault_kv_get(
    State(state): State<Arc<MockVault>>,
    Path(secret_path): Path<String>,
    headers: HeaderMap,
) -> Response {
    let tok = headers
        .get("x-vault-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if tok != state.token {
        return StatusCode::FORBIDDEN.into_response();
    }
    match state.secrets.get(&secret_path) {
        Some(data) => (
            StatusCode::OK,
            Json(serde_json::json!({ "data": { "data": data } })),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn generate_ca(cn: &str) -> (rcgen::Certificate, KeyPair, String, String) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, cn);
    params.distinguished_name = dn;
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    (cert, key, cert_pem, key_pem)
}

async fn spawn_mock_tls_server(
    dir: &TempDir,
    name: &str,
    san_hosts: Vec<String>,
    ca_cert: &rcgen::Certificate,
    ca_key: &KeyPair,
    echo_secret_leak: bool,
) -> (SocketAddr, Arc<MockTlsUpstream>, oneshot::Sender<()>) {
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(san_hosts).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, ca_cert, ca_key).unwrap();

    let cert_path = dir.path().join(format!("{}.crt", name));
    let key_path = dir.path().join(format!("{}.key", name));
    std::fs::write(&cert_path, leaf_cert.pem()).unwrap();
    std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();

    let (tls_cfg, _) = build_tls_config(&rust_router::config::TlsConfig {
        cert_pem_path: cert_path,
        key_pem_path: key_path,
        client_ca_pem_path: None,
    })
    .unwrap();

    let state = Arc::new(MockTlsUpstream {
        captured: Mutex::new(Vec::new()),
        echo_secret_leak,
    });
    let router = Router::new()
        .route("/*rest", any(mock_tls_handler))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_tls(listener, tls_cfg, router, async {
            let _ = rx.await;
        })
        .await;
    });

    (addr, state, tx)
}

fn read_egress_audits(dir: &std::path::Path) -> Vec<EgressAuditRecord> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with("egress-audit-") && n.ends_with(".jsonl"))
        {
            for line in std::fs::read_to_string(path).unwrap().lines() {
                if !line.trim().is_empty() {
                    out.push(serde_json::from_str(line).unwrap());
                }
            }
        }
    }
    out
}

#[tokio::test]
async fn end_to_end_egress_gh_git_redmine_splice_scrub_and_policy() {
    install_crypto_provider();
    let tmp = TempDir::new().unwrap();

    // Separate CAs:
    // - `mitm_ca`: trusted by the Agent host (and stored inside Vault for bumped hosts).
    // - `upstream_ca`: represents public WebPKI roots (trusted by the Broker egress proxy,
    //   and also trusted by our test client ONLY when testing the `splice` passthrough host).
    let (_mitm_ca_cert, _mitm_ca_key, mitm_ca_pem, mitm_ca_key_pem) =
        generate_ca("Agent-VLAN-MITM-CA");
    let (up_ca_cert, up_ca_key, up_ca_pem, _up_ca_key_pem) = generate_ca("Mock-Public-WebPKI-CA");
    let up_ca_path = tmp.path().join("upstream-ca.crt");
    std::fs::write(&up_ca_path, &up_ca_pem).unwrap();

    // 1. Spawn mock HTTPS upstreams with real SANs!
    let (gh_api_addr, gh_api_state, _stop_gh_api) = spawn_mock_tls_server(
        &tmp,
        "api_github",
        vec!["api.github.com".into()],
        &up_ca_cert,
        &up_ca_key,
        true, // intentionally echoes secret leak to test ScrubStream + header scrubber!
    )
    .await;
    let (gh_git_addr, gh_git_state, _stop_gh_git) = spawn_mock_tls_server(
        &tmp,
        "github_git",
        vec!["github.com".into()],
        &up_ca_cert,
        &up_ca_key,
        false,
    )
    .await;
    let (gh_obj_addr, gh_obj_state, _stop_gh_obj) = spawn_mock_tls_server(
        &tmp,
        "github_objects",
        vec!["objects.githubusercontent.com".into()],
        &up_ca_cert,
        &up_ca_key,
        false,
    )
    .await;
    let (redmine_addr, redmine_state, _stop_redmine) = spawn_mock_tls_server(
        &tmp,
        "tracker_ceph",
        vec!["tracker.ceph.io".into()],
        &up_ca_cert,
        &up_ca_key,
        false,
    )
    .await;

    // 2. Spawn mock HashiCorp Vault holding LLM key, salt, egress CA, GitHub PAT, and Redmine key
    let mut vault_secrets: HashMap<String, HashMap<String, String>> = HashMap::new();
    vault_secrets.insert(
        "rust-router/providers/anthropic".into(),
        HashMap::from([("api_key".into(), "sk-ant-unused".into())]),
    );
    vault_secrets.insert(
        "rust-router/trace-salt".into(),
        HashMap::from([(
            "salt_hex".into(),
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
        )]),
    );
    vault_secrets.insert(
        "rust-router/egress-ca".into(),
        HashMap::from([
            ("cert_pem".into(), mitm_ca_pem.clone()),
            ("key_pem".into(), mitm_ca_key_pem),
        ]),
    );
    vault_secrets.insert(
        "rust-router/egress/github".into(),
        HashMap::from([("token".into(), REAL_GH_PAT.into())]),
    );
    vault_secrets.insert(
        "rust-router/egress/ceph-tracker".into(),
        HashMap::from([("api_key".into(), REAL_REDMINE_KEY.into())]),
    );

    let vault_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vault_addr = vault_listener.local_addr().unwrap();
    let vault_app = Router::new()
        .route("/v1/secret/data/*path", get(mock_vault_kv_get))
        .with_state(Arc::new(MockVault {
            token: "hvs.egress-test".into(),
            secrets: vault_secrets,
        }));
    tokio::spawn(async move {
        let _ = axum::serve(vault_listener, vault_app).await;
    });

    let tok_file = tmp.path().join("vault_tok");
    std::fs::write(&tok_file, "hvs.egress-test\n").unwrap();
    std::fs::set_permissions(&tok_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    // 3. Configure egress rules for gh + git + objects.githubusercontent.com + tracker.ceph.io
    let mut hosts = HashMap::new();
    hosts.insert(
        "github_api".into(),
        EgressHostConfig {
            host: "api.github.com".into(),
            mode: EgressMode::Bump,
            allowed_ports: vec![443],
            allow: vec![
                EgressPathRule {
                    methods: vec!["GET".into(), "HEAD".into()],
                    path_regex: r"^/(user|repos/[^/]+/[^/]+(/.*)?)$".into(),
                    query_regex: None,
                },
                EgressPathRule {
                    methods: vec!["POST".into(), "PATCH".into()],
                    path_regex: r"^/repos/mmgaggle/[^/]+/(issues|pulls)(/.*)?$".into(),
                    query_regex: None,
                },
                EgressPathRule {
                    methods: vec!["POST".into()],
                    path_regex: r"^/graphql$".into(),
                    query_regex: None,
                },
            ],
            deny: vec![
                EgressPathRule {
                    methods: vec!["*".into()],
                    path_regex: r"^/gists(/.*)?$".into(),
                    query_regex: None,
                },
                EgressPathRule {
                    methods: vec!["DELETE".into()],
                    path_regex: r"^/repos/[^/]+/[^/]+/?$".into(),
                    query_regex: None,
                },
            ],
            inject: vec![EgressInjectRule {
                handle: "vh_github".into(),
                vault_secret_path: "rust-router/egress/github".into(),
                vault_secret_field: "token".into(),
                location: EgressInjectLocation::Header {
                    header: "authorization".into(),
                },
            }],
        },
    );
    hosts.insert(
        "github_git".into(),
        EgressHostConfig {
            host: "github.com".into(),
            mode: EgressMode::Bump,
            allowed_ports: vec![443],
            allow: vec![
                EgressPathRule {
                    methods: vec!["GET".into()],
                    path_regex: r"^/(mmgaggle|ceph)/[^/]+(\.git)?/info/refs$".into(),
                    query_regex: Some(r"^service=git-upload-pack$".into()),
                },
                EgressPathRule {
                    methods: vec!["POST".into()],
                    path_regex: r"^/(mmgaggle|ceph)/[^/]+(\.git)?/git-upload-pack$".into(),
                    query_regex: None,
                },
                EgressPathRule {
                    methods: vec!["GET".into()],
                    path_regex: r"^/mmgaggle/[^/]+(\.git)?/info/refs$".into(),
                    query_regex: Some(r"^service=git-receive-pack$".into()),
                },
                EgressPathRule {
                    methods: vec!["POST".into()],
                    path_regex: r"^/mmgaggle/[^/]+(\.git)?/git-receive-pack$".into(),
                    query_regex: None,
                },
            ],
            deny: vec![],
            inject: vec![EgressInjectRule {
                handle: "vh_github".into(),
                vault_secret_path: "rust-router/egress/github".into(),
                vault_secret_field: "token".into(),
                location: EgressInjectLocation::BasicAuthPassword,
            }],
        },
    );
    hosts.insert(
        "github_objects".into(),
        EgressHostConfig {
            host: "objects.githubusercontent.com".into(),
            mode: EgressMode::Splice,
            allowed_ports: vec![443],
            allow: vec![],
            deny: vec![],
            inject: vec![],
        },
    );
    hosts.insert(
        "ceph_tracker".into(),
        EgressHostConfig {
            host: "tracker.ceph.io".into(),
            mode: EgressMode::Bump,
            allowed_ports: vec![443],
            allow: vec![
                EgressPathRule {
                    methods: vec!["GET".into()],
                    path_regex: r"^/(issues|projects)(/.*|\.json)?$".into(),
                    query_regex: None,
                },
                EgressPathRule {
                    methods: vec!["POST".into(), "PUT".into()],
                    path_regex: r"^/issues(/[0-9]+)?\.json$".into(),
                    query_regex: None,
                },
            ],
            deny: vec![
                EgressPathRule {
                    methods: vec!["DELETE".into()],
                    path_regex: r"^/.*$".into(),
                    query_regex: None,
                },
                EgressPathRule {
                    methods: vec!["*".into()],
                    path_regex: r"^/admin(/.*)?$".into(),
                    query_regex: None,
                },
            ],
            inject: vec![
                EgressInjectRule {
                    handle: "vh_redmine".into(),
                    vault_secret_path: "rust-router/egress/ceph-tracker".into(),
                    vault_secret_field: "api_key".into(),
                    location: EgressInjectLocation::Header {
                        header: "x-redmine-api-key".into(),
                    },
                },
                EgressInjectRule {
                    handle: "vh_redmine".into(),
                    vault_secret_path: "rust-router/egress/ceph-tracker".into(),
                    vault_secret_field: "api_key".into(),
                    location: EgressInjectLocation::QueryParam {
                        param: "key".into(),
                    },
                },
            ],
        },
    );

    let audit_dir = tmp.path().join("egress-audit");
    let egress_cfg = EgressConfig {
        enabled: true,
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        require_proxy_auth: true,
        vault_ca_path: Some("rust-router/egress-ca".into()),
        vault_ca_cert_field: "cert_pem".into(),
        vault_ca_key_field: "key_pem".into(),
        audit_dir: Some(audit_dir.clone()),
        leaf_cert_ttl_secs: 86_400,
        upstream_connect_timeout_secs: 5,
        upstream_idle_timeout_secs: 30,
        upstream_ca_cert_pem_path: Some(up_ca_path),
        upstream_resolve: HashMap::from([
            ("api.github.com".into(), gh_api_addr),
            ("github.com".into(), gh_git_addr),
            ("objects.githubusercontent.com".into(), gh_obj_addr),
            ("tracker.ceph.io".into(), redmine_addr),
        ]),
        hosts,
    };

    let vault_cfg = VaultConfig {
        addr: format!("http://{}", vault_addr),
        ca_cert_pem_path: None,
        kv_mount: "secret".into(),
        auth: VaultAuthConfig::TokenFile {
            token_file: tok_file,
        },
        cache_ttl_secs: 300,
        hard_expiry_secs: 900,
        trace_salt_path: "rust-router/trace-salt".into(),
        trace_salt_field: "salt_hex".into(),
    };
    let llm_upstreams = HashMap::from([(
        "anthropic".into(),
        UpstreamConfig {
            protocol: Protocol::Anthropic,
            base_url: "https://api.anthropic.com".into(),
            vault_secret_path: "rust-router/providers/anthropic".into(),
            vault_secret_field: "api_key".into(),
            ca_cert_pem_path: None,
        },
    )]);

    let metrics = RouterMetrics::new();
    let vault = VaultClient::new(
        vault_cfg,
        &llm_upstreams,
        Some(&egress_cfg),
        Some(metrics.clone()),
    )
    .unwrap();
    vault.startup_verify().await.unwrap();

    let store = Store::open(&tmp.path().join("router.db")).await.unwrap();
    let egress_rt = EgressRuntime::new(
        egress_cfg,
        audit_dir.clone(),
        vault,
        store.clone(),
        metrics.clone(),
    )
    .await
    .unwrap();

    let egress_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let egress_addr = egress_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let egress_task = tokio::spawn(async move {
        let _ = serve_egress(egress_listener, egress_rt.clone(), async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // Issue disposable agent token with access to all egress rules
    let (agent_tok, _) = store
        .create_token(CreateTokenParams {
            agent_id: "dev-agent-01".into(),
            allowed_upstreams: vec!["egress".into()],
            daily_budget_usd: None,
            total_budget_usd: None,
            max_in_flight: None,
            ttl_secs: Some(3600),
        })
        .await
        .unwrap();

    // Also issue a narrow token scoped ONLY to tracker.ceph.io (`egress:ceph_tracker`)
    let (redmine_only_tok, _) = store
        .create_token(CreateTokenParams {
            agent_id: "triage-bot".into(),
            allowed_upstreams: vec!["egress:ceph_tracker".into()],
            daily_budget_usd: None,
            total_budget_usd: None,
            max_in_flight: None,
            ttl_secs: Some(3600),
        })
        .await
        .unwrap();

    // Agent HTTP client trusting ONLY the Agent-VLAN MITM CA for bumped hosts!
    let proxy_url = format!("http://agent:{}@{}", agent_tok, egress_addr);
    let bumped_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::https(&proxy_url).unwrap())
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(mitm_ca_pem.as_bytes()).unwrap())
        .build()
        .unwrap();

    // --- 1. `gh` CLI GraphQL + REST on api.github.com (secret injection + leak scrubbing!) ---
    let r_gh = bumped_client
        .post("https://api.github.com/graphql")
        .header("authorization", "token vh_github")
        .body(r#"{"query":"{ viewer { login } }"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_gh.status(), StatusCode::OK);
    // Upstream intentionally echoed raw + base64 PAT in header AND body -> BOTH must be scrubbed!
    assert_eq!(
        r_gh.headers()
            .get("x-echo-debug")
            .unwrap()
            .to_str()
            .unwrap(),
        "leaked=[REDACTED]"
    );
    let body_gh = r_gh.text().await.unwrap();
    assert!(!body_gh.contains(REAL_GH_PAT));
    assert!(!body_gh.contains(&STANDARD.encode(REAL_GH_PAT)));
    assert!(body_gh.contains("[REDACTED]"));

    // Verify upstream received exact method, path, body, and real Vault PAT!
    {
        let cap = gh_api_state.captured.lock().unwrap();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].method, "POST");
        assert_eq!(cap[0].path, "/graphql");
        assert_eq!(cap[0].body, r#"{"query":"{ viewer { login } }"}"#);
        assert_eq!(
            cap[0].headers.get("authorization").map(String::as_str),
            Some(format!("token {}", REAL_GH_PAT).as_str())
        );
    }

    // Blocked Gist exfiltration & destructive repo delete -> 403
    let r_gist = bumped_client
        .post("https://api.github.com/gists")
        .header("authorization", "Bearer vh_github")
        .body(r#"{"files":{"leak.txt":{"content":"secret"}}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_gist.status(), StatusCode::FORBIDDEN);

    let r_del = bumped_client
        .delete("https://api.github.com/repos/mmgaggle/rust-router")
        .header("authorization", "Bearer vh_github")
        .send()
        .await
        .unwrap();
    assert_eq!(r_del.status(), StatusCode::FORBIDDEN);

    // Cross-host isolation: sending vh_redmine to api.github.com MUST NOT resolve Redmine key!
    let r_cross = bumped_client
        .get("https://api.github.com/user")
        .header("authorization", "Bearer vh_redmine")
        .send()
        .await
        .unwrap();
    assert_eq!(r_cross.status(), StatusCode::OK);
    let _ = r_cross.text().await.unwrap();
    {
        let cap = gh_api_state.captured.lock().unwrap();
        let last = cap.last().unwrap();
        assert_eq!(
            last.headers.get("authorization").map(String::as_str),
            Some("Bearer vh_redmine")
        );
    }

    // --- 2. `git` over HTTPS on github.com (Basic auth password swap + repo push scoping!) ---
    let git_basic = format!("Basic {}", STANDARD.encode("x-access-token:vh_github"));
    let r_clone_ceph = bumped_client
        .get("https://github.com/ceph/ceph.git/info/refs?service=git-upload-pack")
        .header("authorization", &git_basic)
        .send()
        .await
        .unwrap();
    assert_eq!(r_clone_ceph.status(), StatusCode::OK);
    let _ = r_clone_ceph.text().await.unwrap();

    // Attempting git push to ceph/ceph MUST be blocked (403)!
    let r_push_ceph = bumped_client
        .post("https://github.com/ceph/ceph.git/git-receive-pack")
        .header("authorization", &git_basic)
        .body("0000")
        .send()
        .await
        .unwrap();
    assert_eq!(r_push_ceph.status(), StatusCode::FORBIDDEN);

    // Pushing to mmgaggle/rust-router MUST succeed with real Vault PAT injected into Basic auth!
    let r_push_own = bumped_client
        .post("https://github.com/mmgaggle/rust-router.git/git-receive-pack")
        .header("authorization", &git_basic)
        .body("0000")
        .send()
        .await
        .unwrap();
    assert_eq!(r_push_own.status(), StatusCode::OK);
    let _ = r_push_own.text().await.unwrap();

    {
        let cap = gh_git_state.captured.lock().unwrap();
        assert_eq!(cap.len(), 2); // ceph upload-pack + mmgaggle receive-pack (ceph push never reached upstream!)
        let expected_basic = format!(
            "Basic {}",
            STANDARD.encode(format!("x-access-token:{}", REAL_GH_PAT))
        );
        assert_eq!(
            cap[1].headers.get("authorization").map(String::as_str),
            Some(expected_basic.as_str())
        );
    }

    // --- 3. Redmine (`tracker.ceph.io`): header + query_param injection, admin/DELETE blocked ---
    let r_red_hdr = bumped_client
        .get("https://tracker.ceph.io/issues/72098.json")
        .header("x-redmine-api-key", "vh_redmine")
        .send()
        .await
        .unwrap();
    assert_eq!(r_red_hdr.status(), StatusCode::OK);
    let _ = r_red_hdr.text().await.unwrap();

    let r_red_q = bumped_client
        .get("https://tracker.ceph.io/issues/72098.json?key=vh_redmine&include=journals")
        .send()
        .await
        .unwrap();
    assert_eq!(r_red_q.status(), StatusCode::OK);
    let _ = r_red_q.text().await.unwrap();

    let r_red_del = bumped_client
        .delete("https://tracker.ceph.io/issues/72098.json")
        .header("x-redmine-api-key", "vh_redmine")
        .send()
        .await
        .unwrap();
    assert_eq!(r_red_del.status(), StatusCode::FORBIDDEN);

    let r_red_admin = bumped_client
        .get("https://tracker.ceph.io/admin/projects")
        .send()
        .await
        .unwrap();
    assert_eq!(r_red_admin.status(), StatusCode::FORBIDDEN);

    {
        let cap = redmine_state.captured.lock().unwrap();
        assert_eq!(cap.len(), 2);
        assert_eq!(
            cap[0].headers.get("x-redmine-api-key").map(String::as_str),
            Some(REAL_REDMINE_KEY)
        );
        assert_eq!(
            cap[1].query.as_deref(),
            Some(format!("key={}&include=journals", REAL_REDMINE_KEY).as_str())
        );
    }

    // --- 4. Splice mode (`objects.githubusercontent.com`): direct TLS passthrough (NO MITM!) ---
    // Client trusts ONLY `up_ca_pem` (NOT `mitm_ca_pem`), proving zero MITM occurred!
    let splice_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::https(&proxy_url).unwrap())
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(up_ca_pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    let r_splice = splice_client
        .get("https://objects.githubusercontent.com/github-production-release-asset/12345")
        .send()
        .await
        .unwrap();
    assert_eq!(r_splice.status(), StatusCode::OK);
    let _ = r_splice.text().await.unwrap();
    assert_eq!(gh_obj_state.captured.lock().unwrap().len(), 1);

    // --- 5. Unallowlisted host (`evil.com`) and narrow token scope rejection ---
    let evil_res = bumped_client.get("https://evil.com/exfil").send().await;
    assert!(evil_res.is_err(), "CONNECT to evil.com must be rejected");

    let narrow_proxy = format!("http://bot:{}@{}", redmine_only_tok, egress_addr);
    let narrow_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::https(&narrow_proxy).unwrap())
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(mitm_ca_pem.as_bytes()).unwrap())
        .build()
        .unwrap();
    // Narrow token CAN hit tracker.ceph.io, CANNOT hit api.github.com!
    let r_narrow_ok = narrow_client
        .get("https://tracker.ceph.io/issues/72098.json")
        .send()
        .await
        .unwrap();
    assert_eq!(r_narrow_ok.status(), StatusCode::OK);
    let _ = r_narrow_ok.text().await.unwrap();
    let r_narrow_denied = narrow_client.get("https://api.github.com/user").send().await;
    assert!(
        r_narrow_denied.is_err(),
        "redmine-only token must be blocked from CONNECT api.github.com"
    );

    // Let async audit writes flush
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Verify audit JSONL NEVER contains any real secret values, and sanitized `?key=` properly!
    let audits = read_egress_audits(&audit_dir);
    assert!(audits.len() >= 10);
    let raw_audit_text = std::fs::read_dir(&audit_dir)
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!raw_audit_text.contains(REAL_GH_PAT));
    assert!(!raw_audit_text.contains(REAL_REDMINE_KEY));
    assert!(raw_audit_text.contains("key=[VAULT:vh_redmine]&include=journals"));

    // Verify Prometheus egress metrics recorded injections, redactions, and denials!
    let prom = metrics.render_openmetrics();
    assert!(prom.contains("rust_router_egress_requests_total"));
    assert!(prom.contains("rust_router_egress_denied_total"));
    assert!(prom.contains("reason=\"host_not_allowlisted\""));
    assert!(prom.contains("reason=\"policy_denied\""));
    assert!(prom.contains("rust_router_egress_secret_injections_total"));
    assert!(prom.contains("handle=\"vh_github\""));
    assert!(prom.contains("handle=\"vh_redmine\""));
    assert!(prom.contains("rust_router_egress_secrets_scrubbed_total"));

    let _ = shutdown_tx.send(());
    let _ = egress_task.await;
}
