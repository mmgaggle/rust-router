use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair, SanType};
use rust_router::config::{
    Config, MetricsConfig, ModelPricing, Protocol, ServerConfig, StorageConfig, TlsConfig,
    UpstreamConfig, VaultAuthConfig, VaultConfig,
};
use rust_router::metrics::{serve_metrics, RouterMetrics};
use rust_router::proxy::{build_router, AppState};
use rust_router::store::{CreateTokenParams, Store};
use rust_router::tls::build_tls_config;
use rust_router::trace::{KvTraceRecord, TraceWriter};
use rust_router::vault::VaultClient;
use rust_router::{install_crypto_provider, serve_tls};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Clone, Default)]
struct CapturedRequest {
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    raw_body: Vec<u8>,
}

struct MockUpstreamState {
    captured: Mutex<Vec<CapturedRequest>>,
    response_content_type: String,
    response_body: String,
}

async fn mock_upstream_handler(
    State(state): State<Arc<MockUpstreamState>>,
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
    state.captured.lock().unwrap().push(CapturedRequest {
        path: uri.path().to_string(),
        query: uri.query().map(ToString::to_string),
        headers: hmap,
        raw_body: body.to_vec(),
    });

    // Brief yield so monotonic TTFT / end timings are measurably > 0ms.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    (
        StatusCode::OK,
        [(
            http::header::CONTENT_TYPE,
            state.response_content_type.clone(),
        )],
        state.response_body.clone(),
    )
        .into_response()
}

struct MockVaultState {
    expected_role_id: String,
    expected_secret_id: String,
    issued_token: String,
    secrets: HashMap<String, HashMap<String, String>>,
}

async fn mock_vault_approle_login(
    State(state): State<Arc<MockVaultState>>,
    Json(payload): Json<serde_json::Value>,
) -> Response {
    let role = payload
        .get("role_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let secret = payload
        .get("secret_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if role == state.expected_role_id && secret == state.expected_secret_id {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "auth": {
                    "client_token": state.issued_token,
                    "lease_duration": 3600
                }
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"errors": ["invalid role or secret id"]})),
        )
            .into_response()
    }
}

async fn mock_vault_kv_get(
    State(state): State<Arc<MockVaultState>>,
    Path(secret_path): Path<String>,
    headers: HeaderMap,
) -> Response {
    let token = headers
        .get("x-vault-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if token != state.issued_token {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"errors": ["permission denied"]})),
        )
            .into_response();
    }

    match state.secrets.get(&secret_path) {
        Some(data) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "data": {
                    "data": data,
                    "metadata": { "version": 1 }
                }
            })),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"errors": []})),
        )
            .into_response(),
    }
}

async fn spawn_http(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

fn generate_test_ca_and_server_certs(dir: &TempDir) -> (Vec<u8>, PathBuf, PathBuf) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name = DistinguishedName::new();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let server_key = KeyPair::generate().unwrap();
    let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();

    (ca_cert.pem().into_bytes(), cert_path, key_path)
}

fn write_secret_file(path: &std::path::Path, content: &str, mode: u32) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn read_all_traces(trace_dir: &std::path::Path) -> Vec<KvTraceRecord> {
    let mut records = Vec::new();
    for entry in std::fs::read_dir(trace_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("jsonl") {
            let content = std::fs::read_to_string(path).unwrap();
            for line in content.lines() {
                if !line.trim().is_empty() {
                    records.push(serde_json::from_str(line).unwrap());
                }
            }
        }
    }
    records
}

#[tokio::test]
async fn end_to_end_tls_vault_passthrough_cache_and_budgets() {
    install_crypto_provider();
    let tmp = TempDir::new().unwrap();
    let (ca_pem, cert_path, key_path) = generate_test_ca_and_server_certs(&tmp);

    // 1. Start mock HashiCorp Vault (AppRole + KV v2)
    let mut vault_secrets: HashMap<String, HashMap<String, String>> = HashMap::new();
    vault_secrets.insert(
        "rust-router/providers/anthropic".into(),
        HashMap::from([("api_key".into(), "sk-ant-REAL-VAULT-SECRET".into())]),
    );
    vault_secrets.insert(
        "rust-router/providers/gemini".into(),
        HashMap::from([("api_key".into(), "AIza-REAL-GEMINI-VAULT".into())]),
    );
    vault_secrets.insert(
        "rust-router/providers/openai".into(),
        HashMap::from([("api_key".into(), "sk-proj-REAL-OPENAI-VAULT".into())]),
    );
    vault_secrets.insert(
        "rust-router/trace-salt".into(),
        HashMap::from([(
            "salt_hex".into(),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        )]),
    );

    let vault_state = Arc::new(MockVaultState {
        expected_role_id: "role-router-01".into(),
        expected_secret_id: "secret-router-99".into(),
        issued_token: "hvs.mock-vault-session-token".into(),
        secrets: vault_secrets,
    });
    let vault_router = Router::new()
        .route("/v1/auth/approle/login", post(mock_vault_approle_login))
        .route("/v1/secret/data/*path", get(mock_vault_kv_get))
        .with_state(vault_state);
    let vault_addr = spawn_http(vault_router).await;

    let role_file = tmp.path().join("role_id");
    let secret_file = tmp.path().join("secret_id");
    write_secret_file(&role_file, "role-router-01\n", 0o600);
    write_secret_file(&secret_file, "secret-router-99\n", 0o600);

    // 2. Start mock Anthropic, Gemini, and OpenAI upstreams
    let anthropic_sse = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-20250514\",\"usage\":{\"input_tokens\":1800,\"cache_creation_input_tokens\":2400,\"cache_read_input_tokens\":48200,\"cache_creation\":{\"ephemeral_5m_input_tokens\":2400,\"ephemeral_1h_input_tokens\":0},\"output_tokens\":1}}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"analyzing\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"All good!\"}}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":612}}\n\n",
    );
    let anthropic_state = Arc::new(MockUpstreamState {
        captured: Mutex::new(Vec::new()),
        response_content_type: "text/event-stream".into(),
        response_body: anthropic_sse.into(),
    });
    let anthropic_addr = spawn_http(
        Router::new()
            .route("/*rest", any(mock_upstream_handler))
            .with_state(anthropic_state.clone()),
    )
    .await;

    let gemini_sse = concat!(
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"reasoning\",\"thought\":true}]}}],\"modelVersion\":\"gemini-2.5-pro\"}\n\n",
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"fixed!\"}]}}],\"usageMetadata\":{\"promptTokenCount\":10000,\"cachedContentTokenCount\":8500,\"candidatesTokenCount\":120,\"thoughtsTokenCount\":300}}\n\n",
    );
    let gemini_state = Arc::new(MockUpstreamState {
        captured: Mutex::new(Vec::new()),
        response_content_type: "text/event-stream".into(),
        response_body: gemini_sse.into(),
    });
    let gemini_addr = spawn_http(
        Router::new()
            .route("/*rest", any(mock_upstream_handler))
            .with_state(gemini_state.clone()),
    )
    .await;

    let openai_sse = concat!(
        "data: {\"type\":\"response.created\",\"response\":{\"model\":\"gpt-5\"}}\n\n",
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5\",\"usage\":{\"input_tokens\":20000,\"input_tokens_details\":{\"cached_tokens\":16000},\"output_tokens\":500,\"output_tokens_details\":{\"reasoning_tokens\":200}}}}\n\n",
    );
    let openai_state = Arc::new(MockUpstreamState {
        captured: Mutex::new(Vec::new()),
        response_content_type: "text/event-stream".into(),
        response_body: openai_sse.into(),
    });
    let openai_addr = spawn_http(
        Router::new()
            .route("/*rest", any(mock_upstream_handler))
            .with_state(openai_state.clone()),
    )
    .await;

    // 3. Configure and start rust-router directly over rustls TLS
    let mut upstreams = HashMap::new();
    upstreams.insert(
        "anthropic".into(),
        UpstreamConfig {
            protocol: Protocol::Anthropic,
            base_url: format!("http://{}", anthropic_addr),
            vault_secret_path: "rust-router/providers/anthropic".into(),
            vault_secret_field: "api_key".into(),
            ca_cert_pem_path: None,
        },
    );
    upstreams.insert(
        "gemini".into(),
        UpstreamConfig {
            protocol: Protocol::Gemini,
            base_url: format!("http://{}", gemini_addr),
            vault_secret_path: "rust-router/providers/gemini".into(),
            vault_secret_field: "api_key".into(),
            ca_cert_pem_path: None,
        },
    );
    upstreams.insert(
        "openai".into(),
        UpstreamConfig {
            protocol: Protocol::OpenAi,
            base_url: format!("http://{}", openai_addr),
            vault_secret_path: "rust-router/providers/openai".into(),
            vault_secret_field: "api_key".into(),
            ca_cert_pem_path: None,
        },
    );

    let mut pricing = HashMap::new();
    pricing.insert(
        "anthropic:claude-sonnet-4".into(),
        ModelPricing {
            input_per_mtok: 3.0,
            cache_read_per_mtok: 0.30,
            cache_write_5m_per_mtok: 3.75,
            cache_write_1h_per_mtok: Some(6.0),
            output_per_mtok: 15.0,
        },
    );
    pricing.insert(
        "gemini:gemini-2.5-pro".into(),
        ModelPricing {
            input_per_mtok: 1.25,
            cache_read_per_mtok: 0.31,
            cache_write_5m_per_mtok: 0.0,
            cache_write_1h_per_mtok: None,
            output_per_mtok: 10.0,
        },
    );
    pricing.insert(
        "openai:gpt-5".into(),
        ModelPricing {
            input_per_mtok: 1.25,
            cache_read_per_mtok: 0.125,
            cache_write_5m_per_mtok: 0.0,
            cache_write_1h_per_mtok: None,
            output_per_mtok: 10.0,
        },
    );

    let trace_dir = tmp.path().join("traces");
    let mut cfg = Config {
        server: ServerConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tls: TlsConfig {
                cert_pem_path: cert_path,
                key_pem_path: key_path,
                client_ca_pem_path: None,
            },
            max_body_bytes: 10 * 1024 * 1024,
            upstream_connect_timeout_secs: 5,
            upstream_idle_timeout_secs: 30,
            tap_channel_capacity: 64,
        },
        vault: VaultConfig {
            addr: format!("http://{}", vault_addr),
            ca_cert_pem_path: None,
            kv_mount: "secret".into(),
            auth: VaultAuthConfig::AppRole {
                mount: "approle".into(),
                role_id_file: role_file,
                secret_id_file: secret_file,
            },
            cache_ttl_secs: 300,
            hard_expiry_secs: 900,
            trace_salt_path: "rust-router/trace-salt".into(),
            trace_salt_field: "salt_hex".into(),
        },
        storage: StorageConfig {
            sqlite_path: tmp.path().join("router.db"),
            trace_dir: trace_dir.clone(),
            block_bytes: 128,
        },
        metrics: Some(MetricsConfig {
            enabled: true,
            listen_addr: "127.0.0.1:0".parse().unwrap(),
        }),
        egress: None,
        upstreams,
        pricing,
    };
    cfg.normalize_and_validate().unwrap();

    let (tls_config, _) = build_tls_config(&cfg.server.tls).unwrap();
    let metrics = RouterMetrics::new();
    let vault = VaultClient::new(
        cfg.vault.clone(),
        &cfg.upstreams,
        None,
        Some(metrics.clone()),
    )
    .unwrap();
    let salt = vault.startup_verify().await.unwrap();
    let store = Store::open(&cfg.storage.sqlite_path).await.unwrap();
    let trace_writer = TraceWriter::open(cfg.storage.trace_dir.clone()).unwrap();
    let app_state = AppState::new(
        cfg,
        vault,
        store.clone(),
        trace_writer,
        metrics.clone(),
        salt,
    )
    .unwrap();
    let router = build_router(app_state.clone());

    let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    let (metrics_shutdown_tx, metrics_shutdown_rx) = oneshot::channel::<()>();
    let metrics_task = tokio::spawn(async move {
        let _ = serve_metrics(metrics_listener, metrics, async {
            let _ = metrics_shutdown_rx.await;
        })
        .await;
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = serve_tls(listener, tls_config, router, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // Build an HTTPS client trusting only our ephemeral test CA!
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem).unwrap())
        .build()
        .unwrap();

    // Issue disposable tokens
    let (claude_tok, _) = store
        .create_token(CreateTokenParams {
            agent_id: "claude-host-01".into(),
            allowed_upstreams: vec!["anthropic".into()],
            daily_budget_usd: Some(5.0),
            total_budget_usd: None,
            max_in_flight: Some(4),
            ttl_secs: Some(3600),
        })
        .await
        .unwrap();

    let (agy_tok, _) = store
        .create_token(CreateTokenParams {
            agent_id: "agy-host-01".into(),
            allowed_upstreams: vec!["gemini".into(), "openai".into()],
            daily_budget_usd: Some(5.0),
            total_budget_usd: None,
            max_in_flight: None,
            ttl_secs: Some(3600),
        })
        .await
        .unwrap();

    // --- Test A: Anthropic Turn 1 + Turn 2 raw-bytes pass-through & shared blake3 prefix ---
    // Intentionally use non-alphabetical keys and custom spacing to verify ZERO re-serialization!
    let long_sys = "System instructions with tool definitions and rules. ".repeat(10);
    let raw_turn1 = format!(
        r#"{{  "z_preserve_order": 1, "model": "claude-sonnet-4-20250514", "stream": true, "system": [{{"type": "text", "text": "{}", "cache_control": {{"type": "ephemeral"}}}}], "messages": [{{"role": "user", "content": "Inspect Cargo.toml"}}] }}"#,
        long_sys
    );
    let raw_turn2 = format!(
        r#"{{  "z_preserve_order": 1, "model": "claude-sonnet-4-20250514", "stream": true, "system": [{{"type": "text", "text": "{}", "cache_control": {{"type": "ephemeral"}}}}], "messages": [{{"role": "user", "content": "Inspect Cargo.toml"}}, {{"role": "assistant", "content": "Looks clean. I verified Cargo.toml, src/proxy.rs, src/vault.rs, src/tls.rs, and migrations/001_init.sql for cache preservation."}}, {{"role": "user", "content": "Run cargo test and verify all streaming parsers."}}] }}"#,
        long_sys
    );

    let r1 = client
        .post(format!("https://{}/anthropic/v1/messages", proxy_addr))
        .header("authorization", format!("Bearer {}", claude_tok))
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "prompt-caching-2024-07-31,extended-cache-ttl-2025-04-11")
        .header("content-type", "application/json")
        .body(raw_turn1.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let body1 = r1.text().await.unwrap();
    assert!(body1.contains("All good!"));

    let r2 = client
        .post(format!("https://{}/anthropic/v1/messages", proxy_addr))
        .header("authorization", format!("Bearer {}", claude_tok))
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", "prompt-caching-2024-07-31,extended-cache-ttl-2025-04-11")
        .header("content-type", "application/json")
        .body(raw_turn2.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let _ = r2.text().await.unwrap();

    // Verify exact raw-byte pass-through & header preservation on upstream!
    {
        let cap = anthropic_state.captured.lock().unwrap();
        assert_eq!(cap.len(), 2);
        assert_eq!(cap[0].path, "/v1/messages");
        assert_eq!(cap[0].raw_body, raw_turn1.as_bytes());
        assert_eq!(cap[1].raw_body, raw_turn2.as_bytes());
        assert_eq!(
            cap[0].headers.get("x-api-key").map(String::as_str),
            Some("sk-ant-REAL-VAULT-SECRET")
        );
        assert!(!cap[0].headers.contains_key("authorization"));
        assert_eq!(
            cap[0].headers.get("anthropic-beta").map(String::as_str),
            Some("prompt-caching-2024-07-31,extended-cache-ttl-2025-04-11")
        );
        assert_eq!(
            cap[0].headers.get("anthropic-version").map(String::as_str),
            Some("2023-06-01")
        );
    }

    // --- Test B: Gemini ?key= stripping & x-goog-api-key injection ---
    let gemini_body = serde_json::json!({
        "systemInstruction": {"parts": [{"text": "You are Antigravity."}]},
        "contents": [{"role": "user", "parts": [{"text": "Fix the bug"}]}]
    });
    let rg = client
        .post(format!(
            "https://{}/gemini/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key={}",
            proxy_addr, agy_tok
        ))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&gemini_body).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(rg.status(), StatusCode::OK);
    let _ = rg.text().await.unwrap();

    {
        let cap = gemini_state.captured.lock().unwrap();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].query.as_deref(), Some("alt=sse"));
        assert_eq!(
            cap[0].headers.get("x-goog-api-key").map(String::as_str),
            Some("AIza-REAL-GEMINI-VAULT")
        );
    }

    // --- Test C: OpenAI Responses API pass-through ---
    let openai_body = serde_json::json!({
        "model": "gpt-5",
        "stream": true,
        "instructions": "Be concise.",
        "input": [{"role": "user", "content": "Say hello"}]
    });
    let ro = client
        .post(format!("https://{}/openai/v1/responses", proxy_addr))
        .header("authorization", format!("Bearer {}", agy_tok))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&openai_body).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(ro.status(), StatusCode::OK);
    let _ = ro.text().await.unwrap();

    {
        let cap = openai_state.captured.lock().unwrap();
        assert_eq!(cap.len(), 1);
        assert_eq!(
            cap[0].headers.get("authorization").map(String::as_str),
            Some("Bearer sk-proj-REAL-OPENAI-VAULT")
        );
    }

    // --- Test D: Scope enforcement, revocation & budget enforcement ---
    // claude_tok is scoped only to "anthropic" -> calling /gemini returns 403
    let r_scope = client
        .post(format!(
            "https://{}/gemini/v1beta/models/gemini-2.5-pro:generateContent",
            proxy_addr
        ))
        .header("x-goog-api-key", &claude_tok)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r_scope.status(), StatusCode::FORBIDDEN);

    // Budget cap: create a tiny $0.001 token, let 1 Anthropic request finish ($0.038 > $0.001),
    // wait for ledger commit, then next request must fail with 429 BEFORE touching upstream!
    let (tiny_tok, tiny_rec) = store
        .create_token(CreateTokenParams {
            agent_id: "budget-bot".into(),
            allowed_upstreams: vec!["anthropic".into()],
            daily_budget_usd: Some(0.001),
            total_budget_usd: None,
            max_in_flight: None,
            ttl_secs: None,
        })
        .await
        .unwrap();

    let rb1 = client
        .post(format!("https://{}/anthropic/v1/messages", proxy_addr))
        .header("authorization", format!("Bearer {}", tiny_tok))
        .body(raw_turn1.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(rb1.status(), StatusCode::OK);
    let _ = rb1.text().await.unwrap();
    app_state.drain_traces().await;

    let rb2 = client
        .post(format!("https://{}/anthropic/v1/messages", proxy_addr))
        .header("authorization", format!("Bearer {}", tiny_tok))
        .body(raw_turn1.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(rb2.status(), StatusCode::TOO_MANY_REQUESTS);

    // Revoke token -> 401
    let revoked = store.revoke_token(&tiny_rec.token_prefix).await.unwrap();
    assert_eq!(revoked, 1);
    let rb3 = client
        .post(format!("https://{}/anthropic/v1/messages", proxy_addr))
        .header("authorization", format!("Bearer {}", tiny_tok))
        .body(raw_turn1)
        .send()
        .await
        .unwrap();
    assert_eq!(rb3.status(), StatusCode::UNAUTHORIZED);

    // Drain all background traces and verify JSONL KV trace records!
    app_state.drain_traces().await;
    let traces = read_all_traces(&trace_dir);
    assert_eq!(traces.len(), 5); // 2 claude + 1 gemini + 1 openai + 1 budget-bot

    let claude_traces: Vec<&KvTraceRecord> = traces
        .iter()
        .filter(|t| t.agent_id == "claude-host-01")
        .collect();
    assert_eq!(claude_traces.len(), 2);
    assert_eq!(claude_traces[0].turn_index, Some(1));
    assert_eq!(claude_traces[1].turn_index, Some(2));
    assert!(claude_traces[1].timings.inter_turn_gap_ms.is_some());
    assert_eq!(
        claude_traces[0].conversation_fp,
        claude_traces[1].conversation_fp
    );
    assert_eq!(claude_traces[0].tokens.input_total, 52400);
    assert_eq!(claude_traces[0].tokens.cache_read, 48200);
    assert_eq!(claude_traces[0].tokens.cache_write, 2400);
    assert_eq!(claude_traces[0].tokens.input_uncached, 1800);
    assert_eq!(claude_traces[0].tokens.output_total, 612);
    assert_eq!(claude_traces[0].cache_meta.explicit_breakpoints, 1);
    assert!(claude_traces[0].timings.t_first_token_ms.is_some());
    assert!(claude_traces[0].timings.t_first_visible_ms.is_some());

    // Leading blake3 block_ids must match across Turn 1 and Turn 2!
    let b1 = &claude_traces[0].cache_meta.block_ids;
    let b2 = &claude_traces[1].cache_meta.block_ids;
    assert!(b1.len() >= 4);
    assert!(b2.len() > b1.len());
    let shared_full_blocks = b1.len() - 1;
    assert_eq!(&b1[..shared_full_blocks], &b2[..shared_full_blocks]);

    // Verify Gemini trace math
    let gem = traces.iter().find(|t| t.protocol == "gemini").unwrap();
    assert_eq!(gem.model, "gemini-2.5-pro");
    assert_eq!(gem.tokens.input_total, 10000);
    assert_eq!(gem.tokens.cache_read, 8500);
    assert_eq!(gem.tokens.input_uncached, 1500);
    assert_eq!(gem.tokens.output_thinking, Some(300));
    assert_eq!(gem.tokens.output_total, 420);

    // Verify OpenAI Responses API trace math
    let oai = traces.iter().find(|t| t.protocol == "openai").unwrap();
    assert_eq!(oai.model, "gpt-5");
    assert_eq!(oai.tokens.input_total, 20000);
    assert_eq!(oai.tokens.cache_read, 16000);
    assert_eq!(oai.tokens.input_uncached, 4000);
    assert_eq!(oai.tokens.output_thinking, Some(200));
    assert_eq!(oai.tokens.output_total, 500);

    // Scrape Prometheus /metrics endpoint and verify OpenMetrics output!
    let scrape = reqwest::get(format!("http://{}/metrics", metrics_addr))
        .await
        .unwrap();
    assert_eq!(scrape.status(), StatusCode::OK);
    let prom_text = scrape.text().await.unwrap();
    assert!(prom_text.contains("rust_router_requests_total"));
    assert!(prom_text.contains("rust_router_tokens_total"));
    assert!(prom_text.contains("kind=\"cache_read\""));
    assert!(prom_text.contains("rust_router_cost_usd_total"));
    assert!(prom_text.contains("rust_router_cache_hit_ratio_bucket"));
    assert!(prom_text.contains("rust_router_ttft_seconds_bucket"));
    assert!(prom_text.contains("rust_router_first_visible_seconds_bucket"));
    assert!(prom_text.contains("rust_router_request_duration_seconds_bucket"));
    assert!(prom_text.contains("rust_router_tpot_seconds_bucket"));
    assert!(prom_text.contains("reason=\"upstream_not_allowed\""));
    assert!(prom_text.contains("reason=\"daily_budget_exceeded\""));
    assert!(prom_text.contains("reason=\"revoked\""));
    assert!(prom_text.contains("rust_router_vault_refresh_total"));
    assert!(prom_text.contains("outcome=\"ok\""));
    assert!(
        prom_text.contains("rust_router_in_flight_requests{agent_id=\"claude-host-01\",upstream=\"anthropic\"} 0"),
        "expected claude-host-01 in_flight gauge to return to 0:\n{}",
        prom_text
    );

    let _ = metrics_shutdown_tx.send(());
    let _ = metrics_task.await;
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

#[tokio::test]
async fn vault_refuses_world_readable_auth_file_and_fails_closed() {
    install_crypto_provider();
    let tmp = TempDir::new().unwrap();
    let role_file = tmp.path().join("role_id");
    let secret_file = tmp.path().join("secret_id");
    write_secret_file(&role_file, "role-1", 0o644); // intentionally world-readable
    write_secret_file(&secret_file, "secret-1", 0o600);

    let vault_cfg = VaultConfig {
        addr: "http://127.0.0.1:1".into(),
        ca_cert_pem_path: None,
        kv_mount: "secret".into(),
        auth: VaultAuthConfig::AppRole {
            mount: "approle".into(),
            role_id_file: role_file,
            secret_id_file: secret_file,
        },
        cache_ttl_secs: 60,
        hard_expiry_secs: 120,
        trace_salt_path: "rust-router/trace-salt".into(),
        trace_salt_field: "salt_hex".into(),
    };
    let upstreams = HashMap::from([(
        "anthropic".into(),
        UpstreamConfig {
            protocol: Protocol::Anthropic,
            base_url: "https://api.anthropic.com".into(),
            vault_secret_path: "rust-router/providers/anthropic".into(),
            vault_secret_field: "api_key".into(),
            ca_cert_pem_path: None,
        },
    )]);

    let vc = VaultClient::new(vault_cfg, &upstreams, None, None).unwrap();
    let err = vc.startup_verify().await.unwrap_err();
    assert!(
        err.to_string().contains("world-accessible"),
        "unexpected error: {}",
        err
    );
}

#[tokio::test]
async fn config_example_toml_parses_and_validates() {
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
    let cfg = Config::from_file(&example).expect("config.example.toml must parse and validate");
    assert!(cfg.upstreams.contains_key("anthropic"));
    assert!(cfg.upstreams.contains_key("gemini"));
    assert!(cfg.upstreams.contains_key("openai"));
    assert!(cfg.metrics.as_ref().is_some_and(|m| m.enabled));
    let egr = cfg.egress.as_ref().expect("egress section in example config");
    assert!(egr.enabled);
    assert!(egr.hosts.contains_key("github_api"));
    assert!(egr.hosts.contains_key("github_git"));
    assert!(egr.hosts.contains_key("github_objects"));
    assert!(egr.hosts.contains_key("ceph_tracker"));
}

#[tokio::test]
async fn concurrency_limit_and_mid_stream_abort_release_guard_and_record_trace() {
    install_crypto_provider();
    let tmp = TempDir::new().unwrap();
    let (ca_pem, cert_path, key_path) = generate_test_ca_and_server_certs(&tmp);

    // Mock Vault using TokenFile auth (Vault Agent sink path)
    let mut vault_secrets: HashMap<String, HashMap<String, String>> = HashMap::new();
    vault_secrets.insert(
        "rust-router/providers/anthropic".into(),
        HashMap::from([("api_key".into(), "sk-ant-vault-tokfile".into())]),
    );
    vault_secrets.insert(
        "rust-router/trace-salt".into(),
        HashMap::from([(
            "salt_hex".into(),
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".into(),
        )]),
    );
    let vault_state = Arc::new(MockVaultState {
        expected_role_id: String::new(),
        expected_secret_id: String::new(),
        issued_token: "hvs.vault-agent-sink-token".into(),
        secrets: vault_secrets,
    });
    let vault_addr = spawn_http(
        Router::new()
            .route("/v1/secret/data/*path", get(mock_vault_kv_get))
            .with_state(vault_state),
    )
    .await;

    let token_file = tmp.path().join("vault_token");
    write_secret_file(&token_file, "hvs.vault-agent-sink-token\n", 0o640);

    // Slow streaming mock Anthropic upstream that emits message_start immediately,
    // pauses 150ms (long enough for a concurrent request to hit max_in_flight=1),
    // then finishes with message_delta.
    let slow_upstream = Router::new().route(
        "/*rest",
        any(|| async {
            let stream = futures_util::stream::unfold(0u8, |step| async move {
                match step {
                    0 => Some((
                        Ok::<_, std::io::Error>(Bytes::from_static(
                            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4\",\"usage\":{\"input_tokens\":500,\"cache_read_input_tokens\":4500,\"cache_creation_input_tokens\":0,\"output_tokens\":1}}}\n\n",
                        )),
                        1,
                    )),
                    1 => {
                        tokio::time::sleep(std::time::Duration::from_millis(180)).await;
                        Some((
                            Ok::<_, std::io::Error>(Bytes::from_static(
                                b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"done\"}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":42}}\n\n",
                            )),
                            2,
                        ))
                    }
                    _ => None,
                }
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "text/event-stream")
                .body(axum::body::Body::from_stream(stream))
                .unwrap()
        }),
    );
    let upstream_addr = spawn_http(slow_upstream).await;

    let trace_dir = tmp.path().join("traces");
    let mut cfg = Config {
        server: ServerConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            tls: TlsConfig {
                cert_pem_path: cert_path,
                key_pem_path: key_path,
                client_ca_pem_path: None,
            },
            max_body_bytes: 1024 * 1024,
            upstream_connect_timeout_secs: 5,
            upstream_idle_timeout_secs: 30,
            tap_channel_capacity: 32,
        },
        vault: VaultConfig {
            addr: format!("http://{}", vault_addr),
            ca_cert_pem_path: None,
            kv_mount: "secret".into(),
            auth: VaultAuthConfig::TokenFile { token_file },
            cache_ttl_secs: 300,
            hard_expiry_secs: 900,
            trace_salt_path: "rust-router/trace-salt".into(),
            trace_salt_field: "salt_hex".into(),
        },
        storage: StorageConfig {
            sqlite_path: tmp.path().join("router.db"),
            trace_dir: trace_dir.clone(),
            block_bytes: 128,
        },
        metrics: None,
        egress: None,
        upstreams: HashMap::from([(
            "anthropic".into(),
            UpstreamConfig {
                protocol: Protocol::Anthropic,
                base_url: format!("http://{}", upstream_addr),
                vault_secret_path: "rust-router/providers/anthropic".into(),
                vault_secret_field: "api_key".into(),
                ca_cert_pem_path: None,
            },
        )]),
        pricing: HashMap::new(),
    };
    cfg.normalize_and_validate().unwrap();

    let (tls_config, resolver) = build_tls_config(&cfg.server.tls).unwrap();
    // Exercise live TLS certificate hot reload (SIGHUP handler path)
    resolver.reload().unwrap();

    let metrics = RouterMetrics::new();
    let vault = VaultClient::new(
        cfg.vault.clone(),
        &cfg.upstreams,
        None,
        Some(metrics.clone()),
    )
    .unwrap();
    let salt = vault.startup_verify().await.unwrap();
    let store = Store::open(&cfg.storage.sqlite_path).await.unwrap();
    let trace_writer = TraceWriter::open(cfg.storage.trace_dir.clone()).unwrap();
    let app_state = AppState::new(
        cfg,
        vault,
        store.clone(),
        trace_writer,
        metrics,
        salt,
    )
    .unwrap();
    let router = build_router(app_state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = serve_tls(listener, tls_config, router, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem).unwrap())
        .build()
        .unwrap();

    let (tok, _) = store
        .create_token(CreateTokenParams {
            agent_id: "concurrency-agent".into(),
            allowed_upstreams: vec!["anthropic".into()],
            daily_budget_usd: None,
            total_budget_usd: None,
            max_in_flight: Some(1),
            ttl_secs: None,
        })
        .await
        .unwrap();

    let req_body = r#"{"model":"claude-sonnet-4","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;

    // Start slow streaming request 1 and read headers + first chunk, holding stream open.
    let mut r1 = client
        .post(format!("https://{}/anthropic/v1/messages", proxy_addr))
        .header("authorization", format!("Bearer {}", tok))
        .body(req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let first_chunk = r1.chunk().await.unwrap().expect("first SSE chunk");
    assert!(std::str::from_utf8(&first_chunk)
        .unwrap()
        .contains("message_start"));

    // While r1 is in-flight, request 2 must be rejected with 429 due to max_in_flight = 1.
    let r2 = client
        .post(format!("https://{}/anthropic/v1/messages", proxy_addr))
        .header("authorization", format!("Bearer {}", tok))
        .body(req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);

    // Drop r1 mid-stream to verify client-abort detection, partial usage capture, and InFlightGuard release!
    drop(r1);
    app_state.drain_traces().await;

    // Now request 3 succeeds cleanly (proving InFlightGuard was released on abort).
    let r3 = client
        .post(format!("https://{}/anthropic/v1/messages", proxy_addr))
        .header("authorization", format!("Bearer {}", tok))
        .body(req_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    let _ = r3.text().await.unwrap();
    app_state.drain_traces().await;

    let traces = read_all_traces(&trace_dir);
    assert_eq!(traces.len(), 2);
    let aborted_rec = traces.iter().find(|t| t.aborted).expect("aborted trace");
    let clean_rec = traces.iter().find(|t| !t.aborted).expect("clean trace");
    assert_eq!(aborted_rec.tokens.input_total, 5000);
    assert_eq!(aborted_rec.tokens.cache_read, 4500);
    assert_eq!(clean_rec.tokens.input_total, 5000);
    assert_eq!(clean_rec.tokens.cache_read, 4500);
    assert_eq!(clean_rec.tokens.output_total, 42);

    // Verify stats query reflects both requests
    let stats = store.query_stats(Some(1)).await.unwrap();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].requests, 2);
    assert_eq!(stats[0].cache_read, 9000);

    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}

