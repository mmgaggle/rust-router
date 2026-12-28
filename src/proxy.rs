use crate::auth::{extract_client_token, filter_query_params};
use crate::config::{Config, Protocol, UpstreamConfig};
use crate::fingerprint::{analyze_request, RequestAnalysis};
use crate::metrics::{
    AuthRejectionLabels, CacheHitLabels, CostLabels, LatencyLabels, RequestLabels, RouterMetrics,
    TokenLabels, UpstreamErrorLabels, UpstreamOnlyLabels,
};
use crate::store::{AuthError, Store, UsageInsert};
use crate::tap::{ProtocolTapper, StreamChunk, StreamEndSignal, TapStream};
use crate::trace::{KvTraceRecord, TraceCacheMeta, TraceTimings, TraceTokens, TraceWriter};
use crate::vault::{VaultClient, VaultError};
use anyhow::{Context, Result};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use chrono::Utc;
use secrecy::ExposeSecret;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};
use tracing::{error, info, warn};
use uuid::Uuid;

pub struct UpstreamRuntime {
    pub cfg: UpstreamConfig,
    pub client: reqwest::Client,
}

pub struct AppState {
    pub config: Config,
    pub vault: Arc<VaultClient>,
    pub store: Arc<Store>,
    pub trace_writer: Arc<TraceWriter>,
    pub metrics: Arc<RouterMetrics>,
    pub trace_salt: [u8; 32],
    pub upstreams: HashMap<String, UpstreamRuntime>,
    pending_traces: AtomicUsize,
    traces_drained: Notify,
}

impl AppState {
    pub fn new(
        config: Config,
        vault: Arc<VaultClient>,
        store: Arc<Store>,
        trace_writer: Arc<TraceWriter>,
        metrics: Arc<RouterMetrics>,
        trace_salt: [u8; 32],
    ) -> Result<Arc<Self>> {
        let mut upstreams = HashMap::with_capacity(config.upstreams.len());
        for (name, ucfg) in &config.upstreams {
            let mut builder = reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(
                    config.server.upstream_connect_timeout_secs,
                ))
                .read_timeout(Duration::from_secs(
                    config.server.upstream_idle_timeout_secs,
                ))
                .pool_idle_timeout(Duration::from_secs(90))
                .tcp_keepalive(Duration::from_secs(30));

            if let Some(ca_path) = &ucfg.ca_cert_pem_path {
                let pem = std::fs::read(ca_path).with_context(|| {
                    format!(
                        "failed to read upstream '{}' CA cert {}",
                        name,
                        ca_path.display()
                    )
                })?;
                let cert = reqwest::Certificate::from_pem(&pem).with_context(|| {
                    format!(
                        "invalid PEM in upstream '{}' CA cert {}",
                        name,
                        ca_path.display()
                    )
                })?;
                builder = builder.add_root_certificate(cert);
            }

            let client = builder.build().with_context(|| {
                format!("failed to build reqwest client for upstream '{}'", name)
            })?;

            upstreams.insert(
                name.clone(),
                UpstreamRuntime {
                    cfg: ucfg.clone(),
                    client,
                },
            );
        }

        Ok(Arc::new(Self {
            config,
            vault,
            store,
            trace_writer,
            metrics,
            trace_salt,
            upstreams,
            pending_traces: AtomicUsize::new(0),
            traces_drained: Notify::new(),
        }))
    }

    pub async fn drain_traces(&self) {
        while self.pending_traces.load(Ordering::SeqCst) > 0 {
            self.traces_drained.notified().await;
        }
    }

    fn begin_trace_task(&self) {
        self.pending_traces.fetch_add(1, Ordering::SeqCst);
    }

    fn end_trace_task(&self) {
        if self.pending_traces.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.traces_drained.notify_waiters();
        }
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let max_body = state.config.server.max_body_bytes;
    Router::new()
        .route("/healthz", get(healthz))
        .route("/:upstream/*rest", any(proxy_handler))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/json")],
        r#"{"status":"ok"}"#,
    )
}

async fn proxy_handler(
    State(state): State<Arc<AppState>>,
    Path((upstream_name, rest)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let t0 = Instant::now();
    let ts_start_us = Utc::now().timestamp_micros();
    let request_id = format!("req_{}", Uuid::now_v7().simple());

    let Some(upstream) = state.upstreams.get(&upstream_name) else {
        return json_error(
            StatusCode::NOT_FOUND,
            &format!("unknown upstream '{}'", upstream_name),
        );
    };
    let protocol = upstream.cfg.protocol;

    // 1. Extract disposable client credential and enforce auth, scope, budget, and concurrency.
    let raw_token = match extract_client_token(protocol, &headers, uri.query()) {
        Some(t) => t,
        None => {
            record_auth_rejection(&state.metrics, &upstream_name, &AuthError::MissingCredentials);
            return auth_error_response(AuthError::MissingCredentials);
        }
    };

    let auth_ctx = match state
        .store
        .authenticate_and_gate(&raw_token, &upstream_name)
        .await
    {
        Ok(ctx) => ctx,
        Err(err) => {
            record_auth_rejection(&state.metrics, &upstream_name, &err);
            return auth_error_response(err);
        }
    };

    // Track in-flight metric from auth acceptance through full stream completion/abort.
    let metrics_in_flight_guard = state
        .metrics
        .track_in_flight(&auth_ctx.agent_id, &upstream_name);

    // 2. Spawn read-only blake3 prefix analyzer on an O(1) ref-counted clone of raw Bytes.
    //    The original `body` Bytes buffer is forwarded upstream completely untouched.
    let body_for_fp = body.clone();
    let rest_for_fp = rest.clone();
    let salt = state.trace_salt;
    let block_bytes = state.config.storage.block_bytes;
    let analysis_handle = tokio::task::spawn_blocking(move || {
        analyze_request(protocol, &rest_for_fp, &body_for_fp, &salt, block_bytes)
    });

    // 3. Fetch real upstream credential exclusively from HashiCorp Vault (cached in SecretString).
    let upstream_key = match state.vault.get_upstream_key(&upstream_name).await {
        Ok(k) => k,
        Err(VaultError::Unavailable(msg)) => {
            state
                .metrics
                .upstream_errors_total
                .get_or_create(&UpstreamErrorLabels {
                    upstream: upstream_name.clone(),
                    reason: "vault_unavailable".to_string(),
                })
                .inc();
            error!(
                request_id = %request_id,
                upstream = %upstream_name,
                error = %msg,
                "Vault unavailable; failing closed"
            );
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream secret provider unavailable",
            );
        }
        Err(VaultError::UnknownUpstream(u)) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("upstream '{}' missing from Vault map", u),
            );
        }
    };

    // 4. Construct upstream URL (stripping `?key=` on Gemini while keeping all other query params).
    let rest_trimmed = rest.trim_start_matches('/');
    let filtered_query = filter_query_params(protocol, uri.query());
    let target_url = match &filtered_query {
        Some(q) => format!("{}/{}?{}", upstream.cfg.base_url, rest_trimmed, q),
        None => format!("{}/{}", upstream.cfg.base_url, rest_trimmed),
    };

    // 5. Build upstream request with verbatim headers (except hop-by-hop & auth) and untouched body.
    let req_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return json_error(StatusCode::METHOD_NOT_ALLOWED, "unsupported HTTP method"),
    };

    let mut req_builder = upstream.client.request(req_method, &target_url);
    let forward_headers = build_upstream_headers(&headers, protocol, upstream_key.expose_secret());
    for (name, val) in forward_headers.iter() {
        req_builder = req_builder.header(name, val);
    }
    if !body.is_empty() {
        req_builder = req_builder.body(body);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            state
                .metrics
                .upstream_errors_total
                .get_or_create(&UpstreamErrorLabels {
                    upstream: upstream_name.clone(),
                    reason: "connect_or_send_failed".to_string(),
                })
                .inc();
            warn!(
                request_id = %request_id,
                upstream = %upstream_name,
                error = %err,
                "upstream request failed"
            );
            return json_error(StatusCode::BAD_GATEWAY, "upstream connection failed");
        }
    };

    let t_headers = Instant::now();
    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let is_sse = upstream_resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);

    let mut resp_builder = Response::builder().status(status);
    for (name, val) in upstream_resp.headers().iter() {
        if !is_response_hop_by_hop(name) {
            resp_builder = resp_builder.header(name, val);
        }
    }

    // 6. Set up zero-buffering streaming tee + background usage/timing/trace finalizer.
    let (tx, mut rx) = mpsc::channel::<StreamChunk>(state.config.server.tap_channel_capacity);
    let end_signal = StreamEndSignal::new();
    let tap_stream = TapStream::new(
        upstream_resp.bytes_stream(),
        tx,
        end_signal.clone(),
        auth_ctx.guard,
        metrics_in_flight_guard,
    );

    let state_bg = state.clone();
    let end_signal_bg = end_signal.clone();
    let request_id_bg = request_id.clone();
    let token_hash_bg = auth_ctx.token_hash;
    let agent_id_bg = auth_ctx.agent_id;
    let upstream_name_bg = upstream_name.clone();
    let endpoint_bg = format!("/{}", rest_trimmed);

    state_bg.begin_trace_task();
    tokio::spawn(async move {
        let mut tapper = ProtocolTapper::new(protocol, is_sse);
        while let Some(chunk) = rx.recv().await {
            tapper.on_chunk(chunk.at, &chunk.data);
        }

        let t_end = end_signal_bg
            .ended_at
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or_else(Instant::now);
        let clean_finish = end_signal_bg.clean_finish.load(Ordering::SeqCst);
        let dropped_chunks = end_signal_bg.dropped_chunks.load(Ordering::Relaxed);
        let aborted = !clean_finish;
        let parsed = tapper.finish();

        let analysis: RequestAnalysis = match analysis_handle.await {
            Ok(a) => a,
            Err(_) => RequestAnalysis {
                model: None,
                stream: is_sse,
                explicit_breakpoints: 0,
                conversation_fp: None,
                block_hashes: Vec::new(),
                block_bytes: state_bg.config.storage.block_bytes,
            },
        };

        let model = parsed
            .usage
            .model
            .clone()
            .or(analysis.model)
            .unwrap_or_else(|| "unknown".to_string());

        let t_headers_ms = dur_ms(t_headers.saturating_duration_since(t0));
        let t_first_token_ms = parsed
            .t_first_token
            .map(|t| dur_ms(t.saturating_duration_since(t0)));
        let t_first_visible_ms = parsed
            .t_first_visible
            .map(|t| dur_ms(t.saturating_duration_since(t0)));
        let t_end_ms = dur_ms(t_end.saturating_duration_since(t0));
        let tpot_ms = match (parsed.t_first_token, parsed.usage.output_total) {
            (Some(tft), out) if out > 1 => {
                let decode_ms = dur_ms(t_end.saturating_duration_since(tft));
                Some(decode_ms / (out - 1) as f64)
            }
            _ => None,
        };

        let ts_end_us = ts_start_us + (t_end_ms * 1000.0) as i64;
        let (turn_index, inter_turn_gap_ms) = match &analysis.conversation_fp {
            Some(fp) => {
                let (turn, gap) =
                    state_bg
                        .store
                        .record_conversation_turn(fp, ts_start_us, ts_end_us);
                (Some(turn), gap)
            }
            None => (None, None),
        };

        let block_ids = match state_bg.store.intern_blocks(&analysis.block_hashes).await {
            Ok(ids) => ids,
            Err(err) => {
                warn!(request_id = %request_id_bg, error = %err, "failed to intern block hashes");
                Vec::new()
            }
        };

        let cost_usd = state_bg
            .config
            .find_pricing(protocol, &model)
            .map(|p| {
                p.compute_cost_usd(
                    parsed.usage.input_uncached,
                    parsed.usage.cache_read,
                    parsed.usage.cache_write,
                    parsed.usage.cache_write_5m,
                    parsed.usage.cache_write_1h,
                    parsed.usage.output_total,
                )
            })
            .unwrap_or(0.0);

        let hit_ratio = if parsed.usage.input_total > 0 {
            Some(parsed.usage.cache_read as f64 / parsed.usage.input_total as f64)
        } else {
            None
        };

        let usage_row = UsageInsert {
            request_id: request_id_bg.clone(),
            ts_start_us,
            token_hash: token_hash_bg,
            agent_id: agent_id_bg.clone(),
            upstream: upstream_name_bg.clone(),
            protocol: protocol.as_str().to_string(),
            model: model.clone(),
            status: status.as_u16(),
            aborted,
            usage_reported: parsed.usage.usage_reported,
            input_total: parsed.usage.input_total,
            input_uncached: parsed.usage.input_uncached,
            cache_read: parsed.usage.cache_read,
            cache_write: parsed.usage.cache_write,
            output_total: parsed.usage.output_total,
            output_thinking: parsed.usage.output_thinking,
            t_first_token_ms,
            t_end_ms: Some(t_end_ms),
            cost_usd,
        };

        if let Err(err) = state_bg.store.record_usage(&usage_row).await {
            error!(request_id = %request_id_bg, error = %err, "failed to write usage_ledger");
        }

        let trace_rec = KvTraceRecord {
            schema_version: 1,
            ts_start_us,
            request_id: request_id_bg.clone(),
            agent_id: agent_id_bg.clone(),
            upstream: upstream_name_bg.clone(),
            protocol: protocol.as_str().to_string(),
            endpoint: endpoint_bg,
            model: model.clone(),
            conversation_fp: analysis.conversation_fp,
            turn_index,
            status: status.as_u16(),
            stream: is_sse || analysis.stream,
            aborted,
            usage_reported: parsed.usage.usage_reported,
            trace_complete: !dropped_chunks,
            timings: TraceTimings {
                t_headers_ms,
                t_first_token_ms,
                t_first_visible_ms,
                t_end_ms,
                tpot_ms,
                inter_turn_gap_ms,
            },
            tokens: TraceTokens {
                input_total: parsed.usage.input_total,
                input_uncached: parsed.usage.input_uncached,
                cache_read: parsed.usage.cache_read,
                cache_write: parsed.usage.cache_write,
                cache_write_5m: parsed.usage.cache_write_5m,
                cache_write_1h: parsed.usage.cache_write_1h,
                output_total: parsed.usage.output_total,
                output_thinking: parsed.usage.output_thinking,
            },
            cost_usd,
            cache_meta: TraceCacheMeta {
                hit_ratio,
                explicit_breakpoints: analysis.explicit_breakpoints,
                block_bytes: analysis.block_bytes,
                block_ids,
            },
        };

        if let Err(err) = state_bg.trace_writer.write_record(&trace_rec).await {
            error!(request_id = %request_id_bg, error = %err, "failed to append KV trace JSONL");
        }

        // Update Prometheus metrics
        let m = &state_bg.metrics;
        m.requests_total
            .get_or_create(&RequestLabels {
                agent_id: agent_id_bg.clone(),
                upstream: upstream_name_bg.clone(),
                protocol: protocol.as_str().to_string(),
                model: model.clone(),
                status: status.as_u16().to_string(),
                aborted: aborted.to_string(),
            })
            .inc();

        let record_tok = |kind: &str, count: u64| {
            if count > 0 {
                m.tokens_total
                    .get_or_create(&TokenLabels {
                        agent_id: agent_id_bg.clone(),
                        upstream: upstream_name_bg.clone(),
                        protocol: protocol.as_str().to_string(),
                        model: model.clone(),
                        kind: kind.to_string(),
                    })
                    .inc_by(count);
            }
        };
        record_tok("input_uncached", parsed.usage.input_uncached);
        record_tok("cache_read", parsed.usage.cache_read);
        record_tok("cache_write", parsed.usage.cache_write);
        record_tok("output_total", parsed.usage.output_total);
        if let Some(thinking) = parsed.usage.output_thinking {
            record_tok("output_thinking", thinking);
        }

        if cost_usd > 0.0 {
            m.cost_usd_total
                .get_or_create(&CostLabels {
                    agent_id: agent_id_bg.clone(),
                    upstream: upstream_name_bg.clone(),
                    protocol: protocol.as_str().to_string(),
                    model: model.clone(),
                })
                .inc_by(cost_usd);
        }

        if let Some(hr) = hit_ratio {
            m.cache_hit_ratio
                .get_or_create(&CacheHitLabels {
                    agent_id: agent_id_bg.clone(),
                    upstream: upstream_name_bg.clone(),
                    model: model.clone(),
                })
                .observe(hr);
        }

        let lat_labels = LatencyLabels {
            upstream: upstream_name_bg.clone(),
            protocol: protocol.as_str().to_string(),
            model: model.clone(),
        };
        if let Some(ttft) = t_first_token_ms {
            m.ttft_seconds
                .get_or_create(&lat_labels)
                .observe(ttft / 1000.0);
        }
        if let Some(fv) = t_first_visible_ms {
            m.first_visible_seconds
                .get_or_create(&lat_labels)
                .observe(fv / 1000.0);
        }
        m.request_duration_seconds
            .get_or_create(&lat_labels)
            .observe(t_end_ms / 1000.0);
        if let Some(tpot) = tpot_ms {
            m.tpot_seconds
                .get_or_create(&lat_labels)
                .observe(tpot / 1000.0);
        }
        if dropped_chunks {
            m.trace_incomplete_total
                .get_or_create(&UpstreamOnlyLabels {
                    upstream: upstream_name_bg.clone(),
                })
                .inc();
        }

        info!(
            request_id = %request_id_bg,
            agent_id = %agent_id_bg,
            upstream = %upstream_name_bg,
            model = %model,
            status = status.as_u16(),
            input_total = parsed.usage.input_total,
            cache_read = parsed.usage.cache_read,
            output_total = parsed.usage.output_total,
            t_first_token_ms = ?t_first_token_ms,
            t_end_ms = t_end_ms,
            cost_usd = cost_usd,
            "completed proxied inference request"
        );

        state_bg.end_trace_task();
    });

    match resp_builder.body(Body::from_stream(tap_stream)) {
        Ok(resp) => resp,
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to build streaming proxy response",
        ),
    }
}

fn build_upstream_headers(
    incoming: &HeaderMap,
    protocol: Protocol,
    vault_secret: &str,
) -> HeaderMap {
    let mut dynamic_hop_by_hop: HashSet<String> = HashSet::new();
    for val in incoming.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                let name = part.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    dynamic_hop_by_hop.insert(name);
                }
            }
        }
    }

    let mut out = HeaderMap::new();
    for (name, val) in incoming.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if is_request_stripped_header(&lower) || dynamic_hop_by_hop.contains(&lower) {
            continue;
        }
        out.append(name.clone(), val.clone());
    }

    // Request uncompressed upstream frames so SSE usage tapping always inspects plaintext UTF-8.
    out.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );

    match protocol {
        Protocol::Anthropic => {
            if let Ok(v) = HeaderValue::from_str(vault_secret) {
                out.insert(HeaderName::from_static("x-api-key"), v);
            }
        }
        Protocol::Gemini => {
            if let Ok(v) = HeaderValue::from_str(vault_secret) {
                out.insert(HeaderName::from_static("x-goog-api-key"), v);
            }
        }
        Protocol::OpenAi => {
            if let Ok(v) = HeaderValue::from_str(&format!("Bearer {}", vault_secret)) {
                out.insert(http::header::AUTHORIZATION, v);
            }
        }
    }

    out
}

fn is_request_stripped_header(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "accept-encoding"
            | "authorization"
            | "x-api-key"
            | "x-goog-api-key"
            | "api-key"
    )
}

fn is_response_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str().to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-encoding"
            | "content-length"
    )
}

fn record_auth_rejection(metrics: &RouterMetrics, upstream: &str, err: &AuthError) {
    let reason = match err {
        AuthError::MissingCredentials => "missing_credentials",
        AuthError::InvalidToken => "invalid_token",
        AuthError::Revoked => "revoked",
        AuthError::Expired => "expired",
        AuthError::UpstreamNotAllowed(_) => "upstream_not_allowed",
        AuthError::DailyBudgetExceeded { .. } => "daily_budget_exceeded",
        AuthError::TotalBudgetExceeded { .. } => "total_budget_exceeded",
        AuthError::ConcurrencyLimitExceeded { .. } => "concurrency_limit_exceeded",
        AuthError::Internal(_) => "internal_error",
    };
    metrics
        .auth_rejections_total
        .get_or_create(&AuthRejectionLabels {
            upstream: upstream.to_string(),
            reason: reason.to_string(),
        })
        .inc();
}

fn auth_error_response(err: AuthError) -> Response {
    let status = match &err {
        AuthError::MissingCredentials
        | AuthError::InvalidToken
        | AuthError::Revoked
        | AuthError::Expired => StatusCode::UNAUTHORIZED,
        AuthError::UpstreamNotAllowed(_) => StatusCode::FORBIDDEN,
        AuthError::DailyBudgetExceeded { .. }
        | AuthError::TotalBudgetExceeded { .. }
        | AuthError::ConcurrencyLimitExceeded { .. } => StatusCode::TOO_MANY_REQUESTS,
        AuthError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_error(status, &err.to_string())
}

fn json_error(status: StatusCode, message: &str) -> Response {
    let body = serde_json::json!({
        "error": {
            "type": "proxy_error",
            "message": message,
        }
    })
    .to_string();

    (
        status,
        [(http::header::CONTENT_TYPE, "application/json")],
        body,
    )
        .into_response()
}

fn dur_ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}
