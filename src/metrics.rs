use crate::vault::VaultMetricsSink;
use anyhow::Result;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use prometheus_client::encoding::text::encode;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;
use std::future::Future;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{info, warn};

const OPENMETRICS_CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

pub trait MetricsRenderer: Send + Sync {
    fn render_openmetrics(&self) -> String;
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RequestLabels {
    pub agent_id: String,
    pub upstream: String,
    pub protocol: String,
    pub model: String,
    pub status: String,
    pub aborted: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct AuthRejectionLabels {
    pub upstream: String,
    pub reason: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct UpstreamErrorLabels {
    pub upstream: String,
    pub reason: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct InFlightLabels {
    pub agent_id: String,
    pub upstream: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TokenLabels {
    pub agent_id: String,
    pub upstream: String,
    pub protocol: String,
    pub model: String,
    pub kind: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct CacheHitLabels {
    pub agent_id: String,
    pub upstream: String,
    pub model: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct LatencyLabels {
    pub upstream: String,
    pub protocol: String,
    pub model: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct VaultRefreshLabels {
    pub target: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct UpstreamOnlyLabels {
    pub upstream: String,
}

/// Prometheus metrics for `rust-router` (LLM pass-through & KV-cache observability).
pub struct RouterMetrics {
    registry: Registry,
    pub requests_total: Family<RequestLabels, Counter>,
    pub auth_rejections_total: Family<AuthRejectionLabels, Counter>,
    pub upstream_errors_total: Family<UpstreamErrorLabels, Counter>,
    pub in_flight_requests: Family<InFlightLabels, Gauge>,
    pub tokens_total: Family<TokenLabels, Counter>,
    pub cache_hit_ratio: Family<CacheHitLabels, Histogram>,
    pub ttft_seconds: Family<LatencyLabels, Histogram>,
    pub first_visible_seconds: Family<LatencyLabels, Histogram>,
    pub request_duration_seconds: Family<LatencyLabels, Histogram>,
    pub tpot_seconds: Family<LatencyLabels, Histogram>,
    pub vault_refresh_total: Family<VaultRefreshLabels, Counter>,
    pub trace_incomplete_total: Family<UpstreamOnlyLabels, Counter>,
}

/// RAII guard that increments `in_flight_requests` on creation and decrements it on drop
/// (including mid-stream client aborts).
pub struct MetricsInFlightGuard {
    metrics: Arc<RouterMetrics>,
    labels: InFlightLabels,
}

impl Drop for MetricsInFlightGuard {
    fn drop(&mut self) {
        self.metrics
            .in_flight_requests
            .get_or_create(&self.labels)
            .dec();
    }
}

impl RouterMetrics {
    pub fn new() -> Arc<Self> {
        let mut registry = Registry::with_prefix("rust_router");

        let requests_total = Family::<RequestLabels, Counter>::default();
        registry.register(
            "requests",
            "Completed proxied inference requests by agent, upstream, model, status, and abort state",
            requests_total.clone(),
        );

        let auth_rejections_total = Family::<AuthRejectionLabels, Counter>::default();
        registry.register(
            "auth_rejections",
            "Requests rejected before forwarding due to invalid, expired, revoked, or out-of-scope token",
            auth_rejections_total.clone(),
        );

        let upstream_errors_total = Family::<UpstreamErrorLabels, Counter>::default();
        registry.register(
            "upstream_errors",
            "Errors contacting HashiCorp Vault or upstream inference endpoints",
            upstream_errors_total.clone(),
        );

        let in_flight_requests = Family::<InFlightLabels, Gauge>::default();
        registry.register(
            "in_flight_requests",
            "Currently active streaming inference requests",
            in_flight_requests.clone(),
        );

        let tokens_total = Family::<TokenLabels, Counter>::default();
        registry.register(
            "tokens",
            "Normalized token counts (input_uncached, cache_read, cache_write, output_total, output_thinking)",
            tokens_total.clone(),
        );

        let cache_hit_ratio = Family::<CacheHitLabels, Histogram>::new_with_constructor(|| {
            Histogram::new([0.0, 0.1, 0.25, 0.5, 0.7, 0.8, 0.9, 0.95, 0.99, 1.0])
        });
        registry.register(
            "cache_hit_ratio",
            "Per-request KV cache hit ratio (cache_read / input_total)",
            cache_hit_ratio.clone(),
        );

        let ttft_seconds = Family::<LatencyLabels, Histogram>::new_with_constructor(|| {
            Histogram::new([0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 15.0, 30.0, 60.0])
        });
        registry.register(
            "ttft_seconds",
            "Time to first token (prefill latency, including thinking tokens) in seconds",
            ttft_seconds.clone(),
        );

        let first_visible_seconds = Family::<LatencyLabels, Histogram>::new_with_constructor(|| {
            Histogram::new([0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 15.0, 30.0, 60.0])
        });
        registry.register(
            "first_visible_seconds",
            "Time to first non-thinking text or tool-call token in seconds",
            first_visible_seconds.clone(),
        );

        let request_duration_seconds =
            Family::<LatencyLabels, Histogram>::new_with_constructor(|| {
                Histogram::new([0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 300.0])
            });
        registry.register(
            "request_duration_seconds",
            "End-to-end streaming inference request duration in seconds",
            request_duration_seconds.clone(),
        );

        let tpot_seconds = Family::<LatencyLabels, Histogram>::new_with_constructor(|| {
            Histogram::new([0.002, 0.005, 0.01, 0.02, 0.04, 0.08, 0.15, 0.3, 0.6])
        });
        registry.register(
            "tpot_seconds",
            "Average time per output token during decode in seconds",
            tpot_seconds.clone(),
        );

        let vault_refresh_total = Family::<VaultRefreshLabels, Counter>::default();
        registry.register(
            "vault_refresh",
            "HashiCorp Vault secret fetch outcomes (ok, cached_fallback, failed)",
            vault_refresh_total.clone(),
        );

        let trace_incomplete_total = Family::<UpstreamOnlyLabels, Counter>::default();
        registry.register(
            "trace_incomplete",
            "Requests whose SSE tap dropped chunks due to backpressure",
            trace_incomplete_total.clone(),
        );

        Arc::new(Self {
            registry,
            requests_total,
            auth_rejections_total,
            upstream_errors_total,
            in_flight_requests,
            tokens_total,
            cache_hit_ratio,
            ttft_seconds,
            first_visible_seconds,
            request_duration_seconds,
            tpot_seconds,
            vault_refresh_total,
            trace_incomplete_total,
        })
    }

    pub fn track_in_flight(
        self: &Arc<Self>,
        agent_id: &str,
        upstream: &str,
    ) -> MetricsInFlightGuard {
        let labels = InFlightLabels {
            agent_id: agent_id.to_string(),
            upstream: upstream.to_string(),
        };
        self.in_flight_requests.get_or_create(&labels).inc();
        MetricsInFlightGuard {
            metrics: self.clone(),
            labels,
        }
    }
}

impl VaultMetricsSink for RouterMetrics {
    fn record_vault_refresh(&self, target: &str, outcome: &str) {
        self.vault_refresh_total
            .get_or_create(&VaultRefreshLabels {
                target: target.to_string(),
                outcome: outcome.to_string(),
            })
            .inc();
    }
}

impl MetricsRenderer for RouterMetrics {
    fn render_openmetrics(&self) -> String {
        let mut buf = String::new();
        let _ = encode(&mut buf, &self.registry);
        buf
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EgressRequestLabels {
    pub agent_id: String,
    pub host: String,
    pub mode: String,
    pub method: String,
    pub status: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EgressDeniedLabels {
    pub host: String,
    pub reason: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EgressInjectLabels {
    pub agent_id: String,
    pub host: String,
    pub handle: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct EgressBytesLabels {
    pub agent_id: String,
    pub host: String,
    pub direction: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct HostOnlyLabels {
    pub host: String,
}

/// Prometheus metrics for `rust-egress` (dedicated HTTPS CONNECT splice/bump proxy).
pub struct EgressMetrics {
    registry: Registry,
    pub requests_total: Family<EgressRequestLabels, Counter>,
    pub denied_total: Family<EgressDeniedLabels, Counter>,
    pub secret_injections_total: Family<EgressInjectLabels, Counter>,
    pub secrets_scrubbed_total: Family<HostOnlyLabels, Counter>,
    pub bytes_total: Family<EgressBytesLabels, Counter>,
    pub vault_refresh_total: Family<VaultRefreshLabels, Counter>,
}

impl EgressMetrics {
    pub fn new() -> Arc<Self> {
        let mut registry = Registry::with_prefix("rust_egress");

        let requests_total = Family::<EgressRequestLabels, Counter>::default();
        registry.register(
            "requests",
            "Completed egress proxy requests/tunnels by agent, host, mode, method, and status",
            requests_total.clone(),
        );

        let denied_total = Family::<EgressDeniedLabels, Counter>::default();
        registry.register(
            "denied",
            "Egress requests denied by host allowlist, port, auth, or path/method policy",
            denied_total.clone(),
        );

        let secret_injections_total = Family::<EgressInjectLabels, Counter>::default();
        registry.register(
            "secret_injections",
            "Host-bound Vault secret handle substitutions performed on egress requests",
            secret_injections_total.clone(),
        );

        let secrets_scrubbed_total = Family::<HostOnlyLabels, Counter>::default();
        registry.register(
            "secrets_scrubbed",
            "Occurrences of real Vault secrets redacted from upstream egress responses",
            secrets_scrubbed_total.clone(),
        );

        let bytes_total = Family::<EgressBytesLabels, Counter>::default();
        registry.register(
            "bytes",
            "Total egress proxy payload bytes transferred (tx/rx)",
            bytes_total.clone(),
        );

        let vault_refresh_total = Family::<VaultRefreshLabels, Counter>::default();
        registry.register(
            "vault_refresh",
            "HashiCorp Vault egress secret fetch outcomes (ok, cached_fallback, failed)",
            vault_refresh_total.clone(),
        );

        Arc::new(Self {
            registry,
            requests_total,
            denied_total,
            secret_injections_total,
            secrets_scrubbed_total,
            bytes_total,
            vault_refresh_total,
        })
    }
}

impl VaultMetricsSink for EgressMetrics {
    fn record_vault_refresh(&self, target: &str, outcome: &str) {
        self.vault_refresh_total
            .get_or_create(&VaultRefreshLabels {
                target: target.to_string(),
                outcome: outcome.to_string(),
            })
            .inc();
    }
}

impl MetricsRenderer for EgressMetrics {
    fn render_openmetrics(&self) -> String {
        let mut buf = String::new();
        let _ = encode(&mut buf, &self.registry);
        buf
    }
}

pub fn build_metrics_router(metrics: Arc<dyn MetricsRenderer>) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/healthz", get(healthz_handler))
        .with_state(metrics)
}

async fn metrics_handler(State(metrics): State<Arc<dyn MetricsRenderer>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, OPENMETRICS_CONTENT_TYPE)],
        metrics.render_openmetrics(),
    )
}

async fn healthz_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(http::header::CONTENT_TYPE, "application/json")],
        r#"{"status":"ok"}"#,
    )
}

/// Serves Prometheus `/metrics` on a dedicated listener (typically `127.0.0.1:9090` / `9091`),
/// completely isolated from the Agent VLAN proxy ports.
pub async fn serve_metrics<F>(
    listener: TcpListener,
    metrics: Arc<dyn MetricsRenderer>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local_addr = listener.local_addr()?;
    if !local_addr.ip().is_loopback() {
        warn!(
            addr = %local_addr,
            "Prometheus metrics listener is bound to a non-loopback address; ensure firewall rules block Agent VLAN access"
        );
    }
    info!(addr = %local_addr, "Prometheus /metrics server listening");

    let router = build_metrics_router(metrics);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}
