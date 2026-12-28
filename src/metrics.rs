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
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{info, warn};

const OPENMETRICS_CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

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
pub struct CostLabels {
    pub agent_id: String,
    pub upstream: String,
    pub protocol: String,
    pub model: String,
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
    pub upstream: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct UpstreamOnlyLabels {
    pub upstream: String,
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

pub struct RouterMetrics {
    registry: Registry,
    pub requests_total: Family<RequestLabels, Counter>,
    pub auth_rejections_total: Family<AuthRejectionLabels, Counter>,
    pub upstream_errors_total: Family<UpstreamErrorLabels, Counter>,
    pub in_flight_requests: Family<InFlightLabels, Gauge>,
    pub tokens_total: Family<TokenLabels, Counter>,
    pub cost_usd_total: Family<CostLabels, Counter<f64, AtomicU64>>,
    pub cache_hit_ratio: Family<CacheHitLabels, Histogram>,
    pub ttft_seconds: Family<LatencyLabels, Histogram>,
    pub first_visible_seconds: Family<LatencyLabels, Histogram>,
    pub request_duration_seconds: Family<LatencyLabels, Histogram>,
    pub tpot_seconds: Family<LatencyLabels, Histogram>,
    pub vault_refresh_total: Family<VaultRefreshLabels, Counter>,
    pub trace_incomplete_total: Family<UpstreamOnlyLabels, Counter>,
    pub egress_requests_total: Family<EgressRequestLabels, Counter>,
    pub egress_denied_total: Family<EgressDeniedLabels, Counter>,
    pub egress_secret_injections_total: Family<EgressInjectLabels, Counter>,
    pub egress_secrets_scrubbed_total: Family<HostOnlyLabels, Counter>,
    pub egress_bytes_total: Family<EgressBytesLabels, Counter>,
}

/// RAII guard that increments `in_flight_requests` on creation and decrements it on drop
/// (including mid-stream client aborts).
pub struct MetricsInFlightGuard {
    metrics: Arc<RouterMetrics>,
    labels: InFlightLabels,
}

impl Drop for MetricsInFlightGuard {
    fn drop(&mut self) {
        self.metrics.in_flight_requests.get_or_create(&self.labels).dec();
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
            "Requests rejected before forwarding due to auth, scope, budget, or concurrency limits",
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

        let cost_usd_total = Family::<CostLabels, Counter<f64, AtomicU64>>::default();
        registry.register(
            "cost_usd",
            "Estimated inference spend in USD based on configured pricing",
            cost_usd_total.clone(),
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
            "HashiCorp Vault upstream key fetch outcomes (ok, cached_fallback, failed)",
            vault_refresh_total.clone(),
        );

        let trace_incomplete_total = Family::<UpstreamOnlyLabels, Counter>::default();
        registry.register(
            "trace_incomplete",
            "Requests whose SSE tap dropped chunks due to backpressure",
            trace_incomplete_total.clone(),
        );

        let egress_requests_total = Family::<EgressRequestLabels, Counter>::default();
        registry.register(
            "egress_requests",
            "Completed egress proxy requests/tunnels by agent, host, mode, method, and status",
            egress_requests_total.clone(),
        );

        let egress_denied_total = Family::<EgressDeniedLabels, Counter>::default();
        registry.register(
            "egress_denied",
            "Egress requests denied by host allowlist, port, auth, or path/method policy",
            egress_denied_total.clone(),
        );

        let egress_secret_injections_total = Family::<EgressInjectLabels, Counter>::default();
        registry.register(
            "egress_secret_injections",
            "Host-bound Vault secret handle substitutions performed on egress requests",
            egress_secret_injections_total.clone(),
        );

        let egress_secrets_scrubbed_total = Family::<HostOnlyLabels, Counter>::default();
        registry.register(
            "egress_secrets_scrubbed",
            "Occurrences of real Vault secrets redacted from upstream egress responses",
            egress_secrets_scrubbed_total.clone(),
        );

        let egress_bytes_total = Family::<EgressBytesLabels, Counter>::default();
        registry.register(
            "egress_bytes",
            "Total egress proxy payload bytes transferred (tx/rx)",
            egress_bytes_total.clone(),
        );

        Arc::new(Self {
            registry,
            requests_total,
            auth_rejections_total,
            upstream_errors_total,
            in_flight_requests,
            tokens_total,
            cost_usd_total,
            cache_hit_ratio,
            ttft_seconds,
            first_visible_seconds,
            request_duration_seconds,
            tpot_seconds,
            vault_refresh_total,
            trace_incomplete_total,
            egress_requests_total,
            egress_denied_total,
            egress_secret_injections_total,
            egress_secrets_scrubbed_total,
            egress_bytes_total,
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

    pub fn record_vault_refresh(&self, upstream: &str, outcome: &str) {
        self.vault_refresh_total
            .get_or_create(&VaultRefreshLabels {
                upstream: upstream.to_string(),
                outcome: outcome.to_string(),
            })
            .inc();
    }

    pub fn render_openmetrics(&self) -> String {
        let mut buf = String::new();
        let _ = encode(&mut buf, &self.registry);
        buf
    }
}

pub fn build_metrics_router(metrics: Arc<RouterMetrics>) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/healthz", get(healthz_handler))
        .with_state(metrics)
}

async fn metrics_handler(State(metrics): State<Arc<RouterMetrics>>) -> impl IntoResponse {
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

/// Serves Prometheus `/metrics` on a dedicated listener (typically `127.0.0.1:9090`),
/// completely isolated from the Agent VLAN TLS proxy port.
pub async fn serve_metrics<F>(
    listener: TcpListener,
    metrics: Arc<RouterMetrics>,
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
