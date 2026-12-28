pub mod audit;
pub mod certs;
pub mod policy;
pub mod scrub;

use crate::config::{EgressConfig, EgressMode};
use crate::egress::audit::{EgressAuditRecord, EgressAuditWriter};
use crate::egress::certs::LeafCertCache;
use crate::egress::policy::{CompiledHostRule, PolicyDecision};
use crate::egress::scrub::{build_scrub_needles, scrub_headers, ScrubStream};
use crate::metrics::{
    EgressBytesLabels, EgressDeniedLabels, EgressInjectLabels, EgressRequestLabels, RouterMetrics,
};
use crate::store::{AuthError, Store};
use crate::vault::{VaultClient, VaultError};
use anyhow::{Context, Result};
use axum::body::Body;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::{Body as HyperBody, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

pub struct EgressRuntime {
    pub cfg: EgressConfig,
    pub vault: Arc<VaultClient>,
    pub store: Arc<Store>,
    pub metrics: Arc<RouterMetrics>,
    pub audit: Arc<EgressAuditWriter>,
    pub cert_cache: Option<Arc<LeafCertCache>>,
    pub rules_by_host: HashMap<String, Arc<CompiledHostRule>>,
    pub http_client: reqwest::Client,
    pending_audits: AtomicUsize,
    audits_drained: Notify,
}

impl EgressRuntime {
    pub async fn new(
        cfg: EgressConfig,
        default_audit_dir: std::path::PathBuf,
        vault: Arc<VaultClient>,
        store: Arc<Store>,
        metrics: Arc<RouterMetrics>,
    ) -> Result<Arc<Self>> {
        let mut rules_by_host = HashMap::with_capacity(cfg.hosts.len());
        let mut has_bump = false;
        for (rule_name, hcfg) in &cfg.hosts {
            if hcfg.mode == EgressMode::Bump {
                has_bump = true;
            }
            let compiled = Arc::new(CompiledHostRule::compile(rule_name.clone(), hcfg)?);
            rules_by_host.insert(compiled.host.clone(), compiled);
        }

        let cert_cache = if has_bump {
            let bundle = vault
                .fetch_egress_ca()
                .await?
                .context("egress bump hosts configured, but Vault egress CA bundle is missing")?;
            Some(LeafCertCache::from_vault_bundle(
                &bundle,
                cfg.leaf_cert_ttl_secs,
            )?)
        } else {
            None
        };

        let mut client_builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(cfg.upstream_connect_timeout_secs))
            .read_timeout(Duration::from_secs(cfg.upstream_idle_timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_keepalive(Duration::from_secs(30));

        if let Some(ca_path) = &cfg.upstream_ca_cert_pem_path {
            let pem = std::fs::read(ca_path).with_context(|| {
                format!(
                    "failed to read egress upstream CA cert {}",
                    ca_path.display()
                )
            })?;
            let cert = reqwest::Certificate::from_pem(&pem).with_context(|| {
                format!("invalid PEM in egress upstream CA cert {}", ca_path.display())
            })?;
            client_builder = client_builder.add_root_certificate(cert);
        }

        for (host, addr) in &cfg.upstream_resolve {
            client_builder = client_builder.resolve(host, *addr);
        }

        let http_client = client_builder
            .build()
            .context("failed to build upstream reqwest client for egress proxy")?;

        let audit_dir = cfg.audit_dir.clone().unwrap_or(default_audit_dir);
        let audit = EgressAuditWriter::open(audit_dir)?;

        Ok(Arc::new(Self {
            cfg,
            vault,
            store,
            metrics,
            audit,
            cert_cache,
            rules_by_host,
            http_client,
            pending_audits: AtomicUsize::new(0),
            audits_drained: Notify::new(),
        }))
    }

    pub async fn reload_ca(&self) -> Result<()> {
        if let Some(cache) = &self.cert_cache {
            if let Some(bundle) = self.vault.fetch_egress_ca().await? {
                cache.reload(&bundle)?;
            }
        }
        Ok(())
    }

    pub async fn drain_audits(&self) {
        while self.pending_audits.load(Ordering::SeqCst) > 0 {
            self.audits_drained.notified().await;
        }
    }

    fn begin_audit(&self) {
        self.pending_audits.fetch_add(1, Ordering::SeqCst);
    }

    fn end_audit(&self) {
        if self.pending_audits.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.audits_drained.notify_waiters();
        }
    }
}

/// Serves the HTTP `CONNECT` intercepting/splicing egress proxy until `shutdown` resolves.
pub async fn serve_egress<F>(
    listener: TcpListener,
    runtime: Arc<EgressRuntime>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local_addr = listener.local_addr()?;
    info!(addr = %local_addr, "rust-router egress proxy listening");
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!("shutdown signal received; stopping egress proxy listener");
                break;
            }
            accepted = listener.accept() => {
                let (tcp_stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "egress TCP accept error");
                        continue;
                    }
                };
                let _ = tcp_stream.set_nodelay(true);
                let rt = runtime.clone();

                tokio::spawn(async move {
                    let io = TokioIo::new(tcp_stream);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let rt = rt.clone();
                        async move { Ok::<_, Infallible>(handle_proxy_request(rt, peer_addr, req).await) }
                    });

                    let conn = http1::Builder::new()
                        .preserve_header_case(true)
                        .title_case_headers(true)
                        .serve_connection(io, service)
                        .with_upgrades();

                    if let Err(err) = conn.await {
                        debug!(peer = %peer_addr, error = %err, "egress proxy connection closed");
                    }
                });
            }
        }
    }

    Ok(())
}

async fn handle_proxy_request(
    rt: Arc<EgressRuntime>,
    peer_addr: SocketAddr,
    req: Request<Incoming>,
) -> Response<Body> {
    if req.method() != Method::CONNECT {
        rt.metrics
            .egress_denied_total
            .get_or_create(&EgressDeniedLabels {
                host: req
                    .uri()
                    .host()
                    .unwrap_or("unknown")
                    .to_ascii_lowercase(),
                reason: "plaintext_http_blocked".to_string(),
            })
            .inc();
        return text_error(
            StatusCode::FORBIDDEN,
            "plaintext HTTP proxying is disabled; use HTTPS CONNECT",
        );
    }

    let Some((host, port)) = parse_connect_authority(req.uri()) else {
        return text_error(StatusCode::BAD_REQUEST, "invalid CONNECT authority");
    };

    let Some(rule) = rt.rules_by_host.get(&host).cloned() else {
        rt.metrics
            .egress_denied_total
            .get_or_create(&EgressDeniedLabels {
                host: host.clone(),
                reason: "host_not_allowlisted".to_string(),
            })
            .inc();
        record_denied_audit(&rt, peer_addr, "anonymous", None, &host, port, "connect", "CONNECT", None, None, StatusCode::FORBIDDEN).await;
        return text_error(
            StatusCode::FORBIDDEN,
            &format!("egress host '{}' is not on allowlist", host),
        );
    };

    if !rule.allows_port(port) {
        rt.metrics
            .egress_denied_total
            .get_or_create(&EgressDeniedLabels {
                host: host.clone(),
                reason: "port_not_allowed".to_string(),
            })
            .inc();
        record_denied_audit(&rt, peer_addr, "anonymous", Some(&rule.rule_name), &host, port, rule.mode.as_str(), "CONNECT", None, None, StatusCode::FORBIDDEN).await;
        return text_error(
            StatusCode::FORBIDDEN,
            &format!("port {} is not allowed for host '{}'", port, host),
        );
    }

    // Authenticate Proxy-Authorization if required (or if provided).
    let agent_id = match extract_proxy_auth_token(req.headers()) {
        Some(raw_token) => match rt.store.authenticate_egress(&raw_token, &rule.rule_name).await {
            Ok(agent) => agent,
            Err(AuthError::UpstreamNotAllowed(_)) => {
                rt.metrics
                    .egress_denied_total
                    .get_or_create(&EgressDeniedLabels {
                        host: host.clone(),
                        reason: "token_scope_denied".to_string(),
                    })
                    .inc();
                record_denied_audit(&rt, peer_addr, "unauthorized", Some(&rule.rule_name), &host, port, rule.mode.as_str(), "CONNECT", None, None, StatusCode::FORBIDDEN).await;
                return text_error(
                    StatusCode::FORBIDDEN,
                    &format!("token is not permitted for egress rule '{}'", rule.rule_name),
                );
            }
            Err(_) => {
                rt.metrics
                    .egress_denied_total
                    .get_or_create(&EgressDeniedLabels {
                        host: host.clone(),
                        reason: "proxy_auth_failed".to_string(),
                    })
                    .inc();
                return proxy_auth_required();
            }
        },
        None => {
            if rt.cfg.require_proxy_auth {
                rt.metrics
                    .egress_denied_total
                    .get_or_create(&EgressDeniedLabels {
                        host: host.clone(),
                        reason: "proxy_auth_missing".to_string(),
                    })
                    .inc();
                return proxy_auth_required();
            }
            format!("ip:{}", peer_addr.ip())
        }
    };

    match rule.mode {
        EgressMode::Splice => {
            let rt_bg = rt.clone();
            let rule_bg = rule.clone();
            let agent_bg = agent_id.clone();
            let host_bg = host.clone();
            rt_bg.begin_audit();
            tokio::spawn(async move {
                let t0 = Instant::now();
                let ts_start_us = Utc::now().timestamp_micros();
                let request_id = format!("egr_{}", Uuid::now_v7().simple());
                let (mut bytes_tx, mut bytes_rx) = (0u64, 0u64);
                let mut status = 200u16;

                match hyper::upgrade::on(req).await {
                    Ok(upgraded) => {
                        let mut client_io = TokioIo::new(upgraded);
                        let upstream_conn = if let Some(addr) = rt_bg.cfg.upstream_resolve.get(&host_bg) {
                            TcpStream::connect(*addr).await
                        } else {
                            TcpStream::connect((host_bg.as_str(), port)).await
                        };
                        match upstream_conn {
                            Ok(mut upstream_io) => {
                                let _ = upstream_io.set_nodelay(true);
                                match tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await {
                                    Ok((tx, rx)) => {
                                        bytes_tx = tx;
                                        bytes_rx = rx;
                                    }
                                    Err(err) => {
                                        debug!(host = %host_bg, error = %err, "splice tunnel ended with IO error");
                                    }
                                }
                            }
                            Err(err) => {
                                status = 502;
                                warn!(host = %host_bg, port = port, error = %err, "failed to connect upstream splice target");
                            }
                        }
                    }
                    Err(err) => {
                        status = 500;
                        warn!(host = %host_bg, error = %err, "CONNECT upgrade failed for splice");
                    }
                }

                let duration_ms = t0.elapsed().as_secs_f64() * 1000.0;
                rt_bg
                    .metrics
                    .egress_requests_total
                    .get_or_create(&EgressRequestLabels {
                        agent_id: agent_bg.clone(),
                        host: host_bg.clone(),
                        mode: "splice".to_string(),
                        method: "CONNECT".to_string(),
                        status: status.to_string(),
                    })
                    .inc();
                if bytes_tx > 0 {
                    rt_bg
                        .metrics
                        .egress_bytes_total
                        .get_or_create(&EgressBytesLabels {
                            agent_id: agent_bg.clone(),
                            host: host_bg.clone(),
                            direction: "tx".to_string(),
                        })
                        .inc_by(bytes_tx);
                }
                if bytes_rx > 0 {
                    rt_bg
                        .metrics
                        .egress_bytes_total
                        .get_or_create(&EgressBytesLabels {
                            agent_id: agent_bg.clone(),
                            host: host_bg.clone(),
                            direction: "rx".to_string(),
                        })
                        .inc_by(bytes_rx);
                }

                let rec = EgressAuditRecord {
                    schema_version: 1,
                    ts_start_us,
                    request_id,
                    agent_id: agent_bg,
                    peer_ip: peer_addr.ip().to_string(),
                    rule_name: Some(rule_bg.rule_name.clone()),
                    host: host_bg,
                    port,
                    mode: "splice".to_string(),
                    method: "CONNECT".to_string(),
                    path: None,
                    sanitized_query: None,
                    decision: "allow".to_string(),
                    status,
                    injected_handles: Vec::new(),
                    scrubbed_count: 0,
                    bytes_tx,
                    bytes_rx,
                    duration_ms,
                };
                if let Err(err) = rt_bg.audit.write_record(&rec).await {
                    error!(error = %err, "failed to write egress splice audit record");
                }
                rt_bg.end_audit();
            });
            Response::builder()
                .status(StatusCode::OK)
                .body(Body::empty())
                .unwrap()
        }
        EgressMode::Bump => {
            let Some(cert_cache) = rt.cert_cache.clone() else {
                return text_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "egress MITM CA is not initialized",
                );
            };
            let rt_bg = rt.clone();
            let rule_bg = rule.clone();
            let agent_bg = agent_id.clone();
            let host_bg = host.clone();

            tokio::spawn(async move {
                let upgraded = match hyper::upgrade::on(req).await {
                    Ok(u) => u,
                    Err(err) => {
                        debug!(host = %host_bg, error = %err, "CONNECT upgrade failed for bump");
                        return;
                    }
                };
                let server_cfg = match cert_cache.server_config_for_host(&host_bg).await {
                    Ok(c) => c,
                    Err(err) => {
                        error!(host = %host_bg, error = %err, "failed to mint leaf cert for bump");
                        return;
                    }
                };
                let tls_stream = match TlsAcceptor::from(server_cfg)
                    .accept(TokioIo::new(upgraded))
                    .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        debug!(host = %host_bg, error = %err, "client TLS handshake inside CONNECT tunnel failed");
                        return;
                    }
                };

                let inner_service = service_fn(move |inner_req: Request<Incoming>| {
                    let rt = rt_bg.clone();
                    let rule = rule_bg.clone();
                    let agent = agent_bg.clone();
                    let host = host_bg.clone();
                    async move {
                        Ok::<_, Infallible>(
                            handle_bumped_request(rt, rule, peer_addr, agent, host, port, inner_req)
                                .await,
                        )
                    }
                });

                let builder = AutoConnBuilder::new(TokioExecutor::new());
                if let Err(err) = builder
                    .serve_connection(TokioIo::new(tls_stream), inner_service)
                    .await
                {
                    debug!(peer = %peer_addr, error = %err, "bumped inner HTTP connection ended");
                }
            });

            Response::builder()
                .status(StatusCode::OK)
                .body(Body::empty())
                .unwrap()
        }
    }
}

async fn handle_bumped_request(
    rt: Arc<EgressRuntime>,
    rule: Arc<CompiledHostRule>,
    peer_addr: SocketAddr,
    agent_id: String,
    host: String,
    port: u16,
    req: Request<Incoming>,
) -> Response<Body> {
    let t0 = Instant::now();
    let ts_start_us = Utc::now().timestamp_micros();
    let request_id = format!("egr_{}", Uuid::now_v7().simple());
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let raw_query = req.uri().query().map(ToString::to_string);

    // 1. Enforce strict Deny > Allow (default-deny) path/method/query policy.
    match rule.check_request(&method, &path, raw_query.as_deref()) {
        PolicyDecision::Allow => {}
        PolicyDecision::DeniedByRule | PolicyDecision::DefaultDeny => {
            rt.metrics
                .egress_denied_total
                .get_or_create(&EgressDeniedLabels {
                    host: host.clone(),
                    reason: "policy_denied".to_string(),
                })
                .inc();
            record_denied_audit(
                &rt,
                peer_addr,
                &agent_id,
                Some(&rule.rule_name),
                &host,
                port,
                "bump",
                method.as_str(),
                Some(&path),
                raw_query.as_deref(),
                StatusCode::FORBIDDEN,
            )
            .await;
            return text_error(
                StatusCode::FORBIDDEN,
                &format!("egress policy denied {} https://{}{}", method, host, path),
            );
        }
    }

    // 2. Strip hop-by-hop & proxy headers, then apply host-bound Vault secret handle substitutions.
    let (parts, incoming_body) = req.into_parts();
    let mut forward_headers = strip_egress_request_headers(&parts.headers);

    let injection = match rule
        .apply_injections(&mut forward_headers, raw_query.as_deref(), &rt.vault)
        .await
    {
        Ok(outcome) => outcome,
        Err(VaultError::Unavailable(msg)) => {
            error!(request_id = %request_id, host = %host, error = %msg, "Vault unavailable for egress secret");
            return text_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream secret provider unavailable",
            );
        }
        Err(VaultError::UnknownUpstream(u)) => {
            error!(request_id = %request_id, host = %host, key = %u, "missing egress Vault secret mapping");
            return text_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "egress secret configuration error",
            );
        }
    };

    let has_secrets = !injection.real_secrets.is_empty();
    if has_secrets {
        // Request plaintext response encoding whenever secrets are injected so response scrubbing works reliably.
        forward_headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        for handle in &injection.injected_handles {
            rt.metrics
                .egress_secret_injections_total
                .get_or_create(&EgressInjectLabels {
                    agent_id: agent_id.clone(),
                    host: host.clone(),
                    handle: handle.clone(),
                })
                .inc();
        }
    }

    // 3. Build upstream HTTPS URL and stream request body without full-body buffering.
    let host_port = if port == 443 {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };
    let target_url = match &injection.upstream_query {
        Some(q) if !q.is_empty() => format!("https://{}{}?{}", host_port, path, q),
        _ => format!("https://{}{}", host_port, path),
    };

    let req_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => return text_error(StatusCode::METHOD_NOT_ALLOWED, "unsupported HTTP method"),
    };

    let mut req_builder = rt.http_client.request(req_method, &target_url);
    for (name, val) in forward_headers.iter() {
        req_builder = req_builder.header(name, val);
    }

    let bytes_tx = Arc::new(AtomicU64::new(0));
    if !incoming_body.is_end_stream() {
        let tx_counter = bytes_tx.clone();
        let data_stream = futures_util::StreamExt::map(
            Body::new(incoming_body).into_data_stream(),
            move |chunk| {
                if let Ok(ref b) = chunk {
                    tx_counter.fetch_add(b.len() as u64, Ordering::Relaxed);
                }
                chunk
            },
        );
        req_builder = req_builder.body(reqwest::Body::wrap_stream(data_stream));
    }

    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            warn!(request_id = %request_id, host = %host, error = %err, "egress upstream request failed");
            return text_error(StatusCode::BAD_GATEWAY, "egress upstream connection failed");
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);

    // 4. Scrub response headers and wrap response body in zero-buffering ScrubStream.
    let needles = if has_secrets {
        build_scrub_needles(&injection.real_secrets)
    } else {
        Vec::new()
    };

    let mut resp_headers = HeaderMap::new();
    for (name, val) in upstream_resp.headers().iter() {
        if !is_egress_response_stripped(name, has_secrets) {
            resp_headers.append(name.clone(), val.clone());
        }
    }
    let header_scrubbed = scrub_headers(&mut resp_headers, &needles);

    let scrubbed_count = Arc::new(AtomicUsize::new(header_scrubbed));
    let bytes_rx = Arc::new(AtomicU64::new(0));
    let scrub_stream = ScrubStream::new(
        upstream_resp.bytes_stream(),
        needles,
        scrubbed_count.clone(),
        bytes_rx.clone(),
    );

    // Finalize audit log and Prometheus metrics once the response stream finishes or drops.
    let rt_fin = rt.clone();
    rt_fin.begin_audit();
    let finalizer = AuditFinalizerStream {
        inner: Box::pin(scrub_stream),
        finalized: false,
        ctx: Some(BumpedAuditCtx {
            rt: rt_fin,
            t0,
            ts_start_us,
            request_id,
            agent_id,
            peer_ip: peer_addr.ip().to_string(),
            rule_name: rule.rule_name.clone(),
            host,
            port,
            method: method.as_str().to_string(),
            path,
            sanitized_query: injection.sanitized_query,
            status: status.as_u16(),
            injected_handles: injection.injected_handles,
            scrubbed_count,
            bytes_tx,
            bytes_rx,
        }),
    };

    let mut resp_builder = Response::builder().status(status);
    for (name, val) in resp_headers.iter() {
        resp_builder = resp_builder.header(name, val);
    }
    resp_builder
        .body(Body::from_stream(finalizer))
        .unwrap_or_else(|_| {
            text_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to build egress response",
            )
        })
}

struct BumpedAuditCtx {
    rt: Arc<EgressRuntime>,
    t0: Instant,
    ts_start_us: i64,
    request_id: String,
    agent_id: String,
    peer_ip: String,
    rule_name: String,
    host: String,
    port: u16,
    method: String,
    path: String,
    sanitized_query: Option<String>,
    status: u16,
    injected_handles: Vec<String>,
    scrubbed_count: Arc<AtomicUsize>,
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
}

impl BumpedAuditCtx {
    fn emit(self) {
        let rt = self.rt;
        let scrubbed = self.scrubbed_count.load(Ordering::Relaxed);
        let tx = self.bytes_tx.load(Ordering::Relaxed);
        let rx = self.bytes_rx.load(Ordering::Relaxed);
        let duration_ms = self.t0.elapsed().as_secs_f64() * 1000.0;

        rt.metrics
            .egress_requests_total
            .get_or_create(&EgressRequestLabels {
                agent_id: self.agent_id.clone(),
                host: self.host.clone(),
                mode: "bump".to_string(),
                method: self.method.clone(),
                status: self.status.to_string(),
            })
            .inc();
        if scrubbed > 0 {
            rt.metrics
                .egress_secrets_scrubbed_total
                .get_or_create(&crate::metrics::HostOnlyLabels {
                    host: self.host.clone(),
                })
                .inc_by(scrubbed as u64);
        }
        if tx > 0 {
            rt.metrics
                .egress_bytes_total
                .get_or_create(&EgressBytesLabels {
                    agent_id: self.agent_id.clone(),
                    host: self.host.clone(),
                    direction: "tx".to_string(),
                })
                .inc_by(tx);
        }
        if rx > 0 {
            rt.metrics
                .egress_bytes_total
                .get_or_create(&EgressBytesLabels {
                    agent_id: self.agent_id.clone(),
                    host: self.host.clone(),
                    direction: "rx".to_string(),
                })
                .inc_by(rx);
        }

        let rec = EgressAuditRecord {
            schema_version: 1,
            ts_start_us: self.ts_start_us,
            request_id: self.request_id,
            agent_id: self.agent_id,
            peer_ip: self.peer_ip,
            rule_name: Some(self.rule_name),
            host: self.host,
            port: self.port,
            mode: "bump".to_string(),
            method: self.method,
            path: Some(self.path),
            sanitized_query: self.sanitized_query,
            decision: "allow".to_string(),
            status: self.status,
            injected_handles: self.injected_handles,
            scrubbed_count: scrubbed,
            bytes_tx: tx,
            bytes_rx: rx,
            duration_ms,
        };

        tokio::spawn(async move {
            if let Err(err) = rt.audit.write_record(&rec).await {
                error!(error = %err, "failed to write bumped egress audit record");
            }
            rt.end_audit();
        });
    }
}

struct AuditFinalizerStream<S> {
    inner: std::pin::Pin<Box<S>>,
    finalized: bool,
    ctx: Option<BumpedAuditCtx>,
}

impl<S, E> futures_util::Stream for AuditFinalizerStream<S>
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, E>>,
{
    type Item = Result<bytes::Bytes, E>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            std::task::Poll::Ready(None) => {
                if !self.finalized {
                    self.finalized = true;
                    if let Some(ctx) = self.ctx.take() {
                        ctx.emit();
                    }
                }
                std::task::Poll::Ready(None)
            }
            other => other,
        }
    }
}

impl<S> Drop for AuditFinalizerStream<S> {
    fn drop(&mut self) {
        if !self.finalized {
            self.finalized = true;
            if let Some(ctx) = self.ctx.take() {
                ctx.emit();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn record_denied_audit(
    rt: &Arc<EgressRuntime>,
    peer_addr: SocketAddr,
    agent_id: &str,
    rule_name: Option<&str>,
    host: &str,
    port: u16,
    mode: &str,
    method: &str,
    path: Option<&str>,
    sanitized_query: Option<&str>,
    status: StatusCode,
) {
    let rec = EgressAuditRecord {
        schema_version: 1,
        ts_start_us: Utc::now().timestamp_micros(),
        request_id: format!("egr_{}", Uuid::now_v7().simple()),
        agent_id: agent_id.to_string(),
        peer_ip: peer_addr.ip().to_string(),
        rule_name: rule_name.map(ToString::to_string),
        host: host.to_string(),
        port,
        mode: mode.to_string(),
        method: method.to_string(),
        path: path.map(ToString::to_string),
        sanitized_query: sanitized_query.map(ToString::to_string),
        decision: "deny".to_string(),
        status: status.as_u16(),
        injected_handles: Vec::new(),
        scrubbed_count: 0,
        bytes_tx: 0,
        bytes_rx: 0,
        duration_ms: 0.0,
    };
    if let Err(err) = rt.audit.write_record(&rec).await {
        error!(error = %err, "failed to write denied egress audit record");
    }
}

fn parse_connect_authority(uri: &http::Uri) -> Option<(String, u16)> {
    let auth = uri.authority()?;
    let host = auth.host().trim_matches(['[', ']']).to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = auth.port_u16().unwrap_or(443);
    Some((host, port))
}

fn extract_proxy_auth_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(http::header::PROXY_AUTHORIZATION)?
        .to_str()
        .ok()?
        .trim();
    if let Some(b64) = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))
    {
        let decoded = STANDARD.decode(b64.trim()).ok()?;
        let s = String::from_utf8(decoded).ok()?;
        // Accepts either `user:<token>` or `<token>:`
        let (user, pass) = s.split_once(':')?;
        let tok = if !pass.is_empty() { pass } else { user };
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    } else if let Some(tok) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    {
        let tok = tok.trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

fn strip_egress_request_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut dynamic_hop: HashSet<String> = HashSet::new();
    for val in incoming.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for part in s.split(',') {
                let n = part.trim().to_ascii_lowercase();
                if !n.is_empty() {
                    dynamic_hop.insert(n);
                }
            }
        }
    }

    let mut out = HeaderMap::new();
    for (name, val) in incoming.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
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
        ) || dynamic_hop.contains(&lower)
        {
            continue;
        }
        out.append(name.clone(), val.clone());
    }
    out
}

fn is_egress_response_stripped(name: &http::HeaderName, strip_encoding_and_len: bool) -> bool {
    let lower = name.as_str().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    ) {
        return true;
    }
    if strip_encoding_and_len && matches!(lower.as_str(), "content-encoding" | "content-length") {
        return true;
    }
    false
}

fn proxy_auth_required() -> Response<Body> {
    Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(
            http::header::PROXY_AUTHENTICATE,
            r#"Basic realm="rust-router""#,
        )
        .header(http::header::CONTENT_TYPE, "text/plain")
        .body(Body::from("proxy authentication required"))
        .unwrap()
}

fn text_error(status: StatusCode, msg: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain")
        .body(Body::from(msg.to_string()))
        .unwrap()
}
