use anyhow::Result;
use clap::Parser;
use rust_router::cli::{Cli, Commands, TokenAction};
use rust_router::config::Config;
use rust_router::egress::{serve_egress, EgressRuntime};
use rust_router::metrics::{serve_metrics, RouterMetrics};
use rust_router::proxy::{build_router, AppState};
use rust_router::store::{format_timestamp_us, parse_duration_secs, CreateTokenParams, Store};
use rust_router::tls::build_tls_config;
use rust_router::trace::TraceWriter;
use rust_router::vault::VaultClient;
use rust_router::{install_crypto_provider, serve_tls};
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    install_crypto_provider();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { config: cfg_path } => {
            init_tracing();
            let config = Config::from_file(&cfg_path)?;

            let (tls_config, cert_resolver) = build_tls_config(&config.server.tls)?;
            let metrics = RouterMetrics::new();
            let vault = VaultClient::new(
                config.vault.clone(),
                &config.upstreams,
                config.egress.as_ref(),
                Some(metrics.clone()),
            )?;
            let trace_salt = vault.startup_verify().await?;
            let store = Store::open(&config.storage.sqlite_path).await?;
            let trace_writer = TraceWriter::open(config.storage.trace_dir.clone())?;

            let egress_runtime = if let Some(ecfg) = config.egress.as_ref().filter(|e| e.enabled) {
                Some(
                    EgressRuntime::new(
                        ecfg.clone(),
                        config.storage.trace_dir.clone(),
                        vault.clone(),
                        store.clone(),
                        metrics.clone(),
                    )
                    .await?,
                )
            } else {
                None
            };

            let state = AppState::new(
                config.clone(),
                vault.clone(),
                store,
                trace_writer,
                metrics.clone(),
                trace_salt,
            )?;
            let router = build_router(state.clone());

            // SIGHUP reloads TLS certificates, refreshes Vault secrets, and reloads the egress MITM CA.
            #[cfg(unix)]
            {
                let resolver = cert_resolver.clone();
                let vault_reload = vault.clone();
                let egress_reload = egress_runtime.clone();
                tokio::spawn(async move {
                    if let Ok(mut sighup) =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                    {
                        while sighup.recv().await.is_some() {
                            info!("SIGHUP received: reloading TLS cert, Vault secrets, and egress CA");
                            if let Err(err) = resolver.reload() {
                                error!(error = %err, "TLS cert reload failed");
                            }
                            if let Err(err) = vault_reload.force_refresh_all().await {
                                error!(error = %err, "Vault key refresh failed");
                            }
                            if let Some(egr) = &egress_reload {
                                if let Err(err) = egr.reload_ca().await {
                                    error!(error = %err, "Egress MITM CA reload failed");
                                }
                            }
                        }
                    }
                });
            }

            let (shutdown_tx, mut shutdown_rx_tls) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            });

            let metrics_task = if let Some(mcfg) = config.metrics.as_ref().filter(|m| m.enabled) {
                let metrics_listener = TcpListener::bind(mcfg.listen_addr).await?;
                let mut shutdown_rx_metrics = shutdown_rx_tls.clone();
                Some(tokio::spawn(async move {
                    if let Err(err) = serve_metrics(metrics_listener, metrics, async move {
                        let _ = shutdown_rx_metrics.changed().await;
                    })
                    .await
                    {
                        error!(error = %err, "Prometheus metrics server exited with error");
                    }
                }))
            } else {
                None
            };

            let egress_task = if let Some(egr_rt) = egress_runtime.clone() {
                let egress_listener = TcpListener::bind(egr_rt.cfg.listen_addr).await?;
                let mut shutdown_rx_egress = shutdown_rx_tls.clone();
                Some(tokio::spawn(async move {
                    if let Err(err) = serve_egress(egress_listener, egr_rt, async move {
                        let _ = shutdown_rx_egress.changed().await;
                    })
                    .await
                    {
                        error!(error = %err, "Egress proxy server exited with error");
                    }
                }))
            } else {
                None
            };

            let listener = TcpListener::bind(config.server.listen_addr).await?;
            serve_tls(listener, tls_config, router, async move {
                let _ = shutdown_rx_tls.changed().await;
            })
            .await?;

            if let Some(handle) = egress_task {
                let _ = handle.await;
            }
            if let Some(handle) = metrics_task {
                let _ = handle.await;
            }

            info!("draining in-flight KV trace and egress audit writes...");
            state.drain_traces().await;
            if let Some(egr) = &egress_runtime {
                egr.drain_audits().await;
            }
            info!("rust-router stopped cleanly");
        }

        Commands::Token {
            config: cfg_path,
            action,
        } => {
            let config = Config::from_file(&cfg_path)?;
            let store = Store::open(&config.storage.sqlite_path).await?;

            match action {
                TokenAction::Create {
                    agent,
                    upstreams,
                    daily_usd,
                    total_usd,
                    max_in_flight,
                    ttl,
                } => {
                    let ttl_secs = match ttl {
                        Some(spec) => Some(parse_duration_secs(&spec)?),
                        None => None,
                    };
                    let (raw_token, rec) = store
                        .create_token(CreateTokenParams {
                            agent_id: agent,
                            allowed_upstreams: upstreams,
                            daily_budget_usd: daily_usd,
                            total_budget_usd: total_usd,
                            max_in_flight,
                            ttl_secs,
                        })
                        .await?;

                    println!("Created disposable token (shown ONCE; save it now):");
                    println!("  token:      {}", raw_token);
                    println!("  prefix:     {}", rec.token_prefix);
                    println!("  agent_id:   {}", rec.agent_id);
                    println!("  upstreams:  {}", rec.allowed_upstreams.join(", "));
                    if let Some(d) = rec.daily_budget_usd {
                        println!("  daily_usd:  ${:.4}", d);
                    }
                    if let Some(t) = rec.total_budget_usd {
                        println!("  total_usd:  ${:.4}", t);
                    }
                    if let Some(e) = rec.expires_at_us {
                        println!("  expires_at: {}", format_timestamp_us(e));
                    }
                }
                TokenAction::List => {
                    let tokens = store.list_tokens().await?;
                    println!(
                        "{:<18} {:<18} {:<24} {:<10} {:<10} STATUS",
                        "PREFIX", "AGENT", "UPSTREAMS", "DAILY$", "TOTAL$"
                    );
                    for t in tokens {
                        let status = if t.revoked_at_us.is_some() {
                            "REVOKED".to_string()
                        } else if let Some(exp) = t.expires_at_us {
                            format!("exp {}", format_timestamp_us(exp))
                        } else {
                            "ACTIVE".to_string()
                        };
                        let daily = t
                            .daily_budget_usd
                            .map(|v| format!("${:.2}", v))
                            .unwrap_or_else(|| "-".to_string());
                        let total = t
                            .total_budget_usd
                            .map(|v| format!("${:.2}", v))
                            .unwrap_or_else(|| "-".to_string());
                        println!(
                            "{:<18} {:<18} {:<24} {:<10} {:<10} {}",
                            t.token_prefix,
                            t.agent_id,
                            t.allowed_upstreams.join(","),
                            daily,
                            total,
                            status
                        );
                    }
                }
                TokenAction::Revoke { target } => {
                    let count = store.revoke_token(&target).await?;
                    if count == 0 {
                        println!("No active token matched '{}'", target);
                    } else {
                        println!("Revoked {} token(s) matching '{}'", count, target);
                    }
                }
            }
        }

        Commands::Stats {
            config: cfg_path,
            since_hours,
        } => {
            let config = Config::from_file(&cfg_path)?;
            let store = Store::open(&config.storage.sqlite_path).await?;
            let rows = store.query_stats(since_hours).await?;

            println!(
                "{:<18} {:<12} {:>6} {:>12} {:>12} {:>8} {:>10} {:>9} {:>10}",
                "AGENT",
                "UPSTREAM",
                "REQS",
                "INPUT_TOT",
                "CACHE_READ",
                "HIT%",
                "OUTPUT",
                "AVG_TTFT",
                "COST_USD"
            );
            for r in rows {
                let hit_pct = if r.input_total > 0 {
                    format!("{:.1}%", (r.cache_read as f64 / r.input_total as f64) * 100.0)
                } else {
                    "-".to_string()
                };
                let ttft = r
                    .avg_ttft_ms
                    .map(|v| format!("{:.0}ms", v))
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{:<18} {:<12} {:>6} {:>12} {:>12} {:>8} {:>10} {:>9} ${:>9.4}",
                    r.agent_id,
                    r.upstream,
                    r.requests,
                    r.input_total,
                    r.cache_read,
                    hit_pct,
                    r.output_total,
                    ttft,
                    r.cost_usd
                );
            }
        }
    }

    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
