use anyhow::Result;
use clap::{Parser, Subcommand};
use rust_router::cli::{run_token_command, TokenAction};
use rust_router::config::RouterConfig;
use rust_router::metrics::{serve_metrics, RouterMetrics};
use rust_router::proxy::{build_router, AppState};
use rust_router::store::Store;
use rust_router::tls::build_tls_config;
use rust_router::trace::TraceWriter;
use rust_router::vault::VaultClient;
use rust_router::{install_crypto_provider, serve_tls, shutdown_signal};
use std::path::PathBuf;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "rust-router",
    version,
    about = "Cache-preserving Rust LLM pass-through proxy with HashiCorp Vault secrets and KV-cache tracing"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the LLM TLS pass-through proxy server
    Serve {
        /// Path to router TOML configuration file
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Manage disposable agent tokens stored in SQLite
    Token {
        /// Path to router TOML configuration file
        #[arg(short, long)]
        config: PathBuf,
        #[command(subcommand)]
        action: TokenAction,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    install_crypto_provider();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { config: cfg_path } => {
            init_tracing();
            let config = RouterConfig::from_file(&cfg_path)?;

            let (tls_config, cert_resolver) = build_tls_config(&config.server.tls)?;
            let metrics = RouterMetrics::new();
            let vault = VaultClient::for_router(
                &config.vault,
                &config.upstreams,
                Some(metrics.clone()),
            )?;
            let trace_salt = vault.startup_verify_router().await?;
            let store = Store::open(&config.storage.sqlite_path).await?;
            let trace_writer = TraceWriter::open(config.storage.trace_dir.clone())?;

            let state = AppState::new(
                config.clone(),
                vault.clone(),
                store,
                trace_writer,
                metrics.clone(),
                trace_salt,
            )?;
            let router = build_router(state.clone());

            #[cfg(unix)]
            {
                let resolver = cert_resolver.clone();
                let vault_reload = vault.clone();
                tokio::spawn(async move {
                    if let Ok(mut sighup) =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                    {
                        while sighup.recv().await.is_some() {
                            info!("SIGHUP received: reloading TLS cert and Vault upstream keys");
                            if let Err(err) = resolver.reload() {
                                error!(error = %err, "TLS cert reload failed");
                            }
                            if let Err(err) = vault_reload.force_refresh_all().await {
                                error!(error = %err, "Vault key refresh failed");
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

            let listener = TcpListener::bind(config.server.listen_addr).await?;
            serve_tls(listener, tls_config, router, async move {
                let _ = shutdown_rx_tls.changed().await;
            })
            .await?;

            if let Some(handle) = metrics_task {
                let _ = handle.await;
            }

            info!("draining in-flight KV trace writes...");
            state.drain_traces().await;
            info!("rust-router stopped cleanly");
        }
        Commands::Token {
            config: cfg_path,
            action,
        } => {
            let config = RouterConfig::from_file(&cfg_path)?;
            let store = Store::open(&config.storage.sqlite_path).await?;
            run_token_command(store, action).await?;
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
