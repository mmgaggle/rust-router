use anyhow::Result;
use clap::{Parser, Subcommand};
use rust_router::cli::{run_token_command, TokenAction};
use rust_router::config::EgressAppConfig;
use rust_router::egress::{serve_egress, EgressRuntime};
use rust_router::metrics::{serve_metrics, EgressMetrics};
use rust_router::store::Store;
use rust_router::vault::VaultClient;
use rust_router::{install_crypto_provider, shutdown_signal};
use std::path::PathBuf;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "rust-egress",
    version,
    about = "HTTPS CONNECT intercepting/splicing egress proxy with HashiCorp Vault-only CA and host-bound secret injection"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the HTTPS CONNECT egress proxy server
    Serve {
        /// Path to egress TOML configuration file
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Manage disposable agent tokens stored in SQLite
    Token {
        /// Path to egress TOML configuration file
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
            let config = EgressAppConfig::from_file(&cfg_path)?;

            let metrics = EgressMetrics::new();
            let vault = VaultClient::for_egress(
                &config.vault,
                &config.egress,
                Some(metrics.clone()),
            )?;
            let ca_bundle = vault.startup_verify_egress().await?;
            let store = Store::open(&config.storage.sqlite_path).await?;

            let runtime = EgressRuntime::new(
                config.egress.clone(),
                config.storage.audit_dir.clone(),
                ca_bundle,
                vault.clone(),
                store,
                metrics.clone(),
            )
            .await?;

            #[cfg(unix)]
            {
                let vault_reload = vault.clone();
                let rt_reload = runtime.clone();
                tokio::spawn(async move {
                    if let Ok(mut sighup) =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                    {
                        while sighup.recv().await.is_some() {
                            info!("SIGHUP received: reloading Vault egress secrets and MITM CA");
                            if let Err(err) = vault_reload.force_refresh_all().await {
                                error!(error = %err, "Vault egress secret refresh failed");
                            }
                            if let Err(err) = rt_reload.reload_ca().await {
                                error!(error = %err, "Vault egress MITM CA reload failed");
                            }
                        }
                    }
                });
            }

            let (shutdown_tx, mut shutdown_rx_egress) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            });

            let metrics_task = if let Some(mcfg) = config.metrics.as_ref().filter(|m| m.enabled) {
                let metrics_listener = TcpListener::bind(mcfg.listen_addr).await?;
                let mut shutdown_rx_metrics = shutdown_rx_egress.clone();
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

            let listener = TcpListener::bind(config.egress.listen_addr).await?;
            serve_egress(listener, runtime.clone(), async move {
                let _ = shutdown_rx_egress.changed().await;
            })
            .await?;

            if let Some(handle) = metrics_task {
                let _ = handle.await;
            }

            info!("draining in-flight egress audit writes...");
            runtime.drain_audits().await;
            info!("rust-egress stopped cleanly");
        }
        Commands::Token {
            config: cfg_path,
            action,
        } => {
            let config = EgressAppConfig::from_file(&cfg_path)?;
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
