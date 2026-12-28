use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "rust-router",
    version,
    about = "Cache-preserving Rust LLM pass-through proxy with HashiCorp Vault secrets and KV-cache tracing"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start the TLS pass-through proxy server
    Serve {
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Manage disposable agent tokens stored in SQLite
    Token {
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: PathBuf,
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Query token consumption, spend, and cache hit statistics from SQLite
    Stats {
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: PathBuf,
        /// Optional rolling lookback window in hours (omit for all-time)
        #[arg(long)]
        since_hours: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// Create a new disposable agent token (raw secret printed once)
    Create {
        /// Logical agent identifier (e.g. claude-host-01, agy-host-02)
        #[arg(long)]
        agent: String,
        /// Comma-separated upstream names from config.toml (or '*')
        #[arg(long, value_delimiter = ',')]
        upstreams: Vec<String>,
        /// Optional UTC daily budget cap in USD
        #[arg(long)]
        daily_usd: Option<f64>,
        /// Optional lifetime budget cap in USD
        #[arg(long)]
        total_usd: Option<f64>,
        /// Optional maximum concurrent in-flight requests
        #[arg(long)]
        max_in_flight: Option<i64>,
        /// Optional token TTL (e.g. 24h, 7d, 30m)
        #[arg(long)]
        ttl: Option<String>,
    },
    /// List all tokens (hashes/prefixes and status, never raw secrets)
    List,
    /// Revoke a token immediately by prefix or full SHA-256 hash
    Revoke {
        /// Token prefix (e.g. rr_claude-ho_a1b) or full SHA-256 hash
        target: String,
    },
}
