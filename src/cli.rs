use crate::store::{format_timestamp_us, parse_duration_secs, CreateTokenParams, Store};
use anyhow::Result;
use clap::Subcommand;
use std::sync::Arc;

#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// Create a new disposable agent token (raw secret printed once)
    Create {
        /// Logical agent identifier (e.g. claude-host-01, agy-host-02)
        #[arg(long)]
        agent: String,
        /// Comma-separated allowed targets (e.g. anthropic,gemini or egress:github_api,egress:ceph_tracker or '*')
        #[arg(long, value_delimiter = ',')]
        upstreams: Vec<String>,
        /// Optional token TTL (e.g. 24h, 7d, 30m)
        #[arg(long)]
        ttl: Option<String>,
    },
    /// List all tokens (prefixes and status, never raw secrets)
    List,
    /// Revoke a token immediately by prefix or full SHA-256 hash
    Revoke {
        /// Token prefix (e.g. rr_claude-ho_a1b) or full SHA-256 hash
        target: String,
    },
}

pub async fn run_token_command(store: Arc<Store>, action: TokenAction) -> Result<()> {
    match action {
        TokenAction::Create {
            agent,
            upstreams,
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
                    ttl_secs,
                })
                .await?;

            println!("Created disposable token (shown ONCE; save it now):");
            println!("  token:      {}", raw_token);
            println!("  prefix:     {}", rec.token_prefix);
            println!("  agent_id:   {}", rec.agent_id);
            println!("  scopes:     {}", rec.allowed_upstreams.join(", "));
            if let Some(e) = rec.expires_at_us {
                println!("  expires_at: {}", format_timestamp_us(e));
            }
        }
        TokenAction::List => {
            let tokens = store.list_tokens().await?;
            println!("{:<18} {:<18} {:<32} STATUS", "PREFIX", "AGENT", "SCOPES");
            for t in tokens {
                let status = if t.revoked_at_us.is_some() {
                    "REVOKED".to_string()
                } else if let Some(exp) = t.expires_at_us {
                    format!("exp {}", format_timestamp_us(exp))
                } else {
                    "ACTIVE".to_string()
                };
                println!(
                    "{:<18} {:<18} {:<32} {}",
                    t.token_prefix,
                    t.agent_id,
                    t.allowed_upstreams.join(","),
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
    Ok(())
}
