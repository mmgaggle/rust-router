use anyhow::{anyhow, Context, Result};
use chrono::{TimeZone, Utc};
use dashmap::DashMap;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use thiserror::Error;

const MIGRATION_001: &str = include_str!("../migrations/001_init.sql");

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing credentials")]
    MissingCredentials,
    #[error("invalid token")]
    InvalidToken,
    #[error("token has been revoked")]
    Revoked,
    #[error("token has expired")]
    Expired,
    #[error("target '{0}' is not allowed for this token")]
    ScopeDenied(String),
    #[error("internal store error: {0}")]
    Internal(String),
}

#[derive(Debug, Clone)]
pub struct TokenRecord {
    pub token_hash: String,
    pub token_prefix: String,
    pub agent_id: String,
    pub allowed_upstreams: Vec<String>,
    pub created_at_us: i64,
    pub expires_at_us: Option<i64>,
    pub revoked_at_us: Option<i64>,
}

pub struct CreateTokenParams {
    pub agent_id: String,
    pub allowed_upstreams: Vec<String>,
    pub ttl_secs: Option<u64>,
}

pub struct AuthContext {
    pub agent_id: String,
}

#[derive(Clone, Copy)]
struct ConvState {
    last_end_ts_us: i64,
    turn_count: u64,
}

pub struct Store {
    pool: SqlitePool,
    block_cache: DashMap<u64, u32>,
    conversations: DashMap<String, ConvState>,
}

impl Store {
    pub async fn open(sqlite_path: &Path) -> Result<Arc<Self>> {
        if let Some(parent) = sqlite_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create SQLite parent dir {}", parent.display())
                })?;
            }
        }

        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", sqlite_path.display()))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(std::time::Duration::from_secs(5));

        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts)
            .await
            .with_context(|| format!("failed to open SQLite database {}", sqlite_path.display()))?;

        for stmt in MIGRATION_001.split(';') {
            let s = stmt.trim();
            if !s.is_empty() {
                sqlx::query(s)
                    .execute(&pool)
                    .await
                    .with_context(|| format!("migration failed on statement: {}", s))?;
            }
        }

        let block_cache = DashMap::new();
        let rows = sqlx::query("SELECT block_id, hash_hex FROM block_intern")
            .fetch_all(&pool)
            .await?;
        for row in rows {
            let id: i64 = row.get("block_id");
            let hex_str: String = row.get("hash_hex");
            if let Ok(h) = u64::from_str_radix(&hex_str, 16) {
                block_cache.insert(h, id as u32);
            }
        }

        Ok(Arc::new(Self {
            pool,
            block_cache,
            conversations: DashMap::new(),
        }))
    }

    pub async fn create_token(&self, params: CreateTokenParams) -> Result<(String, TokenRecord)> {
        let mut random_bytes = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut random_bytes);
        let secret_part = hex::encode(random_bytes);

        let safe_agent: String = params
            .agent_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(12)
            .collect();
        let raw_token = format!("rr_{}_{}", safe_agent, secret_part);
        let token_prefix = raw_token.chars().take(16).collect::<String>();
        let token_hash = hash_token(&raw_token);

        let now_us = Utc::now().timestamp_micros();
        let expires_at_us = params
            .ttl_secs
            .map(|secs| now_us + (secs as i64) * 1_000_000);
        let allowed_json = serde_json::to_string(&params.allowed_upstreams)?;

        sqlx::query(
            r#"
            INSERT INTO tokens (
                token_hash, token_prefix, agent_id, allowed_upstreams,
                created_at_us, expires_at_us, revoked_at_us
            ) VALUES (?, ?, ?, ?, ?, ?, NULL)
            "#,
        )
        .bind(&token_hash)
        .bind(&token_prefix)
        .bind(&params.agent_id)
        .bind(&allowed_json)
        .bind(now_us)
        .bind(expires_at_us)
        .execute(&self.pool)
        .await?;

        let record = TokenRecord {
            token_hash,
            token_prefix,
            agent_id: params.agent_id,
            allowed_upstreams: params.allowed_upstreams,
            created_at_us: now_us,
            expires_at_us,
            revoked_at_us: None,
        };

        Ok((raw_token, record))
    }

    pub async fn list_tokens(&self) -> Result<Vec<TokenRecord>> {
        let rows = sqlx::query(
            r#"
            SELECT token_hash, token_prefix, agent_id, allowed_upstreams,
                   created_at_us, expires_at_us, revoked_at_us
            FROM tokens
            ORDER BY created_at_us DESC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let allowed_str: String = r.get("allowed_upstreams");
            let allowed_upstreams: Vec<String> =
                serde_json::from_str(&allowed_str).unwrap_or_default();
            out.push(TokenRecord {
                token_hash: r.get("token_hash"),
                token_prefix: r.get("token_prefix"),
                agent_id: r.get("agent_id"),
                allowed_upstreams,
                created_at_us: r.get("created_at_us"),
                expires_at_us: r.get("expires_at_us"),
                revoked_at_us: r.get("revoked_at_us"),
            });
        }
        Ok(out)
    }

    pub async fn revoke_token(&self, prefix_or_hash: &str) -> Result<u64> {
        let now_us = Utc::now().timestamp_micros();
        let res = sqlx::query(
            r#"
            UPDATE tokens
            SET revoked_at_us = ?
            WHERE revoked_at_us IS NULL
              AND (token_hash = ? OR token_prefix = ?)
            "#,
        )
        .bind(now_us)
        .bind(prefix_or_hash)
        .bind(prefix_or_hash)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Validates a disposable agent token for an LLM upstream (no rate limiting or spend gating).
    pub async fn authenticate_router(
        &self,
        raw_token: &str,
        upstream: &str,
    ) -> Result<AuthContext, AuthError> {
        let (agent_id, allowed) = self.load_and_validate_token(raw_token).await?;
        if !allowed.iter().any(|u| u == upstream || u == "*") {
            return Err(AuthError::ScopeDenied(upstream.to_string()));
        }
        Ok(AuthContext { agent_id })
    }

    /// Validates a disposable token for an egress rule (`"egress"`, `"egress:<rule>"`, or `"*"`).
    pub async fn authenticate_egress(
        &self,
        raw_token: &str,
        rule_name: &str,
    ) -> Result<String, AuthError> {
        let (agent_id, allowed) = self.load_and_validate_token(raw_token).await?;
        let specific = format!("egress:{}", rule_name);
        if !allowed
            .iter()
            .any(|u| u == "*" || u == "egress" || u == &specific || u == rule_name)
        {
            return Err(AuthError::ScopeDenied(specific));
        }
        Ok(agent_id)
    }

    async fn load_and_validate_token(
        &self,
        raw_token: &str,
    ) -> Result<(String, Vec<String>), AuthError> {
        let token_hash = hash_token(raw_token);
        let row = sqlx::query(
            r#"
            SELECT agent_id, allowed_upstreams, expires_at_us, revoked_at_us
            FROM tokens
            WHERE token_hash = ?
            "#,
        )
        .bind(&token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AuthError::Internal(e.to_string()))?;

        let row = row.ok_or(AuthError::InvalidToken)?;

        let revoked_at: Option<i64> = row.get("revoked_at_us");
        if revoked_at.is_some() {
            return Err(AuthError::Revoked);
        }

        let now_us = Utc::now().timestamp_micros();
        let expires_at: Option<i64> = row.get("expires_at_us");
        if let Some(exp) = expires_at {
            if now_us >= exp {
                return Err(AuthError::Expired);
            }
        }

        let allowed_str: String = row.get("allowed_upstreams");
        let allowed: Vec<String> = serde_json::from_str(&allowed_str)
            .map_err(|e| AuthError::Internal(e.to_string()))?;

        Ok((row.get("agent_id"), allowed))
    }

    /// Interns rolling blake3 u64 prefix hashes into dense sequential u32 block IDs for KV traces.
    pub async fn intern_blocks(&self, hashes: &[u64]) -> Result<Vec<u32>> {
        let mut ids = Vec::with_capacity(hashes.len());
        let mut missing: Vec<(usize, u64)> = Vec::new();

        for (idx, &h) in hashes.iter().enumerate() {
            if let Some(id) = self.block_cache.get(&h) {
                ids.push(*id);
            } else {
                ids.push(0);
                missing.push((idx, h));
            }
        }

        if !missing.is_empty() {
            let mut tx = self.pool.begin().await?;
            for (idx, h) in missing {
                let hex_str = format!("{:016x}", h);
                sqlx::query("INSERT OR IGNORE INTO block_intern (hash_hex) VALUES (?)")
                    .bind(&hex_str)
                    .execute(&mut *tx)
                    .await?;
                let id: i64 =
                    sqlx::query_scalar("SELECT block_id FROM block_intern WHERE hash_hex = ?")
                        .bind(&hex_str)
                        .fetch_one(&mut *tx)
                        .await?;
                let id_u32 = id as u32;
                self.block_cache.insert(h, id_u32);
                ids[idx] = id_u32;
            }
            tx.commit().await?;
        }

        Ok(ids)
    }

    /// Updates conversation turn state and returns `(turn_index, inter_turn_gap_ms)` for KV traces.
    pub fn record_conversation_turn(
        &self,
        conversation_fp: &str,
        ts_start_us: i64,
        ts_end_us: i64,
    ) -> (u64, Option<i64>) {
        let mut entry = self
            .conversations
            .entry(conversation_fp.to_string())
            .or_insert(ConvState {
                last_end_ts_us: ts_end_us,
                turn_count: 0,
            });

        let (turn_index, gap_ms) = if entry.turn_count == 0 {
            (1, None)
        } else {
            let gap = ((ts_start_us - entry.last_end_ts_us).max(0)) / 1_000;
            (entry.turn_count + 1, Some(gap))
        };

        entry.turn_count = turn_index;
        entry.last_end_ts_us = ts_end_us;
        (turn_index, gap_ms)
    }
}

pub fn hash_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn format_timestamp_us(us: i64) -> String {
    Utc.timestamp_micros(us)
        .single()
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| format!("{}us", us))
}

pub fn parse_duration_secs(spec: &str) -> Result<u64> {
    let s = spec.trim();
    if s.is_empty() {
        return Err(anyhow!("empty duration"));
    }
    let (num_part, mult) = if let Some(n) = s.strip_suffix('d') {
        (n, 86_400u64)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1u64)
    } else {
        (s, 1u64)
    };
    let val: u64 = num_part
        .parse()
        .with_context(|| format!("invalid duration '{}'", spec))?;
    Ok(val * mult)
}
