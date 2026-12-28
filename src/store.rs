use anyhow::{anyhow, Context, Result};
use chrono::{TimeZone, Utc};
use dashmap::DashMap;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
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
    #[error("upstream '{0}' is not allowed for this token")]
    UpstreamNotAllowed(String),
    #[error("daily budget exceeded (${spent:.4} / ${limit:.4})")]
    DailyBudgetExceeded { spent: f64, limit: f64 },
    #[error("total budget exceeded (${spent:.4} / ${limit:.4})")]
    TotalBudgetExceeded { spent: f64, limit: f64 },
    #[error("max concurrent requests exceeded ({limit})")]
    ConcurrencyLimitExceeded { limit: usize },
    #[error("internal store error: {0}")]
    Internal(String),
}

#[derive(Debug, Clone)]
pub struct TokenRecord {
    pub token_hash: String,
    pub token_prefix: String,
    pub agent_id: String,
    pub allowed_upstreams: Vec<String>,
    pub daily_budget_usd: Option<f64>,
    pub total_budget_usd: Option<f64>,
    pub max_in_flight: Option<i64>,
    pub created_at_us: i64,
    pub expires_at_us: Option<i64>,
    pub revoked_at_us: Option<i64>,
}

pub struct CreateTokenParams {
    pub agent_id: String,
    pub allowed_upstreams: Vec<String>,
    pub daily_budget_usd: Option<f64>,
    pub total_budget_usd: Option<f64>,
    pub max_in_flight: Option<i64>,
    pub ttl_secs: Option<u64>,
}

pub struct UsageInsert {
    pub request_id: String,
    pub ts_start_us: i64,
    pub token_hash: String,
    pub agent_id: String,
    pub upstream: String,
    pub protocol: String,
    pub model: String,
    pub status: u16,
    pub aborted: bool,
    pub usage_reported: bool,
    pub input_total: u64,
    pub input_uncached: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub output_total: u64,
    pub output_thinking: Option<u64>,
    pub t_first_token_ms: Option<f64>,
    pub t_end_ms: Option<f64>,
    pub cost_usd: f64,
}

#[derive(Debug, Clone)]
pub struct AgentStatsRow {
    pub agent_id: String,
    pub upstream: String,
    pub requests: i64,
    pub input_total: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub output_total: i64,
    pub cost_usd: f64,
    pub avg_ttft_ms: Option<f64>,
}

pub struct InFlightGuard {
    counter: Option<Arc<AtomicUsize>>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Some(c) = &self.counter {
            c.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

pub struct AuthContext {
    pub token_hash: String,
    pub agent_id: String,
    pub guard: InFlightGuard,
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
    in_flight: DashMap<String, Arc<AtomicUsize>>,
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
            in_flight: DashMap::new(),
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
                daily_budget_usd, total_budget_usd, max_in_flight,
                created_at_us, expires_at_us, revoked_at_us
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
            "#,
        )
        .bind(&token_hash)
        .bind(&token_prefix)
        .bind(&params.agent_id)
        .bind(&allowed_json)
        .bind(params.daily_budget_usd)
        .bind(params.total_budget_usd)
        .bind(params.max_in_flight)
        .bind(now_us)
        .bind(expires_at_us)
        .execute(&self.pool)
        .await?;

        let record = TokenRecord {
            token_hash,
            token_prefix,
            agent_id: params.agent_id,
            allowed_upstreams: params.allowed_upstreams,
            daily_budget_usd: params.daily_budget_usd,
            total_budget_usd: params.total_budget_usd,
            max_in_flight: params.max_in_flight,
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
                   daily_budget_usd, total_budget_usd, max_in_flight,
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
                daily_budget_usd: r.get("daily_budget_usd"),
                total_budget_usd: r.get("total_budget_usd"),
                max_in_flight: r.get("max_in_flight"),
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

    pub async fn authenticate_and_gate(
        &self,
        raw_token: &str,
        upstream: &str,
    ) -> Result<AuthContext, AuthError> {
        let token_hash = hash_token(raw_token);
        let row = sqlx::query(
            r#"
            SELECT agent_id, allowed_upstreams, daily_budget_usd, total_budget_usd,
                   max_in_flight, expires_at_us, revoked_at_us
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
        let allowed_upstreams: Vec<String> = serde_json::from_str(&allowed_str)
            .map_err(|e| AuthError::Internal(e.to_string()))?;
        if !allowed_upstreams.iter().any(|u| u == upstream || u == "*") {
            return Err(AuthError::UpstreamNotAllowed(upstream.to_string()));
        }

        let daily_budget: Option<f64> = row.get("daily_budget_usd");
        if let Some(limit) = daily_budget {
            let day_start_us = utc_day_start_us();
            let spent: f64 = sqlx::query_scalar(
                "SELECT COALESCE(SUM(cost_usd), 0.0) FROM usage_ledger WHERE token_hash = ? AND ts_start_us >= ?",
            )
            .bind(&token_hash)
            .bind(day_start_us)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?;

            if spent >= limit {
                return Err(AuthError::DailyBudgetExceeded { spent, limit });
            }
        }

        let total_budget: Option<f64> = row.get("total_budget_usd");
        if let Some(limit) = total_budget {
            let spent: f64 = sqlx::query_scalar(
                "SELECT COALESCE(SUM(cost_usd), 0.0) FROM usage_ledger WHERE token_hash = ?",
            )
            .bind(&token_hash)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AuthError::Internal(e.to_string()))?;

            if spent >= limit {
                return Err(AuthError::TotalBudgetExceeded { spent, limit });
            }
        }

        let max_in_flight: Option<i64> = row.get("max_in_flight");
        let guard = if let Some(limit) = max_in_flight {
            let limit_usize = limit.max(1) as usize;
            let counter = self
                .in_flight
                .entry(token_hash.clone())
                .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
                .clone();

            loop {
                let current = counter.load(Ordering::SeqCst);
                if current >= limit_usize {
                    return Err(AuthError::ConcurrencyLimitExceeded { limit: limit_usize });
                }
                if counter
                    .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    break;
                }
            }
            InFlightGuard {
                counter: Some(counter),
            }
        } else {
            InFlightGuard { counter: None }
        };

        Ok(AuthContext {
            token_hash,
            agent_id: row.get("agent_id"),
            guard,
        })
    }

    /// Authenticates a disposable token for the egress proxy (verifying not revoked, not expired,
    /// and allowed for `"egress"`, `"egress:<rule_name>"`, or `"*"`).
    pub async fn authenticate_egress(
        &self,
        raw_token: &str,
        rule_name: &str,
    ) -> Result<String, AuthError> {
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
        let specific = format!("egress:{}", rule_name);
        if !allowed
            .iter()
            .any(|u| u == "*" || u == "egress" || u == &specific)
        {
            return Err(AuthError::UpstreamNotAllowed(specific));
        }

        Ok(row.get("agent_id"))
    }

    pub async fn record_usage(&self, u: &UsageInsert) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO usage_ledger (
                request_id, ts_start_us, token_hash, agent_id, upstream, protocol,
                model, status, aborted, usage_reported,
                input_total, input_uncached, cache_read, cache_write,
                output_total, output_thinking, t_first_token_ms, t_end_ms, cost_usd
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&u.request_id)
        .bind(u.ts_start_us)
        .bind(&u.token_hash)
        .bind(&u.agent_id)
        .bind(&u.upstream)
        .bind(&u.protocol)
        .bind(&u.model)
        .bind(u.status as i64)
        .bind(if u.aborted { 1i64 } else { 0i64 })
        .bind(if u.usage_reported { 1i64 } else { 0i64 })
        .bind(u.input_total as i64)
        .bind(u.input_uncached as i64)
        .bind(u.cache_read as i64)
        .bind(u.cache_write as i64)
        .bind(u.output_total as i64)
        .bind(u.output_thinking.map(|v| v as i64))
        .bind(u.t_first_token_ms)
        .bind(u.t_end_ms)
        .bind(u.cost_usd)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Interns rolling blake3 u64 prefix hashes into dense sequential u32 block IDs.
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

    /// Updates conversation turn state and returns `(turn_index, inter_turn_gap_ms)`.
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

    pub async fn query_stats(&self, since_hours: Option<u64>) -> Result<Vec<AgentStatsRow>> {
        let cutoff_us = since_hours
            .map(|h| Utc::now().timestamp_micros() - (h as i64) * 3_600 * 1_000_000)
            .unwrap_or(0);

        let rows = sqlx::query(
            r#"
            SELECT agent_id, upstream,
                   COUNT(*) AS requests,
                   COALESCE(SUM(input_total), 0) AS input_total,
                   COALESCE(SUM(cache_read), 0) AS cache_read,
                   COALESCE(SUM(cache_write), 0) AS cache_write,
                   COALESCE(SUM(output_total), 0) AS output_total,
                   COALESCE(SUM(cost_usd), 0.0) AS cost_usd,
                   AVG(t_first_token_ms) AS avg_ttft_ms
            FROM usage_ledger
            WHERE ts_start_us >= ?
            GROUP BY agent_id, upstream
            ORDER BY cost_usd DESC
            "#,
        )
        .bind(cutoff_us)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| AgentStatsRow {
                agent_id: r.get("agent_id"),
                upstream: r.get("upstream"),
                requests: r.get("requests"),
                input_total: r.get("input_total"),
                cache_read: r.get("cache_read"),
                cache_write: r.get("cache_write"),
                output_total: r.get("output_total"),
                cost_usd: r.get("cost_usd"),
                avg_ttft_ms: r.get("avg_ttft_ms"),
            })
            .collect())
    }
}

pub fn hash_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

fn utc_day_start_us() -> i64 {
    let today = Utc::now().date_naive();
    Utc.from_utc_datetime(&today.and_hms_opt(0, 0, 0).expect("valid midnight"))
        .timestamp_micros()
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
