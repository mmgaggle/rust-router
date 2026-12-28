use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use url::Url;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub vault: VaultConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
    pub upstreams: HashMap<String, UpstreamConfig>,
    #[serde(default)]
    pub pricing: HashMap<String, ModelPricing>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MetricsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub listen_addr: SocketAddr,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    pub tls: TlsConfig,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_upstream_connect_timeout_secs")]
    pub upstream_connect_timeout_secs: u64,
    #[serde(default = "default_upstream_idle_timeout_secs")]
    pub upstream_idle_timeout_secs: u64,
    #[serde(default = "default_tap_channel_capacity")]
    pub tap_channel_capacity: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsConfig {
    pub cert_pem_path: PathBuf,
    pub key_pem_path: PathBuf,
    #[serde(default)]
    pub client_ca_pem_path: Option<PathBuf>,
}

/// Strictly HashiCorp Vault configuration.
/// By design, no environment-variable or plaintext-file API key provider exists.
#[derive(Debug, Clone, Deserialize)]
pub struct VaultConfig {
    pub addr: String,
    #[serde(default)]
    pub ca_cert_pem_path: Option<PathBuf>,
    #[serde(default = "default_kv_mount")]
    pub kv_mount: String,
    pub auth: VaultAuthConfig,
    #[serde(default = "default_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    #[serde(default = "default_hard_expiry_secs")]
    pub hard_expiry_secs: u64,
    pub trace_salt_path: String,
    #[serde(default = "default_trace_salt_field")]
    pub trace_salt_field: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum VaultAuthConfig {
    AppRole {
        #[serde(default = "default_approle_mount")]
        mount: String,
        role_id_file: PathBuf,
        secret_id_file: PathBuf,
    },
    TokenFile {
        token_file: PathBuf,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageConfig {
    pub sqlite_path: PathBuf,
    pub trace_dir: PathBuf,
    #[serde(default = "default_block_bytes")]
    pub block_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Anthropic,
    Gemini,
    OpenAi,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Anthropic => "anthropic",
            Protocol::Gemini => "gemini",
            Protocol::OpenAi => "openai",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamConfig {
    pub protocol: Protocol,
    pub base_url: String,
    pub vault_secret_path: String,
    #[serde(default = "default_vault_secret_field")]
    pub vault_secret_field: String,
    #[serde(default)]
    pub ca_cert_pem_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, Deserialize, Default)]
pub struct ModelPricing {
    pub input_per_mtok: f64,
    #[serde(default)]
    pub cache_read_per_mtok: f64,
    #[serde(default)]
    pub cache_write_5m_per_mtok: f64,
    #[serde(default)]
    pub cache_write_1h_per_mtok: Option<f64>,
    pub output_per_mtok: f64,
}

impl ModelPricing {
    pub fn compute_cost_usd(
        &self,
        input_uncached: u64,
        cache_read: u64,
        cache_write: u64,
        cache_write_5m: Option<u64>,
        cache_write_1h: Option<u64>,
        output_total: u64,
    ) -> f64 {
        let write_1h_rate = self
            .cache_write_1h_per_mtok
            .unwrap_or(self.cache_write_5m_per_mtok);
        let cache_write_cost = match (cache_write_5m, cache_write_1h) {
            (Some(w5), Some(w1)) => {
                (w5 as f64 * self.cache_write_5m_per_mtok + w1 as f64 * write_1h_rate) / 1_000_000.0
            }
            (Some(w5), None) => (w5 as f64 * self.cache_write_5m_per_mtok) / 1_000_000.0,
            (None, Some(w1)) => (w1 as f64 * write_1h_rate) / 1_000_000.0,
            (None, None) => (cache_write as f64 * self.cache_write_5m_per_mtok) / 1_000_000.0,
        };

        (input_uncached as f64 * self.input_per_mtok
            + cache_read as f64 * self.cache_read_per_mtok
            + output_total as f64 * self.output_per_mtok)
            / 1_000_000.0
            + cache_write_cost
    }
}

impl Config {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))?;
        cfg.normalize_and_validate()?;
        Ok(cfg)
    }

    pub fn normalize_and_validate(&mut self) -> Result<()> {
        if self.upstreams.is_empty() {
            bail!("at least one upstream must be configured under [upstreams.<name>]");
        }

        let vault_url = Url::parse(&self.vault.addr)
            .with_context(|| format!("invalid vault.addr URL: {}", self.vault.addr))?;
        if vault_url.scheme() != "http" && vault_url.scheme() != "https" {
            bail!("vault.addr must use http or https scheme");
        }
        self.vault.addr = self.vault.addr.trim_end_matches('/').to_string();

        if self.vault.kv_mount.trim().is_empty() {
            bail!("vault.kv_mount cannot be empty");
        }
        if self.vault.trace_salt_path.trim().is_empty() {
            bail!("vault.trace_salt_path cannot be empty");
        }
        if self.vault.hard_expiry_secs < self.vault.cache_ttl_secs {
            bail!("vault.hard_expiry_secs must be >= vault.cache_ttl_secs");
        }

        if self.storage.block_bytes < 64 {
            bail!("storage.block_bytes must be >= 64");
        }

        if self.server.tap_channel_capacity == 0 {
            bail!("server.tap_channel_capacity must be > 0");
        }

        for (name, upstream) in self.upstreams.iter_mut() {
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                bail!(
                    "invalid upstream name '{}': must match [a-zA-Z0-9_-]+",
                    name
                );
            }
            let parsed = Url::parse(&upstream.base_url).with_context(|| {
                format!(
                    "invalid base_url for upstream '{}': {}",
                    name, upstream.base_url
                )
            })?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                bail!(
                    "upstream '{}' base_url must use http or https scheme",
                    name
                );
            }
            upstream.base_url = upstream.base_url.trim_end_matches('/').to_string();

            if upstream.vault_secret_path.trim().is_empty() {
                bail!("upstream '{}' vault_secret_path cannot be empty", name);
            }
            if upstream.vault_secret_field.trim().is_empty() {
                bail!("upstream '{}' vault_secret_field cannot be empty", name);
            }
        }

        Ok(())
    }

    /// Longest-prefix pricing lookup supporting either `"<protocol>:<prefix>"` or `"<prefix>"`.
    pub fn find_pricing(&self, protocol: Protocol, model: &str) -> Option<&ModelPricing> {
        let qualified = format!("{}:{}", protocol.as_str(), model);

        let mut best: Option<(usize, &ModelPricing)> = None;
        for (key, price) in &self.pricing {
            let matched = if let Some((proto_key, model_prefix)) = key.split_once(':') {
                proto_key == protocol.as_str() && model.starts_with(model_prefix)
            } else {
                model.starts_with(key.as_str())
            };
            if matched || key == &qualified {
                let score = key.len();
                if best.map(|(b, _)| score > b).unwrap_or(true) {
                    best = Some((score, price));
                }
            }
        }
        best.map(|(_, p)| p)
    }
}

fn default_max_body_bytes() -> usize {
    32 * 1024 * 1024
}

fn default_upstream_connect_timeout_secs() -> u64 {
    15
}

fn default_upstream_idle_timeout_secs() -> u64 {
    300
}

fn default_tap_channel_capacity() -> usize {
    256
}

fn default_kv_mount() -> String {
    "secret".to_string()
}

fn default_approle_mount() -> String {
    "approle".to_string()
}

fn default_cache_ttl_secs() -> u64 {
    300
}

fn default_hard_expiry_secs() -> u64 {
    900
}

fn default_vault_secret_field() -> String {
    "api_key".to_string()
}

fn default_trace_salt_field() -> String {
    "salt_hex".to_string()
}

fn default_block_bytes() -> usize {
    512
}

fn default_true() -> bool {
    true
}
