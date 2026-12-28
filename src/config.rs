use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use url::Url;

/// Configuration for the `rust-router` LLM pass-through proxy binary.
#[derive(Debug, Clone, Deserialize)]
pub struct RouterConfig {
    pub server: ServerConfig,
    pub vault: RouterVaultConfig,
    pub storage: RouterStorageConfig,
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
    pub upstreams: HashMap<String, UpstreamConfig>,
}

/// Configuration for the standalone `rust-egress` HTTPS intercepting/splicing proxy binary.
#[derive(Debug, Clone, Deserialize)]
pub struct EgressAppConfig {
    pub egress: EgressConfig,
    pub vault: VaultBaseConfig,
    pub storage: EgressStorageConfig,
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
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

/// Strictly HashiCorp Vault base connection & auth configuration.
/// By design, no environment-variable or plaintext-file API key provider exists.
#[derive(Debug, Clone, Deserialize)]
pub struct VaultBaseConfig {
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
}

/// Vault configuration for `rust-router` (adds the 32-byte blake3 KV-trace salt location).
#[derive(Debug, Clone, Deserialize)]
pub struct RouterVaultConfig {
    #[serde(flatten)]
    pub base: VaultBaseConfig,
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
pub struct RouterStorageConfig {
    pub sqlite_path: PathBuf,
    pub trace_dir: PathBuf,
    #[serde(default = "default_block_bytes")]
    pub block_bytes: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EgressStorageConfig {
    pub sqlite_path: PathBuf,
    pub audit_dir: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MetricsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub listen_addr: SocketAddr,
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

#[derive(Debug, Clone, Deserialize)]
pub struct EgressConfig {
    pub listen_addr: SocketAddr,
    #[serde(default = "default_true")]
    pub require_proxy_auth: bool,
    /// Vault KV v2 path containing the Agent-VLAN MITM CA certificate and private key PEMs.
    /// Required whenever any host rule uses `mode = "bump"`.
    #[serde(default)]
    pub vault_ca_path: Option<String>,
    #[serde(default = "default_ca_cert_field")]
    pub vault_ca_cert_field: String,
    #[serde(default = "default_ca_key_field")]
    pub vault_ca_key_field: String,
    #[serde(default = "default_leaf_cert_ttl_secs")]
    pub leaf_cert_ttl_secs: u64,
    #[serde(default = "default_upstream_connect_timeout_secs")]
    pub upstream_connect_timeout_secs: u64,
    #[serde(default = "default_upstream_idle_timeout_secs")]
    pub upstream_idle_timeout_secs: u64,
    /// Optional custom root CA PEM for upstream HTTPS servers (internal services or tests).
    #[serde(default)]
    pub upstream_ca_cert_pem_path: Option<PathBuf>,
    /// Optional static DNS overrides (`"host" = "ip:port"`), useful for pinning or tests.
    #[serde(default)]
    pub upstream_resolve: HashMap<String, SocketAddr>,
    #[serde(default)]
    pub hosts: HashMap<String, EgressHostConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EgressMode {
    Splice,
    Bump,
}

impl EgressMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            EgressMode::Splice => "splice",
            EgressMode::Bump => "bump",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct EgressHostConfig {
    pub host: String,
    pub mode: EgressMode,
    #[serde(default = "default_allowed_ports")]
    pub allowed_ports: Vec<u16>,
    #[serde(default)]
    pub allow: Vec<EgressPathRule>,
    #[serde(default)]
    pub deny: Vec<EgressPathRule>,
    #[serde(default)]
    pub inject: Vec<EgressInjectRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EgressPathRule {
    pub methods: Vec<String>,
    pub path_regex: String,
    #[serde(default)]
    pub query_regex: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "location", rename_all = "snake_case")]
pub enum EgressInjectLocation {
    Header { header: String },
    BasicAuthPassword,
    BasicAuthUsername,
    QueryParam { param: String },
}

#[derive(Debug, Clone, Deserialize)]
pub struct EgressInjectRule {
    pub handle: String,
    pub vault_secret_path: String,
    #[serde(default = "default_vault_secret_field")]
    pub vault_secret_field: String,
    #[serde(flatten)]
    pub location: EgressInjectLocation,
}

impl VaultBaseConfig {
    pub fn normalize_and_validate(&mut self) -> Result<()> {
        let vault_url = Url::parse(&self.addr)
            .with_context(|| format!("invalid vault.addr URL: {}", self.addr))?;
        if vault_url.scheme() != "http" && vault_url.scheme() != "https" {
            bail!("vault.addr must use http or https scheme");
        }
        self.addr = self.addr.trim_end_matches('/').to_string();
        if self.kv_mount.trim().is_empty() {
            bail!("vault.kv_mount cannot be empty");
        }
        if self.hard_expiry_secs < self.cache_ttl_secs {
            bail!("vault.hard_expiry_secs must be >= vault.cache_ttl_secs");
        }
        Ok(())
    }
}

impl RouterConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read router config file {}", path.display()))?;
        let mut cfg: RouterConfig = toml::from_str(&raw)
            .with_context(|| format!("failed to parse router TOML config {}", path.display()))?;
        cfg.normalize_and_validate()?;
        Ok(cfg)
    }

    pub fn normalize_and_validate(&mut self) -> Result<()> {
        self.vault.base.normalize_and_validate()?;
        if self.vault.trace_salt_path.trim().is_empty() {
            bail!("vault.trace_salt_path cannot be empty");
        }
        if self.upstreams.is_empty() {
            bail!("at least one upstream must be configured under [upstreams.<name>]");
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
}

impl EgressAppConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read egress config file {}", path.display()))?;
        let mut cfg: EgressAppConfig = toml::from_str(&raw)
            .with_context(|| format!("failed to parse egress TOML config {}", path.display()))?;
        cfg.normalize_and_validate()?;
        Ok(cfg)
    }

    pub fn normalize_and_validate(&mut self) -> Result<()> {
        self.vault.normalize_and_validate()?;

        if self.egress.hosts.is_empty() {
            bail!("at least one host rule must be configured under [egress.hosts.<name>]");
        }

        let mut has_bump = false;
        let mut seen_hosts = HashSet::new();
        for (rule_name, hcfg) in self.egress.hosts.iter_mut() {
            if rule_name.is_empty()
                || !rule_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                bail!(
                    "invalid egress host rule name '{}': must match [a-zA-Z0-9_-]+",
                    rule_name
                );
            }
            hcfg.host = hcfg.host.trim().to_ascii_lowercase();
            if hcfg.host.is_empty() {
                bail!("egress.hosts.{}.host cannot be empty", rule_name);
            }
            if !seen_hosts.insert(hcfg.host.clone()) {
                bail!(
                    "duplicate egress host '{}' in egress.hosts.{}",
                    hcfg.host,
                    rule_name
                );
            }
            if hcfg.allowed_ports.is_empty() {
                bail!("egress.hosts.{}.allowed_ports cannot be empty", rule_name);
            }
            match hcfg.mode {
                EgressMode::Splice => {
                    if !hcfg.inject.is_empty() || !hcfg.allow.is_empty() || !hcfg.deny.is_empty() {
                        bail!(
                            "egress.hosts.{} uses mode = 'splice' and cannot define allow, deny, or inject rules",
                            rule_name
                        );
                    }
                }
                EgressMode::Bump => {
                    has_bump = true;
                    if hcfg.allow.is_empty() {
                        bail!(
                            "egress.hosts.{} uses mode = 'bump' and requires at least one allow rule",
                            rule_name
                        );
                    }
                    for r in hcfg.allow.iter().chain(hcfg.deny.iter()) {
                        regex::Regex::new(&r.path_regex).with_context(|| {
                            format!(
                                "invalid path_regex '{}' in egress.hosts.{}",
                                r.path_regex, rule_name
                            )
                        })?;
                        if let Some(qr) = &r.query_regex {
                            regex::Regex::new(qr).with_context(|| {
                                format!(
                                    "invalid query_regex '{}' in egress.hosts.{}",
                                    qr, rule_name
                                )
                            })?;
                        }
                    }
                    for inj in &hcfg.inject {
                        if inj.handle.trim().is_empty() {
                            bail!("empty inject handle in egress.hosts.{}", rule_name);
                        }
                        if inj.vault_secret_path.trim().is_empty()
                            || inj.vault_secret_field.trim().is_empty()
                        {
                            bail!(
                                "empty Vault secret path/field in egress.hosts.{}",
                                rule_name
                            );
                        }
                    }
                }
            }
        }

        if has_bump {
            let ca_path = self
                .egress
                .vault_ca_path
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            if ca_path.is_empty() {
                bail!("egress.vault_ca_path is required when any egress host uses mode = 'bump'");
            }
        }

        Ok(())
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

fn default_ca_cert_field() -> String {
    "cert_pem".to_string()
}

fn default_ca_key_field() -> String {
    "key_pem".to_string()
}

fn default_leaf_cert_ttl_secs() -> u64 {
    86_400
}

fn default_allowed_ports() -> Vec<u16> {
    vec![443]
}
