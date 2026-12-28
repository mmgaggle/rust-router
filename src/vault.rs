use crate::config::{
    EgressConfig, RouterVaultConfig, UpstreamConfig, VaultAuthConfig, VaultBaseConfig,
};
use anyhow::{anyhow, Context, Result};
use reqwest::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use tracing::{info, warn};

pub trait VaultMetricsSink: Send + Sync {
    fn record_vault_refresh(&self, target: &str, outcome: &str);
}

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("secret key '{0}' is not configured in vault secret map")]
    UnknownSecret(String),
    #[error("vault unavailable and cached secret expired: {0}")]
    Unavailable(String),
}

#[derive(Clone)]
pub struct EgressCaBundle {
    pub cert_pem: String,
    pub key_pem: SecretString,
}

#[derive(Clone)]
struct CachedSecret {
    value: SecretString,
    fetched_at: Instant,
}

#[derive(Clone)]
struct VaultSession {
    token: SecretString,
    obtained_at: Instant,
    lease_duration: Option<Duration>,
}

#[derive(Clone)]
struct SecretSpec {
    path: String,
    field: String,
}

/// Strictly HashiCorp Vault KV v2 client.
/// Never reads upstream API keys, egress secrets, or MITM CA keys from env vars or plaintext files.
pub struct VaultClient {
    cfg: VaultBaseConfig,
    http: reqwest::Client,
    specs: HashMap<String, SecretSpec>,
    trace_salt_spec: Option<SecretSpec>,
    egress_ca_spec: Option<(String, String, String)>,
    session: Mutex<Option<VaultSession>>,
    cache: RwLock<HashMap<String, CachedSecret>>,
    metrics: Option<Arc<dyn VaultMetricsSink>>,
}

#[derive(Deserialize)]
struct AppRoleLoginResp {
    auth: AppRoleAuth,
}

#[derive(Deserialize)]
struct AppRoleAuth {
    client_token: String,
    #[serde(default)]
    lease_duration: u64,
}

#[derive(Deserialize)]
struct KvV2Resp {
    data: KvV2Data,
}

#[derive(Deserialize)]
struct KvV2Data {
    data: HashMap<String, serde_json::Value>,
}

impl VaultClient {
    /// Builds a Vault client scoped strictly to `rust-router` (LLM upstreams + blake3 trace salt).
    pub fn for_router(
        cfg: &RouterVaultConfig,
        upstreams: &HashMap<String, UpstreamConfig>,
        metrics: Option<Arc<dyn VaultMetricsSink>>,
    ) -> Result<Arc<Self>> {
        let http = build_vault_http(&cfg.base)?;
        let specs = upstreams
            .iter()
            .map(|(name, u)| {
                (
                    name.clone(),
                    SecretSpec {
                        path: u.vault_secret_path.trim_start_matches('/').to_string(),
                        field: u.vault_secret_field.clone(),
                    },
                )
            })
            .collect();

        Ok(Arc::new(Self {
            cfg: cfg.base.clone(),
            http,
            specs,
            trace_salt_spec: Some(SecretSpec {
                path: cfg.trace_salt_path.trim_start_matches('/').to_string(),
                field: cfg.trace_salt_field.clone(),
            }),
            egress_ca_spec: None,
            session: Mutex::new(None),
            cache: RwLock::new(HashMap::new()),
            metrics,
        }))
    }

    /// Builds a Vault client scoped strictly to `rust-egress` (egress handles + MITM CA).
    pub fn for_egress(
        cfg: &VaultBaseConfig,
        egress: &EgressConfig,
        metrics: Option<Arc<dyn VaultMetricsSink>>,
    ) -> Result<Arc<Self>> {
        let http = build_vault_http(cfg)?;
        let mut specs = HashMap::new();
        for (rule_name, hcfg) in &egress.hosts {
            for inj in &hcfg.inject {
                let key_id = egress_secret_key_id(rule_name, &inj.handle);
                specs.insert(
                    key_id,
                    SecretSpec {
                        path: inj.vault_secret_path.trim_start_matches('/').to_string(),
                        field: inj.vault_secret_field.clone(),
                    },
                );
            }
        }

        let egress_ca_spec = egress.vault_ca_path.as_ref().map(|ca_path| {
            (
                ca_path.trim_start_matches('/').to_string(),
                egress.vault_ca_cert_field.clone(),
                egress.vault_ca_key_field.clone(),
            )
        });

        Ok(Arc::new(Self {
            cfg: cfg.clone(),
            http,
            specs,
            trace_salt_spec: None,
            egress_ca_spec,
            session: Mutex::new(None),
            cache: RwLock::new(HashMap::new()),
            metrics,
        }))
    }

    /// Fail-fast startup verification for `rust-router`: authenticates to Vault, pre-fetches
    /// all upstream LLM API keys, and fetches the 32-byte blake3 trace salt.
    pub async fn startup_verify_router(&self) -> Result<[u8; 32]> {
        self.authenticate(true).await?;
        self.preload_all_specs().await?;

        let salt_spec = self
            .trace_salt_spec
            .as_ref()
            .ok_or_else(|| anyhow!("VaultClient not configured with trace_salt_spec"))?;
        let salt_secret = self
            .fetch_kv_v2(&salt_spec.path, &salt_spec.field)
            .await
            .with_context(|| {
                format!(
                    "startup Vault check failed for blake3 trace salt (path '{}', field '{}')",
                    salt_spec.path, salt_spec.field
                )
            })?;

        let salt_bytes = hex::decode(salt_secret.expose_secret().trim())
            .context("Vault trace salt must be 64 hex characters (32 bytes)")?;
        let salt: [u8; 32] = salt_bytes
            .try_into()
            .map_err(|v: Vec<u8>| anyhow!("Vault trace salt must be 32 bytes, got {}", v.len()))?;

        info!("loaded 32-byte blake3 trace salt from HashiCorp Vault");
        Ok(salt)
    }

    /// Fail-fast startup verification for `rust-egress`: authenticates to Vault, pre-fetches
    /// all egress secret handles, and fetches the MITM CA cert & key if configured.
    pub async fn startup_verify_egress(&self) -> Result<Option<EgressCaBundle>> {
        self.authenticate(true).await?;
        self.preload_all_specs().await?;
        self.fetch_egress_ca().await
    }

    async fn preload_all_specs(&self) -> Result<()> {
        for (name, spec) in &self.specs {
            let secret = self
                .fetch_kv_v2(&spec.path, &spec.field)
                .await
                .with_context(|| {
                    format!(
                        "startup Vault check failed for '{}' (path '{}', field '{}')",
                        name, spec.path, spec.field
                    )
                })?;
            self.cache.write().await.insert(
                name.clone(),
                CachedSecret {
                    value: secret,
                    fetched_at: Instant::now(),
                },
            );
            if let Some(m) = &self.metrics {
                m.record_vault_refresh(name, "ok");
            }
            info!(secret = %name, "loaded secret from HashiCorp Vault");
        }
        Ok(())
    }

    pub async fn fetch_egress_ca(&self) -> Result<Option<EgressCaBundle>> {
        let Some((path, cert_field, key_field)) = &self.egress_ca_spec else {
            return Ok(None);
        };
        let cert_secret = self
            .fetch_kv_v2(path, cert_field)
            .await
            .with_context(|| format!("failed to load egress CA cert from Vault path '{}'", path))?;
        let key_secret = self
            .fetch_kv_v2(path, key_field)
            .await
            .with_context(|| format!("failed to load egress CA key from Vault path '{}'", path))?;
        info!(path = %path, "loaded egress MITM CA cert and private key from HashiCorp Vault");
        Ok(Some(EgressCaBundle {
            cert_pem: cert_secret.expose_secret().to_string(),
            key_pem: key_secret,
        }))
    }

    pub async fn get_upstream_key(&self, upstream_name: &str) -> Result<SecretString, VaultError> {
        self.get_cached_secret(upstream_name).await
    }

    pub async fn get_egress_secret(
        &self,
        rule_name: &str,
        handle: &str,
    ) -> Result<SecretString, VaultError> {
        let key_id = egress_secret_key_id(rule_name, handle);
        self.get_cached_secret(&key_id).await
    }

    async fn get_cached_secret(&self, key_id: &str) -> Result<SecretString, VaultError> {
        let spec = self
            .specs
            .get(key_id)
            .ok_or_else(|| VaultError::UnknownSecret(key_id.to_string()))?;

        let soft_ttl = Duration::from_secs(self.cfg.cache_ttl_secs);
        let hard_ttl = Duration::from_secs(self.cfg.hard_expiry_secs);

        let cached = self.cache.read().await.get(key_id).cloned();
        if let Some(entry) = &cached {
            if entry.fetched_at.elapsed() < soft_ttl {
                return Ok(entry.value.clone());
            }
        }

        match self.fetch_kv_v2(&spec.path, &spec.field).await {
            Ok(fresh) => {
                self.cache.write().await.insert(
                    key_id.to_string(),
                    CachedSecret {
                        value: fresh.clone(),
                        fetched_at: Instant::now(),
                    },
                );
                if let Some(m) = &self.metrics {
                    m.record_vault_refresh(key_id, "ok");
                }
                Ok(fresh)
            }
            Err(err) => {
                if let Some(entry) = cached {
                    if entry.fetched_at.elapsed() <= hard_ttl {
                        if let Some(m) = &self.metrics {
                            m.record_vault_refresh(key_id, "cached_fallback");
                        }
                        warn!(
                            secret = %key_id,
                            error = %err,
                            "Vault refresh failed; serving cached secret within hard expiry"
                        );
                        return Ok(entry.value);
                    }
                }
                if let Some(m) = &self.metrics {
                    m.record_vault_refresh(key_id, "failed");
                }
                Err(VaultError::Unavailable(err.to_string()))
            }
        }
    }

    /// Forces immediate refresh of all configured secrets from Vault (invoked on SIGHUP).
    pub async fn force_refresh_all(&self) -> Result<()> {
        for (name, spec) in &self.specs {
            let secret = self.fetch_kv_v2(&spec.path, &spec.field).await?;
            self.cache.write().await.insert(
                name.clone(),
                CachedSecret {
                    value: secret,
                    fetched_at: Instant::now(),
                },
            );
            if let Some(m) = &self.metrics {
                m.record_vault_refresh(name, "ok");
            }
        }
        info!("refreshed all secrets from HashiCorp Vault");
        Ok(())
    }

    async fn fetch_kv_v2(&self, secret_path: &str, field: &str) -> Result<SecretString> {
        let token = self.authenticate(false).await?;
        let url = format!(
            "{}/v1/{}/data/{}",
            self.cfg.addr,
            self.cfg.kv_mount.trim_matches('/'),
            secret_path.trim_start_matches('/')
        );

        let resp = self
            .http
            .get(&url)
            .header("X-Vault-Token", token.expose_secret())
            .send()
            .await
            .with_context(|| format!("Vault HTTP GET failed for {}", url))?;

        let resp = if resp.status() == StatusCode::FORBIDDEN {
            let fresh_token = self.authenticate(true).await?;
            self.http
                .get(&url)
                .header("X-Vault-Token", fresh_token.expose_secret())
                .send()
                .await
                .with_context(|| format!("Vault retry HTTP GET failed for {}", url))?
        } else {
            resp
        };

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("Vault returned HTTP {}: {}", status, body));
        }

        let kv: KvV2Resp = resp
            .json()
            .await
            .context("failed to parse Vault KV v2 JSON response")?;

        let raw = kv
            .data
            .data
            .get(field)
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                anyhow!(
                    "Vault secret '{}' missing string field '{}'",
                    secret_path,
                    field
                )
            })?;

        if raw.is_empty() {
            return Err(anyhow!(
                "Vault secret '{}' field '{}' is empty",
                secret_path,
                field
            ));
        }

        Ok(SecretString::from(raw.to_string()))
    }

    async fn authenticate(&self, force: bool) -> Result<SecretString> {
        let mut guard = self.session.lock().await;
        if !force {
            if let Some(sess) = guard.as_ref() {
                let valid = match sess.lease_duration {
                    Some(lease) => sess.obtained_at.elapsed() < lease.mul_f64(0.75),
                    None => {
                        sess.obtained_at.elapsed() < Duration::from_secs(self.cfg.cache_ttl_secs)
                    }
                };
                if valid {
                    return Ok(sess.token.clone());
                }
            }
        }

        let new_session = match &self.cfg.auth {
            VaultAuthConfig::AppRole {
                mount,
                role_id_file,
                secret_id_file,
            } => {
                let role_id = read_restricted_secret_file(role_id_file)?;
                let secret_id = read_restricted_secret_file(secret_id_file)?;
                let login_url = format!(
                    "{}/v1/auth/{}/login",
                    self.cfg.addr,
                    mount.trim_matches('/')
                );

                let resp = self
                    .http
                    .post(&login_url)
                    .json(&serde_json::json!({
                        "role_id": role_id.expose_secret(),
                        "secret_id": secret_id.expose_secret(),
                    }))
                    .send()
                    .await
                    .with_context(|| {
                        format!("Vault AppRole login request failed: {}", login_url)
                    })?;

                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(anyhow!("Vault AppRole login HTTP {}: {}", status, body));
                }

                let parsed: AppRoleLoginResp = resp
                    .json()
                    .await
                    .context("failed to parse Vault AppRole login JSON")?;
                let lease = if parsed.auth.lease_duration > 0 {
                    Some(Duration::from_secs(parsed.auth.lease_duration))
                } else {
                    None
                };

                VaultSession {
                    token: SecretString::from(parsed.auth.client_token),
                    obtained_at: Instant::now(),
                    lease_duration: lease,
                }
            }
            VaultAuthConfig::TokenFile { token_file } => {
                let token = read_restricted_secret_file(token_file)?;
                VaultSession {
                    token,
                    obtained_at: Instant::now(),
                    lease_duration: None,
                }
            }
        };

        let tok = new_session.token.clone();
        *guard = Some(new_session);
        Ok(tok)
    }
}

fn build_vault_http(cfg: &VaultBaseConfig) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15));

    if let Some(ca_path) = &cfg.ca_cert_pem_path {
        let pem = std::fs::read(ca_path)
            .with_context(|| format!("failed to read Vault CA cert {}", ca_path.display()))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .with_context(|| format!("invalid Vault CA PEM {}", ca_path.display()))?;
        builder = builder.add_root_certificate(cert);
    }

    builder
        .build()
        .context("failed to build HTTP client for Vault")
}

fn read_restricted_secret_file(path: &Path) -> Result<SecretString> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)
            .with_context(|| format!("failed to stat Vault auth file {}", path.display()))?;
        let mode = meta.permissions().mode();
        if (mode & 0o007) != 0 {
            return Err(anyhow!(
                "refusing to read world-accessible Vault auth file {} (mode {:o}); restrict permissions to 0600 or 0640",
                path.display(),
                mode & 0o777
            ));
        }
    }
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read Vault auth file {}", path.display()))?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Vault auth file {} is empty", path.display()));
    }
    Ok(SecretString::from(trimmed.to_string()))
}

pub fn egress_secret_key_id(rule_name: &str, handle: &str) -> String {
    format!("egress:{}:{}", rule_name, handle)
}
