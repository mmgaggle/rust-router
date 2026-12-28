use crate::vault::EgressCaBundle;
use anyhow::{anyhow, Context, Result};
use arc_swap::ArcSwap;
use chrono::{Datelike, Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use rcgen::{Certificate, CertificateParams, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use secrecy::ExposeSecret;
use std::io::BufReader;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::info;

struct CaState {
    ca_cert: Certificate,
    ca_key: KeyPair,
    /// Optional intermediate chain certs (beyond the signing cert) to append after minted leaf certs.
    extra_chain: Vec<CertificateDer<'static>>,
}

struct CachedLeaf {
    server_config: Arc<ServerConfig>,
    expires_at: Instant,
}

/// In-memory dynamic leaf-certificate minter signed by the Vault-loaded Agent-VLAN CA.
/// Never persists generated leaf private keys to disk and coalesces concurrent requests per host.
pub struct LeafCertCache {
    ca: ArcSwap<CaState>,
    leaf_ttl: Duration,
    cache: DashMap<String, CachedLeaf>,
    gen_locks: DashMap<String, Arc<Mutex<()>>>,
}

impl LeafCertCache {
    pub fn from_vault_bundle(bundle: &EgressCaBundle, leaf_ttl_secs: u64) -> Result<Arc<Self>> {
        let ca_state = parse_ca_state(bundle)?;
        Ok(Arc::new(Self {
            ca: ArcSwap::from_pointee(ca_state),
            leaf_ttl: Duration::from_secs(leaf_ttl_secs.max(300)),
            cache: DashMap::new(),
            gen_locks: DashMap::new(),
        }))
    }

    pub fn reload(&self, bundle: &EgressCaBundle) -> Result<()> {
        let ca_state = parse_ca_state(bundle)?;
        self.ca.store(Arc::new(ca_state));
        self.cache.clear();
        info!("reloaded egress MITM CA from HashiCorp Vault and cleared leaf cert cache");
        Ok(())
    }

    pub async fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let key = host.to_ascii_lowercase();
        if let Some(entry) = self.cache.get(&key) {
            if Instant::now() < entry.expires_at {
                return Ok(entry.server_config.clone());
            }
        }

        let lock = self
            .gen_locks
            .entry(key.clone())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        let _guard = lock.lock().await;

        // Re-check cache after acquiring per-host generation lock.
        if let Some(entry) = self.cache.get(&key) {
            if Instant::now() < entry.expires_at {
                return Ok(entry.server_config.clone());
            }
        }

        let ca = self.ca.load_full();
        let server_config = mint_leaf_server_config(&key, &ca, self.leaf_ttl)?;
        self.cache.insert(
            key,
            CachedLeaf {
                server_config: server_config.clone(),
                expires_at: Instant::now() + self.leaf_ttl,
            },
        );
        Ok(server_config)
    }
}

fn parse_ca_state(bundle: &EgressCaBundle) -> Result<CaState> {
    let ca_key = KeyPair::from_pem(bundle.key_pem.expose_secret())
        .context("failed to parse egress CA private key PEM from Vault")?;
    let ca_params = CertificateParams::from_ca_cert_pem(&bundle.cert_pem)
        .context("failed to parse egress CA certificate PEM from Vault")?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .context("failed to construct rcgen CA signing context")?;

    let mut reader = BufReader::new(bundle.cert_pem.as_bytes());
    let all_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to decode CA PEM chain")?;
    if all_certs.is_empty() {
        return Err(anyhow!("Vault egress CA cert_pem contains no certificates"));
    }
    // If Vault holds a chain [intermediate, ...], include any parent intermediates after leaf.
    let extra_chain = if all_certs.len() > 1 {
        all_certs.into_iter().skip(1).collect()
    } else {
        Vec::new()
    };

    Ok(CaState {
        ca_cert,
        ca_key,
        extra_chain,
    })
}

fn mint_leaf_server_config(
    host: &str,
    ca: &CaState,
    leaf_ttl: Duration,
) -> Result<Arc<ServerConfig>> {
    let leaf_key = KeyPair::generate().context("failed to generate ephemeral leaf keypair")?;

    let mut params = if let Ok(ip) = host.parse::<IpAddr>() {
        let mut p = CertificateParams::default();
        p.subject_alt_names = vec![SanType::IpAddress(ip)];
        p
    } else {
        CertificateParams::new(vec![host.to_string()])
            .with_context(|| format!("invalid DNS SAN for leaf cert '{}'", host))?
    };

    let now = Utc::now();
    let start = now - ChronoDuration::days(1);
    let ttl_days = (leaf_ttl.as_secs().div_ceil(86_400)).max(2) as i64;
    let end = now + ChronoDuration::days(ttl_days);
    params.not_before = rcgen::date_time_ymd(start.year(), start.month() as u8, start.day() as u8);
    params.not_after = rcgen::date_time_ymd(end.year(), end.month() as u8, end.day() as u8);

    let leaf_cert = params
        .signed_by(&leaf_key, &ca.ca_cert, &ca.ca_key)
        .with_context(|| format!("failed to sign leaf cert for '{}'", host))?;

    let mut chain = Vec::with_capacity(1 + ca.extra_chain.len());
    chain.push(leaf_cert.der().clone());
    chain.extend(ca.extra_chain.iter().cloned());

    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to configure leaf TLS versions")?
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .context("failed to build leaf rustls ServerConfig")?;

    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(server_config))
}
