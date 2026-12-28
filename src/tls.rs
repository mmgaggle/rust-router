use crate::config::TlsConfig;
use anyhow::{anyhow, Context, Result};
use arc_swap::ArcSwap;
use rustls::pki_types::CertificateDer;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::info;

#[derive(Debug)]
pub struct ReloadableCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: ArcSwap<CertifiedKey>,
}

impl ReloadableCertResolver {
    pub fn load(cert_path: PathBuf, key_path: PathBuf) -> Result<Self> {
        let key = load_certified_key(&cert_path, &key_path)?;
        Ok(Self {
            cert_path,
            key_path,
            current: ArcSwap::from_pointee(key),
        })
    }

    pub fn reload(&self) -> Result<()> {
        let key = load_certified_key(&self.cert_path, &self.key_path)?;
        self.current.store(Arc::new(key));
        info!(
            cert = %self.cert_path.display(),
            "reloaded TLS server certificate"
        );
        Ok(())
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.load_full())
    }
}

pub fn build_tls_config(cfg: &TlsConfig) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>)> {
    let resolver = Arc::new(ReloadableCertResolver::load(
        cfg.cert_pem_path.clone(),
        cfg.key_pem_path.clone(),
    )?);

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("failed to configure TLS protocol versions")?;
    let builder = if let Some(client_ca_path) = &cfg.client_ca_pem_path {
        let roots = load_root_store(client_ca_path)?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("failed to build mTLS client certificate verifier")?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };

    let mut server_config = builder.with_cert_resolver(resolver.clone());
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok((Arc::new(server_config), resolver))
}

fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey> {
    let cert_file = File::open(cert_path)
        .with_context(|| format!("failed to open TLS cert file {}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse TLS cert PEM {}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(anyhow!(
            "no certificates found in {}",
            cert_path.display()
        ));
    }

    let key_file = File::open(key_path)
        .with_context(|| format!("failed to open TLS key file {}", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let private_key = rustls_pemfile::private_key(&mut key_reader)
        .with_context(|| format!("failed to parse TLS private key {}", key_path.display()))?
        .ok_or_else(|| anyhow!("no private key found in {}", key_path.display()))?;

    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(private_key)
        .context("failed to load TLS private key with aws-lc-rs provider")?;

    Ok(CertifiedKey::new(certs, signing_key))
}

fn load_root_store(ca_path: &Path) -> Result<RootCertStore> {
    let file = File::open(ca_path)
        .with_context(|| format!("failed to open client CA PEM {}", ca_path.display()))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse client CA PEM {}", ca_path.display()))?;
    if certs.is_empty() {
        return Err(anyhow!(
            "no CA certificates found in {}",
            ca_path.display()
        ));
    }
    let mut store = RootCertStore::empty();
    for cert in certs {
        store
            .add(cert)
            .context("failed to add CA certificate to root store")?;
    }
    Ok(store)
}
