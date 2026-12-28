use crate::config::{
    EgressHostConfig, EgressInjectLocation, EgressInjectRule, EgressMode, EgressPathRule,
};
use crate::vault::{VaultClient, VaultError};
use anyhow::Result;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use regex::Regex;
use secrecy::{ExposeSecret, SecretString};
use std::collections::HashSet;

pub struct CompiledPathRule {
    methods: HashSet<String>,
    any_method: bool,
    path_regex: Regex,
    query_regex: Option<Regex>,
}

impl CompiledPathRule {
    fn compile(cfg: &EgressPathRule) -> Result<Self> {
        let mut methods = HashSet::new();
        let mut any_method = false;
        for m in &cfg.methods {
            let up = m.trim().to_ascii_uppercase();
            if up == "*" {
                any_method = true;
            } else if !up.is_empty() {
                methods.insert(up);
            }
        }
        let path_regex = Regex::new(&cfg.path_regex)?;
        let query_regex = match &cfg.query_regex {
            Some(q) => Some(Regex::new(q)?),
            None => None,
        };
        Ok(Self {
            methods,
            any_method,
            path_regex,
            query_regex,
        })
    }

    fn matches(&self, method: &Method, path: &str, query: Option<&str>) -> bool {
        if !self.any_method && !self.methods.contains(method.as_str()) {
            return false;
        }
        if !self.path_regex.is_match(path) {
            return false;
        }
        if let Some(qre) = &self.query_regex {
            let q = query.unwrap_or("");
            if !qre.is_match(q) {
                return false;
            }
        }
        true
    }
}

pub struct CompiledHostRule {
    pub rule_name: String,
    pub host: String,
    pub mode: EgressMode,
    pub allowed_ports: Vec<u16>,
    deny: Vec<CompiledPathRule>,
    allow: Vec<CompiledPathRule>,
    pub inject: Vec<EgressInjectRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    DeniedByRule,
    DefaultDeny,
}

pub struct InjectionOutcome {
    pub injected_handles: Vec<String>,
    pub real_secrets: Vec<SecretString>,
    pub upstream_query: Option<String>,
    pub sanitized_query: Option<String>,
}

impl CompiledHostRule {
    pub fn compile(rule_name: String, cfg: &EgressHostConfig) -> Result<Self> {
        let deny = cfg
            .deny
            .iter()
            .map(CompiledPathRule::compile)
            .collect::<Result<Vec<_>>>()?;
        let allow = cfg
            .allow
            .iter()
            .map(CompiledPathRule::compile)
            .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            rule_name,
            host: cfg.host.to_ascii_lowercase(),
            mode: cfg.mode,
            allowed_ports: cfg.allowed_ports.clone(),
            deny,
            allow,
            inject: cfg.inject.clone(),
        })
    }

    pub fn allows_port(&self, port: u16) -> bool {
        self.allowed_ports.contains(&port)
    }

    /// Strict Deny > Allow evaluation (default-deny).
    pub fn check_request(
        &self,
        method: &Method,
        path: &str,
        query: Option<&str>,
    ) -> PolicyDecision {
        for rule in &self.deny {
            if rule.matches(method, path, query) {
                return PolicyDecision::DeniedByRule;
            }
        }
        for rule in &self.allow {
            if rule.matches(method, path, query) {
                return PolicyDecision::Allow;
            }
        }
        PolicyDecision::DefaultDeny
    }

    /// Applies host-bound Vault secret handle substitutions in-place on `headers` and returns
    /// upstream vs. audit-sanitized query strings along with real `SecretString`s for response scrubbing.
    pub async fn apply_injections(
        &self,
        headers: &mut HeaderMap,
        query: Option<&str>,
        vault: &VaultClient,
    ) -> Result<InjectionOutcome, VaultError> {
        let mut injected_handles = Vec::new();
        let mut real_secrets = Vec::new();
        let mut upstream_query = query.map(ToString::to_string);
        let mut sanitized_query = query.map(ToString::to_string);

        for inj in &self.inject {
            match &inj.location {
                EgressInjectLocation::Header { header } => {
                    let Ok(hname) = HeaderName::from_bytes(header.to_ascii_lowercase().as_bytes())
                    else {
                        continue;
                    };
                    let matched = headers
                        .get(&hname)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.contains(&inj.handle))
                        .unwrap_or(false);
                    if matched {
                        let secret = vault.get_egress_secret(&self.rule_name, &inj.handle).await?;
                        if let Some(val) = headers.get_mut(&hname) {
                            if let Ok(s) = val.to_str() {
                                let replaced = s.replace(&inj.handle, secret.expose_secret());
                                if let Ok(new_val) = HeaderValue::from_str(&replaced) {
                                    *val = new_val;
                                    injected_handles.push(inj.handle.clone());
                                    real_secrets.push(secret);
                                }
                            }
                        }
                    }
                }
                EgressInjectLocation::BasicAuthPassword | EgressInjectLocation::BasicAuthUsername => {
                    let is_pass = matches!(inj.location, EgressInjectLocation::BasicAuthPassword);
                    let decoded = headers
                        .get(http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(decode_basic_auth);

                    if let Some((user, pass)) = decoded {
                        let matches_handle = if is_pass {
                            pass == inj.handle
                        } else {
                            user == inj.handle
                        };
                        if matches_handle {
                            let secret =
                                vault.get_egress_secret(&self.rule_name, &inj.handle).await?;
                            let rebuilt = if is_pass {
                                format!("{}:{}", user, secret.expose_secret())
                            } else {
                                format!("{}:{}", secret.expose_secret(), pass)
                            };
                            let encoded = format!("Basic {}", STANDARD.encode(rebuilt.as_bytes()));
                            if let Ok(new_val) = HeaderValue::from_str(&encoded) {
                                headers.insert(http::header::AUTHORIZATION, new_val);
                                injected_handles.push(inj.handle.clone());
                                real_secrets.push(secret);
                            }
                        }
                    }
                }
                EgressInjectLocation::QueryParam { param } => {
                    let Some(q) = upstream_query.as_deref() else {
                        continue;
                    };
                    let has_match = q.split('&').any(|pair| {
                        pair.split_once('=')
                            .map(|(k, v)| k == param && v == inj.handle)
                            .unwrap_or(false)
                    });
                    if has_match {
                        let secret = vault.get_egress_secret(&self.rule_name, &inj.handle).await?;
                        let encoded_secret: String =
                            url::form_urlencoded::byte_serialize(secret.expose_secret().as_bytes())
                                .collect();

                        let mut new_up = Vec::new();
                        let mut new_san = Vec::new();
                        for pair in q.split('&') {
                            if let Some((k, v)) = pair.split_once('=') {
                                if k == param && v == inj.handle {
                                    new_up.push(format!("{}={}", k, encoded_secret));
                                    new_san.push(format!("{}=[VAULT:{}]", k, inj.handle));
                                    continue;
                                }
                            }
                            new_up.push(pair.to_string());
                            new_san.push(pair.to_string());
                        }
                        upstream_query = Some(new_up.join("&"));
                        sanitized_query = Some(new_san.join("&"));
                        injected_handles.push(inj.handle.clone());
                        real_secrets.push(secret);
                    }
                }
            }
        }

        Ok(InjectionOutcome {
            injected_handles,
            real_secrets,
            upstream_query,
            sanitized_query,
        })
    }
}

fn decode_basic_auth(header_val: &str) -> Option<(String, String)> {
    let trimmed = header_val.trim();
    let b64 = trimmed
        .strip_prefix("Basic ")
        .or_else(|| trimmed.strip_prefix("basic "))?
        .trim();
    let bytes = STANDARD.decode(b64).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_policy_allows_ceph_clone_but_blocks_ceph_push_and_allows_mmgaggle_push() {
        let cfg = EgressHostConfig {
            host: "github.com".into(),
            mode: EgressMode::Bump,
            allowed_ports: vec![443],
            allow: vec![
                EgressPathRule {
                    methods: vec!["GET".into()],
                    path_regex: r"^/(mmgaggle|ceph)/[^/]+(\.git)?/info/refs$".into(),
                    query_regex: Some(r"^service=git-upload-pack$".into()),
                },
                EgressPathRule {
                    methods: vec!["POST".into()],
                    path_regex: r"^/(mmgaggle|ceph)/[^/]+(\.git)?/git-upload-pack$".into(),
                    query_regex: None,
                },
                EgressPathRule {
                    methods: vec!["GET".into()],
                    path_regex: r"^/mmgaggle/[^/]+(\.git)?/info/refs$".into(),
                    query_regex: Some(r"^service=git-receive-pack$".into()),
                },
                EgressPathRule {
                    methods: vec!["POST".into()],
                    path_regex: r"^/mmgaggle/[^/]+(\.git)?/git-receive-pack$".into(),
                    query_regex: None,
                },
            ],
            deny: vec![],
            inject: vec![],
        };
        let compiled = CompiledHostRule::compile("github_git".into(), &cfg).unwrap();

        assert_eq!(
            compiled.check_request(
                &Method::GET,
                "/ceph/ceph.git/info/refs",
                Some("service=git-upload-pack")
            ),
            PolicyDecision::Allow
        );
        assert_eq!(
            compiled.check_request(
                &Method::GET,
                "/ceph/ceph.git/info/refs",
                Some("service=git-receive-pack")
            ),
            PolicyDecision::DefaultDeny
        );
        assert_eq!(
            compiled.check_request(&Method::POST, "/ceph/ceph.git/git-receive-pack", None),
            PolicyDecision::DefaultDeny
        );
        assert_eq!(
            compiled.check_request(
                &Method::POST,
                "/mmgaggle/rust-router.git/git-receive-pack",
                None
            ),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn deny_beats_allow_for_github_gists_and_repo_delete() {
        let cfg = EgressHostConfig {
            host: "api.github.com".into(),
            mode: EgressMode::Bump,
            allowed_ports: vec![443],
            allow: vec![EgressPathRule {
                methods: vec!["*".into()],
                path_regex: r"^/.*$".into(),
                query_regex: None,
            }],
            deny: vec![
                EgressPathRule {
                    methods: vec!["*".into()],
                    path_regex: r"^/gists(/.*)?$".into(),
                    query_regex: None,
                },
                EgressPathRule {
                    methods: vec!["DELETE".into()],
                    path_regex: r"^/repos/[^/]+/[^/]+/?$".into(),
                    query_regex: None,
                },
            ],
            inject: vec![],
        };
        let compiled = CompiledHostRule::compile("github_api".into(), &cfg).unwrap();

        assert_eq!(
            compiled.check_request(&Method::POST, "/gists", None),
            PolicyDecision::DeniedByRule
        );
        assert_eq!(
            compiled.check_request(&Method::DELETE, "/repos/mmgaggle/rust-router", None),
            PolicyDecision::DeniedByRule
        );
        assert_eq!(
            compiled.check_request(&Method::POST, "/repos/mmgaggle/rust-router/issues", None),
            PolicyDecision::Allow
        );
    }
}
