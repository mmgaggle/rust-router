# rust-router

Cache-preserving Rust LLM pass-through proxy with **HashiCorp Vault-only** secrets, native `rustls` TLS termination, disposable budget-capped agent credentials, and `blake3` rolling-prefix KV-cache trace collection.

Supports **Claude Code** (`/anthropic/*`), **Antigravity CLI / SDK** (`/gemini/*`), and **OpenAI-compatible** (`/openai/*`, vLLM, SGLang, etc.) clients without schema translation or JSON body mutation.

See [docs/design.md](docs/design.md) for the full architecture, UniFi two-subnet firewall ruleset, and KV trace format.

## Build & Test (Podman)

```bash
make test
make clippy
make release
make image   # builds Fedora-based rust-router:latest from Containerfile
```

### Run as a Container

```bash
podman build -t rust-router:latest -f Containerfile .

# Issue a disposable token
podman run --rm \
  -v /etc/rust-router:/etc/rust-router:ro,Z \
  -v /var/lib/rust-router:/var/lib/rust-router:Z \
  rust-router:latest token --config /etc/rust-router/config.toml create \
    --agent claude-host-01 --upstreams anthropic --daily-usd 25.0 --ttl 7d

# Run the proxy (TLS on :8443, Prometheus metrics bound to localhost :9090 only)
podman run -d --name rust-router \
  -p 8443:8443 \
  -p 127.0.0.1:9090:9090 \
  -v /etc/rust-router:/etc/rust-router:ro,Z \
  -v /var/lib/rust-router:/var/lib/rust-router:Z \
  rust-router:latest
```

## Quick Setup (Broker VM)

1. Provision Vault secrets and policy ([deploy/vault-policy.hcl](deploy/vault-policy.hcl)):
   ```bash
   vault kv put secret/rust-router/providers/anthropic api_key="sk-ant-..."
   vault kv put secret/rust-router/providers/gemini api_key="AIza..."
   vault kv put secret/rust-router/providers/openai api_key="sk-..."
   vault kv put secret/rust-router/trace-salt salt_hex="$(openssl rand -hex 32)"
   ```
2. Copy `config.example.toml` to `/etc/rust-router/config.toml` and point `[server.tls]` at your Broker TLS cert/key and `[vault.auth]` at your `0600` AppRole files (or Vault Agent token sink).
3. Issue disposable agent tokens:
   ```bash
   rust-router token --config /etc/rust-router/config.toml create \
     --agent claude-host-01 \
     --upstreams anthropic \
     --daily-usd 25.0 \
     --max-in-flight 4 \
     --ttl 7d
   ```
4. Start the proxy:
   ```bash
   rust-router serve --config /etc/rust-router/config.toml
   ```
5. Check spend & cache hit rates via CLI or Prometheus (`http://127.0.0.1:9090/metrics`):
   ```bash
   rust-router stats --config /etc/rust-router/config.toml --since-hours 24
   ```

## Prometheus Metrics (`[metrics]`)

When enabled in `config.toml`, `rust-router` serves OpenMetrics/Prometheus counters, gauges, and histograms on a separate listener (`127.0.0.1:9090/metrics`), isolated from the Agent VLAN TLS port:

* `rust_router_requests_total{agent_id,upstream,protocol,model,status,aborted}`
* `rust_router_tokens_total{agent_id,upstream,protocol,model,kind}` (`input_uncached`, `cache_read`, `cache_write`, `output_total`, `output_thinking`)
* `rust_router_cost_usd_total{agent_id,upstream,protocol,model}`
* `rust_router_cache_hit_ratio` (histogram)
* `rust_router_ttft_seconds`, `rust_router_first_visible_seconds`, `rust_router_request_duration_seconds`, `rust_router_tpot_seconds` (histograms)
* `rust_router_in_flight_requests{agent_id,upstream}` (gauge)
* `rust_router_auth_rejections_total{upstream,reason}`, `rust_router_upstream_errors_total{upstream,reason}`, `rust_router_vault_refresh_total{upstream,outcome}`, `rust_router_trace_incomplete_total{upstream}`

Example PromQL — rolling 5m KV cache hit ratio per agent:
```promql
sum by (agent_id) (rate(rust_router_tokens_total{kind="cache_read"}[5m]))
  /
sum by (agent_id) (rate(rust_router_tokens_total{kind=~"input_uncached|cache_read|cache_write"}[5m]))
```

## Agent Host Configuration

* **Claude Code** (`~/.claude/settings.json`):
  ```json
  {
    "env": {
      "ANTHROPIC_BASE_URL": "https://llm.broker.internal:8443/anthropic",
      "ANTHROPIC_AUTH_TOKEN": "rr_..."
    }
  }
  ```
* **Antigravity CLI (`agy`)** (`~/.gemini/antigravity-cli/settings.json` + env):
  ```json
  { "modelProvider": "gemini" }
  ```
  ```bash
  export GOOGLE_GEMINI_BASE_URL="https://llm.broker.internal:8443/gemini"
  export GEMINI_API_KEY="rr_..."
  ```
* **OpenAI-compatible clients**:
  ```bash
  export OPENAI_BASE_URL="https://llm.broker.internal:8443/openai/v1"
  export OPENAI_API_KEY="rr_..."
  ```

## Egress Intercepting Proxy (`gh`, `git`, `tracker.ceph.io`)

When `[egress]` is enabled (port `3128`), agents run arbitrary CLIs with opaque handles instead of real tokens—Vault injects the real credentials strictly on matching hosts/paths and scrubs any accidental leaks from upstream responses:

1. Store your Agent-VLAN MITM CA and CLI credentials in HashiCorp Vault:
   ```bash
   vault kv put secret/rust-router/egress-ca cert_pem=@egress-ca.crt key_pem=@egress-ca.key
   vault kv put secret/rust-router/egress/github token="github_pat_..."
   vault kv put secret/rust-router/egress/ceph-tracker api_key="..."
   ```
2. Issue an agent token scoped to LLM + egress rules:
   ```bash
   rust-router token --config /etc/rust-router/config.toml create \
     --agent claude-host-01 \
     --upstreams anthropic,egress:github_api,egress:github_git,egress:github_objects,egress:github_raw,egress:ceph_tracker \
     --daily-usd 25.0 --ttl 7d
   ```
3. On the agent host (with `egress-ca.crt` installed in the OS/runtime CA bundle):
   ```bash
   export HTTPS_PROXY="http://agent:rr_...@llm.broker.internal:3128"
   export GH_TOKEN="vh_github"
   export REDMINE_API_KEY="vh_redmine"

   # Use HTTPS remotes for git + dummy handle via credential helper (zero real secrets on disk):
   git config --global credential.helper '!f() { echo username=x-access-token; echo password=vh_github; }; f'

   # Now run CLIs normally:
   gh pr list -R mmgaggle/rust-router
   git clone https://github.com/ceph/ceph.git
   curl -H "X-Redmine-API-Key: $REDMINE_API_KEY" https://tracker.ceph.io/issues/72098.json
   ```
