# rust-router & rust-egress

Two focused, **HashiCorp Vault-only** Rust proxy binaries designed for a Broker VM sitting between an isolated Agent VLAN/SSID and external APIs:

1. **`rust-router`** — Cache-preserving native LLM pass-through proxy (`anthropic`, `gemini`, `openai`-compatible) with direct `rustls` TLS termination, disposable scoped agent tokens, Prometheus `/metrics`, and `blake3` rolling-prefix KV-cache JSONL traces.
2. **`rust-egress`** — Standalone HTTPS `CONNECT` splice/bump egress proxy with a Vault-loaded Agent-VLAN MITM CA, `Deny > Allow` method/path/query policy rules, host-bound Vault secret handle injection, streaming response secret scrubbing, audit JSONL logs, and Prometheus `/metrics` (preconfigured for `gh`, `git` over HTTPS, and `tracker.ceph.io`).

Separating the two binaries lets each run with its own least-privilege HashiCorp Vault AppRole (`deploy/vault-policy-router.hcl` vs `deploy/vault-policy-egress.hcl`) and its own minimal Fedora container image.

See [docs/design.md](docs/design.md) for the network boundary, KV trace schema, and UniFi firewall ruleset.

## Build & Test (Podman)

```bash
make test
make clippy
make release
make images        # builds both rust-router:latest and rust-egress:latest (Fedora)
```

## 1. `rust-router` (LLM Pass-Through + KV Traces)

1. Provision Vault secrets and policy ([deploy/vault-policy-router.hcl](deploy/vault-policy-router.hcl)):
   ```bash
   vault kv put secret/rust-router/providers/anthropic api_key="sk-ant-..."
   vault kv put secret/rust-router/providers/gemini api_key="AIza..."
   vault kv put secret/rust-router/providers/openai api_key="sk-..."
   vault kv put secret/rust-router/trace-salt salt_hex="$(openssl rand -hex 32)"
   ```
2. Copy [config.router.example.toml](config.router.example.toml) to `/etc/rust-router/config.toml`.
3. Issue a disposable token:
   ```bash
   podman run --rm \
     -v /etc/rust-router:/etc/rust-router:ro,Z \
     -v /var/lib/rust-router:/var/lib/rust-router:Z \
     rust-router:latest token --config /etc/rust-router/config.toml create \
       --agent claude-host-01 --upstreams anthropic,gemini --ttl 7d
   ```
4. Run the container (TLS `:8443`, Prometheus metrics on localhost `:9090` only):
   ```bash
   podman run -d --name rust-router \
     -p 8443:8443 \
     -p 127.0.0.1:9090:9090 \
     -v /etc/rust-router:/etc/rust-router:ro,Z \
     -v /var/lib/rust-router:/var/lib/rust-router:Z \
     rust-router:latest
   ```
5. Agent host configuration:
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

## 2. `rust-egress` (`gh`, `git`, `tracker.ceph.io`)

1. Provision Vault secrets and policy ([deploy/vault-policy-egress.hcl](deploy/vault-policy-egress.hcl)):
   ```bash
   vault kv put secret/rust-router/egress-ca cert_pem=@egress-ca.crt key_pem=@egress-ca.key
   vault kv put secret/rust-router/egress/github token="github_pat_..."
   vault kv put secret/rust-router/egress/ceph-tracker api_key="..."
   ```
2. Copy [config.egress.example.toml](config.egress.example.toml) to `/etc/rust-egress/config.toml`.
3. Issue a scoped disposable egress token:
   ```bash
   podman run --rm \
     -v /etc/rust-egress:/etc/rust-egress:ro,Z \
     -v /var/lib/rust-egress:/var/lib/rust-egress:Z \
     rust-egress:latest token --config /etc/rust-egress/config.toml create \
       --agent claude-host-01 \
       --upstreams egress:github_api,egress:github_git,egress:github_objects,egress:github_raw,egress:ceph_tracker \
       --ttl 7d
   ```
4. Run the container (CONNECT proxy `:3128`, Prometheus metrics on localhost `:9091` only):
   ```bash
   podman run -d --name rust-egress \
     -p 3128:3128 \
     -p 127.0.0.1:9091:9091 \
     -v /etc/rust-egress:/etc/rust-egress:ro,Z \
     -v /var/lib/rust-egress:/var/lib/rust-egress:Z \
     rust-egress:latest
   ```
5. Agent host configuration (with `egress-ca.crt` trusted by OS/Node/Python):
   ```bash
   export HTTPS_PROXY="http://agent:rr_...@egress.broker.internal:3128"
   export GH_TOKEN="vh_github"
   export REDMINE_API_KEY="vh_redmine"

   git config --global credential.helper '!f() { echo username=x-access-token; echo password=vh_github; }; f'

   gh pr list -R mmgaggle/rust-router
   git clone https://github.com/ceph/ceph.git
   curl -H "X-Redmine-API-Key: $REDMINE_API_KEY" https://tracker.ceph.io/issues/72098.json
   ```

## Prometheus Metrics

* **`rust-router` (`127.0.0.1:9090/metrics`):** `rust_router_requests_total`, `rust_router_tokens_total` (`input_uncached`, `cache_read`, `cache_write`, `output_total`, `output_thinking`), `rust_router_cache_hit_ratio`, `rust_router_ttft_seconds`, `rust_router_first_visible_seconds`, `rust_router_request_duration_seconds`, `rust_router_tpot_seconds`, `rust_router_in_flight_requests`, `rust_router_auth_rejections_total`, `rust_router_upstream_errors_total`, `rust_router_vault_refresh_total`, `rust_router_trace_incomplete_total`.
* **`rust-egress` (`127.0.0.1:9091/metrics`):** `rust_egress_requests_total`, `rust_egress_denied_total`, `rust_egress_secret_injections_total`, `rust_egress_secrets_scrubbed_total`, `rust_egress_bytes_total`, `rust_egress_vault_refresh_total`.

Example PromQL — rolling 5m KV cache hit ratio per agent:
```promql
sum by (agent_id) (rate(rust_router_tokens_total{kind="cache_read"}[5m]))
  /
sum by (agent_id) (rate(rust_router_tokens_total{kind=~"input_uncached|cache_read|cache_write"}[5m]))
```
