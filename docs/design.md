# Design Document: `rust-router` — Cache-Preserving LLM Pass-Through Proxy & KV Trace Collector

> [!NOTE]
> **Status:** Implemented (v0.1.0). Repository: `mmgaggle/rust-router`.

---

## 1. Problem Statement & Goals

Dedicated agent hosts run autonomous coding agents (**Claude Code**, **Antigravity**, and OpenAI-compatible tools) inside an isolated UniFi VLAN/SSID. Rather than placing long-lived LLM provider API keys on agent hosts—or routing through schema-translating gateways that silently break prompt caching—`rust-router` is a custom **Rust native pass-through proxy** running on a separate **Broker VM** subnet.

### Core Goals
1. **Zero provider secrets on agent hosts:** Agents receive short-lived, revocable, budget-capped local tokens. Real upstream API keys live **exclusively in HashiCorp Vault**—by design, there is **no env-var or plaintext-file secret provider**, making it impossible to misconfigure the proxy to bypass Vault.
2. **Direct TLS termination in Rust:** Terminates HTTPS natively with `rustls` (no reverse-proxy sidecar required, no OpenSSL dependency).
3. **Zero prompt-caching perturbation:** Native protocol pass-through routes, untouched raw request body bytes (zero JSON re-serialization), verbatim header passthrough (except auth/hop-by-hop), and sticky upstream HTTP/2 pools.
4. **Protocol-native support for Anthropic, Gemini, and OpenAI-compatible endpoints:** Declarative upstream map supporting `anthropic`, `gemini`, and `openai` protocols (covering Claude Code, Antigravity CLI/SDK, OpenAI, and any OpenAI-compatible inference backend like vLLM, SGLang, or OpenRouter).
5. **KV-cache-grade traces with `blake3` rolling prefix hashes:** Normalized token counts (uncached input, cache read, cache write 5m/1h, output, thinking/reasoning), 4-point monotonic timings + inter-turn gap, and privacy-safe keyed `blake3` rolling prefix block hashes (`block_ids`) for offline KV-cache simulation and replay without storing raw prompt text.
6. **Hard spend guardrails:** Per-token daily and total USD caps enforced *before* forwarding requests upstream to stop runaway agent loops.

### Non-Goals (v1)
* **Cross-provider schema translation** (e.g., OpenAI ↔ Anthropic): Explicitly excluded so `cache_control` breakpoints, tool schema order, and thinking signatures are never altered.
* **Replacing the general HTTPS egress proxy:** Non-LLM outbound traffic (GitHub, package registries, SaaS APIs) remains on the separate egress proxy / MCP gateway on the Broker VM.
* **Proxying OAuth-signed-in desktop GUI sessions:** Focused on API-key-authenticated headless agent surfaces (`claude`, `agy` CLI, Antigravity Python SDK, and OpenAI-compatible clients).

---

## 2. System Topology & Network Boundary

```mermaid
flowchart LR
    subgraph AgentVLAN["Agent VLAN (Isolated SSID / Subnet)"]
        CC["Claude Code Host\n(Disposable Token)"]
        AGY["Antigravity CLI / SDK Host\n(Disposable Token)"]
        OAI["OpenAI-Compatible Agent\n(Disposable Token)"]
    end

    subgraph UniFi["UniFi Zone-Based Firewall"]
        FW["Allow: Broker Proxy + MCP + Local DNS\nDrop: LAN, WAN, Gateway Admin"]
    end

    subgraph BrokerVLAN["Broker VM (Trusted Services Subnet)"]
        DNS["Local DNS View\n(Internal *.broker.internal only)"]
        PROXY["rust-router (Rust + rustls)\n:8443 HTTPS"]
        ADMIN["Admin CLI (proxy-ctl)\nLocal SQLite / 127.0.0.1:9090"]
        VAULT["HashiCorp Vault\n127.0.0.1:8200 only"]
        SQLITE[("SQLite WAL Ledger\nTokens + Budgets + Block Intern")]
        JSONL[("Rotated JSONL\nKV Cache Traces")]
        EGRESS["HTTPS Egress Proxy + MCP Gateway\n(Separate Services)"]
    end

    subgraph Upstream["Inference Providers (WAN / Local GPU)"]
        ANT["api.anthropic.com"]
        GEM["generativelanguage.googleapis.com"]
        OAIEP["api.openai.com / vLLM / SGLang"]
    end

    CC --> FW
    AGY --> FW
    OAI --> FW
    FW --> PROXY
    FW --> DNS
    FW --> EGRESS
    PROXY --> VAULT
    PROXY --> SQLITE
    PROXY --> JSONL
    ADMIN --> SQLITE
    PROXY --> ANT
    PROXY --> GEM
    PROXY --> OAIEP
```

### UniFi Firewall Ruleset (Agent Zone)

| Priority | Source | Destination | Ports / Protocol | Action | Purpose |
| --- | --- | --- | --- | --- | --- |
| 1 | Agent Zone | Broker VM IP | TCP `8443` (`rust-router`) | **Allow** | Direct HTTPS inference pass-through |
| 2 | Agent Zone | Broker VM IP | TCP `3128`, `8444` (Egress / MCP) | **Allow** | Non-LLM tools & MCP gateway |
| 3 | Agent Zone | Local DNS IP | UDP/TCP `53` | **Allow** | Non-recursive internal-only view (`*.broker.internal`) |
| 4 | Agent Zone | Gateway IP | UDP `67-68`, `123` | **Allow** | DHCP + NTP only |
| 5 | Agent Zone | Gateway IP | Any (`22, 80, 443, 8443`, etc.) | **Drop** | Block router/controller admin UI |
| 6 | Agent Zone | All Internal Zones | Any | **Drop** | Block lateral movement to LAN/IoT/Mgmt |
| 7 | Agent Zone | External (WAN) | Any (incl. `53`, `853`, UDP `443`) | **Drop** | Block direct internet, DoT/DoH, QUIC bypasses |

> [!IMPORTANT]
> Enable **Client Isolation** on the Agent SSID (and switch port isolation if wired). Disable external DNS recursion for the Agent VLAN subnet on your local resolver so DNS cannot be used for exfiltration.

---

## 3. Declarative Upstreams & Client Configuration

Instead of hardcoding providers, `rust-router` implements **3 native protocol adapters** (`anthropic`, `gemini`, `openai`) bound to configurable route prefixes in `config.toml`:

```toml
[upstreams.anthropic]
protocol = "anthropic"
base_url = "https://api.anthropic.com"
vault_secret_path = "rust-router/providers/anthropic"
vault_secret_field = "api_key"

[upstreams.gemini]
protocol = "gemini"
base_url = "https://generativelanguage.googleapis.com"
vault_secret_path = "rust-router/providers/gemini"
vault_secret_field = "api_key"

[upstreams.openai]
protocol = "openai"
base_url = "https://api.openai.com"
vault_secret_path = "rust-router/providers/openai"
vault_secret_field = "api_key"

# Additional OpenAI-compatible targets (e.g. vLLM, SGLang, OpenRouter) require zero code changes:
# [upstreams.local-vllm]
# protocol = "openai"
# base_url = "http://10.20.0.50:8000"
# vault_secret_path = "rust-router/providers/local-vllm"
# vault_secret_field = "api_key"
```

### Client Configuration Matrix

| Agent / Surface | Base URL Override | Local Disposable Credential | Notes |
| --- | --- | --- | --- |
| **Claude Code** | `ANTHROPIC_BASE_URL=https://llm.broker.internal:8443/anthropic` | `ANTHROPIC_AUTH_TOKEN=rr_...` | Sends `Authorization: Bearer`. Keep `ANTHROPIC_API_KEY` **unset**. |
| **Antigravity CLI (`agy`)** | `GOOGLE_GEMINI_BASE_URL=https://llm.broker.internal:8443/gemini` | `GEMINI_API_KEY=rr_...` | Set `"modelProvider": "gemini"` in `~/.gemini/antigravity-cli/settings.json`. |
| **Antigravity Python SDK** | `GeminiAPIEndpoint(base_url="https://llm.broker.internal:8443/gemini", ...)` | `api_key="rr_..."` / `GEMINI_API_KEY` | Also supports `LocalOpenAIAgentConfig(base_url=".../openai/v1")`. |
| **OpenAI / Codex / Custom** | `OPENAI_BASE_URL=https://llm.broker.internal:8443/openai/v1` | `OPENAI_API_KEY=rr_...` | Supports both `/v1/chat/completions` and `/v1/responses`. |
| **Antigravity Desktop App** | *Not supported* | N/A | Official BYOK connects only to public Gemini Developer API; use `agy` CLI or SDK on agent hosts. |

---

## 4. Security Architecture: Vault-Only Secrets & Native TLS

### Strict Vault-Only Invariant (Compile-Time Enforced)
* **No env-var or file-based API key loader exists in the binary.** Every upstream API key and the `blake3` trace salt are fetched exclusively from HashiCorp Vault KV v2.
* **Vault Authentication:** Supports Vault **AppRole** (`role_id_file` + `secret_id_file`, with background lease renewal before TTL expiry) or a **Vault Agent token sink** (`token_file` reloaded on rotation). Both files are checked for restrictive permissions on Unix (warn/fail if group- or world-readable).
* **Memory Safety:** Secrets are held in `secrecy::SecretString` inside an `Arc<RwLock<VaultCache>>` so they can never be accidentally printed via `Debug`, `Display`, or `tracing`.
* **Testing Without Breaking the Invariant:** Integration tests (`#[cfg(test)]` only) spin up an in-process mock Vault HTTP server speaking the real AppRole + KV v2 JSON API over `127.0.0.1:0`, exercising the exact production Vault client path.

### Direct TLS Termination (`rustls`)
* Terminates HTTPS directly inside `rust-router` using `tokio-rustls` + `rustls` (TLS 1.3 / 1.2, modern cipher suites only, ALPN `h2` and `http/1.1`).
* Loads server certificate chain and private key PEM paths configured in `config.toml` (issued by your Agent-VLAN-scoped internal CA or Vault PKI), with live certificate reload on `SIGHUP` (zero-downtime cert rotation).
* Optional `client_ca_pem` setting for **mTLS** if you later want cryptographic host identity in addition to disposable bearer tokens.

---

## 5. Request Lifecycle & Cache-Preservation Invariants

```mermaid
sequenceDiagram
    participant Agent as Agent Host
    participant Proxy as rust-router (TLS + Axum)
    participant Vault as HashiCorp Vault (127.0.0.1)
    participant Upstream as Anthropic / Gemini / OpenAI
    participant Sink as SQLite + JSONL Sink

    Agent->>Proxy: HTTPS POST /<upstream>/<path> (raw Bytes + disposable token)
    Proxy->>Proxy: 1. Start monotonic timer (t0)
    Proxy->>Sink: 2. Validate token hash, upstream allowlist, daily/total budget
    alt Invalid or Over Budget
        Proxy-->>Agent: 401 Unauthorized / 403 Forbidden / 429 Budget Exceeded
    end
    Proxy->>Proxy: 3. Spawn read-only blake3 prefix hasher on cloned Bytes (non-blocking)
    Proxy->>Vault: 4. Read cached upstream SecretString (KV v2 + TTL refresh)
    Proxy->>Upstream: 5. Forward RAW Bytes untouched + real key + preserved beta headers
    Upstream-->>Proxy: HTTP 200 Headers (record t_headers_ms)
    Proxy-->>Agent: Stream HTTP 200 Headers immediately
    loop For each SSE / JSON chunk
        Upstream-->>Proxy: chunk (Bytes)
        Proxy-->>Agent: Forward chunk immediately (zero full-response buffering)
        Proxy->>Proxy: Tee chunk to bounded mpsc channel -> protocol usage parser
    end
    Proxy->>Sink: 6. Commit normalized usage + cost to SQLite; append KV trace to JSONL
```

### Non-Negotiable Cache-Preservation Invariants
1. **Raw bytes in, raw bytes out:** Handlers extract `axum::body::Bytes` and forward that exact buffer upstream. Request JSON is **never** deserialized and re-serialized on the forwarding path.
2. **Protocol-exact auth swap only:**
   * Strip standard hop-by-hop headers (`host`, `connection`, `keep-alive`, `transfer-encoding`, `te`, `trailer`, `upgrade`, `proxy-*`).
   * **Anthropic:** Extract disposable token from `authorization` (`Bearer ...`) or `x-api-key`; strip both; inject `x-api-key: <vault_key>`. Preserve `anthropic-version`, `anthropic-beta`, and all other headers verbatim.
   * **Gemini:** Extract disposable token from `x-goog-api-key` **or** `?key=` query param; **strip `key` from the forwarded query string** (preventing key leakage into URL logs); inject `x-goog-api-key: <vault_key>`.
   * **OpenAI-compatible:** Extract disposable token from `authorization` (`Bearer ...`); replace with `authorization: Bearer <vault_key>` (preserving `OpenAI-Beta` and any custom headers).
3. **Uncompressed upstream SSE for reliable tapping:** Force `Accept-Encoding: identity` upstream (and strip `content-encoding`/`content-length` if decompressed) so the SSE usage tapper always inspects plaintext UTF-8 frames without changing client framing.
4. **Sticky upstream connection pooling:** One persistent HTTP/2 `reqwest::Client` pool per configured upstream—never round-robin across separate API keys or accounts mid-conversation.

---

## 6. KV-Cache Trace Design & Normalized Schema

### Cross-Protocol Token Math Normalization

| Normalized Field | Anthropic | Gemini | OpenAI Chat Completions | OpenAI Responses API |
| --- | --- | --- | --- | --- |
| `input_uncached` | `input_tokens` | `promptTokenCount - cachedContentTokenCount` | `prompt_tokens - cached_tokens` | `input_tokens - cached_tokens` |
| `cache_read` | `cache_read_input_tokens` | `cachedContentTokenCount` | `prompt_tokens_details.cached_tokens` | `input_tokens_details.cached_tokens` |
| `cache_write` | `cache_creation_input_tokens` | `0` | `0` | `0` |
| `cache_write_5m` / `1h` | `cache_creation.ephemeral_{5m,1h}_input_tokens` | `null` | `null` | `null` |
| `input_total` | `input_tokens + cache_read + cache_write` | `promptTokenCount` | `prompt_tokens` | `input_tokens` |
| `output_thinking` | `null` *(bundled in `output_tokens`)* | `thoughtsTokenCount` | `completion_tokens_details.reasoning_tokens` | `output_tokens_details.reasoning_tokens` |
| `output_total` | `output_tokens` | `candidatesTokenCount + thoughtsTokenCount` | `completion_tokens` | `output_tokens` |
| `hit_ratio` | `cache_read / input_total` | `cache_read / input_total` | `cache_read / input_total` | `cache_read / input_total` |

> [!NOTE]
> For OpenAI Chat Completions streaming, usage is emitted by upstream only when the client passes `stream_options.include_usage = true`. To strictly preserve the zero-body-mutation invariant, `rust-router` will **not** inject `stream_options` into client payloads; if upstream omits usage, the trace records `usage_reported: false`.

### 4-Point Monotonic Timings
1. **`t_headers_ms`**: Upstream HTTP status received (network + queue).
2. **`t_first_token_ms`**: First content or thinking/reasoning delta chunk (**true prefill / KV-cache-hit indicator**).
3. **`t_first_visible_ms`**: First non-thinking text or tool-call delta chunk (user-perceived latency).
4. **`t_end_ms`**: Stream completion (gives decode duration & TPOT = `(t_end - t_first_token) / max(1, output_total - 1)`).
5. **`inter_turn_gap_ms`**: `ts_start_us - prev_ts_end_us` per `conversation_fp` (pinpoints 5m / 1h TTL evictions).

### Privacy-Safe `blake3` Rolling Prefix Hashes
Runs asynchronously on a read-only clone of the request `Bytes` using a 32-byte key fetched from HashiCorp Vault (`vault_salt_path`):
1. Extract canonical prefix components per protocol:
   * **Anthropic:** `system`, `tools`, `messages[]` (also counting `cache_control` markers for `explicit_breakpoints`).
   * **Gemini:** `systemInstruction`, `tools`, `contents[]` (plus `cachedContent` presence).
   * **OpenAI:** `instructions` / `tools` / `messages[]` (Chat Completions) or `input[]` (Responses API).
2. Serialize extracted prefix pieces canonically into a byte stream and slice into `block_bytes` chunks (default `512` bytes ≈ 128 tokens).
3. Compute chained keyed hashes:
   `H[i] = blake3::keyed_hash(&salt, H[i-1] || chunk[i])` (first 8 bytes as `u64`).
4. Intern each unique `u64` hash to a dense sequential `u32` `block_id` in SQLite (cached in memory) for compact Mooncake-style traces.
5. Compute `conversation_fp` = keyed `blake3` of `system + first_user_turn` to correlate multi-turn sessions automatically.

### JSONL Trace Record (`traces/kv-trace-YYYY-MM-DD.jsonl`)
```json
{
  "schema_version": 1,
  "ts_start_us": 1798428400123456,
  "request_id": "req_01J...",
  "agent_id": "claude-host-01",
  "upstream": "anthropic",
  "protocol": "anthropic",
  "endpoint": "/v1/messages",
  "model": "claude-sonnet-4-...",
  "conversation_fp": "9f2a1c8b4e11d032",
  "turn_index": 14,
  "status": 200,
  "stream": true,
  "aborted": false,
  "usage_reported": true,
  "trace_complete": true,
  "timings": {
    "t_headers_ms": 142.3,
    "t_first_token_ms": 618.7,
    "t_first_visible_ms": 1840.2,
    "t_end_ms": 6420.5,
    "tpot_ms": 9.49,
    "inter_turn_gap_ms": 48200
  },
  "tokens": {
    "input_total": 52400,
    "input_uncached": 1800,
    "cache_read": 48200,
    "cache_write": 2400,
    "cache_write_5m": 2400,
    "cache_write_1h": 0,
    "output_total": 612,
    "output_thinking": null
  },
  "cost_usd": 0.0412,
  "cache_meta": {
    "hit_ratio": 0.9198,
    "explicit_breakpoints": 3,
    "block_bytes": 512,
    "block_ids": [101, 102, 103, 104, 882, 883]
  }
}
```

### SQLite Schema (`migrations/001_init.sql`)
```sql
CREATE TABLE tokens (
    token_hash        TEXT PRIMARY KEY,        -- hex(SHA-256(token))
    token_prefix      TEXT NOT NULL,           -- display prefix e.g. "rr_cl01_a8f2"
    agent_id          TEXT NOT NULL,
    allowed_upstreams TEXT NOT NULL,           -- JSON array: ["anthropic","gemini","openai"]
    daily_budget_usd  REAL,                    -- NULL = unlimited
    total_budget_usd  REAL,
    max_in_flight     INTEGER,                 -- optional concurrent request cap
    created_at_us     INTEGER NOT NULL,
    expires_at_us     INTEGER,
    revoked_at_us     INTEGER
);

CREATE TABLE usage_ledger (
    request_id        TEXT PRIMARY KEY,
    ts_start_us       INTEGER NOT NULL,
    token_hash        TEXT NOT NULL REFERENCES tokens(token_hash),
    agent_id          TEXT NOT NULL,
    upstream          TEXT NOT NULL,
    protocol          TEXT NOT NULL,
    model             TEXT NOT NULL,
    status            INTEGER NOT NULL,
    aborted           INTEGER NOT NULL DEFAULT 0,
    input_total       INTEGER NOT NULL,
    input_uncached    INTEGER NOT NULL,
    cache_read        INTEGER NOT NULL,
    cache_write       INTEGER NOT NULL,
    output_total      INTEGER NOT NULL,
    output_thinking   INTEGER,
    t_first_token_ms  REAL,
    t_end_ms          REAL,
    cost_usd          REAL NOT NULL
);

CREATE TABLE block_intern (
    block_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hash_hex          TEXT NOT NULL UNIQUE
);

CREATE INDEX idx_usage_token_ts ON usage_ledger(token_hash, ts_start_us);
CREATE INDEX idx_usage_agent_ts ON usage_ledger(agent_id, ts_start_us);
```

---

## 7. Crate Layout

```text
rust-router/
├── Cargo.toml
├── Cargo.lock
├── Containerfile             # Multi-stage Fedora-based container build
├── Makefile
├── config.example.toml
├── deploy/
│   ├── rust-router.service   # Hardened systemd unit
│   └── vault-policy.hcl      # Least-privilege Vault KV v2 read policy
├── docs/
│   └── design.md
├── migrations/
│   └── 001_init.sql          # tokens + usage_ledger + block_intern tables
├── src/
│   ├── main.rs               # CLI dispatch (serve | token | stats), rustls TLS listener, SIGHUP reload
│   ├── lib.rs                # Library exports, crypto provider init, TLS server loop
│   ├── cli.rs                # clap subcommands: serve, token create/list/revoke, stats
│   ├── config.rs             # TOML config, upstreams map, Vault, TLS, metrics, pricing table
│   ├── vault.rs              # Vault-only KV v2 + AppRole / token-file client + SecretString TTL cache
│   ├── tls.rs                # rustls (aws_lc_rs) ServerConfig + SIGHUP hot-reloadable cert resolver
│   ├── metrics.rs            # Dedicated OpenMetrics/Prometheus /metrics listener (127.0.0.1:9090)
│   ├── auth.rs               # Token extraction per protocol, Gemini ?key= stripping
│   ├── proxy.rs              # Raw-Bytes Axum pass-through handler + header/query hygiene
│   ├── tap/
│   │   ├── mod.rs            # Bounded mpsc tee stream + incremental SSE/JSON extractors
│   │   ├── anthropic.rs      # Anthropic SSE + JSON parser
│   │   ├── gemini.rs         # Gemini ?alt=sse + JSON array stream parser
│   │   └── openai.rs         # OpenAI Chat Completions + Responses API SSE + JSON parser
│   ├── fingerprint.rs        # Keyed blake3 rolling prefix hasher + conversation_fp
│   ├── store.rs              # SQLite WAL store (tokens, budgets, usage_ledger, block_intern)
│   └── trace.rs              # Daily rotated JSONL writer + normalized KV trace struct
└── tests/
    └── integration.rs        # End-to-end TLS + Vault + raw-body + SSE + blake3 + /metrics tests
```

---

## 8. Operational Safety & Failure Modes

| Scenario | Behavior |
| --- | --- |
| **Vault unreachable at startup** | Fail fast and refuse to start (never fall back to env/file). |
| **Vault unreachable after startup** | Serve cached `SecretString` until TTL hard-expiry; log error; fail closed (`503`) once expired. |
| **Client aborts mid-stream** | Detect stream drop; still commit `aborted: true`, partial timings, and any already-received input/cache tokens. |
| **SSE tap channel saturated** | Never block or stall the live agent response; mark `trace_complete: false` and emit warning log. |
| **Over-budget or revoked token** | Reject synchronously before forwarding (`429` / `401`). Optional `max_in_flight` bounds worst-case concurrent overshoot. |
| **Admin surface** | Token/stat management runs via local CLI (`rust-router token ...`) directly against SQLite on the Broker VM (plus optional `127.0.0.1:9090` Prometheus metrics)—zero admin endpoints exposed on the Agent VLAN TLS port. |

---

## 9. Phased Implementation Plan

1. **Phase 1 — Project Scaffold, Native `rustls` TLS, Vault-Only Client & Raw Pass-Through**
   * Initialize `rust-router` with `config.rs`, `tls.rs`, `vault.rs` (AppRole + token-file auth, KV v2, `SecretString` cache), `store.rs` (SQLite WAL migrations), `auth.rs`, `cli.rs` (`token create/list/revoke`), and `proxy.rs` for `anthropic`, `gemini`, and `openai` protocols.
   * End-to-end integration tests with in-process mock Vault + mock upstreams over real `rustls` TLS proving: raw body byte-for-byte fidelity, `anthropic-beta` preservation, Gemini `?key=` stripping, and token/scope rejection.
2. **Phase 2 — Streaming SSE Tap, 4-Point Timings & Budget Enforcement**
   * Implement zero-latency tee stream and incremental parsers for `anthropic`, `gemini`, and `openai` (both Chat Completions & Responses API, streaming and non-streaming).
   * Wire normalized token accounting, TOML pricing table, `usage_ledger` writes, and pre-request daily/total USD budget + `max_in_flight` gates.
3. **Phase 3 — `blake3` Rolling Prefix Hashes & JSONL KV Trace Writer**
   * Implement non-blocking `fingerprint.rs` (Vault-sourced 32-byte `blake3` salt, canonical prefix extraction per protocol, rolling chunk hashes, SQLite-backed `block_id` interning, `conversation_fp`, and `inter_turn_gap_ms`).
   * Implement daily rotated JSONL trace sink + integration tests verifying shared prefixes produce identical leading `block_ids` and cache-hit metrics match normalized formulas.
4. **Phase 4 — Deployment Artifacts & Hardening**
   * Add `config.example.toml`, hardened `systemd` unit, Vault AppRole policy HCL example, and README with Claude Code / Antigravity / OpenAI setup instructions.
