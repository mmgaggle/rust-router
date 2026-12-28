CREATE TABLE IF NOT EXISTS tokens (
    token_hash        TEXT PRIMARY KEY,
    token_prefix      TEXT NOT NULL,
    agent_id          TEXT NOT NULL,
    allowed_upstreams TEXT NOT NULL,
    daily_budget_usd  REAL,
    total_budget_usd  REAL,
    max_in_flight     INTEGER,
    created_at_us     INTEGER NOT NULL,
    expires_at_us     INTEGER,
    revoked_at_us     INTEGER
);

CREATE TABLE IF NOT EXISTS usage_ledger (
    request_id        TEXT PRIMARY KEY,
    ts_start_us       INTEGER NOT NULL,
    token_hash        TEXT NOT NULL REFERENCES tokens(token_hash),
    agent_id          TEXT NOT NULL,
    upstream          TEXT NOT NULL,
    protocol          TEXT NOT NULL,
    model             TEXT NOT NULL,
    status            INTEGER NOT NULL,
    aborted           INTEGER NOT NULL DEFAULT 0,
    usage_reported    INTEGER NOT NULL DEFAULT 1,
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

CREATE TABLE IF NOT EXISTS block_intern (
    block_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hash_hex          TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_usage_token_ts ON usage_ledger(token_hash, ts_start_us);
CREATE INDEX IF NOT EXISTS idx_usage_agent_ts ON usage_ledger(agent_id, ts_start_us);
CREATE INDEX IF NOT EXISTS idx_tokens_prefix ON tokens(token_prefix);
