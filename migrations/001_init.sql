CREATE TABLE IF NOT EXISTS tokens (
    token_hash        TEXT PRIMARY KEY,
    token_prefix      TEXT NOT NULL,
    agent_id          TEXT NOT NULL,
    allowed_upstreams TEXT NOT NULL,
    created_at_us     INTEGER NOT NULL,
    expires_at_us     INTEGER,
    revoked_at_us     INTEGER
);

CREATE TABLE IF NOT EXISTS block_intern (
    block_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hash_hex          TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_tokens_prefix ON tokens(token_prefix);
