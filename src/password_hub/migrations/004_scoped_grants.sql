-- Scoped MCP entry maintenance: per-token default-off grants,
-- single-use write-only deposit tickets and pending retirement requests.

CREATE TABLE IF NOT EXISTS token_grants (
    token_id TEXT NOT NULL REFERENCES agent_tokens(id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope IN (
        'create_entry',
        'update_entry_metadata',
        'rotate_secret',
        'request_retirement'
    )),
    granted_at TEXT NOT NULL,
    granted_by TEXT NOT NULL DEFAULT 'owner',
    revoked_at TEXT,
    PRIMARY KEY (token_id, scope)
);

CREATE TABLE IF NOT EXISTS mcp_deposits (
    ticket_hash TEXT PRIMARY KEY,
    token_id TEXT NOT NULL REFERENCES agent_tokens(id) ON DELETE CASCADE,
    source_ip TEXT,
    action TEXT NOT NULL CHECK (action IN ('create_entry', 'rotate_secret')),
    entry_ref TEXT,
    entry_type TEXT,
    fields TEXT NOT NULL,
    metadata TEXT NOT NULL,
    expected_revision INTEGER,
    target_field TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    outcome TEXT
);

CREATE INDEX IF NOT EXISTS idx_mcp_deposits_token ON mcp_deposits (token_id);
CREATE INDEX IF NOT EXISTS idx_mcp_deposits_expires ON mcp_deposits (expires_at);

CREATE TABLE IF NOT EXISTS retirement_requests (
    id TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    entry_name TEXT NOT NULL,
    entry_revision INTEGER NOT NULL,
    token_id TEXT NOT NULL,
    token_name TEXT,
    source_ip TEXT,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected')),
    created_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT,
    decision_note TEXT
);

CREATE INDEX IF NOT EXISTS idx_retirement_requests_status
    ON retirement_requests (status, created_at);
CREATE INDEX IF NOT EXISTS idx_retirement_requests_entry
    ON retirement_requests (entry_id, status);
