-- "Ask me first": one row for each agent use that waits for the owner, or waited.
-- The fingerprint binds the row to one tool, entry, token and set of parameters.
-- The summary is what the owner sees. It never holds a secret value.

CREATE TABLE IF NOT EXISTS approval_requests (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    tool TEXT NOT NULL,
    entry_id TEXT NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
    entry_name TEXT NOT NULL,
    entry_revision INTEGER NOT NULL,
    token_id TEXT NOT NULL,
    token_name TEXT,
    source_ip TEXT,
    summary TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'allowed', 'refused', 'used', 'ended')),
    created_at TEXT NOT NULL,
    decided_at TEXT,
    used_at TEXT,
    ended_at TEXT,
    ended_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_approval_requests_status
    ON approval_requests (status, created_at);
CREATE INDEX IF NOT EXISTS idx_approval_requests_fingerprint
    ON approval_requests (fingerprint, status);
