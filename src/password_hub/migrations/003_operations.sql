-- Hub-side operations: pinned SSH host keys per entry.

CREATE TABLE IF NOT EXISTS ssh_host_keys (
    entry_id TEXT PRIMARY KEY REFERENCES entries(id) ON DELETE CASCADE,
    host_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    accepted_at TEXT NOT NULL,
    verified_at TEXT,
    pending_host_key TEXT,
    pending_fingerprint TEXT,
    pending_seen_at TEXT
);
