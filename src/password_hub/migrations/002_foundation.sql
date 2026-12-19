-- Foundation tables: settings, owner sessions, fetch links.

CREATE TABLE IF NOT EXISTS settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    server_instructions TEXT NOT NULL,
    link_lifetime_seconds INTEGER NOT NULL CHECK (
        link_lifetime_seconds BETWEEN 15 AND 300
    ),
    address_binding_enabled INTEGER NOT NULL CHECK (address_binding_enabled IN (0, 1)),
    limits TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS owner_sessions (
    session_id_hash TEXT PRIMARY KEY,
    csrf_token_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    reauth_at TEXT NOT NULL,
    session_epoch INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fetch_links (
    token_hash TEXT PRIMARY KEY,
    entry_id TEXT NOT NULL,
    field_label TEXT NOT NULL,
    token_id TEXT NOT NULL,
    source_ip TEXT,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fetch_links_expires_at ON fetch_links (expires_at);
CREATE INDEX IF NOT EXISTS idx_fetch_links_used_at ON fetch_links (used_at);
CREATE INDEX IF NOT EXISTS idx_owner_sessions_epoch ON owner_sessions (session_epoch);
