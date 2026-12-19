-- Directed follow-up (CHT-1586): pending deposit tickets must be invalidated in
-- the same transaction as the event that removes their eligibility, and must
-- never be revived by a later re-grant or by restoring a backup (including a
-- backup taken before this table existed).

-- Durable invalidation ledger. A row here permanently invalidates the ticket
-- hash: redemption checks this table in the same transaction as consuming the
-- ticket, so invalidation survives re-grants, token re-grants and database
-- restores. Rows are keyed by the ticket hash only (never the raw ticket).
CREATE TABLE IF NOT EXISTS deposit_invalidations (
    ticket_hash TEXT PRIMARY KEY,
    reason TEXT NOT NULL CHECK (reason IN (
        'scope_removed',
        'token_revoked',
        'restored',
        'revoked_at_redeem'
    )),
    invalidated_at TEXT NOT NULL
);

-- Triggers fire for every write path (service layer, direct SQL, future code):
-- removing an active scope row invalidates that token's pending tickets bound
-- to that scope in the same transaction.
CREATE TRIGGER IF NOT EXISTS trg_token_grants_revoke_invalidates
AFTER UPDATE OF revoked_at ON token_grants
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO deposit_invalidations (ticket_hash, reason, invalidated_at)
        SELECT ticket_hash, 'scope_removed', NEW.revoked_at
        FROM mcp_deposits
        WHERE token_id = NEW.token_id AND action = NEW.scope AND consumed_at IS NULL;

    UPDATE mcp_deposits
        SET consumed_at = COALESCE(consumed_at, NEW.revoked_at),
            outcome = COALESCE(outcome, 'invalidated')
        WHERE token_id = NEW.token_id AND action = NEW.scope AND consumed_at IS NULL;
END;

CREATE TRIGGER IF NOT EXISTS trg_token_grants_delete_invalidates
AFTER DELETE ON token_grants
WHEN OLD.revoked_at IS NULL
BEGIN
    INSERT OR IGNORE INTO deposit_invalidations (ticket_hash, reason, invalidated_at)
        SELECT ticket_hash, 'scope_removed', strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now')
        FROM mcp_deposits
        WHERE token_id = OLD.token_id AND action = OLD.scope AND consumed_at IS NULL;

    UPDATE mcp_deposits
        SET consumed_at = COALESCE(consumed_at,
                strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now')),
            outcome = COALESCE(outcome, 'invalidated')
        WHERE token_id = OLD.token_id AND action = OLD.scope AND consumed_at IS NULL;
END;

-- Revoking a token invalidates every pending ticket it owns in the same
-- transaction.
CREATE TRIGGER IF NOT EXISTS trg_agent_tokens_revoke_invalidates
AFTER UPDATE OF revoked_at ON agent_tokens
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
    INSERT OR IGNORE INTO deposit_invalidations (ticket_hash, reason, invalidated_at)
        SELECT ticket_hash, 'token_revoked', NEW.revoked_at
        FROM mcp_deposits
        WHERE token_id = NEW.id AND consumed_at IS NULL;

    UPDATE mcp_deposits
        SET consumed_at = COALESCE(consumed_at, NEW.revoked_at),
            outcome = COALESCE(outcome, 'invalidated')
        WHERE token_id = NEW.id AND consumed_at IS NULL;
END;

CREATE TRIGGER IF NOT EXISTS trg_agent_tokens_delete_invalidates
AFTER DELETE ON agent_tokens
BEGIN
    INSERT OR IGNORE INTO deposit_invalidations (ticket_hash, reason, invalidated_at)
        SELECT ticket_hash, 'token_revoked', strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now')
        FROM mcp_deposits
        WHERE token_id = OLD.id AND consumed_at IS NULL;

    UPDATE mcp_deposits
        SET consumed_at = COALESCE(consumed_at,
                strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now')),
            outcome = COALESCE(outcome, 'invalidated')
        WHERE token_id = OLD.id AND consumed_at IS NULL;
END;
