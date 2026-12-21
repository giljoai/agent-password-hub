-- When a token stops working by itself. Empty means never, also for older tokens.
ALTER TABLE agent_tokens ADD COLUMN expires_at TEXT;

-- A refused agent may ask again all day. Finding its last record must stay quick.
CREATE INDEX IF NOT EXISTS idx_activity_token_expired
    ON activity (token_id, occurred_at) WHERE action = 'token_expired';
