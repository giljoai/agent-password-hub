-- Optional owner-facing label. This does not identify or authenticate a client.
ALTER TABLE agent_tokens ADD COLUMN client_name TEXT;
