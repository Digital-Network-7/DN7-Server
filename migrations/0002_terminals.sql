-- Durable browser outcomes, never restorable transport credentials. A process
-- restart fences all live grants before any HTTP or Relay listener opens.
CREATE TABLE terminal_intents (
    session_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    login_hash BLOB NOT NULL CHECK (length(login_hash) = 32),
    operation_hash BLOB NOT NULL CHECK (length(operation_hash) = 32),
    request BLOB NOT NULL,
    device_id TEXT NOT NULL,
    device_version INTEGER NOT NULL,
    identity_id TEXT NOT NULL,
    identity_version INTEGER NOT NULL,
    relay_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation IN (1,2)),
    phase TEXT NOT NULL CHECK (phase IN ('issued','attaching','connecting','ready','closing','closed','failed')),
    lease_id TEXT,
    last_seq TEXT,
    created_at INTEGER NOT NULL,
    completed_at INTEGER,
    UNIQUE(owner_id, operation_hash)
) STRICT;
CREATE INDEX terminal_history ON terminal_intents(completed_at);
CREATE INDEX live_terminals ON terminal_intents(session_id) WHERE completed_at IS NULL;
