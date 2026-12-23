-- Independent of saved SSH hosts. A logical device keeps its identifier
-- only when the owner explicitly replaces an installation.
CREATE TABLE agent_bindings (
    installation_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES accounts(id),
    device_id TEXT NOT NULL,
    agent_id TEXT NOT NULL UNIQUE,
    device_name TEXT NOT NULL CHECK (length(device_name) BETWEEN 1 AND 80),
    bound_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;
CREATE UNIQUE INDEX current_agent_device
    ON agent_bindings(device_id) WHERE revoked_at IS NULL;
CREATE INDEX agent_owner ON agent_bindings(owner_id, device_id) WHERE revoked_at IS NULL;

-- A retired key or slot cannot enroll again in another role.
CREATE TABLE agent_keys (
    key_digest BLOB PRIMARY KEY CHECK(length(key_digest)=32),
    leaf_digest BLOB NOT NULL UNIQUE CHECK(length(leaf_digest)=32),
    installation_id TEXT NOT NULL REFERENCES agent_bindings(installation_id),
    role TEXT NOT NULL CHECK(role IN ('enrollment','control')),
    UNIQUE(installation_id,role)
) STRICT;

-- Never put a cookie or its digest on the Agent wire.
CREATE TABLE agent_logins (
    token_hash BLOB PRIMARY KEY REFERENCES browser_sessions(token_hash) ON DELETE CASCADE,
    generation TEXT NOT NULL UNIQUE
) STRICT;

-- Fixed windows survive restart. Never persist a pairing code or preview.
CREATE TABLE agent_lookups (
    bucket TEXT PRIMARY KEY,
    started_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 120)
) STRICT;
CREATE INDEX agent_lookup_time ON agent_lookups(started_at);
