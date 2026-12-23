CREATE TABLE accounts (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free' CHECK (plan IN ('free', 'pro', 'ultra')),
    created_at INTEGER NOT NULL
) STRICT;

-- Neither bearer tokens nor client-supplied CSRF tokens are persisted.
CREATE TABLE browser_sessions (
    token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    owner_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at)
) STRICT;
CREATE INDEX sessions_by_owner ON browser_sessions(owner_id, issued_at);
CREATE INDEX sessions_by_expiry ON browser_sessions(expires_at);

CREATE TABLE auth_attempts (
    bucket BLOB PRIMARY KEY,
    started_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts > 0)
) STRICT;
CREATE INDEX attempts_by_age ON auth_attempts(started_at);

CREATE TABLE identities (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    username TEXT NOT NULL CHECK (length(username) BETWEEN 1 AND 64),
    kind TEXT NOT NULL CHECK (kind IN ('password', 'private_key')),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    UNIQUE (owner_id, id)
) STRICT;

CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    host TEXT NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    group_name TEXT NOT NULL CHECK (length(group_name) <= 64),
    tags_json TEXT NOT NULL CHECK (json_type(tags_json) = 'array' AND json_array_length(tags_json) <= 16),
    identity_id TEXT,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991),
    FOREIGN KEY (owner_id, identity_id) REFERENCES identities(owner_id, id)
) STRICT;
CREATE INDEX devices_by_owner ON devices(owner_id, id);
CREATE INDEX devices_by_identity ON devices(owner_id, identity_id);
