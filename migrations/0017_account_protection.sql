-- The private factor store is managed inside Server and has a distinct key
-- outside the account database. The marker prevents a silent key change.
CREATE TABLE factor_key (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    verifier BLOB NOT NULL CHECK(length(verifier)=32)
) STRICT;
CREATE TABLE factor_setup (
    owner_id TEXT PRIMARY KEY REFERENCES address_profiles(owner_id) ON DELETE CASCADE,
    session_hash BLOB NOT NULL REFERENCES browser_sessions(token_hash) ON DELETE CASCADE,
    challenge TEXT NOT NULL UNIQUE,
    secret BLOB NOT NULL CHECK(length(secret)=48),
    issued_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5)
) STRICT;
CREATE TABLE account_factors (
    owner_id TEXT PRIMARY KEY REFERENCES address_profiles(owner_id) ON DELETE CASCADE,
    secret BLOB NOT NULL CHECK(length(secret)=48),
    bound_at INTEGER NOT NULL,
    last_step INTEGER NOT NULL CHECK(last_step>=0)
) STRICT;
CREATE TABLE recovery_batches (
    owner_id TEXT PRIMARY KEY REFERENCES account_factors(owner_id) ON DELETE CASCADE,
    id TEXT NOT NULL UNIQUE,
    session_hash BLOB REFERENCES browser_sessions(token_hash) ON DELETE SET NULL,
    issued_at INTEGER NOT NULL,
    tag BLOB CHECK(tag IS NULL OR length(tag)=32),
    failures INTEGER NOT NULL DEFAULT 0 CHECK(failures BETWEEN 0 AND 5),
    confirmed_at INTEGER,
    CHECK((confirmed_at IS NULL AND tag IS NOT NULL) OR
          (confirmed_at IS NOT NULL AND tag IS NULL AND session_hash IS NULL AND confirmed_at>=issued_at))
) STRICT;
CREATE TABLE recovery_codes (
    batch_id TEXT NOT NULL REFERENCES recovery_batches(id) ON DELETE CASCADE,
    tag BLOB NOT NULL CHECK(length(tag)=32),
    used_at INTEGER,
    PRIMARY KEY(batch_id,tag)
) STRICT;
-- This record proves that the session passed a second factor. All operations
-- must still check live account, ownership and mailbox permissions.
CREATE TABLE mail_unlocks (
    session_hash BLOB PRIMARY KEY REFERENCES browser_sessions(token_hash) ON DELETE CASCADE,
    batch_id TEXT NOT NULL REFERENCES recovery_batches(id) ON DELETE CASCADE,
    verified_at INTEGER NOT NULL
) STRICT;
CREATE INDEX unlocks_by_batch ON mail_unlocks(batch_id);
CREATE INDEX factor_setup_issued ON factor_setup(issued_at);
