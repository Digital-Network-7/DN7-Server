-- DN7 addresses are not inferred from legacy, unverified account emails.
-- A mailbox and all grants belong to the immutable account id.
CREATE TABLE address_profiles (
    owner_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    recovery_email TEXT NOT NULL UNIQUE CHECK(length(recovery_email) BETWEEN 3 AND 254),
    verified_at INTEGER NOT NULL CHECK(verified_at >= 0),
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision BETWEEN 1 AND 9007199254740991),
    spent_year INTEGER CHECK(spent_year BETWEEN 1970 AND 9999),
    mini_subject BLOB UNIQUE CHECK(mini_subject IS NULL OR length(mini_subject)=32)
) STRICT;
-- One active name and at most one protected name per UID. The primary
-- key also excludes reuse across both classes.
CREATE TABLE address_claims (
    name TEXT PRIMARY KEY CHECK(length(name) BETWEEN 3 AND 32 AND lower(name)=name),
    owner_id TEXT NOT NULL REFERENCES address_profiles(owner_id) ON DELETE CASCADE,
    active INTEGER NOT NULL CHECK(active IN (0,1)),
    expires_at INTEGER,
    restorable INTEGER NOT NULL CHECK(restorable IN (0,1)),
    UNIQUE(owner_id,active),
    CHECK((active=1 AND expires_at IS NULL AND restorable=0) OR
          (active=0 AND expires_at IS NOT NULL AND expires_at>0))
) STRICT;
CREATE INDEX address_expiry ON address_claims(expires_at) WHERE active=0;
CREATE TABLE address_history (
    serial INTEGER PRIMARY KEY,
    owner_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('register','rename','restore','release')),
    name TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    UNIQUE(owner_id,revision,action)
) STRICT;
CREATE TRIGGER address_history_no_update BEFORE UPDATE ON address_history BEGIN
    SELECT RAISE(ABORT,'address history is append only');
END;
CREATE TRIGGER address_history_no_delete BEFORE DELETE ON address_history BEGIN
    SELECT RAISE(ABORT,'address history is append only');
END;

-- Only keyed verification tags are persisted. An unconfirmed challenge
-- never reserves a public name. The delivery channel is separate.
CREATE TABLE signup_challenges (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    recovery_email TEXT NOT NULL,
    mini_subject BLOB CHECK(mini_subject IS NULL OR length(mini_subject)=32),
    -- Tag authenticates the six digits, then the one-time completion grant.
    proof_tag BLOB NOT NULL CHECK(length(proof_tag)=32),
    verified INTEGER NOT NULL DEFAULT 0 CHECK(verified IN (0,1)),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5)
) STRICT;
CREATE INDEX signup_expiry ON signup_challenges(expires_at);
CREATE INDEX signup_recovery ON signup_challenges(recovery_email,issued_at);

-- The adapter must consume single-use platform codes. Keep a second local
-- replay fence across all MiniApp actions, even during an adapter timeout.
CREATE TABLE mini_code_uses (
    code_hash BLOB PRIMARY KEY CHECK(length(code_hash)=32),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX mini_code_expiry ON mini_code_uses(expires_at);
