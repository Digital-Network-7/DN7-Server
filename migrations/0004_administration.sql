-- A status revision fences a pre-suspension login even after reactivation.
ALTER TABLE accounts ADD COLUMN suspended INTEGER NOT NULL DEFAULT 0
    CHECK(suspended IN (0,1));
ALTER TABLE accounts ADD COLUMN management_version INTEGER NOT NULL DEFAULT 1
    CHECK(management_version BETWEEN 1 AND 9007199254740991);

-- Operators are enrolled offline. A user identifier never grants access.
CREATE TABLE admin_operators (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('observer','support','auditor','administrator')),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
    version INTEGER NOT NULL DEFAULT 1 CHECK(version BETWEEN 1 AND 9007199254740991),
    created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE admin_sessions (
    token_hash BLOB PRIMARY KEY CHECK(length(token_hash) = 32),
    operator_id TEXT NOT NULL REFERENCES admin_operators(id),
    revision INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL CHECK(last_seen_at >= issued_at),
    expires_at INTEGER NOT NULL CHECK(expires_at > issued_at)
) STRICT;
CREATE INDEX admin_session_operator ON admin_sessions(operator_id);
CREATE INDEX admin_session_end ON admin_sessions(expires_at);
CREATE TABLE admin_attempts (
    bucket BLOB PRIMARY KEY,
    started_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL CHECK(attempts > 0)
) STRICT;
CREATE INDEX admin_attempt_time ON admin_attempts(started_at);

-- Only bounded metadata. Record changes in their authorization transaction.
CREATE TABLE admin_events (
    sequence INTEGER PRIMARY KEY,
    occurred_at INTEGER NOT NULL,
    actor_id TEXT REFERENCES admin_operators(id),
    action TEXT NOT NULL CHECK(action IN (
        'operator.provision','login','logout','overview','accounts.list','account.state',
        'operators.list','operator.access','audit.list','me'
    )),
    outcome TEXT NOT NULL CHECK(outcome IN ('ok','denied','conflict','invalid')),
    subject_id TEXT,
    reason TEXT CHECK(reason IN ('security','request','review')),
    previous TEXT CHECK(length(previous) <= 32),
    current TEXT CHECK(length(current) <= 32)
) STRICT;
CREATE TRIGGER admin_events_no_update BEFORE UPDATE ON admin_events BEGIN
    SELECT RAISE(ABORT,'immutable audit');
END;
CREATE TRIGGER admin_events_no_delete BEFORE DELETE ON admin_events BEGIN
    SELECT RAISE(ABORT,'immutable audit');
END;
