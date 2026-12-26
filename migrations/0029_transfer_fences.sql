-- A negative decision is scoped to a still-authenticated login. Once the
-- login is retired its in-flight requests cannot pass the transaction gate.
CREATE TABLE transfer_fences (
    owner_id TEXT NOT NULL REFERENCES accounts(id),
    login_hash BLOB NOT NULL REFERENCES browser_sessions(token_hash) ON DELETE CASCADE,
    operation_hash BLOB NOT NULL CHECK(length(operation_hash)=32),
    request_digest BLOB NOT NULL CHECK(length(request_digest)=32),
    PRIMARY KEY(login_hash,operation_hash),
    UNIQUE(owner_id,operation_hash)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER transfer_no_late_create BEFORE INSERT ON transfer_tasks
    WHEN EXISTS(SELECT 1 FROM transfer_fences WHERE owner_id=NEW.owner_id
                AND operation_hash=NEW.operation_hash)
    BEGIN SELECT RAISE(ABORT,'closed transfer intent'); END;
CREATE TRIGGER transfer_no_false_absence BEFORE INSERT ON transfer_fences
    WHEN NOT EXISTS(SELECT 1 FROM browser_sessions WHERE token_hash=NEW.login_hash AND owner_id=NEW.owner_id)
        OR EXISTS(SELECT 1 FROM transfer_tasks WHERE owner_id=NEW.owner_id AND operation_hash=NEW.operation_hash)
    BEGIN SELECT RAISE(ABORT,'existing transfer intent'); END;
