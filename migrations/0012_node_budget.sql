-- Expand the closed event vocabulary without losing old event IDs. The
-- migration runner verifies the resulting schema and commits atomically.
ALTER TABLE admin_events RENAME TO admin_events_0011;
CREATE TABLE admin_events (
    sequence INTEGER PRIMARY KEY,
    occurred_at INTEGER NOT NULL,
    actor_id TEXT REFERENCES admin_operators(id),
    action TEXT NOT NULL CHECK(action IN (
        'operator.provision','login','logout','overview','accounts.list','account.state',
        'operators.list','operator.access','audit.list','me',
        'membership.read','membership.change','membership.replay','membership.expire',
        'budget.read','budget.snapshot','budget.resume','budget.drain','budget.stop','budget.replay'
    )),
    outcome TEXT NOT NULL CHECK(outcome IN ('ok','denied','conflict','invalid')),
    subject_id TEXT,
    reason TEXT CHECK(reason IN ('security','request','review')),
    previous TEXT CHECK(length(previous) <= 32),
    current TEXT CHECK(length(current) <= 32)
) STRICT;
INSERT INTO admin_events(sequence,occurred_at,actor_id,action,outcome,subject_id,reason,previous,current)
    SELECT sequence,occurred_at,actor_id,action,outcome,subject_id,reason,previous,current
    FROM admin_events_0011;
DROP TABLE admin_events_0011;
CREATE TRIGGER admin_events_no_update BEFORE UPDATE ON admin_events BEGIN
    SELECT RAISE(ABORT,'immutable audit');
END;
CREATE TRIGGER admin_events_no_delete BEFORE DELETE ON admin_events BEGIN
    SELECT RAISE(ABORT,'immutable audit');
END;

-- The head is derived from an append-only log. Each record contains the
-- bounded policy, readings, time gates and resulting state for that revision.
-- This ledger has no dependency on the personal usage ledger or UTC months.
CREATE TABLE node_budget_events (
    revision INTEGER PRIMARY KEY CHECK(revision BETWEEN 1 AND 9007199254740991),
    relay_id TEXT NOT NULL CHECK(length(relay_id)=36),
    observed_ms INTEGER NOT NULL CHECK(observed_ms>0),
    trigger TEXT NOT NULL CHECK(trigger IN ('startup','clock','snapshot','resume','drain','stop')),
    actor_id TEXT REFERENCES admin_operators(id),
    operation_hash BLOB UNIQUE,
    command_hash BLOB,
    record TEXT NOT NULL CHECK(length(record) BETWEEN 2 AND 4096),
    CHECK((trigger IN ('startup','clock') AND actor_id IS NULL AND operation_hash IS NULL
        AND command_hash IS NULL) OR
        (trigger NOT IN ('startup','clock') AND actor_id IS NOT NULL AND operation_hash IS NOT NULL
        AND length(operation_hash)=32 AND command_hash IS NOT NULL AND length(command_hash)=32))
) STRICT;
CREATE TRIGGER node_budget_events_no_update BEFORE UPDATE ON node_budget_events BEGIN
    SELECT RAISE(ABORT,'immutable node budget event');
END;
CREATE TRIGGER node_budget_events_no_delete BEFORE DELETE ON node_budget_events BEGIN
    SELECT RAISE(ABORT,'immutable node budget event');
END;

-- An observation can advance the wall clock without changing admission.
-- Persist its high-water mark independently of the operator's CAS revision.
CREATE TABLE node_budget_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    high_ms INTEGER NOT NULL CHECK(high_ms BETWEEN 1 AND 253402300799999)
) STRICT;
CREATE TRIGGER node_budget_clock_no_replace BEFORE INSERT ON node_budget_clock
    WHEN EXISTS(SELECT 1 FROM node_budget_clock) BEGIN
    SELECT RAISE(ABORT,'node clock already armed');
END;
CREATE TRIGGER node_budget_clock_no_rollback BEFORE UPDATE ON node_budget_clock
    WHEN NEW.high_ms < OLD.high_ms BEGIN
    SELECT RAISE(ABORT,'node clock cannot go backwards');
END;
CREATE TRIGGER node_budget_clock_no_delete BEFORE DELETE ON node_budget_clock BEGIN
    SELECT RAISE(ABORT,'node clock cannot be deleted');
END;
