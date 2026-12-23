-- All issued accounts from 0001-0005 are Free. A manually inserted paid
-- account without an explicit expiry must be reviewed before this upgrade.
ALTER TABLE accounts ADD COLUMN membership_revision INTEGER NOT NULL DEFAULT 1
    CHECK(membership_revision BETWEEN 1 AND 9007199254740991);
ALTER TABLE accounts ADD COLUMN membership_started_at INTEGER NOT NULL DEFAULT 0
    CHECK(membership_started_at >= 0);
UPDATE accounts SET membership_started_at=created_at;
ALTER TABLE accounts ADD COLUMN membership_ends_at INTEGER
    CHECK((plan='free' AND membership_ends_at IS NULL) OR
          (plan IN ('pro','ultra') AND membership_ends_at IS NOT NULL
           AND membership_ends_at>membership_started_at));
CREATE INDEX membership_deadlines ON accounts(membership_ends_at)
    WHERE membership_ends_at IS NOT NULL;

-- A single durable observation prevents a backward wall-clock adjustment
-- from reopening an expired period or granting an overlapping entitlement.
CREATE TABLE membership_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    observed_at INTEGER NOT NULL CHECK(observed_at >= 0)
) STRICT;
INSERT INTO membership_clock VALUES(1,0);

-- Successful operator decisions only. Each key is permanently bound to the
-- authenticated actor, target, expected revision and canonical request.
CREATE TABLE membership_changes (
    operation_hash BLOB PRIMARY KEY CHECK(length(operation_hash)=32),
    actor_id TEXT NOT NULL REFERENCES admin_operators(id),
    account_id TEXT NOT NULL REFERENCES accounts(id),
    expected_revision INTEGER NOT NULL CHECK(expected_revision>0),
    command TEXT NOT NULL CHECK(command IN ('grant','replace','end')),
    reason TEXT NOT NULL CHECK(reason IN ('security','request','review')),
    previous_plan TEXT NOT NULL CHECK(previous_plan IN ('free','pro','ultra')),
    previous_start INTEGER NOT NULL,
    previous_end INTEGER,
    plan TEXT NOT NULL CHECK(plan IN ('free','pro','ultra')),
    starts_at INTEGER NOT NULL,
    ends_at INTEGER,
    revision INTEGER NOT NULL CHECK(revision=expected_revision+1),
    CHECK((plan='free' AND ends_at IS NULL) OR
          (plan IN ('pro','ultra') AND ends_at IS NOT NULL AND ends_at>starts_at)),
    UNIQUE(account_id, revision)
) STRICT;
CREATE TRIGGER membership_changes_no_update BEFORE UPDATE ON membership_changes BEGIN
    SELECT RAISE(ABORT,'immutable membership decision');
END;
CREATE TRIGGER membership_changes_no_delete BEFORE DELETE ON membership_changes BEGIN
    SELECT RAISE(ABORT,'immutable membership decision');
END;

-- Expand the closed event vocabulary without losing old event IDs. The
-- migration runner verifies the resulting schema and commits atomically.
ALTER TABLE admin_events RENAME TO admin_events_0004;
CREATE TABLE admin_events (
    sequence INTEGER PRIMARY KEY,
    occurred_at INTEGER NOT NULL,
    actor_id TEXT REFERENCES admin_operators(id),
    action TEXT NOT NULL CHECK(action IN (
        'operator.provision','login','logout','overview','accounts.list','account.state',
        'operators.list','operator.access','audit.list','me',
        'membership.read','membership.change','membership.replay','membership.expire'
    )),
    outcome TEXT NOT NULL CHECK(outcome IN ('ok','denied','conflict','invalid')),
    subject_id TEXT,
    reason TEXT CHECK(reason IN ('security','request','review')),
    previous TEXT CHECK(length(previous) <= 32),
    current TEXT CHECK(length(current) <= 32)
) STRICT;
INSERT INTO admin_events(sequence,occurred_at,actor_id,action,outcome,subject_id,reason,previous,current)
    SELECT sequence,occurred_at,actor_id,action,outcome,subject_id,reason,previous,current
    FROM admin_events_0004;
DROP TABLE admin_events_0004;
CREATE TRIGGER admin_events_no_update BEFORE UPDATE ON admin_events BEGIN
    SELECT RAISE(ABORT,'immutable audit');
END;
CREATE TRIGGER admin_events_no_delete BEFORE DELETE ON admin_events BEGIN
    SELECT RAISE(ABORT,'immutable audit');
END;
