-- Account-month totals and instance-wide shares. Byte counters stay in
-- canonical Rust u64 values within JSON and never enter SQLite arithmetic.
CREATE TABLE traffic_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    observed_ms INTEGER NOT NULL CHECK(observed_ms>=0)
) STRICT;
INSERT INTO traffic_clock VALUES(1,0);

CREATE TABLE traffic_periods (
    owner_id TEXT NOT NULL REFERENCES accounts(id),
    period INTEGER NOT NULL CHECK(period>0),
    totals TEXT NOT NULL CHECK(json_valid(totals)),
    PRIMARY KEY(owner_id,period)
) STRICT;

CREATE TABLE traffic_allocations (
    allocation_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    period INTEGER NOT NULL,
    control_id TEXT NOT NULL,
    phase TEXT NOT NULL CHECK(phase IN ('active','draining','orphaned','conflict','settled')),
    permission TEXT NOT NULL CHECK(json_valid(permission)),
    totals TEXT NOT NULL CHECK(json_valid(totals)),
    expires_ms INTEGER NOT NULL CHECK(expires_ms>0),
    rate_until_ms INTEGER NOT NULL CHECK(rate_until_ms>0),
    receipt TEXT CHECK(receipt IS NULL OR json_valid(receipt)),
    CHECK((phase='settled')=(receipt IS NOT NULL)),
    FOREIGN KEY(owner_id,period) REFERENCES traffic_periods(owner_id,period)
) STRICT;
CREATE UNIQUE INDEX one_meter_share ON traffic_allocations(control_id,owner_id)
    WHERE phase='active';
CREATE INDEX meter_cooling ON traffic_allocations(owner_id,rate_until_ms);
CREATE INDEX meter_live ON traffic_allocations(expires_ms) WHERE phase='active';

-- A task has exactly one originating share. A final report does not release
-- the unused portion of that share to another instance.
CREATE TABLE traffic_tasks (
    id INTEGER PRIMARY KEY,
    allocation_id TEXT NOT NULL REFERENCES traffic_allocations(allocation_id),
    kind TEXT NOT NULL CHECK(kind IN ('terminal','upload','download')),
    task_id TEXT NOT NULL,
    last_report TEXT CHECK(last_report IS NULL OR json_valid(last_report)),
    complete INTEGER NOT NULL DEFAULT 0 CHECK(complete IN (0,1)),
    UNIQUE(kind,task_id)
) STRICT;
CREATE INDEX meter_tasks ON traffic_tasks(allocation_id,complete);

-- Keep a compact, immutable proof for replay of any earlier report. A
-- sequence is exactly eight big-endian bytes, including values above i64.
CREATE TABLE traffic_receipts (
    task INTEGER NOT NULL REFERENCES traffic_tasks(id),
    sequence BLOB NOT NULL CHECK(length(sequence)=8),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    PRIMARY KEY(task,sequence)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER meter_receipts_no_update BEFORE UPDATE ON traffic_receipts BEGIN
    SELECT RAISE(ABORT,'immutable metering receipt');
END;
CREATE TRIGGER meter_receipts_no_delete BEFORE DELETE ON traffic_receipts BEGIN
    SELECT RAISE(ABORT,'immutable metering receipt');
END;

-- Replaying an authenticated renewal cannot purchase another sixty seconds.
CREATE TABLE traffic_renewals (
    control_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    allocation_id TEXT NOT NULL REFERENCES traffic_allocations(allocation_id),
    expires_ms INTEGER NOT NULL CHECK(expires_ms>0),
    PRIMARY KEY(control_id,request_id)
) STRICT, WITHOUT ROWID;

-- Administrative changes and normal membership expiry fence related shares
-- inside the very transaction that changes the underlying authority.
CREATE TRIGGER meter_entitlement AFTER UPDATE OF suspended,membership_revision ON accounts
    WHEN NEW.suspended=1 OR NEW.membership_revision<>OLD.membership_revision BEGIN
    UPDATE traffic_allocations SET phase='draining'
        WHERE owner_id=NEW.id AND phase='active';
END;
