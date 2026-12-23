-- A metered data directory cannot silently launch an unmetered data plane.
-- Existing account-only and operator maintenance remain possible.
ALTER TABLE traffic_clock ADD COLUMN required INTEGER NOT NULL DEFAULT 0
    CHECK(required IN (0,1));
UPDATE traffic_clock SET required=1 WHERE EXISTS(SELECT 1 FROM traffic_periods);
CREATE TRIGGER meter_mode_guard BEFORE UPDATE ON traffic_clock
    WHEN NEW.required<OLD.required OR NEW.observed_ms<OLD.observed_ms BEGIN
    SELECT RAISE(ABORT,'meter clock or mode regression');
END;

-- Only a locally proven, never-polled first grant may be withdrawn.
-- Preserve its identity as a tombstone. A missing, lost or partial response
-- is never evidence that a write did not happen.
ALTER TABLE traffic_tasks ADD COLUMN withdrawn_ms INTEGER
    CHECK(withdrawn_ms IS NULL OR (withdrawn_ms>0 AND complete=0 AND last_report IS NULL));
ALTER TABLE traffic_tasks ADD COLUMN max_bytes BLOB
    CHECK(max_bytes IS NULL OR length(max_bytes)=8);
ALTER TABLE traffic_allocations ADD COLUMN withdrawn_ms INTEGER
    CHECK(withdrawn_ms IS NULL OR (withdrawn_ms>0 AND phase='orphaned'));
CREATE TRIGGER meter_task_binding BEFORE UPDATE OF allocation_id,kind,task_id,max_bytes ON traffic_tasks
    BEGIN SELECT RAISE(ABORT,'immutable metering task'); END;
CREATE TRIGGER meter_task_withdrawal BEFORE UPDATE OF withdrawn_ms ON traffic_tasks
    WHEN OLD.withdrawn_ms IS NOT NULL BEGIN SELECT RAISE(ABORT,'withdrawal already recorded'); END;
CREATE INDEX meter_open_renewals ON traffic_renewals(allocation_id);
