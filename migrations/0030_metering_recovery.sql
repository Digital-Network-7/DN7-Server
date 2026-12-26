-- Disconnect seeks one control. Recovery visits just the shares still at
-- risk. Do not index the accumulated orphaned, disputed or settled history.
CREATE INDEX meter_recoverable ON traffic_allocations(control_id)
    WHERE phase IN ('active','draining');
