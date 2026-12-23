-- A withdrawn, never-sent task is no evidence of usage. The browser reads
-- a bounded month range and validates reservations only against open shares.
CREATE INDEX traffic_month_evidence ON traffic_allocations(owner_id,period)
    WHERE withdrawn_ms IS NULL;
CREATE INDEX traffic_month_open ON traffic_allocations(owner_id,period)
    WHERE withdrawn_ms IS NULL AND phase<>'settled';
