-- All pre-upgrade control links are gone before the new authority can serve.
-- Preserve their identities without guessing when they closed or settled.
CREATE TABLE meter_generations (
    generation INTEGER PRIMARY KEY AUTOINCREMENT CHECK(generation>0),
    control_id TEXT NOT NULL UNIQUE,
    relay_id TEXT,
    instance_id TEXT,
    closed INTEGER NOT NULL CHECK(closed IN (0,1)),
    closed_wall INTEGER CHECK(closed_wall>=0),
    closed_elapsed INTEGER CHECK(closed_elapsed>=0),
    CHECK((closed_wall IS NULL)=(closed_elapsed IS NULL)),
    CHECK((relay_id IS NULL)=(instance_id IS NULL)),
    CHECK(closed OR (relay_id IS NOT NULL AND closed_wall IS NULL))
) STRICT;
CREATE INDEX meter_open_generations ON meter_generations(generation) WHERE closed=0;
-- The old foreign key checked allocation_id only. Preserve even an anomalous
-- control found exclusively in renewals for the reader to flag. Seek the
-- next primary key prefix once per distinct control, skipping its requests.
WITH RECURSIVE renewal_controls(id) AS (
    SELECT min(control_id) FROM traffic_renewals
    UNION ALL
    SELECT (SELECT min(control_id) FROM traffic_renewals WHERE control_id>renewal_controls.id)
    FROM renewal_controls WHERE id IS NOT NULL
)
INSERT INTO meter_generations(control_id,closed)
    SELECT control_id,1 FROM traffic_allocations
    UNION SELECT id,1 FROM renewal_controls WHERE id IS NOT NULL;
CREATE TRIGGER meter_generation_no_reuse BEFORE INSERT ON meter_generations
    WHEN EXISTS(SELECT 1 FROM meter_generations
                WHERE control_id=NEW.control_id OR generation=NEW.generation) BEGIN
    SELECT RAISE(ABORT,'meter generation already used');
END;
CREATE TRIGGER meter_generation_close_only BEFORE UPDATE ON meter_generations
    WHEN OLD.closed OR NOT NEW.closed OR NEW.generation<>OLD.generation OR
         NEW.control_id<>OLD.control_id OR NEW.relay_id IS NOT OLD.relay_id OR
         NEW.instance_id IS NOT OLD.instance_id BEGIN
    SELECT RAISE(ABORT,'immutable meter generation');
END;
CREATE TRIGGER meter_generation_no_delete BEFORE DELETE ON meter_generations BEGIN
    SELECT RAISE(ABORT,'immutable meter generation');
END;

-- A missing observation on a legacy settlement is not evidence of elapsed age.
CREATE TABLE meter_settlements (
    allocation_id TEXT PRIMARY KEY REFERENCES traffic_allocations(allocation_id),
    observed_wall INTEGER CHECK(observed_wall>=0),
    observed_elapsed INTEGER CHECK(observed_elapsed>=0),
    CHECK((observed_wall IS NULL)=(observed_elapsed IS NULL))
) STRICT, WITHOUT ROWID;
CREATE TABLE meter_retention_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    elapsed INTEGER NOT NULL CHECK(elapsed>=0),
    last_wall INTEGER NOT NULL CHECK(last_wall>=0),
    trusted INTEGER NOT NULL CHECK(trusted IN (0,1))
) STRICT;
INSERT INTO meter_retention_clock VALUES(1,0,0,0);
CREATE TRIGGER meter_elapsed_guard BEFORE UPDATE ON meter_retention_clock
    WHEN NEW.elapsed<OLD.elapsed OR NEW.last_wall<OLD.last_wall BEGIN
    SELECT RAISE(ABORT,'meter retention clock regression');
END;

-- UTC midnight in Unix seconds, NULL for undated confirmations. Preserve
-- the entire JSON object to avoid SQLite numeric conversion of unsigned bytes.
CREATE TABLE meter_daily (
    owner_id TEXT NOT NULL,
    period INTEGER NOT NULL,
    utc_day INTEGER CHECK(utc_day>=0 AND utc_day%86400=0),
    totals TEXT NOT NULL CHECK(json_valid(totals)),
    UNIQUE(owner_id,period,utc_day),
    FOREIGN KEY(owner_id,period) REFERENCES traffic_periods(owner_id,period)
) STRICT;
CREATE UNIQUE INDEX meter_undated ON meter_daily(owner_id,period) WHERE utc_day IS NULL;
INSERT INTO meter_daily(owner_id,period,utc_day,totals)
    SELECT p.owner_id,p.period,NULL,json_extract(p.totals,'$.known') FROM traffic_periods p
    WHERE json_type(p.totals,'$.known')='object' AND EXISTS(
        SELECT 1 FROM traffic_allocations a WHERE a.owner_id=p.owner_id
            AND a.period=p.period AND a.withdrawn_ms IS NULL);

-- Legacy receipts are ordered by (task,sequence). Legacy renewals are
-- ordered by (generation,request_id) via the immutable control directory.
CREATE TABLE meter_archive_source (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    source_id BLOB NOT NULL CHECK(length(source_id)=16),
    legacy_task INTEGER NOT NULL CHECK(legacy_task>=0),
    legacy_control INTEGER NOT NULL CHECK(legacy_control>=0),
    sealed_through INTEGER NOT NULL CHECK(sealed_through>=0)
) STRICT;
INSERT INTO meter_archive_source VALUES(1,randomblob(16),
    coalesce((SELECT max(id) FROM traffic_tasks),0),
    coalesce((SELECT max(generation) FROM meter_generations),0),0);

-- No per-receipt date or duplicate UUID text index. Only the last unsealed
-- group per task/share can grow. Reading a group costs at most 64 records.
CREATE TABLE meter_archive_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK(event_id>0),
    kind TEXT NOT NULL CHECK(kind IN ('receipt','renewal')),
    utc_day INTEGER CHECK(utc_day>=0 AND utc_day%86400=0),
    task INTEGER REFERENCES traffic_tasks(id),
    allocation_id TEXT REFERENCES traffic_allocations(allocation_id),
    first_sequence BLOB,
    last_sequence BLOB,
    request_ids BLOB,
    records INTEGER NOT NULL CHECK(records BETWEEN 1 AND 64),
    CHECK(CASE kind WHEN 'receipt' THEN
        task IS NOT NULL AND allocation_id IS NULL AND request_ids IS NULL
        AND first_sequence IS NOT NULL AND last_sequence IS NOT NULL
        AND length(first_sequence)=8 AND length(last_sequence)=8
        AND first_sequence<=last_sequence AND (records=1)=(first_sequence=last_sequence)
    ELSE
        task IS NULL AND allocation_id IS NOT NULL AND request_ids IS NOT NULL
        AND first_sequence IS NULL AND last_sequence IS NULL
        AND length(request_ids)=16*records
    END)
) STRICT;
CREATE INDEX meter_receipt_groups ON meter_archive_events(task) WHERE task IS NOT NULL;
CREATE INDEX meter_renewal_groups ON meter_archive_events(allocation_id) WHERE allocation_id IS NOT NULL;

CREATE TRIGGER meter_source_fence BEFORE UPDATE ON meter_archive_source
    WHEN NEW.source_id<>OLD.source_id OR NEW.legacy_task<>OLD.legacy_task OR
         NEW.legacy_control<>OLD.legacy_control OR NEW.sealed_through<OLD.sealed_through OR
         NEW.sealed_through>coalesce((SELECT max(event_id) FROM meter_archive_events),0) BEGIN
    SELECT RAISE(ABORT,'invalid meter archive boundary');
END;
CREATE TRIGGER meter_source_no_replace BEFORE INSERT ON meter_archive_source BEGIN
    SELECT RAISE(ABORT,'immutable meter archive identity');
END;
CREATE TRIGGER meter_source_no_delete BEFORE DELETE ON meter_archive_source BEGIN
    SELECT RAISE(ABORT,'immutable meter archive identity');
END;
CREATE TRIGGER meter_group_no_replace BEFORE INSERT ON meter_archive_events
    WHEN NEW.event_id>0 AND NEW.event_id<=coalesce((SELECT max(event_id) FROM meter_archive_events),0) BEGIN
    SELECT RAISE(ABORT,'meter archive group already used');
END;
CREATE TRIGGER meter_group_append_only BEFORE UPDATE ON meter_archive_events
    WHEN OLD.event_id<=(SELECT sealed_through FROM meter_archive_source WHERE singleton=1)
        OR NEW.event_id<>OLD.event_id OR NEW.kind<>OLD.kind OR NEW.utc_day IS NOT OLD.utc_day
        OR NEW.task IS NOT OLD.task OR NEW.allocation_id IS NOT OLD.allocation_id
        OR NEW.records<>OLD.records+1 OR NEW.first_sequence IS NOT OLD.first_sequence
        OR NEW.last_sequence<=OLD.last_sequence
        OR substr(NEW.request_ids,1,length(OLD.request_ids))<>OLD.request_ids BEGIN
    SELECT RAISE(ABORT,'immutable meter archive group');
END;
CREATE TRIGGER meter_group_no_delete BEFORE DELETE ON meter_archive_events BEGIN
    SELECT RAISE(ABORT,'immutable meter archive group');
END;

-- Preserve renewal identity and its original grant ceiling for online replay.
CREATE TRIGGER meter_renewals_no_update BEFORE UPDATE ON traffic_renewals BEGIN
    SELECT RAISE(ABORT,'immutable metering renewal');
END;
CREATE TRIGGER meter_renewals_no_delete BEFORE DELETE ON traffic_renewals BEGIN
    SELECT RAISE(ABORT,'immutable metering renewal');
END;
CREATE TRIGGER meter_renewals_no_replace BEFORE INSERT ON traffic_renewals
    WHEN EXISTS(SELECT 1 FROM traffic_renewals WHERE control_id=NEW.control_id
                AND request_id=NEW.request_id) BEGIN
    SELECT RAISE(ABORT,'immutable metering renewal');
END;
CREATE TRIGGER meter_receipts_no_replace BEFORE INSERT ON traffic_receipts
    WHEN EXISTS(SELECT 1 FROM traffic_receipts WHERE task=NEW.task AND sequence=NEW.sequence) BEGIN
    SELECT RAISE(ABORT,'immutable metering receipt');
END;
