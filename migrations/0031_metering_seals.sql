-- Multiple open groups can still change independently. Give the entire
-- newly frozen prefix an identity at the instant the writer closes it.
CREATE TABLE meter_archive_seals (
    through_event INTEGER PRIMARY KEY CHECK(through_event>0),
    seal_id BLOB NOT NULL CHECK(length(seal_id)=16 AND seal_id<>zeroblob(16))
) STRICT, WITHOUT ROWID;

CREATE TRIGGER meter_seal_append BEFORE INSERT ON meter_archive_seals
    WHEN NEW.through_event IS NOT (SELECT sealed_through FROM meter_archive_source WHERE singleton=1)
      OR NEW.through_event<=coalesce((SELECT max(through_event) FROM meter_archive_seals),0)
      OR NOT EXISTS(SELECT 1 FROM meter_archive_events WHERE event_id=NEW.through_event) BEGIN
    SELECT RAISE(ABORT,'invalid meter archive seal');
END;
CREATE TRIGGER meter_seal_no_update BEFORE UPDATE ON meter_archive_seals BEGIN
    SELECT RAISE(ABORT,'immutable meter archive seal');
END;
CREATE TRIGGER meter_seal_no_delete BEFORE DELETE ON meter_archive_seals BEGIN
    SELECT RAISE(ABORT,'immutable meter archive seal');
END;

-- An upgrade can identify its own existing prefix, never a prior branch.
-- It cannot authorize continuation of an old archive that lacks a seal.
INSERT INTO meter_archive_seals(through_event,seal_id)
    SELECT sealed_through,randomblob(16) FROM meter_archive_source WHERE sealed_through>0;

CREATE TRIGGER meter_seal_prefix AFTER UPDATE OF sealed_through ON meter_archive_source
    WHEN NEW.sealed_through>OLD.sealed_through BEGIN
    SELECT RAISE(ABORT,'missing meter archive seal')
        WHERE OLD.sealed_through<>coalesce((SELECT max(through_event) FROM meter_archive_seals),0);
    INSERT INTO meter_archive_seals(through_event,seal_id) VALUES(NEW.sealed_through,randomblob(16));
END;
