-- Only elapsed time witnessed by this authority counts toward destructive
-- cleanup. Legacy rows start at zero without estimating their previous age.
CREATE TABLE agent_retention_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    elapsed INTEGER NOT NULL CHECK(elapsed>=0),
    last_wall INTEGER NOT NULL CHECK(last_wall>=0)
) STRICT;
INSERT INTO agent_retention_clock
    SELECT 1,0,coalesce(max(evaluated_at),0) FROM agent_monitors;

ALTER TABLE agent_observations ADD COLUMN retained_since INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agent_alerts ADD COLUMN retained_since INTEGER NOT NULL DEFAULT 0;

-- Closure can also occur on installation revocation or a policy change.
-- Start retention when the episode ends, regardless of how long it was open.
CREATE TRIGGER closed_alert_retention AFTER UPDATE OF ended_at ON agent_alerts
WHEN OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL BEGIN
    UPDATE agent_alerts
       SET retained_since=(SELECT elapsed FROM agent_retention_clock WHERE singleton=1)
     WHERE agent_id=NEW.agent_id AND serial=NEW.serial;
END;
