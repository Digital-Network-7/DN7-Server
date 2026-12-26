-- Historical recording requires the owner's explicit, versioned consent
-- and a separate Agent installation that opted into local metric sampling.
CREATE TABLE agent_monitors (
    agent_id TEXT PRIMARY KEY REFERENCES agent_bindings(agent_id),
    next_alert INTEGER NOT NULL DEFAULT 1 CHECK(next_alert>0),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 2 AND 9007199254740991),
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    cpu_percent INTEGER NOT NULL CHECK(cpu_percent BETWEEN 1 AND 100),
    memory_percent INTEGER NOT NULL CHECK(memory_percent BETWEEN 1 AND 100),
    disk_percent INTEGER NOT NULL CHECK(disk_percent BETWEEN 1 AND 100),
    -- Reject new samples and configuration older than a recorded deadline.
    evaluated_at INTEGER NOT NULL CHECK(evaluated_at>0),
    last_heartbeat INTEGER CHECK(last_heartbeat>0),
    last_sample INTEGER CHECK(last_sample>0),
    heartbeat_due INTEGER CHECK(heartbeat_due>0),
    sample_due INTEGER CHECK(sample_due>0),
    CHECK(last_heartbeat IS NULL OR last_heartbeat<=evaluated_at),
    CHECK(enabled=1 OR (heartbeat_due IS NULL AND sample_due IS NULL)),
    CHECK(last_sample IS NULL OR (last_heartbeat IS NOT NULL AND last_sample<=last_heartbeat))
) STRICT;
CREATE INDEX monitor_heartbeat_due ON agent_monitors(heartbeat_due) WHERE heartbeat_due IS NOT NULL;
CREATE INDEX monitor_sample_due ON agent_monitors(sample_due) WHERE sample_due IS NOT NULL;

-- At most one point per installation per 20 seconds. Time comes from the
-- authority. U64 network rates and interval byte counts never use floats.
CREATE TABLE agent_observations (
    agent_id TEXT NOT NULL REFERENCES agent_monitors(agent_id),
    observed_at INTEGER NOT NULL CHECK(observed_at>0),
    cpu_bp INTEGER CHECK(cpu_bp BETWEEN 0 AND 10000),
    memory_bp INTEGER NOT NULL CHECK(memory_bp BETWEEN 0 AND 10000),
    disk_bp INTEGER NOT NULL CHECK(disk_bp BETWEEN 0 AND 10000),
    receive_bps TEXT CHECK(length(receive_bps) BETWEEN 1 AND 20),
    send_bps TEXT CHECK(length(send_bps) BETWEEN 1 AND 20),
    interval_start INTEGER CHECK(interval_start>0 AND observed_at-interval_start BETWEEN 20 AND 60),
    received TEXT CHECK(length(received) BETWEEN 1 AND 20),
    sent TEXT CHECK(length(sent) BETWEEN 1 AND 20),
    CHECK((received IS NULL)=(interval_start IS NULL) AND (sent IS NULL)=(interval_start IS NULL)),
    PRIMARY KEY(agent_id,observed_at)
) STRICT;
CREATE INDEX observation_expiry ON agent_observations(observed_at);

CREATE TABLE agent_alerts (
    serial INTEGER NOT NULL CHECK(serial>0),
    agent_id TEXT NOT NULL REFERENCES agent_monitors(agent_id),
    kind TEXT NOT NULL CHECK(kind IN ('offline','no_data','cpu','memory','disk')),
    started_at INTEGER NOT NULL CHECK(started_at>0),
    ended_at INTEGER CHECK(ended_at>=started_at),
    outcome TEXT CHECK(outcome IN ('recovered','rules_changed','disabled','offline','revoked')),
    threshold_percent INTEGER CHECK(threshold_percent BETWEEN 1 AND 100),
    observed_bp INTEGER CHECK(observed_bp BETWEEN 0 AND 10000),
    PRIMARY KEY(agent_id,serial),
    CHECK((ended_at IS NULL)=(outcome IS NULL)),
    CHECK((kind IN ('offline','no_data'))=(threshold_percent IS NULL)),
    CHECK((threshold_percent IS NULL)=(observed_bp IS NULL))
) STRICT;
CREATE UNIQUE INDEX active_agent_alert ON agent_alerts(agent_id,kind) WHERE ended_at IS NULL;
-- Cursor values are local to the installation, even after pruning.
CREATE TRIGGER increment_agent_alert AFTER INSERT ON agent_alerts BEGIN
    UPDATE agent_monitors SET next_alert=next_alert+1 WHERE agent_id=NEW.agent_id;
END;
CREATE INDEX alert_expiry ON agent_alerts(ended_at) WHERE ended_at IS NOT NULL;

-- A replacement installation never inherits monitoring consent or samples.
-- Retired installations lose API visibility immediately and age out normally.
CREATE TRIGGER retire_agent_monitor AFTER UPDATE OF revoked_at ON agent_bindings
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
    UPDATE agent_monitors SET enabled=0,heartbeat_due=NULL,sample_due=NULL
        WHERE agent_id=NEW.agent_id AND enabled=1;
    UPDATE agent_alerts SET ended_at=max(started_at,NEW.revoked_at),outcome='revoked'
        WHERE agent_id=NEW.agent_id AND ended_at IS NULL;
END;
