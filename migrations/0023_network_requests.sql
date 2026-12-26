-- An owner may ask a bound Agent to review a private network. Neither this
-- record nor a successful carrier receipt grants membership or forwards data.
CREATE TABLE network_requests (
    network_id TEXT NOT NULL REFERENCES private_networks(id),
    agent_id TEXT NOT NULL REFERENCES agent_bindings(agent_id),
    relay_id TEXT REFERENCES route_partitions(relay_id),
    created_at INTEGER NOT NULL CHECK(created_at>0),
    PRIMARY KEY(network_id,agent_id)
) STRICT;
CREATE INDEX network_request_device ON network_requests(agent_id);
CREATE INDEX network_request_carrier ON network_requests(relay_id,network_id);
CREATE INDEX network_replay ON network_deliveries(relay_id,network_id);

CREATE TRIGGER network_request_owner BEFORE INSERT ON network_requests
WHEN NEW.relay_id IS NULL OR EXISTS(
    SELECT 1 FROM route_retirements WHERE relay_id=NEW.relay_id AND retired=1
) OR NOT EXISTS(
    SELECT 1 FROM private_networks n
    JOIN agent_bindings a ON a.owner_id=n.owner_id AND a.agent_id=NEW.agent_id
    JOIN route_partitions p ON p.relay_id=NEW.relay_id AND p.region=n.region
    WHERE n.id=NEW.network_id AND n.state='eligible' AND n.disabled=0
        AND n.deleted_at IS NULL AND a.revoked_at IS NULL
) BEGIN
    SELECT RAISE(ABORT,'invalid network request');
END;
CREATE TRIGGER network_request_binding BEFORE UPDATE ON network_requests
WHEN NEW.network_id<>OLD.network_id OR NEW.agent_id<>OLD.agent_id OR NEW.created_at<>OLD.created_at
 OR EXISTS(SELECT 1 FROM route_retirements WHERE relay_id=NEW.relay_id AND retired=1)
 OR (NEW.relay_id IS NOT NULL AND NOT EXISTS(
    SELECT 1 FROM private_networks n JOIN route_partitions p ON n.region=p.region
    WHERE n.id=NEW.network_id AND p.relay_id=NEW.relay_id AND n.deleted_at IS NULL
 )) BEGIN
    SELECT RAISE(ABORT,'invalid carrier change');
END;

-- Each effective change invalidates earlier decisions. network_transition
-- supersedes the old carriers' pending heads inside the same transaction.
CREATE TRIGGER network_request_added AFTER INSERT ON network_requests BEGIN
    UPDATE private_networks SET revision=revision+1 WHERE id=NEW.network_id;
    INSERT INTO network_deliveries(network_id,relay_id,revision,retry_at)
        SELECT id,NEW.relay_id,revision,0 FROM private_networks WHERE id=NEW.network_id
        ON CONFLICT(network_id,relay_id) DO NOTHING;
    UPDATE network_profiles SET revision=revision+1
        WHERE owner_id=(SELECT owner_id FROM private_networks WHERE id=NEW.network_id);
END;
CREATE TRIGGER network_request_moved AFTER UPDATE OF relay_id ON network_requests
WHEN NEW.relay_id IS NOT OLD.relay_id BEGIN
    UPDATE private_networks SET revision=revision+1 WHERE id=NEW.network_id;
    INSERT INTO network_deliveries(network_id,relay_id,revision,retry_at)
        SELECT id,NEW.relay_id,revision,0 FROM private_networks
        WHERE id=NEW.network_id AND NEW.relay_id IS NOT NULL
        ON CONFLICT(network_id,relay_id) DO NOTHING;
    UPDATE network_profiles SET revision=revision+1
        WHERE owner_id=(SELECT owner_id FROM private_networks WHERE id=NEW.network_id);
END;
CREATE TRIGGER network_request_removed AFTER DELETE ON network_requests
WHEN EXISTS(SELECT 1 FROM private_networks WHERE id=OLD.network_id AND deleted_at IS NULL) BEGIN
    UPDATE private_networks SET revision=revision+1 WHERE id=OLD.network_id;
    UPDATE network_profiles SET revision=revision+1
        WHERE owner_id=(SELECT owner_id FROM private_networks WHERE id=OLD.network_id);
END;

-- Never carry a membership review across replacement credentials or deletion.
CREATE TRIGGER network_agent_retired AFTER UPDATE OF revoked_at ON agent_bindings
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL BEGIN
    DELETE FROM network_requests WHERE agent_id=NEW.agent_id;
END;
CREATE TRIGGER network_deleted AFTER UPDATE OF deleted_at ON private_networks
WHEN NEW.deleted_at IS NOT NULL BEGIN
    DELETE FROM network_requests WHERE network_id=NEW.id;
END;
CREATE TRIGGER network_carrier_retired AFTER UPDATE OF retired ON route_retirements
WHEN NEW.retired=1 AND OLD.retired=0 BEGIN
    UPDATE network_requests SET relay_id=NULL WHERE relay_id=NEW.relay_id;
END;
CREATE TRIGGER network_already_retired AFTER INSERT ON route_retirements
WHEN NEW.retired=1 BEGIN
    UPDATE network_requests SET relay_id=NULL WHERE relay_id=NEW.relay_id;
END;
