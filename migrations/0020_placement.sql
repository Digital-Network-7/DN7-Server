-- Only validated logical IDs and timestamps survive a control generation.
-- Replacing an installation can preserve a device. It cannot preserve a slot,
-- challenge, ticket, connection identity or forwarding authority.
CREATE TABLE device_placements (
    device_id TEXT PRIMARY KEY CHECK(length(device_id)=36),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
    current_id TEXT NOT NULL CHECK(length(current_id)=36),
    current_end INTEGER CHECK(current_end BETWEEN 1 AND 253402300799),
    successor_id TEXT CHECK(length(successor_id)=36),
    successor_end INTEGER CHECK(successor_end BETWEEN 1 AND 253402300799),
    CHECK(successor_id IS NULL OR (current_end IS NOT NULL AND current_id<>successor_id)),
    CHECK(successor_end IS NULL OR (successor_id IS NOT NULL AND successor_end>current_end))
) STRICT;
CREATE TRIGGER placement_revision BEFORE UPDATE ON device_placements
    WHEN NEW.device_id<>OLD.device_id OR NEW.revision<>OLD.revision+1 BEGIN
    SELECT RAISE(ABORT,'invalid placement revision');
END;

-- A configuration rollback cannot reopen a retired identity. Once published
-- the deadline can only move earlier. Replacements use a new Relay ID.
CREATE TABLE route_retirements (
    relay_id TEXT PRIMARY KEY CHECK(length(relay_id)=36),
    expires_at INTEGER NOT NULL CHECK(expires_at BETWEEN 1 AND 253402300799),
    retired INTEGER NOT NULL CHECK(retired IN (0,1))
) STRICT;
CREATE TRIGGER retirement_monotone BEFORE UPDATE ON route_retirements
    WHEN NEW.relay_id<>OLD.relay_id OR NEW.expires_at>OLD.expires_at OR NEW.retired<OLD.retired BEGIN
    SELECT RAISE(ABORT,'invalid retirement change');
END;
