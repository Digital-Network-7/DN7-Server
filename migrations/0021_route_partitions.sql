-- Keep an authenticated standby ID within its configured routing partition,
-- even if another deployment later removes that profile. This operator
-- setting is not evidence of an Agent's private-network egress location.
CREATE TABLE route_partitions (
    relay_id TEXT PRIMARY KEY CHECK(length(relay_id)=36),
    region TEXT NOT NULL CHECK(region IN ('mainland','overseas'))
) STRICT;
CREATE TRIGGER route_partition_immutable BEFORE UPDATE ON route_partitions BEGIN
    SELECT RAISE(ABORT,'relay partition is immutable');
END;
CREATE TRIGGER route_partition_durable BEFORE DELETE ON route_partitions BEGIN
    SELECT RAISE(ABORT,'relay partition cannot be forgotten');
END;
