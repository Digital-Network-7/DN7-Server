-- Persist a single high-water mark per immutable installation. All sockets,
-- verifiers, credentials and live leases stay in the owning Server process.
CREATE TABLE agent_routes (
    installation_id TEXT PRIMARY KEY REFERENCES agent_bindings(installation_id),
    route_id TEXT NOT NULL UNIQUE,
    route_epoch TEXT NOT NULL CHECK (
        length(route_epoch) BETWEEN 1 AND 20 AND
        substr(route_epoch,1,1) <> '0' AND route_epoch NOT GLOB '*[^0-9]*' AND
        (length(route_epoch)<20 OR route_epoch<='18446744073709551615')
    ),
    phase TEXT NOT NULL CHECK (phase IN ('assigned','redeemed','ready','stopped'))
) STRICT;
