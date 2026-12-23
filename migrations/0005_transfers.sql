-- A task is never an interactive session. Its admission key and exact
-- canonical Create survive a lost HTTP reply. Only a live allocation needs
-- the rest of the Grant for crash recovery. No ticket or ticket verifier is
-- durable. The authority drops every lease before accepting new work.
CREATE TABLE transfer_tasks (
    transfer_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES accounts(id),
    login_hash BLOB NOT NULL CHECK(length(login_hash)=32),
    operation_hash BLOB NOT NULL CHECK(length(operation_hash)=32),
    request BLOB NOT NULL CHECK(length(request) BETWEEN 1 AND 16384),
    device_id TEXT NOT NULL,
    device_version INTEGER NOT NULL CHECK(device_version BETWEEN 1 AND 9007199254740991),
    identity_id TEXT NOT NULL,
    identity_version INTEGER NOT NULL CHECK(identity_version BETWEEN 1 AND 9007199254740991),
    relay_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    allocation BLOB CHECK(length(allocation) BETWEEN 1 AND 16384),
    status BLOB NOT NULL CHECK(length(status) BETWEEN 1 AND 16384),
    created_at INTEGER NOT NULL,
    redeemed_at INTEGER,
    completed_at INTEGER,
    CHECK((completed_at IS NULL) = (allocation IS NOT NULL)),
    UNIQUE(owner_id, operation_hash)
) STRICT;
CREATE INDEX transfer_live ON transfer_tasks(transfer_id) WHERE completed_at IS NULL;
