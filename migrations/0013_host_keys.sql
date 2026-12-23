-- Devices already have globally unique IDs. Keep the existing owner lookup
-- order and expose it as a composite parent key for owner-scoped records.
-- The migration transaction holds the write lock across both statements.
DROP INDEX devices_by_owner;
CREATE UNIQUE INDEX devices_by_owner ON devices(owner_id, id);

-- A row permanently requires an owner decision while this saved device exists.
-- Only the current review and the most recent approved comparison are retained.
CREATE TABLE host_key_reviews (
    owner_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    review_json TEXT NOT NULL CHECK (json_valid(review_json)
        AND length(CAST(review_json AS BLOB)) BETWEEN 1 AND 4096
        AND json_extract(review_json, '$.target.device_id') IS device_id
        AND json_extract(review_json, '$.source') IS 'operator'),
    version INTEGER GENERATED ALWAYS AS (json_extract(review_json, '$.version')) STORED
        NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    state TEXT GENERATED ALWAYS AS (json_extract(review_json, '$.state')) STORED
        NOT NULL CHECK (state IN ('pending', 'changed', 'trusted', 'revoked')),
    confirmed_before INTEGER NOT NULL CHECK (confirmed_before IN (0,1)
        AND (confirmed_before=1 OR state='pending')),
    PRIMARY KEY (owner_id, device_id),
    FOREIGN KEY (owner_id, device_id) REFERENCES devices(owner_id, id) ON DELETE CASCADE
) STRICT;
