-- One inventory revision serializes changes from all clients of an account.
-- Creation order survives name changes, membership changes and restarts.
CREATE TABLE network_profiles (
    owner_id TEXT PRIMARY KEY REFERENCES accounts(id),
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision BETWEEN 1 AND 9007199254740991),
    next_notice INTEGER CHECK(next_notice>=0)
) STRICT;
CREATE INDEX network_notice_time ON network_profiles(next_notice) WHERE next_notice IS NOT NULL;

CREATE TABLE private_networks (
    serial INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL REFERENCES network_profiles(owner_id),
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 48),
    name_key TEXT NOT NULL,
    region TEXT NOT NULL CHECK(region IN ('mainland','overseas')),
    created_at INTEGER NOT NULL CHECK(created_at>0),
    keep_rank INTEGER CHECK(keep_rank>0),
    state TEXT NOT NULL CHECK(state IN ('eligible','frozen_region','frozen_limit','deleted')),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
    disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1)),
    deleted_at INTEGER CHECK(deleted_at>=created_at),
    CHECK((state='deleted')=(deleted_at IS NOT NULL))
) STRICT;
CREATE INDEX networks_by_owner ON private_networks(owner_id,serial) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX network_names ON private_networks(owner_id,name_key) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX network_order ON private_networks(owner_id,keep_rank) WHERE deleted_at IS NULL;
CREATE TRIGGER network_region_immutable BEFORE UPDATE OF id,region,owner_id,serial,created_at
    ON private_networks BEGIN SELECT RAISE(ABORT,'fixed private network identity'); END;

-- Membership updates and revocations are reconciled before the writer commits.
CREATE TABLE network_changes (
    owner_id TEXT PRIMARY KEY REFERENCES network_profiles(owner_id)
) STRICT;
CREATE TRIGGER network_on_membership AFTER UPDATE OF membership_revision,suspended ON accounts
WHEN (NEW.membership_revision<>OLD.membership_revision OR NEW.suspended<>OLD.suspended)
  AND EXISTS(SELECT 1 FROM network_profiles p WHERE p.owner_id=NEW.id) BEGIN
    INSERT INTO network_changes VALUES(NEW.id) ON CONFLICT DO NOTHING;
END;

-- One notice at the nearest due milestone per membership. The affected list
-- is calculated on access so a newly selected retention order stays current.
CREATE TABLE network_notices (
    owner_id TEXT NOT NULL REFERENCES network_profiles(owner_id),
    membership_revision INTEGER NOT NULL,
    days INTEGER NOT NULL CHECK(days IN (7,3,1)),
    issued_at INTEGER NOT NULL,
    PRIMARY KEY(owner_id,membership_revision,days)
) STRICT;

-- Keep one current delivery per authenticated carrier, with monotone receipts.
-- A new head supersedes every outstanding request for an older revision.
CREATE TABLE network_deliveries (
    network_id TEXT NOT NULL REFERENCES private_networks(id),
    relay_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK(acknowledged BETWEEN 0 AND revision),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
    retry_at INTEGER NOT NULL CHECK(retry_at>=0),
    PRIMARY KEY(network_id,relay_id)
) STRICT;
CREATE INDEX network_retry ON network_deliveries(relay_id,retry_at) WHERE acknowledged<revision;
CREATE TRIGGER network_transition AFTER UPDATE OF revision ON private_networks
WHEN NEW.revision>OLD.revision BEGIN
    UPDATE network_deliveries SET revision=NEW.revision,attempts=0,retry_at=0
    WHERE network_id=NEW.id;
END;
CREATE TRIGGER network_version BEFORE UPDATE OF state,disabled,revision ON private_networks
WHEN NEW.revision<>OLD.revision+1 OR OLD.deleted_at IS NOT NULL BEGIN
    SELECT RAISE(ABORT,'stale private network version');
END;
