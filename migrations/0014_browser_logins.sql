-- Fence an in-flight password check when the owner ends other logins.
-- Administrative changes have their own separate revision.
ALTER TABLE accounts ADD COLUMN login_epoch INTEGER NOT NULL DEFAULT 1
    CHECK (login_epoch BETWEEN 1 AND 9007199254740991);

-- Login IDs are public resource names. A cookie, its hash and the CSRF
-- secret never double as an object identifier. Metadata follows the exact
-- lifetime of the browser login, including account suspension and logout.
CREATE TABLE browser_login_details (
    token_hash BLOB PRIMARY KEY REFERENCES browser_sessions(token_hash) ON DELETE CASCADE,
    public_id TEXT NOT NULL UNIQUE CHECK(length(public_id)=36),
    browser TEXT NOT NULL CHECK(browser IN ('edge','firefox','chrome','safari','other')),
    platform TEXT NOT NULL CHECK(platform IN ('ios','android','windows','macos','linux','other'))
) STRICT;

-- Backfill independent UUIDv4 labels without rewriting browser_sessions:
-- in particular the existing Agent login foreign keys must survive.
INSERT INTO browser_login_details (token_hash,public_id,browser,platform)
SELECT token_hash,
       lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) ||
             '-4' || substr(hex(randomblob(2)),2) ||
             '-' || substr('89ab',1+(random() & 3),1) || substr(hex(randomblob(2)),2) ||
             '-' || hex(randomblob(6))),
       'other', 'other'
  FROM browser_sessions;

-- Keep browser expiry independent of clock adjustments used for billing.
-- A missing or decreasing observation must not reset the lifetime boundary.
CREATE TABLE browser_clock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    observed_at INTEGER NOT NULL CHECK(observed_at>=0)
) STRICT;
INSERT INTO browser_clock SELECT 1,observed_at FROM membership_clock WHERE singleton=1;
CREATE TRIGGER browser_clock_no_delete BEFORE DELETE ON browser_clock BEGIN
    SELECT RAISE(ABORT,'browser clock is required');
END;
CREATE TRIGGER browser_clock_no_reset BEFORE UPDATE ON browser_clock
    WHEN NEW.observed_at<OLD.observed_at BEGIN
    SELECT RAISE(ABORT,'browser clock cannot move backwards');
END;
CREATE TRIGGER browser_clock_no_replace BEFORE INSERT ON browser_clock
    WHEN EXISTS(SELECT 1 FROM browser_clock) BEGIN
    SELECT RAISE(ABORT,'browser clock is already initialized');
END;
