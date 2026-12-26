-- A new external mailbox must never acquire authority by passage of time.
-- Short challenges die with their session or process. Only a verified
-- request survives a browser sign-out and can reach the final review.
CREATE TABLE auxiliary_changes (
    owner_id TEXT PRIMARY KEY REFERENCES address_profiles(owner_id) ON DELETE CASCADE,
    request_id TEXT NOT NULL UNIQUE,
    batch_id TEXT NOT NULL REFERENCES recovery_batches(id) ON DELETE CASCADE,
    destination TEXT NOT NULL CHECK(length(destination) BETWEEN 3 AND 254),
    created_at INTEGER NOT NULL CHECK(created_at>0),
    notified_at INTEGER CHECK(notified_at>=created_at AND notified_at<created_at+86400),
    notice_boot TEXT,
    review_ms INTEGER CHECK(review_ms>0),
    CHECK((notified_at IS NULL)=(notice_boot IS NULL)),
    CHECK((notified_at IS NULL)=(review_ms IS NULL))
) STRICT;
CREATE INDEX auxiliary_batch ON auxiliary_changes(batch_id);
CREATE INDEX auxiliary_expiry ON auxiliary_changes(coalesce(notified_at+345600,created_at+86400));

CREATE TABLE auxiliary_challenges (
    owner_id TEXT PRIMARY KEY REFERENCES address_profiles(owner_id) ON DELETE CASCADE,
    session_hash BLOB NOT NULL REFERENCES browser_sessions(token_hash) ON DELETE CASCADE,
    batch_id TEXT NOT NULL REFERENCES recovery_batches(id) ON DELETE CASCADE,
    challenge_id TEXT NOT NULL UNIQUE,
    -- NULL for the original request, otherwise tied to a single review.
    request_id TEXT REFERENCES auxiliary_changes(request_id) ON DELETE CASCADE,
    destination TEXT NOT NULL CHECK(length(destination) BETWEEN 3 AND 254),
    issued_at INTEGER NOT NULL CHECK(issued_at>0),
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=300),
    boot TEXT NOT NULL,
    deadline_ms INTEGER NOT NULL CHECK(deadline_ms>0),
    code_tag BLOB NOT NULL CHECK(length(code_tag)=32),
    failures INTEGER NOT NULL DEFAULT 0 CHECK(failures BETWEEN 0 AND 5)
) STRICT;
CREATE INDEX auxiliary_session ON auxiliary_challenges(session_hash);
CREATE INDEX auxiliary_change ON auxiliary_challenges(request_id);
CREATE INDEX auxiliary_challenge_batch ON auxiliary_challenges(batch_id);
CREATE INDEX auxiliary_deadline ON auxiliary_challenges(expires_at);

-- An accepted notice means the private adapter took delivery responsibility.
-- The adapter deduplicates an acknowledgement lost across a restart by id.
CREATE TABLE security_notices (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES address_profiles(owner_id) ON DELETE CASCADE,
    request_id TEXT NOT NULL,
    event TEXT NOT NULL CHECK(event IN ('auxiliary_requested','auxiliary_cancelled','auxiliary_changed')),
    destination TEXT NOT NULL CHECK(length(destination) BETWEEN 3 AND 254),
    account TEXT NOT NULL,
    created_at INTEGER NOT NULL CHECK(created_at>0),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
    next_at INTEGER NOT NULL CHECK(next_at>=created_at),
    UNIQUE(request_id,event,destination)
) STRICT;
CREATE INDEX security_notice_queue ON security_notices(next_at);
CREATE INDEX security_notice_owner ON security_notices(owner_id);

-- Original credentials, address and verified batch must still belong to
-- this UID. Clear a separate pending notice, never a committed notification.
CREATE TRIGGER auxiliary_cleanup AFTER DELETE ON auxiliary_changes BEGIN
    DELETE FROM security_notices WHERE request_id=OLD.request_id AND event='auxiliary_requested';
END;
CREATE TRIGGER auxiliary_account AFTER UPDATE OF login_epoch,suspended ON accounts
WHEN NEW.login_epoch<>OLD.login_epoch OR NEW.suspended<>OLD.suspended
BEGIN
    DELETE FROM auxiliary_challenges WHERE owner_id=NEW.id;
    DELETE FROM auxiliary_changes WHERE owner_id=NEW.id;
END;
CREATE TRIGGER auxiliary_profile AFTER UPDATE OF recovery_email,revision,mini_subject ON address_profiles
BEGIN
    DELETE FROM auxiliary_challenges WHERE owner_id=NEW.owner_id;
    DELETE FROM auxiliary_changes WHERE owner_id=NEW.owner_id;
END;
CREATE TRIGGER auxiliary_factor AFTER UPDATE OF secret,bound_at ON account_factors BEGIN
    DELETE FROM auxiliary_challenges WHERE owner_id=NEW.owner_id;
    DELETE FROM auxiliary_changes WHERE owner_id=NEW.owner_id;
END;
