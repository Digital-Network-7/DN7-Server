-- A durable queue decouples account transactions from provisioning.
-- Binding a mailbox to an address string would leak history on reassignment.
CREATE TABLE mailbox_queue (
    owner_id TEXT PRIMARY KEY REFERENCES address_profiles(owner_id) ON DELETE CASCADE
) STRICT;
CREATE TRIGGER enqueue_mailbox AFTER UPDATE OF confirmed_at ON recovery_batches
WHEN NEW.confirmed_at IS NOT NULL BEGIN
    INSERT OR IGNORE INTO mailbox_queue VALUES(NEW.owner_id);
END;
CREATE TRIGGER reconcile_address AFTER UPDATE OF revision ON address_profiles
WHEN EXISTS(SELECT 1 FROM recovery_batches b
            WHERE b.owner_id=NEW.owner_id AND b.confirmed_at IS NOT NULL) BEGIN
    INSERT OR IGNORE INTO mailbox_queue VALUES(NEW.owner_id);
END;
INSERT INTO mailbox_queue SELECT owner_id FROM recovery_batches WHERE confirmed_at IS NOT NULL;
CREATE TABLE mailboxes (
    owner_id TEXT PRIMARY KEY REFERENCES address_profiles(owner_id),
    address_revision INTEGER NOT NULL CHECK(address_revision>0),
    provisioned_at INTEGER NOT NULL,
    stored_bytes INTEGER NOT NULL DEFAULT 0 CHECK(stored_bytes>=0)
) STRICT;

-- Each ingress event has exactly one resolution, including on retry after a
-- restart. A newer grant can refresh its deadline but cannot retarget it.
CREATE TABLE mail_receipts (
    delivery_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES mailboxes(owner_id),
    address_revision INTEGER NOT NULL,
    name TEXT NOT NULL,
    lease_hash BLOB NOT NULL CHECK(length(lease_hash)=32),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+60),
    content_hash BLOB CHECK(content_hash IS NULL OR length(content_hash)=32),
    UNIQUE(delivery_id,owner_id)
) STRICT;
CREATE TRIGGER receipt_owner_fixed BEFORE UPDATE OF owner_id,address_revision,name,delivery_id
ON mail_receipts BEGIN SELECT RAISE(ABORT,'mail destination is immutable'); END;
CREATE INDEX pending_mail ON mail_receipts(owner_id,issued_at) WHERE content_hash IS NULL;

CREATE TABLE mail_items (
    serial INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT UNIQUE NOT NULL,
    owner_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    subject TEXT NOT NULL,
    indexed_text TEXT NOT NULL,
    arrived_at INTEGER NOT NULL,
    size INTEGER NOT NULL CHECK(size>0 AND size<=10000000),
    text_blocks INTEGER NOT NULL CHECK(text_blocks BETWEEN 1 AND 256),
    attachment_count INTEGER NOT NULL CHECK(attachment_count BETWEEN 0 AND 32),
    is_read INTEGER NOT NULL DEFAULT 0 CHECK(is_read IN (0,1)),
    starred INTEGER NOT NULL DEFAULT 0 CHECK(starred IN (0,1)),
    folder TEXT NOT NULL DEFAULT 'inbox' CHECK(folder IN ('inbox','archive','spam','trash','removed')),
    prior_folder TEXT CHECK(prior_folder IN ('inbox','archive','spam')),
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision BETWEEN 1 AND 9007199254740991),
    CHECK((folder IN ('trash','removed')) = (prior_folder IS NOT NULL)),
    FOREIGN KEY(id,owner_id) REFERENCES mail_receipts(delivery_id,owner_id)
) STRICT;
CREATE INDEX mail_listing ON mail_items(owner_id,serial DESC);
CREATE INDEX mail_folder ON mail_items(owner_id,folder,serial DESC);
CREATE INDEX mail_stars ON mail_items(owner_id,starred,serial DESC);
CREATE INDEX mail_unread ON mail_items(owner_id,folder,is_read);
CREATE TABLE mail_text (
    message_id TEXT NOT NULL REFERENCES mail_items(id),
    part INTEGER NOT NULL CHECK(part>=0),
    sealed BLOB NOT NULL CHECK(length(sealed) BETWEEN 28 AND 65564),
    PRIMARY KEY(message_id,part)
) STRICT;
-- No untrusted name becomes a filesystem path. No retrieval route for this table.
CREATE TABLE mail_quarantine (
    message_id TEXT NOT NULL REFERENCES mail_items(id),
    part INTEGER NOT NULL CHECK(part BETWEEN 0 AND 31),
    filename TEXT NOT NULL,
    size INTEGER NOT NULL CHECK(size>=0 AND size<=10000000),
    sealed BLOB NOT NULL CHECK(length(sealed)=size+28),
    PRIMARY KEY(message_id,part)
) STRICT;
-- A committed decision hides the message. Scheduled destruction of retained
-- material requires a separately approved retention policy.
CREATE TABLE mail_removals (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    session_hash BLOB NOT NULL CHECK(length(session_hash)=32),
    batch_id TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+60),
    cancelled INTEGER NOT NULL DEFAULT 0 CHECK(cancelled IN (0,1)),
    committed_at INTEGER CHECK(committed_at>=issued_at AND committed_at<expires_at),
    FOREIGN KEY(message_id,owner_id) REFERENCES mail_receipts(delivery_id,owner_id)
) STRICT;
CREATE UNIQUE INDEX one_final_removal ON mail_removals(message_id) WHERE committed_at IS NOT NULL;
CREATE INDEX reconciliation ON mail_removals(owner_id,message_id,revision);
CREATE INDEX cancellable_removals ON mail_removals(session_hash)
    WHERE committed_at IS NULL AND cancelled=0;
CREATE TRIGGER cancel_on_inbox_lock AFTER DELETE ON mail_unlocks BEGIN
    UPDATE mail_removals SET cancelled=1
    WHERE session_hash=OLD.session_hash AND committed_at IS NULL AND cancelled=0;
END;

-- Pausing and restoring an account cannot revive a pre-pause lease. The
-- delivery ID remains bound, and a new resolution is required.
CREATE TRIGGER stop_mail_on_suspend AFTER UPDATE OF suspended ON accounts
WHEN NEW.suspended=1 BEGIN
    DELETE FROM mail_unlocks WHERE batch_id IN (
        SELECT id FROM recovery_batches WHERE owner_id=NEW.id
    );
    UPDATE mail_receipts SET lease_hash=zeroblob(32)
      WHERE owner_id=NEW.id AND content_hash IS NULL;
END;
CREATE TRIGGER stop_mail_on_rekey AFTER DELETE ON recovery_batches BEGIN
    UPDATE mail_receipts SET lease_hash=zeroblob(32)
      WHERE owner_id=OLD.owner_id AND content_hash IS NULL;
END;
CREATE TRIGGER protect_mail_marker BEFORE DELETE ON factor_key BEGIN
    SELECT RAISE(ABORT,'inbox key verifier is immutable');
END;
CREATE TRIGGER prevent_mail_key_change BEFORE UPDATE ON factor_key BEGIN
    SELECT RAISE(ABORT,'inbox key verifier is immutable');
END;
