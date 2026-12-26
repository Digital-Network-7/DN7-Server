-- A pending link has no login or asset authority. The browser proof and
-- app-side approval are both required before writing address_profiles.
CREATE TABLE mini_links (
    owner_id TEXT PRIMARY KEY REFERENCES address_profiles(owner_id) ON DELETE CASCADE,
    session_hash BLOB NOT NULL REFERENCES browser_sessions(token_hash) ON DELETE CASCADE,
    challenge_id TEXT NOT NULL UNIQUE,
    revision INTEGER NOT NULL CHECK(revision>0),
    process_id TEXT NOT NULL,
    issued_at INTEGER NOT NULL CHECK(issued_at>0),
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=120),
    deadline_ms INTEGER NOT NULL CHECK(deadline_ms>0),
    link_tag BLOB NOT NULL UNIQUE CHECK(length(link_tag)=32),
    email_tag BLOB CHECK(email_tag IS NULL OR length(email_tag)=32),
    mini_subject BLOB UNIQUE CHECK(mini_subject IS NULL OR length(mini_subject)=32),
    proof_tag BLOB UNIQUE CHECK(proof_tag IS NULL OR length(proof_tag)=32),
    approval_tag BLOB CHECK(approval_tag IS NULL OR length(approval_tag)=32),
    failures INTEGER NOT NULL DEFAULT 0 CHECK(failures BETWEEN 0 AND 5),
    CHECK((mini_subject IS NULL)=(proof_tag IS NULL)),
    CHECK(approval_tag IS NULL OR proof_tag IS NOT NULL)
) STRICT;
CREATE INDEX mini_link_expiry ON mini_links(expires_at);
CREATE INDEX mini_link_session ON mini_links(session_hash);

-- Changes to the reviewed address, recovery destination or second factor
-- make an in-flight challenge unusable. A successful signup or a different
-- link for this subject cannot silently reassign an identity.
CREATE TRIGGER mini_link_profile AFTER UPDATE OF revision,recovery_email,mini_subject ON address_profiles
BEGIN
    DELETE FROM mini_links WHERE owner_id=NEW.owner_id OR mini_subject=NEW.mini_subject;
END;
CREATE TRIGGER mini_link_signup AFTER INSERT ON address_profiles
WHEN NEW.mini_subject IS NOT NULL BEGIN
    DELETE FROM mini_links WHERE mini_subject=NEW.mini_subject;
END;
CREATE TRIGGER mini_link_factor AFTER INSERT ON account_factors BEGIN
    DELETE FROM mini_links WHERE owner_id=NEW.owner_id;
END;
CREATE TRIGGER mini_link_factor_change AFTER UPDATE OF secret,bound_at ON account_factors BEGIN
    DELETE FROM mini_links WHERE owner_id=NEW.owner_id;
END;
CREATE TRIGGER mini_link_factor_removed AFTER DELETE ON account_factors BEGIN
    DELETE FROM mini_links WHERE owner_id=OLD.owner_id;
END;
CREATE TRIGGER mini_link_recovery AFTER INSERT ON recovery_batches BEGIN
    DELETE FROM mini_links WHERE owner_id=NEW.owner_id;
END;
