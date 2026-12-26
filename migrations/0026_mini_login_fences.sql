-- The verified subject is unknown until the private adapter responds.
-- Keep one generation per linked account. A later insert must never reuse
-- an earlier generation even when an account was deleted in the meantime.
CREATE TABLE mini_login_fences (
    serial INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id TEXT NOT NULL UNIQUE REFERENCES address_profiles(owner_id) ON DELETE CASCADE
) STRICT;
INSERT INTO mini_login_fences(owner_id)
    SELECT owner_id FROM address_profiles WHERE mini_subject IS NOT NULL;

CREATE TRIGGER mini_fence_on_signup AFTER INSERT ON address_profiles
WHEN NEW.mini_subject IS NOT NULL
BEGIN
    INSERT INTO mini_login_fences(owner_id) VALUES(NEW.owner_id);
END;
CREATE TRIGGER mini_fence_on_binding AFTER UPDATE OF mini_subject ON address_profiles
WHEN NEW.mini_subject IS NOT OLD.mini_subject
BEGIN
    DELETE FROM mini_login_fences WHERE owner_id=OLD.owner_id;
    INSERT INTO mini_login_fences(owner_id)
        SELECT NEW.owner_id WHERE NEW.mini_subject IS NOT NULL;
END;
CREATE TRIGGER mini_fence_on_retirement AFTER UPDATE OF login_epoch,suspended ON accounts
WHEN (NEW.login_epoch<>OLD.login_epoch OR NEW.suspended<>OLD.suspended)
    AND EXISTS(SELECT 1 FROM address_profiles WHERE owner_id=NEW.id AND mini_subject IS NOT NULL)
BEGIN
    DELETE FROM mini_login_fences WHERE owner_id=NEW.id;
    INSERT INTO mini_login_fences(owner_id) VALUES(NEW.id);
END;
