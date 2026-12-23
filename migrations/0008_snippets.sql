-- Personal text only. Server has no command execution or expansion endpoint.
CREATE TABLE snippets (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    command TEXT NOT NULL CHECK (length(CAST(command AS BLOB)) BETWEEN 1 AND 2048),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 9007199254740991)
) STRICT;
CREATE INDEX snippets_by_owner ON snippets(owner_id, id);
