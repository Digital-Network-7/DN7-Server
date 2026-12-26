-- Installed only after checking the original schema and queue binding.
-- One automatic re-stage. A later re-stage requires one explicit grant.
CREATE TABLE transfer_recovery (
  job BLOB PRIMARY KEY REFERENCES jobs(id),
  missing_ms INTEGER CHECK(missing_ms IS NULL OR missing_ms>0),
  retries INTEGER NOT NULL DEFAULT 0 CHECK(retries>=0),
  approved INTEGER NOT NULL DEFAULT 0 CHECK(approved>=0),
  blocked INTEGER NOT NULL DEFAULT 0 CHECK(blocked IN (0,1)),
  CHECK(retries=approved OR retries=approved+1),
  CHECK(blocked=0 OR retries=approved+1)
) STRICT, WITHOUT ROWID;
