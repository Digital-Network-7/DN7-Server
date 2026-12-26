BEGIN IMMEDIATE;
PRAGMA application_id=0x444e3742;

CREATE TABLE scope (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  marker BLOB NOT NULL CHECK(length(marker) BETWEEN 40 AND 512),
  target BLOB CHECK(target IS NULL OR length(target)=32),
  archived_window INTEGER CHECK(archived_window IS NULL OR archived_window>=0)
) STRICT;

CREATE TABLE health (
  task TEXT PRIMARY KEY CHECK(task IN ('full','metering','send_full','send_metering')),
  checked_ms INTEGER NOT NULL CHECK(checked_ms>0),
  success_ms INTEGER CHECK(success_ms IS NULL OR success_ms>0),
  last_error TEXT,
  failures INTEGER NOT NULL CHECK(failures>=0),
  CHECK((last_error IS NULL)=(failures=0))
) STRICT, WITHOUT ROWID;

-- full=0, metering=1. A commit record may only appear after a local
-- round-trip. Remote acknowledgement additionally needs a full readback.
CREATE TABLE jobs (
  seq INTEGER PRIMARY KEY,
  id BLOB NOT NULL UNIQUE CHECK(length(id)=16),
  kind INTEGER NOT NULL CHECK(kind IN (0,1)),
  created_ms INTEGER NOT NULL CHECK(created_ms>0),
  phase INTEGER NOT NULL DEFAULT 0 CHECK(phase BETWEEN 0 AND 5),
  stored_bytes INTEGER,
  records INTEGER CHECK(records IS NULL OR records>=0),

  digest BLOB,
  upload BLOB,
  verified_ms INTEGER,
  CHECK((phase=0)=(stored_bytes IS NULL)),
  CHECK((phase=0)=(records IS NULL)),
  CHECK(stored_bytes IS NULL OR stored_bytes>0),
  CHECK((phase=0)=(digest IS NULL)),
  CHECK(digest IS NULL OR length(digest)=32),
  CHECK((phase=5)=(verified_ms IS NOT NULL)),
  CHECK(phase NOT IN (2,3) OR upload IS NOT NULL),
  CHECK(phase NOT IN (0,1,5) OR upload IS NULL)
) STRICT;
CREATE UNIQUE INDEX one_build_per_stream ON jobs(kind) WHERE phase=0;
CREATE INDEX unfinished ON jobs(seq) WHERE phase<5;
CREATE INDEX last_local ON jobs(kind,seq) WHERE phase>0;
CREATE INDEX verified_order ON jobs(kind,seq) WHERE phase=5;
CREATE INDEX stream_schedule ON jobs(kind,created_ms) WHERE phase>0;

CREATE TABLE parts (
  job BLOB NOT NULL REFERENCES jobs(id),
  number INTEGER NOT NULL CHECK(number BETWEEN 1 AND 10000),
  etag BLOB NOT NULL,
  PRIMARY KEY (job,number)
) STRICT, WITHOUT ROWID;
COMMIT;
