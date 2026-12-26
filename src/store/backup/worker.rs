//! A worker invocation owns a dedicated private spool. No call is made by
//! an API request, the SQLite owner, an Agent heartbeat or a Relay link.
use super::{
    Batch, Error, Kind, Result, archive,
    catalog::{self, Catalog},
    config::Config,
    private, s3, snapshot, transfer,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::{ffi::OsString, path::Path};
use uuid::Uuid;

mod pair;
mod status;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::rehearse_ledger;

// Each call is bounded even while catching up. A partial day stays due.
// UTC minutes specify the low-load boundary, independent of the host TZ.
const DAY: i64 = 86_400_000;

fn boundary(config: &Config, now: i64) -> Result<i64> {
    if now < DAY || time::OffsetDateTime::from_unix_timestamp(now / 1000).is_err() {
        return Err(Error::Clock);
    }
    let minute = i64::from(config.utc_minute) * 60_000;
    Ok((now - minute) / DAY * DAY + minute)
}

fn due(c: &Catalog<'_>, kind: Kind, now: i64) -> Result<bool> {
    let window = boundary(c.config, now)?;
    let last: Option<i64> = c.db.query_row(
        "SELECT max(created_ms) FROM jobs WHERE kind=? AND phase>0",
        [kind as i64],
        |r| r.get(0),
    )?;
    if last.is_none() && now.rem_euclid(DAY) < i64::from(c.config.utc_minute) * 60_000 {
        // Initial provisioning must not start a large job before today's
        // configured quiet period. An established schedule can catch up.
        let prior: Option<i64> = c.db.query_row(
            "SELECT archived_window FROM scope WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        if kind == Kind::Full || prior.is_none() {
            return Ok(false);
        }
    }
    if last.is_some_and(|t| t > now) {
        return Err(Error::Clock);
    }
    match kind {
        Kind::Full => {
            let Some(days) = c.config.full_interval_days else {
                return Ok(false);
            };
            Ok(last.is_none_or(|last| window - last > DAY * (i64::from(days) - 1)))
        }
        Kind::Metering => {
            if !c.config.daily_archive {
                return Ok(false);
            }
            let prior: Option<i64> = c.db.query_row(
                "SELECT archived_window FROM scope WHERE singleton=1",
                [],
                |r| r.get(0),
            )?;
            if prior.is_some_and(|t| t > now) {
                return Err(Error::Clock);
            }
            Ok(prior.is_none_or(|p| p < window))
        }
    }
}

fn local(c: &Catalog<'_>, kind: Kind, now: i64, force: bool) -> Result<Option<Batch>> {
    if let Some(job) = c.pending(Some(kind), true)?
        && transfer::recover(c, job)?
    {
        return Ok(Some(job.batch));
    }
    if !force && !due(c, kind, now)? {
        return Ok(None);
    }
    let cfg = c.config;
    if snapshot::identity(&cfg.source)? != cfg.dataset {
        return Err(Error::Integrity);
    }
    let job = c.begin(kind, now)?;
    let snapshot = match kind {
        Kind::Full => Some(snapshot::full(&cfg.source, &cfg.state, cfg.limits())?),
        Kind::Metering => archive::capture(c, job.batch)?,
    };
    if let Some((file, inv)) = snapshot {
        transfer::stage(c, job, file, inv)?;
        return Ok(Some(job.batch));
    }
    // A crash between finishing the prefix and recording this window only
    // causes a new indexed lookup, never a duplicate or skipped record.
    if transfer::recover(c, job)? {
        return Err(Error::Integrity);
    }
    if !force {
        c.db.execute(
            "UPDATE scope SET archived_window=? WHERE singleton=1",
            [boundary(cfg, now)?],
        )?;
    }
    Ok(None)
}

fn client(cfg: &Config) -> Result<s3::Client> {
    let s = cfg.remote()?;
    let k = s.credentials()?;
    s3::Client::new(
        &s.endpoint,
        &s.region,
        &s.bucket,
        k.access_key,
        k.secret_key,
    )
}

pub(super) fn health(db: &Connection, task: &str, ts: i64, failure: Option<Error>) -> Result<()> {
    let error = failure
        .map(|e| serde_json::to_string(&e).map_err(|_| Error::Integrity))
        .transpose()?;
    db.execute(
        "INSERT INTO health(task,checked_ms,success_ms,last_error,failures)
        VALUES(?1,?2,CASE WHEN ?3 IS NULL THEN ?2 END,?3,?3 IS NOT NULL)
        ON CONFLICT(task) DO UPDATE SET checked_ms=?2,success_ms=coalesce(excluded.success_ms,health.success_ms),
        last_error=?3,failures=CASE WHEN ?3 IS NULL THEN 0 ELSE min(health.failures+1,1000000) END",
        params![task,ts,error]
    )?;
    Ok(())
}

pub(super) fn remote_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Full => "send_full",
        Kind::Metering => "send_metering",
    }
}

fn send_pending(c: &Catalog<'_>, kind: Kind) -> Result<Option<Batch>> {
    let Some(job) = c.pending(Some(kind), false)? else {
        return Ok(None);
    };
    let remote = client(c.config)?;
    transfer::send(c, &remote, job)?;
    Ok(Some(job.batch))
}

fn label(kind: Kind) -> &'static str {
    match kind {
        Kind::Full => "full",
        Kind::Metering => "metering",
    }
}

fn cycle(c: &Catalog<'_>, action: &str, now: i64) -> Result<Value> {
    boundary(c.config, now)?;
    let mut failure = None;
    let mut built = Vec::new();
    let mut sent = Vec::new();
    for kind in [Kind::Metering, Kind::Full] {
        let force = matches!(
            (action, kind),
            ("snapshot", Kind::Full) | ("archive", Kind::Metering)
        );
        if !force && action != "run" {
            continue;
        }
        // A manual capture can be useful during a scheduling outage, but
        // cannot repair a future automatic watermark. Reaping a reservation
        // alone proves neither a successful capture nor an empty window.
        let schedule = due(c, kind, now);
        if !force && schedule == Ok(false) && c.pending(Some(kind), true)?.is_none() {
            continue;
        }
        match local(c, kind, now, force) {
            Ok(captured) => {
                if let Some(batch) = captured {
                    built.push(batch);
                }
                if captured.is_some() || (!force && schedule == Ok(true)) || schedule.is_err() {
                    health(&c.db, label(kind), now, schedule.err())?;
                }
            }
            Err(e) => {
                health(&c.db, label(kind), now, Some(e))?;
                failure.get_or_insert(e);
            }
        }
    }
    // A failed local export must not prevent an earlier immutable backup
    // being uploaded. Keep separate health for each remote queue.
    if action == "sync" || (action == "run" && c.config.remote().is_ok()) {
        c.config.remote()?;
        for kind in [Kind::Metering, Kind::Full] {
            match send_pending(c, kind) {
                Ok(Some(batch)) => sent.push(batch),
                Ok(None) => (),
                Err(e) => {
                    health(&c.db, remote_label(kind), super::now_ms()?, Some(e))?;
                    failure.get_or_insert(e);
                }
            }
        }
    }
    if let Some(e) = failure {
        return Err(e);
    }
    Ok(json!({"captured":built,"verified":sent}))
}

fn restore(c: &Catalog<'_>, remote: bool, batch: Batch, target: &Path) -> Result<Value> {
    let cfg = c.config;
    let parent = target.parent().ok_or(Error::Access)?;
    private::directory(parent)?;
    if target.file_name().is_none()
        || target.starts_with(&cfg.state)
        || target.starts_with(&cfg.source)
        || cfg.source.starts_with(target)
        || cfg.state.starts_with(target)
        || target.try_exists()?
    {
        return Err(Error::Access);
    }
    let fetched;
    let (manifest, blob) = if remote {
        let remote = client(cfg)?;
        let m = transfer::remote_proof(cfg, c.key, &remote, batch)?;
        let name = format!("{}.blob", batch.key(cfg.remote()?)?);
        fetched = transfer::fetch(cfg, &remote, &name, &m)?;
        (m, fetched.path().to_owned())
    } else {
        let (m, _) = c.proof(batch)?;
        (m, batch.blob(&cfg.state))
    };
    // Authenticate before claiming the destination. Prefer the locked state
    // area so the next invocation can sweep an interrupted decrypt. When the
    // target is on a different volume, stage beside it in its private parent
    // so publishing is still a no-replace rename on a single filesystem.
    use std::os::unix::fs::MetadataExt;
    let staging = if cfg.state.metadata()?.dev() == parent.metadata()?.dev() {
        cfg.state.as_path()
    } else {
        parent
    };
    let plaintext = transfer::restore(cfg, c.key, &manifest, &blob, staging)?;
    private::create_dir(target)?;
    publish(plaintext, &manifest, target)
}

fn publish(
    plaintext: private::Scratch,
    manifest: &super::Manifest,
    target: &Path,
) -> Result<Value> {
    let batch = manifest.batch;
    let filename = match batch.kind {
        Kind::Full => "control.sqlite3",
        Kind::Metering => "metering.jsonl",
    };
    plaintext.publish(&target.join(filename))?;
    Ok(
        json!({"restored":batch,"schema":manifest.inventory.schema,"records":manifest.inventory.records}),
    )
}

fn string(value: &OsString) -> Result<&str> {
    value.to_str().ok_or(Error::Config)
}
fn selection(cfg: &Config, args: &[OsString]) -> Result<Batch> {
    let [kind, time, id] = args else {
        return Err(Error::Config);
    };
    let created_ms = string(time)?.parse().map_err(|_| Error::Config)?;
    let id = Uuid::parse_str(string(id)?).map_err(|_| Error::Config)?;
    if id.is_nil() || created_ms <= 0 {
        return Err(Error::Config);
    }
    Ok(Batch {
        dataset: cfg.dataset,
        environment: cfg.environment,
        created_ms,
        id,
        kind: match string(kind)? {
            "full" => Kind::Full,
            "metering" => Kind::Metering,
            _ => return Err(Error::Config),
        },
    })
}

/// Run one offline command or one bounded scheduling cycle. Commands accept
/// paths and non-secret batch IDs only. Caller diagnostics must use the
/// returned error category, never configuration, raw errors or credentials.
pub fn execute(args: &[OsString]) -> Result<Value> {
    let [action, path, rest @ ..] = args else {
        return Err(Error::Config);
    };
    let action = string(action)?;
    let path = Path::new(path);
    if action == "identity" && rest.is_empty() {
        return Ok(json!({"dataset":snapshot::identity(path)?}));
    }
    let cfg = Config::load(path)?;
    let key = cfg.key()?;
    match (action, rest.len()) {
        ("status", 0) => status::report(&cfg, &key),
        ("permit-repair", 3) => {
            let batch = selection(&cfg, rest)?;
            cfg.remote()?;
            let c = Catalog::open(&cfg, &key)?;
            transfer::permit(&c, batch)?;
            Ok(json!({"permitted":batch}))
        }
        ("run" | "snapshot" | "archive" | "sync", 0) => {
            let c = Catalog::open(&cfg, &key)?;
            cycle(&c, action, super::now_ms()?)
        }
        ("restore-local" | "restore-remote", 4) => {
            let batch = selection(&cfg, &rest[..3])?;
            let c = Catalog::open(&cfg, &key)?;
            restore(&c, action == "restore-remote", batch, Path::new(&rest[3]))
        }
        ("restore-pair", 5) => pair::restore(
            path,
            &cfg,
            &key,
            selection(&cfg, &rest[..3])?,
            Path::new(&rest[3]),
            Path::new(&rest[4]),
        ),
        _ => Err(Error::Config),
    }
}
