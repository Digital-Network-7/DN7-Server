//! One SQLite owner with bounded admission. No database mutex or Argon2
//! computation occupies an async worker. Every change is one transaction.

pub(crate) mod clock;

use crate::error::{Error, Result};
use ring::digest::{SHA256, digest};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Semaphore, mpsc, oneshot};

const APPLICATION_ID: i64 = 0x444e3701;
#[cfg(test)]
pub(crate) fn test_schema(db: &Connection) {
    db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;")
        .unwrap();
    for migration in MIGRATIONS {
        db.execute_batch(migration).unwrap()
    }
}
#[cfg(feature = "backup")]
pub mod backup;

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_accounts.sql"),
    include_str!("../migrations/0002_terminals.sql"),
    include_str!("../migrations/0003_agents.sql"),
    include_str!("../migrations/0004_administration.sql"),
    include_str!("../migrations/0005_transfers.sql"),
    include_str!("../migrations/0006_memberships.sql"),
    include_str!("../migrations/0007_routes.sql"),
    include_str!("../migrations/0008_snippets.sql"),
    include_str!("../migrations/0009_metering.sql"),
    include_str!("../migrations/0010_metering_delivery.sql"),
    include_str!("../migrations/0011_traffic_history.sql"),
    include_str!("../migrations/0012_node_budget.sql"),
    include_str!("../migrations/0013_host_keys.sql"),
    include_str!("../migrations/0014_browser_logins.sql"),
    include_str!("../migrations/0015_addresses.sql"),
    include_str!("../migrations/0016_username_prompt.sql"),
    include_str!("../migrations/0017_account_protection.sql"),
    include_str!("../migrations/0018_inboxes.sql"),
    include_str!("../migrations/0019_networks.sql"),
    include_str!("../migrations/0020_placement.sql"),
    include_str!("../migrations/0021_route_partitions.sql"),
    include_str!("../migrations/0022_agent_monitoring.sql"),
    include_str!("../migrations/0023_network_requests.sql"),
    include_str!("../migrations/0024_mini_links.sql"),
    include_str!("../migrations/0025_auxiliary_recovery.sql"),
    include_str!("../migrations/0026_mini_login_fences.sql"),
    include_str!("../migrations/0027_monitor_retention.sql"),
    include_str!("../migrations/0028_metering_archive.sql"),
    include_str!("../migrations/0029_transfer_fences.sql"),
    include_str!("../migrations/0030_metering_recovery.sql"),
    include_str!("../migrations/0031_metering_seals.sql"),
];

use crate::{agent, terminal, transfer};
pub(crate) struct Registry {
    pub(crate) terminals: terminal::Registry,
    pub(crate) agents: agent::Registry,
    pub(crate) transfers: transfer::Registry,
    pub(crate) routes: crate::routes::Registry,
    pub(crate) budget: crate::capacity::OperatorBudget,
    pub(crate) node: crate::node::Window,
    pub(crate) metering: crate::metering::Registry,
    pub(crate) plans: crate::membership::Catalog,
}
use std::time::Instant;
impl Registry {
    fn needs_maintenance(&self) -> bool {
        self.terminals.needs_maintenance()
            || self.transfers.needs_maintenance()
            || self.routes.needs_maintenance()
            || self.metering.needs_maintenance()
            || self.budget.enabled()
    }
    fn maintain(&mut self, tx: &Transaction<'_>, wall: i64) -> Result<()> {
        let now = Instant::now();
        let ms = crate::capacity::now_ms()?;
        let decision = self.budget.observe(tx, ms, now)?;
        self.node = self.node.next(decision, ms, now)?.current();
        self.terminals.maintain(tx, wall, now)?;
        self.transfers.maintain(tx, wall, now)?;
        self.terminals.enforce(tx, wall, self.node)?;
        self.transfers
            .enforce(tx, wall, self.node, &self.metering)?;
        self.routes.maintain(tx, &mut self.agents, self.node)?;
        self.metering.maintain(
            tx,
            wall,
            &mut self.terminals,
            &mut self.transfers,
            self.node,
        )
    }
}

type Job = Box<dyn FnOnce(&mut Connection, &mut Registry) + Send>;

const WRITER_CAPACITY: usize = 64;
// One concurrent file, terminal, meter and Agent renewal plus room for
// standby and background work. These slots remain part of the same FIFO.
const CONTROL_HEADROOM: usize = 8;
const CONTROL_ADMISSION: Duration = Duration::from_millis(250);

#[derive(Clone, Copy)]
enum Admission {
    Immediate,
    Control,
    Background,
}

// A response that reports a mutable decision can read the final head after
// maintenance. This function has no mutable access to the role registries.
pub(crate) type Projection<T> = fn(&Transaction<'_>, &Registry, &mut T) -> Result<()>;

#[derive(Clone)]
pub(crate) struct Store {
    queue: mpsc::Sender<Job>,
    immediate: Option<Arc<Semaphore>>,
    authority: Arc<fs::File>,
}

pub(crate) fn wall() -> Result<i64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?;
    i64::try_from(now.as_secs()).map_err(|_| Error::Unavailable)
}

impl Store {
    pub(crate) fn open(dir: &Path) -> Result<Self> {
        Self::with_registry(
            dir,
            Registry {
                terminals: terminal::Registry::dormant()?,
                agents: agent::Registry::new(Default::default()),
                transfers: transfer::Registry::dormant()?,
                routes: crate::routes::Registry::default(),
                budget: Default::default(),
                node: Default::default(),
                metering: Default::default(),
                plans: crate::membership::Catalog::load(dir)?,
            },
            false,
        )
    }

    fn channel(authority: Arc<fs::File>, controls: bool) -> (Self, mpsc::Receiver<Job>) {
        let (queue, jobs) = mpsc::channel(WRITER_CAPACITY);
        let immediate =
            controls.then(|| Arc::new(Semaphore::new(WRITER_CAPACITY - CONTROL_HEADROOM)));
        (
            Self {
                queue,
                immediate,
                authority,
            },
            jobs,
        )
    }

    pub(crate) fn with_registry(
        dir: &Path,
        mut registry: Registry,
        controls: bool,
    ) -> Result<Self> {
        // All writers must participate in the same login / asset / session
        // serialization boundary, including the HTTP-only library entry point.
        let authority = Arc::new(authority(dir)?);
        let mut db = connect(dir)?;
        migrate(&mut db)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let data_roles = registry.terminals.meter_profile().is_some()
            || registry.transfers.meter_profile().is_some();
        registry.budget.recover(
            &tx,
            data_roles || registry.routes.relay_id().is_some(),
            crate::capacity::now_ms()?,
            Instant::now(),
        )?;
        registry.metering.enforce_mode(&tx, data_roles)?;
        crate::host_keys::prepare(&tx, &registry)?;
        registry.terminals.reset(&tx)?;
        registry.transfers.reset(&tx, wall()?)?;
        registry.routes.reset(&tx)?;
        crate::metering::recover(&tx)?;
        registry
            .metering
            .tick_archive(&tx, wall()?, Instant::now())?;
        crate::membership::observe(&tx, wall()?)?;
        crate::networks::tick(&tx, wall()?)?;
        crate::account::time::expire(&tx, wall()?)?;
        registry
            .agents
            .monitor
            .start(&tx, wall()?, Instant::now())?;
        // No operator credential outlives this authority process.
        tx.execute("DELETE FROM admin_sessions", [])?;
        tx.commit()?;
        registry.routes.committed();
        registry.metering.committed();
        let (store, mut jobs) = Self::channel(authority, controls);
        std::thread::Builder::new()
            .name("dn7-sqlite".to_owned())
            .spawn(move || {
                let mut diagnostics = clock::Diagnostics::default();
                diagnostics.observe(&registry);
                while let Some(job) = jobs.blocking_recv() {
                    job(&mut db, &mut registry);
                    diagnostics.observe(&registry);
                }
            })
            .map_err(|_| Error::Unavailable)?;
        Ok(store)
    }

    pub(crate) async fn transaction<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>, i64) -> Result<T> + Send + 'static,
    {
        self.coordinated(move |db, now, _| operation(db, now)).await
    }

    /// The sole owner linearizes login changes, asset versions and control
    /// replies. The response is released only after the SQLite commit.
    pub(crate) async fn coordinated<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>, i64, &mut Registry) -> Result<T> + Send + 'static,
    {
        self.coordinated_projected(operation, |_, _, _| Ok(()))
            .await
    }

    pub(crate) async fn coordinated_projected<T, F>(
        &self,
        operation: F,
        project: Projection<T>,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>, i64, &mut Registry) -> Result<T> + Send + 'static,
    {
        self.enqueue(operation, Admission::Immediate, project).await
    }

    /// Only authenticated links use this path. Each bounded connection
    /// worker waits for at most one slot on the same FIFO as the browser.
    /// No operation or uncertain commit is retried.
    pub(crate) async fn control<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>, i64, &mut Registry) -> Result<T> + Send + 'static,
    {
        self.enqueue(operation, Admission::Control, |_, _, _| Ok(()))
            .await
    }

    /// The timer occupies one bounded queue slot, even while the browser
    /// API is saturated. Its deadline belongs to the control service.
    pub(crate) async fn maintenance(&self) -> Result<()> {
        self.background(|_, _| Ok(())).await
    }

    /// One outstanding job per timer. Wait for bounded admission and retry
    /// *only* an unsuccessful first BEGIN. Never replay an operation, an
    /// intermediate transaction, a commit or an uncertain storage result.
    pub(crate) async fn background<T, F>(&self, task: F) -> Result<T>
    where
        T: Send + 'static,
        F: Fn(&Transaction<'_>, i64) -> Result<T> + Send + Clone + 'static,
    {
        loop {
            let operation = task.clone();
            match self
                .enqueue(
                    move |tx, now, _| operation(tx, now),
                    Admission::Background,
                    |_, _, _| Ok(()),
                )
                .await
            {
                Err(Error::WriterBusy) => tokio::time::sleep(Duration::from_millis(50)).await,
                result => return result,
            }
        }
    }

    async fn enqueue<T, F>(
        &self,
        operation: F,
        admission: Admission,
        project: Projection<T>,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>, i64, &mut Registry) -> Result<T> + Send + 'static,
    {
        // Charge only queued immediate work. The shared permit travels with
        // the job, so cancelling the caller cannot return it ahead of dequeue.
        // A failed try_send drops the job and restores its permit immediately.
        let permit = match (admission, &self.immediate) {
            (Admission::Immediate, Some(limit)) => Some(
                limit
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::Unavailable)?,
            ),
            _ => None,
        };
        let (done, result) = oneshot::channel();
        // A queued job may outlive the last HTTP handle (e.g. cancellation).
        let authority = Arc::clone(&self.authority);
        let job: Job = Box::new(move |db, registry| {
            drop(permit);
            if done.is_closed() {
                return;
            }
            let run = || {
                registry.agents.expire(Instant::now());
                // Capture one decision instant after acquiring the writer.
                // A rejected request must not roll back an expired browser
                // login, even if the authority has no attached Relay.
                let mut tx = db
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|error| {
                        if matches!(admission, Admission::Background)
                            && error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy)
                        {
                            Error::WriterBusy
                        } else {
                            Error::Unavailable
                        }
                    })?;
                let observed = wall()?;
                let monitor_at = Instant::now();
                let before = tx.total_changes();
                crate::account::time::expire(&tx, observed)?;
                crate::networks::tick(&tx, observed)?;
                registry.agents.monitor.tick(&tx, observed, monitor_at)?;
                registry.metering.tick_archive(&tx, observed, monitor_at)?;
                let maintain = registry.needs_maintenance();
                if maintain || tx.total_changes() != before {
                    if maintain {
                        registry.maintain(&tx, observed)?;
                    }
                    tx.commit()?;
                    registry.terminals.committed();
                    registry.transfers.committed();
                    registry.routes.committed();
                    registry.metering.committed();
                    if registry.terminals.failed() || registry.transfers.failed() {
                        // Each overflow closes only the affected channel.
                        // Recover it before this operation runs.
                        let recovery =
                            db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                        if registry.terminals.failed() {
                            registry.terminals.reset(&recovery)?;
                        }
                        if registry.transfers.failed() {
                            registry.transfers.reset(&recovery, wall()?)?;
                        }
                        recovery.commit()?;
                    }
                    tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                }
                let before = tx.total_changes();
                let mut result = operation(&tx, observed, registry)?;
                if registry.budget.enabled()
                    || (tx.total_changes() != before && registry.needs_maintenance())
                {
                    registry.maintain(&tx, wall()?)?;
                }
                if tx.total_changes() != before {
                    crate::networks::apply_changes(&tx, observed)?;
                }
                project(&tx, registry, &mut result)?;
                tx.commit()?;
                registry.agents.committed();
                registry.routes.committed();
                registry.metering.committed();
                registry.terminals.committed();
                registry.transfers.committed();
                Ok(result)
            };
            let outcome = run();
            if matches!(outcome, Err(Error::Unavailable | Error::WriterBusy)) {
                // Never keep a volatile grant after a failed durable commit.
                registry.terminals.fence();
                registry.agents.fence();
                registry.transfers.fence();
                registry.routes.fence();
                registry.metering.fence();
            }
            drop(authority);
            let _ = done.send(outcome);
        });
        match admission {
            Admission::Immediate => self.queue.try_send(job).map_err(|_| Error::Unavailable)?,
            Admission::Background => self.queue.send(job).await.map_err(|_| Error::Unavailable)?,
            Admission::Control => {
                let until = tokio::time::Instant::now() + CONTROL_ADMISSION;
                let slot = tokio::time::timeout_at(until, self.queue.reserve())
                    .await
                    .map_err(|_| Error::Unavailable)?
                    .map_err(|_| Error::Unavailable)?;
                // The slot and timeout may first be polled together after a
                // stall. Recheck before transferring ownership to SQLite.
                if tokio::time::Instant::now() >= until {
                    return Err(Error::Unavailable);
                }
                slot.send(job);
            }
        }
        result.await.map_err(|_| Error::Unavailable)?
    }
}

fn private_dir(dir: &Path) -> Result<()> {
    // Never change permissions on a path the process did not create.
    if !dir.try_exists().map_err(|_| Error::Unavailable)? {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|_| Error::Unavailable)?;
    }
    let info = dir.symlink_metadata().map_err(|_| Error::Unavailable)?;
    if !info.is_dir() || info.mode() & 0o077 != 0 {
        return Err(Error::Unavailable);
    }
    Ok(())
}

fn authority(dir: &Path) -> Result<fs::File> {
    private_dir(dir)?;
    let path = dir.join("authority.lock");
    let file = fs::OpenOptions::new()
        .mode(0o600)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .write(true)
        .open(&path)
        .map_err(|_| Error::Unavailable)?;
    file.try_lock().map_err(|_| Error::Unavailable)?;
    let metadata = file.metadata().map_err(|_| Error::Unavailable)?;
    let found = path.symlink_metadata().map_err(|_| Error::Unavailable)?;
    if !metadata.is_file()
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
        || (metadata.dev(), metadata.ino()) != (found.dev(), found.ino())
    {
        return Err(Error::Unavailable);
    }
    Ok(file)
}

fn connect(dir: &Path) -> Result<Connection> {
    private_dir(dir)?;
    let path = dir
        .canonicalize()
        .map_err(|_| Error::Unavailable)?
        .join("control.sqlite3");
    if !path.try_exists().map_err(|_| Error::Unavailable)? {
        fs::OpenOptions::new()
            .mode(0o600)
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|_| Error::Unavailable)?;
    }
    let file = path.symlink_metadata().map_err(|_| Error::Unavailable)?;
    if !file.is_file() || file.mode() & 0o077 != 0 || file.nlink() != 1 {
        return Err(Error::Unavailable);
    }
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_secs(2))?;
    db.pragma_update(None, "trusted_schema", false)?;
    db.pragma_update(None, "foreign_keys", true)?;
    db.pragma_update(None, "synchronous", "FULL")?;
    Ok(db)
}

const MIGRATION_LOG: &str = "CREATE TABLE schema_migrations (
            version INTEGER PRIMARY KEY, checksum BLOB NOT NULL
        ) STRICT";

fn catalog(db: &Connection) -> Result<Vec<String>> {
    let mut statement = db.prepare(
        "SELECT sql FROM sqlite_schema
        WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*' ORDER BY type, name",
    )?;
    Ok(statement
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

// The history alone cannot detect a table dropped after a completed migration.
fn verify_schema(tx: &Transaction<'_>, applied: usize) -> Result<()> {
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(MIGRATION_LOG)?;
    for migration in &MIGRATIONS[..applied] {
        reference.execute_batch(migration)?;
    }
    if catalog(&reference)? != catalog(tx)?
        || tx.prepare("PRAGMA foreign_key_check")?.exists([])?
        || tx.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? != "ok"
    {
        return Err(Error::Unavailable);
    }
    Ok(())
}

fn migrate(db: &mut Connection) -> Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let app_id: i64 = tx.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    let tables: i64 = tx.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| row.get(0))?;
    if app_id == 0 && tables == 0 {
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.execute_batch(MIGRATION_LOG)?;
    } else if app_id != APPLICATION_ID {
        return Err(Error::Unavailable);
    }
    let applied: usize = tx.query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| {
        row.get(0)
    })?;
    if applied > MIGRATIONS.len() {
        return Err(Error::Unavailable);
    }
    // Reject drift before a copy-and-replace migration can discard an
    // unexpected column, trigger or constraint from the previous schema.
    if applied < MIGRATIONS.len() {
        verify_schema(&tx, applied)?;
    }
    for (index, step) in MIGRATIONS.iter().enumerate() {
        let version = index + 1;
        let checksum = digest(&SHA256, step.as_bytes());
        if index < applied {
            let actual: Vec<u8> = tx.query_row(
                "SELECT checksum FROM schema_migrations WHERE version = ?",
                [version],
                |row| row.get(0),
            )?;
            if actual != checksum.as_ref() {
                return Err(Error::Unavailable);
            }
        } else {
            tx.execute_batch(step)?;
            tx.execute(
                "INSERT INTO schema_migrations VALUES (?,?)",
                params![version, checksum.as_ref()],
            )?;
        }
    }
    verify_schema(&tx, MIGRATIONS.len())?;
    // A valid login without a public label would be invisible to its owner.
    if tx
        .prepare(
            "SELECT 1 FROM browser_sessions s LEFT JOIN browser_login_details l USING(token_hash)
         WHERE l.public_id IS NULL LIMIT 1",
        )?
        .exists([])?
    {
        return Err(Error::Unavailable);
    }
    tx.commit()?;
    let mode: String = db.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    if mode != "wal" {
        return Err(Error::Unavailable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    mod background;
    mod metering;
    mod pressure;
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use uuid::Uuid;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("dn7-data-{}", Uuid::new_v4())))
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn existing_accounts(root: &Temp) -> Connection {
        let db = connect(&root.0).unwrap();
        db.pragma_update(None, "application_id", APPLICATION_ID)
            .unwrap();
        db.execute_batch(MIGRATION_LOG).unwrap();
        for (index, migration) in MIGRATIONS[..5].iter().enumerate() {
            db.execute_batch(migration).unwrap();
            let checksum = digest(&SHA256, migration.as_bytes());
            db.execute(
                "INSERT INTO schema_migrations VALUES(?,?)",
                params![index + 1, checksum.as_ref()],
            )
            .unwrap();
        }
        db.execute_batch("INSERT INTO accounts(id,email,password_hash,created_at)
            VALUES('old','old@example.invalid','test',123);
            INSERT INTO admin_events(sequence,occurred_at,action,outcome,subject_id,previous,current)
            VALUES(91,456,'account.state','ok','old','active','suspended');").unwrap();
        db
    }

    #[test]
    fn monitor_upgrade_preserves_consent_points_and_open_and_closed_episodes() {
        let root = Temp::new();
        let mut db = existing_accounts(&root);
        for (index, migration) in MIGRATIONS[..26].iter().enumerate().skip(5) {
            db.execute_batch(migration).unwrap();
            let checksum = digest(&SHA256, migration.as_bytes());
            db.execute(
                "INSERT INTO schema_migrations VALUES(?,?)",
                params![index + 1, checksum.as_ref()],
            )
            .unwrap();
        }
        db.execute_batch(
            "INSERT INTO agent_bindings VALUES('slot','old','dev','installation','device',1,NULL);
             INSERT INTO agent_monitors(agent_id,revision,enabled,cpu_percent,memory_percent,disk_percent,
                evaluated_at,last_heartbeat,last_sample,heartbeat_due,sample_due)
             VALUES('installation',5,1,80,90,95,900,900,900,990,990);
             INSERT INTO agent_observations(agent_id,observed_at,memory_bp,disk_bp,receive_bps)
             VALUES('installation',900,400,500,'18446744073709551615');
             INSERT INTO agent_alerts(agent_id,serial,kind,started_at,ended_at,outcome)
             VALUES('installation',1,'offline',600,700,'recovered');
             INSERT INTO agent_alerts(agent_id,serial,kind,started_at,threshold_percent,observed_bp)
             VALUES('installation',2,'cpu',880,80,8400);"
        ).unwrap();
        migrate(&mut db).unwrap();
        migrate(&mut db).unwrap();
        assert!(
            db.query_row(
                "SELECT enabled AND revision=5 AND next_alert=3 AND last_sample=900
               AND elapsed=0 AND last_wall=900 AND o.retained_since=0
               AND o.receive_bps='18446744073709551615' AND o.send_bps IS NULL
             FROM agent_monitors JOIN agent_observations o USING(agent_id)
             CROSS JOIN agent_retention_clock",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
        assert!(db.query_row(
            "SELECT count(*)=2 AND sum(ended_at IS NULL)=1 AND sum(retained_since)=0 FROM agent_alerts",
            [], |r| r.get::<_,bool>(0)
        ).unwrap());
    }

    #[test]
    fn upgrade_preserves_existing_mini_bindings_and_rejects_stale_generations() {
        let root = Temp::new();
        let mut db = existing_accounts(&root);
        for (index, migration) in MIGRATIONS[..25].iter().enumerate().skip(5) {
            db.execute_batch(migration).unwrap();
            let checksum = digest(&SHA256, migration.as_bytes());
            db.execute(
                "INSERT INTO schema_migrations VALUES(?,?)",
                params![index + 1, checksum.as_ref()],
            )
            .unwrap();
        }
        db.execute_batch(
            "INSERT INTO address_profiles(owner_id,recovery_email,verified_at,mini_subject)
            VALUES('old','outside@example.invalid',123,zeroblob(32));",
        )
        .unwrap();
        migrate(&mut db).unwrap();
        let serial = |db: &Connection| {
            db.query_row(
                "SELECT serial FROM mini_login_fences WHERE owner_id='old'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
        };
        let first = serial(&db);
        migrate(&mut db).unwrap();
        db.execute("UPDATE accounts SET suspended=0", []).unwrap();
        assert_eq!(serial(&db), first);
        db.execute("UPDATE accounts SET suspended=1", []).unwrap();
        let stopped = serial(&db);
        assert!(stopped > first);
        db.execute("UPDATE accounts SET suspended=0", []).unwrap();
        let restored = serial(&db);
        assert!(restored > stopped);
        db.execute("UPDATE address_profiles SET mini_subject=NULL", [])
            .unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM mini_login_fences", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        db.execute("UPDATE address_profiles SET mini_subject=zeroblob(32)", [])
            .unwrap();
        assert!(serial(&db) > restored);
    }

    #[test]
    fn old_login_labels_survive_upgrade_without_losing_agent_generations() {
        let root = Temp::new();
        let mut db = existing_accounts(&root);
        db.execute_batch(
            "INSERT INTO browser_sessions VALUES(zeroblob(32),'old',123,86523);
             INSERT INTO browser_sessions VALUES(randomblob(32),'old',123,86523);
             INSERT INTO agent_logins VALUES(zeroblob(32),'old-generation');",
        )
        .unwrap();
        migrate(&mut db).unwrap();
        let labels = |db: &Connection| {
            db.prepare(
                "SELECT public_id FROM browser_login_details
                 WHERE browser='other' AND platform='other' ORDER BY public_id",
            )
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };
        let before = labels(&db);
        assert_eq!(before.len(), 2);
        assert_ne!(before[0], before[1]);
        for id in &before {
            assert_eq!(crate::web::canonical_id(id).unwrap(), *id);
        }
        migrate(&mut db).unwrap();
        assert_eq!(labels(&db), before);
        let generation: String = db
            .query_row(
                "SELECT generation FROM agent_logins JOIN browser_login_details USING(token_hash)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(generation, "old-generation");
        db.execute(
            "DELETE FROM browser_sessions WHERE token_hash=zeroblob(32)",
            [],
        )
        .unwrap();
        assert_eq!(labels(&db).len(), 1);
        assert!(
            !db.prepare("SELECT 1 FROM agent_logins")
                .unwrap()
                .exists([])
                .unwrap()
        );
        db.execute("DELETE FROM browser_login_details", []).unwrap();
        assert!(migrate(&mut db).is_err());
    }

    #[test]
    fn host_keys_upgrade_preserves_inventory_orders_and_owner_isolation() {
        let root = Temp::new();
        let mut db = existing_accounts(&root);
        for (index, migration) in MIGRATIONS.iter().enumerate().take(12).skip(5) {
            db.execute_batch(migration).unwrap();
            let checksum = digest(&SHA256, migration.as_bytes());
            db.execute(
                "INSERT INTO schema_migrations VALUES(?,?)",
                params![index + 1, checksum.as_ref()],
            )
            .unwrap();
        }
        db.execute_batch(
            "INSERT INTO identities(id, owner_id, name, username, kind, version)
            VALUES('login','old','Existing identity','owner','private_key',5);
            INSERT INTO devices(id,owner_id,name,host,port,group_name,tags_json,identity_id,version)
            VALUES ('x','old','First','one.invalid',22,'lab','[]','login',8),
                   ('y','old','Second','two.invalid',2222,'lab','[]','login',17);",
        )
        .unwrap();
        migrate(&mut db).unwrap();
        migrate(&mut db).unwrap();
        let records: String = db
            .query_row(
                "SELECT group_concat(id||'/'||version||'/'||identity_id, ',')
            FROM (SELECT * FROM devices WHERE owner_id='old' ORDER BY id)",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(records, "x/8/login,y/17/login");
        assert_eq!(
            db.query_row(
                "SELECT version FROM identities WHERE id='login'",
                [],
                |row| row.get::<_, u64>(0)
            )
            .unwrap(),
            5
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM host_key_reviews", [], |row| row
                .get::<_, usize>(0))
                .unwrap(),
            0
        );
        let insert = "INSERT INTO host_key_reviews(owner_id,device_id,review_json,confirmed_before)
            VALUES(?,'x',json_object('version',1,'state','pending','source','operator',
              'target',json_object('device_id','x')),0)";
        assert!(db.execute(insert, ["other"]).is_err());
        assert_eq!(db.execute(insert, ["old"]).unwrap(), 1);
        assert_eq!(
            db.execute("DELETE FROM devices WHERE id='x'", []).unwrap(),
            1
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM host_key_reviews", [], |row| row
                .get::<_, usize>(0))
                .unwrap(),
            0
        );
        assert!(
            !db.prepare("PRAGMA foreign_key_check")
                .unwrap()
                .exists([])
                .unwrap()
        );
    }

    #[test]
    fn plan_upgrade_preserves_membership_defaults_audit_sequences_and_immutability() {
        let root = Temp::new();
        let mut db = existing_accounts(&root);
        migrate(&mut db).unwrap();
        migrate(&mut db).unwrap();
        assert!(db.query_row("SELECT plan='free' AND membership_revision=1 AND
            membership_started_at=created_at AND membership_ends_at IS NULL FROM accounts WHERE id='old'",[],|row|row.get::<_,bool>(0)).unwrap());
        assert!(
            db.query_row(
                "SELECT occurred_at=456 AND action='account.state' AND outcome='ok'
            AND subject_id='old' AND previous='active' AND current='suspended' FROM admin_events
            WHERE sequence=91",
                [],
                |row| row.get::<_, bool>(0)
            )
            .unwrap()
        );
        assert!(db.execute("DELETE FROM admin_events", []).is_err());
        assert!(
            db.execute("UPDATE admin_events SET previous='changed'", [])
                .is_err()
        );
        db.execute("INSERT INTO admin_events(occurred_at,action,outcome) VALUES(789,'membership.read','ok')",[]).unwrap();
        assert_eq!(db.last_insert_rowid(), 92);
    }

    #[test]
    fn preflight_refuses_to_erase_an_unexpected_column_or_invent_a_paid_expiry() {
        for statement in [
            "ALTER TABLE admin_events ADD COLUMN private_note TEXT DEFAULT 'original'",
            "UPDATE accounts SET plan='ultra' WHERE id='old'",
        ] {
            let root = Temp::new();
            let mut db = existing_accounts(&root);
            db.execute(statement, []).unwrap();
            let before = catalog(&db).unwrap();
            assert!(migrate(&mut db).is_err());
            assert_eq!(catalog(&db).unwrap(), before);
            assert_eq!(
                db.query_row("SELECT COUNT(*) FROM schema_migrations", [], |r| r
                    .get::<_, usize>(0))
                    .unwrap(),
                5
            );
            assert_eq!(
                db.query_row(
                    "SELECT previous FROM admin_events WHERE sequence=91",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .unwrap(),
                "active"
            );
        }
    }

    #[test]
    fn private_files_foreign_keys_and_wal_are_mandatory() {
        let root = Temp::new();
        let mut db = connect(&root.0).unwrap();
        migrate(&mut db).unwrap();
        let file = root.0.join("control.sqlite3");
        assert_eq!(root.0.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
        for (pragma, mode) in [
            ("foreign_keys", 1),
            ("trusted_schema", 0),
            ("synchronous", 2),
        ] {
            let actual = db
                .pragma_query_value(None, pragma, |row| row.get::<_, i64>(0))
                .unwrap();
            assert_eq!(actual, mode);
        }
        assert_eq!(
            db.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        drop(db);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(connect(&root.0).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(connect(&root.0).is_err());
        assert_eq!(root.0.metadata().unwrap().mode() & 0o777, 0o755);
    }

    #[test]
    fn no_symlinks_hardlinks_or_unrecognized_databases() {
        let root = Temp::new();
        let path = root.0.join("control.sqlite3");
        let mut db = connect(&root.0).unwrap();
        db.execute_batch(
            "CREATE TABLE foreign_data(v TEXT); INSERT INTO foreign_data VALUES('keep');",
        )
        .unwrap();
        assert!(migrate(&mut db).is_err());
        assert_eq!(
            db.query_row("SELECT v FROM foreign_data", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "keep"
        );
        drop(db);
        let saved = root.0.join("foreign");
        fs::rename(&path, &saved).unwrap();
        symlink(&saved, &path).unwrap();
        assert!(connect(&root.0).is_err());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&saved, &path).unwrap();
        assert!(connect(&root.0).is_err());
    }

    #[test]
    fn unsafe_authority_paths_fail_before_database_creation() {
        for kind in ["symlink", "hardlink", "readable", "directory"] {
            let root = Temp::new();
            private_dir(&root.0).unwrap();
            let file = root.0.join("authority.lock");
            let existing = root.0.join("protected");
            fs::write(&existing, b"preserve").unwrap();
            fs::set_permissions(&existing, fs::Permissions::from_mode(0o600)).unwrap();
            match kind {
                "symlink" => symlink(&existing, &file).unwrap(),
                "hardlink" => fs::hard_link(&existing, &file).unwrap(),
                "directory" => fs::create_dir(&file).unwrap(),
                "readable" => {
                    fs::write(&file, []).unwrap();
                    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(Store::open(&root.0).is_err());
            assert!(!root.0.join("control.sqlite3").exists());
            assert_eq!(fs::read(&existing).unwrap(), b"preserve");
        }
    }

    #[tokio::test]
    async fn cancelled_call_keeps_the_writer_lease_until_commit() {
        let root = Temp::new();
        let store = Store::open(&root.0).unwrap();
        let (started, running) = oneshot::channel();
        let (finish, wait) = std::sync::mpsc::channel();
        let call = tokio::spawn(async move {
            store
                .transaction(move |_, _| {
                    started.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(())
                })
                .await
        });
        running.await.unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert!(Store::open(&root.0).is_err());
        finish.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while Store::open(&root.0).is_err() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn bundled_sqlite_is_patched_and_preserves_checked_unsigned_values() {
        // RUSTSEC-2026-0459. Also verify the library linked at runtime.
        assert!(rusqlite::version_number() >= 3_054_000);
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let roundtrip = |n| db.query_row("SELECT ?1", [n], |r| r.get::<_, u64>(0));
        assert_eq!(roundtrip(i64::MAX as u64).unwrap(), i64::MAX as u64);
        assert!(roundtrip(i64::MAX as u64 + 1).is_err());
        assert!(
            db.query_row("SELECT -1", [], |r| r.get::<_, usize>(0))
                .is_err()
        );
    }

    #[test]
    fn migration_is_repeatable_and_detects_changed_or_newer_history() {
        let root = Temp::new();
        let mut db = connect(&root.0).unwrap();
        migrate(&mut db).unwrap();
        migrate(&mut db).unwrap();
        db.execute(
            "INSERT INTO schema_migrations VALUES (999,zeroblob(32))",
            [],
        )
        .unwrap();
        assert!(migrate(&mut db).is_err());
        db.execute("DELETE FROM schema_migrations WHERE version=999", [])
            .unwrap();
        db.execute("UPDATE schema_migrations SET checksum=zeroblob(32)", [])
            .unwrap();
        assert!(migrate(&mut db).is_err());
    }

    #[test]
    fn startup_checks_the_actual_schema_and_foreign_keys() {
        let root = Temp::new();
        let mut db = connect(&root.0).unwrap();
        migrate(&mut db).unwrap();
        db.pragma_update(None, "foreign_keys", false).unwrap();
        db.execute(
            "INSERT INTO browser_sessions VALUES(zeroblob(32),'orphan',1,2)",
            [],
        )
        .unwrap();
        db.pragma_update(None, "foreign_keys", true).unwrap();
        assert!(migrate(&mut db).is_err());
        db.execute("DELETE FROM browser_sessions", []).unwrap();
        migrate(&mut db).unwrap();
        db.execute("DROP TABLE devices", []).unwrap();
        assert!(migrate(&mut db).is_err());
        assert!(db.prepare("SELECT * FROM devices").is_err());
    }

    #[tokio::test]
    async fn failed_operations_roll_back_all_changes() {
        let root = Temp::new();
        let store = Store::open(&root.0).unwrap();
        let result = store
            .transaction(|tx, now| {
                tx.execute(
                    "INSERT INTO auth_attempts VALUES(zeroblob(32), ?, 1)",
                    [now],
                )?;
                Err::<(), _>(Error::VersionConflict)
            })
            .await;
        assert_eq!(result, Err(Error::VersionConflict));
        let remaining = store
            .transaction(|tx, _| {
                Ok(tx.query_row("SELECT COUNT(*) FROM auth_attempts", [], |r| {
                    r.get::<_, usize>(0)
                })?)
            })
            .await
            .unwrap();
        assert_eq!(remaining, 0);
    }
}
