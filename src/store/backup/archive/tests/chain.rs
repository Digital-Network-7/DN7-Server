//! Rehearse recovery on a different machine, with no source, queue, or S3.
use super::super::super::config::Config;
use super::*;
use crate::backup::{execute, private};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

fn put(path: &Path, data: &[u8]) {
    private::write_new(path).unwrap().write_all(data).unwrap();
}
fn policy(tmp: &Temp, cfg: &Config) -> PathBuf {
    let path = tmp.0.join("backup.json");
    let settings = json!({
        "environment":"test","dataset":cfg.dataset,"source":cfg.source,
        "state":cfg.state,"key_file":cfg.key_file,
        "utc_minute":0,"daily_archive":true,"max_mib":64,"reserve_mib":1,"wal_growth_mib":8,
        "s3":{"enabled":true,"endpoint":"https://store.invalid","region":"us-east-1",
            "bucket":"server-backups","prefix":"test-server/","credentials_file":tmp.0.join("absent")}
    });
    put(&path, settings.to_string().as_bytes());
    path
}

fn command(action: &str, policy: &Path, a: &Path, b: &Path) -> Result<Value> {
    let args: Vec<OsString> = vec![action.into(), policy.into(), a.into(), b.into()];
    execute(&args)
}

struct Kit {
    machine: Temp,
    input: PathBuf,
    index: PathBuf,
    policy: PathBuf,
    batches: Vec<Batch>,
}

impl Kit {
    fn new() -> Self {
        let src = Temp::new();
        let (dir, db) = src.database();
        seed(&db, false);
        let cfg = src.config(dir);
        let key = SecretKey::try_from([32; 32].as_slice()).unwrap();
        put(&cfg.key_file, &[32; 32]);
        let source_policy = policy(&src, &cfg);
        let mut batches = Vec::new();
        let machine = Temp::new();
        let input = machine.child("pieces");
        let index = machine.0.join("witness");
        {
            let cat = Catalog::open(&cfg, &key).unwrap();
            // Queue order, not creation time or directory order, is authoritative.
            for (n, t) in [(1, TIME + 3), (2, TIME + 1), (3, TIME + 1)] {
                add(&db, n);
                group(&db, n, n, 1);
                seal(&db);
                let job = cat.begin(Kind::Metering, t).unwrap();
                let batch = job.batch;
                let (file, inv) = capture(&cat, batch).unwrap().unwrap();
                transfer::stage(&cat, job, file, inv).unwrap();
                fs::copy(batch.blob(&cfg.state), batch.blob(&input)).unwrap();
                fs::copy(batch.proof(&cfg.state), batch.proof(&input)).unwrap();
                batches.push(batch);
            }
            // This is a read-only operation, even while the uploader owns its lock.
            let result =
                command("chain-index", &source_policy, Path::new("local"), &index).unwrap();
            assert_eq!(result["batches"], 3);
            assert_eq!(result["first"], json!(batches[0]));
            assert_eq!(result["last"], json!(batches[2]));
            assert_eq!(result["chain_verified"], false);
            assert!(command("chain-index", &source_policy, Path::new("local"), &index).is_err());
        }
        let mut dest = machine.config(machine.0.join("lost"));
        dest.dataset = cfg.dataset;
        put(&dest.key_file, &[32; 32]);
        let policy = policy(&machine, &dest);
        Self {
            machine,
            input,
            index,
            policy,
            batches,
        }
    }

    fn check(&self) -> Result<Value> {
        command("verify-chain", &self.policy, &self.index, &self.input)
    }
}

#[test]
fn offline_chain_verifies_exact_scope_without_opening_a_queue_or_publishing_plaintext() {
    let k = Kit::new();
    let queue = k.machine.0.join("state/queue.sqlite3");
    assert!(!queue.exists());
    let report = k.check().unwrap();
    assert!(!queue.exists());
    put(&queue, b"broken");
    fs::set_permissions(&k.input, fs::Permissions::from_mode(0o500)).unwrap();
    let again = k.check();
    fs::set_permissions(&k.input, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(again.unwrap(), report);
    assert_eq!(fs::read(queue).unwrap(), b"broken");
    assert_eq!(report["first"], json!(k.batches[0]));
    assert_eq!(report["last"], json!(k.batches[2]));
    assert_eq!(report["batches"], 3);
    assert_eq!(report["receipts"], 3);
    assert_eq!(report["renewals"], 0);
    assert_eq!(report["chain_verified"], true);
    assert_eq!(report["source_checked"], false);
    assert_eq!(report["automatic_deletion"], false);
    assert_eq!(fs::read_dir(&k.input).unwrap().count(), 6);
    assert!(!k.machine.0.join("lost").exists());
    let page = command("chain-list", &k.policy, &k.index, Path::new("1")).unwrap();
    assert_eq!(page["entries"], json!(&k.batches[1..]));
    assert_eq!(page["chain_verified"], false);
    assert_eq!(page["next"], Value::Null);
}

#[test]
fn missing_first_middle_tail_or_extra_files_are_never_accepted_as_a_shorter_chain() {
    let k = Kit::new();
    for b in &k.batches {
        for path in [b.blob(&k.input), b.proof(&k.input)] {
            let elsewhere = k.machine.0.join("piece");
            fs::rename(&path, &elsewhere).unwrap();
            assert!(k.check().is_err());
            fs::rename(elsewhere, path).unwrap();
        }
    }
    let other = k.input.join("extra");
    put(&other, b"extra");
    assert!(k.check().is_err());
    fs::remove_file(other).unwrap();
    k.check().unwrap();
}

#[test]
fn wrong_key_damaged_anchor_and_mixed_payloads_cannot_pass_offline_checks() {
    let k = Kit::new();
    let a = k.batches[0].blob(&k.input);
    let b = k.batches[1].blob(&k.input);
    let old = fs::read(&a).unwrap();
    fs::copy(b, &a).unwrap();
    assert!(k.check().is_err());
    fs::write(&a, old).unwrap();
    let key = k.machine.0.join("key");
    fs::write(&key, [33; 32]).unwrap();
    assert!(k.check().is_err());
    fs::write(&key, [32; 32]).unwrap();
    let original = fs::read(&k.index).unwrap();
    let mut damaged = original.clone();
    damaged[23] ^= 1;
    fs::write(&k.index, damaged).unwrap();
    assert!(k.check().is_err());
    fs::write(&k.index, &original).unwrap();
    let alias = k.machine.0.join("alias");
    symlink(&k.index, &alias).unwrap();
    assert!(command("verify-chain", &k.policy, &alias, &k.input).is_err());
    assert!(
        command(
            "verify-chain",
            &k.policy,
            &k.index,
            &k.machine.0.join("state")
        )
        .is_err()
    );
    assert_eq!(fs::read(&k.index).unwrap(), original);
    k.check().unwrap();
}

#[test]
fn matching_files_cannot_bridge_a_missing_or_misordered_predecessor() {
    let k = Kit::new();
    let key = SecretKey::try_from([32; 32].as_slice()).unwrap();
    let batches = k
        .batches
        .iter()
        .map(|b| {
            let m = Manifest::parse(&key, &fs::read(b.proof(&k.input)).unwrap(), *b, MAX_BYTES)
                .unwrap();
            verify_blob(&key, &m, &b.blob(&k.input)).unwrap();
            m
        })
        .collect::<Vec<_>>();
    for plan in [&[1, 2][..], &[0, 2], &[0, 1, 1], &[2, 1, 0], &[0, 1, 0]] {
        let mut chain = Chain::default();
        assert!(
            plan.iter()
                .try_for_each(|i| chain.append(batches[*i]))
                .is_err()
        );
    }
    let mut chain = Chain::default();
    chain.append(batches[0]).unwrap();
    let mut shifted = batches[1];
    shifted.inventory.range.as_mut().unwrap().legacy_control += 1;
    assert_eq!(chain.append(shifted), Err(Error::Integrity));
    let mut changed = batches[1];
    changed.inventory.range.as_mut().unwrap().from = Cursor::Events(8);
    assert_eq!(chain.append(changed), Err(Error::Integrity));
    chain.append(batches[1]).unwrap();
    assert_eq!(chain.counts(), (2, 0, 0));
}

#[test]
fn indexed_prefix_grows_only_after_local_recovery_then_verified_remote_readback() {
    let src = Temp::new();
    let (dir, db) = src.database();
    seed(&db, false);
    let cfg = src.config(dir);
    let key = SecretKey::try_from([32; 32].as_slice()).unwrap();
    put(&cfg.key_file, &[32; 32]);
    let policy = policy(&src, &cfg);
    let input = src.child("pairs");
    let previous = src.0.join("original");
    let pending = src.0.join("while-pending");
    let complete = src.0.join("complete");
    let verified = src.0.join("verified");
    let index = |mode: &str, dest: &Path| command("chain-index", &policy, Path::new(mode), dest);
    let c = Catalog::open(&cfg, &key).unwrap();
    for seq in 1..=2 {
        add(&db, seq);
        group(&db, seq, seq, 1);
        seal(&db);
        let job = c.begin(Kind::Metering, TIME).unwrap();
        let (f, inv) = capture(&c, job.batch).unwrap().unwrap();
        transfer::stage(&c, job, f, inv).unwrap();
        let batch = job.batch;
        if seq == 1 {
            assert_eq!(index("local", &previous).unwrap()["batches"], 1);
            assert_eq!(index("verified", &verified), Err(Error::Incomplete));
        } else {
            // Simulate a crash between the durable pair and the queue commit.
            c.db.execute(
                "UPDATE jobs SET phase=0,stored_bytes=NULL,records=NULL,digest=NULL
                        WHERE id=?",
                [batch.id.as_bytes()],
            )
            .unwrap();
            assert_eq!(index("local", &pending).unwrap()["batches"], 1);
            assert_eq!(
                command("verify-chain", &policy, &previous, &input).unwrap()["batches"],
                1
            );
            assert!(transfer::recover(&c, job).unwrap());
            assert_eq!(index("local", &complete).unwrap()["batches"], 2);
            assert_eq!(
                index("verified", &src.0.join("first-only")).unwrap()["batches"],
                1
            );
        }
        let body = fs::read(batch.blob(&cfg.state)).unwrap();
        let proof = fs::read(batch.proof(&cfg.state)).unwrap();
        put(&batch.blob(&input), &body);
        put(&batch.proof(&input), &proof);
        publish_one(&c, &body, &proof);
    }
    assert_eq!(index("verified", &verified).unwrap()["batches"], 2);
    for file in [&verified, &complete] {
        let r = command("verify-chain", &policy, file, &input).unwrap();
        assert_eq!(r["receipts"], 2);
        assert_eq!(r["source_checked"], false);
        assert_eq!(r["remote_checked"], false);
    }
    assert_eq!(
        command("verify-chain", &policy, &previous, &input),
        Err(Error::Integrity)
    );
}

#[test]
fn a_legacy_only_prefix_can_transition_to_the_first_sealed_event() {
    let src = Temp::new();
    let (dir, mut db) = prior_schema(&src);
    add(&db, 5);
    renewal(&db, CONTROL);
    store::migrate(&mut db).unwrap();
    let cfg = src.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    let job = c.begin(Kind::Metering, TIME).unwrap();
    let history = Source::observe(&db).unwrap();
    let head = Header {
        format: 1,
        schema: 30,
        batch: job.batch,
        legacy_task: history.task,
        legacy_control: history.control,
        from: Cursor::Receipts(0, 0),
        previous: None,
    };
    let mut inv = head.inventory().unwrap();
    let mut bytes = encode(&head).unwrap();
    while let Some(frame) = read::next(&db, history, inv.range.unwrap().to).unwrap() {
        let row = encode(&frame).unwrap();
        advance(&mut inv, &frame, &row).unwrap();
        bytes.extend(row);
    }
    let src = Scratch::new(&cfg.state).unwrap();
    src.file().write_all(&bytes).unwrap();
    let original = transfer::stage(&c, job, src, inv).unwrap();
    let mut chain = Chain::default();
    chain.append(original).unwrap();
    assert_eq!(chain.counts(), (1, 1, 2));
    db.execute("INSERT INTO traffic_tasks(id,allocation_id,kind,task_id,max_bytes) VALUES(8,?,'download',?,zeroblob(8))",
        params![ALLOC,Uuid::new_v4().to_string()]).unwrap();
    db.execute(
        "INSERT INTO traffic_receipts VALUES(8,?,randomblob(32))",
        [1u64.to_be_bytes()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO meter_archive_events(kind,task,first_sequence,last_sequence,records)
        VALUES('receipt',8,?1,?1,1)",
        [1u64.to_be_bytes()],
    )
    .unwrap();
    seal(&db);
    let next = c.begin(Kind::Metering, TIME + 1).unwrap();
    let (f, inv) = capture(&c, next.batch).unwrap().unwrap();
    let m = transfer::stage(&c, next, f, inv).unwrap();
    verify_blob(&key, &m, &m.batch.blob(&cfg.state)).unwrap();
    assert_eq!(inv.range.unwrap().to, Cursor::Events(1));
    chain.append(m).unwrap();
    assert_eq!(chain.counts(), (2, 1, 3));
}
