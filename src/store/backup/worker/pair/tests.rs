use super::super::*;
use crate::backup::{Manifest, Temp};
use orion::aead::SecretKey;
use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
};

const KEY: [u8; 32] = [13; 32];
const TIME: i64 = 1_796_083_200_000;

fn put(path: &Path, data: &[u8]) {
    private::write_new(path).unwrap().write_all(data).unwrap();
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn record(db: &Connection, n: u64) {
    let seq = n.to_be_bytes();
    db.execute(
        "INSERT INTO traffic_receipts VALUES(7,?,randomblob(32))",
        [seq],
    )
    .unwrap();
    db.execute(
        "INSERT INTO meter_archive_events(kind,task,first_sequence,last_sequence,records)
                VALUES('receipt',7,?1,?1,1)",
        [seq],
    )
    .unwrap();
    db.execute("UPDATE meter_archive_source SET sealed_through=?", [n])
        .unwrap();
}

struct Case {
    machine: Temp,
    batch: Batch,
    input: PathBuf,
    state: PathBuf,
    policy: PathBuf,
    dest: PathBuf,
}

impl Case {
    fn new(kind: Kind) -> Self {
        let source = Temp::new();
        let (src, db) = source.database();
        let cfg = source.config(src);
        let key = SecretKey::try_from(KEY.as_slice()).unwrap();
        let c = Catalog::open(&cfg, &key).unwrap();
        if kind == Kind::Metering {
            db.execute_batch("
                INSERT INTO accounts(id,email,password_hash,created_at) VALUES('318c17f3-d60b-4519-baae-3c3163464182','pair@example.invalid','disabled',1);
                INSERT INTO traffic_periods VALUES('318c17f3-d60b-4519-baae-3c3163464182',1796083200,'{}');
                INSERT INTO traffic_allocations(allocation_id,owner_id,period,control_id,phase,permission,totals,expires_ms,rate_until_ms)
                    VALUES('21dd1dfc-f460-4b4f-a8ff-6596edba1da0','318c17f3-d60b-4519-baae-3c3163464182',1796083200,'35373972-9a30-4317-8aac-068a9dac12e3','orphaned','{}','{}',2000,2250);
                INSERT INTO meter_generations(control_id,closed) VALUES('35373972-9a30-4317-8aac-068a9dac12e3',1);
                INSERT INTO traffic_tasks(id,allocation_id,kind,task_id,max_bytes) VALUES(7,'21dd1dfc-f460-4b4f-a8ff-6596edba1da0','upload','d4137ba2-3236-4c85-a203-b70eb88e3224',zeroblob(8));
            ").unwrap();
            record(&db, 1);
            local(&c, kind, TIME - 1, true).unwrap().unwrap();
            record(&db, 2);
        }
        let batch = local(&c, kind, TIME, true).unwrap().unwrap();

        // Only the selected pair, the original key, and public metadata
        // survive. The old database and the whole queue disappear here.
        let machine = Temp::new();
        let input = machine.child("sealed pair");
        for (old, new) in [
            (batch.blob(&cfg.state), batch.blob(&input)),
            (batch.proof(&cfg.state), batch.proof(&input)),
        ] {
            fs::copy(old, new).unwrap();
        }
        let state = machine.child("state");
        let policy = machine.0.join("policy.json");
        let key_file = machine.0.join("key");
        let dest = machine.0.join("recovered");
        put(&key_file, &KEY);
        let config = json!({"environment":"test","dataset":batch.dataset,
            "source":machine.0.join("missing"),"state":state,"key_file":key_file,
            "utc_minute":0,"daily_archive":true,"max_mib":64,"reserve_mib":1,"wal_growth_mib":8,
            "s3":{"enabled":true,"endpoint":"https://store.invalid","region":"us-east-1",
                "bucket":"test","prefix":"test/","credentials_file":machine.0.join("absent")}});
        put(&policy, config.to_string().as_bytes());
        Self {
            machine,
            batch,
            input,
            state,
            policy,
            dest,
        }
    }

    fn args(&self) -> Vec<OsString> {
        vec![
            "restore-pair".into(),
            self.policy.clone().into_os_string(),
            label(self.batch.kind).into(),
            self.batch.created_ms.to_string().into(),
            self.batch.id.to_string().into(),
            self.input.clone().into_os_string(),
            self.dest.clone().into_os_string(),
        ]
    }

    fn clean(&self) {
        assert!(!self.dest.exists());
        assert_eq!(fs::read_dir(&self.state).unwrap().count(), 0);
        assert!(!fs::read_dir(&self.machine.0).unwrap().any(|p| {
            p.unwrap()
                .file_name()
                .as_encoded_bytes()
                .starts_with(b".dn7-")
        }));
    }
}

#[test]
fn full_restore_from_read_only_pair_needs_no_queue_source_or_cloud() {
    let c = Case::new(Kind::Full);
    let queue = c.state.join("queue.sqlite3");
    put(&queue, b"broken");
    mode(&c.state, 0o500);
    mode(&c.input, 0o500);
    let outcome = execute(&c.args());
    mode(&c.state, 0o700);
    mode(&c.input, 0o700);
    let report = outcome.unwrap();
    assert_eq!(report["restored"], json!(c.batch));
    assert_eq!(report["verification"], "single_pair");
    assert_eq!(fs::read(&queue).unwrap(), b"broken");
    assert_eq!(fs::read_dir(&c.state).unwrap().count(), 1);
    assert_eq!(fs::read_dir(&c.input).unwrap().count(), 2);
    let output = c.dest.join("control.sqlite3");
    assert_eq!(fs::read_dir(&c.dest).unwrap().count(), 1);
    snapshot::verify_for(&output, Some(c.batch.dataset)).unwrap();
    let before = fs::read(&output).unwrap();
    assert_eq!(execute(&c.args()), Err(Error::Access));
    assert_eq!(fs::read(output).unwrap(), before);
}

#[test]
fn later_metering_pair_recovers_only_that_batch_and_never_attests_the_chain() {
    let c = Case::new(Kind::Metering);
    let report = execute(&c.args()).unwrap();
    assert_eq!(report["records"], 1);
    assert_eq!(report["chain_verified"], false);
    assert_eq!(report["restored"], json!(c.batch));
    assert_eq!(fs::read_dir(&c.state).unwrap().count(), 0);
    assert_eq!(fs::read_dir(&c.dest).unwrap().count(), 1);
    let text = fs::read_to_string(c.dest.join("metering.jsonl")).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert!(!lines[0]["previous"].is_null());
    assert_eq!(lines[1]["event"], 2);
}

#[test]
fn only_explicit_pair_mode_accepts_the_exact_batch_and_scope() {
    let c = Case::new(Kind::Full);
    for (at, value) in [
        (2, "metering".to_owned()),
        (3, (TIME + 1).to_string()),
        (4, Uuid::new_v4().to_string()),
    ] {
        let mut args = c.args();
        args[at] = value.into();
        assert!(execute(&args).is_err());
    }
    let mut normal = c.args();
    normal[0] = "restore-local".into();
    assert_eq!(execute(&normal), Err(Error::Config));
    let key = c.machine.0.join("key");
    fs::write(&key, [19; 32]).unwrap();
    assert_eq!(execute(&c.args()), Err(Error::Integrity));
    fs::write(key, KEY).unwrap();
    let config: Value = serde_json::from_slice(&fs::read(&c.policy).unwrap()).unwrap();
    for (field, value) in [
        ("environment", json!("production")),
        ("dataset", json!(Uuid::new_v4())),
    ] {
        let mut changed = config.clone();
        changed[field] = value;
        fs::write(&c.policy, changed.to_string()).unwrap();
        assert_eq!(execute(&c.args()), Err(Error::Integrity));
    }
    c.clean();
}

#[test]
fn rejected_versions_or_damaged_content_never_publish_plaintext() {
    let c = Case::new(Kind::Full);
    let proof = c.batch.proof(&c.input);
    let bytes = fs::read(&proof).unwrap();
    let key = SecretKey::try_from(KEY.as_slice()).unwrap();
    let original = Manifest::parse(&key, &bytes, c.batch, 64 << 20).unwrap();
    let mut wrong = original;
    wrong.version += 1;
    fs::write(&proof, wrong.serialize(&key).unwrap()).unwrap();
    assert_eq!(execute(&c.args()), Err(Error::Integrity));
    wrong = original;
    wrong.inventory.schema += 1;
    fs::write(&proof, wrong.serialize(&key).unwrap()).unwrap();
    assert_eq!(execute(&c.args()), Err(Error::Integrity));
    fs::write(proof, bytes).unwrap();
    let blob = c.batch.blob(&c.input);
    let mut bytes = fs::read(&blob).unwrap();
    bytes[81] ^= 1;
    fs::write(blob, bytes).unwrap();
    assert_eq!(execute(&c.args()), Err(Error::Integrity));
    c.clean();
}

#[test]
fn pair_and_destination_cannot_alias_protected_locations_or_links() {
    let c = Case::new(Kind::Full);
    for bad in [
        c.input.join("nested"),
        c.state.join("nested"),
        c.machine.0.join("missing"),
        c.machine.0.join("absent"),
    ] {
        let mut args = c.args();
        args[6] = bad.clone().into_os_string();
        assert_eq!(execute(&args), Err(Error::Access));
        assert!(!bad.exists());
    }
    let broken = c.machine.0.join("nowhere");
    symlink(&broken, &c.dest).unwrap();
    assert_eq!(execute(&c.args()), Err(Error::Access));
    assert!(c.dest.is_symlink() && !broken.exists());
    fs::remove_file(&c.dest).unwrap();
    let extra = c.input.join("queue.sqlite3");
    put(&extra, b"orphan");
    assert!(execute(&c.args()).is_err());
    assert_eq!(fs::read(&extra).unwrap(), b"orphan");
    fs::remove_file(extra).unwrap();
    let proof = c.batch.proof(&c.input);
    mode(&proof, 0o644);
    assert_eq!(execute(&c.args()), Err(Error::Access));
    mode(&proof, 0o600);
    let outside = c.machine.0.join("original");
    fs::rename(&proof, &outside).unwrap();
    assert!(execute(&c.args()).is_err());
    symlink(&outside, &proof).unwrap();
    assert!(execute(&c.args()).is_err());
    fs::remove_file(&proof).unwrap();
    fs::hard_link(&outside, &proof).unwrap();
    assert!(execute(&c.args()).is_err());
    c.clean();
}

#[test]
fn a_copied_pair_must_be_separate_and_never_becomes_an_implicit_fallback() {
    let c = Case::new(Kind::Full);
    let mut config: Value = serde_json::from_slice(&fs::read(&c.policy).unwrap()).unwrap();
    let alias = c.machine.0.join("alias");
    symlink(&c.input, &alias).unwrap();
    for source in [c.input.clone(), alias.join("lost")] {
        config["source"] = json!(source);
        fs::write(&c.policy, config.to_string()).unwrap();
        assert_eq!(execute(&c.args()), Err(Error::Access));
    }
    config["source"] = json!(c.machine.0.join("missing"));
    config["state"] = json!(c.input);
    fs::write(&c.policy, config.to_string()).unwrap();
    assert_eq!(execute(&c.args()), Err(Error::Access));
    assert_eq!(fs::read_dir(&c.input).unwrap().count(), 2);

    let mut ordinary = c.args();
    ordinary.remove(5);
    ordinary[0] = "restore-local".into();
    assert!(execute(&ordinary).is_err());
    assert!(!c.input.join("queue.sqlite3").exists());
    assert!(c.batch.blob(&c.input).exists() && c.batch.proof(&c.input).exists());
    c.clean();
}

#[test]
fn an_alternate_spelling_must_not_publish_into_an_input_or_source() {
    let c = Case::new(Kind::Full);
    for name in ["STATE/new", "SEALED PAIR/new", "MISSING"] {
        let mut args = c.args();
        let alias = c.machine.0.join(name);
        args[6] = alias.clone().into_os_string();
        assert!(execute(&args).is_err(), "wrote to alias {name}");
        assert!(!alias.exists());
    }
    c.machine.child("missing");
    let mut args = c.args();
    args[6] = c.machine.0.join("MISSING/new").into_os_string();
    assert!(execute(&args).is_err());
    assert_eq!(
        fs::read_dir(c.machine.0.join("missing")).unwrap().count(),
        0
    );
    c.clean();
}

#[test]
fn a_normalizing_filesystem_cannot_receive_a_restore_at_the_missing_source() {
    let c = Case::new(Kind::Full);
    let probe = c.machine.child("probe");
    let (composed, decomposed) = ("caf\u{e9}", "cafe\u{301}");
    fs::create_dir(probe.join(decomposed)).unwrap();
    let same = probe.join(composed).exists();
    let mut config: Value = serde_json::from_slice(&fs::read(&c.policy).unwrap()).unwrap();
    let source = c.machine.0.join(composed);
    config["source"] = json!(source);
    fs::write(&c.policy, config.to_string()).unwrap();
    let mut args = c.args();
    args[6] = c.machine.0.join(decomposed).into_os_string();
    let result = execute(&args);
    if same {
        assert_eq!(result, Err(Error::Access));
    } else {
        assert_eq!(result.unwrap()["restored"], json!(c.batch));
    }
    assert!(!source.exists());
    c.clean();
}
