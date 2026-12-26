mod health;
use super::*;
use crate::backup::{Temp, now_ms};
use orion::aead::SecretKey;
use std::{
    ffi::OsString,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

const T: i64 = 1796083200000;

fn reserved_restore_path(action: &str) {
    let t = Temp::new();
    let (source, db) = t.database();
    let cfg = t.config(source.clone());
    write(&cfg.key_file, &[37; 32]);
    let policy = t.0.join("recovery.json");
    let config = json!({
        "environment":"test","dataset":cfg.dataset,"source":source,"state":cfg.state,
        "key_file":cfg.key_file,"daily_archive":true,"utc_minute":0,"max_mib":64,
        "reserve_mib":1,"wal_growth_mib":4,
        "s3":{"enabled":true,"endpoint":"https://store.invalid","region":"us-east-1",
        "bucket":"server-backups","prefix":"test/","credentials_file":t.0.join("absent")}
    });
    write(&policy, config.to_string().as_bytes());
    let batch = execute(&["snapshot".into(), policy.clone().into_os_string()]).unwrap();
    let batch: Batch = serde_json::from_value(batch["captured"][0].clone()).unwrap();
    drop(db);
    fs::rename(&source, t.0.join("offline")).unwrap();
    let scratch = cfg.state.join(format!(".dn7-{}.part", Uuid::new_v4()));
    write(&scratch, b"keep");
    let call = |target: &Path| {
        execute(&[
            action.into(),
            policy.clone().into_os_string(),
            "full".into(),
            batch.created_ms.to_string().into(),
            batch.id.to_string().into(),
            target.as_os_str().into(),
        ])
    };
    // No credentials exist. A remote request must be rejected before a
    // client is constructed, and neither command should touch the queue.
    for name in ["DATA", "state/child", "absent"] {
        let target = t.0.join(name);
        assert_eq!(call(&target), Err(Error::Access));
        assert!(!target.exists());
        assert_eq!(fs::read(&scratch).unwrap(), b"keep");
    }
    let dangling = t.0.join("dangling");
    symlink(&source, &dangling).unwrap();
    assert_eq!(call(&dangling), Err(Error::Access));
    assert!(dangling.is_symlink());
    assert!(!source.exists());
    assert_eq!(fs::read(&scratch).unwrap(), b"keep");
    let valid = t.0.join("new");
    if action == "restore-local" {
        assert_eq!(call(&valid).unwrap()["restored"], json!(batch));
        snapshot::verify_for(&valid.join("control.sqlite3"), Some(cfg.dataset)).unwrap();
    } else {
        assert_eq!(call(&valid), Err(Error::NotFound));
        assert!(!valid.exists());
    }
}

#[test]
fn restore_local_protects_missing_source_aliases_before_opening_the_queue() {
    reserved_restore_path("restore-local");
}

#[test]
fn restore_remote_protects_missing_source_aliases_before_reading_credentials() {
    reserved_restore_path("restore-remote");
}

#[test]
fn schedule_respects_quiet_window_independent_intervals_and_clock_rollback() {
    let tmp = Temp::new();
    let (dir, _writer) = tmp.database();
    let mut cfg = tmp.config(dir);
    cfg.utc_minute = 18 * 60 + 30;
    cfg.full_interval_days = Some(2);
    cfg.s3 = None;
    let key = SecretKey::generate().unwrap();
    let boundary = T + 1110 * 60_000;
    let c = Catalog::open(&cfg, &key).unwrap();
    assert_eq!(
        cycle(&c, "run", boundary - 1).unwrap()["captured"],
        json!([])
    );
    assert!(c.pending(None, false).unwrap().is_none());
    assert_eq!(
        cycle(&c, "run", boundary).unwrap()["captured"][0]["kind"],
        "full"
    );
    assert!(!due(&c, Kind::Metering, boundary + 1).unwrap());
    assert_eq!(
        cycle(&c, "run", boundary + DAY).unwrap()["captured"],
        json!([])
    );
    assert!(!due(&c, Kind::Full, boundary + DAY + 1).unwrap());
    assert!(due(&c, Kind::Full, boundary + 2 * DAY).unwrap());
    assert_eq!(
        cycle(&c, "run", boundary + 2 * DAY).unwrap()["captured"][0]["kind"],
        "full"
    );
    assert_eq!(cycle(&c, "run", boundary + DAY), Err(Error::Clock));
    let report = status::report(&cfg, &key).unwrap();
    assert_eq!(report["full"]["awaiting_remote"], 2);
    assert_eq!(report["health"]["full"]["last_error"], "clock");
    assert_eq!(report["health"]["metering"]["last_error"], "clock");
    assert!(c.pending(None, true).unwrap().is_none());
    assert_eq!(cycle(&c, "sync", boundary + 2 * DAY), Err(Error::Disabled));
    assert_eq!(
        cycle(&c, "run", boundary + 1000 * DAY).unwrap()["captured"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        status::report(&cfg, &key).unwrap()["full"]["awaiting_remote"],
        3
    );
}

#[test]
fn failed_upload_is_visible_while_valid_local_backups_continue() {
    let tmp = Temp::new();
    let (dir, writer) = tmp.database();
    let cfg = tmp.config(dir);
    let key = SecretKey::generate().unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    // Credential file deliberately absent; no network request can start.
    assert_eq!(cycle(&c, "run", T), Err(Error::NotFound));
    assert_eq!(cycle(&c, "run", T + DAY), Err(Error::NotFound));
    let report = status::report(&cfg, &key).unwrap();
    assert_eq!(report["attention"], true);
    assert_eq!(report["full"]["awaiting_remote"], 2);
    assert_eq!(report["full"]["verified_batches"], 0);
    assert_eq!(report["full"]["last_verified_ms"], Value::Null);
    assert_eq!(report["health"]["send_full"]["consecutive_failures"], 2);
    assert_eq!(report["health"]["send_full"]["last_error"], "not_found");
    assert!(!report.to_string().contains("credentials"));
    assert!(status::report(&cfg, &SecretKey::generate().unwrap()).is_err());
    assert_eq!(
        writer
            .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
}

fn write(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut f = private::write_new(path).unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn worker_uses_no_secrets_in_arguments_and_restores_offline_without_the_source() {
    let tmp = Temp::new();
    let (dir, writer) = tmp.database();
    let config = tmp.config(dir.clone());
    let path = tmp.0.join("worker.json");
    write(&config.key_file, &[29; 32]);
    let policy = json!({"environment":"test","dataset":config.dataset,"source":dir,
        "state":config.state,"key_file":config.key_file,"utc_minute":10,"daily_archive":true,
        "full_interval_days":1,"max_mib":64,"reserve_mib":1,"wal_growth_mib":4});
    write(&path, policy.to_string().as_bytes());
    let call = |action: &str| execute(&[action.into(), path.clone().into_os_string()]);
    assert_eq!(
        execute(&["identity".into(), dir.clone().into_os_string()]).unwrap()["dataset"],
        policy["dataset"]
    );
    assert!(matches!(call("status"), Err(Error::NotFound)));
    assert!(!config.state.join("worker.lock").exists());
    let record = call("snapshot").unwrap();
    let info = record["captured"][0].clone();
    let report = call("status").unwrap();
    assert_eq!(report["full"]["recent"][0]["batch"], info);
    assert_eq!(report["automatic_deletion"], false);
    assert_eq!(report["remote_enabled"], false);
    assert_eq!(call("sync"), Err(Error::Disabled));
    drop(writer);
    fs::rename(&dir, tmp.0.join("offline")).unwrap();
    let restore = |dest: &Path| {
        let args: Vec<OsString> = vec![
            "restore-local".into(),
            path.clone().into_os_string(),
            "full".into(),
            info["created_ms"].to_string().into(),
            info["id"].as_str().unwrap().into(),
            dest.as_os_str().into(),
        ];
        execute(&args)
    };
    let fresh = tmp.0.join("restored");
    assert_eq!(restore(&config.state.join("bad")), Err(Error::Access));
    assert_eq!(restore(&dir), Err(Error::Access));
    // A damaged payload must not consume a restore destination. After
    // repair the exact same recovery command should be safe to retry.
    let batch: Batch = serde_json::from_value(info.clone()).unwrap();
    let blob = batch.blob(&config.state);
    let mut damaged = fs::read(&blob).unwrap();
    damaged[0] ^= 1;
    fs::write(&blob, &damaged).unwrap();
    assert!(restore(&fresh).is_err());
    assert!(!fresh.exists());
    assert!(!fs::read_dir(&config.state).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .as_encoded_bytes()
            .ends_with(b".part")
    }));
    damaged[0] ^= 1;
    fs::write(&blob, &damaged).unwrap();
    assert_eq!(restore(&fresh).unwrap()["restored"], info);
    assert_eq!(restore(&fresh), Err(Error::Access));
    let db_file = fresh.join("control.sqlite3");
    assert_eq!(
        db_file.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut db = crate::store::connect(&fresh).unwrap();
    crate::store::migrate(&mut db).unwrap();
    assert_eq!(snapshot::identity(&fresh).unwrap(), config.dataset);
    assert_eq!(call("snapshot"), Err(Error::NotFound));
    assert_eq!(
        call("status").unwrap()["health"]["full"]["last_error"],
        "not_found"
    );
    let other = tmp.0.join("other");
    symlink(&path, &other).unwrap();
    assert!(Config::load(&other).is_err());
    fs::set_permissions(&config.key_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(call("snapshot"), Err(Error::Access));
}

#[test]
fn malformed_config_mixed_targets_and_unknown_commands_never_create_work() {
    let t = Temp::new();
    let (dir, _writer) = t.database();
    let cfg = t.config(dir.clone());
    let cfgfile = t.0.join("worker.json");
    write(&cfg.key_file, &[1; 32]);
    let base = json!({"environment":"test","source":dir,"state":cfg.state,"dataset":cfg.dataset,
        "key_file":cfg.key_file,"daily_archive":false,"utc_minute":10,"max_mib":16,"reserve_mib":1,"wal_growth_mib":1});
    for (i,(field,value)) in [
        ("secret_key",json!("must not be read")),
        ("source",json!(cfg.state)),
        ("key_file",json!(dir.join("key"))),
        ("utc_minute",json!(1440)),
        ("full_interval_days",json!(0)),
        ("daily_archive",json!(0)),
        ("s3",json!([])),
        ("s3",json!({"endpoint":"https://store.invalid","bucket":"test","region":"us-east-1","enabled":false,"prefix":"test/../","credentials_file":t.0.join("s3")})),
    ].into_iter().enumerate(){
        let mut input=base.clone();
        input[field]=value;
        let test=t.0.join(format!("{i}.json"));
        write(&test,input.to_string().as_bytes());
        assert!(Config::load(&test).is_err(),"{field}");
    }
    write(&cfgfile, base.to_string().as_bytes());
    assert_eq!(
        execute(&["wipe".into(), cfgfile.into_os_string()]),
        Err(Error::Config)
    );
    assert!(!cfg.state.join("worker.lock").exists());
    let mut key_cfg = cfg;
    key_cfg.dataset = Uuid::new_v4();
    let key = key_cfg.key().unwrap();
    let c = Catalog::open(&key_cfg, &key).unwrap();
    assert_eq!(
        cycle(&c, "snapshot", now_ms().unwrap()),
        Err(Error::Integrity)
    );
    assert!(c.pending(None, true).unwrap().is_none());
}

// Use the actual writer schema and the same worker paths as the CLI. Only
// the ledger tests construct and evaluate business data.
pub(crate) fn rehearse_ledger<T>(
    write: impl FnOnce(&mut Connection) -> T,
    inspect_stopped: impl FnOnce(&std::path::Path),
    check: impl FnOnce(T, &mut Connection, &[Value]),
) {
    let tmp = Temp::new();
    let (dir, mut source) = tmp.database();
    let mut cfg = tmp.config(dir.clone());
    cfg.s3 = None;
    let key = SecretKey::generate().unwrap();
    let expected = write(&mut source);
    let (full, archive) = {
        let c = Catalog::open(&cfg, &key).unwrap();
        let archive = local(&c, Kind::Metering, T, true).unwrap().unwrap();
        let full = local(&c, Kind::Full, T + 1, true).unwrap().unwrap();
        (full, archive)
    };
    drop(source);
    fs::rename(&dir, tmp.0.join("offline")).unwrap();
    let recovered = tmp.0.join("restored");
    let records = tmp.0.join("events");
    {
        let c = Catalog::open(&cfg, &key).unwrap();
        let target = Destination::new(&cfg, &recovered).unwrap();
        restore(&c, false, full, target).unwrap();
        let target = Destination::new(&cfg, &records).unwrap();
        restore(&c, false, archive, target).unwrap();
    }
    inspect_stopped(&recovered);
    let rows = fs::read_to_string(records.join("metering.jsonl"))
        .unwrap()
        .lines()
        .skip(1)
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .collect::<Vec<_>>();
    let mut db = crate::store::connect(&recovered).unwrap();
    crate::store::migrate(&mut db).unwrap();
    check(expected, &mut db, &rows);
    // Re-open the same queue after moving the restored database into place.
    // Already authenticated groups must not be exported a second time.
    drop(db);
    fs::rename(&recovered, &dir).unwrap();
    let c = Catalog::open(&cfg, &key).unwrap();
    assert!(local(&c, Kind::Metering, T + 2, true).unwrap().is_none());
}

#[test]
fn invalid_targets_cannot_claim_a_queue_or_report_another_destinations_success() {
    let t = Temp::new();
    let (dir, _db) = t.database();
    let mut cfg = t.config(dir);
    let key = SecretKey::generate().unwrap();
    let mut storage = cfg.s3.take().unwrap();
    let endpoint = storage.endpoint.clone();
    storage.endpoint = "http://invalid.example".into();
    cfg.s3 = Some(storage);
    assert!(matches!(Catalog::open(&cfg, &key), Err(Error::Config)));
    cfg.s3.as_mut().unwrap().endpoint = endpoint;
    drop(Catalog::open(&cfg, &key).unwrap());
    cfg.s3.as_mut().unwrap().bucket = "other-bucket".into();
    assert_eq!(status::report(&cfg, &key), Err(Error::Config));
    assert!(matches!(Catalog::open(&cfg, &key), Err(Error::Config)));
    cfg.s3.as_mut().unwrap().bucket = "server-backups".into();
    cfg.s3.as_mut().unwrap().credentials_file = t.0.join("rotated");
    assert!(status::report(&cfg, &key).is_ok());
    assert!(Catalog::open(&cfg, &key).is_ok());
}
