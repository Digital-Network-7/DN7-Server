//! Optional isolated worker. Never start this from the HTTP service.
use dn7_server::backup;
use std::{ffi::OsString, process::ExitCode, time::Duration};

const USAGE: &str = "dn7-backup identity SOURCE_DIRECTORY
dn7-backup status|snapshot|archive|sync|run|daemon CONFIG
dn7-backup chain-index CONFIG local|verified NEW_INDEX_FILE
dn7-backup chain-list CONFIG INDEX_FILE OFFSET
dn7-backup verify-chain CONFIG INDEX_FILE PAIRS_DIRECTORY
dn7-backup permit-repair CONFIG full|metering CREATED_MS BATCH_ID
dn7-backup restore-local|restore-remote CONFIG full|metering CREATED_MS BATCH_ID NEW_DIRECTORY
dn7-backup restore-pair CONFIG full|metering CREATED_MS BATCH_ID PAIR_DIRECTORY NEW_DIRECTORY";

fn once(args: &[OsString]) -> bool {
    match backup::execute(args) {
        Ok(value) => {
            println!("{value}");
            true
        }
        Err(code) => {
            eprintln!("{}", serde_json::json!({"error":code}));
            false
        }
    }
}
fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() == 1 && args[0] == "--help" {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.len() == 2 && args[0] == "daemon" {
        args[0] = "run".into();
        let mut delay = 60;
        loop {
            let success = once(&args);
            std::thread::sleep(Duration::from_secs(delay));
            delay = if success {
                60
            } else {
                (delay * 2).min(15 * 60)
            };
        }
    }
    if once(&args) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
