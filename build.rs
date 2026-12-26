//! Keep direct Cargo builds subject to the same offline check as CI.
use std::process::{Command, Stdio};

fn main() {
    // Read the path only after the lock and the checkout have passed the
    // offline check. Tests must not silently use an older local checkout.
    let checked = Command::new("sh")
        .args(["scripts/core.sh", "verified-path"])
        .stderr(Stdio::inherit())
        .output()
        .expect("run the Core revision check with sh");
    assert!(
        checked.status.success(),
        "Core checkout verification failed"
    );
    let core = std::str::from_utf8(&checked.stdout)
        .expect("Core checkout path")
        .trim_end();
    assert!(
        core.starts_with(".deps/DN7-Core-")
            && core
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"./-".contains(&b)),
        "Unexpected Core checkout path"
    );
    for path in ["core.lock", "Cargo.toml", "scripts/core.sh", core] {
        println!("cargo:rerun-if-changed={path}");
    }
    println!("cargo:rustc-env=DN7_VERIFIED_CORE={core}");
}
