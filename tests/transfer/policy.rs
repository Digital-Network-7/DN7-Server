//! Independently approved targets, constraints and unique file credentials.
use super::*;
use dn7_server::{StartupError, control_plane_with_transfers};

fn write_config(files: &Files, value: &Value) {
    fs::write(files.dir.0.join("transfer.json"), value.to_string()).unwrap();
}

#[tokio::test]
async fn invalid_file_policy_does_not_create_user_data() {
    let bootstrap = Data::new();
    let (_, target) = transport::asset(&bootstrap.router(), "127.0.0.1").await;
    let files = Files::new(target, json!(["upload"]));
    let data = Data::new();
    for (path, value) in [
        ("/control", json!("0.0.0.0:18445")),
        ("/data", json!("127.0.0.1:443")),
        ("/data", json!("127.0.0.1:0")),
        ("/data", json!("192.0.2.1:17445")),
        ("/data", json!(files.control)),
        ("/bindings/0/root_ref", json!("../other")),
        ("/bindings/0/budget_ref", json!("")),
        ("/bindings/0/max_bytes", json!(42)),
        ("/bindings/0/max_bytes", json!("0042")),
        ("/bindings/0/max_bytes", json!("18446744073709551616")),
        ("/bindings/0/operations", json!([])),
        ("/bindings/0/operations", json!(["download", "download"])),
        ("/bindings/0/operations", json!(["delete"])),
        ("/bindings/0/operations", json!([{"upload":null}])),
        ("/bindings/0/fingerprint", json!("untrusted")),
        ("/bindings/0/host", json!("example.invalid")),
        ("/bindings/0/kind", json!("password")),
        ("/bindings/0/algorithm", json!("ssh-rsa")),
        ("/bindings/0/device_version", json!(0)),
        ("/bindings/0/identity_version", json!(-1)),
        ("/instance_id", json!("invalid")),
        (
            "/bindings",
            json!([files.config["bindings"][0], files.config["bindings"][0]]),
        ),
    ] {
        let mut config = files.config.clone();
        *config.pointer_mut(path).unwrap() = value;
        write_config(&files, &config);
        assert!(
            matches!(files.launch(&data).await, Err(StartupError::Transfer)),
            "field {path}"
        );
    }
    let mut config = files.config.clone();
    config["bindings"][0]["password"] = json!("unsupported");
    write_config(&files, &config);
    assert!(matches!(
        files.launch(&data).await,
        Err(StartupError::Transfer)
    ));
    write_config(&files, &files.config);
    for origin in [ORIGIN, "https://127.0.0.1:5173"] {
        assert!(matches!(
            control_plane_with_transfers(&data.0, origin, None, None, Some(&files.dir.0)).await,
            Err(StartupError::Transfer)
        ));
    }
    assert!(!data.0.exists());
}

#[tokio::test]
async fn owner_and_budget_associations_are_one_to_one() {
    let data = Data::new();
    let (_, target) = transport::asset(&data.router(), "127.0.0.1").await;
    let files = Files::new(target, json!(["list"]));
    let unused = Data::new();
    let mut config = files.config.clone();
    let mut extra = config["bindings"][0].clone();
    extra["device_id"] = json!(Uuid::new_v4());
    extra["owner_id"] = json!(Uuid::new_v4());
    extra["identity_id"] = json!(Uuid::new_v4());
    config["bindings"].as_array_mut().unwrap().push(extra);
    approve(&mut config);
    write_config(&files, &config);
    assert!(matches!(
        files.launch(&unused).await,
        Err(StartupError::Transfer)
    ));
    config["bindings"][1]["owner_id"] = config["bindings"][0]["owner_id"].clone();
    config["bindings"][1]["budget_ref"] = json!("other");
    approve(&mut config);
    write_config(&files, &config);
    assert!(matches!(
        files.launch(&unused).await,
        Err(StartupError::Transfer)
    ));
    assert!(!unused.0.exists());
}

#[tokio::test]
async fn same_logical_relay_requires_independent_process_and_material() {
    let data = Data::new();
    let (_, target) = transport::asset(&data.router(), "127.0.0.1").await;
    let files = Files::new(target.clone(), json!(["list"]));
    let terminal = Files::new(target.clone(), json!(["list"]));
    let config = json!({"control":terminal.control,"terminal":"127.0.0.1:17443",
        "relay_id":files.config["relay_id"],"instance_id":Uuid::new_v4(),"bindings":[target]});
    fs::write(terminal.dir.0.join("relay.json"), config.to_string()).unwrap();
    let open = || {
        control_plane_with_transfers(
            &data.0,
            HTTPS,
            Some(&terminal.dir.0),
            None,
            Some(&files.dir.0),
        )
    };
    for (path, value) in [
        ("/instance_id", config["instance_id"].clone()),
        ("/data", config["terminal"].clone()),
        ("/bindings/0/budget_ref", json!("different")),
        ("/bindings/0/device_version", json!(2)),
        ("/bindings/0/identity_version", json!(2)),
        ("/bindings/0/host", json!("changed.invalid")),
        ("/bindings/0/algorithm", json!("ssh-rsa")),
    ] {
        let mut broken = files.config.clone();
        *broken.pointer_mut(path).unwrap() = value;
        approve(&mut broken);
        write_config(&files, &broken);
        assert!(
            matches!(open().await, Err(StartupError::Transfer)),
            "field {path}"
        );
    }
    write_config(&files, &files.config);
    let (app, controller) = open().await.unwrap();
    drop(app);
    drop(controller);
    // Use a complete, otherwise valid credential bundle from the terminal
    // listener. Exact private and public key reuse must fail at startup.
    for name in [
        "control-ca.der",
        "control.der",
        "control.key",
        "instance.der",
    ] {
        fs::copy(terminal.dir.0.join(name), files.dir.0.join(name)).unwrap();
    }
    assert!(matches!(open().await, Err(StartupError::Transfer)));
}

#[tokio::test]
async fn each_approved_endpoint_version_identity_and_permission_is_bound_to_the_root() {
    use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
    let data = Data::new();
    let (_, target) = transport::asset(&data.router(), "127.0.0.1").await;
    let files = Files::new(target, json!(["list", "download"]));
    let pristine = Data::new();
    for (path, value) in [
        ("/control", json!("127.0.0.1:12345")),
        ("/data", json!("127.0.0.1:17449")),
        ("/instance_id", json!(Uuid::new_v4())),
        ("/relay_id", json!(Uuid::new_v4())),
        ("/bindings/0/port", json!(2222)),
        ("/bindings/0/device_id", json!(Uuid::new_v4())),
        ("/bindings/0/device_version", json!(2)),
        ("/bindings/0/identity_id", json!(Uuid::new_v4())),
        ("/bindings/0/identity_version", json!(2)),
        ("/bindings/0/username", json!("other")),
        (
            "/bindings/0/fingerprint",
            json!(format!("SHA256:{}", STANDARD_NO_PAD.encode([9; 32]))),
        ),
        ("/bindings/0/budget_ref", json!("other")),
        ("/bindings/0/max_bytes", json!("0")),
        ("/bindings/0/operations", json!(["upload"])),
        ("/bindings/0/root_ref", json!("home")),
    ] {
        let mut broken = files.config.clone();
        *broken.pointer_mut(path).unwrap() = value;
        write_config(&files, &broken);
        assert!(
            matches!(files.launch(&pristine).await, Err(StartupError::Transfer)),
            "field {path}"
        );
    }
    write_config(&files, &files.config);
    assert!(matches!(
        control_plane_with_transfers(
            &pristine.0,
            "https://localhost:5178",
            None,
            None,
            Some(&files.dir.0)
        )
        .await,
        Err(StartupError::Transfer)
    ));
    assert!(!pristine.0.exists());
    let mut same = files.config.clone();
    same["bindings"][0]["operations"] = json!(["download", "list"]);
    write_config(&files, &same);
    let _ = files.launch(&data).await.unwrap();
}
