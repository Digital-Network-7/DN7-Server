//! Public offers never fabricate usage or expose administrative metadata.
use super::*;
use std::os::unix::fs::symlink;

const PATH: &str = "account/membership";

fn expected() -> Value {
    json!([
        {"plan":"free","monthly_fen":0,"yearly_fen":0,"speed_mbps":10,"priority":3,"monthly_high_speed_bytes":null,"overage_kbps":null},
        {"plan":"pro","monthly_fen":99,"yearly_fen":990,"speed_mbps":30,"priority":2,"monthly_high_speed_bytes":null,"overage_kbps":null},
        {"plan":"ultra","monthly_fen":990,"yearly_fen":9900,"speed_mbps":30,"priority":1,"monthly_high_speed_bytes":null,"overage_kbps":null}
    ])
}

#[tokio::test]
async fn authenticated_public_catalog_has_exact_prices_and_unknown_usage() {
    let data = Data::new();
    let app = data.router();
    empty(&app, request("GET", PATH), 401)
        .await
        .error("unauthorized");
    let user = register(&app, "local@example.invalid").await;
    let response = empty(&app, user.request("GET", PATH), 200).await.value;
    let (start,month,end):(i64,i64,i64)=data.db().query_row(
        "SELECT created_at,unixepoch('now','start of month'),unixepoch('now','start of month','+1 month') FROM accounts",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(
        response,
        json!({"plan":"free","revision":1,"starts_at":start,"ends_at":null,
        "plans":expected(),"period":{"starts_at":month,"ends_at":end},"usage":null})
    );
    empty(
        &app,
        user.request("GET", &format!("{PATH}?account_id={}", Uuid::new_v4())),
        400,
    )
    .await
    .error("invalid_input");
    json_req(
        &app,
        user.request("PUT", PATH),
        json!({"plan":"ultra"}),
        405,
    )
    .await
    .error("method_not_allowed");
    empty(&app, user.request("POST", "auth/logout"), 204).await;
    empty(&app, user.request("GET", PATH), 401)
        .await
        .error("unauthorized");
}

#[tokio::test]
async fn explicit_limits_are_precise_and_unset_fields_stay_unknown() {
    let data = Data::new();
    let app = data.router();
    let alice = register(&app, "limits@example.invalid").await;
    let config = data.0.join("membership.json");
    let limits = json!({"free":{"monthly_high_speed_bytes":"0"},
        "pro":{"monthly_high_speed_bytes":"18446744073709551615","overage_kbps":900},
        "ultra":{"overage_kbps":null}});
    fs::write(&config, limits.to_string()).unwrap();
    assert_eq!(
        empty(&app, alice.request("GET", PATH), 200).await.value["plans"],
        expected()
    );
    drop(app);
    let app = data.router();
    let mut plans = expected();
    plans[0]["monthly_high_speed_bytes"] = json!("0");
    plans[1]["monthly_high_speed_bytes"] = json!("18446744073709551615");
    plans[1]["overage_kbps"] = json!(900);
    let result = empty(&app, alice.request("GET", PATH), 200).await.value;
    assert_eq!(result["plans"], plans);
    assert!(result["usage"].is_null());
    drop(app);

    for (field, value) in [
        ("monthly_high_speed_bytes", json!(42)),
        ("monthly_high_speed_bytes", json!("01")),
        ("monthly_high_speed_bytes", json!("18446744073709551616")),
        ("overage_kbps", json!(0)),
        ("overage_kbps", json!(10000)),
        ("priority", json!(1)),
        ("monthly_fen", json!(1)),
    ] {
        let mut modified = limits.clone();
        modified["free"][field] = value;
        fs::write(&config, modified.to_string()).unwrap();
        assert!(
            matches!(
                dn7_server::control_plane(&data.0, ORIGIN, None).await,
                Err(dn7_server::StartupError::Membership)
            ),
            "field {field}"
        );
    }
    for bad in [
        json!([limits["free"], limits["pro"], limits["ultra"]]),
        json!({"free":["42",10],"pro":limits["pro"],"ultra":limits["ultra"]}),
    ] {
        fs::write(&config, bad.to_string()).unwrap();
        assert!(matches!(
            dn7_server::control_plane(&data.0, ORIGIN, None).await,
            Err(dn7_server::StartupError::Membership)
        ));
    }
    let original = data.0.join("membership.backup");
    fs::rename(&config, &original).unwrap();
    fs::write(&original, limits.to_string()).unwrap();
    symlink(&original, &config).unwrap();
    assert!(dn7_server::application(&data.0, ORIGIN).is_err());
}
