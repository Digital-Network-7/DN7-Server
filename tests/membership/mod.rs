//! Public offers never fabricate usage or expose administrative metadata.
use super::*;
use std::os::unix::fs::symlink;

const PATH: &str = "account/membership";

fn expected(data: &Data) -> Value {
    let discounted: bool = data
        .db()
        .query_row(
            "SELECT observed_at < unixepoch('2027-07-01T00:00:00+08:00') FROM membership_clock",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let (monthly, yearly) = if discounted { (99, 990) } else { (299, 2990) };
    json!([
        {"plan":"free","monthly_fen":0,"yearly_fen":0,"speed_mbps":10,"priority":3,"monthly_high_speed_bytes":null,"overage_kbps":null},
        {"plan":"pro","monthly_fen":monthly,"yearly_fen":yearly,"speed_mbps":30,"priority":2,"monthly_high_speed_bytes":null,"overage_kbps":null},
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
    let (start, month, end): (i64, i64, i64) = data
        .db()
        .query_row(
            "SELECT created_at, unixepoch(observed_at,'unixepoch','start of month'),
             unixepoch(observed_at,'unixepoch','start of month','+1 month')
             FROM accounts CROSS JOIN membership_clock",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        response,
        json!({"plan":"free","revision":1,"starts_at":start,"ends_at":null,
        "plans":expected(&data),"period":{"starts_at":month,"ends_at":end},"usage":null})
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
        expected(&data)
    );
    drop(app);
    let app = data.router();
    let result = empty(&app, alice.request("GET", PATH), 200).await.value;
    let mut plans = expected(&data);
    plans[0]["monthly_high_speed_bytes"] = json!("0");
    plans[1]["monthly_high_speed_bytes"] = json!("18446744073709551615");
    plans[1]["overage_kbps"] = json!(900);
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

const HISTORY: &str = "account/usage";

#[tokio::test]
async fn authenticated_months_are_contiguous_newest_first_and_never_fabricate_usage() {
    let data = Data::new();
    let app = data.router();
    empty(&app, request("GET", HISTORY), 401)
        .await
        .error("unauthorized");
    let alice = register(&app, "history@example.invalid").await;
    for (suffix, n) in [("", 6usize), ("?limit=1", 1), ("?limit=12", 12)] {
        let response = empty(
            &app,
            alice.request("GET", &format!("{HISTORY}{suffix}")),
            200,
        )
        .await
        .value;
        assert_eq!(response["metering_enabled"], false);
        let at = response["as_of"].as_i64().unwrap();
        let months = response["periods"].as_array().unwrap();
        assert_eq!(months.len(), n);
        for (i, item) in months.iter().enumerate() {
            let (start, end): (i64, i64) = data
                .db()
                .query_row(
                    "SELECT unixepoch(?1,'unixepoch','start of month',?2),
                 unixepoch(?1,'unixepoch','start of month',?2,'+1 month')",
                    params![at, format!("-{i} months")],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(item, &json!({"starts_at":start,"ends_at":end,"usage":null}));
        }
        assert_eq!(response.as_object().unwrap().len(), 3);
    }
    empty(&app, alice.request("POST", "auth/logout"), 204).await;
    empty(&app, alice.request("GET", HISTORY), 401)
        .await
        .error("unauthorized");
}

#[tokio::test]
async fn read_only_history_rejects_noncanonical_limits_owner_arguments_and_cross_origin_reads() {
    let data = Data::new();
    let app = data.router();
    let alice = register(&app, "limits@example.invalid").await;
    for value in [
        "limit=0",
        "limit=13",
        "limit=+2",
        "limit=-1",
        "limit=01",
        "limit=",
        "limit=1.0",
        "limit=1&limit=2",
        "limit=1&",
        "account_id=bad",
        "owner_id=other",
        "limit=%31",
        "limit=18446744073709551616",
        "offset=1",
        "plan=free",
        "cursor=1",
    ] {
        empty(
            &app,
            alice.request("GET", &format!("{HISTORY}?{value}")),
            400,
        )
        .await
        .error("invalid_input");
    }
    for verb in ["POST", "PUT", "PATCH", "DELETE"] {
        json_req(
            &app,
            alice.request(verb, HISTORY),
            json!({"uploaded_bytes":"1"}),
            405,
        )
        .await
        .error("method_not_allowed");
    }
    empty(
        &app,
        alice
            .request("GET", HISTORY)
            .header("Sec-Fetch-Site", "cross-site"),
        403,
    )
    .await
    .error("origin_denied");
    assert_eq!(
        data.db()
            .query_row("SELECT COUNT(*) FROM traffic_periods", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn clock_regression_suspends_period_selection_and_keeps_the_membership_shape() {
    for table in ["membership_clock", "traffic_clock"] {
        let data = Data::new();
        let app = data.router();
        let user = register(&app, "clock@example.invalid").await;
        let sql = if table == "traffic_clock" {
            "UPDATE traffic_clock SET observed_ms=(unixepoch()+600)*1000"
        } else {
            "UPDATE membership_clock SET observed_at =
             max(unixepoch()+600, unixepoch('2027-07-01T00:00:00+08:00'))"
        };
        data.db().execute(sql, []).unwrap();
        let history = empty(&app, user.request("GET", HISTORY), 200).await.value;
        assert_eq!(
            history,
            json!({"metering_enabled":false,"as_of":null,"periods":[]})
        );
        let overview = empty(&app, user.request("GET", PATH), 200).await.value;
        assert!(overview["period"].is_null() && overview["usage"].is_null());
        assert_eq!(overview["plan"], "free");
        assert_eq!(overview["plans"], expected(&data));
    }
}
