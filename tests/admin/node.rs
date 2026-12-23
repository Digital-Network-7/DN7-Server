//! Use the actual administrator surface to transition the physical node.
//! Business tests never bypass authorization or mutate the budget journal.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn policy(role: &Value, drain: u32) -> Data {
    let dir = Data::new();
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let config = json!({"relay_id":role["relay_id"],"limit_bytes":"800000000000",
        "safety_bytes":"3000000000","min_admission_bytes":"1000000000",
        "sample_ttl_secs":120,"drain_seconds":drain,"max_billed_bps":60_000_000});
    fs::write(dir.0.join("node-budget.json"), config.to_string()).unwrap();
    dir
}

fn millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
pub(crate) struct Lead {
    app: Router,
    actor: Operator,
    period: i64,
}
impl Lead {
    pub async fn new(app: Router) -> Self {
        let actor = Operator::login(&app, "lead").await;
        let lead = Self {
            app,
            actor,
            period: millis() - 5_000,
        };
        let state = lead.current().await;
        assert_eq!(state["mode"], "locked");
        assert_eq!(state["reason"], "startup");
        lead
    }
    pub async fn current(&self) -> Value {
        empty(&self.app, self.actor.req("GET", "node-budget"), 200)
            .await
            .value
    }
    async fn update(&self, key: &str, body: Value) -> Value {
        let version = self.current().await["version"].as_u64().unwrap();
        let put = self
            .actor
            .change(&format!("node-budget/{key}"), version)
            .header("Idempotency-Key", Uuid::new_v4().to_string());
        json_req(&self.app, put, body, 200).await.value
    }
    pub async fn sample(&self, confirmed: u64) -> Value {
        // The sampling instant must be strictly newer than the current fence.
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        let now = millis();
        self.update(
            "snapshot",
            json!({"snapshot":{
            "period_start_ms":self.period,"period_end_ms":self.period+600_000,
            "covered_until_ms":now-1,"observed_at_ms":now,"confirmed_bytes":confirmed.to_string(),
            "unreported_upper_bytes":"0","outstanding_bytes":"0"},
            "confirm":true,"reason":"review"}),
        )
        .await
    }
    pub async fn mode(&self, mode: &str) -> Value {
        self.update(
            "mode",
            json!({"mode":mode,"confirm":true,"reason":"review"}),
        )
        .await
    }
    pub async fn open(&self) {
        let prepared = self.sample(1).await;
        assert_eq!(prepared["mode"], "locked");
        assert_eq!(prepared["resume_allowed"], true);
        assert_eq!(self.mode("resume").await["mode"], "open");
    }
}
