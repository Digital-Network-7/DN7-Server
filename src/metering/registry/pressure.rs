//! Ephemeral shares for measuring the real writer's maintenance path.
use super::*;
use dn7_protocol::{metering::v1::TaskId, types::ByteCount};
use serde_json::json;

mod recovery;

fn id<T: std::str::FromStr>() -> T {
    uuid::Uuid::new_v4().to_string().parse().ok().unwrap()
}

impl Registry {
    pub(crate) fn synthetic_uploads(
        tx: &Transaction<'_>,
        wall: i64,
        db: &mut store::Registry,
        n: usize,
    ) -> Result<(Vec<TaskId>, mpsc::Receiver<Scope>)> {
        let validity = Validity::seconds(wall - 10, wall + 3600)?;
        let open = Open {
            relay_id: id(),
            instance_id: id(),
        };
        let budgets = (0..n)
            .map(|i| Budget {
                owner_id: id(),
                budget_ref: format!("scope-{i}"),
                bps: 5_000_000,
                burst_bytes: ByteCount::new(156_250),
                high_bytes: ByteCount::new(1000),
                overage: None,
                expires_at: validity.expires_at().unwrap(),
            })
            .collect();
        db.metering.policies.insert(
            open.instance_id,
            Policy {
                open,
                service: Service::Files,
                validity,
                budgets,
            },
        );
        let channel = Self::connect(db, tx, wall, open)?;
        let catalog: Catalog = serde_json::from_value(
            json!({"free":{"monthly_high_speed_bytes":"1000"},"pro":{},"ultra":{}}),
        )
        .unwrap();
        let mut ids = Vec::new();
        for i in 0..n {
            let spec = &db.metering.policies[&open.instance_id].budgets[i];
            tx.execute(
                "INSERT INTO accounts(id,email,password_hash,created_at) VALUES(?,?,'fixture',0)",
                [
                    spec.owner_id.to_string(),
                    format!("probe-{}-{i}@example.invalid", open.instance_id),
                ],
            )?;
            let task = Acquire {
                control: channel.control,
                kind: Kind::Upload,
                task_id: id(),
                budget_ref: spec.budget_ref.clone(),
            };
            let start = Instant::now();
            let (grant, pending) = Ledger::at(tx, channel.control, wall_ms()?)
                .unwrap()
                .reserve(&catalog, spec, &task, i64::MAX, Some(ByteCount::new(1000)))
                .unwrap();
            let gate = db
                .metering
                .watch(&grant, Vec::new(), validity, start, pending)
                .unwrap();
            gate.pending.unwrap().delivered();
            ids.push(task.task_id);
        }
        Ok((ids, channel.events))
    }
}
