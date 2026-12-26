//! Profile the real recovery UPDATEs on the bundled SQLite. Count VM
//! steps, not elapsed time, so a fast warm cache cannot hide a history scan.
use super::*;
use rusqlite::{
    StatementStatus,
    trace::{TraceEvent, TraceEventCodes},
};
use std::sync::{Arc, Mutex};

#[test]
fn orphaning_work_is_independent_of_settled_history() {
    let mut measurements = Vec::new();
    let [small, large] = if std::env::var_os("DN7_RECOVERY_PRESSURE").is_some() {
        [10_000, 100_000]
    } else {
        [1_000, 10_000]
    };
    for (history, stale) in [(small, false), (large, false), (large, true)] {
        let (mut db, budget) = db();
        let samples = Arc::new(Mutex::new(Vec::new()));
        let output = samples.clone();
        db.trace_v2(
            TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(move |event: TraceEvent<'_>| {
                if let TraceEvent::Profile(stmt, _) = event
                    && (stmt.sql().starts_with("UPDATE traffic_allocations")
                        && stmt.sql().contains("SET phase='orphaned'")
                        || stmt.sql().starts_with("UPDATE meter_generations")
                            && stmt.sql().contains("SET closed=1 WHERE closed=0"))
                {
                    output.lock().unwrap().push((
                        stmt.expanded_sql().unwrap(),
                        stmt.get_status(StatementStatus::VmStep),
                        stmt.get_status(StatementStatus::FullscanStep),
                    ));
                }
            }),
        )
        .unwrap();
        let tx = db.transaction().unwrap();
        let control = peer();
        let share = grant(&tx, &budget, &request(control), N).unwrap();
        if stale {
            // Simulate statistics collected before history accumulated.
            tx.execute_batch("ANALYZE traffic_allocations; ANALYZE meter_generations")
                .unwrap();
        }
        let other = peer();
        register(&tx, other).unwrap();
        tx.execute_batch(
            "WITH RECURSIVE rows(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM rows WHERE i<512)
             INSERT INTO meter_generations(control_id,closed) SELECT 'retired-'||i,1 FROM rows",
        )
        .unwrap();
        // Same control, different phases. Only the genuine active share
        // should be orphaned here. A different draining share tests restart.
        tx.execute(
            "WITH RECURSIVE rows(i) AS (
                 VALUES(-2) UNION ALL SELECT i+1 FROM rows WHERE i<?
             )
             INSERT INTO traffic_allocations(allocation_id,owner_id,period,control_id,phase,
                 permission,totals,expires_ms,rate_until_ms,receipt)
             SELECT 'fixture-'||i,owner_id,period,
                 CASE WHEN i=-2 THEN ? ELSE control_id END,
                 CASE i WHEN -2 THEN 'draining' WHEN -1 THEN 'conflict'
                        WHEN 0 THEN 'orphaned' ELSE 'settled' END,
                 '{}','{}',expires_ms,rate_until_ms,CASE WHEN i>0 THEN '{}' END
             FROM traffic_allocations CROSS JOIN rows WHERE allocation_id=?",
            params![
                history,
                other.control_id.to_string(),
                share.scope.allocation_id.to_string()
            ],
        )
        .unwrap();
        disconnect(&tx, control, MONTH).unwrap();
        assert!(
            tx.query_row(
                "SELECT phase='orphaned' AND (SELECT phase='draining' FROM traffic_allocations
             WHERE allocation_id='fixture--2') FROM traffic_allocations WHERE allocation_id=?",
                [share.scope.allocation_id.to_string()],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
        recover(&tx).unwrap();
        assert!(
            tx.query_row(
                "SELECT count(*)=?+4 AND sum(phase='orphaned')=3 AND sum(phase='conflict')=1
             AND sum(phase='settled' AND receipt='{}')=? FROM traffic_allocations",
                [history, history],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
        let rows = std::mem::take(&mut *samples.lock().unwrap());
        assert_eq!(rows.len(), 3);
        for (action, (sql, steps, scans)) in ["disconnect", "seal_controls", "recover"]
            .into_iter()
            .zip(rows.iter())
        {
            let plan = tx
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            eprintln!(
                "{action} history={history} stale={stale} vm={steps} scans={scans} plan={plan:?}"
            );
            measurements.push((*steps, *scans));
        }
    }
    for (steps, scans) in measurements {
        assert!(steps < 500 && scans < 2, "vm={steps} scans={scans}");
    }
}
