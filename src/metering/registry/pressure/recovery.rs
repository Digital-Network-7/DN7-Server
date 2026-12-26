//! Queue real disconnects and replacements before one maintenance job.
//! Use synthetic channels so no live endpoint or certificate is needed.
use super::*;
use futures_util::future::join_all;

#[tokio::test]
async fn recovery_burst_preserves_other_generations_and_maintenance() {
    const LINKS: usize = 16;
    let history = if std::env::var_os("DN7_RECOVERY_PRESSURE").is_some() {
        100_000
    } else {
        1_000
    };
    let dir = std::env::temp_dir().join(format!("dn7-recovery-{}", uuid::Uuid::new_v4()));
    let db = store::Store::open(&dir).unwrap();
    let (events, controls) = db
        .coordinated(move |tx, wall, r| {
            let mut events = Vec::new();
            for _ in 0..LINKS {
                events.push(Registry::synthetic_uploads(tx, wall, r, 2)?.1);
            }
            tx.execute(
                "UPDATE traffic_allocations SET phase='draining' WHERE allocation_id IN (
                SELECT min(allocation_id) FROM traffic_allocations GROUP BY control_id)",
                [],
            )?;
            tx.execute(
                "WITH RECURSIVE rows(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM rows WHERE i<?)
             INSERT INTO traffic_allocations(allocation_id,owner_id,period,control_id,phase,
                 permission,totals,expires_ms,rate_until_ms,receipt)
             SELECT 'old-'||i,owner_id,period,'retired','settled','{}','{}',
                 expires_ms,rate_until_ms,'{}'
             FROM (SELECT * FROM traffic_allocations LIMIT 1) CROSS JOIN rows",
                [history],
            )?;
            Ok((
                events,
                r.metering
                    .links
                    .values()
                    .map(|link| link.control)
                    .collect::<Vec<_>>(),
            ))
        })
        .await
        .unwrap();
    assert_eq!(controls.len(), LINKS);
    let run = Instant::now();
    let jobs = controls.into_iter().enumerate().map(|(i, old)| {
        db.control(move |tx, wall, r| {
            let open = r.metering.policies[&old.instance_id].open;
            if i % 2 == 0 {
                Registry::disconnect(r, tx, wall, old)?;
            }
            let next = Registry::connect(r, tx, wall, open)?;
            assert_ne!(old.control_id, next.control.control_id);
            // A delayed release must not affect the replacement.
            Registry::disconnect(r, tx, wall, old)?;
            Ok((next, run.elapsed()))
        })
    });
    let maintenance = async {
        tokio::time::timeout(Duration::from_secs(5), db.maintenance())
            .await
            .unwrap()
            .unwrap();
        run.elapsed()
    };
    let (results, delay) = tokio::join!(biased; join_all(jobs),maintenance);
    let channels = results.into_iter().collect::<Result<Vec<_>>>().unwrap();
    eprintln!(
        "history={history} links={LINKS} last_job={:?} maintenance={delay:?}",
        channels.last().unwrap().1
    );
    db.coordinated(move |tx, _, r| {
        assert!(events.iter().all(|rx| rx.is_closed()));
        for (channel, _) in channels {
            assert_eq!(
                r.metering.links[&channel.control.instance_id].control,
                channel.control
            );
        }
        assert!(tx.query_row(
            "SELECT sum(phase='settled')=? AND sum(phase='orphaned')=? AND count(*)=?+?
             AND (SELECT sum(closed)=? AND sum(NOT closed)=? FROM meter_generations)
             FROM traffic_allocations",
            [history, 2 * LINKS, history, 2 * LINKS, LINKS, LINKS],
            |r| r.get::<_, bool>(0)
        )?);
        Ok(())
    })
    .await
    .unwrap();
    drop(db);
    std::fs::remove_dir_all(&dir).unwrap();
}
