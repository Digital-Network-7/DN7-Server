use super::*;
use Origin::{MainlandChina, Other, Unknown};

fn relay(n: u8) -> RelayId {
    format!("7bb9f7c1-6032-4947-9ed7-0000000001{n:02}")
        .parse()
        .unwrap()
}

fn node(now: Instant, load: u16, ms: u64) -> Candidate {
    let expires_at = now + Duration::from_secs(30);
    Candidate {
        observed_at: now,
        expires_at,
        authorized: true,
        ready: true,
        budget_open: true,
        has_capacity: true,
        peak_load_basis_points: load,
        path_rtt: Some(PathRtt {
            duration: Duration::from_millis(ms),
            observed_at: now,
            expires_at,
        }),
    }
}

#[test]
fn mainland_defaults_to_beijing_unless_a_measured_route_is_faster() {
    let now = Instant::now();
    let (bj, overseas) = (relay(1), relay(2));
    for (rtt, expected) in [(51, bj), (50, bj), (49, overseas)] {
        let nodes = HashMap::from([(bj, node(now, 8_999, 50)), (overseas, node(now, 10, rtt))]);
        assert_eq!(select_new(MainlandChina, bj, &nodes, now), Some(expected));
    }
}

#[test]
fn missing_stale_future_or_zero_rtt_cannot_establish_a_faster_path() {
    let now = Instant::now();
    let (bj, overseas) = (relay(1), relay(2));
    let sample = node(now, 100, 1).path_rtt.unwrap();
    for invalid in [
        None,
        Some(PathRtt {
            expires_at: now,
            ..sample
        }),
        Some(PathRtt {
            observed_at: now + Duration::from_secs(1),
            ..sample
        }),
        Some(PathRtt {
            duration: Duration::ZERO,
            ..sample
        }),
    ] {
        for id in [bj, overseas] {
            let mut nodes =
                HashMap::from([(bj, node(now, 400, 60)), (overseas, node(now, 100, 1))]);
            nodes.get_mut(&id).unwrap().path_rtt = invalid;
            assert_eq!(select_new(MainlandChina, bj, &nodes, now), Some(bj));
        }
    }
}

#[test]
fn threshold_diverts_only_new_work_and_never_relaxes_safety() {
    let now = Instant::now();
    let (bj, slow, fast) = (relay(1), relay(2), relay(3));
    let mut nodes = HashMap::from([
        (bj, node(now, 8_999, 1)),
        (slow, node(now, 10, 70)),
        (fast, node(now, 8_000, 55)),
    ]);
    let issued = select_new(MainlandChina, bj, &nodes, now);
    for load in [9_000, 9_001, 10_000, u16::MAX] {
        nodes.get_mut(&bj).unwrap().peak_load_basis_points = load;
        assert_eq!(select_new(MainlandChina, bj, &nodes, now), Some(fast));
    }
    nodes.get_mut(&fast).unwrap().has_capacity = false;
    nodes.get_mut(&slow).unwrap().budget_open = false;
    assert_eq!(select_new(MainlandChina, bj, &nodes, now), None);
    assert_eq!(issued, Some(bj));
}

#[test]
fn permissions_reachability_budget_capacity_and_freshness_precede_latency() {
    let now = Instant::now();
    let good = node(now, 100, 1);
    let (bj, other) = (relay(1), relay(2));
    for blocked in [
        Candidate {
            authorized: false,
            ..good
        },
        Candidate {
            ready: false,
            ..good
        },
        Candidate {
            budget_open: false,
            ..good
        },
        Candidate {
            has_capacity: false,
            ..good
        },
        Candidate {
            expires_at: now,
            ..good
        },
        Candidate {
            observed_at: now + Duration::from_secs(1),
            ..good
        },
    ] {
        let nodes = HashMap::from([(bj, blocked), (other, node(now, 600, 50))]);
        assert_eq!(select_new(MainlandChina, bj, &nodes, now), Some(other));
        let nodes = HashMap::from([(bj, blocked), (other, blocked)]);
        assert_eq!(select_new(Other, bj, &nodes, now), None);
    }
    assert_eq!(select_new(MainlandChina, bj, &HashMap::new(), now), None);
}

#[test]
fn other_origins_rank_measured_paths_first_then_load_and_id() {
    let now = Instant::now();
    let (bj, a, b) = (relay(3), relay(1), relay(2));
    for origin in [Other, Unknown] {
        let mut nodes = HashMap::from([
            (bj, node(now, 100, 40)),
            (a, node(now, 100, 40)),
            (b, node(now, 1, 80)),
        ]);
        assert_eq!(select_new(origin, bj, &nodes, now), Some(a));
        nodes.get_mut(&a).unwrap().path_rtt = None;
        assert_eq!(select_new(origin, bj, &nodes, now), Some(bj));
        nodes.get_mut(&bj).unwrap().path_rtt = None;
        assert_eq!(select_new(origin, bj, &nodes, now), Some(b));
        nodes.get_mut(&b).unwrap().path_rtt = None;
        assert_eq!(select_new(origin, bj, &nodes, now), Some(b));
    }
}
