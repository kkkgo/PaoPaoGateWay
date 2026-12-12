// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

use crate::runtime::SharedState;
use sb_stats::cleanup::{CleanState, maybe_clean};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch;

const FLUSH_INTERVAL: Duration = Duration::from_millis(sb_stats::history::REFRESH_MS);

pub async fn run_housekeeping(shared: Arc<SharedState>, mut shutdown: watch::Receiver<bool>) {
    let mut clean_state = CleanState::default();
    let mut ticker = tokio::time::interval(FLUSH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tracing::info!(
        ?FLUSH_INTERVAL,
        max_rec = shared.max_rec(),
        stats = shared.stats_enabled(),
        "housekeeping loop started"
    );

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    flush_once(&shared, &mut clean_state);
                    break;
                }
            }
            _ = ticker.tick() => {
                let shared = Arc::clone(&shared);
                let previous = clean_state;
                clean_state = tokio::task::spawn_blocking(move || {
                    let mut state = previous;
                    flush_once(&shared, &mut state);
                    state
                })
                .await
                .unwrap_or(previous);
            }
        }
    }
    tracing::info!("housekeeping loop exited");
}

fn flush_once(shared: &SharedState, clean_state: &mut CleanState) {
    let max_rec = shared.max_rec();
    let net_cleanday = shared.net_cleanday();
    drain_local(shared);

    reap_local(shared);

    maybe_clean(net_cleanday, clean_state, || daily_clean(shared));

    shared.sniff_neg.gc();

    if let Some(history) = &shared.history {
        history.housekeep(max_rec);
    }
}

fn daily_clean(shared: &SharedState) {
    shared.clear_traffic_stats();
    shared.node_dist.clear();
    shared.cf_traffic.clear();
}

fn drain_local(shared: &SharedState) {
    for rec in shared.conn_table.snapshot() {

        let (du, dd) = shared.settle_record(&rec);
        if du != 0 || dd != 0 {

            shared.conn_table.touch(rec.id);

            if let Some(p) = &shared.pplog
                && rec.closed_ms.load(Ordering::Relaxed) == 0
            {
                p.emit(crate::pplog::Event::Update {
                    id: rec.id.0,
                    up: rec.upload.load(Ordering::Relaxed),
                    down: rec.download.load(Ordering::Relaxed),
                });
            }
        }
    }
}

fn reap_local(shared: &SharedState) {
    shared.reap_finished_records();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, StatsCfg};
    use sb_stats::types::{ConnRecord, SniffedProto};

    fn shared_net_rec_off() -> Arc<SharedState> {
        Arc::new(SharedState::new(&Config::default()))
    }

    fn shared_net_rec_on() -> Arc<SharedState> {
        let cfg = Config {
            stats: Some(StatsCfg {
                enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        Arc::new(SharedState::new(&cfg))
    }

    fn rec_with_bytes(id: u64, up: u64, down: u64) -> Arc<ConnRecord> {
        let r = Arc::new(ConnRecord::new(
            sb_stats::ConnId(id),
            ("10.0.0.9".parse().unwrap(), 40000 + id as u16),
            ("1.2.3.4".parse().unwrap(), 443),
            SniffedProto::Tls,
            Some("leak.example".into()),
        ));
        r.add_up(up);
        r.add_down(down);
        r
    }

    #[test]
    fn housekeeping_reclaims_closed_records_when_net_rec_is_off() {
        let shared = shared_net_rec_off();
        assert!(!shared.stats_enabled());
        let mut clean = CleanState::default();
        for id in 1..=50 {
            let r = rec_with_bytes(id, 100, 200);
            shared.conn_table.insert(Arc::clone(&r));
            shared.conn_table.close(r.id);
        }
        assert_eq!(shared.conn_table.len(), 50);
        flush_once(&shared, &mut clean);
        assert_eq!(
            shared.conn_table.len(),
            0,
            "closed records must be reclaimed even with net_rec off"
        );
        assert_eq!(shared.traffic.totals(), (50 * 200, 50 * 100));
        assert!(
            shared.history.is_none(),
            "net_rec off must not allocate traffic history"
        );
    }

    #[test]
    fn net_rec_off_skips_history_but_keeps_live_records() {
        let shared = shared_net_rec_off();
        let mut clean = CleanState::default();
        let r = rec_with_bytes(1, 7, 11);
        shared.conn_table.insert(Arc::clone(&r));
        flush_once(&shared, &mut clean);
        assert_eq!(shared.conn_table.len(), 1, "active record stays");
        assert_eq!(shared.traffic.totals(), (11, 7));
        assert!(shared.history.is_none());
    }

    #[test]
    fn net_rec_on_still_folds_history() {
        let shared = shared_net_rec_on();
        assert!(shared.stats_enabled());
        let mut clean = CleanState::default();
        let r = rec_with_bytes(1, 7, 11);
        shared.conn_table.insert(Arc::clone(&r));
        flush_once(&shared, &mut clean);
        assert_eq!(
            history_rows(&shared).len(),
            1,
            "net_rec on must fold into history"
        );
        assert_eq!(shared.traffic.totals(), (11, 7));
    }

    #[test]
    fn housekeeping_is_spawned_unconditionally_in_run() {
        let src = include_str!("lib.rs");
        let body = src.split_once("async fn run(").expect("run() must exist").1;
        let body = body.split("\nfn ").next().unwrap();
        let line = body
            .lines()
            .find(|l| l.contains("start_housekeeping("))
            .expect("run() must start the housekeeping loop");
        assert!(
            line.starts_with("    start_housekeeping(") && !line.starts_with("     "),
            "housekeeping must be a top-level statement of run(), not gated on net_rec; got: {line:?}"
        );
    }

    #[test]
    fn drain_accumulates_totals_then_zero_on_idle() {
        let shared = Arc::new(SharedState::new(&Config::default()));
        let r = Arc::new(ConnRecord::new(
            sb_stats::ConnId(1),
            ("10.0.0.1".parse().unwrap(), 1),
            ("1.2.3.4".parse().unwrap(), 443),
            SniffedProto::Tls,
            Some("example.com".into()),
        ));
        shared.conn_table.insert(Arc::clone(&r));
        r.upload.store(500, Ordering::Relaxed);
        r.download.store(1000, Ordering::Relaxed);
        drain_local(&shared);
        assert_eq!(shared.traffic.totals(), (1000, 500));

        drain_local(&shared);
        assert_eq!(shared.traffic.totals(), (1000, 500));
    }

    #[test]
    fn close_path_tail_bytes_counted_in_totals() {
        let shared = Arc::new(SharedState::new(&Config::default()));
        let r = Arc::new(ConnRecord::new(
            sb_stats::ConnId(7),
            ("10.0.0.7".parse().unwrap(), 55555),
            ("1.2.3.4".parse().unwrap(), 443),
            SniffedProto::Tls,
            Some("ex.com".into()),
        ));
        shared.conn_table.insert(Arc::clone(&r));
        r.add_up(900);
        r.add_down(1_073_741_824);

        let (du, dd) = r.drain_delta();
        shared.traffic.add_totals(dd, du);
        shared.conn_table.close(r.id);

        drain_local(&shared);
        assert_eq!(shared.traffic.totals(), (1_073_741_824, 900));
    }

    fn active_ids(shared: &Arc<SharedState>) -> Vec<String> {
        use sb_web::ConnectionsSource;
        let body = crate::runtime::WebConnections {
            shared: Arc::clone(shared),
        }
        .connections_json();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        v["connections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap().to_string())
            .collect()
    }

    fn history_view(shared: &SharedState, range: &str) -> serde_json::Value {
        let history = shared.history.as_ref().unwrap();
        history.housekeep(shared.max_rec());
        serde_json::from_str(&history.view_json(range).unwrap()).unwrap()
    }

    fn history_rows(shared: &SharedState) -> Vec<serde_json::Value> {
        history_view(shared, "all")["rows"]
            .as_array()
            .unwrap()
            .clone()
    }

    #[test]
    fn traffic_clear_keeps_live_connections_and_counts_only_new_bytes() {
        use sb_web::TrafficSource;
        let shared = shared_net_rec_on();
        let mut clean = CleanState::default();
        let live = rec_with_bytes(1, 100, 200);
        shared.conn_table.insert(Arc::clone(&live));
        let done = rec_with_bytes(2, 1, 1);
        shared.conn_table.insert(Arc::clone(&done));
        flush_once(&shared, &mut clean);
        shared.conn_table.close(done.id);
        assert_eq!(shared.traffic.totals(), (201, 101));

        crate::runtime::WebTraffic {
            shared: Arc::clone(&shared),
        }
        .clear();
        assert_eq!(shared.traffic.totals(), (0, 0));
        assert_eq!(active_ids(&shared), vec![live.id.0.to_string()]);

        assert!(shared.conn_table.get(done.id).is_some());
        drop(done);

        live.add_up(5);
        live.add_down(7);
        flush_once(&shared, &mut clean);
        assert_eq!(
            shared.traffic.totals(),
            (7, 5),
            "only post-clear bytes are counted"
        );
        let rows = history_rows(&shared);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["up"], 5);
        assert_eq!(rows[0]["down"], 7);
        assert_eq!(
            rows[0]["conns"], 1,
            "live conn counts once in the fresh window"
        );
    }

    #[test]
    fn daily_clean_keeps_live_connections() {
        let shared = shared_net_rec_off();
        let mut clean = CleanState::default();
        let live = rec_with_bytes(1, 10, 20);
        shared.conn_table.insert(Arc::clone(&live));
        flush_once(&shared, &mut clean);
        daily_clean(&shared);
        assert_eq!(shared.traffic.totals(), (0, 0));
        assert_eq!(active_ids(&shared), vec![live.id.0.to_string()]);
        live.add_down(3);
        flush_once(&shared, &mut clean);
        assert_eq!(shared.traffic.totals(), (3, 0));
    }

    #[test]
    fn housekeeping_reaps_orphans_after_accounting_and_keeps_owned() {
        let shared = shared_net_rec_off();
        let mut clean = CleanState::default();
        let owned = rec_with_bytes(1, 0, 0);
        shared.conn_table.insert(Arc::clone(&owned));
        shared.conn_table.insert(rec_with_bytes(2, 30, 40));
        flush_once(&shared, &mut clean);
        assert_eq!(shared.traffic.totals(), (40, 30));
        assert_eq!(active_ids(&shared), vec![owned.id.0.to_string()]);
    }

    fn history_totals(shared: &SharedState, range: &str) -> (u64, u64) {
        let v = history_view(shared, range);
        (
            v["totals"]["down"].as_u64().unwrap(),
            v["totals"]["up"].as_u64().unwrap(),
        )
    }

    #[test]
    fn reap_settles_tail_and_connections_created_after_flush_snapshot() {
        let shared = shared_net_rec_on();
        let rec = rec_with_bytes(1, 10, 20);
        shared.conn_table.insert(Arc::clone(&rec));
        drain_local(&shared);
        rec.add_up(30);
        rec.add_down(40);
        shared.conn_table.close(rec.id);

        let short = rec_with_bytes(2, 50, 60);
        shared.conn_table.insert(Arc::clone(&short));
        shared.conn_table.close(short.id);

        reap_local(&shared);
        assert_eq!(shared.conn_table.len(), 2);
        drop(rec);
        drop(short);
        reap_local(&shared);

        assert!(shared.conn_table.is_empty());
        assert_eq!(shared.traffic.totals(), (120, 90));
        assert_eq!(history_totals(&shared, "all"), (120, 90));
        assert_eq!(history_totals(&shared, "5m"), (120, 90));
        let rows = history_rows(&shared);
        assert_eq!(rows[0]["up"], 90);
        assert_eq!(rows[0]["down"], 120);
        assert_eq!(rows[0]["conns"], 2);

        drain_local(&shared);
        reap_local(&shared);
        assert_eq!(history_totals(&shared, "all"), (120, 90));
    }

    #[test]
    fn disabled_recording_has_no_history_but_reap_accounts_tail() {
        let shared = shared_net_rec_off();
        assert!(shared.history.is_none());
        let rec = rec_with_bytes(1, 10, 20);
        shared.conn_table.insert(Arc::clone(&rec));
        shared.conn_table.close(rec.id);
        drop(rec);
        reap_local(&shared);
        assert_eq!(shared.traffic.totals(), (20, 10));
        assert!(shared.history.is_none());
        assert!(shared.conn_table.is_empty());
    }

    #[test]
    fn clear_rebases_pending_closed_and_live_history_together() {
        let shared = shared_net_rec_on();
        let live = rec_with_bytes(1, 100, 200);
        shared.conn_table.insert(Arc::clone(&live));
        shared.settle_record(&live);
        let before = shared.history.as_ref().unwrap().view_json("all").unwrap();
        live.add_down(7);
        let closed = rec_with_bytes(2, 50, 60);
        shared.conn_table.insert(Arc::clone(&closed));
        shared.conn_table.close(closed.id);
        shared.clear_traffic_stats();

        shared.settle_record(&closed);
        assert_eq!(shared.traffic.totals(), (0, 0));
        assert_eq!(history_totals(&shared, "all"), (0, 0));
        let after = shared.history.as_ref().unwrap().view_json("all").unwrap();
        assert!(!Arc::ptr_eq(&before, &after));
        live.add_up(3);
        live.add_down(5);
        shared.settle_record(&live);
        assert_eq!(shared.traffic.totals(), (5, 3));
        assert_eq!(history_totals(&shared, "all"), (5, 3));
        assert_eq!(history_totals(&shared, "24h"), (5, 3));
    }

    #[test]
    fn concurrent_clear_and_settlement_cannot_resurrect_old_bytes() {
        let shared = shared_net_rec_on();
        let rec = rec_with_bytes(1, 0, 0);
        shared.conn_table.insert(Arc::clone(&rec));
        for _ in 0..100 {
            rec.add_up(100);
            rec.add_down(200);
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    start.wait();
                    shared.settle_record(&rec);
                });
                start.wait();
                shared.clear_traffic_stats();
            });
            assert_eq!(shared.traffic.totals(), (0, 0));
            assert_eq!(history_totals(&shared, "all"), (0, 0));
            assert!(history_rows(&shared).is_empty());
        }
        rec.add_up(3);
        rec.add_down(7);
        shared.settle_record(&rec);
        assert_eq!(shared.traffic.totals(), (7, 3));
        assert_eq!(history_totals(&shared, "all"), (7, 3));
    }
}
