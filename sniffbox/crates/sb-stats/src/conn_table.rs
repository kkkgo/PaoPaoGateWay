// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

use crate::types::{ConnId, ConnRecord, now_epoch_ms};
use crossbeam_utils::CachePadded;
use dashmap::DashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub struct ConnIdGen {
    base: u64,
    next: CachePadded<AtomicU64>,
}

const CONN_ID_SEQ_BITS: u32 = 40;
const CONN_ID_SEQ_MASK: u64 = (1 << CONN_ID_SEQ_BITS) - 1;

impl ConnIdGen {
    pub fn new() -> Self {
        Self::with_seed(boot_seed24())
    }

    pub fn with_seed(seed24: u32) -> Self {
        Self {
            base: u64::from(seed24 & 0x00FF_FFFF) << CONN_ID_SEQ_BITS,
            next: CachePadded::new(AtomicU64::new(1)),
        }
    }

    pub fn next_id(&self) -> ConnId {
        let seq = self.next.fetch_add(1, Ordering::Relaxed) & CONN_ID_SEQ_MASK;
        ConnId(self.base | seq)
    }
}

fn boot_seed24() -> u32 {
    use std::io::Read;
    let mut b = [0u8; 3];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
    {
        return u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u32)
        .unwrap_or(0)
        & 0x00FF_FFFF
}

impl Default for ConnIdGen {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ConnTable {
    inner: DashMap<ConnId, Arc<ConnRecord>>,
    started: Instant,

    started_epoch_ms: u64,
    #[cfg(test)]
    skew_ms: AtomicU64,
}

impl ConnTable {
    pub fn new() -> Self {
        Self {
            inner: DashMap::new(),
            started: Instant::now(),
            started_epoch_ms: now_epoch_ms(),
            #[cfg(test)]
            skew_ms: AtomicU64::new(0),
        }
    }

    pub fn now_ms(&self) -> u64 {
        let ms = self.started.elapsed().as_millis() as u64;
        #[cfg(test)]
        let ms = ms + self.skew_ms.load(Ordering::Relaxed);
        ms
    }

    pub fn started_epoch_ms(&self) -> u64 {
        self.started_epoch_ms
    }

    pub fn clear(&self) {
        self.inner.clear();
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn insert(&self, rec: Arc<ConnRecord>) -> ConnId {
        let id = rec.id;
        rec.last_seen_ms.store(self.now_ms(), Ordering::Relaxed);
        self.inner.insert(id, rec);
        id
    }

    pub fn get(&self, id: ConnId) -> Option<Arc<ConnRecord>> {
        self.inner.get(&id).map(|e| Arc::clone(e.value()))
    }

    pub fn touch(&self, id: ConnId) {
        if let Some(r) = self.inner.get(&id) {
            r.last_seen_ms.store(self.now_ms(), Ordering::Relaxed);
        }
    }

    pub fn remove(&self, id: ConnId) -> Option<Arc<ConnRecord>> {
        self.inner.remove(&id).map(|(_, v)| v)
    }

    pub fn close(&self, id: ConnId) {
        if let Some(r) = self.inner.get(&id) {
            r.closed_ms.store(self.now_ms().max(1), Ordering::Relaxed);
            r.last_seen_ms.store(self.now_ms(), Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> Vec<Arc<ConnRecord>> {
        self.inner.iter().map(|e| Arc::clone(e.value())).collect()
    }

    pub fn sweep_stale(&self, stale_after: Duration) -> usize {
        self.sweep_with_close_grace(stale_after, Duration::from_secs(5))
    }

    pub fn take_finished(&self) -> Vec<Arc<ConnRecord>> {
        let candidates: Vec<ConnId> = self
            .inner
            .iter()
            .filter(|e| Arc::strong_count(e.value()) == 1)
            .map(|e| *e.key())
            .collect();
        let mut removed = Vec::with_capacity(candidates.len());
        for id in candidates {
            if let Some((_, rec)) = self.inner.remove_if(&id, |_, r| Arc::strong_count(r) == 1) {
                removed.push(rec);
            }
        }
        removed
    }

    pub fn sweep_with_close_grace(&self, stale_after: Duration, closed_grace: Duration) -> usize {
        let now = self.now_ms();
        let stale_h = stale_after.as_millis() as u64;
        let close_h = closed_grace.as_millis() as u64;
        let dead: Vec<ConnId> = self
            .inner
            .iter()
            .filter(|e| {
                let r = e.value();
                let closed = r.closed_ms.load(Ordering::Relaxed);
                if closed != 0 {
                    now.saturating_sub(closed) >= close_h
                } else {
                    now.saturating_sub(r.last_seen_ms.load(Ordering::Relaxed)) > stale_h
                }
            })
            .map(|e| *e.key())
            .collect();
        for id in &dead {
            self.inner.remove(id);
        }
        dead.len()
    }
}

impl Default for ConnTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SniffedProto;

    fn rec(id: u64) -> Arc<ConnRecord> {
        Arc::new(ConnRecord::new(
            ConnId(id),
            ("10.0.0.1".parse().unwrap(), 1000),
            ("1.2.3.4".parse().unwrap(), 443),
            SniffedProto::Tls,
            Some("example.com".into()),
        ))
    }

    #[test]
    fn id_gen_seq_is_monotonic_within_boot() {
        let g = ConnIdGen::with_seed(0);
        assert_eq!(g.next_id(), ConnId(1));
        assert_eq!(g.next_id(), ConnId(2));
        assert_eq!(g.next_id(), ConnId(3));
    }

    #[test]
    fn distinct_boot_seeds_produce_disjoint_ids() {
        let g1 = ConnIdGen::with_seed(1);
        let g2 = ConnIdGen::with_seed(2);
        let a = g1.next_id().0;
        let b = g2.next_id().0;
        assert_ne!(a, b);
        assert_eq!(a >> 40, 1);
        assert_eq!(b >> 40, 2);
        assert_eq!(a & ((1 << 40) - 1), 1);
        assert_eq!(b & ((1 << 40) - 1), 1);
    }

    #[tokio::test]
    async fn insert_snapshot_remove() {
        let t = ConnTable::new();
        t.insert(rec(1));
        t.insert(rec(2));
        assert_eq!(t.len(), 2);
        let snap = t.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(t.remove(ConnId(1)).is_some());
        assert_eq!(t.len(), 1);
    }

    #[tokio::test]
    async fn sweep_removes_stale() {
        let t = ConnTable::new();
        t.insert(rec(1));
        tokio::time::sleep(Duration::from_millis(30)).await;

        t.insert(rec(2));
        let removed = t.sweep_stale(Duration::from_millis(20));
        assert_eq!(removed, 1);
        assert!(t.get(ConnId(1)).is_none());
        assert!(t.get(ConnId(2)).is_some());
    }

    #[tokio::test]
    async fn active_record_survives_long_grace_sweep() {
        let t = ConnTable::new();
        t.insert(rec(1));

        tokio::time::sleep(Duration::from_millis(100)).await;
        let removed = t.sweep_with_close_grace(Duration::from_secs(86_400), Duration::from_secs(5));
        assert_eq!(removed, 0, "active record incorrectly swept");
        assert!(t.get(ConnId(1)).is_some());
    }

    #[test]
    fn take_finished_drops_released_closed_and_keeps_owned_active() {
        let t = ConnTable::new();
        t.insert(rec(1));
        let live = rec(2);
        t.insert(Arc::clone(&live));
        t.close(ConnId(1));
        assert_eq!(t.take_finished().len(), 1);
        assert!(t.get(ConnId(1)).is_none());
        assert!(t.get(ConnId(2)).is_some(), "active record kept");
    }

    #[test]
    fn take_finished_returns_unsettled_tails_and_new_short_connections() {
        let t = ConnTable::new();
        let closing = rec(1);
        let live = rec(2);
        closing.add_up(100);
        closing.add_down(200);
        t.insert(Arc::clone(&closing));
        t.insert(Arc::clone(&live));
        for r in t.snapshot() {
            let _ = r.drain_delta();
        }

        closing.add_up(3);
        closing.add_down(7);
        t.close(closing.id);
        drop(closing);
        let short = rec(3);
        short.add_up(11);
        short.add_down(13);
        t.insert(Arc::clone(&short));
        t.close(short.id);
        drop(short);
        let orphan = rec(4);
        orphan.add_up(17);
        orphan.add_down(19);
        t.insert(orphan);

        let mut removed = t.take_finished();
        removed.sort_unstable_by_key(|r| r.id.0);
        assert_eq!(
            removed.iter().map(|r| r.id.0).collect::<Vec<_>>(),
            vec![1, 3, 4]
        );
        for (r, expected) in removed.iter().zip([(3, 7), (11, 13), (17, 19)]) {
            assert_eq!(r.drain_delta(), expected);
            assert_eq!(r.drain_delta(), (0, 0), "final settlement is idempotent");
            assert!(t.get(r.id).is_none(), "record was detached from the table");
        }
        assert_eq!(t.len(), 1);
        assert!(
            t.get(live.id).is_some(),
            "owned live connection stays visible"
        );
        assert!(t.take_finished().is_empty());
    }

    #[test]
    fn take_finished_waits_for_closed_writers_and_returns_their_final_bytes() {
        let t = ConnTable::new();
        let writer = rec(1);
        writer.add_up(100);
        writer.add_down(200);
        t.insert(Arc::clone(&writer));
        assert_eq!(writer.drain_delta(), (100, 200));
        t.close(writer.id);

        assert!(
            t.take_finished().is_empty(),
            "closed writer still owns record"
        );
        writer.add_up(3);
        writer.add_down(7);
        let temporary_snapshot = t.snapshot();
        drop(writer);
        assert!(
            t.take_finished().is_empty(),
            "snapshot conservatively postpones collection"
        );
        drop(temporary_snapshot);

        let finished = t.take_finished();
        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].drain_delta(), (3, 7));
        assert!(t.is_empty());
        assert!(t.take_finished().is_empty());
    }

    #[test]
    fn take_finished_returns_orphan_bytes_but_preserves_owned_active_record() {
        let t = ConnTable::new();
        let live = rec(1);
        t.insert(Arc::clone(&live));
        let orphan = rec(2);
        orphan.add_up(11);
        orphan.add_down(13);
        t.insert(orphan);

        let finished = t.take_finished();
        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].id, ConnId(2));
        assert_eq!(finished[0].drain_delta(), (11, 13));
        assert!(t.get(live.id).is_some());
    }

    #[test]
    fn take_finished_keeps_owned_idle_records_and_reaps_orphans() {
        let t = ConnTable::new();
        let owned = rec(1);
        t.insert(Arc::clone(&owned));
        t.insert(rec(2));
        t.skew_ms.store(48 * 3_600_000, Ordering::Relaxed);
        assert!(t.now_ms() - owned.last_seen_ms.load(Ordering::Relaxed) > 86_400_000);

        assert_eq!(t.take_finished().len(), 1);
        assert!(
            t.get(ConnId(1)).is_some(),
            "an idle record whose owner is alive must not be evicted"
        );
        assert!(t.get(ConnId(2)).is_none(), "orphan must be reaped");

        drop(owned);
        assert_eq!(
            t.take_finished().len(),
            1,
            "owner gone without close -> reaped"
        );
        assert!(t.is_empty());
    }

    #[test]
    fn orphan_held_by_a_snapshot_is_reaped_next_round() {
        let t = ConnTable::new();
        t.insert(rec(1));
        let snap = t.snapshot();
        assert!(t.take_finished().is_empty());
        drop(snap);
        assert_eq!(t.take_finished().len(), 1);
    }

    #[tokio::test]
    async fn touch_refreshes_last_seen() {
        let t = ConnTable::new();
        let r = rec(1);
        t.insert(Arc::clone(&r));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let t1 = r.last_seen_ms.load(Ordering::Relaxed);
        t.touch(ConnId(1));
        let t2 = r.last_seen_ms.load(Ordering::Relaxed);
        assert!(t2 > t1);
    }
}
