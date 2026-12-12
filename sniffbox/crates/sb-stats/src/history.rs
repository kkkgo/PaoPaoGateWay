// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

use crate::types::{ConnRecord, RecordKind, Transport, now_epoch_ms};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub const MAX_ROWS: usize = 5_000;
pub const MAX_CLIENTS: usize = 1_024;
pub const MAX_CELLS: usize = 200_000;
pub const HISTORY_MINUTES: usize = 1_440;

pub const REFRESH_MS: u64 = 3_000;
const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 3_600_000;
const MINUTE_SLOTS: u64 = 60;
const HOUR_SLOTS: u64 = 24;
const MAX_VIEW_AGE_MS: u64 = 2 * REFRESH_MS;
const DEMAND_WINDOW_MS: u64 = 15_000;
const MAX_METADATA_VALUES: usize = 16;
const MAX_DOMAIN_BYTES: usize = 255;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Span {
    Minutes(u64),
    Hours(u64),
    All,
}

const RANGES: [(&str, Span); 8] = [
    ("5m", Span::Minutes(5)),
    ("15m", Span::Minutes(15)),
    ("30m", Span::Minutes(30)),
    ("1h", Span::Minutes(60)),
    ("6h", Span::Hours(6)),
    ("12h", Span::Hours(12)),
    ("24h", Span::Hours(24)),
    ("all", Span::All),
];

#[derive(Clone, Copy, Default, Debug, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Deserialize))]
struct Counts {
    up: u64,
    down: u64,
    conns: u64,
}

impl Counts {
    fn add(&mut self, other: Self) {
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
        self.conns = self.conns.saturating_add(other.conns);
    }

    fn minus(self, other: Self) -> Self {
        Self {
            up: self.up.saturating_sub(other.up),
            down: self.down.saturating_sub(other.down),
            conns: self.conns.saturating_sub(other.conns),
        }
    }

    fn any(self) -> bool {
        self.up != 0 || self.down != 0 || self.conns != 0
    }
}

#[derive(Clone, Copy)]
struct Usage {
    counts: Counts,
    first_ms: u64,
    last_ms: u64,
}

impl Usage {
    fn new(now: u64, counts: Counts) -> Self {
        Self {
            counts,
            first_ms: now,
            last_ms: now,
        }
    }

    fn add(&mut self, other: Self) {
        self.counts.add(other.counts);
        self.first_ms = self.first_ms.min(other.first_ms);
        self.last_ms = self.last_ms.max(other.last_ms);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cell {
    up: u64,
    down: u64,
    id: u32,
    conns: u32,
    first: u32,
    last: u32,
}

impl Cell {
    fn merge(&mut self, other: &Cell) {
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
        self.conns = self.conns.saturating_add(other.conns);
        self.first = self.first.min(other.first);
        self.last = self.last.max(other.last);
    }

    fn shifted(mut self, by: u32) -> Self {
        self.first += by;
        self.last += by;
        self
    }
}

struct Current {
    minute: u64,
    totals: Counts,
    cells: Vec<Cell>,
    pos: HashMap<u32, u32>,
}

impl Current {
    fn new(minute: u64) -> Self {
        Self {
            minute,
            totals: Counts::default(),
            cells: Vec::new(),
            pos: HashMap::new(),
        }
    }

    fn add(&mut self, id: u32, counts: Counts, offset: u32) {
        let cell = Cell {
            up: counts.up,
            down: counts.down,
            id,
            conns: u32::try_from(counts.conns).unwrap_or(u32::MAX),
            first: offset,
            last: offset,
        };
        match self.pos.get(&id) {
            Some(&i) => self.cells[i as usize].merge(&cell),
            None => {
                self.pos.insert(id, self.cells.len() as u32);
                self.cells.push(cell);
            }
        }
    }

    fn remove(&mut self, id: u32) {
        if let Some(i) = self.pos.remove(&id) {
            let i = i as usize;
            self.cells.swap_remove(i);
            if let Some(moved) = self.cells.get(i) {
                self.pos.insert(moved.id, i as u32);
            }
        }
    }

    fn freeze(mut self) -> Frozen {
        self.cells.sort_unstable_by_key(|c| c.id);
        Frozen {
            slot: self.minute,
            totals: self.totals,
            cells: Arc::from(self.cells),
        }
    }
}

struct Frozen {
    slot: u64,
    totals: Counts,
    cells: Arc<[Cell]>,
}

fn merge_cells(old: &[Cell], add: &[Cell], shift: u32, live: &HashMap<u32, Row>) -> Arc<[Cell]> {
    let mut out = Vec::with_capacity(old.len() + add.len());
    let (mut i, mut j) = (0, 0);
    loop {
        let next = match (old.get(i), add.get(j)) {
            (Some(a), Some(b)) if a.id == b.id => {
                i += 1;
                j += 1;
                let mut cell = *a;
                cell.merge(&b.shifted(shift));
                cell
            }
            (Some(a), Some(b)) if a.id < b.id => {
                i += 1;
                *a
            }
            (_, Some(b)) => {
                j += 1;
                b.shifted(shift)
            }
            (Some(a), None) => {
                i += 1;
                *a
            }
            (None, None) => break,
        };
        if live.contains_key(&next.id) {
            out.push(next);
        }
    }
    Arc::from(out)
}

#[derive(Clone, Default)]
struct Meta {
    dports: Vec<u16>,
    sniffs: Vec<&'static str>,
    inbounds: Vec<&'static str>,
    head: u64,
    head_len: u8,
    limited: bool,
}

impl Meta {
    fn wants<T: Ord>(&self, values: &[T], value: &T) -> bool {
        values.binary_search(value).is_err()
            && (values.len() < MAX_METADATA_VALUES || !self.limited)
    }
}

fn insert_bounded<T: Ord>(values: &mut Vec<T>, value: T) -> bool {
    match values.binary_search(&value) {
        Ok(_) => false,
        Err(pos) if values.len() < MAX_METADATA_VALUES => {
            values.insert(pos, value);
            false
        }
        Err(_) => true,
    }
}

fn observe(meta: &mut Arc<Meta>, rec: &ConnRecord) {
    let port = rec.dst.1;
    let sniff = rec.proto.as_str();
    let inbound = if rec.kind == RecordKind::Internal {
        "internal"
    } else {
        rec.inbound.as_str()
    };
    let head_len = rec.head_len.load(Ordering::Relaxed).min(8);
    let head = rec.head.load(Ordering::Relaxed);
    let m = &**meta;
    let changed = m.wants(&m.dports, &port)
        || m.wants(&m.sniffs, &sniff)
        || m.wants(&m.inbounds, &inbound)
        || (head_len != 0 && (m.head, m.head_len) != (head, head_len));
    if !changed {
        return;
    }
    let m = Arc::make_mut(meta);
    m.limited |= insert_bounded(&mut m.dports, port);
    m.limited |= insert_bounded(&mut m.sniffs, sniff);
    m.limited |= insert_bounded(&mut m.inbounds, inbound);
    if head_len != 0 {
        m.head = head;
        m.head_len = head_len;
    }
}

struct Row {
    client: IpAddr,
    transport: Transport,
    domain: Arc<str>,
    usage: Usage,

    priority: u64,
    sequence: u64,
    meta: Arc<Meta>,
}

fn ip_text(ip: IpAddr, buf: &mut [u8; 48]) -> &str {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(cursor, "{ip}");
    let len = cursor.position() as usize;
    std::str::from_utf8(&buf[..len]).unwrap_or("")
}

struct State {
    since: u64,
    now: u64,
    generation: u64,
    version: u64,
    row_limit: usize,
    totals: Counts,
    rows: HashMap<u32, Row>,

    index: HashMap<(IpAddr, Transport), HashMap<Arc<str>, u32>>,
    victims: BTreeSet<(u64, u64, u32)>,
    floor: u64,
    sequence: u64,
    next_id: u32,
    clients: HashMap<IpAddr, Usage>,
    current: Current,
    minutes: VecDeque<Frozen>,
    hours: VecDeque<Frozen>,
    frozen_cells: usize,
}

impl State {
    fn new(max_rows: usize, now: u64, generation: u64) -> Self {
        Self {
            since: now,
            now,
            generation,
            version: 0,
            row_limit: max_rows.min(MAX_ROWS),
            totals: Counts::default(),
            rows: HashMap::new(),
            index: HashMap::new(),
            victims: BTreeSet::new(),
            floor: 0,
            sequence: 0,
            next_id: 0,
            clients: HashMap::new(),
            current: Current::new(now / MINUTE_MS),
            minutes: VecDeque::new(),
            hours: VecDeque::new(),
            frozen_cells: 0,
        }
    }

    fn advance(&mut self, now: u64) {
        self.now = self.now.max(now);
        let minute = self.now / MINUTE_MS;
        if minute == self.current.minute {
            return;
        }
        let finished = std::mem::replace(&mut self.current, Current::new(minute));
        if finished.totals.any() {
            let frozen = finished.freeze();
            self.add_to_hour(&frozen);
            self.frozen_cells += frozen.cells.len();
            self.minutes.push_back(frozen);
        }
        let hour = minute / 60;
        while self
            .minutes
            .front()
            .is_some_and(|m| m.slot + MINUTE_SLOTS <= minute)
        {
            let done = self.minutes.pop_front().expect("front checked");
            self.frozen_cells -= done.cells.len();
        }
        while self
            .hours
            .front()
            .is_some_and(|h| h.slot + HOUR_SLOTS <= hour)
        {
            let expired = self.hours.pop_front().expect("front checked");
            self.frozen_cells -= expired.cells.len();
        }
        if self.frozen_cells > MAX_CELLS {
            self.compact();
        }
    }

    fn add_to_hour(&mut self, minute: &Frozen) {
        let hour = minute.slot / 60;
        let shift = ((minute.slot % 60) * MINUTE_MS) as u32;
        let rows = &self.rows;
        match self.hours.back_mut() {
            Some(open) if open.slot == hour => {
                self.frozen_cells -= open.cells.len();
                open.totals.add(minute.totals);
                open.cells = merge_cells(&open.cells, &minute.cells, shift, rows);
                self.frozen_cells += open.cells.len();
            }
            _ => {
                let cells = merge_cells(&[], &minute.cells, shift, rows);
                self.frozen_cells += cells.len();
                self.hours.push_back(Frozen {
                    slot: hour,
                    totals: minute.totals,
                    cells,
                });
            }
        }
    }

    fn compact(&mut self) {
        let target = MAX_CELLS - MAX_CELLS / 8;
        for bucket in self.minutes.iter_mut().chain(self.hours.iter_mut()) {
            if self.frozen_cells <= target {
                break;
            }
            self.frozen_cells -= bucket.cells.len();
            bucket.cells = Arc::from(Vec::new());
        }
    }

    fn evict_one(&mut self) {
        let Some((priority, _, id)) = self.victims.pop_first() else {
            return;
        };
        self.floor = self.floor.max(priority);
        let Some(row) = self.rows.remove(&id) else {
            return;
        };
        let key = (row.client, row.transport);
        if let Some(domains) = self.index.get_mut(&key) {
            domains.remove(row.domain.as_ref());
            if domains.is_empty() {
                self.index.remove(&key);
            } else if domains.capacity() > 16 && domains.len() < domains.capacity() / 4 {

                domains.shrink_to_fit();
            }
        }

        self.current.remove(id);
    }

    fn alloc_id(&mut self) -> u32 {

        loop {
            self.next_id = self.next_id.wrapping_add(1);
            if self.next_id != 0 && !self.rows.contains_key(&self.next_id) {
                return self.next_id;
            }
        }
    }

    fn fold(&mut self, rec: &ConnRecord, up: u64, down: u64, first: bool, now: u64) {
        if up == 0 && down == 0 {
            return;
        }
        self.advance(now);
        let now = self.now;
        let counts = Counts {
            up,
            down,
            conns: u64::from(first),
        };
        let usage = Usage::new(now, counts);
        self.totals.add(counts);
        self.current.totals.add(counts);
        self.version = self.version.wrapping_add(1);
        let room = self.clients.len() < MAX_CLIENTS;
        match self.clients.get_mut(&rec.src.0) {
            Some(client) => client.add(usage),
            None if room => {
                self.clients.insert(rec.src.0, usage);
            }
            None => {}
        }
        let mut buf = [0u8; 48];
        let domain = match rec.domain.as_deref() {
            Some(domain) => domain,
            None => ip_text(rec.dst.0, &mut buf),
        };
        if self.row_limit == 0 || domain.len() > MAX_DOMAIN_BYTES {
            return;
        }
        let key = (rec.src.0, rec.transport);
        let bytes = up.saturating_add(down);
        self.sequence += 1;
        let existing = self.index.get(&key).and_then(|m| m.get(domain)).copied();
        let id = match existing {
            Some(id) => {
                let row = self.rows.get_mut(&id).expect("indexed history row");
                self.victims.remove(&(row.priority, row.sequence, id));
                row.priority = row.priority.saturating_add(bytes);
                row.sequence = self.sequence;
                row.usage.add(usage);
                observe(&mut row.meta, rec);
                self.victims.insert((row.priority, row.sequence, id));
                id
            }
            None => {
                if self.rows.len() >= self.row_limit {
                    self.evict_one();
                }
                let id = self.alloc_id();
                let domain: Arc<str> = Arc::from(domain);
                self.index
                    .entry(key)
                    .or_default()
                    .insert(Arc::clone(&domain), id);
                let mut meta = Arc::new(Meta::default());
                observe(&mut meta, rec);
                let priority = self.floor.saturating_add(bytes);
                self.rows.insert(
                    id,
                    Row {
                        client: key.0,
                        transport: key.1,
                        domain,
                        usage,
                        priority,
                        sequence: self.sequence,
                        meta,
                    },
                );
                self.victims.insert((priority, self.sequence, id));
                id
            }
        };
        let offset = (now - self.current.minute * MINUTE_MS) as u32;
        self.current.add(id, counts, offset);
    }

    fn prune(&mut self, max_rows: usize, now: u64) {
        self.advance(now);
        let limit = max_rows.min(MAX_ROWS);
        if limit != self.row_limit {
            self.row_limit = limit;
            while self.rows.len() > limit {
                self.evict_one();
            }
            self.rows.shrink_to_fit();
            self.index.shrink_to_fit();
            for domains in self.index.values_mut() {
                domains.shrink_to_fit();
            }
            self.version = self.version.wrapping_add(1);
        }
    }

    fn key(&self) -> (u64, u64) {
        (self.generation, self.version)
    }

    fn snapshot(&mut self, index: usize, now: u64) -> Snapshot {
        self.advance(now);
        let (range, span) = RANGES[index];
        let minute = self.current.minute;
        let mut totals = Counts::default();
        let mut buckets = Vec::new();
        let mut take = |bucket: &Frozen, base: u64| {
            totals.add(bucket.totals);
            buckets.push((base, Arc::clone(&bucket.cells)));
        };
        let from = match span {
            Span::All => self.since,
            Span::Minutes(n) => {
                let first = minute.saturating_sub(n - 1);
                for m in self.minutes.iter().filter(|m| m.slot >= first) {
                    take(m, m.slot * MINUTE_MS);
                }
                self.since.max(first * MINUTE_MS)
            }
            Span::Hours(n) => {
                let first = (minute / 60).saturating_sub(n - 1);
                for h in self.hours.iter().filter(|h| h.slot >= first) {
                    take(h, h.slot * HOUR_MS);
                }
                self.since.max(first * HOUR_MS)
            }
        };
        let (totals, current) = match span {
            Span::All => (self.totals, Vec::new()),
            _ => {
                totals.add(self.current.totals);
                (totals, self.current.cells.clone())
            }
        };
        Snapshot {
            range,
            span,
            generation: self.generation,
            version: self.version,
            minute,
            since: self.since,
            from,
            to: self.now,
            totals,
            rows: self
                .rows
                .iter()
                .map(|(&id, row)| RowRef {
                    id,
                    client: row.client,
                    transport: row.transport,
                    domain: Arc::clone(&row.domain),
                    meta: Arc::clone(&row.meta),
                    usage: row.usage,
                })
                .collect(),
            buckets,
            current_base: minute * MINUTE_MS,
            current,
            clients: match span {
                Span::All => self.clients.iter().map(|(&ip, &u)| (ip, u)).collect(),
                _ => Vec::new(),
            },
            row_limit: self.row_limit,
        }
    }
}

struct RowRef {
    id: u32,
    client: IpAddr,
    transport: Transport,
    domain: Arc<str>,
    meta: Arc<Meta>,
    usage: Usage,
}

struct Snapshot {
    range: &'static str,
    span: Span,
    generation: u64,
    version: u64,
    minute: u64,
    since: u64,
    from: u64,
    to: u64,
    totals: Counts,
    rows: Vec<RowRef>,
    buckets: Vec<(u64, Arc<[Cell]>)>,
    current_base: u64,
    current: Vec<Cell>,
    clients: Vec<(IpAddr, Usage)>,
    row_limit: usize,
}

impl Snapshot {

    fn render(&self, offset: i64) -> String {
        let wall = |ms: u64| u64::try_from((ms as i64).saturating_add(offset)).unwrap_or(0);
        let selected: Vec<(usize, Usage)> = match self.span {
            Span::All => self
                .rows
                .iter()
                .enumerate()
                .map(|(i, r)| (i, r.usage))
                .collect(),
            _ => {
                let pos: HashMap<u32, usize> = self
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (r.id, i))
                    .collect();
                let mut acc: HashMap<usize, Usage> = HashMap::new();
                let mut take = |base: u64, cells: &[Cell]| {
                    for cell in cells {
                        let Some(&i) = pos.get(&cell.id) else {
                            continue;
                        };
                        let usage = Usage {
                            counts: Counts {
                                up: cell.up,
                                down: cell.down,
                                conns: u64::from(cell.conns),
                            },
                            first_ms: base + u64::from(cell.first),
                            last_ms: base + u64::from(cell.last),
                        };
                        acc.entry(i).and_modify(|u| u.add(usage)).or_insert(usage);
                    }
                };
                for (base, cells) in &self.buckets {
                    take(*base, cells);
                }
                take(self.current_base, &self.current);
                acc.into_iter().collect()
            }
        };
        let mut attributed = Counts::default();
        let mut metadata_limited = false;
        let mut rows: Vec<RowOut<'_>> = selected
            .into_iter()
            .map(|(i, usage)| {
                let row = &self.rows[i];
                attributed.add(usage.counts);
                metadata_limited |= row.meta.limited;
                RowOut {
                    client: row.client,
                    transport: row.transport.as_str(),
                    domain: &row.domain,
                    ts: wall(usage.first_ms),
                    last_seen: wall(usage.last_ms),
                    up: usage.counts.up,
                    down: usage.counts.down,
                    conns: usage.counts.conns,
                    dport: &row.meta.dports,
                    sniff: Sniffs(&row.meta.sniffs),
                    inbound: &row.meta.inbounds,
                    head: (row.meta.head_len != 0)
                        .then_some(Head(row.meta.head, row.meta.head_len)),
                }
            })
            .collect();
        rows.sort_unstable_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| a.client.cmp(&b.client))
                .then_with(|| a.transport.cmp(b.transport))
                .then_with(|| a.domain.cmp(b.domain))
        });
        let (clients, clients_other) = if self.span == Span::All {
            let mut named = Counts::default();
            let mut clients: Vec<ClientOut> = self
                .clients
                .iter()
                .map(|(ip, u)| {
                    named.add(u.counts);
                    ClientOut {
                        client: *ip,
                        ts: wall(u.first_ms),
                        last_seen: wall(u.last_ms),
                        up: u.counts.up,
                        down: u.counts.down,
                        conns: u.counts.conns,
                    }
                })
                .collect();
            clients.sort_unstable_by(|a, b| {
                (b.up + b.down)
                    .cmp(&(a.up + a.down))
                    .then_with(|| a.client.cmp(&b.client))
            });
            (Some(clients), Some(self.totals.minus(named)))
        } else {
            (None, None)
        };
        let other = self.totals.minus(attributed);
        let view = View {
            range: self.range,
            since: wall(self.since),
            from: wall(self.from),
            to: wall(self.to),
            resolution_ms: match self.span {
                Span::Hours(_) => HOUR_MS,
                _ => MINUTE_MS,
            },
            totals: self.totals,
            other,
            rows,
            clients,
            clients_other,
            limited: other.any(),
            metadata_limited,
            row_limit: self.row_limit,
            history_minutes: HISTORY_MINUTES,
        };
        let mut out = Vec::with_capacity(512 + view.rows.len() * 192);
        serde_json::to_writer(&mut out, &view).expect("serializable traffic view");
        let mut json = String::from_utf8(out).expect("serde_json emits UTF-8");

        if json.capacity() > json.len() + json.len() / 8 {
            json.shrink_to_fit();
        }
        json
    }
}

#[derive(Serialize)]
struct View<'a> {
    range: &'static str,
    since: u64,
    from: u64,
    to: u64,
    resolution_ms: u64,
    totals: Counts,
    other: Counts,
    rows: Vec<RowOut<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    clients: Option<Vec<ClientOut>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    clients_other: Option<Counts>,
    limited: bool,
    metadata_limited: bool,
    row_limit: usize,
    history_minutes: usize,
}

#[derive(Serialize)]
struct RowOut<'a> {
    client: IpAddr,
    transport: &'static str,
    domain: &'a str,
    ts: u64,
    last_seen: u64,
    up: u64,
    down: u64,
    conns: u64,
    dport: &'a [u16],
    sniff: Sniffs<'a>,
    inbound: &'a [&'static str],
    head: Option<Head>,
}

#[derive(Serialize)]
struct ClientOut {
    client: IpAddr,
    ts: u64,
    last_seen: u64,
    up: u64,
    down: u64,
    conns: u64,
}

struct Sniffs<'a>(&'a [&'static str]);
impl Serialize for Sniffs<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let concrete = self.0.iter().any(|v| !v.is_empty());
        serializer.collect_seq(self.0.iter().filter(|v| !concrete || !v.is_empty()))
    }
}

struct Head(u64, u8);
impl fmt::Display for Head {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0.to_be_bytes()[..usize::from(self.1)] {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
impl Serialize for Head {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

struct Clock {
    origin: Instant,
    origin_ms: u64,
    #[cfg(test)]
    manual: Option<Arc<ManualClock>>,
}

#[cfg(test)]
#[derive(Default)]
struct ManualClock {
    mono: AtomicU64,
    wall_offset: std::sync::atomic::AtomicI64,
}

impl Clock {
    fn real() -> Self {
        Self {
            origin: Instant::now(),
            origin_ms: now_epoch_ms(),
            #[cfg(test)]
            manual: None,
        }
    }

    fn now(&self) -> u64 {
        #[cfg(test)]
        if let Some(m) = &self.manual {
            return m.mono.load(Ordering::Relaxed);
        }
        self.origin_ms + self.origin.elapsed().as_millis() as u64
    }

    fn wall_offset(&self, mono: u64) -> i64 {
        #[cfg(test)]
        if let Some(m) = &self.manual {
            return m.wall_offset.load(Ordering::Relaxed);
        }
        now_epoch_ms() as i64 - mono as i64
    }
}

struct Published {
    generation: u64,
    version: u64,
    minute: u64,
    built_at: u64,
    json: Arc<String>,
}

impl Published {
    fn current(&self, key: (u64, u64), minute: u64) -> bool {
        (self.generation, self.version, self.minute) == (key.0, key.1, minute)
    }
}

pub struct TrafficHistory {
    clock: Clock,
    state: Mutex<State>,
    published: Mutex<[Option<Published>; 8]>,
    demand: [AtomicU64; 8],
    build: Mutex<()>,
}

impl TrafficHistory {
    pub fn new(max_rows: usize) -> Self {
        Self::with_clock(max_rows, Clock::real())
    }

    fn with_clock(max_rows: usize, clock: Clock) -> Self {
        let now = clock.now();
        Self {
            clock,
            state: Mutex::new(State::new(max_rows, now, 0)),
            published: Mutex::new(std::array::from_fn(|_| None)),
            demand: std::array::from_fn(|_| AtomicU64::new(0)),
            build: Mutex::new(()),
        }
    }

    pub fn fold(&self, rec: &ConnRecord, up: u64, down: u64, first: bool) {
        if up != 0 || down != 0 {
            let now = self.clock.now();
            self.state.lock().fold(rec, up, down, first, now);
        }
    }

    pub fn housekeep(&self, max_rows: usize) {
        let now = self.clock.now();
        self.state.lock().prune(max_rows, now);
        for index in 0..RANGES.len() {
            let last = self.demand[index].load(Ordering::Relaxed);
            if last == 0 || now.saturating_sub(last) > DEMAND_WINDOW_MS {
                self.published.lock()[index] = None;
                continue;
            }
            let _build = self.build.lock();
            let key = self.state.lock().key();
            let fresh = self.published.lock()[index]
                .as_ref()
                .is_some_and(|p| p.current(key, now / MINUTE_MS));
            if !fresh {
                self.build_locked(index, now);
            }
        }
    }

    pub fn clear(&self) {
        let now = self.clock.now();
        {
            let mut state = self.state.lock();
            let generation = state.generation + 1;
            *state = State::new(state.row_limit, now, generation);
        }
        *self.published.lock() = std::array::from_fn(|_| None);
    }

    pub fn view_json(&self, range: &str) -> Option<Arc<String>> {
        let index = RANGES.iter().position(|(name, _)| *name == range)?;
        let now = self.clock.now();
        self.demand[index].store(now.max(1), Ordering::Relaxed);
        if let Some(json) = self.usable(index, now) {
            return Some(json);
        }
        let _build = self.build.lock();
        if let Some(json) = self.usable(index, now) {
            return Some(json);
        }
        Some(self.build_locked(index, now))
    }

    fn usable(&self, index: usize, now: u64) -> Option<Arc<String>> {
        let key = self.state.lock().key();
        let published = self.published.lock();
        let p = published[index].as_ref()?;
        (p.generation == key.0
            && (p.current(key, now / MINUTE_MS)
                || now.saturating_sub(p.built_at) < MAX_VIEW_AGE_MS))
            .then(|| Arc::clone(&p.json))
    }

    fn build_locked(&self, index: usize, now: u64) -> Arc<String> {
        let snapshot = self.state.lock().snapshot(index, now);
        let json = Arc::new(snapshot.render(self.clock.wall_offset(snapshot.to)));
        self.published.lock()[index] = Some(Published {
            generation: snapshot.generation,
            version: snapshot.version,
            minute: snapshot.minute,
            built_at: now,
            json: Arc::clone(&json),
        });
        json
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ConnId, SniffedProto};
    use serde_json::Value;

    const START: u64 = 1_800_000_000_000;
    const MIN: u64 = MINUTE_MS;

    fn rec(domain: &str) -> ConnRecord {
        ConnRecord::new(
            ConnId(1),
            ("10.0.0.2".parse().unwrap(), 50000),
            ("1.2.3.4".parse().unwrap(), 443),
            SniffedProto::Tls,
            Some(domain.into()),
        )
    }

    fn manual(max_rows: usize) -> (TrafficHistory, Arc<ManualClock>) {
        let m = Arc::new(ManualClock::default());
        m.mono.store(START, Ordering::Relaxed);
        let clock = Clock {
            manual: Some(Arc::clone(&m)),
            ..Clock::real()
        };
        (TrafficHistory::with_clock(max_rows, clock), m)
    }

    fn hist(max_rows: usize) -> TrafficHistory {
        manual(max_rows).0
    }

    fn fold(h: &TrafficHistory, r: &ConnRecord, up: u64, down: u64, first: bool, elapsed: u64) {
        h.state.lock().fold(r, up, down, first, START + elapsed);
    }

    fn view(h: &TrafficHistory, range: &str, elapsed: u64) -> Value {
        let index = RANGES.iter().position(|(r, _)| *r == range).unwrap();
        let snapshot = h.state.lock().snapshot(index, START + elapsed);
        serde_json::from_str(&snapshot.render(0)).unwrap()
    }

    fn rows(v: &Value) -> &Vec<Value> {
        v["rows"].as_array().unwrap()
    }

    fn row<'a>(v: &'a Value, domain: &str) -> Option<&'a Value> {
        rows(v).iter().find(|r| r["domain"] == domain)
    }

    fn assert_conserved(v: &Value) {
        for field in ["up", "down", "conns"] {
            let named: u64 = rows(v).iter().map(|r| r[field].as_u64().unwrap()).sum();
            assert_eq!(
                named + v["other"][field].as_u64().unwrap(),
                v["totals"][field].as_u64().unwrap(),
                "{field}"
            );
        }
    }

    #[test]
    fn range_counts_deltas_not_lifetime_and_long_flow_is_not_new_connection() {
        let h = hist(100);
        let r = rec("youtube.com");
        fold(&h, &r, 1_000_000, 2_000_000, true, 1);
        fold(&h, &r, 10, 20, false, 6 * MIN + 2);
        let v = view(&h, "5m", 6 * MIN + 3);
        assert_eq!(
            v["totals"],
            serde_json::json!({"up":10,"down":20,"conns":0})
        );
        assert_eq!(v["rows"][0]["ts"], START + 6 * MIN + 2);
        assert_eq!(v["rows"][0]["last_seen"], START + 6 * MIN + 2);
        assert_eq!(v["from"], START + 2 * MIN);
        assert_eq!(v["resolution_ms"], MINUTE_MS);
        assert_eq!(view(&h, "all", 6 * MIN + 3)["totals"]["up"], 1_000_010);
        assert!(
            !r.counted.load(Ordering::Relaxed),
            "caller owns its connection marker"
        );
    }

    #[test]
    fn minute_and_hour_ranges_obey_their_bucket_boundaries() {
        let h = hist(100);
        let minutes = [
            0, 1, 5, 15, 30, 59, 60, 119, 300, 359, 360, 719, 720, 1380, 1439,
        ];
        for m in minutes {
            fold(&h, &rec("a.test"), 1, 2, true, m * MIN);
        }
        let now = 1439 * MIN + 59_999;
        for (range, expected) in [
            ("5m", 1),
            ("15m", 1),
            ("30m", 1),
            ("1h", 2),
            ("6h", 2),
            ("12h", 3),
            ("24h", 15),
            ("all", 15),
        ] {
            let v = view(&h, range, now);
            assert_eq!(v["totals"]["up"], expected, "{range}");
            assert_eq!(v["other"]["up"], 0, "{range}: rolled-up hours keep names");
            assert_conserved(&v);
        }
        let six = view(&h, "6h", now);
        assert_eq!(six["from"], START + 18 * HOUR_MS);
        assert_eq!(six["resolution_ms"], HOUR_MS);
        let day = view(&h, "24h", 1440 * MIN);
        assert_eq!(day["totals"]["up"], 9, "hour 0 left the 24 h range");
        assert_eq!(view(&h, "24h", 2880 * MIN)["totals"]["up"], 0);
        assert_eq!(view(&h, "all", 2880 * MIN)["totals"]["up"], 15);
        let state = h.state.lock();
        assert_eq!(state.frozen_cells, 0);
        assert!(state.hours.is_empty() && state.minutes.is_empty());
    }

    #[test]
    fn roll_up_keeps_attribution_and_activity_times() {
        let h = hist(100);
        let a = rec("a.test");
        fold(&h, &a, 1, 0, true, 1_000);
        fold(&h, &a, 1, 0, false, 30 * MIN + 2_000);
        fold(&h, &rec("b.test"), 5, 0, true, 45 * MIN);
        let v = view(&h, "6h", 90 * MIN);
        let row_a = row(&v, "a.test").unwrap();
        assert_eq!(row_a["up"], 2);
        assert_eq!(row_a["conns"], 1);
        assert_eq!(row_a["ts"], START + 1_000);
        assert_eq!(row_a["last_seen"], START + 30 * MIN + 2_000);
        assert_eq!(row(&v, "b.test").unwrap()["up"], 5);
        let hour = view(&h, "1h", 90 * MIN);
        assert_eq!(
            hour["totals"]["up"], 5,
            "only minute 45 is inside the last hour"
        );
        assert_conserved(&hour);
        assert_eq!(h.state.lock().hours.len(), 1);
    }

    #[test]
    fn cumulative_rows_do_not_expire_when_idle() {
        let h = hist(100);
        fold(&h, &rec("idle.test"), 7, 9, true, 0);
        let v = view(&h, "all", 30 * HOUR_MS);
        assert_eq!(row(&v, "idle.test").unwrap()["down"], 9);
        assert_eq!(v["other"]["down"], 0);
        assert_eq!(view(&h, "24h", 30 * HOUR_MS)["totals"]["down"], 0);
    }

    #[test]
    fn heavy_rows_survive_one_shot_churn_and_new_heavy_rows_still_enter() {
        let h = hist(3);
        fold(&h, &rec("heavy.test"), 1_000_000, 0, true, 1);
        for i in 0..1_000 {
            let mut r = rec("unused");
            r.domain = None;
            r.dst.0 = std::net::Ipv4Addr::from(0x0a00_0000 + i).into();
            fold(&h, &r, 1, 0, true, 2);
        }
        fold(&h, &rec("new-heavy.test"), 500_000, 0, true, 3);
        let all = view(&h, "all", 4);
        assert_eq!(row(&all, "heavy.test").unwrap()["up"], 1_000_000);
        assert_eq!(row(&all, "new-heavy.test").unwrap()["up"], 500_000);
        assert_eq!(rows(&all).len(), 3);
        assert_conserved(&all);
        assert_eq!(all["totals"]["up"], 1_501_000);
        assert!(all["limited"].as_bool().unwrap());
        let state = h.state.lock();
        assert_eq!(state.victims.len(), state.rows.len());
        assert!(
            state.current.cells.len() <= 3,
            "evicted rows must not keep cells in the open minute"
        );
        assert_eq!(state.current.cells.len(), state.current.pos.len());
    }

    #[test]
    fn clients_are_exact_even_when_rows_are_evicted_and_capped_with_other() {
        let h = hist(1);
        for i in 0..3u8 {
            let mut r = rec(&format!("d{i}.test"));
            r.src.0 = std::net::Ipv4Addr::new(10, 0, 0, i + 1).into();
            fold(&h, &r, 10 * (u64::from(i) + 1), 1, true, u64::from(i));
        }
        let v = view(&h, "all", 10);
        let clients = v["clients"].as_array().unwrap();
        assert_eq!(clients.len(), 3);
        assert_eq!(clients[0]["client"], "10.0.0.3");
        assert_eq!(clients[0]["up"], 30);
        assert_eq!(v["clients_other"]["up"], 0);
        assert_eq!(rows(&v).len(), 1);
        assert!(view(&h, "5m", 10).get("clients").is_none());

        let h = hist(10);
        for i in 0..MAX_CLIENTS as u32 + 5 {
            let mut r = rec("x.test");
            r.src.0 = std::net::Ipv4Addr::from(0x0a00_0000 + i).into();
            fold(&h, &r, 1, 0, true, 1);
        }
        let v = view(&h, "all", 2);
        assert_eq!(v["clients"].as_array().unwrap().len(), MAX_CLIENTS);
        assert_eq!(v["clients_other"]["up"], 5);
    }

    #[test]
    fn row_limit_changes_preserve_totals() {
        let h = hist(10);
        fold(&h, &rec("a.test"), 10, 20, true, 1);
        fold(&h, &rec("b.test"), 30, 40, true, 2);
        h.state.lock().prune(0, START + 3);
        let v = view(&h, "all", 4);
        assert!(rows(&v).is_empty());
        assert_eq!(v["other"], v["totals"]);
        fold(&h, &rec("c.test"), 2, 3, true, 5);
        assert_conserved(&view(&h, "5m", 6));
        h.state.lock().prune(usize::MAX, START + 7);
        assert_eq!(h.state.lock().row_limit, MAX_ROWS);
        fold(&h, &rec("c.test"), 2, 3, false, 8);
        let v = view(&h, "5m", 9);
        assert_eq!(
            row(&v, "c.test").unwrap()["up"],
            2,
            "evicted at limit 0, new row after"
        );
        assert_conserved(&v);
    }

    #[test]
    fn metadata_is_bounded_copy_on_write_and_overlong_names_go_to_other() {
        let h = hist(10);
        for port in 1..=100 {
            let mut r = rec("a.test");
            r.dst.1 = port;
            fold(&h, &r, 1, 2, true, u64::from(port));
        }
        let metadata_only = view(&h, "all", 101);
        assert_eq!(metadata_only["metadata_limited"], true);
        assert_eq!(
            metadata_only["limited"], false,
            "metadata caps do not imply missing bytes"
        );
        assert_eq!(
            metadata_only["rows"][0]["dport"].as_array().unwrap().len(),
            MAX_METADATA_VALUES
        );
        let before = {
            let state = h.state.lock();
            Arc::clone(&state.rows.values().next().unwrap().meta)
        };
        let mut steady = rec("a.test");
        steady.dst.1 = 1;
        fold(&h, &steady, 1, 1, false, 102);
        assert!(
            Arc::ptr_eq(&before, &h.state.lock().rows.values().next().unwrap().meta),
            "unchanged labels must not clone metadata held by a snapshot"
        );
        drop(before);

        let unknown = rec("u.test");
        unknown.set_head(&[0x2a, 0x31, 0x0d]);
        fold(&h, &unknown, 1, 1, true, 103);
        fold(&h, &rec(&"x".repeat(256)), 99, 88, true, 200);
        let v = view(&h, "all", 201);
        assert_eq!(row(&v, "u.test").unwrap()["head"], "2a310d");
        assert_eq!(row(&v, "a.test").unwrap()["head"], Value::Null);
        assert_eq!(v["other"]["up"], 99);
        assert_eq!(v["limited"], true);
        assert_conserved(&v);
    }

    #[test]
    fn ip_only_destinations_are_keyed_by_text_without_merging_families() {
        let h = hist(10);
        let mut v4 = rec("unused");
        v4.domain = None;
        let mut v6 = rec("unused");
        v6.domain = None;
        v6.dst.0 = "2001:db8::1".parse().unwrap();
        fold(&h, &v4, 1, 0, true, 1);
        fold(&h, &v4, 1, 0, false, 2);
        fold(&h, &v6, 5, 0, true, 3);
        let v = view(&h, "all", 4);
        assert_eq!(row(&v, "1.2.3.4").unwrap()["up"], 2);
        assert_eq!(row(&v, "2001:db8::1").unwrap()["up"], 5);
    }

    #[test]
    fn budget_compaction_drops_oldest_minutes_first_and_never_totals() {
        let h = hist(MAX_ROWS);
        let records: Vec<_> = (0..MAX_ROWS).map(|i| rec(&format!("d{i}.test"))).collect();
        let minutes = 45;
        for minute in 0..minutes {
            for r in &records {
                fold(&h, r, 1, 2, minute == 0, minute * MIN);
            }
            let state = h.state.lock();
            assert!(state.frozen_cells <= MAX_CELLS);
            assert_eq!(state.victims.len(), state.rows.len());
            let counted: usize = state
                .minutes
                .iter()
                .chain(state.hours.iter())
                .map(|b| b.cells.len())
                .sum();
            assert_eq!(state.frozen_cells, counted);
        }
        let now = (minutes - 1) * MIN + 1;
        let expected = minutes * MAX_ROWS as u64;
        let all = view(&h, "all", now);
        assert_eq!(all["totals"]["up"], expected);
        assert_eq!(all["other"]["up"], 0);
        let hour = view(&h, "1h", now);
        assert_eq!(hour["totals"]["up"], expected);
        assert!(
            hour["other"]["up"].as_u64().unwrap() > 0,
            "oldest minutes compacted"
        );
        assert_conserved(&hour);
        let six = view(&h, "6h", now);
        assert_eq!(six["totals"]["up"], expected);
        assert_eq!(six["other"]["up"], 0, "hour detail outlives minute detail");
        let recent = view(&h, "5m", now);
        assert_eq!(recent["totals"]["up"], 5 * MAX_ROWS as u64);
        assert_eq!(recent["other"]["up"], 0, "recent detail is kept");
        h.state.lock().prune(MAX_ROWS, START + 30 * HOUR_MS);
        let state = h.state.lock();
        assert_eq!(state.frozen_cells, 0);
        assert!(state.hours.is_empty() && state.minutes.is_empty());
    }

    #[test]
    fn published_views_are_shared_refreshed_by_housekeeping_and_released_when_unwatched() {
        let (h, clock) = manual(10);
        let set = |ms: u64| clock.mono.store(START + ms, Ordering::Relaxed);
        h.fold(&rec("a.test"), 1, 2, true);
        let a = h.view_json("5m").unwrap();
        set(1);
        assert!(Arc::ptr_eq(&a, &h.view_json("5m").unwrap()));
        h.fold(&rec("a.test"), 1, 0, false);
        set(2);
        assert!(
            Arc::ptr_eq(&a, &h.view_json("5m").unwrap()),
            "subscribers share a young view instead of rebuilding per close"
        );
        h.housekeep(10);
        let b = h.view_json("5m").unwrap();
        assert!(!Arc::ptr_eq(&a, &b));
        assert_eq!(
            serde_json::from_str::<Value>(&b).unwrap()["totals"]["up"],
            2
        );
        set(REFRESH_MS);
        h.housekeep(10);
        assert!(
            Arc::ptr_eq(&b, &h.view_json("5m").unwrap()),
            "unchanged data keeps the Arc, so SSE sends nothing"
        );
        h.fold(&rec("a.test"), 4, 0, false);
        set(REFRESH_MS + MAX_VIEW_AGE_MS);
        let c = h.view_json("5m").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&c).unwrap()["totals"]["up"],
            6,
            "a view older than two housekeeping periods is rebuilt by the reader"
        );
        set(REFRESH_MS + MAX_VIEW_AGE_MS + DEMAND_WINDOW_MS + 1);
        h.housekeep(10);
        assert!(h.published.lock().iter().all(Option::is_none));
        assert!(h.view_json("999m").is_none());
    }

    #[test]
    fn clear_starts_a_new_generation_and_invalidates_published_views() {
        let (h, clock) = manual(10);
        let r = rec("a.test");
        h.fold(&r, 100, 200, true);
        let before = h.view_json("all").unwrap();
        h.clear();
        let v: Value = serde_json::from_str(&h.view_json("all").unwrap()).unwrap();
        assert_eq!(v["totals"]["up"], 0);
        assert!(rows(&v).is_empty());
        assert_eq!(v["clients"].as_array().unwrap().len(), 0);
        assert_eq!(h.state.lock().generation, 1);
        assert_eq!(h.state.lock().frozen_cells, 0);
        h.fold(&r, 3, 4, true);
        clock.mono.store(START + 1, Ordering::Relaxed);
        h.housekeep(10);
        let after: Value = serde_json::from_str(&h.view_json("all").unwrap()).unwrap();
        assert_eq!(
            after["totals"],
            serde_json::json!({"up":3,"down":4,"conns":1})
        );
        drop(before);
    }

    #[test]
    fn wall_clock_jumps_shift_displayed_times_but_not_buckets() {
        let (h, clock) = manual(10);
        clock.mono.store(START + 30 * MIN, Ordering::Relaxed);
        h.fold(&rec("a.test"), 1, 0, true);
        clock.mono.store(START + 31 * MIN, Ordering::Relaxed);
        clock
            .wall_offset
            .store(-8 * HOUR_MS as i64, Ordering::Relaxed);
        h.fold(&rec("a.test"), 2, 0, false);
        let v: Value = serde_json::from_str(&h.view_json("5m").unwrap()).unwrap();
        assert_eq!(
            v["totals"]["up"], 3,
            "both folds stay in the last five minutes"
        );
        assert_eq!(v["to"], START + 31 * MIN - 8 * HOUR_MS);
        assert_eq!(v["rows"][0]["ts"], START + 30 * MIN - 8 * HOUR_MS);
        assert_eq!(v["since"], START - 8 * HOUR_MS);
    }

    #[test]
    #[ignore = "7.2 million folds and RSS measurements; run explicitly in release mode"]
    fn history_bounded_day_benchmark() {
        use std::time::Instant;

        #[derive(serde::Deserialize)]
        struct Proof {
            totals: Counts,
            other: Counts,
            rows: Vec<Counts>,
        }

        fn memory(label: &str) {
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                let memory: Vec<_> = status
                    .lines()
                    .filter(|line| line.starts_with("VmRSS:") || line.starts_with("VmHWM:"))
                    .collect();
                println!("{label}: {}", memory.join("; "));
            }
        }

        fn check_bound(state: &State) {
            assert!(state.rows.len() <= MAX_ROWS);
            assert!(state.frozen_cells <= MAX_CELLS);
            assert!(state.current.cells.len() <= MAX_ROWS);
            assert_eq!(state.victims.len(), state.rows.len());
        }

        memory("baseline");
        let h = hist(MAX_ROWS);
        let records: Vec<_> = (0..MAX_ROWS)
            .map(|i| rec(&format!("domain-{i}.example.test")))
            .collect();
        let started = Instant::now();
        for minute in 0..HISTORY_MINUTES as u64 {
            for r in &records {
                fold(&h, r, 17, 101, minute == 0, minute * MIN + 100);
            }
            check_bound(&h.state.lock());
        }
        let elapsed = started.elapsed();
        let folds = MAX_ROWS * HISTORY_MINUTES;
        println!(
            "{folds} folds in {elapsed:?}: {:.1} ns/fold",
            elapsed.as_nanos() as f64 / folds as f64
        );
        memory("24h history before views");
        let now = START + (HISTORY_MINUTES as u64 - 1) * MIN + 200;
        let mut view_bytes = 0;
        for (index, (range, _)) in RANGES.iter().enumerate() {
            let started = Instant::now();
            let snapshot = h.state.lock().snapshot(index, now);
            let locked = started.elapsed();
            let json = snapshot.render(0);
            let total = started.elapsed();
            drop(snapshot);
            let parsed: Proof = serde_json::from_str(&json).unwrap();
            let mut accounted = parsed.other;
            for row in &parsed.rows {
                accounted.add(*row);
            }
            assert_eq!(accounted, parsed.totals, "{range}");
            view_bytes += json.capacity();
            println!(
                "{range}: locked snapshot {locked:?}, total build {total:?}, JSON {} bytes, other up {}",
                json.len(),
                parsed.other.up
            );
        }
        {
            let state = h.state.lock();
            check_bound(&state);
            println!(
                "rows={}, frozen cells={}, minute buckets={}, hour buckets={}, Cell={} bytes, eight views={} bytes",
                state.rows.len(),
                state.frozen_cells,
                state.minutes.len(),
                state.hours.len(),
                std::mem::size_of::<Cell>(),
                view_bytes
            );
        }
        memory("after building eight views");
        for i in 0..MAX_ROWS * 2 {
            fold(
                &h,
                &rec(&format!("burst-{i}.test")),
                1,
                2,
                true,
                HISTORY_MINUTES as u64 * MIN,
            );
        }
        check_bound(&h.state.lock());
        let snapshot = h
            .state
            .lock()
            .snapshot(7, START + HISTORY_MINUTES as u64 * MIN + 1);
        let proof: Proof = serde_json::from_str(&snapshot.render(0)).unwrap();
        let mut accounted = proof.other;
        for row in &proof.rows {
            accounted.add(*row);
        }
        assert_eq!(accounted, proof.totals);
        assert_eq!(proof.totals.up, folds as u64 * 17 + (MAX_ROWS * 2) as u64);
        assert_eq!(proof.rows.len(), MAX_ROWS, "heavy rows survive the burst");
        memory("after 10000 new-domain burst");
        drop(snapshot);
        h.clear();
        let state = h.state.lock();
        assert_eq!(state.frozen_cells, 0);
        assert!(state.rows.is_empty());
        memory("after clear (allocator may retain released pages)");
    }
}
