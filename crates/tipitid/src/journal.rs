//! Query log and statistics. Memory use is bounded in bytes, and disk is
//! touched only when the disk log is enabled and there is something to write.

mod block;
mod disk;
mod memory;
mod stats;
#[cfg(test)]
mod tests;

#[cfg(feature = "proxy")]
pub use block::ProxyKind;
use block::{Block, Entry, Kind, Wanted};
use disk::{DiskLog, read_segments};
use memory::{Minute, Recent};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tipiti_api::QueryFilter;
use tipiti_dns::{Event, Observer};
#[cfg(feature = "proxy")]
use tipiti_protocol::api::Reason;
use tipiti_protocol::{
    api::{Bucket, Counters, Outcome, QueryEntry, QueryPage, Stats},
    config::{Config, LogMode},
};
use tokio::sync::broadcast;

/// One day of one-minute buckets.
const BUCKETS: usize = 24 * 60;
const MAX_SEEN: usize = 1024;

pub fn unix_micros() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_micros() as u64)
}

pub fn unix_seconds() -> u64 {
    unix_micros() / 1_000_000
}

/// An entry that did not come from the resolver.
#[cfg(feature = "proxy")]
pub struct ProxyEntry {
    pub client: IpAddr,
    pub device: Option<String>,
    pub host: String,
    pub kind: ProxyKind,
    pub outcome: Outcome,
    pub duration_us: u32,
    pub reason: Option<Reason>,
    pub url: Option<String>,
}

fn matches(filter: &QueryFilter, domain: &str, client: &str, device: Option<&str>, outcome: Outcome) -> bool {
    filter.outcome.is_none_or(|wanted| wanted == outcome)
        && (filter.search.is_empty() || domain.contains(&filter.search))
        && (filter.client.is_empty() || client == filter.client || device == Some(&filter.client))
}

#[derive(Clone, Copy)]
pub struct Seen {
    pub last: u64,
    pub queries: u64,
    pub blocked: u64,
}

#[derive(Default)]
struct Totals {
    queries: AtomicU64,
    blocked: AtomicU64,
    cached: AtomicU64,
    forwarded: AtomicU64,
    failed: AtomicU64,
    refused: AtomicU64,
    upstream_us: AtomicU64,
}

#[derive(Clone, Copy)]
struct Settings {
    mode: LogMode,
    anonymize: bool,
}

pub struct Journal {
    totals: Totals,
    settings: Mutex<Settings>,
    /// Every DNS answer needs it, so nobody may keep it for long. Whoever reads
    /// entries takes blocks out of it and reads them without the lock.
    recent: Mutex<Recent>,
    seen: Mutex<HashMap<IpAddr, Seen>>,
    live: broadcast::Sender<Arc<QueryEntry>>,
    disk: DiskLog,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The /24 or /48 network of a client.
fn network_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => Ipv4Addr::from(u32::from(v4) & 0xffff_ff00).into(),
        IpAddr::V6(v6) => Ipv6Addr::from(u128::from(v6) & !(u128::MAX >> 48)).into(),
    }
}

impl Journal {
    pub fn new(directory: PathBuf, config: &Config) -> Arc<Self> {
        let disk = DiskLog::open(directory, config.limits.log_disk.bytes());
        Arc::new(Self {
            totals: Totals::default(),
            settings: Mutex::new(Settings { mode: config.log.queries, anonymize: config.log.anonymize }),
            recent: Mutex::new(Recent::new(config.limits.log_memory.as_usize(), disk.last_id())),
            seen: Mutex::default(),
            live: broadcast::channel(256).0,
            disk,
        })
    }

    /// Does not wait for the disk: files change at the next [`Self::flush`].
    pub fn configure(&self, config: &Config) {
        *lock(&self.settings) = Settings { mode: config.log.queries, anonymize: config.log.anonymize };
        lock(&self.recent).set_limit(config.limits.log_memory.as_usize());
        self.disk.set_limit(config.limits.log_disk.bytes());
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<QueryEntry>> {
        self.live.subscribe()
    }

    pub fn memory_used(&self) -> usize {
        lock(&self.recent).used()
    }

    pub fn disk_used(&self) -> u64 {
        self.disk.used()
    }

    pub fn seen(&self) -> Vec<(IpAddr, Seen)> {
        lock(&self.seen).iter().map(|(ip, seen)| (*ip, *seen)).collect()
    }

    pub fn counters(&self) -> Counters {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let forwarded = get(&self.totals.forwarded);
        Counters {
            queries: get(&self.totals.queries),
            blocked: get(&self.totals.blocked),
            cached: get(&self.totals.cached),
            forwarded,
            failed: get(&self.totals.failed),
            refused: get(&self.totals.refused),
            upstream_us: get(&self.totals.upstream_us).checked_div(forwarded).unwrap_or(0),
        }
    }

    fn note_seen(&self, client: IpAddr, blocked: bool) {
        let mut seen = lock(&self.seen);
        if seen.len() >= MAX_SEEN && !seen.contains_key(&client) {
            let oldest = seen.iter().min_by_key(|(_, s)| s.last).map(|(ip, _)| *ip);
            oldest.and_then(|ip| seen.remove(&ip));
        }
        let entry = seen.entry(client).or_insert(Seen { last: 0, queries: 0, blocked: 0 });
        entry.last = unix_seconds();
        entry.queries += 1;
        entry.blocked += u64::from(blocked);
    }

    /// Stores an entry and passes it to the disk log and open panels.
    fn store(&self, mut entry: Entry<'_>) {
        if lock(&self.settings).anonymize {
            entry.client = network_of(entry.client);
            entry.device = None;
        }
        let mut recent = lock(&self.recent);
        // The time in microseconds, moved forward when needed to stay unique.
        let id = unix_micros().max(recent.last_id + 1);
        recent.last_id = id;
        if self.disk.is_enabled() || self.live.receiver_count() > 0 {
            let full = Arc::new(entry.to_api(id));
            self.disk.write(&full);
            let _ = self.live.send(full);
        }
        recent.push(id, &entry);
    }

    #[cfg(feature = "proxy")]
    pub fn proxy(&self, event: ProxyEntry) {
        let mode = lock(&self.settings).mode;
        if mode == LogMode::Off || mode == LogMode::Blocked && event.outcome != Outcome::Blocked {
            return;
        }
        self.store(Entry {
            client: event.client,
            device: event.device.as_deref(),
            domain: &event.host,
            kind: Kind::Proxy(event.kind),
            outcome: event.outcome,
            code: 0,
            duration_us: event.duration_us,
            upstream: None,
            reason: event.reason.as_ref(),
            url: event.url.as_deref(),
        });
    }

    /// Passes the blocks in memory to `visit`, newest first, until it returns
    /// `false`. `pause` runs before each time the log is locked. Blocks that
    /// leave the log before are missing at the end, never in between.
    fn visit_blocks(&self, mut pause: impl FnMut(), mut visit: impl FnMut(Arc<Block>) -> bool) {
        let mut next = Some(u64::MAX);
        while let Some(number) = next {
            let mut blocks = Vec::with_capacity(memory::STEP as usize);
            pause();
            next = lock(&self.recent).read(number, &mut blocks);
            if !blocks.into_iter().all(&mut visit) {
                return;
            }
        }
    }

    /// Reads the log, newest first. May read files, so call it off the async threads.
    pub fn queries(&self, filter: &QueryFilter) -> QueryPage {
        self.queries_with(filter, || {})
    }

    fn queries_with(&self, filter: &QueryFilter, pause: impl FnMut()) -> QueryPage {
        let before = filter.before.unwrap_or(u64::MAX);
        let mut entries = Vec::new();
        // The disk continues where the memory ended.
        let mut oldest = before;
        let wanted = Wanted::new(filter);
        self.visit_blocks(pause, |block| {
            if block.first_id < before {
                oldest = block.first_id;
                block.search(&wanted, before, &mut entries);
            }
            entries.len() < filter.limit
        });
        if entries.len() < filter.limit {
            self.disk.flush();
            read_segments(&self.disk.segments(), filter, oldest, &mut entries);
        }
        let next = if entries.len() == filter.limit { entries.last().map(|e| e.id) } else { None };
        QueryPage { entries, next }
    }

    /// Deletes files, so call it off the async threads.
    pub fn clear(&self) -> io::Result<()> {
        self.disk.clear_with(|| {
            let mut recent = lock(&self.recent);
            recent.clear();
            recent
        })
    }

    /// Writes the entries that wait for the disk, so call it off the async
    /// threads. Does nothing when there are none.
    pub fn flush(&self) {
        self.disk.flush();
    }

    /// Writes entries to the disk within `delay`, until the process ends. Rests
    /// while there are none.
    pub async fn write_disk_log(self: Arc<Self>, delay: Duration) {
        loop {
            self.disk.is_waiting.notified().await;
            let _ = tokio::time::timeout(delay, self.disk.is_urgent.notified()).await;
            let journal = self.clone();
            // One after another, so that a slow disk occupies one thread at most.
            let _ = tokio::task::spawn_blocking(move || journal.flush()).await;
        }
    }

    /// Reads the whole log in memory, so call it off the async threads.
    pub fn stats(&self, minutes: u32) -> Stats {
        self.stats_at(unix_seconds() / 60, minutes, || {})
    }

    /// Entries that come meanwhile are not counted.
    fn stats_at(&self, now: u64, minutes: u32, pause: impl FnMut()) -> Stats {
        let minutes = u64::from(minutes).clamp(1, BUCKETS as u64);
        // About 60 points are enough for a chart of any length.
        let step = minutes.div_ceil(60);
        let first = (now / step + 1).saturating_sub(minutes / step) * step;
        let since = first * 60 * 1_000_000;
        let buckets = self.buckets(first, now, step);
        let mut blocks = Vec::new();
        self.visit_blocks(pause, |block| {
            let is_new = block.last_id >= since;
            if is_new {
                blocks.push(block);
            }
            is_new
        });
        let tops = stats::tops(&blocks, since);
        Stats {
            bucket_seconds: step as u32 * 60,
            buckets,
            top_blocked: tops.blocked,
            top_domains: tops.domains,
            top_lists: tops.lists,
            top_clients: tops.clients,
        }
    }

    /// Queries per `step` minutes.
    fn buckets(&self, first: u64, now: u64, step: u64) -> Vec<Bucket> {
        let recent = lock(&self.recent);
        (first..=now)
            .step_by(step as usize)
            .map(|start| {
                let mut bucket = Bucket { start: start * 60, queries: 0, blocked: 0, cached: 0 };
                for minute in start..start + step {
                    let slot = &recent.minutes[(minute % BUCKETS as u64) as usize];
                    if slot.minute == minute {
                        bucket.queries += slot.queries;
                        bucket.blocked += slot.blocked;
                        bucket.cached += slot.cached;
                    }
                }
                bucket
            })
            .collect()
    }
}

impl Observer for Journal {
    fn query(&self, event: &Event<'_>) {
        let blocked = event.outcome == Outcome::Blocked;
        let totals = &self.totals;
        let counter = match event.outcome {
            Outcome::Blocked => &totals.blocked,
            Outcome::Cached | Outcome::Stale => &totals.cached,
            Outcome::Forwarded => {
                totals.upstream_us.fetch_add(event.duration.as_micros() as u64, Ordering::Relaxed);
                &totals.forwarded
            }
            Outcome::Refused => &totals.refused,
            Outcome::Failed => &totals.failed,
            _ => &totals.queries,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        if !std::ptr::eq(counter, &raw const totals.queries) {
            totals.queries.fetch_add(1, Ordering::Relaxed);
        }
        self.note_seen(event.client, blocked);
        {
            let minute = unix_seconds() / 60;
            let mut recent = lock(&self.recent);
            let slot = &mut recent.minutes[(minute % BUCKETS as u64) as usize];
            if slot.minute != minute {
                *slot = Minute { minute, ..Minute::default() };
            }
            slot.queries += 1;
            slot.blocked += u32::from(blocked);
            slot.cached += u32::from(matches!(event.outcome, Outcome::Cached | Outcome::Stale));
        }
        let mode = lock(&self.settings).mode;
        if mode == LogMode::Off || mode == LogMode::Blocked && !blocked {
            return;
        }
        let filter = event.filter;
        let reason = filter.policy.reason(&filter.rules, event.verdict, event.matched.as_str());
        self.store(Entry {
            client: event.client,
            device: filter.policy.device_name(event.who),
            domain: event.name.as_str(),
            kind: Kind::Dns(event.qtype),
            outcome: event.outcome,
            code: event.code,
            duration_us: event.duration.as_micros().min(u32::MAX.into()) as u32,
            upstream: event.upstream,
            reason: reason.as_ref(),
            url: None,
        });
    }

    fn refused(&self) {
        self.totals.refused.fetch_add(1, Ordering::Relaxed);
    }
}
