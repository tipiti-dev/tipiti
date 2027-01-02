//! Query log and statistics. Memory use is bounded in bytes, and disk is
//! touched only when the disk log is enabled and there is something to write.

mod block;
mod disk;
mod memory;
mod pieces;
mod stats;
#[cfg(test)]
mod tests;

use crate::log_export::LogExport;
use ampulex_api::QueryFilter;
use ampulex_dns::{Event, Observer};
use ampulex_platform::lock;
#[cfg(feature = "proxy")]
use ampulex_protocol::api::Reason;
use ampulex_protocol::{
    api::{Bucket, Counters, Outcome, QueryEntry, QueryPage, Stats},
    config::{Config, DEFAULT_POLICY, LogMode},
    log_server::LogServer,
    net::Cidr,
};
#[cfg(feature = "proxy")]
pub use block::ProxyKind;
use block::{Block, Entry, Kind, Wanted};
use disk::DiskLog;
use memory::{Minute, Recent};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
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
    /// What the log is for the client.
    pub mode: LogMode,
    pub host: String,
    pub kind: ProxyKind,
    pub outcome: Outcome,
    pub duration_us: u32,
    pub reason: Option<Reason>,
    pub url: Option<String>,
}

#[derive(Clone, Copy)]
pub struct Seen {
    pub last: u64,
    pub queries: u64,
    pub blocked: u64,
}

/// The longest answer time in each step of the histogram, in microseconds. One
/// more step has the rest.
pub const DURATION_STEPS: [u32; 12] =
    [100, 500, 1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000];

/// How many answers took how long.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Durations {
    /// Answers in each step of [`DURATION_STEPS`], and those that took longer.
    pub steps: [u64; DURATION_STEPS.len() + 1],
    pub sum_us: u64,
}

impl Durations {
    pub fn count(&self) -> u64 {
        self.steps.iter().sum()
    }
}

/// The DNS queries since the start, by how they were answered.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DnsTotals {
    pub blocked: Durations,
    /// From the cache, expired answers too.
    pub cached: Durations,
    pub forwarded: Durations,
    /// From a record or a built-in name.
    pub local: Durations,
    pub failed: Durations,
    /// Dropped or refused.
    pub refused: u64,
}

#[derive(Default)]
struct DurationCounter {
    steps: [AtomicU64; DURATION_STEPS.len() + 1],
    sum_us: AtomicU64,
}

impl DurationCounter {
    fn add(&self, duration: Duration) {
        let micros = duration.as_micros() as u64;
        let step = DURATION_STEPS.partition_point(|&longest| micros > u64::from(longest));
        self.steps[step].fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(micros, Ordering::Relaxed);
    }

    fn read(&self) -> Durations {
        Durations {
            steps: std::array::from_fn(|step| self.steps[step].load(Ordering::Relaxed)),
            sum_us: self.sum_us.load(Ordering::Relaxed),
        }
    }
}

/// Each answer is counted in one place, so that the sums always agree.
#[derive(Default)]
struct Totals {
    blocked: DurationCounter,
    cached: DurationCounter,
    forwarded: DurationCounter,
    local: DurationCounter,
    failed: DurationCounter,
    /// Queries with an answer that says that Ampulex is too busy.
    busy: AtomicU64,
    /// Refused before they counted as a query.
    refused: AtomicU64,
}

/// How long entries stay, in microseconds as in their ids. 0 is forever.
#[derive(Clone, Copy, Default)]
struct Age(u64);

impl Age {
    fn of_days(days: u32) -> Self {
        Self(u64::from(days).saturating_mul(86_400_000_000))
    }

    /// Entries with a smaller id are too old.
    fn cutoff(self, now: u64) -> u64 {
        if self.0 == 0 { 0 } else { now.saturating_sub(self.0) }
    }

    /// Whether an entry needs a new block or file. They leave as a whole, so one
    /// must not cover much time.
    fn is_split_due(self, first_id: u64, id: u64) -> bool {
        self.0 > 0 && id.saturating_sub(first_id) >= self.0 / 8
    }
}

struct Settings {
    /// Whether every query has an entry, unless its name is excluded.
    is_complete: bool,
    /// Lowercase, without a trailing dot. Addresses as the proxy reports them.
    exclude: HashSet<String>,
    anonymize: bool,
    age: Age,
}

/// Whether the log gets an entry for each query, whoever asks and whenever.
fn logs_everything(config: &Config) -> bool {
    let has_device =
        |name: &str| name == DEFAULT_POLICY || config.device.iter().any(|device| device.policy == name);
    // The times in a schedule come sooner or later.
    let is_in_schedule = |name: &str| {
        let mut policies = config.policy.iter().filter(|policy| has_device(&policy.name));
        policies.any(|policy| policy.schedule.iter().any(|window| window.policy == name))
    };
    let logs_all = |own: Option<LogMode>| own.unwrap_or(config.log.queries) == LogMode::All;
    let mut in_use =
        config.policy.iter().filter(|policy| has_device(&policy.name) || is_in_schedule(&policy.name));
    let has_default = config.policy.iter().any(|policy| policy.name == DEFAULT_POLICY);
    (has_default || logs_all(None)) && in_use.all(|policy| logs_all(policy.log_queries))
}

impl Settings {
    fn new(config: &Config) -> Self {
        let log = &config.log;
        let normalize = |name: &String| match name.parse::<IpAddr>() {
            Ok(address) => address.to_canonical().to_string(),
            Err(_) => ampulex_policy::normalize_host(name),
        };
        let exclude = log.exclude.iter().map(normalize).collect();
        let is_complete = logs_everything(config);
        Self { is_complete, exclude, anonymize: log.anonymize, age: Age::of_days(log.keep_days) }
    }

    /// Whether a query or connection of a device with this `mode` gets an entry.
    fn wants(&self, mode: LogMode, outcome: Outcome, name: &str) -> bool {
        let is_wanted = match mode {
            LogMode::All => true,
            LogMode::Blocked => outcome == Outcome::Blocked,
            LogMode::Off => false,
        };
        is_wanted && !self.is_excluded(name)
    }

    fn is_excluded(&self, name: &str) -> bool {
        let mut names =
            std::iter::successors(Some(name), |name| name.split_once('.').map(|(_, parent)| parent));
        !self.exclude.is_empty() && names.any(|name| self.exclude.contains(name))
    }
}

pub struct Journal {
    totals: Totals,
    settings: Mutex<Settings>,
    /// Every DNS answer needs it, so nobody may keep it for long. Whoever reads
    /// entries takes blocks out of it and reads them without the lock.
    recent: Mutex<Recent>,
    seen: Mutex<HashMap<IpAddr, Seen>>,
    live: broadcast::Sender<Arc<QueryEntry>>,
    /// Exists only with `log.export`.
    export: Mutex<Option<Arc<LogExport>>>,
    disk: DiskLog,
    /// Entries in files with a smaller id are from before the start.
    restore_before: u64,
}

/// The /24 or /48 network of a client.
fn network_of(ip: IpAddr) -> IpAddr {
    Cidr { address: ip, prefix: if ip.is_ipv4() { 24 } else { 48 } }.network().address
}

impl Journal {
    pub fn new(directory: PathBuf, config: &Config) -> Arc<Self> {
        let age = Age::of_days(config.log.keep_days);
        let disk = DiskLog::open(directory, config.limits.log_disk.bytes(), age);
        let mut recent = Recent::new(config.limits.log_memory.as_usize(), disk.last_id());
        recent.age = age;
        Arc::new(Self {
            totals: Totals::default(),
            settings: Mutex::new(Settings::new(config)),
            recent: Mutex::new(recent),
            seen: Mutex::default(),
            live: broadcast::channel(256).0,
            export: Mutex::default(),
            restore_before: disk.last_id() + 1,
            disk,
        })
    }

    /// Does not wait for the disk: files change at the next [`Self::flush`].
    pub fn configure(&self, config: &Config) {
        let settings = Settings::new(config);
        let age = settings.age;
        *lock(&self.settings) = settings;
        {
            let mut recent = lock(&self.recent);
            recent.age = age;
            recent.set_limit(config.limits.log_memory.as_usize());
        }
        self.disk.set_age(age);
        self.disk.set_limit(config.limits.log_disk.bytes());
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<QueryEntry>> {
        self.live.subscribe()
    }

    /// Sends new entries to `server` from now on. One that gets them already
    /// keeps its connection; `start` makes that to another one.
    pub fn export_to(&self, server: Option<LogServer>, start: impl FnOnce(LogServer) -> LogExport) {
        let mut export = lock(&self.export);
        if export.as_ref().map(|export| export.server()) != server.as_ref() {
            *export = server.map(|server| Arc::new(start(server)));
        }
    }

    /// Where the entries go besides this log. Others than queries can use it too.
    pub fn export(&self) -> Option<Arc<LogExport>> {
        lock(&self.export).clone()
    }

    pub fn memory_used(&self) -> usize {
        lock(&self.recent).used()
    }

    pub fn disk_used(&self) -> u64 {
        self.disk.used()
    }

    /// Why entries do not reach the disk.
    pub fn disk_problem(&self) -> Option<String> {
        self.disk.problem()
    }

    pub fn seen(&self) -> Vec<(IpAddr, Seen)> {
        lock(&self.seen).iter().map(|(ip, seen)| (*ip, *seen)).collect()
    }

    pub fn counters(&self) -> Counters {
        let busy = self.totals.busy.load(Ordering::Relaxed);
        let DnsTotals { blocked, cached, forwarded, local, failed, refused } = self.dns_totals();
        let answered = [blocked, cached, forwarded, local, failed].iter().map(Durations::count).sum::<u64>();
        Counters {
            queries: answered + busy,
            blocked: blocked.count(),
            cached: cached.count(),
            forwarded: forwarded.count(),
            failed: failed.count(),
            refused,
            upstream_us: forwarded.sum_us.checked_div(forwarded.count()).unwrap_or(0),
        }
    }

    pub fn dns_totals(&self) -> DnsTotals {
        let totals = &self.totals;
        DnsTotals {
            blocked: totals.blocked.read(),
            cached: totals.cached.read(),
            forwarded: totals.forwarded.read(),
            local: totals.local.read(),
            failed: totals.failed.read(),
            refused: totals.busy.load(Ordering::Relaxed) + totals.refused.load(Ordering::Relaxed),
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

    /// Stores an entry and passes it to the disk log, open panels and the log server.
    fn store(&self, mut entry: Entry<'_>) {
        if lock(&self.settings).anonymize {
            entry.client = network_of(entry.client);
            entry.device = None;
        }
        let mut recent = lock(&self.recent);
        // The time in microseconds, moved forward when needed to stay unique.
        let id = unix_micros().max(recent.last_id + 1);
        recent.last_id = id;
        self.disk.write(id, &entry);
        if self.live.receiver_count() > 0 {
            let _ = self.live.send(Arc::new(entry.to_api(id)));
        }
        recent.push(id, &entry);
        drop(recent);
        if let Some(export) = self.export() {
            export.send("query", id, || entry.to_api(id));
        }
    }

    #[cfg(feature = "proxy")]
    pub fn proxy(&self, event: ProxyEntry) {
        if !lock(&self.settings).wants(event.mode, event.outcome, &event.host) {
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

    #[cfg(test)]
    pub fn queries(&self, filter: &QueryFilter) -> QueryPage {
        self.queries_with(filter, Wanted::new(filter), || {})
    }

    /// Reads the log, newest first, until `cancelled` says that nobody waits for
    /// the page. May read files, so call it off the async threads.
    pub fn queries_unless(&self, filter: &QueryFilter, cancelled: &AtomicBool) -> QueryPage {
        self.queries_with(filter, Wanted::new(filter).unless(cancelled), || {})
    }

    fn queries_with(&self, filter: &QueryFilter, wanted: Wanted<'_>, pause: impl FnMut()) -> QueryPage {
        let before = filter.before.unwrap_or(u64::MAX);
        let mut entries = Vec::new();
        // The disk continues where the memory ended.
        let mut oldest = before;
        self.visit_blocks(pause, |block| {
            if block.first_id < before {
                oldest = block.first_id;
                block.search(&wanted, before, &mut entries);
            }
            !wanted.is_done(entries.len())
        });
        if !wanted.is_done(entries.len()) {
            self.disk.search(&wanted, oldest, &mut entries);
        }
        // Blocks and files leave as a whole, so some entries are still there.
        let cutoff = lock(&self.settings).age.cutoff(unix_micros());
        entries.truncate(entries.partition_point(|entry| entry.id >= cutoff));
        let next = if entries.len() == filter.limit { entries.last().map(|e| e.id) } else { None };
        QueryPage { entries, next }
    }

    /// Fills the log in memory, and the counts of the last day, from the disk log
    /// as it was at the start. Reads files, so call it off the async threads.
    pub fn restore(&self) {
        self.restore_at(unix_micros());
    }

    fn restore_at(&self, now: u64) {
        let (limit, age) = {
            let recent = lock(&self.recent);
            (recent.limit(), recent.age)
        };
        // A log of some queries only cannot tell how many there were.
        let has_counts = lock(&self.settings).is_complete;
        let cutoff = age.cutoff(now);
        // A clock that is behind at the start, as without a battery, would
        // otherwise leave the entries after its time out of the charts for good.
        let last_minute = now.max(self.restore_before - 1) / 60_000_000;
        let first_minute = last_minute.saturating_sub(BUCKETS as u64 - 1);
        let day = first_minute * 60_000_000;
        let mut minutes = vec![Minute::default(); BUCKETS];
        let (mut newest, mut bytes) = (Vec::new(), 0);
        self.disk.blocks_backwards(self.restore_before, |block| {
            if block.last_id < cutoff {
                return false;
            }
            if has_counts && block.last_id >= day {
                for entry in block.entries() {
                    let minute = entry.id / 60_000_000;
                    let shape = &block.shapes()[entry.shape];
                    if (first_minute..=last_minute).contains(&minute) && shape.is_query() {
                        Minute::count(&mut minutes, minute, shape.outcome);
                    }
                }
            }
            let is_older_day_needed = has_counts && block.first_id > day;
            if bytes < limit {
                bytes += block.size();
                newest.push(block);
            }
            bytes < limit || is_older_day_needed
        });

        // Files have a block for every write. Entries take less room together.
        let mut older = Recent::new(limit, 0);
        older.age = age;
        for block in newest.into_iter().rev() {
            for found in block.entries().filter(|entry| entry.id >= cutoff) {
                block.with_entry(&found, |entry| older.push(found.id, &entry));
            }
        }

        let mut recent = lock(&self.recent);
        recent.prepend(older);
        for (slot, earlier) in recent.minutes.iter_mut().zip(minutes) {
            if earlier.minute > slot.minute {
                *slot = earlier;
            } else if earlier.minute == slot.minute {
                slot.queries += earlier.queries;
                slot.blocked += earlier.blocked;
                slot.cached += earlier.cached;
            }
        }
    }

    /// Deletes what is too old. Call it off the async threads.
    pub fn expire(&self) {
        let cutoff = lock(&self.settings).age.cutoff(unix_micros());
        if cutoff > 0 {
            lock(&self.recent).expire(cutoff);
            self.disk.expire(cutoff);
        }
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
            Outcome::Blocked => Some(&totals.blocked),
            Outcome::Cached | Outcome::Stale => Some(&totals.cached),
            Outcome::Forwarded => Some(&totals.forwarded),
            Outcome::Failed => Some(&totals.failed),
            Outcome::Refused => None,
            Outcome::Local | Outcome::Passed | Outcome::Inspected => Some(&totals.local),
        };
        match counter {
            Some(counter) => counter.add(event.duration),
            None => drop(totals.busy.fetch_add(1, Ordering::Relaxed)),
        }
        self.note_seen(event.client, blocked);
        Minute::count(&mut lock(&self.recent).minutes, unix_seconds() / 60, event.outcome);
        let matched = event.matched.as_str();
        let mode = event.filter.policy.choices(event.who).log_queries;
        let is_reason_excluded = {
            let settings = lock(&self.settings);
            if !settings.wants(mode, event.outcome, event.name.as_str()) {
                return;
            }
            settings.is_excluded(matched)
        };
        let filter = event.filter;
        let reason = filter.policy.reason(&filter.rules, event.verdict, matched);
        // The rule would name the excluded alias of another name.
        let reason = reason.filter(|_| !is_reason_excluded);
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
