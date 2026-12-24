//! Query log and statistics. Memory use is bounded in bytes, and disk is
//! touched only when the disk log is enabled and there is something to write.

use std::{
    collections::{HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tipiti_api::QueryFilter;
use tipiti_dns::{Event, Observer, wire};
use tipiti_protocol::{
    api::{Bucket, Count, Counters, Outcome, QueryEntry, QueryPage, Reason, Stats},
    config::{Config, LogMode},
};
use tokio::sync::broadcast;

/// One day of one-minute buckets.
const BUCKETS: usize = 24 * 60;
const MAX_SEEN: usize = 1024;
const TOP: usize = 10;
/// The disk log is split so that dropping old entries is deleting a file.
const SEGMENTS: u64 = 8;
const WRITE_BUFFER: usize = 128 << 10;

pub fn unix_micros() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_micros() as u64)
}

pub fn unix_seconds() -> u64 {
    unix_micros() / 1_000_000
}

/// A log entry in compact form. Its id is its time in microseconds, moved
/// forward when needed to stay unique.
struct Stored {
    id: u64,
    client: IpAddr,
    device: Option<Arc<str>>,
    domain: Box<str>,
    kind: Kind,
    outcome: Outcome,
    code: u8,
    duration_us: u32,
    upstream: Option<Arc<str>>,
    reason: Option<Box<Reason>>,
    url: Option<Box<str>>,
}

#[derive(Clone, Copy)]
enum Kind {
    Dns(u16),
    #[cfg_attr(not(feature = "proxy"), expect(dead_code, reason = "only the proxy reports these"))]
    Other(&'static str),
}

/// An entry that did not come from the resolver.
#[cfg(feature = "proxy")]
pub struct ProxyEntry {
    pub client: IpAddr,
    pub device: Option<String>,
    pub host: String,
    pub kind: &'static str,
    pub outcome: Outcome,
    pub duration_us: u32,
    pub reason: Option<Reason>,
    pub url: Option<String>,
}

impl Stored {
    fn cost(&self) -> usize {
        let reason = self.reason.as_ref().map_or(0, |r| {
            size_of::<Reason>()
                + r.rule.len()
                + r.lists.iter().map(|l| l.len() + size_of::<String>()).sum::<usize>()
        });
        size_of::<Self>() + self.domain.len() + self.url.as_ref().map_or(0, |u| u.len()) + reason + 16
    }

    fn entry(&self) -> QueryEntry {
        QueryEntry {
            id: self.id,
            time: self.id / 1000,
            client: self.client.to_string(),
            device: self.device.as_deref().map(str::to_owned),
            domain: self.domain.to_string(),
            kind: match self.kind {
                Kind::Dns(qtype) => wire::type_name(qtype),
                Kind::Other(name) => name.into(),
            },
            outcome: self.outcome,
            code: match self.kind {
                Kind::Dns(_) => wire::code_name(self.code).into(),
                Kind::Other(_) => String::new(),
            },
            duration_us: self.duration_us,
            upstream: self.upstream.as_deref().map(str::to_owned),
            reason: self.reason.as_deref().cloned(),
            url: self.url.as_deref().map(str::to_owned),
        }
    }
}

fn matches(filter: &QueryFilter, domain: &str, client: &str, device: Option<&str>, outcome: Outcome) -> bool {
    filter.outcome.is_none_or(|wanted| wanted == outcome)
        && (filter.search.is_empty() || domain.contains(&filter.search))
        && (filter.client.is_empty() || client == filter.client || device == Some(&filter.client))
}

#[derive(Clone, Copy, Default)]
struct Minute {
    /// Minutes since the epoch, to recognize slots of an earlier day.
    minute: u64,
    queries: u32,
    blocked: u32,
    cached: u32,
}

struct Recent {
    entries: VecDeque<Stored>,
    used: usize,
    limit: usize,
    last_id: u64,
    minutes: Box<[Minute]>,
    /// Upstream URLs and device names repeat, so entries share them.
    names: Vec<Arc<str>>,
}

impl Recent {
    fn push(&mut self, entry: Stored) {
        self.used += entry.cost();
        self.entries.push_back(entry);
        self.shrink();
    }

    fn shrink(&mut self) {
        while self.used > self.limit {
            let Some(oldest) = self.entries.pop_front() else { return };
            self.used -= oldest.cost();
        }
    }

    fn intern(&mut self, name: &str) -> Arc<str> {
        if let Some(known) = self.names.iter().find(|n| &***n == name) {
            return known.clone();
        }
        if self.names.len() >= 256 {
            self.names.retain(|n| Arc::strong_count(n) > 1);
        }
        let name: Arc<str> = name.into();
        self.names.push(name.clone());
        name
    }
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
    recent: Mutex<Recent>,
    seen: Mutex<HashMap<IpAddr, Seen>>,
    live: broadcast::Sender<Arc<QueryEntry>>,
    disk: Mutex<DiskLog>,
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
            recent: Mutex::new(Recent {
                entries: VecDeque::new(),
                used: 0,
                limit: config.limits.log_memory.as_usize(),
                last_id: disk.last_id(),
                minutes: vec![Minute::default(); BUCKETS].into(),
                names: Vec::new(),
            }),
            seen: Mutex::default(),
            live: broadcast::channel(256).0,
            disk: Mutex::new(disk),
        })
    }

    pub fn configure(&self, config: &Config) {
        *lock(&self.settings) = Settings { mode: config.log.queries, anonymize: config.log.anonymize };
        let mut recent = lock(&self.recent);
        recent.limit = config.limits.log_memory.as_usize();
        recent.shrink();
        recent.entries.shrink_to_fit();
        drop(recent);
        lock(&self.disk).set_limit(config.limits.log_disk.bytes());
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<QueryEntry>> {
        self.live.subscribe()
    }

    pub fn memory_used(&self) -> usize {
        lock(&self.recent).used
    }

    pub fn disk_used(&self) -> u64 {
        lock(&self.disk).used()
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
    fn store(&self, build: impl FnOnce(&mut Recent, u64, Settings) -> Stored) {
        let settings = *lock(&self.settings);
        let mut recent = lock(&self.recent);
        let id = unix_micros().max(recent.last_id + 1);
        recent.last_id = id;
        let entry = build(&mut recent, id, settings);
        let mut disk = lock(&self.disk);
        if disk.is_enabled() || self.live.receiver_count() > 0 {
            let full = Arc::new(entry.entry());
            disk.write(&full);
            let _ = self.live.send(full);
        }
        drop(disk);
        recent.push(entry);
    }

    #[cfg(feature = "proxy")]
    pub fn proxy(&self, event: ProxyEntry) {
        let mode = lock(&self.settings).mode;
        if mode == LogMode::Off || mode == LogMode::Blocked && event.outcome != Outcome::Blocked {
            return;
        }
        self.store(|recent, id, settings| Stored {
            id,
            client: if settings.anonymize { network_of(event.client) } else { event.client },
            device: event.device.filter(|_| !settings.anonymize).map(|d| recent.intern(&d)),
            domain: event.host.into(),
            kind: Kind::Other(event.kind),
            outcome: event.outcome,
            code: 0,
            duration_us: event.duration_us,
            upstream: None,
            reason: event.reason.map(Box::new),
            url: event.url.map(Into::into),
        });
    }

    /// Reads the log, newest first. May read files, so call it off the async threads.
    pub fn queries(&self, filter: &QueryFilter) -> QueryPage {
        let before = filter.before.unwrap_or(u64::MAX);
        let mut entries = Vec::new();
        let mut oldest_in_memory = u64::MAX;
        {
            let recent = lock(&self.recent);
            for stored in recent.entries.iter().rev() {
                oldest_in_memory = stored.id;
                if stored.id >= before {
                    continue;
                }
                let client = stored.client.to_string();
                if matches(filter, &stored.domain, &client, stored.device.as_deref(), stored.outcome) {
                    entries.push(stored.entry());
                    if entries.len() == filter.limit {
                        break;
                    }
                }
            }
        }
        if entries.len() < filter.limit {
            let segments = {
                let mut disk = lock(&self.disk);
                disk.flush();
                disk.segments()
            };
            read_segments(&segments, filter, before.min(oldest_in_memory), &mut entries);
        }
        let next = if entries.len() == filter.limit { entries.last().map(|e| e.id) } else { None };
        QueryPage { entries, next }
    }

    pub fn clear(&self) -> io::Result<()> {
        let mut recent = lock(&self.recent);
        recent.entries = VecDeque::new();
        recent.used = 0;
        drop(recent);
        lock(&self.disk).clear()
    }

    /// Writes buffered entries. Does nothing when there are none.
    pub fn flush(&self) {
        lock(&self.disk).flush();
    }

    pub fn stats(&self, minutes: u32) -> Stats {
        let minutes = u64::from(minutes).clamp(1, BUCKETS as u64);
        // About 60 points are enough for a chart of any length.
        let step = minutes.div_ceil(60);
        let now = unix_seconds() / 60;
        let first = (now / step + 1).saturating_sub(minutes / step) * step;
        let recent = lock(&self.recent);
        let buckets = (first..=now)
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
            .collect();
        let since = first * 60 * 1_000_000;
        let mut blocked: HashMap<&str, u32> = HashMap::new();
        let mut domains: HashMap<&str, u32> = HashMap::new();
        let mut lists: HashMap<&str, u32> = HashMap::new();
        let mut clients: HashMap<(IpAddr, Option<&str>), u32> = HashMap::new();
        for entry in recent.entries.iter().rev().take_while(|e| e.id >= since) {
            *clients.entry((entry.client, entry.device.as_deref())).or_default() += 1;
            if entry.outcome == Outcome::Blocked {
                *blocked.entry(&entry.domain).or_default() += 1;
                for list in entry.reason.iter().flat_map(|r| &r.lists) {
                    *lists.entry(list).or_default() += 1;
                }
            } else {
                *domains.entry(&entry.domain).or_default() += 1;
            }
        }
        let by_name = |counts: HashMap<&str, u32>| top(counts.into_iter().map(|(n, c)| (n.to_owned(), c)));
        Stats {
            bucket_seconds: step as u32 * 60,
            buckets,
            top_blocked: by_name(blocked),
            top_domains: by_name(domains),
            top_lists: by_name(lists),
            top_clients: top(clients
                .into_iter()
                .map(|((ip, name), c)| (name.map_or_else(|| ip.to_string(), str::to_owned), c))),
        }
    }
}

fn top(counts: impl Iterator<Item = (String, u32)>) -> Vec<Count> {
    let mut counts: Vec<_> = counts.map(|(name, count)| Count { name, count }).collect();
    counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    counts.truncate(TOP);
    counts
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
        self.store(|recent, id, settings| Stored {
            id,
            client: if settings.anonymize { network_of(event.client) } else { event.client },
            device: filter
                .policy
                .device_name(event.who)
                .filter(|_| !settings.anonymize)
                .map(|name| recent.intern(name)),
            domain: event.name.as_str().into(),
            kind: Kind::Dns(event.qtype),
            outcome: event.outcome,
            code: event.code,
            duration_us: event.duration.as_micros().min(u32::MAX.into()) as u32,
            upstream: event.upstream.map(|u| recent.intern(u)),
            reason: reason.map(Box::new),
            url: None,
        });
    }

    fn refused(&self) {
        self.totals.refused.fetch_add(1, Ordering::Relaxed);
    }
}

/// Entries as JSON lines, in numbered files named after their first id.
struct DiskLog {
    directory: PathBuf,
    limit: u64,
    /// `(first id, size)`, oldest first.
    files: VecDeque<(u64, u64)>,
    current: Option<File>,
    buffer: Vec<u8>,
    buffer_first_id: u64,
}

fn segment_path(directory: &Path, id: u64) -> PathBuf {
    directory.join(format!("queries-{id:016}.jsonl"))
}

impl DiskLog {
    fn open(directory: PathBuf, limit: u64) -> Self {
        let mut files: Vec<(u64, u64)> = fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let id = name.strip_prefix("queries-")?.strip_suffix(".jsonl")?.parse().ok()?;
                Some((id, entry.metadata().ok()?.len()))
            })
            .collect();
        files.sort_unstable();
        let mut log = Self {
            directory,
            limit: 0,
            files: files.into(),
            current: None,
            buffer: Vec::new(),
            buffer_first_id: 0,
        };
        log.set_limit(limit);
        log
    }

    fn is_enabled(&self) -> bool {
        self.limit > 0
    }

    fn set_limit(&mut self, limit: u64) {
        self.flush();
        self.limit = limit;
        self.current = None;
        self.enforce_limit();
    }

    fn used(&self) -> u64 {
        self.files.iter().map(|(_, size)| size).sum::<u64>() + self.buffer.len() as u64
    }

    /// Ids must keep growing across restarts, even if the clock went back.
    fn last_id(&self) -> u64 {
        let Some(&(first, _)) = self.files.back() else { return 0 };
        let last_line = File::open(segment_path(&self.directory, first))
            .ok()
            .and_then(|f| BufReader::new(f).lines().map_while(Result::ok).last());
        last_line.and_then(|l| serde_json::from_str::<QueryEntry>(&l).ok()).map_or(first, |e| e.id)
    }

    fn write(&mut self, entry: &QueryEntry) {
        if !self.is_enabled() {
            return;
        }
        if self.buffer.is_empty() {
            self.buffer_first_id = entry.id;
        }
        if serde_json::to_writer(&mut self.buffer, entry).is_ok() {
            self.buffer.push(b'\n');
        }
        if self.buffer.len() >= WRITE_BUFFER {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.buffer.is_empty() {
            return;
        }
        let segment_limit = self.limit / SEGMENTS;
        if self.files.back().is_none_or(|(_, size)| *size >= segment_limit) {
            self.current = None;
            self.files.push_back((self.buffer_first_id, 0));
        }
        if self.current.is_none()
            && let Some(&(id, _)) = self.files.back()
        {
            let _ = tipiti_platform::files::create_private_directory(&self.directory);
            let path = segment_path(&self.directory, id);
            self.current = OpenOptions::new().create(true).append(true).open(path).ok();
        }
        // A full disk loses log entries, never DNS service.
        if let Some(file) = &mut self.current
            && file.write_all(&self.buffer).is_ok()
            && let Some((_, size)) = self.files.back_mut()
        {
            *size += self.buffer.len() as u64;
        }
        self.buffer.clear();
        self.enforce_limit();
    }

    fn enforce_limit(&mut self) {
        // With the disk log off, existing files stay until the user clears the log.
        while self.is_enabled() && self.used() > self.limit {
            let Some((id, _)) = self.files.pop_front() else { return };
            if self.files.is_empty() {
                self.current = None;
            }
            let _ = fs::remove_file(segment_path(&self.directory, id));
        }
    }

    fn clear(&mut self) -> io::Result<()> {
        self.buffer.clear();
        self.current = None;
        while let Some(&(id, _)) = self.files.front() {
            match fs::remove_file(segment_path(&self.directory, id)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => self.files.pop_front(),
            };
        }
        Ok(())
    }

    fn segments(&self) -> Vec<(u64, PathBuf)> {
        self.files.iter().map(|(id, _)| (*id, segment_path(&self.directory, *id))).collect()
    }
}

/// Adds matching entries older than `before`, newest first.
fn read_segments(
    segments: &[(u64, PathBuf)],
    filter: &QueryFilter,
    before: u64,
    entries: &mut Vec<QueryEntry>,
) {
    for (first, path) in segments.iter().rev() {
        if *first >= before {
            continue;
        }
        let Ok(file) = File::open(path) else { continue };
        let wanted = filter.limit - entries.len();
        // Keeps only as many matches as are still needed.
        let mut found: VecDeque<QueryEntry> = VecDeque::new();
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            let Ok(entry) = serde_json::from_str::<QueryEntry>(&line) else { continue };
            if entry.id >= before {
                break;
            }
            if matches(filter, &entry.domain, &entry.client, entry.device.as_deref(), entry.outcome) {
                if found.len() == wanted {
                    found.pop_front();
                }
                found.push_back(entry);
            }
        }
        entries.extend(found.into_iter().rev());
        if entries.len() >= filter.limit {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tipiti_protocol::ByteSize;

    struct TestJournal {
        journal: Arc<Journal>,
        directory: PathBuf,
        config: Config,
    }

    impl TestJournal {
        fn new(name: &str, change: impl FnOnce(&mut Config)) -> Self {
            let directory =
                std::env::temp_dir().join(format!("tipiti-journal-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            let mut config = Config::default();
            change(&mut config);
            Self { journal: Journal::new(directory.clone(), &config), directory, config }
        }

        fn add(&self, domain: &str, outcome: Outcome) {
            self.journal.store(|_, id, _| Stored {
                id,
                client: IpAddr::from([10, 0, 0, 1]),
                device: None,
                domain: domain.into(),
                kind: Kind::Dns(1),
                outcome,
                code: 0,
                duration_us: 1,
                upstream: None,
                reason: None,
                url: None,
            });
        }

        fn all(&self, filter: QueryFilter) -> Vec<String> {
            let mut filter = QueryFilter { limit: 7, ..filter };
            let mut found = Vec::new();
            loop {
                let page = self.journal.queries(&filter);
                found.extend(page.entries.into_iter().map(|e| e.domain));
                match page.next {
                    Some(next) => filter.before = Some(next),
                    None => return found,
                }
            }
        }
    }

    impl Drop for TestJournal {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn memory_limit_drops_the_oldest() {
        let test = TestJournal::new("memory", |c| c.limits.log_memory = ByteSize::kib(64));
        for n in 0..5_000 {
            test.add(&format!("host{n}.example"), Outcome::Forwarded);
            assert!(test.journal.memory_used() <= 64 << 10);
        }
        let found = test.all(QueryFilter::default());
        assert_eq!(found[0], "host4999.example");
        assert!((300..5_000).contains(&found.len()), "{}", found.len());
        assert!(!test.directory.exists(), "the memory log must not touch the disk");
    }

    #[test]
    fn disk_log_continues_where_memory_ends_without_gaps_or_repeats() {
        let test = TestJournal::new("disk", |c| {
            c.limits.log_memory = ByteSize::kib(64);
            c.limits.log_disk = ByteSize::mib(4);
        });
        for n in 0..5_000 {
            test.add(
                &format!("host{n}.example"),
                if n % 10 == 0 { Outcome::Blocked } else { Outcome::Cached },
            );
        }
        let expected: Vec<_> = (0..5_000).rev().map(|n| format!("host{n}.example")).collect();
        assert_eq!(test.all(QueryFilter::default()), expected);
        assert_eq!(
            test.all(QueryFilter { outcome: Some(Outcome::Blocked), ..Default::default() }).len(),
            500
        );
        assert_eq!(
            test.all(QueryFilter { search: "host4321.".into(), ..Default::default() }),
            ["host4321.example"]
        );

        test.journal.flush();
        let reopened = Journal::new(test.directory.clone(), &test.config);
        assert_eq!(
            reopened.queries(&QueryFilter { limit: 1, ..Default::default() }).entries[0].domain,
            "host4999.example"
        );
        reopened.clear().unwrap();
        assert!(reopened.queries(&QueryFilter { limit: 1, ..Default::default() }).entries.is_empty());
    }

    #[test]
    fn disk_limit_is_enforced() {
        let limit = 1 << 20;
        let test = TestJournal::new("limit", |c| c.limits.log_disk = ByteSize(limit));
        for n in 0..20_000 {
            test.add(&format!("host{n}.example"), Outcome::Cached);
        }
        test.journal.flush();
        let size: u64 =
            fs::read_dir(&test.directory).unwrap().map(|f| f.unwrap().metadata().unwrap().len()).sum();
        assert!(size <= limit && size > limit / 2, "{size}");
    }

    #[test]
    fn stats_cover_the_requested_time() {
        let test = TestJournal::new("stats", |_| {});
        for _ in 0..3 {
            test.add("ads.example", Outcome::Blocked);
        }
        test.add("site.example", Outcome::Cached);
        for minutes in [1, 60, 1440, 99_999] {
            let stats = test.journal.stats(minutes);
            assert!((1..=61).contains(&stats.buckets.len()), "{minutes}: {}", stats.buckets.len());
            assert_eq!(stats.top_blocked, [Count { name: "ads.example".into(), count: 3 }]);
            assert_eq!(stats.top_clients[0].count, 4);
        }
    }

    #[test]
    fn anonymized_networks() {
        assert_eq!(network_of("192.168.1.77".parse().unwrap()).to_string(), "192.168.1.0");
        assert_eq!(network_of("2001:db8:1:2::9".parse().unwrap()).to_string(), "2001:db8:1::");
    }
}
