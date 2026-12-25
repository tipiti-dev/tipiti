//! Query log and statistics. Memory use is bounded in bytes, and disk is
//! touched only when the disk log is enabled and there is something to write.

use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState},
    io::{self, Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tipiti_api::QueryFilter;
use tipiti_dns::{Event, Observer, wire};
use tipiti_protocol::{
    api::{Bucket, Count, Counters, Outcome, QueryEntry, QueryPage, Reason, Stats},
    config::{Config, LogMode},
};
use tokio::sync::{Notify, broadcast};

/// One day of one-minute buckets.
const BUCKETS: usize = 24 * 60;
const MAX_SEEN: usize = 1024;
const TOP: usize = 10;
/// The disk log is split so that dropping old entries is deleting a file.
const SEGMENTS: u64 = 8;
/// When this much waits for the disk, it is written at once.
const WRITE_BUFFER: usize = 128 << 10;
/// Entries that wait for a slow disk take no more memory than this.
const MAX_PENDING: u64 = 1 << 20;
/// How much of a segment is read at a time.
const BLOCK: u64 = 64 << 10;
/// Enough to find a whole entry from any position, unless a URL is very long.
const PROBE: u64 = 4 << 10;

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
    device: Option<SharedId>,
    domain: Box<str>,
    kind: Kind,
    outcome: Outcome,
    code: u8,
    duration_us: u32,
    upstream: Option<SharedId>,
    /// Most entries have neither a reason nor a URL.
    detail: Option<Box<Detail>>,
}

struct Detail {
    /// The lists and the rule.
    reason: Option<(SharedId, Box<str>)>,
    url: Option<Box<str>>,
}

#[derive(Clone, Copy)]
enum Kind {
    Dns(u16),
    #[cfg(feature = "proxy")]
    Proxy(ProxyKind),
}

#[cfg(feature = "proxy")]
#[derive(Clone, Copy)]
pub enum ProxyKind {
    Tls,
    Http,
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

impl Stored {
    /// Memory that belongs to this entry alone. Its place in the ring and the
    /// values it shares are counted once, in [`Recent::used`].
    fn cost(&self) -> usize {
        let text = |text: &str| text.len() + ALLOCATION;
        let detail = self.detail.as_ref().map_or(0, |detail| {
            size_of::<Detail>()
                + ALLOCATION
                + detail.reason.as_ref().map_or(0, |(_, rule)| text(rule))
                + detail.url.as_deref().map_or(0, text)
        });
        text(&self.domain) + detail
    }
}

/// What the allocator adds to each block, about.
const ALLOCATION: usize = 16;

/// The number of a shared value, in a quarter of the space of an `Arc<str>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SharedId(NonZeroU32);

impl SharedId {
    fn at(index: usize) -> Self {
        Self(NonZeroU32::MIN.saturating_add(index as u32))
    }

    fn index(self) -> usize {
        self.0.get() as usize - 1
    }
}

/// Values that repeat in many entries, each stored once. A value leaves with
/// the last entry that uses it, so the log limit also bounds these.
struct Shared<T: ?Sized> {
    slots: Vec<SharedSlot<T>>,
    free: Vec<SharedId>,
    /// Every query looks its names up here, however many there are.
    ids: HashMap<Arc<T>, SharedId>,
    /// Bytes in the values themselves.
    values: usize,
    size: fn(&T) -> usize,
}

struct SharedSlot<T: ?Sized> {
    value: Option<Arc<T>>,
    uses: u32,
}

impl<T: ?Sized + Eq + Hash> Shared<T>
where
    for<'a> Arc<T>: From<&'a T>,
{
    fn new(size: fn(&T) -> usize) -> Self {
        Self { slots: Vec::new(), free: Vec::new(), ids: HashMap::new(), values: 0, size }
    }

    /// Every call needs a [`Self::release`] later.
    fn share(&mut self, value: &T) -> SharedId {
        if let Some(&id) = self.ids.get(value) {
            self.slots[id.index()].uses += 1;
            return id;
        }
        let shared: Arc<T> = value.into();
        self.values += self.cost(value);
        let slot = SharedSlot { value: Some(shared.clone()), uses: 1 };
        let id = if let Some(id) = self.free.pop() {
            self.slots[id.index()] = slot;
            id
        } else {
            self.slots.push(slot);
            SharedId::at(self.slots.len() - 1)
        };
        self.ids.insert(shared, id);
        id
    }

    fn release(&mut self, id: SharedId) {
        let slot = &mut self.slots[id.index()];
        slot.uses -= 1;
        if slot.uses > 0 {
            return;
        }
        if let Some(value) = slot.value.take() {
            self.ids.remove(&value);
            self.values -= self.cost(&value);
        }
        self.free.push(id);
        if self.ids.is_empty() {
            // The tables do not shrink otherwise.
            *self = Self::new(self.size);
        }
    }

    fn get(&self, id: SharedId) -> Option<&Arc<T>> {
        self.slots.get(id.index())?.value.as_ref()
    }

    /// A value with the two counters of its `Arc`.
    fn cost(&self, value: &T) -> usize {
        (self.size)(value) + 2 * size_of::<usize>() + ALLOCATION
    }

    fn used(&self) -> usize {
        // A hash map keeps an eighth of its places empty, and a byte for each.
        let places = self.ids.capacity() + self.ids.capacity() / 7;
        self.values
            + self.slots.capacity() * size_of::<SharedSlot<T>>()
            + self.free.capacity() * size_of::<SharedId>()
            + places * (size_of::<(Arc<T>, SharedId)>() + 1)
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
    /// How many entries left, which is also the number of the oldest one here.
    dropped: u64,
    /// The sum of [`Stored::cost`].
    own: usize,
    limit: usize,
    last_id: u64,
    minutes: Box<[Minute]>,
    /// Device names and upstream URLs.
    names: Shared<str>,
    /// Combinations of lists that have a rule in common.
    lists: Shared<[String]>,
}

impl Recent {
    fn new(limit: usize, last_id: u64) -> Self {
        Self {
            entries: VecDeque::new(),
            dropped: 0,
            own: 0,
            limit,
            last_id,
            minutes: vec![Minute::default(); BUCKETS].into(),
            names: Shared::new(str::len),
            lists: Shared::new(|lists| {
                lists.iter().map(|list| size_of::<String>() + list.len() + ALLOCATION).sum()
            }),
        }
    }

    /// All memory that entries keep alive, with the unused part of the ring.
    fn used(&self) -> usize {
        self.own + self.entries.capacity() * size_of::<Stored>() + self.names.used() + self.lists.used()
    }

    /// The ring grows by this many places. Doubling could leave half of it unused.
    fn step(&self) -> usize {
        (self.entries.len() / 16).max(64)
    }

    fn push(&mut self, entry: Stored) {
        self.own += entry.cost();
        loop {
            let growth = if self.entries.len() == self.entries.capacity() { self.step() } else { 0 };
            if self.used() + growth * size_of::<Stored>() <= self.limit {
                self.entries.reserve_exact(growth);
                break;
            }
            if !self.drop_oldest() {
                // Larger than the whole limit. The older entries had to leave
                // too: the log in memory must continue the disk log without a gap.
                self.release(&entry);
                return;
            }
        }
        self.entries.push_back(entry);
    }

    fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
        self.entries.shrink_to_fit();
        while self.used() > self.limit && self.drop_oldest() {}
    }

    /// Returns `false` when there is none.
    fn drop_oldest(&mut self) -> bool {
        let Some(oldest) = self.entries.pop_front() else { return false };
        self.dropped += 1;
        self.release(&oldest);
        let (length, step) = (self.entries.len(), self.step());
        if length == 0 {
            self.entries = VecDeque::new();
        } else if self.entries.capacity() - length > step {
            // Longer entries took the place of many short ones.
            self.entries.shrink_to(length + step / 2);
        }
        true
    }

    /// Gives back what an entry used outside the ring.
    fn release(&mut self, entry: &Stored) {
        self.own -= entry.cost();
        for name in [entry.device, entry.upstream].into_iter().flatten() {
            self.names.release(name);
        }
        if let Some((lists, _)) = entry.detail.as_ref().and_then(|d| d.reason.as_ref()) {
            self.lists.release(*lists);
        }
    }

    fn clear(&mut self) {
        while self.drop_oldest() {}
    }

    fn detail(&mut self, reason: Option<Reason>, url: Option<String>) -> Option<Box<Detail>> {
        if reason.is_none() && url.is_none() {
            return None;
        }
        let reason = reason.map(|r| (self.lists.share(&r.lists), r.rule.into()));
        Some(Box::new(Detail { reason, url: url.map(Into::into) }))
    }

    fn name(&self, id: Option<SharedId>) -> Option<&str> {
        self.names.get(id?).map(|name| &**name)
    }

    fn lists(&self, entry: &Stored) -> Option<&Arc<[String]>> {
        let (lists, _) = entry.detail.as_ref()?.reason.as_ref()?;
        self.lists.get(*lists)
    }

    /// Entries are numbered in the order they came. The number of an entry
    /// that left is never used again.
    fn numbered(&self, number: u64) -> Option<&Stored> {
        self.entries.get(usize::try_from(number.checked_sub(self.dropped)?).ok()?)
    }

    /// Copies what statistics need from the newest entries before a number, as
    /// many as one step may read. Returns the number to go on from, or `None`
    /// at the end of the log or at an entry older than `since`.
    fn scan(&self, before: u64, since: u64, seed: &RandomState, found: &mut Vec<Scanned>) -> Option<u64> {
        let end = before.saturating_sub(self.dropped).min(self.entries.len() as u64) as usize;
        let start = end.saturating_sub(SCAN_STEP);
        for (index, entry) in self.entries.range(start..end).enumerate().rev() {
            if entry.id < since {
                return None;
            }
            let is_blocked = entry.outcome == Outcome::Blocked;
            found.push(Scanned {
                number: self.dropped + (start + index) as u64,
                domain: seed.hash_one(&*entry.domain),
                client: entry.client,
                device: entry.device.and_then(|name| self.names.get(name)).cloned(),
                is_blocked,
                lists: self.lists(entry).filter(|_| is_blocked).cloned(),
            });
        }
        (start > 0).then(|| self.dropped + start as u64)
    }

    /// Adds the matching ones of the newest entries before a number, as many as
    /// one step may read. Sets `oldest` to the id of the last entry it read.
    /// Returns the number to go on from, or `None` at the end of the log or
    /// when the page is full.
    fn search(
        &self,
        before: u64,
        filter: &QueryFilter,
        oldest: &mut u64,
        found: &mut Vec<QueryEntry>,
    ) -> Option<u64> {
        let end = before.saturating_sub(self.dropped).min(self.entries.len() as u64) as usize;
        let start = end.saturating_sub(SCAN_STEP);
        for stored in self.entries.range(start..end).rev() {
            if found.len() >= filter.limit {
                return None;
            }
            *oldest = stored.id;
            let client = if filter.client.is_empty() { String::new() } else { stored.client.to_string() };
            if matches(filter, &stored.domain, &client, self.name(stored.device), stored.outcome) {
                found.push(self.entry(stored));
            }
        }
        (start > 0).then(|| self.dropped + start as u64)
    }

    fn entry(&self, stored: &Stored) -> QueryEntry {
        let detail = stored.detail.as_deref();
        QueryEntry {
            id: stored.id,
            time: stored.id / 1000,
            client: stored.client.to_string(),
            device: self.name(stored.device).map(str::to_owned),
            domain: stored.domain.to_string(),
            kind: match stored.kind {
                Kind::Dns(qtype) => wire::type_name(qtype),
                #[cfg(feature = "proxy")]
                Kind::Proxy(ProxyKind::Tls) => "TLS".into(),
                #[cfg(feature = "proxy")]
                Kind::Proxy(ProxyKind::Http) => "HTTP".into(),
            },
            outcome: stored.outcome,
            code: match stored.kind {
                Kind::Dns(_) => wire::code_name(stored.code).into(),
                #[cfg(feature = "proxy")]
                Kind::Proxy(_) => String::new(),
            },
            duration_us: stored.duration_us,
            upstream: self.name(stored.upstream).map(str::to_owned),
            reason: detail
                .and_then(|d| d.reason.as_ref())
                .zip(self.lists(stored))
                .map(|((_, rule), lists)| Reason { lists: lists.to_vec(), rule: rule.to_string() }),
            url: detail.and_then(|d| d.url.as_deref()).map(str::to_owned),
        }
    }
}

/// Entries that statistics read before others get the lock. A step takes about
/// 25 µs on a desktop, and holds the lock for a part of that.
const SCAN_STEP: usize = 128;

/// What statistics need from an entry.
struct Scanned {
    number: u64,
    /// Hash of the domain with a seed of this request, because clients choose
    /// the names. That two of 30,000 names share one has a chance of 1 in 40
    /// billion (n² / 2⁶⁵), so names are not compared.
    domain: u64,
    client: IpAddr,
    device: Option<Arc<str>>,
    is_blocked: bool,
    /// Only for blocked entries.
    lists: Option<Arc<[String]>>,
}

/// For every hash of a name, its count and the number of its newest entry.
type NameCounts = HashMap<u64, (u32, u64), BuildHasherDefault<AlreadyHashed>>;

/// Uses keys that are hashes as they are.
#[derive(Default)]
struct AlreadyHashed(u64);

impl Hasher for AlreadyHashed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 keys are hashes already");
    }

    fn write_u64(&mut self, hash: u64) {
        self.0 = hash;
    }
}

/// Who waits for a lock, so that a long task can let them go first. Unlocking
/// is not enough: the task would lock again before a waiting thread wakes up.
#[derive(Default)]
struct Waiting {
    arrived: AtomicU64,
    served: AtomicU64,
}

impl Waiting {
    fn lock<'a, T>(&self, mutex: &'a Mutex<T>) -> MutexGuard<'a, T> {
        if let Ok(guard) = mutex.try_lock() {
            return guard;
        }
        self.arrived.fetch_add(1, Ordering::SeqCst);
        let guard = lock(mutex);
        self.served.fetch_add(1, Ordering::SeqCst);
        guard
    }

    /// Returns when as many got the lock as had asked for it. Those who come
    /// later wait for one step at most, so they cannot hold the task up forever.
    fn let_them_go(&self) {
        let arrived = self.arrived.load(Ordering::SeqCst);
        while self.served.load(Ordering::SeqCst) < arrived {
            // Sleeping frees the only core of a small router.
            std::thread::sleep(Duration::from_micros(50));
        }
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
    /// Every DNS answer needs it. Use [`Self::recent`] to lock it.
    recent: Mutex<Recent>,
    waiting: Waiting,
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
            waiting: Waiting::default(),
            seen: Mutex::default(),
            live: broadcast::channel(256).0,
            disk,
        })
    }

    fn recent(&self) -> MutexGuard<'_, Recent> {
        self.waiting.lock(&self.recent)
    }

    /// Does not wait for the disk: files change at the next [`Self::flush`].
    pub fn configure(&self, config: &Config) {
        *lock(&self.settings) = Settings { mode: config.log.queries, anonymize: config.log.anonymize };
        self.recent().set_limit(config.limits.log_memory.as_usize());
        self.disk.set_limit(config.limits.log_disk.bytes());
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<QueryEntry>> {
        self.live.subscribe()
    }

    pub fn memory_used(&self) -> usize {
        self.recent().used()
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
    fn store(&self, build: impl FnOnce(&mut Recent, u64, Settings) -> Stored) {
        let settings = *lock(&self.settings);
        let mut recent = self.recent();
        let id = unix_micros().max(recent.last_id + 1);
        recent.last_id = id;
        let entry = build(&mut recent, id, settings);
        if self.disk.is_enabled() || self.live.receiver_count() > 0 {
            let full = Arc::new(recent.entry(&entry));
            self.disk.write(&full);
            let _ = self.live.send(full);
        }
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
            device: event.device.filter(|_| !settings.anonymize).map(|name| recent.names.share(&name)),
            domain: event.host.into(),
            kind: Kind::Proxy(event.kind),
            outcome: event.outcome,
            code: 0,
            duration_us: event.duration_us,
            upstream: None,
            detail: recent.detail(event.reason, event.url),
        });
    }

    /// Reads the log, newest first. May read files, so call it off the async threads.
    pub fn queries(&self, filter: &QueryFilter) -> QueryPage {
        self.queries_with(filter, || self.waiting.let_them_go())
    }

    /// `pause` runs before each step in memory, while the log is not locked.
    /// Entries that leave the memory before their step are read from the disk.
    fn queries_with(&self, filter: &QueryFilter, mut pause: impl FnMut()) -> QueryPage {
        let before = filter.before.unwrap_or(u64::MAX);
        let mut entries = Vec::new();
        // The disk continues where the memory ended.
        let mut oldest = before;
        let mut next = {
            let recent = lock(&self.recent);
            Some(recent.dropped + recent.entries.partition_point(|entry| entry.id < before) as u64)
        };
        while let Some(number) = next {
            pause();
            next = lock(&self.recent).search(number, filter, &mut oldest, &mut entries);
        }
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
            let mut recent = self.recent();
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
        self.stats_at(unix_seconds() / 60, minutes, || self.waiting.let_them_go())
    }

    /// `pause` runs before each step, while the log is not locked. Entries that
    /// come meanwhile are not counted, and those that leave before their step
    /// are not either.
    fn stats_at(&self, now: u64, minutes: u32, mut pause: impl FnMut()) -> Stats {
        let minutes = u64::from(minutes).clamp(1, BUCKETS as u64);
        // About 60 points are enough for a chart of any length.
        let step = minutes.div_ceil(60);
        let first = (now / step + 1).saturating_sub(minutes / step) * step;
        let buckets = self.buckets(first, now, step);
        let since = first * 60 * 1_000_000;

        let mut blocked = NameCounts::default();
        let mut domains = NameCounts::default();
        let mut lists: HashMap<Arc<[String]>, u32> = HashMap::new();
        let mut clients: HashMap<(IpAddr, Option<Arc<str>>), u32> = HashMap::new();
        let seed = RandomState::new();
        let mut found = Vec::with_capacity(SCAN_STEP);
        let mut before = Some(u64::MAX);
        while let Some(number) = before {
            pause();
            before = lock(&self.recent).scan(number, since, &seed, &mut found);
            for entry in found.drain(..) {
                *clients.entry((entry.client, entry.device)).or_default() += 1;
                let names = if entry.is_blocked { &mut blocked } else { &mut domains };
                names.entry(entry.domain).or_insert((0, entry.number)).0 += 1;
                if let Some(names) = entry.lists {
                    *lists.entry(names).or_default() += 1;
                }
            }
        }
        let mut by_list: HashMap<&str, u32> = HashMap::new();
        for (names, count) in &lists {
            for list in names.iter() {
                *by_list.entry(list).or_default() += count;
            }
        }
        Stats {
            bucket_seconds: step as u32 * 60,
            buckets,
            top_blocked: self.top_names(blocked, &mut pause),
            top_domains: self.top_names(domains, &mut pause),
            top_lists: top(by_list.into_iter().map(|(name, count)| (name.to_owned(), count))),
            top_clients: top(clients
                .into_iter()
                .map(|((ip, name), c)| (name.map_or_else(|| ip.to_string(), |n| n.to_string()), c))),
        }
    }

    /// Equal counts are ordered by name. On a quiet network most names have a
    /// count of one, so all of those have to be compared.
    fn top_names(&self, counts: NameCounts, pause: &mut impl FnMut()) -> Vec<Count> {
        let mut counts: Vec<(u32, u64)> = counts.into_values().collect();
        counts.sort_unstable_by_key(|(count, _)| Reverse(*count));
        let mut top = Vec::with_capacity(TOP);
        for equal in counts.chunk_by(|a, b| a.0 == b.0) {
            // Names that left the log meanwhile make room for the next ones.
            let names = self.first_names(equal, TOP - top.len(), pause);
            top.extend(names.into_iter().map(|name| Count { name, count: equal[0].0 }));
            if top.len() == TOP {
                break;
            }
        }
        top
    }

    /// The first names in alphabetical order, of entries given by number.
    fn first_names(
        &self,
        entries: &[(u32, u64)],
        wanted: usize,
        pause: &mut impl FnMut(),
    ) -> BTreeSet<String> {
        let mut first = BTreeSet::new();
        for step in entries.chunks(SCAN_STEP) {
            pause();
            let recent = lock(&self.recent);
            for entry in step.iter().filter_map(|(_, number)| recent.numbered(*number)) {
                if first.len() < wanted || first.last().is_some_and(|last: &String| *entry.domain < **last) {
                    first.insert(entry.domain.to_string());
                }
                if first.len() > wanted {
                    first.pop_last();
                }
            }
        }
        first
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
            let mut recent = self.recent();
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
                .map(|name| recent.names.share(name)),
            domain: event.name.as_str().into(),
            kind: Kind::Dns(event.qtype),
            outcome: event.outcome,
            code: event.code,
            duration_us: event.duration.as_micros().min(u32::MAX.into()) as u32,
            upstream: event.upstream.map(|url| recent.names.share(url)),
            detail: recent.detail(reason, None),
        });
    }

    fn refused(&self) {
        self.totals.refused.fetch_add(1, Ordering::Relaxed);
    }
}

/// Entries as JSON lines, in numbered files named after their first id. New
/// entries wait in memory until [`Self::flush`]. Only that, a clear and a search
/// wait for the disk.
struct DiskLog {
    /// Every DNS answer needs it while the disk log is on.
    pending: Mutex<Pending>,
    /// Locked while the disk works. Whoever needs other locks too takes this one
    /// first. That also keeps the entries in order.
    files: Mutex<Files>,
    /// Entries or a new limit wait for a flush.
    is_waiting: Notify,
    /// They should not wait for more.
    is_urgent: Notify,
}

#[derive(Default)]
struct Pending {
    limit: u64,
    lines: Vec<u8>,
    first_id: u64,
    /// Size of the lines that a flush is writing.
    writing: usize,
    /// Size of all files after the last flush.
    written: u64,
    /// Entries that found no room since the last flush.
    lost: u64,
}

struct Files {
    directory: PathBuf,
    /// The last one that was not 0.
    limit: u64,
    /// `(first id, size)`, oldest first.
    sizes: VecDeque<(u64, u64)>,
    current: Option<File>,
}

fn segment_path(directory: &Path, id: u64) -> PathBuf {
    directory.join(format!("queries-{id:016}.jsonl"))
}

impl DiskLog {
    fn open(directory: PathBuf, limit: u64) -> Self {
        let log = Self {
            pending: Mutex::new(Pending { limit, ..Pending::default() }),
            files: Mutex::new(Files::open(directory)),
            is_waiting: Notify::new(),
            is_urgent: Notify::new(),
        };
        log.flush();
        log
    }

    fn is_enabled(&self) -> bool {
        lock(&self.pending).limit > 0
    }

    fn set_limit(&self, limit: u64) {
        let old = std::mem::replace(&mut lock(&self.pending).limit, limit);
        if old != limit {
            self.is_waiting.notify_one();
            self.is_urgent.notify_one();
        }
    }

    fn used(&self) -> u64 {
        let pending = lock(&self.pending);
        pending.written + (pending.writing + pending.lines.len()) as u64
    }

    fn last_id(&self) -> u64 {
        lock(&self.files).last_id()
    }

    fn segments(&self) -> Vec<(u64, PathBuf)> {
        lock(&self.files).segments()
    }

    fn write(&self, entry: &QueryEntry) {
        let mut pending = lock(&self.pending);
        let before = pending.lines.len();
        pending.add(entry);
        let after = pending.lines.len();
        drop(pending);
        if before == 0 && after > 0 {
            self.is_waiting.notify_one();
        }
        if before < WRITE_BUFFER && after >= WRITE_BUFFER {
            self.is_urgent.notify_one();
        }
    }

    fn flush(&self) {
        self.flush_with(|| {});
    }

    /// `pause` runs when the lines are about to be written, as if the disk were slow.
    fn flush_with(&self, pause: impl FnOnce()) {
        let mut files = lock(&self.files);
        let (lines, first_id, limit, lost) = {
            let mut pending = lock(&self.pending);
            let lines = std::mem::take(&mut pending.lines);
            pending.writing = lines.len();
            (lines, pending.first_id, pending.limit, std::mem::take(&mut pending.lost))
        };
        pause();
        files.append(lines, first_id, limit);
        {
            let mut pending = lock(&self.pending);
            pending.writing = 0;
            pending.written = files.used();
        }
        if lost > 0 {
            eprintln!("tipitid: the disk is too slow for the query log: {lost} entries were not written");
        }
    }

    /// Waits for a flush under way, so that its entries leave too. `clear_memory`
    /// returns the lock of the log in memory, so that no entry can come between.
    fn clear_with<T>(&self, clear_memory: impl FnOnce() -> T) -> io::Result<()> {
        let mut files = lock(&self.files);
        let memory = clear_memory();
        lock(&self.pending).lines = Vec::new();
        drop(memory);
        let result = files.clear();
        lock(&self.pending).written = files.used();
        result
    }
}

impl Pending {
    fn add(&mut self, entry: &QueryEntry) {
        if self.limit == 0 {
            return;
        }
        let before = self.lines.len();
        if serde_json::to_writer(&mut self.lines, entry).is_err() {
            self.lines.truncate(before);
            return;
        }
        self.lines.push(b'\n');
        if before == 0 {
            self.first_id = entry.id;
        } else if self.lines.len() as u64 > MAX_PENDING.min(self.limit / 4) {
            // A slow disk loses log entries, never DNS service. All lines go to
            // one file, which must stay a small part of the log.
            self.lines.truncate(before);
            self.lost += 1;
        }
    }
}

impl Files {
    fn open(directory: PathBuf) -> Self {
        let mut sizes: Vec<(u64, u64)> = fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let id = name.strip_prefix("queries-")?.strip_suffix(".jsonl")?.parse().ok()?;
                Some((id, entry.metadata().ok()?.len()))
            })
            .collect();
        sizes.sort_unstable();
        Self { directory, limit: 0, sizes: sizes.into(), current: None }
    }

    fn used(&self) -> u64 {
        self.sizes.iter().map(|(_, size)| size).sum()
    }

    /// Ids must keep growing across restarts, even if the clock went back.
    fn last_id(&self) -> u64 {
        let Some(&(first, _)) = self.sizes.back() else { return 0 };
        let mut last = None;
        let _ = File::open(segment_path(&self.directory, first)).and_then(|mut file| {
            let end = file.seek(SeekFrom::End(0))?;
            // A power loss can damage the last lines, so the search goes on
            // until one has an id.
            lines_backwards(&mut file, end, |line| {
                last = line_id(line);
                last.is_none()
            })
        });
        last.unwrap_or(first)
    }

    /// Writes whole lines and applies the limit. A limit of 0 means that the log
    /// was turned off after these lines came.
    fn append(&mut self, lines: Vec<u8>, first_id: u64, limit: u64) {
        if limit > 0 {
            self.limit = limit;
        }
        if !lines.is_empty() {
            self.write(lines, first_id);
        }
        self.enforce_limit();
        if limit == 0 {
            self.current = None;
        }
    }

    fn write(&mut self, mut lines: Vec<u8>, first_id: u64) {
        let segment_limit = self.limit / SEGMENTS;
        if self.sizes.back().is_none_or(|(_, size)| *size >= segment_limit) {
            self.current = None;
            self.sizes.push_back((first_id, 0));
        }
        if self.current.is_none()
            && let Some(&(id, _)) = self.sizes.back()
        {
            let _ = tipiti_platform::files::create_private_directory(&self.directory);
            let path = segment_path(&self.directory, id);
            self.current = OpenOptions::new().create(true).read(true).append(true).open(path).ok();
            // Otherwise the first new entry would be lost together with that line.
            if self.current.as_mut().is_some_and(ends_inside_line) {
                lines.insert(0, b'\n');
            }
        }
        // A full disk loses log entries, never DNS service.
        if let Some(file) = &mut self.current
            && file.write_all(&lines).is_ok()
            && let Some((_, size)) = self.sizes.back_mut()
        {
            *size += lines.len() as u64;
        }
    }

    fn enforce_limit(&mut self) {
        // With the disk log off, existing files stay until the user clears the log.
        while self.limit > 0 && self.used() > self.limit {
            let Some((id, _)) = self.sizes.pop_front() else { return };
            if self.sizes.is_empty() {
                self.current = None;
            }
            let _ = fs::remove_file(segment_path(&self.directory, id));
        }
    }

    fn clear(&mut self) -> io::Result<()> {
        self.current = None;
        while let Some(&(id, _)) = self.sizes.front() {
            match fs::remove_file(segment_path(&self.directory, id)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => self.sizes.pop_front(),
            };
        }
        Ok(())
    }

    fn segments(&self) -> Vec<(u64, PathBuf)> {
        self.sizes.iter().map(|(id, _)| (*id, segment_path(&self.directory, *id))).collect()
    }
}

/// Whether a crash cut off the last line.
fn ends_inside_line(file: &mut File) -> bool {
    let mut last = [0];
    let is_read = file.seek(SeekFrom::End(-1)).and_then(|_| file.read_exact(&mut last)).is_ok();
    is_read && last != *b"\n"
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
        let Ok(mut file) = File::open(path) else { continue };
        // What was read before an error still counts.
        let _ = end_of_older(&mut file, before).and_then(|end| {
            lines_backwards(&mut file, end, |line| {
                if line_id(line).is_some_and(|id| id >= before) || !may_match(filter, line) {
                    return true;
                }
                let Ok(entry) = serde_json::from_slice::<QueryEntry>(line) else { return true };
                if entry.id < before
                    && matches(filter, &entry.domain, &entry.client, entry.device.as_deref(), entry.outcome)
                {
                    entries.push(entry);
                }
                entries.len() < filter.limit
            })
        });
        if entries.len() >= filter.limit {
            return;
        }
    }
}

/// A position in a segment that every entry older than `before` ends at or
/// before. Ids only grow, so each step can skip half of what is left.
fn end_of_older(file: &mut (impl Read + Seek), before: u64) -> io::Result<u64> {
    let (mut low, mut high) = (0, file.seek(SeekFrom::End(0))?);
    let mut probe = Vec::with_capacity(PROBE as usize);
    while high - low > BLOCK {
        let middle = low + (high - low) / 2;
        file.seek(SeekFrom::Start(middle))?;
        probe.clear();
        file.by_ref().take(PROBE).read_to_end(&mut probe)?;
        let mut start = middle;
        // The probe begins inside a line. Only a whole entry can be trusted:
        // the digits at the start of a damaged line may be wrong.
        let entry = probe.split_inclusive(|b| *b == b'\n').find_map(|line| {
            let at = start;
            start += line.len() as u64;
            serde_json::from_slice::<QueryEntry>(line).ok().map(|entry| (at, entry.id))
        });
        match entry {
            Some((_, id)) if id < before => low = middle,
            Some((at, _)) => high = at,
            // Very long or damaged lines: what is left gets read line by line.
            None => break,
        }
    }
    Ok(high)
}

/// Calls `visit` with the lines before `end`, last one first, until it returns
/// `false`. A line may be longer than a block.
fn lines_backwards(
    file: &mut (impl Read + Seek),
    end: u64,
    mut visit: impl FnMut(&[u8]) -> bool,
) -> io::Result<()> {
    let mut start = end;
    // The end of a line whose beginning was not read yet.
    let mut tail: Vec<u8> = Vec::new();
    while start > 0 {
        // Reading as much again as is waiting keeps the copying in proportion
        // to the length of the line.
        let size = start.min(BLOCK.max(tail.len() as u64));
        start -= size;
        file.seek(SeekFrom::Start(start))?;
        let mut block = vec![0; size as usize];
        file.read_exact(&mut block)?;
        let mut unsearched = block.len();
        block.append(&mut tail);
        while let Some(newline) = block[..unsearched].iter().rposition(|b| *b == b'\n') {
            if !visit(&block[newline + 1..]) {
                return Ok(());
            }
            block.truncate(newline);
            unsearched = newline;
        }
        tail = block;
    }
    if !tail.is_empty() {
        visit(&tail);
    }
    Ok(())
}

/// The id at the start of a line, without parsing the rest. The comma shows
/// that no digit is missing, because a power loss can cut a line anywhere.
fn line_id(line: &[u8]) -> Option<u64> {
    let rest = line.strip_prefix(b"{\"id\":")?;
    let digits = &rest[..rest.iter().position(|b| *b == b',')?];
    str::from_utf8(digits).ok()?.parse().ok()
}

/// Rules out most lines without parsing them. JSON has the wanted text as it
/// is, or a backslash where a character was escaped.
fn may_match(filter: &QueryFilter, line: &[u8]) -> bool {
    let Ok(text) = str::from_utf8(line) else { return false };
    let has = |wanted: &str| wanted.is_empty() || text.contains(wanted) || line.contains(&b'\\');
    has(&filter.search) && has(&filter.client)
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
                detail: None,
            });
            // As `write_disk_log` would do.
            if lock(&self.journal.disk.pending).lines.len() >= WRITE_BUFFER {
                self.journal.flush();
            }
        }

        /// The domains in the files, oldest first.
        fn on_disk(&self) -> Vec<String> {
            let mut lines = Vec::new();
            for (_, path) in self.journal.disk.segments() {
                lines.extend(fs::read(path).unwrap());
            }
            let entries = serde_json::Deserializer::from_slice(&lines).into_iter::<QueryEntry>();
            entries.map(|entry| entry.unwrap().domain).collect()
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
    fn nothing_waits_for_a_write_and_the_order_stays() {
        let test = TestJournal::new("during-write", |c| c.limits.log_disk = ByteSize::mib(1));
        test.add("1.example", Outcome::Cached);
        let mut used = test.journal.disk_used();
        assert!(used > 0, "bytes of an entry that waits");
        test.journal.disk.flush_with(|| {
            // These would hang if they needed the lock of the files.
            assert_eq!(test.journal.disk_used(), used, "bytes while they are written");
            test.add("2.example", Outcome::Cached);
            test.add("3.example", Outcome::Cached);
            used = test.journal.disk_used();
            test.journal.configure(&test.config);
        });
        assert_eq!(test.on_disk(), ["1.example"]);
        assert_eq!(test.journal.disk_used(), used, "bytes on disk and of the entries that wait");
        test.journal.flush();
        assert_eq!(test.on_disk(), ["1.example", "2.example", "3.example"]);
        assert_eq!(test.journal.disk_used(), used, "bytes on disk");
    }

    /// Runs `other` in a second thread while a flush is stuck, and lets the flush
    /// end only after `other` had time to overtake it.
    fn during_a_slow_write(test: &TestJournal, other: impl FnOnce() + Send) {
        std::thread::scope(|scope| {
            test.journal.disk.flush_with(|| {
                let (sender, started) = std::sync::mpsc::channel();
                scope.spawn(move || {
                    sender.send(()).unwrap();
                    other();
                });
                started.recv().unwrap();
                std::thread::sleep(Duration::from_millis(50));
            });
        });
    }

    #[test]
    fn a_flush_at_shutdown_waits_for_the_one_under_way() {
        let test = TestJournal::new("shutdown", |c| c.limits.log_disk = ByteSize::mib(1));
        test.add("1.example", Outcome::Cached);
        during_a_slow_write(&test, || {
            test.add("2.example", Outcome::Cached);
            test.journal.flush();
            assert_eq!(test.on_disk(), ["1.example", "2.example"], "on disk when the last flush returns");
        });
    }

    #[test]
    fn clearing_the_log_also_deletes_what_is_being_written() {
        let test = TestJournal::new("clear-write", |c| c.limits.log_disk = ByteSize::mib(1));
        test.add("1.example", Outcome::Cached);
        during_a_slow_write(&test, || {
            test.add("2.example", Outcome::Cached);
            test.journal.clear().unwrap();
        });
        assert_eq!(test.all(QueryFilter::default()), [""; 0], "entries after clearing");
        assert_eq!(fs::read_dir(&test.directory).unwrap().count(), 0, "files after clearing");
        assert_eq!(test.journal.disk_used(), 0, "bytes used after clearing");
        test.add("3.example", Outcome::Cached);
        test.journal.flush();
        assert_eq!(test.on_disk(), ["3.example"]);
    }

    #[test]
    fn entries_that_wait_for_a_slow_disk_have_a_limit() {
        let limit = 1 << 20;
        for (log_disk, most) in [(limit, limit as usize / 4), (64 * limit, MAX_PENDING as usize)] {
            let test = TestJournal::new(&format!("pending-{log_disk}"), |c| {
                c.limits.log_disk = ByteSize(log_disk);
            });
            let long = "x".repeat(10_000);
            let fitting = most / (line(&entry(unix_micros(), &format!("100.{long}"))).len());
            test.journal.disk.write(&entry(1, "first.example"));
            test.journal.disk.flush_with(|| {
                for n in 0..fitting + 20 {
                    test.journal.disk.write(&entry(unix_micros(), &format!("{:03}.{long}", n)));
                    let waiting = lock(&test.journal.disk.pending).lines.len();
                    assert!(waiting <= most, "{waiting} bytes wait | expected: at most {most}");
                }
                assert_eq!(lock(&test.journal.disk.pending).lost, 20, "entries without room");
            });
            test.journal.flush();
            assert_eq!(lock(&test.journal.disk.pending).lost, 0, "lost entries after they were reported");
            test.journal.disk.write(&entry(unix_micros(), "last.example"));
            test.journal.flush();
            let found = test.on_disk();
            assert_eq!(found.len(), fitting + 2, "entries on disk, all but the lost ones");
            assert_eq!((&*found[0], &*found[fitting + 1]), ("first.example", "last.example"));
            // Larger than the limit, but alone.
            test.journal.disk.write(&entry(unix_micros(), &"x".repeat(most)));
            test.journal.flush();
            assert_eq!(test.on_disk().last().map(String::len), Some(most), "bytes of the longest name");
            assert!(test.journal.disk_used() <= log_disk);
        }
    }

    #[test]
    fn a_new_disk_limit_applies_at_the_next_flush() {
        let mut test = TestJournal::new("new-limit", |c| c.limits.log_disk = ByteSize::mib(4));
        let set = |test: &mut TestJournal, limit| {
            test.config.limits.log_disk = limit;
            test.journal.configure(&test.config);
            test.journal.flush();
        };
        for n in 0..20_000 {
            test.add(&format!("host{n}.example"), Outcome::Cached);
        }
        set(&mut test, ByteSize::mib(1));
        let used = test.journal.disk_used();
        assert!((1 << 19..=1 << 20).contains(&used), "{used} bytes used | expected: up to 1 MiB");
        test.add("last.example", Outcome::Cached);
        set(&mut test, ByteSize(0));
        let kept = test.on_disk();
        assert_eq!(kept.last().unwrap(), "last.example", "the newest entry from before the log was off");
        test.add("off.example", Outcome::Cached);
        test.journal.flush();
        assert_eq!(test.on_disk(), kept, "files with the log off");
        assert!(lock(&test.journal.disk.files).current.is_none(), "an open file with the log off");
    }

    #[tokio::test(start_paused = true)]
    async fn the_writer_rests_until_there_is_something_to_write() {
        let delay = Duration::from_secs(5);
        let mut test = TestJournal::new("writer", |c| c.limits.log_disk = ByteSize::mib(1));
        let writer = tokio::spawn(test.journal.clone().write_disk_log(delay));
        // Returns the time until the disk has everything.
        async fn time_to_write(test: &TestJournal) -> Duration {
            let start = tokio::time::Instant::now();
            loop {
                let pending = lock(&test.journal.disk.pending).lines.len();
                if pending == 0 && lock(&test.journal.disk.files).limit == test.config.limits.log_disk.0 {
                    return start.elapsed();
                }
                assert!(
                    start.elapsed() < Duration::from_secs(60),
                    "{pending} bytes still wait after a minute"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        for _ in 0..2 {
            tokio::time::sleep(3 * delay).await;
            assert!(!test.directory.exists(), "the writer must not touch the disk without entries");
        }
        for name in ["1.example", "2.example"] {
            test.add(name, Outcome::Cached);
            let time = time_to_write(&test).await;
            assert!(
                (delay..delay * 2).contains(&time),
                "{name} on disk after {time:?} | expected: {delay:?}"
            );
        }
        assert_eq!(test.on_disk(), ["1.example", "2.example"]);

        while lock(&test.journal.disk.pending).lines.len() < WRITE_BUFFER {
            test.journal.disk.write(&entry(unix_micros(), &"x".repeat(1_000)));
        }
        let time = time_to_write(&test).await;
        assert!(time < delay / 2, "a full buffer on disk after {time:?} | expected: at once");

        test.config.limits.log_disk = ByteSize::mib(2);
        test.journal.configure(&test.config);
        let time = time_to_write(&test).await;
        assert!(time < delay / 2, "a new limit applied after {time:?} | expected: at once");
        writer.abort();
    }

    /// Numbers that look random but are the same in every run.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, limit: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % limit
        }

        fn pick<T: Clone>(&mut self, choices: &[T]) -> T {
            choices[self.below(choices.len() as u64) as usize].clone()
        }
    }

    fn entry(id: u64, domain: &str) -> QueryEntry {
        QueryEntry {
            id,
            time: id / 1000,
            client: "10.0.0.1".into(),
            device: None,
            domain: domain.into(),
            kind: "A".into(),
            outcome: Outcome::Cached,
            code: "NOERROR".into(),
            duration_us: 1,
            upstream: None,
            reason: None,
            url: None,
        }
    }

    fn line(entry: &QueryEntry) -> Vec<u8> {
        let mut line = serde_json::to_vec(entry).unwrap();
        line.push(b'\n');
        line
    }

    fn all_lines_backwards(content: &[u8]) -> Vec<Vec<u8>> {
        let mut lines = Vec::new();
        let visit = |line: &[u8]| {
            lines.push(line.to_vec());
            true
        };
        lines_backwards(&mut io::Cursor::new(content), content.len() as u64, visit).unwrap();
        lines
    }

    /// A segment as a crash, a full disk or an odd name can leave it.
    fn damaged_segment(dice: &mut Dice, id: &mut u64, lines: u64) -> Vec<u8> {
        let mut content = Vec::new();
        for _ in 0..lines {
            *id += 1 + dice.below(3);
            let domain = dice.pick(&[
                "ads.example",
                "site.example",
                r"od\d.example",
                "\"q\".example",
                "bücher.example",
            ]);
            let mut entry = entry(*id, &format!("{}.{domain}", dice.below(50)));
            entry.client = format!("10.0.0.{}", dice.below(4));
            entry.device = dice.pick(&[None, Some("Ana's phone".into()), Some(r"TV \ den".into())]);
            entry.outcome = dice.pick(&[Outcome::Cached, Outcome::Blocked, Outcome::Forwarded]);
            if dice.below(400) == 0 {
                entry.url = Some("u".repeat(dice.pick(&[5_000, 70_000, 200_000])));
            }
            let mut line = line(&entry);
            match dice.below(60) {
                // The rest of the line is missing, and the next one follows directly.
                0 => line.truncate(dice.below(line.len() as u64) as usize),
                1 => line.splice(0..0, [0; 40]).for_each(drop),
                2 => line = b"{\"id\":99999999999,\"time\":garbage}\n".to_vec(),
                3 => line = b"{\"id\":1,garbage\n".to_vec(),
                4 => line = b"\n".to_vec(),
                5 => line[20] = 0xff,
                _ => {}
            }
            content.extend(line);
        }
        content
    }

    /// What the log answers when every segment is read from its beginning.
    fn read_forward(
        segments: &[(u64, Vec<QueryEntry>)],
        filter: &QueryFilter,
        before: u64,
    ) -> Vec<QueryEntry> {
        let mut found = Vec::new();
        for (_, entries) in segments.iter().rev().filter(|(first, _)| *first < before) {
            let older = entries.iter().take_while(|e| e.id < before);
            let mut matching: Vec<_> = older
                .filter(|e| matches(filter, &e.domain, &e.client, e.device.as_deref(), e.outcome))
                .cloned()
                .collect();
            matching.reverse();
            found.extend(matching);
        }
        found.truncate(filter.limit);
        found
    }

    #[test]
    fn segments_read_backwards_answer_like_segments_read_forward() {
        let directory = std::env::temp_dir().join(format!("tipiti-journal-backwards-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let mut dice = Dice(0x7197_1717);
        for round in 0..6 {
            let mut id = 1_000;
            let (mut paths, mut parsed) = (Vec::new(), Vec::new());
            for lines in [3, 900, 0, 40, 900, 400] {
                let first = id + 1;
                let mut content = damaged_segment(&mut dice, &mut id, lines);
                if dice.below(2) == 0 {
                    content.pop();
                }
                let path = segment_path(&directory, first);
                fs::write(&path, &content).unwrap();
                paths.push((first, path));
                let entries = content.split(|b| *b == b'\n').filter_map(|l| serde_json::from_slice(l).ok());
                parsed.push((first, entries.collect::<Vec<QueryEntry>>()));
                id += 1;
            }
            for _ in 0..100 {
                let filter = QueryFilter {
                    limit: dice.pick(&[1, 7, 100, 500, 100_000]),
                    before: None,
                    search: dice
                        .pick(&["", "", "7.ads", "site", r"d\d", "\"q", "ü", "absent", "domain", "\n"])
                        .into(),
                    client: dice.pick(&["", "", "10.0.0.3", "Ana's phone", r"TV \ den", "nobody"]).into(),
                    outcome: dice.pick(&[None, None, Some(Outcome::Blocked)]),
                };
                let inside = 1_000 + dice.below(id);
                let before = dice.pick(&[u64::MAX, 0, inside, inside, inside]);
                let mut found = Vec::new();
                read_segments(&paths, &filter, before, &mut found);
                let ids = |entries: &[QueryEntry]| entries.iter().map(|e| e.id).collect::<Vec<_>>();
                let expected = read_forward(&parsed, &filter, before);
                assert_eq!(ids(&found), ids(&expected), "round {round}, before {before}, {filter:?}");
                assert!(
                    found == expected,
                    "round {round}, before {before}, {filter:?}: same ids, other fields"
                );
            }
            for (_, path) in paths {
                fs::remove_file(path).unwrap();
            }
        }
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn lines_come_backwards_whatever_their_length() {
        let block = BLOCK as usize;
        for lengths in [
            vec![],
            vec![0],
            vec![5, 0, 0, 7],
            vec![block - 1, block, block + 1],
            vec![3, 5 * block + 17, 2, 9 * block],
        ] {
            let lines: Vec<Vec<u8>> =
                lengths.iter().enumerate().map(|(n, length)| vec![b'a' + n as u8; *length]).collect();
            let content = lines.join(&b'\n');
            let visited = all_lines_backwards(&content);
            // An empty line at the very start is indistinguishable from the start.
            let expected: Vec<_> = lines
                .iter()
                .enumerate()
                .rev()
                .filter(|(n, l)| *n > 0 || !l.is_empty())
                .map(|(_, l)| l)
                .collect();
            assert!(
                visited.iter().eq(expected.iter().copied()),
                "lines of {lengths:?} bytes | received: {:?}",
                visited.iter().map(Vec::len).collect::<Vec<_>>()
            );
        }
        let mut visits = 0;
        let stop = |_: &[u8]| {
            visits += 1;
            visits < 2
        };
        lines_backwards(&mut io::Cursor::new(b"a\nb\nc\nd"), 7, stop).unwrap();
        assert_eq!(visits, 2, "lines visited after `visit` returned false");
    }

    /// Counts what is read, because reading too much is slow but not wrong.
    struct CountedFile {
        content: io::Cursor<Vec<u8>>,
        bytes_read: u64,
    }

    impl Read for CountedFile {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = self.content.read(buffer)?;
            self.bytes_read += count as u64;
            Ok(count)
        }
    }

    impl Seek for CountedFile {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.content.seek(position)
        }
    }

    #[test]
    fn halving_finds_an_entry_after_reading_little() {
        let content: Vec<u8> = (0..40_000).flat_map(|n| line(&entry(10 + 2 * n, "host.example"))).collect();
        let length = content.len() as u64;
        let mut file = CountedFile { content: io::Cursor::new(content), bytes_read: 0 };
        for before in [0, 10, 11, 4_000, 40_011, 80_007, 80_008, 80_009, u64::MAX] {
            file.bytes_read = 0;
            let end = end_of_older(&mut file, before).unwrap();
            let mut newest = None;
            lines_backwards(&mut file, end, |line| {
                newest = line_id(line).filter(|id| *id < before);
                newest.is_none()
            })
            .unwrap();
            let expected = if before <= 10 { None } else { Some((before - 1).min(80_008) & !1) };
            assert_eq!(newest, expected, "newest id before {before}");
            assert!(
                file.bytes_read < 5 * BLOCK,
                "before {before}: read {} of {length} bytes | expected: less than {}",
                file.bytes_read,
                5 * BLOCK
            );
        }
    }

    #[test]
    fn halving_never_skips_an_older_entry() {
        let mut content = Vec::new();
        // Every entry is asked for once, so some of them lie across the
        // position where a step looks.
        let ends: Vec<u64> = (0..2_000)
            .map(|id| {
                content.extend(line(&entry(id, "host.example")));
                content.len() as u64
            })
            .collect();
        let mut file = io::Cursor::new(content);
        for (id, end) in ends.iter().enumerate() {
            let found = end_of_older(&mut file, id as u64 + 1).unwrap();
            let expected = *end..=end + BLOCK + PROBE;
            assert!(expected.contains(&found), "after entry {id}: {found} | expected: {expected:?}");
        }
    }

    #[test]
    fn an_id_counts_only_with_the_comma_after_it() {
        for (line, expected) in [
            (r#"{"id":1234,"time":1}"#, Some(1234)),
            (r#"{"id":1234,"#, Some(1234)),
            (r#"{"id":1234"#, None),
            (r#"{"id":12"#, None),
            (r#"{"id":12{"id":1235,"time":1}"#, None),
            (r#"{"id":,"#, None),
            (r#"{"id":99999999999999999999999,"#, None),
            (r#"{"time":1,"id":1234,"#, None),
            ("", None),
        ] {
            assert_eq!(line_id(line.as_bytes()), expected, "{line}");
        }
    }

    #[test]
    fn the_id_is_the_first_field_written() {
        let line = line(&entry(1234, "host.example"));
        let text = String::from_utf8_lossy(&line);
        assert!(text.starts_with(r#"{"id":1234,"#), "{text} | expected to start with: {{\"id\":1234,");
    }

    #[test]
    fn lines_are_ruled_out_only_when_they_cannot_match() {
        let written = |domain: &str| line(&entry(1, domain));
        for (search, client, line, expected) in [
            ("host", "", written("host.example"), true),
            ("other", "", written("host.example"), false),
            ("host", "10.0.0.1", written("host.example"), true),
            ("host", "10.0.0.2", written("host.example"), false),
            (r"a\b", "", written(r"a\b.example"), true),
            ("a\"b", "", written("a\"b.example"), true),
            ("a\"b", "", written("host.example"), false),
            ("é", "", written("é.example"), true),
            // Another program may escape more than it has to.
            ("host", "", br#"{"id":1,"domain":"\u0068ost.example"}"#.to_vec(), true),
            ("", "", b"\xff".to_vec(), false),
        ] {
            let filter = QueryFilter { search: search.into(), client: client.into(), ..Default::default() };
            let text = String::from_utf8_lossy(&line);
            assert_eq!(may_match(&filter, &line), expected, "search {search:?}, client {client:?}: {text}");
        }
    }

    #[test]
    fn the_first_entry_after_a_crash_is_not_lost() {
        let test = TestJournal::new("cut-line", |c| c.limits.log_disk = ByteSize::mib(1));
        fs::create_dir_all(&test.directory).unwrap();
        let path = segment_path(&test.directory, 5);
        let whole = line(&entry(5, "old.example"));
        for (end, separator) in [("", ""), ("{\"id\":6,\"ti", "\n")] {
            let before = [&whole[..], end.as_bytes()].concat();
            fs::write(&path, &before).unwrap();
            let log = DiskLog::open(test.directory.clone(), 1 << 20);
            for (id, name) in [(7, "first.example"), (8, "second.example")] {
                log.write(&entry(id, name));
                log.flush();
            }
            let new = [line(&entry(7, "first.example")), line(&entry(8, "second.example"))].concat();
            let expected = [&before[..], separator.as_bytes(), &new[..]].concat();
            let received = fs::read(&path).unwrap();
            let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            assert_eq!(text(&received), text(&expected), "the segment after {end:?}");
            assert_eq!(log.used(), received.len() as u64, "bytes counted after {end:?}");
        }
    }

    #[test]
    fn new_ids_start_after_the_last_whole_one() {
        let test = TestJournal::new("last-id", |c| c.limits.log_disk = ByteSize::mib(1));
        fs::create_dir_all(&test.directory).unwrap();
        let path = segment_path(&test.directory, 5);
        // Ids far in the future, as if the clock had gone back since.
        let last = 1 << 60;
        let whole = [line(&entry(last - 1, "a.example")), line(&entry(last, "b.example"))].concat();
        for (damage, expected) in [
            (Vec::new(), last),
            (b"{\"id\":11529".to_vec(), last),
            (vec![0; 3 * BLOCK as usize], last),
            (format!("{{\"id\":{},\"ti", last + 1).into_bytes(), last + 1),
        ] {
            fs::write(&path, [whole.clone(), damage.clone()].concat()).unwrap();
            let shown = String::from_utf8_lossy(&damage[..damage.len().min(30)]).into_owned();
            let reopened = DiskLog::open(test.directory.clone(), 1 << 20);
            assert_eq!(reopened.last_id(), expected, "after {} bytes of damage: {shown:?}", damage.len());
        }
        for content in ["", "no entry here"] {
            fs::write(&path, content).unwrap();
            let reopened = DiskLog::open(test.directory.clone(), 1 << 20);
            assert_eq!(reopened.last_id(), 5, "a segment with {content:?} has only the id in its name");
        }
    }

    /// An entry as the resolver or the proxy would report it.
    #[derive(Clone, Default)]
    struct Sample {
        device: Option<String>,
        upstream: Option<String>,
        domain: String,
        reason: Option<Reason>,
        url: Option<String>,
    }

    impl TestJournal {
        fn add_sample(&self, sample: Sample) {
            self.journal.store(|recent, id, _| Stored {
                id,
                client: IpAddr::from([10, 0, 0, 1]),
                device: sample.device.map(|name| recent.names.share(&name)),
                domain: sample.domain.into(),
                kind: Kind::Dns(1),
                outcome: Outcome::Cached,
                code: 0,
                duration_us: 1,
                upstream: sample.upstream.map(|url| recent.names.share(&url)),
                detail: recent.detail(sample.reason, sample.url),
            });
        }

        /// Compares what the log counts with what its entries really hold.
        #[track_caller]
        fn check_memory(&self, when: &str) {
            let recent = lock(&self.journal.recent);
            let (used, limit) = (recent.used(), recent.limit);
            assert!(used <= limit, "{when}: {used} bytes used | expected: at most {limit}");
            let own: usize = recent.entries.iter().map(Stored::cost).sum();
            assert_eq!(recent.own, own, "{when}: bytes of {} entries", recent.entries.len());
            let spare = recent.entries.capacity() - recent.entries.len();
            assert!(
                spare <= recent.step(),
                "{when}: {spare} unused places | expected: at most {}",
                recent.step()
            );

            let mut names = HashMap::<&str, u32>::new();
            let mut lists = HashMap::<&[String], u32>::new();
            for entry in &recent.entries {
                for name in [entry.device, entry.upstream].into_iter().flatten() {
                    *names.entry(recent.names.get(name).unwrap()).or_default() += 1;
                }
                if entry.detail.as_ref().is_some_and(|d| d.reason.is_some()) {
                    *lists.entry(recent.lists(entry).unwrap()).or_default() += 1;
                }
            }
            check_shared(&recent.names, &names, when);
            check_shared(&recent.lists, &lists, when);
        }
    }

    /// `expected` has the uses of every value.
    #[track_caller]
    fn check_shared<T: ?Sized + Eq + Hash + std::fmt::Debug>(
        shared: &Shared<T>,
        expected: &HashMap<&T, u32>,
        when: &str,
    ) where
        for<'a> Arc<T>: From<&'a T>,
    {
        let live = shared.slots.iter().filter_map(|s| Some((s.value.as_deref()?, s.uses)));
        assert_eq!(live.collect::<HashMap<_, _>>(), *expected, "{when}: uses of shared values");
        assert_eq!(shared.ids.len(), expected.len(), "{when}: values that can be found");
        assert_eq!(shared.slots.len(), shared.free.len() + expected.len(), "{when}: slots, free or in use");
        let values: usize = expected.keys().map(|value| shared.cost(value)).sum();
        assert_eq!(shared.values, values, "{when}: bytes of shared values");
        assert!(
            shared.used() >= values,
            "{when}: {} bytes counted | expected: at least {values}",
            shared.used()
        );
    }

    #[test]
    fn memory_used_stays_exact_and_below_the_limit() {
        let mut test = TestJournal::new("exact", |c| c.limits.log_memory = ByteSize::kib(64));
        let mut dice = Dice(0x5eed);
        // Short entries, then long ones, then many different names.
        for phase in 0..12 {
            for n in 0..700 {
                let mut sample =
                    Sample { domain: format!("host{}.example", dice.below(5_000)), ..Default::default() };
                let distinct = if phase % 3 == 2 { 5_000 } else { 5 };
                if dice.below(3) > 0 {
                    sample.device = Some(format!("device {}", dice.below(distinct)));
                    sample.upstream = Some(format!("https://{}.example/dns-query", dice.below(distinct)));
                }
                if dice.below(4) == 0 {
                    let lists = (0..dice.below(4)).map(|_| format!("list-{}", dice.below(distinct)));
                    sample.reason = Some(Reason { lists: lists.collect(), rule: "||example^".into() });
                }
                if phase % 3 == 1 {
                    sample.url = Some("u".repeat(dice.below(4_000) as usize));
                }
                test.add_sample(sample);
                test.check_memory(&format!("phase {phase}, entry {n}"));
            }
            match phase % 4 {
                1 => test.journal.clear().unwrap(),
                2 | 3 => {
                    test.config.limits.log_memory = ByteSize::kib(if phase % 4 == 2 { 200 } else { 64 });
                    test.journal.configure(&test.config);
                }
                _ => {}
            }
            test.check_memory(&format!("after phase {phase}"));
        }
        test.journal.clear().unwrap();
        assert_eq!(test.journal.memory_used(), 0, "bytes used by an empty log");
    }

    #[test]
    fn an_entry_larger_than_the_limit_leaves_nothing_behind() {
        let test = TestJournal::new("large", |c| c.limits.log_memory = ByteSize::kib(64));
        let large = "x".repeat(70_000);
        let reason = Reason { lists: vec![large.clone()], rule: "||example^".into() };
        for sample in [
            Sample { url: Some(large.clone()), ..Default::default() },
            Sample { device: Some(large), ..Default::default() },
            Sample { reason: Some(reason), ..Default::default() },
        ] {
            test.add("before.example", Outcome::Cached);
            test.add_sample(sample);
            assert_eq!(test.journal.memory_used(), 0, "bytes used after an entry that does not fit");
            test.add("after.example", Outcome::Cached);
            test.check_memory("after an entry that does not fit");
            assert_eq!(test.all(QueryFilter::default()), ["after.example"]);
        }
    }

    #[test]
    fn many_devices_and_upstreams_share_their_names() {
        let test = TestJournal::new("pairs", |_| {});
        for n in 0..12_000 {
            test.add_sample(Sample {
                device: Some(format!("device {}", n % 1_000)),
                upstream: Some(format!("https://{}.example/dns-query", n % 7)),
                domain: "host.example".into(),
                ..Default::default()
            });
        }
        test.check_memory("with 7,000 pairs");
        let recent = lock(&test.journal.recent);
        assert_eq!(recent.entries.len(), 12_000, "entries kept");
        assert_eq!(recent.names.ids.len(), 1_007, "names stored | expected: 1,000 devices and 7 upstreams");
    }

    #[test]
    fn shared_values_leave_with_their_last_use() {
        fn text(shared: &Shared<str>, id: SharedId) -> Option<&str> {
            shared.get(id).map(|value| &**value)
        }
        let mut shared = Shared::<str>::new(str::len);
        let first = shared.share("first");
        assert!(shared.share("first") == first, "the same value has to get the same id");
        let second = shared.share("second");
        assert!(second != first, "another value has to get another id");
        assert_eq!((text(&shared, first), text(&shared, second)), (Some("first"), Some("second")));
        shared.release(first);
        assert_eq!(text(&shared, first), Some("first"), "one use is left");
        shared.release(first);
        assert_eq!(text(&shared, first), None, "no use is left");
        let third = shared.share("third");
        assert!(third == first, "a free slot has to be used again");
        assert_eq!((text(&shared, second), text(&shared, third)), (Some("second"), Some("third")));
        shared.release(second);
        shared.release(third);
        assert_eq!(shared.used(), 0, "bytes used without any value");
    }

    #[test]
    fn shared_ids_are_one_more_than_their_index() {
        for index in [0, 1, 70_000] {
            assert_eq!(SharedId::at(index).0.get(), index as u32 + 1, "id for index {index}");
            assert_eq!(SharedId::at(index).index(), index, "index of that id");
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn entries_stay_small() {
        let size = size_of::<Stored>();
        assert!(size <= 72, "an entry has {size} bytes | expected: at most 72");
    }

    #[test]
    fn entries_come_back_as_they_were_reported() {
        let test = TestJournal::new("fields", |c| {
            c.filter.rules = vec!["||ads.example^".into()];
            c.device = vec![tipiti_protocol::config::DeviceConfig {
                id: "phone".into(),
                name: "Ana's phone".into(),
                matches: vec!["10.0.0.7".into()],
                policy: "default".into(),
                level: None,
            }];
        });
        let policy = tipiti_policy::PolicyEngine::new(&test.config);
        let filter = tipiti_dns::Filter { rules: policy.domain_rules(Arc::default()), policy, enabled: true };
        let mut live = test.journal.subscribe();
        let query = |client: &str, labels: &[&str], outcome, upstream| {
            let mut wire: Vec<u8> = Vec::new();
            for label in labels {
                wire.push(label.len() as u8);
                wire.extend(label.as_bytes());
            }
            wire.push(0);
            let (name, _) = wire::Name::read(&wire, 0).unwrap();
            let client = client.parse().unwrap();
            let who = filter.policy.identify(client, None);
            test.journal.query(&Event {
                client,
                who,
                name: &name,
                qtype: 28,
                outcome,
                code: 3,
                duration: std::time::Duration::from_micros(250),
                upstream,
                verdict: filter.decide(who, name.as_bytes()),
                matched: &name,
                filter: &filter,
            });
        };
        query("10.0.0.7", &["cdn", "ads", "example"], Outcome::Blocked, None);
        query("2001:db8::9", &["site", "example"], Outcome::Forwarded, Some("udp://192.0.2.1"));
        let common =
            QueryEntry { kind: "AAAA".into(), code: "NXDOMAIN".into(), duration_us: 250, ..entry(0, "") };
        #[cfg_attr(not(feature = "proxy"), expect(unused_mut, reason = "the proxy adds two entries"))]
        let mut expected = vec![
            QueryEntry {
                client: "10.0.0.7".into(),
                device: Some("Ana's phone".into()),
                domain: "cdn.ads.example".into(),
                outcome: Outcome::Blocked,
                reason: Some(Reason { lists: vec!["custom".into()], rule: "||ads.example^".into() }),
                ..common.clone()
            },
            QueryEntry {
                client: "2001:db8::9".into(),
                domain: "site.example".into(),
                outcome: Outcome::Forwarded,
                upstream: Some("udp://192.0.2.1".into()),
                ..common.clone()
            },
        ];
        #[cfg(feature = "proxy")]
        for (kind, name, reason, url) in [
            (ProxyKind::Tls, "TLS", None, None),
            (
                ProxyKind::Http,
                "HTTP",
                Some(Reason { lists: vec!["url".into()], rule: "/banner".into() }),
                Some("https://site.example/banner".to_owned()),
            ),
        ] {
            test.journal.proxy(ProxyEntry {
                client: "10.0.0.7".parse().unwrap(),
                device: Some("phone".into()),
                host: "site.example".into(),
                kind,
                outcome: Outcome::Passed,
                duration_us: 250,
                reason: reason.clone(),
                url: url.clone(),
            });
            expected.push(QueryEntry {
                client: "10.0.0.7".into(),
                device: Some("phone".into()),
                domain: "site.example".into(),
                kind: name.into(),
                outcome: Outcome::Passed,
                code: String::new(),
                reason,
                url,
                ..common.clone()
            });
        }
        let mut logged = test.journal.queries(&QueryFilter { limit: 10, ..Default::default() }).entries;
        logged.reverse();
        assert_eq!(logged.len(), expected.len(), "entries in the log");
        for (entry, expected) in logged.into_iter().zip(expected) {
            // Only the journal knows the time.
            let expected = QueryEntry { id: entry.id, time: entry.id / 1000, ..expected };
            assert_eq!(entry, expected);
            assert_eq!(*live.try_recv().unwrap(), expected, "the same entry for open panels");
        }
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

    /// The minute at which the logs of these tests end.
    const NOW: u64 = 29_000_003;

    /// What an entry adds to the statistics.
    #[derive(Clone)]
    struct Visit {
        /// Microseconds before the end of the minute `NOW`.
        age: u64,
        client: IpAddr,
        device: Option<&'static str>,
        domain: String,
        blocked_by: Option<Vec<String>>,
    }

    impl Visit {
        fn to(domain: impl Into<String>) -> Self {
            Self {
                age: 1,
                client: IpAddr::from([10, 0, 0, 1]),
                device: None,
                domain: domain.into(),
                blocked_by: None,
            }
        }
    }

    fn add_visit(recent: &mut Recent, visit: Visit) {
        let reason = visit.blocked_by.map(|lists| Reason { lists, rule: "||example^".into() });
        let id = ((NOW + 1) * 60_000_000 - visit.age).max(recent.last_id + 1);
        recent.last_id = id;
        let entry = Stored {
            id,
            client: visit.client,
            device: visit.device.map(|name| recent.names.share(name)),
            domain: visit.domain.into(),
            kind: Kind::Dns(1),
            outcome: if reason.is_some() { Outcome::Blocked } else { Outcome::Cached },
            code: 0,
            duration_us: 1,
            upstream: None,
            detail: recent.detail(reason, None),
        };
        recent.push(entry);
    }

    fn log_of(name: &str, visits: impl IntoIterator<Item = Visit>) -> TestJournal {
        let test = TestJournal::new(name, |_| {});
        let mut recent = test.journal.recent();
        for visit in visits {
            add_visit(&mut recent, visit);
        }
        assert_eq!(recent.dropped, 0, "entries that did not fit into the log of this test");
        drop(recent);
        test
    }

    /// Blocked names, other names, lists and clients, counted by text in one go.
    fn count_everything(recent: &Recent, minutes: u64) -> [Vec<Count>; 4] {
        let minutes = minutes.clamp(1, 1440);
        let step = minutes.div_ceil(60);
        let since = ((NOW / step + 1) - minutes / step) * step * 60_000_000;
        let mut names = [HashMap::new(), HashMap::new(), HashMap::new()];
        let mut clients = HashMap::<(IpAddr, Option<&str>), u32>::new();
        for entry in recent.entries.iter().filter(|e| e.id >= since) {
            *clients.entry((entry.client, recent.name(entry.device))).or_default() += 1;
            let is_blocked = entry.outcome == Outcome::Blocked;
            *names[usize::from(!is_blocked)].entry(entry.domain.to_string()).or_default() += 1;
            for list in recent.lists(entry).filter(|_| is_blocked).into_iter().flat_map(|l| l.iter()) {
                *names[2].entry(list.clone()).or_default() += 1;
            }
        }
        let [blocked, domains, lists] = names.map(|counts| top(counts.into_iter()));
        let clients = clients.into_iter().map(|((ip, device), count)| match device {
            Some(device) => (device.to_owned(), count),
            None => (ip.to_string(), count),
        });
        [blocked, domains, lists, top(clients)]
    }

    fn tops(stats: Stats) -> [Vec<Count>; 4] {
        [stats.top_blocked, stats.top_domains, stats.top_lists, stats.top_clients]
    }

    fn counts(expected: &[(&str, u32)]) -> Vec<Count> {
        expected.iter().map(|(name, count)| Count { name: (*name).into(), count: *count }).collect()
    }

    #[test]
    fn stats_equal_a_simple_count() {
        let mut dice = Dice(0xc0_1217);
        for round in 0..40 {
            let size = dice.pick(&[0, 1, SCAN_STEP as u64, SCAN_STEP as u64 + 1, 1_000, 5_000]);
            // From few names with high counts to almost only names seen once.
            let distinct = dice.pick(&[1, 9, 11, 300, 100_000]);
            let mut ages: Vec<u64> = (0..size).map(|_| 1 + dice.below(1500 * 60_000_000)).collect();
            ages.sort_unstable_by_key(|age| Reverse(*age));
            let visits = ages.into_iter().map(|age| Visit {
                age,
                client: dice.pick(&["10.0.0.1", "10.0.0.2", "2001:db8::1", "2001:db8::2"]).parse().unwrap(),
                device: dice.pick(&[None, Some("phone"), Some("tv")]),
                domain: format!("{}.example", dice.below(distinct)),
                blocked_by: (dice.below(3) == 0)
                    .then(|| (0..dice.below(4)).map(|n| format!("list {}", n * dice.below(9))).collect()),
            });
            let test = log_of(&format!("count-{round}"), visits.collect::<Vec<_>>());
            for minutes in [0, 1, 7, 60, 61, 100, 1440, 9_999] {
                let expected = count_everything(&test.journal.recent(), minutes);
                let received = tops(test.journal.stats_at(NOW, minutes as u32, || {}));
                assert_eq!(received, expected, "{minutes} minutes, {size} entries of {distinct} names");
            }
        }
    }

    #[test]
    fn stats_order_any_number_of_ties_by_name() {
        // The first names are neither the oldest nor the newest.
        let names = (0..5_000).map(|n| format!("{:04}.example", (n * 7 + 2_500) % 5_000));
        let mut visits: Vec<Visit> = names.map(Visit::to).collect();
        visits.extend(["zz.example", "zz.example", "yy.example", "yy.example"].map(Visit::to));
        let stats = log_of("ties", visits).journal.stats_at(NOW, 60, || {});
        let expected = [
            ("yy.example", 2),
            ("zz.example", 2),
            ("0000.example", 1),
            ("0001.example", 1),
            ("0002.example", 1),
            ("0003.example", 1),
            ("0004.example", 1),
            ("0005.example", 1),
            ("0006.example", 1),
            ("0007.example", 1),
        ];
        assert_eq!(stats.top_domains, counts(&expected));
    }

    #[test]
    fn stats_keep_a_row_for_each_address_of_a_device() {
        let visit = |client: &str, device| Visit {
            client: client.parse().unwrap(),
            device,
            ..Visit::to("site.example")
        };
        let visits = [
            visit("10.0.0.7", Some("phone")),
            visit("2001:db8::7", Some("phone")),
            visit("10.0.0.7", Some("phone")),
            visit("10.0.0.8", None),
        ];
        let stats = log_of("addresses", visits).journal.stats_at(NOW, 60, || {});
        assert_eq!(stats.top_clients, counts(&[("phone", 2), ("10.0.0.8", 1), ("phone", 1)]));
    }

    #[test]
    fn stats_begin_exactly_at_the_first_bucket() {
        let minute = 60_000_000;
        let at = |age, name: &str| Visit { age, ..Visit::to(name) };
        let test = log_of(
            "boundary",
            [
                at(60 * minute + 1, "before.example"),
                at(60 * minute, "first.example"),
                at(minute + 1, "second to last.example"),
                at(minute, "last.example"),
            ],
        );
        let names = |minutes| {
            let stats = test.journal.stats_at(NOW, minutes, || {});
            stats.top_domains.into_iter().map(|c| c.name).collect::<Vec<_>>()
        };
        assert_eq!(names(1), ["last.example"]);
        assert_eq!(names(60), ["first.example", "last.example", "second to last.example"]);
        assert_eq!(names(1440).len(), 4, "entries of the last day");
    }

    #[test]
    fn names_that_leave_during_stats_make_room_for_others() {
        let old = (0..12).flat_map(|n| vec![Visit::to(format!("old{n}.example")); 3]);
        let new = (0..12).map(|n| Visit::to(format!("new{n:02}.example")));
        let both = [Visit::to("both.example"), Visit::to("both.example")];
        let visits = old.chain(both.clone()).chain(new).chain(both);
        let test = log_of("leaving", visits);
        let mut pauses = 0;
        // The first pause is before all entries are read, the second before
        // the names are looked up.
        let stats = test.journal.stats_at(NOW, 60, || {
            pauses += 1;
            if pauses == 2 {
                let mut recent = test.journal.recent();
                for _ in 0..36 {
                    recent.drop_oldest();
                }
                for _ in 0..50 {
                    add_visit(&mut recent, Visit::to("later.example"));
                }
            }
        });
        let mut expected = vec![("both.example".to_owned(), 4)];
        expected.extend((0..9).map(|n| (format!("new{n:02}.example"), 1)));
        let expected: Vec<_> = expected.iter().map(|(name, count)| (name.as_str(), *count)).collect();
        assert_eq!(stats.top_domains, counts(&expected));
        assert_eq!(stats.top_clients, counts(&[("10.0.0.1", 52)]), "entries read before the others left");
    }

    #[test]
    fn stats_end_when_the_log_is_cleared_or_replaced_meanwhile() {
        let step = SCAN_STEP as u32;
        for refill in [0, 10 * SCAN_STEP] {
            let visits = (0..5 * SCAN_STEP).map(|n| Visit::to(format!("{n}.example")));
            let test = log_of(&format!("cleared-{refill}"), visits);
            let mut pauses = 0;
            let stats = test.journal.stats_at(NOW, 60, || {
                pauses += 1;
                if pauses == 3 {
                    test.journal.clear().unwrap();
                    let mut recent = test.journal.recent();
                    for _ in 0..refill {
                        add_visit(&mut recent, Visit { device: Some("tv"), ..Visit::to("later.example") });
                    }
                }
            });
            assert_eq!(
                stats.top_clients,
                counts(&[("10.0.0.1", 2 * step)]),
                "two steps, then {refill} others"
            );
            assert_eq!(stats.top_domains, [], "names of entries that left, then {refill} others");
        }
    }

    #[test]
    fn stats_lock_the_log_for_one_step_at_a_time() {
        let visits = (0..10 * SCAN_STEP).map(|n| Visit::to(format!("{n}.example")));
        let test = log_of("steps", visits);
        let mut pauses = 0;
        test.journal.stats_at(NOW, 60, || {
            pauses += 1;
            assert!(test.journal.recent.try_lock().is_ok(), "the log is locked during pause {pauses}");
        });
        assert_eq!(pauses, 20, "pauses | expected: 10 to read the entries and 10 to compare the names");
    }

    #[test]
    fn a_search_locks_the_log_for_one_step_at_a_time() {
        let visits = (0..10 * SCAN_STEP).map(|n| Visit::to(format!("{n}.example")));
        let test = log_of("search-steps", visits);
        let filter = QueryFilter { search: "nowhere".into(), limit: 100, ..Default::default() };
        let mut pauses = 0;
        let page = test.journal.queries_with(&filter, || {
            pauses += 1;
            assert!(test.journal.recent.try_lock().is_ok(), "the log is locked during pause {pauses}");
        });
        assert!(page.entries.is_empty() && page.next.is_none());
        assert_eq!(pauses, 10, "pauses | expected: one for each step");
    }

    #[test]
    fn entries_that_leave_the_memory_during_a_search_come_from_the_disk() {
        let count = 5 * SCAN_STEP;
        // The numbers of entries that leave: none, a part of a step, more than
        // was read, and all.
        for leaving in [0, SCAN_STEP / 2, 4 * SCAN_STEP + 1, count] {
            let test = TestJournal::new(&format!("search-leaving-{leaving}"), |c| {
                c.limits.log_disk = ByteSize(1 << 20)
            });
            for n in 0..count {
                test.add(&format!("{n}.example"), Outcome::Forwarded);
            }
            let filter = QueryFilter { limit: 2 * count, ..Default::default() };
            let mut pauses = 0;
            let page = test.journal.queries_with(&filter, || {
                pauses += 1;
                if pauses == 2 {
                    for _ in 0..leaving {
                        assert!(test.journal.recent().drop_oldest());
                    }
                    test.add("later.example", Outcome::Forwarded);
                }
            });
            let received: Vec<_> = page.entries.into_iter().map(|entry| entry.domain).collect();
            let expected: Vec<_> = (0..count).rev().map(|n| format!("{n}.example")).collect();
            // Not `assert_eq`, which would print all names.
            let same = received.iter().zip(&expected).take_while(|(a, b)| a == b).count();
            assert!(
                received == expected,
                "{leaving} entries left the memory | received: {} entries, of which the first {same} are right \
                 | expected: {count}",
                received.len()
            );
        }
    }

    #[test]
    fn numbers_belong_to_one_entry_forever() {
        let test = log_of("numbers", (0..4).map(|n| Visit::to(format!("{n}.example"))));
        let mut recent = test.journal.recent();
        let domain = |recent: &Recent, number| recent.numbered(number).map(|e| e.domain.to_string());
        assert_eq!(domain(&recent, 3).as_deref(), Some("3.example"));
        recent.drop_oldest();
        assert_eq!(domain(&recent, 0), None, "an entry that left");
        assert_eq!(domain(&recent, 3).as_deref(), Some("3.example"), "after another one left");
        recent.clear();
        add_visit(&mut recent, Visit::to("new.example"));
        assert_eq!(domain(&recent, 3), None, "an entry from before the log was cleared");
        assert_eq!(domain(&recent, 4).as_deref(), Some("new.example"));
        assert_eq!(domain(&recent, 5), None, "an entry that did not come yet");
    }

    #[test]
    fn buckets_ignore_minutes_of_the_day_before() {
        let test = TestJournal::new("buckets", |_| {});
        let day = BUCKETS as u64;
        let mut recent = test.journal.recent();
        for (minute, queries) in [(NOW - 1, 5), (NOW, 7), (NOW - 2 - day, 100)] {
            recent.minutes[(minute % day) as usize] = Minute { minute, queries, blocked: 2, cached: 1 };
        }
        drop(recent);
        let start = NOW - 3;
        let expected = [
            Bucket { start: start * 60, queries: 0, blocked: 0, cached: 0 },
            Bucket { start: (start + 2) * 60, queries: 12, blocked: 4, cached: 2 },
        ];
        assert_eq!(test.journal.buckets(start, NOW, 2), expected);
    }

    #[test]
    fn hashes_are_used_as_they_are() {
        for hash in [0, 1, u64::MAX] {
            assert_eq!(BuildHasherDefault::<AlreadyHashed>::default().hash_one(hash), hash);
        }
    }

    #[test]
    fn a_long_task_lets_those_who_wait_go_first() {
        let (mutex, waiting) = (Mutex::new(0), Waiting::default());
        drop(waiting.lock(&mutex));
        assert_eq!(waiting.arrived.load(Ordering::SeqCst), 0, "who gets the lock at once does not wait");
        std::thread::scope(|scope| {
            for round in 1..=20 {
                let guard = lock(&mutex);
                scope.spawn(|| *waiting.lock(&mutex) += 1);
                while waiting.arrived.load(Ordering::SeqCst) < round {
                    std::thread::yield_now();
                }
                assert_eq!(*guard, round - 1, "the other thread waits for this one");
                drop(guard);
                waiting.let_them_go();
                assert_eq!(*lock(&mutex), round, "the other thread had to be first in round {round}");
            }
            // A thread that needs long to wake up.
            waiting.arrived.fetch_add(1, Ordering::SeqCst);
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                waiting.served.fetch_add(1, Ordering::SeqCst);
            });
            waiting.let_them_go();
            assert_eq!(waiting.served.load(Ordering::SeqCst), 21, "threads that went first");
        });
    }

    #[test]
    fn anonymized_networks() {
        assert_eq!(network_of("192.168.1.77".parse().unwrap()).to_string(), "192.168.1.0");
        assert_eq!(network_of("2001:db8:1:2::9".parse().unwrap()).to_string(), "2001:db8:1::");
    }
}
