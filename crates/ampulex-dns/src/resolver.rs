//! The path of one query: access, local names, policy, cache, upstreams.

use crate::{
    cache::{Cache, Generation, Key, Question, RETRY_WAITING_AFTER, Refresh, STALE_AFTER, STALE_TTL},
    health::mix,
    limiter::Limiter,
    mdns,
    transport::{Resources, random},
    upstream::{Fallback, ResolveError, Upstreams},
    wire::{self, Age, Answer, LocalData, MAX_MESSAGE, Name, Query, TtlLimits, qtype, rcode},
};
use ampulex_platform::lock;
use ampulex_policy::{Choices, Client, DomainRules, PolicyEngine, Verdict};
use ampulex_protocol::{
    api::Outcome,
    config::{BlockMode, Config, Level, NO_FALLBACK},
    net::{Cidr, Network, canonical, is_internal, is_private},
};
use arc_swap::ArcSwap;
use std::{
    borrow::Borrow,
    cell::LazyCell,
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{Notify, watch},
    time::timeout,
};

/// Names that ask whether this network filters DNS. Answering "no such name"
/// keeps Firefox or an Apple device on this resolver.
const FIREFOX_CANARY: &str = "use-application-dns.net";
const PRIVATE_RELAY: [&str; 2] = ["mask.icloud.com", "mask-h2.icloud.com"];
/// Clients ask here for the encrypted endpoints of their resolver (RFC 9462).
/// Those of an upstream would lead them past this one.
const RESOLVER_INFO: &str = "resolver.arpa";
const LOCAL_TTL: u32 = 300;
/// The longest that a device keeps an answer, in seconds, when the policy that
/// it came from ends sooner. Less would make devices ask for each connection.
const LAST_TTL: u64 = 10;
/// How long a failed resolution answers the same question, so that a broken
/// name does not reach the upstreams again and again (RFC 9520).
const FAILURE_MEMORY: Duration = Duration::from_secs(5);
/// Failures remembered at once; about 300 KiB at most.
const FAILURE_LIMIT: usize = 1024;

/// Policy and rules always change together, because rules index the policies.
pub struct Filter {
    pub policy: PolicyEngine,
    pub rules: DomainRules,
    pub enabled: bool,
}

impl Filter {
    /// `name` must be lowercase, without a trailing dot.
    pub fn decide(&self, client: Client, name: &[u8]) -> Verdict {
        if self.enabled { self.policy.decide(&self.rules, client, name) } else { Verdict::Default }
    }
}

/// What happened to one query. Borrowed, so observers pay only for what they keep.
pub struct Event<'a> {
    pub client: IpAddr,
    pub who: Client,
    pub name: &'a Name,
    pub qtype: u16,
    pub outcome: Outcome,
    pub code: u8,
    pub duration: Duration,
    pub upstream: Option<&'a str>,
    pub verdict: Verdict,
    /// What the verdict is about: the query, or an alias or address in its
    /// answer.
    pub matched: &'a Name,
    pub filter: &'a Filter,
}

pub trait Observer: Send + Sync {
    fn query(&self, event: &Event<'_>);
    /// A query dropped before it was parsed.
    fn refused(&self);
}

/// Local aliases that one lookup follows; a longer chain counts as a loop.
const MAX_ALIASES: usize = 8;
/// What a loop of aliases leads to: a name that exists and has no address.
static ALIAS_LOOP: LocalRecord = LocalRecord { addresses: Vec::new(), alias: None, ttl: LOCAL_TTL };

#[derive(Default)]
struct LocalRecord {
    addresses: Vec<IpAddr>,
    alias: Option<Name>,
    ttl: u32,
}

/// Settings derived from one configuration.
struct Settings {
    allow: Vec<Network>,
    /// Devices whose queries are redirected here get answers, whatever `allow` says.
    answers_redirected: bool,
    rate_limit: u32,
    rate_limit_exempt: Vec<Cidr>,
    inflight_limit: u32,
    limits: TtlLimits,
    stale: u32,
    /// Seconds since its expiry in which an address is sent before its refresh.
    stale_first_for: u32,
    prefetch: bool,
    /// For lookups of the server itself. Clients have the one of their policy.
    block_ipv6: bool,
    keep_browsers_local: bool,
    rebind_protection: bool,
    rebind_exceptions: HashSet<String>,
    block_addresses: Vec<IpAddr>,
    block_ttl: u32,
    records: HashMap<String, LocalRecord>,
    wildcards: HashMap<String, LocalRecord>,
    reverse: HashMap<IpAddr, Name>,
    local_names: HashSet<String>,
    routes: HashMap<String, Destination>,
    /// The pools of policies by the name of the policy, without the first pool,
    /// which needs no mention.
    policy_pools: HashMap<String, usize>,
    /// What is known about destinations that serve any name: an outage of one
    /// means that waiting is in vain. Others may serve a part of the network
    /// that still works.
    watches: Vec<(Destination, Watch)>,
    upstreams: Upstreams,
}

/// The pool to ask, and where to go when it fails.
type Destination = (usize, Fallback);

/// Whether the servers of a destination can be reached. It lives as long as the
/// settings it belongs to, so new ones start without an outage.
#[derive(Default)]
struct Watch {
    /// When the pool and its fallback last failed to give any answer. `None`
    /// after the next one.
    outage: Mutex<Option<tokio::time::Instant>>,
    /// Resolutions that an upstream replied to.
    replies: AtomicU64,
}

impl Watch {
    fn is_outage(&self) -> bool {
        lock(&self.outage).is_some_and(|since| since.elapsed() < RETRY_WAITING_AFTER)
    }

    fn replies(&self) -> u64 {
        self.replies.load(Ordering::Relaxed)
    }

    /// Takes the end of a resolution that began after so many `replies`.
    fn note(&self, is_unreachable: bool, replies: u64) {
        let mut outage = lock(&self.outage);
        if !is_unreachable {
            self.replies.fetch_add(1, Ordering::Relaxed);
            *outage = None;
        } else if self.replies() == replies {
            // Otherwise only this name got no reply, not the network.
            *outage = Some(tokio::time::Instant::now());
        }
    }
}

fn lower(name: &str) -> String {
    ampulex_policy::normalize_host(name)
}

/// The name and its parents, most specific first.
fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors((!name.is_empty()).then_some(name), |n| n.split_once('.').map(|(_, parent)| parent))
}

/// Whether a name can be that of a machine here. The root has no dot either.
fn is_single_label(name: &str) -> bool {
    !name.is_empty() && !name.contains('.') && !name.contains(':')
}

/// Keeps a device from using an answer for long after another policy takes the
/// place of the one that it came from.
fn limit_to_schedule(filter: &Filter, who: Client, reply: &mut [u8]) {
    if let Some(until) = filter.policy.counts_until(who) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs());
        let left = until.saturating_sub(now).clamp(LAST_TTL, u32::MAX.into());
        wire::cap_ttls(reply, left as u32);
    }
}

impl Settings {
    fn new(config: &Config, upstreams: Upstreams) -> Self {
        let dns = &config.dns;
        let mut settings = Self {
            allow: dns.allow.iter().filter_map(|n| n.parse().ok()).collect(),
            answers_redirected: config.transparent.enabled && config.transparent.redirect_dns,
            rate_limit: dns.rate_limit,
            rate_limit_exempt: dns.rate_limit_exempt.iter().filter_map(|n| n.parse().ok()).collect(),
            inflight_limit: config.limits.inflight,
            limits: TtlLimits {
                min: dns.cache.min_ttl,
                max: dns.cache.max_ttl,
                negative: dns.cache.negative_ttl,
            },
            stale: dns.cache.stale,
            stale_first_for: if dns.cache.stale_first { dns.cache.stale_first_for } else { 0 },
            prefetch: dns.cache.prefetch,
            block_ipv6: dns.block_ipv6,
            keep_browsers_local: dns.keep_browsers_local,
            rebind_protection: dns.rebind_protection,
            rebind_exceptions: dns.rebind_exceptions.iter().map(|n| lower(n)).collect(),
            block_addresses: dns.block.addresses.iter().filter_map(|a| a.parse().ok()).collect(),
            block_ttl: dns.block.ttl,
            records: HashMap::new(),
            wildcards: HashMap::new(),
            reverse: HashMap::new(),
            local_names: dns.local_names.iter().map(|n| lower(n)).collect(),
            routes: HashMap::new(),
            policy_pools: HashMap::new(),
            watches: Vec::new(),
            upstreams,
        };
        for policy in &config.policy {
            let pool = policy.pool.as_deref().and_then(|name| settings.upstreams.pool_index(name));
            if let Some(pool) = pool.filter(|pool| *pool != 0) {
                settings.policy_pools.insert(policy.name.clone(), pool);
            }
        }
        let is_general = |pool: usize| pool == 0 || settings.policy_pools.values().any(|used| *used == pool);
        settings.upstreams.mark_general(is_general);
        for route in &dns.route {
            let Some(pool) = settings.upstreams.pool_index(&route.pool) else { continue };
            let fallback = match route.fallback.as_deref() {
                None => Fallback::Pool,
                Some(NO_FALLBACK) => Fallback::Never,
                Some(name) => settings.upstreams.pool_index(name).map_or(Fallback::Never, Fallback::To),
            };
            for domain in &route.domains {
                settings.routes.insert(lower(domain), (pool, fallback));
            }
        }
        let to_first = settings.routes.values().copied().filter(|(pool, _)| *pool == 0);
        let of_policies = settings.policy_pools.values().map(|pool| (*pool, Fallback::Pool));
        let watched: Vec<Destination> = of_policies.chain([(0, Fallback::Pool)]).chain(to_first).collect();
        for destination in watched {
            if settings.watch(destination).is_none() {
                settings.watches.push((destination, Watch::default()));
            }
        }
        for record in &dns.record {
            let name = lower(&record.name);
            let (table, name) = match name.strip_prefix("*.") {
                Some(parent) => (&mut settings.wildcards, parent.to_owned()),
                None => (&mut settings.records, name),
            };
            let is_wildcard = record.name.starts_with("*.");
            let entry = table.entry(name.clone()).or_default();
            entry.ttl = record.ttl;
            match (record.value.parse::<IpAddr>(), name.parse::<Name>()) {
                (Ok(ip), Ok(name)) => {
                    entry.addresses.push(ip);
                    // The address does not lead back to the parent of a wildcard.
                    if !is_wildcard {
                        settings.reverse.entry(ip).or_insert(name);
                    }
                }
                _ => entry.alias = lower(&record.value).parse().ok(),
            }
        }
        settings
    }

    fn allows(&self, ip: IpAddr, on_link: &[Cidr]) -> bool {
        self.allow.iter().any(|network| network.contains(ip, on_link.iter().copied()))
    }

    fn record(&self, name: &str) -> Option<&LocalRecord> {
        if self.records.is_empty() && self.wildcards.is_empty() {
            return None;
        }
        self.records
            .get(name)
            .or_else(|| suffixes(name).skip(1).find_map(|parent| self.wildcards.get(parent)))
    }

    /// The record with the addresses of `record`: itself, or the one that its
    /// aliases lead to. The error is a name whose addresses an upstream knows.
    fn follow<'a>(&'a self, mut record: &'a LocalRecord) -> Result<&'a LocalRecord, &'a Name> {
        for _ in 0..=MAX_ALIASES {
            let Some(target) = &record.alias else { return Ok(record) };
            record = self.record(target.as_str()).ok_or(target)?;
        }
        Ok(&ALIAS_LOOP)
    }

    /// Where the addresses of a name come from: a local record, or the name to
    /// ask an upstream for.
    fn lead<'a>(&'a self, name: &'a Name) -> Result<&'a LocalRecord, &'a Name> {
        self.record(name.as_str()).map_or(Err(name), |record| self.follow(record))
    }

    /// The name whose addresses a client with these `choices` gets instead,
    /// because of safe search. An own record comes first.
    fn safe_name(&self, choices: Choices, name: &str) -> Option<&'static str> {
        choices.safe_name(name).filter(|_| self.record(name).is_none())
    }

    /// The pool that a client asks for names without a route. Every query asks
    /// this, and most networks have no such policy.
    #[inline]
    fn pool_of(&self, filter: &Filter, who: Client) -> usize {
        if self.policy_pools.is_empty() { 0 } else { self.pool_of_policy(filter.policy.policy_name(who)) }
    }

    #[cold]
    fn pool_of_policy(&self, name: &str) -> usize {
        self.policy_pools.get(name).copied().unwrap_or(0)
    }

    /// The pool by which answers for a name are kept apart, for a client that
    /// uses `pool`. Those for names with a route are the same for everybody.
    #[inline]
    fn pool_in_key(&self, name: &Name, pool: usize) -> usize {
        if pool == 0 || self.route(name.as_str()).is_some() { 0 } else { pool }
    }

    fn watch(&self, destination: Destination) -> Option<&Watch> {
        self.watches.iter().find(|(watched, _)| *watched == destination).map(|(_, watch)| watch)
    }

    /// Whether the upstreams of a destination were unreachable a moment ago, so
    /// that waiting for them would only delay an expired answer or an error.
    fn is_outage(&self, destination: Destination) -> bool {
        self.watch(destination).is_some_and(Watch::is_outage)
    }

    fn route(&self, name: &str) -> Option<Destination> {
        if self.routes.is_empty() {
            return None;
        }
        suffixes(name).find_map(|suffix| self.routes.get(suffix)).copied()
    }

    /// Whether a name must not lead to the local network. The user already
    /// decided about names with a route or record.
    fn is_public_only(&self, name: &str) -> bool {
        self.rebind_protection
            && self.record(name).is_none()
            && self.route(name).is_none()
            && !suffixes(name).any(|suffix| self.rebind_exceptions.contains(suffix))
    }

    /// Whether an expired answer may be sent before its refresh. People wait for
    /// addresses. Whoever asks for something else, such as the TXT record of a
    /// certificate, may wait for a change, as may one for a name that had no
    /// address. Many have no IPv6 address or HTTPS record, and devices do well
    /// without, so that answer may be sent. A name with a route often belongs to a device here, whose address
    /// changes, and its server is near.
    fn may_be_stale_first(&self, query: &Query, code: u8, message: &[u8]) -> bool {
        let is_useful = match query.qtype {
            qtype::A => !wire::addresses(message).is_empty(),
            qtype::AAAA | qtype::HTTPS | qtype::SVCB => true,
            _ => false,
        };
        code == rcode::NOERROR && is_useful && self.route(query.name.as_str()).is_none()
    }

    /// Where to resolve a name for a client that uses `pool`, or `None` when it
    /// must stay on this network.
    fn destination(&self, query: &Query, pool: usize) -> Option<Destination> {
        let name = query.name.as_str();
        if let Some(route) = self.route(name) {
            return Some(route);
        }
        let may_be_machine = matches!(query.qtype, qtype::A | qtype::AAAA | qtype::HTTPS | qtype::SVCB);
        let local = may_be_machine && is_single_label(name) || self.is_local_name(name);
        (!local).then_some((pool, Fallback::Pool))
    }

    fn is_local_name(&self, name: &str) -> bool {
        suffixes(name).any(|suffix| self.local_names.contains(suffix))
            || wire::reverse_range(name).is_some_and(is_private)
    }

    /// The verdict for a name that a client asks for, or an address in place of
    /// one. A policy that blocks every name leaves those of this network alone.
    fn except_local(&self, verdict: Verdict, name: &str) -> Verdict {
        let is_local = || {
            is_single_label(name)
                || self.is_local_name(name)
                || name.parse().is_ok_and(|address: IpAddr| is_private(address.to_canonical()))
        };
        if matches!(verdict, Verdict::NotAllowed(_)) && is_local() { Verdict::Default } else { verdict }
    }
}

/// An answer that several queries can share.
#[derive(Clone)]
struct Landed {
    message: Arc<[u8]>,
    code: u8,
    has_cname: bool,
    /// `None` when the answer came from the cache.
    upstream: Option<Arc<str>>,
}

/// How a stored answer goes to one client.
struct Delivery<'a> {
    verdict: Verdict,
    /// The answer is for another name, where a record or safe search leads, and
    /// gets the name of the question.
    alias: bool,
    code: u8,
    has_cname: bool,
    age: Age,
    outcome: Outcome,
    upstream: Option<&'a str>,
}

/// What is going on, or went wrong a moment ago, for each question.
#[derive(Default)]
struct Flights {
    running: HashMap<Key, Running>,
    /// When resolutions failed. Here, they need no lock of their own.
    failed: HashMap<Key, tokio::time::Instant>,
}

/// What the server's own lookup of a name found.
enum Found {
    /// The addresses of a local record.
    Record(Vec<IpAddr>),
    /// The answers for IPv6 and IPv4.
    Answers([Option<Vec<u8>>; 2]),
}

/// Where the server's own lookup of one family stands.
enum Lookup {
    Fresh(Vec<u8>),
    Wait {
        destination: Option<Destination>,
        flight: Option<Flight>,
        /// An answer that has expired.
        expired: Option<Vec<u8>>,
    },
}

impl Lookup {
    fn has_old_address(&self) -> bool {
        matches!(self, Self::Wait { expired: Some(old), .. } if !wire::addresses(old).is_empty())
    }
}

/// A resolution that others can join.
struct Running {
    /// Those it runs under. Queries under other settings start their own.
    settings: Arc<Settings>,
    announcement: Announcement,
}

impl Flights {
    fn has_failed(&self, key: &[u8]) -> bool {
        !self.failed.is_empty() && self.failed.get(key).is_some_and(|since| since.elapsed() < FAILURE_MEMORY)
    }

    fn remember_failure(&mut self, key: Key) {
        // Starting over is cheap, and they would be forgotten soon anyway.
        if self.failed.len() >= FAILURE_LIMIT {
            self.failed.clear();
        }
        self.failed.insert(key, tokio::time::Instant::now());
    }
}

type FlightResult = Result<Landed, ResolveError>;
/// Announces the result to the queries that joined.
type Announcement = watch::Receiver<Option<FlightResult>>;

/// A resolution that runs in the task of the query that started it, which saves
/// waking another task, often on another thread. Others may wait for the same
/// answer, so it moves to a task of its own when it is dropped unfinished.
struct OwnFlight(Option<Pin<Box<dyn Future<Output = FlightResult> + Send>>>);

impl Future for OwnFlight {
    type Output = FlightResult;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<FlightResult> {
        // Only `drop` takes the resolution out before it is finished.
        let Some(resolution) = &mut self.0 else { return Poll::Ready(Err(ResolveError::Exhausted)) };
        let result = resolution.as_mut().poll(context);
        if result.is_ready() {
            self.0 = None;
        }
        result
    }
}

impl Drop for OwnFlight {
    fn drop(&mut self) {
        // One that panicked cannot go on, and without a runtime nothing can.
        if let Some(resolution) = self.0.take()
            && !std::thread::panicking()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(resolution);
        }
    }
}

enum Flight {
    Own(OwnFlight),
    Joined(Announcement),
    /// The same question failed a moment ago.
    Failed,
}

impl Flight {
    /// The result, or `None` when the task that ran the resolution failed.
    async fn land(self) -> Option<FlightResult> {
        match self {
            Self::Own(flight) => Some(flight.await),
            Self::Joined(mut announcement) => {
                announcement.wait_for(Option::is_some).await.ok().and_then(|result| (*result).clone())
            }
            Self::Failed => None,
        }
    }
}

/// A query that needs an upstream. Pass it to [`Resolver::finish`].
pub struct Pending {
    request: Box<[u8]>,
    query: Arc<Query>,
    client: IpAddr,
    who: Client,
    verdict: Verdict,
    started: Instant,
    limit: usize,
    /// Taken when somebody waits for it.
    flight: Option<Flight>,
    stale: Option<Landed>,
    destination: Destination,
    /// As in [`Delivery`].
    alias: bool,
    /// The reply is padded.
    padded: bool,
    settings: Arc<Settings>,
    filter: Arc<Filter>,
    _waiting: Waiting,
}

/// Queries waiting at once that leave enough memory behind to give it back.
/// Each one takes about 4 KiB.
const BURST: u32 = 128;

/// Counts a waiting query until it is answered or given up.
struct Waiting(Arc<Resolver>);

impl Waiting {
    fn new(resolver: &Arc<Resolver>) -> Self {
        if resolver.waiting.fetch_add(1, Ordering::Relaxed) + 1 == BURST {
            resolver.had_burst.store(true, Ordering::Relaxed);
        }
        Self(resolver.clone())
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How a query came in, which decides how large its reply may be and whether it
/// is padded.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// In datagrams: the reply has to fit what the client takes.
    Udp,
    /// On a stream that others can read.
    Plain,
    /// On a stream that others cannot read, so that the size of a reply is all
    /// they can learn from it. It is padded for a client that pads.
    Encrypted,
}

pub enum Step {
    /// The reply is in the output buffer.
    Reply,
    /// No reply at all.
    Silent,
    Wait(Box<Pending>),
}

/// The question as the pipeline sees it.
struct Asked<'a> {
    request: &'a [u8],
    query: &'a Query,
    client: IpAddr,
    who: Client,
    started: Instant,
    limit: usize,
}

pub struct Resolver {
    settings: ArcSwap<Settings>,
    /// Networks attached to this machine.
    on_link: ArcSwap<Vec<Cidr>>,
    redirected: ArcSwap<Vec<Cidr>>,
    filter: ArcSwap<Filter>,
    neighbors: ArcSwap<HashMap<IpAddr, [u8; 6]>>,
    neighbor_missed: Notify,
    cache: Cache,
    flights: Mutex<Flights>,
    inflight: AtomicU32,
    /// Client queries waiting for a flight; several can wait for one.
    waiting: AtomicU32,
    /// Whether [`BURST`] was reached since the last [`Resolver::take_burst`].
    had_burst: AtomicBool,
    limiter: Limiter,
    /// Milliseconds from `pause_clock` until which blocking is paused; 0 when
    /// it is not.
    paused_until: AtomicU64,
    /// The same for single devices, by id. Each one is a configured device.
    device_pauses: Mutex<HashMap<String, u64>>,
    /// When the last of them ends, or 0. While none is active, a query reads
    /// only this.
    device_pauses_until: AtomicU64,
    /// Monotonic: setting the time of day must not change a pause.
    pause_clock: tokio::time::Instant,
    started: Instant,
    observer: Arc<dyn Observer>,
}

impl Resolver {
    pub fn new(
        config: &Config,
        resources: &Resources,
        filter: Filter,
        observer: Arc<dyn Observer>,
    ) -> Result<Arc<Self>, String> {
        let upstreams = Upstreams::new(&config.dns, resources, None)?;
        Ok(Self::with_upstreams(config, upstreams, filter, observer))
    }

    fn with_upstreams(
        config: &Config,
        upstreams: Upstreams,
        filter: Filter,
        observer: Arc<dyn Observer>,
    ) -> Arc<Self> {
        Arc::new(Self {
            settings: ArcSwap::from_pointee(Settings::new(config, upstreams)),
            on_link: ArcSwap::default(),
            redirected: ArcSwap::default(),
            filter: ArcSwap::from_pointee(filter),
            neighbors: ArcSwap::default(),
            neighbor_missed: Notify::new(),
            cache: Cache::new(config.limits.dns_cache.as_usize(), random()),
            flights: Mutex::default(),
            inflight: AtomicU32::new(0),
            waiting: AtomicU32::new(0),
            had_burst: AtomicBool::new(false),
            limiter: Limiter::default(),
            paused_until: AtomicU64::new(0),
            device_pauses: Mutex::default(),
            device_pauses_until: AtomicU64::new(0),
            pause_clock: tokio::time::Instant::now(),
            started: Instant::now(),
            observer,
        })
    }

    /// Switches to another configuration. Queries in progress finish under the
    /// old one, and unchanged upstreams keep their connections and health.
    pub fn configure(&self, config: &Config, resources: &Resources) -> Result<(), String> {
        let previous = self.settings.load_full();
        let upstreams = Upstreams::new(&config.dns, resources, Some(&previous.upstreams))?;
        self.settings.store(Arc::new(Settings::new(config, upstreams)));
        self.cache.resize(config.limits.dns_cache.as_usize());
        // Routes and TTL limits shape what is stored, so answers that the old
        // settings still bring must not get in either.
        self.flush_cache();
        Ok(())
    }

    pub fn set_filter(&self, filter: impl Into<Arc<Filter>>) {
        let filter = filter.into();
        // Locked first, so that no device that leaves now gets a pause.
        let mut pauses = lock(&self.device_pauses);
        pauses.retain(|id, _| filter.policy.client_of(id).is_some());
        self.filter.store(filter);
        self.note_device_pauses(&pauses);
    }

    pub fn filter(&self) -> Arc<Filter> {
        self.filter.load_full()
    }

    pub fn set_neighbors(&self, table: HashMap<IpAddr, [u8; 6]>) {
        self.neighbors.store(Arc::new(table));
    }

    /// Returns when a client was not in the neighbor table although a device
    /// is matched by MAC address, as with a new address of one.
    pub async fn neighbor_missed(&self) {
        self.neighbor_missed.notified().await;
    }

    /// Whether MAC addresses are of use: a device is matched by its own, or a
    /// pool keeps each device on one upstream.
    pub fn needs_neighbors(&self) -> bool {
        self.filter.load().policy.needs_mac() || self.settings.load().upstreams.is_sticky()
    }

    /// What `sticky` knows a device by: its MAC address, which stays when its
    /// IPv6 addresses change and is the same for IPv4, or else its address.
    fn client_hash(&self, settings: &Settings, client: IpAddr) -> u64 {
        if let Some(&[a, b, c, d, e, f]) = self.neighbors.load().get(&client) {
            return mix(u64::from_be_bytes([0, 0, a, b, c, d, e, f]));
        }
        if settings.upstreams.is_sticky() && !client.is_loopback() {
            self.neighbor_missed.notify_one();
        }
        match client {
            IpAddr::V4(v4) => mix(u32::from(v4).into()),
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                mix(mix((bits >> 64) as u64) ^ bits as u64)
            }
        }
    }

    /// Networks attached to this machine, for the `onlink` access rule.
    pub fn set_on_link(&self, on_link: Vec<Cidr>) {
        self.on_link.store(Arc::new(on_link));
    }

    /// Networks in which the firewall redirects connections of devices above
    /// level `dns` to the proxy and rejects their HTTP/3. Clients behind another
    /// router are not in them. They only try HTTP/3 in vain.
    pub fn set_redirected(&self, networks: &[Cidr]) {
        if **self.redirected.load() != networks {
            self.redirected.store(Arc::new(networks.to_vec()));
        }
    }

    /// Whether a client is in such a network.
    pub fn is_redirected(&self, client: IpAddr) -> bool {
        self.redirected.load().iter().any(|network| network.contains(client))
    }

    /// Whether a client gets answers at all.
    pub fn allows(&self, client: IpAddr) -> bool {
        self.is_allowed(&self.settings.load(), client)
    }

    fn is_allowed(&self, settings: &Settings, client: IpAddr) -> bool {
        // Their own addresses of IPv6 can be public, which `private` leaves out.
        settings.allows(client, &self.on_link.load())
            || (settings.answers_redirected && self.is_redirected(client))
    }

    /// Pauses blocking for some seconds; 0 resumes it.
    pub fn pause(&self, seconds: u64) {
        self.paused_until.store(self.end_of_pause(seconds), Ordering::Relaxed);
    }

    pub fn paused_seconds(&self) -> u64 {
        self.seconds_until(self.paused_until.load(Ordering::Relaxed))
    }

    /// As [`Self::pause`], only for the configured device with this id. Returns
    /// `false` when there is none.
    pub fn pause_device(&self, id: &str, seconds: u64) -> bool {
        let mut pauses = lock(&self.device_pauses);
        if self.filter.load().policy.client_of(id).is_none() {
            return false;
        }
        match self.end_of_pause(seconds) {
            0 => drop(pauses.remove(id)),
            until => drop(pauses.insert(id.to_owned(), until)),
        }
        self.note_device_pauses(&pauses);
        true
    }

    /// The ids of devices for which blocking is paused, and for how many seconds.
    pub fn paused_devices(&self) -> Vec<(String, u64)> {
        if self.seconds_until(self.device_pauses_until.load(Ordering::Relaxed)) == 0 {
            return Vec::new();
        }
        let pauses = lock(&self.device_pauses);
        let left = pauses.iter().map(|(id, until)| (id.clone(), self.seconds_until(*until)));
        let mut left: Vec<_> = left.filter(|(_, seconds)| *seconds > 0).collect();
        left.sort();
        left
    }

    fn note_device_pauses(&self, pauses: &HashMap<String, u64>) {
        let last = pauses.values().max().copied().unwrap_or(0);
        self.device_pauses_until.store(last, Ordering::Relaxed);
    }

    /// Whether blocking is paused for the device of `who` alone.
    fn is_device_paused(&self, filter: &Filter, who: Client) -> bool {
        let is_any = self.seconds_until(self.device_pauses_until.load(Ordering::Relaxed)) > 0;
        is_any
            && filter.policy.device_id(who).is_some_and(|id| {
                let until = lock(&self.device_pauses).get(id).copied();
                until.is_some_and(|until| self.seconds_until(until) > 0)
            })
    }

    /// Whether a pause of the network or of its device is on for a client.
    pub fn is_paused(&self, filter: &Filter, who: Client) -> bool {
        self.paused_seconds() > 0 || self.is_device_paused(filter, who)
    }

    /// When a pause of so many seconds ends, by the clock of pauses.
    fn end_of_pause(&self, seconds: u64) -> u64 {
        let length = seconds.saturating_mul(1000);
        if seconds == 0 { 0 } else { self.pause_clock_millis().saturating_add(length) }
    }

    /// Rounded up, so that a pause is on for as long as this is not 0.
    fn seconds_until(&self, end: u64) -> u64 {
        if end == 0 { 0 } else { end.saturating_sub(self.pause_clock_millis()).div_ceil(1000) }
    }

    fn pause_clock_millis(&self) -> u64 {
        self.pause_clock.elapsed().as_millis() as u64
    }

    pub fn cache_used(&self) -> usize {
        self.cache.used_bytes()
    }

    pub fn flush_cache(&self) {
        self.cache.clear();
        // After the cache, which counts the clearing: a resolution that ends
        // now sees the count or has its failure removed here.
        lock(&self.flights).failed.clear();
    }

    pub fn inflight(&self) -> u32 {
        self.inflight.load(Ordering::Relaxed).max(self.waiting.load(Ordering::Relaxed))
    }

    /// Whether many queries had to wait and are done now, for example after an
    /// outage of the upstreams. Says so once for each such time.
    pub fn take_burst(&self) -> bool {
        self.inflight() < BURST && self.had_burst.swap(false, Ordering::Relaxed)
    }

    pub fn upstream_status(&self) -> Vec<ampulex_protocol::api::UpstreamStatus> {
        self.settings.load().upstreams.status()
    }

    pub async fn probe_idle(&self) {
        self.settings.load_full().upstreams.probe_idle().await;
    }

    pub fn identify(&self, client: IpAddr) -> Client {
        self.identify_with(&self.filter.load(), canonical(client))
    }

    fn identify_with(&self, filter: &Filter, client: IpAddr) -> Client {
        let mac = filter.policy.needs_mac().then(|| {
            let mac = self.neighbors.load().get(&client).copied();
            // The query goes on with what is known now. The machine itself is in
            // no table.
            if mac.is_none() && !client.is_loopback() {
                self.neighbor_missed.notify_one();
            }
            mac
        });
        let mac = mac.flatten();
        filter.policy.identify(client, mac)
    }

    /// Policy for the address of a server, honouring a pause.
    fn decide_address(&self, filter: &Filter, who: Client, address: IpAddr) -> Verdict {
        if !filter.enabled || self.paused_seconds() > 0 {
            return Verdict::Default;
        }
        if self.is_device_paused(filter, who) {
            return Verdict::DevicePaused;
        }
        filter.policy.decide_address(&filter.rules, who, address)
    }

    /// Policy for one name, honouring a pause.
    pub fn decide(&self, filter: &Filter, who: Client, name: &[u8]) -> Verdict {
        if !filter.enabled || self.paused_seconds() > 0 {
            Verdict::Default
        } else if self.is_device_paused(filter, who) {
            Verdict::DevicePaused
        } else {
            filter.decide(who, name)
        }
    }

    /// Policy for a name that a client wants to reach. Its own record comes
    /// before the rules, as in `answer`: the user said where it leads.
    pub fn decide_host(&self, filter: &Filter, who: Client, host: &str) -> Verdict {
        let settings = self.settings.load();
        if settings.record(host).is_some() {
            return Verdict::Default;
        }
        settings.except_local(self.decide(filter, who, host.as_bytes()), host)
    }

    /// The name whose addresses a client gets for `host`, because of safe search.
    /// Blocking does not matter here: a blocked host has no address at all.
    pub fn safe_name(&self, filter: &Filter, who: Client, host: &str) -> Option<&'static str> {
        self.settings.load().safe_name(filter.policy.choices(who), host)
    }

    /// Counts one unit of work against the rate limit of a client. `false`
    /// means that none is left, which counts as a refused query.
    fn within_rate(&self, settings: &Settings, client: IpAddr, now_ms: u64) -> bool {
        let is_exempt = settings.rate_limit_exempt.iter().any(|network| network.contains(client));
        let is_within = is_exempt || self.limiter.allow(client, settings.rate_limit, now_ms);
        if !is_within {
            self.observer.refused();
        }
        is_within
    }

    /// Asks the rate limit for work that is not yet a query.
    pub(crate) fn take_token(&self, client: IpAddr) -> bool {
        let now_ms = self.started.elapsed().as_millis() as u64;
        self.within_rate(&self.settings.load(), client, now_ms)
    }

    /// Handles a query as far as possible without waiting. Cached, local and
    /// blocked names finish here, without spawning a task.
    pub fn begin(
        self: &Arc<Self>,
        request: &[u8],
        client: IpAddr,
        channel: Channel,
        out: &mut Vec<u8>,
    ) -> Step {
        let mut step = self.start(request, client, channel, out);
        if channel == Channel::Encrypted && wire::wants_padding(request) {
            match &mut step {
                Step::Reply => wire::pad(out),
                Step::Wait(pending) => pending.padded = true,
                Step::Silent => {}
            }
        }
        step
    }

    fn start(self: &Arc<Self>, request: &[u8], client: IpAddr, channel: Channel, out: &mut Vec<u8>) -> Step {
        let started = Instant::now();
        let client = canonical(client);
        let settings = self.settings.load();
        let allowed = self.is_allowed(&settings, client);
        let now_ms = started.saturating_duration_since(self.started).as_millis() as u64;
        if allowed && !self.within_rate(&settings, client, now_ms) {
            return Step::Silent;
        }
        let query = match Query::parse(request) {
            Ok(query) => query,
            Err(error) => {
                self.observer.refused();
                let reply = allowed.then(|| wire::write_format_error(out, request, error)).flatten();
                return if reply.is_some() { Step::Reply } else { Step::Silent };
            }
        };
        let limit = if channel == Channel::Udp { query.udp_limit() } else { MAX_MESSAGE };
        if !allowed || query.qclass != 1 {
            self.observer.refused();
            wire::write_local(out, request, &query, rcode::REFUSED, LocalData::Empty, 0, limit);
            return Step::Reply;
        }
        let filter = self.filter.load();
        let who = self.identify_with(&filter, client);
        let asked = Asked { request, query: &query, client, who, started, limit };
        let step = self.answer(&settings, &filter, asked, out);
        if matches!(step, Step::Reply) {
            limit_to_schedule(&filter, who, out);
        }
        step
    }

    fn answer(
        self: &Arc<Self>,
        settings: &Arc<Settings>,
        filter: &Arc<Filter>,
        asked: Asked<'_>,
        out: &mut Vec<u8>,
    ) -> Step {
        let Asked { request, query, limit, .. } = asked;
        let name = query.name.as_str();
        let choices = filter.policy.choices(asked.who);
        let mut local = |code: u8, data: LocalData<'_>, ttl: u32| {
            wire::write_local(out, request, query, code, data, ttl, limit);
            self.report(filter, &asked, Outcome::Local, code, None, Verdict::Default, &query.name);
            Step::Reply
        };
        if query.qtype == qtype::ANY {
            // RFC 8482: a minimal answer is enough and cannot be abused.
            return local(rcode::NOERROR, LocalData::Empty, LOCAL_TTL);
        }
        // The question for the upstream when it is not the client's.
        let mut alias = None;
        // A record says where its name leads. Other types, such as MX, stay as
        // the upstreams have them.
        if let Some(record) = settings.record(name) {
            match (query.qtype, record.alias) {
                (qtype::A | qtype::AAAA, _) => match settings.follow(record) {
                    Ok(record) => {
                        return local(rcode::NOERROR, LocalData::Addresses(&record.addresses), record.ttl);
                    }
                    Err(target) => alias = Some(Query { name: *target, ..*query }),
                },
                (qtype::CNAME, Some(target)) => {
                    return local(rcode::NOERROR, LocalData::Name(&target), record.ttl);
                }
                // HTTPS and SVCB would lead past the record.
                (qtype::CNAME | qtype::HTTPS | qtype::SVCB, _) => {
                    return local(rcode::NOERROR, LocalData::Empty, record.ttl);
                }
                // A name without a dot is a machine here, unless a route says otherwise.
                _ if settings.destination(query, 0).is_none()
                    || !name.contains('.') && settings.route(name).is_none() =>
                {
                    return local(rcode::NOERROR, LocalData::Empty, record.ttl);
                }
                _ => {}
            }
        }
        if name == "localhost" || name.ends_with(".localhost") {
            let loopback = [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];
            return local(rcode::NOERROR, LocalData::Addresses(&loopback), LOCAL_TTL);
        }
        if query.qtype == qtype::PTR
            && let Some(target) = wire::reverse_address(name).and_then(|ip| settings.reverse.get(&ip))
        {
            return local(rcode::NOERROR, LocalData::Name(target), LOCAL_TTL);
        }
        if settings.keep_browsers_local && name == FIREFOX_CANARY
            || choices.block_private_relay && PRIVATE_RELAY.contains(&name)
        {
            return local(rcode::NXDOMAIN, LocalData::Empty, LOCAL_TTL);
        }
        if suffixes(name).any(|suffix| suffix == RESOLVER_INFO) && settings.route(name).is_none() {
            return local(rcode::NOERROR, LocalData::Empty, LOCAL_TTL);
        }
        if choices.block_ipv6 && query.qtype == qtype::AAAA {
            return local(rcode::NOERROR, LocalData::Empty, LOCAL_TTL);
        }

        let mut verdict = settings.except_local(self.decide(filter, asked.who, name.as_bytes()), name);
        if alias.is_some() && verdict.is_blocked() {
            // As in `decide_host`: the user said where the name leads.
            verdict = Verdict::Default;
        }
        if verdict.is_blocked() {
            let code = write_blocked(settings, choices.block_mode, out, request, query, limit);
            self.report(filter, &asked, Outcome::Blocked, code, None, verdict, &query.name);
            return Step::Reply;
        }

        // After the rules, so that a blocked name stays blocked. Other types, such
        // as MX, lead to no search page.
        if matches!(query.qtype, qtype::A | qtype::AAAA | qtype::CNAME | qtype::HTTPS | qtype::SVCB)
            && let Some(safe) = settings.safe_name(choices, name)
            && let Ok(target) = safe.parse::<Name>()
        {
            verdict = verdict.with_safe_search(safe);
            let (data, ttl) = match (query.qtype, settings.lead(&target)) {
                (qtype::A | qtype::AAAA, Ok(record)) => (LocalData::Addresses(&record.addresses), record.ttl),
                (qtype::A | qtype::AAAA, Err(target)) => {
                    alias = Some(Query { name: *target, ..*query });
                    (LocalData::Empty, 0)
                }
                (qtype::CNAME, _) => (LocalData::Name(&target), LOCAL_TTL),
                // HTTPS and SVCB could lead past the safe name.
                _ => (LocalData::Empty, LOCAL_TTL),
            };
            if alias.is_none() {
                wire::write_local(out, request, query, rcode::NOERROR, data, ttl, limit);
                self.report(filter, &asked, Outcome::Local, rcode::NOERROR, None, verdict, &query.name);
                return Step::Reply;
            }
        }

        let resolved = alias.as_ref().unwrap_or(query);
        let pool = settings.pool_in_key(&resolved.name, settings.pool_of(filter, asked.who));
        let question = Question::new(resolved, pool);
        // What the deliveries from the cache have in common.
        let is_alias = alias.is_some();
        let from_cache = |code, has_cname, age, outcome| Delivery {
            verdict,
            alias: is_alias,
            code,
            has_cname,
            age,
            outcome,
            upstream: None,
        };
        let mut stale = None;
        let mut is_stale_first = false;
        let wanted = Refresh { popular: settings.prefetch, expired: settings.stale_first_for > 0 };
        if let Some(cached) = self.cache.get(question.as_key(), settings.stale, wanted, out) {
            let Some(expired_for) = cached.expired else {
                if cached.refresh
                    && let Some(destination) = settings.destination(resolved, pool)
                {
                    // Dropping it lets it run on its own.
                    let query = Arc::new(*resolved);
                    drop(self.fly(settings, &question, destination, query, asked.client, true));
                }
                let age = Age::Fresh(cached.age);
                let delivery = from_cache(cached.code, cached.has_cname, age, Outcome::Cached);
                self.deliver(settings, filter, &asked, &delivery, out);
                return Step::Reply;
            };
            is_stale_first = cached.refresh
                && expired_for < settings.stale_first_for
                && settings.may_be_stale_first(resolved, cached.code, out);
            stale = Some(Landed {
                message: out.as_slice().into(),
                code: cached.code,
                has_cname: cached.has_cname,
                upstream: None,
            });
        }
        let is_full = self.waiting.load(Ordering::Relaxed) >= settings.inflight_limit;
        let shared = Arc::new(*query);
        let asked_upstream = || alias.map_or_else(|| shared.clone(), Arc::new);
        let is_cached = stale.is_some();
        let destination = settings.destination(resolved, pool);
        let flight = destination.filter(|_| !is_full).and_then(|destination| {
            self.fly(settings, &question, destination, asked_upstream(), asked.client, is_cached)
        });
        if matches!(flight, Some(Flight::Failed)) {
            self.fail(filter, &asked, verdict, out);
            return Step::Reply;
        }
        // A flight that is dropped goes on and refreshes the answer. Only one
        // client gets the expired one first: until a refresh succeeds, the others
        // wait for it as long as `finish` lets them, so that a failed validation
        // is not hidden from them.
        let is_awaited =
            |destination: &Destination| !is_stale_first && (!is_cached || !settings.is_outage(*destination));
        let (Some(flight), Some(destination)) = (flight, destination.filter(is_awaited)) else {
            let local = destination.is_none();
            if let Some(cached) = stale.filter(|_| !local) {
                let age = Age::Stale(STALE_TTL);
                let delivery = from_cache(cached.code, cached.has_cname, age, Outcome::Stale);
                // `out` still has the expired message.
                self.deliver(settings, filter, &asked, &delivery, out);
                return Step::Reply;
            }
            // A name that leads elsewhere exists, even if its target does not.
            let missing = if alias.is_some() { rcode::NOERROR } else { rcode::NXDOMAIN };
            let (outcome, code) =
                if local { (Outcome::Local, missing) } else { (Outcome::Refused, rcode::SERVFAIL) };
            wire::write_local(out, request, query, code, LocalData::Empty, LOCAL_TTL, limit);
            self.report(filter, &asked, outcome, code, None, verdict, &query.name);
            return Step::Reply;
        };
        Step::Wait(Box::new(Pending {
            request: request.into(),
            query: shared,
            client: asked.client,
            who: asked.who,
            verdict,
            started: asked.started,
            limit,
            flight: Some(flight),
            stale,
            destination,
            alias: alias.is_some(),
            // `begin` knows the channel.
            padded: false,
            settings: settings.clone(),
            filter: filter.clone(),
            _waiting: Waiting::new(self),
        }))
    }

    /// Joins the resolution already running for this question, or prepares one
    /// that runs when the caller waits for it or drops it. `None` means that
    /// too many queries wait. `is_cached` tells that there is an earlier answer,
    /// expired or not.
    fn fly(
        self: &Arc<Self>,
        settings: &Arc<Settings>,
        question: &Question,
        destination: Destination,
        query: Arc<Query>,
        client: IpAddr,
        is_cached: bool,
    ) -> Option<Flight> {
        let mut flights = lock(&self.flights);
        // After a change of the settings, an upstream or route may be another.
        if let Some(running) = flights.running.get(question.as_key())
            && Arc::ptr_eq(&running.settings, settings)
        {
            return Some(Flight::Joined(running.announcement.clone()));
        }
        // An expired answer is better than a remembered failure.
        if !is_cached && flights.has_failed(question.as_key()) {
            return Some(Flight::Failed);
        }
        if flights.running.len() >= settings.inflight_limit as usize {
            return None;
        }
        let key = Key::from(question);
        let (sender, receiver) = watch::channel(None);
        flights.running.insert(key.clone(), Running { settings: settings.clone(), announcement: receiver });
        self.inflight.store(flights.running.len() as u32, Ordering::Relaxed);
        drop(flights);
        // An answer under settings that were just replaced is not for the cache.
        // `configure` replaces them before it clears, so ask in the other order.
        let generation = self.cache.generation();
        let is_current = Arc::ptr_eq(settings, &self.settings.load());
        let settings = settings.clone();
        let mut guard = FlightGuard { resolver: self.clone(), key, settings: settings.clone(), failed: None };
        let client_hash = self.client_hash(&settings, client);
        Some(Flight::Own(OwnFlight(Some(Box::pin(async move {
            let upstreams = &settings.upstreams;
            let watch = settings.watch(destination).map(|watch| (watch, watch.replies()));
            let (pool, fallback) = destination;
            let result =
                upstreams.resolve(pool, fallback, &query, client_hash, settings.limits, is_cached).await;
            if let Some((watch, replies)) = watch {
                watch.note(matches!(result, Err(ResolveError::Exhausted)), replies);
            }
            let has_failed = match &result {
                Ok(resolved) => resolved.answer.code == rcode::SERVFAIL,
                Err(error) => *error == ResolveError::Bogus,
            };
            guard.failed = (has_failed && is_current && !is_cached).then_some(generation);
            let result = match result {
                Ok(resolved) => {
                    let Answer { ref message, code, has_cname, .. } = resolved.answer;
                    if is_current {
                        guard.resolver.cache.insert(guard.key.borrow(), &resolved.answer, generation);
                    }
                    Ok(Landed {
                        message: message.clone(),
                        code,
                        has_cname,
                        upstream: Some(resolved.upstream),
                    })
                }
                Err(error) => Err(error),
            };
            // Leave the table first, so that nobody joins a finished flight.
            drop(guard);
            // Most have no company. Nobody can join any more.
            if sender.receiver_count() > 0 {
                let _ = sender.send(Some(result.clone()));
            }
            result
        })))))
    }

    /// Waits for the upstream answer and writes the reply.
    pub async fn finish(&self, mut pending: Box<Pending>, out: &mut Vec<u8>) {
        self.complete(&mut pending, out).await;
        limit_to_schedule(&pending.filter, pending.who, out);
        if pending.padded {
            wire::pad(out);
        }
    }

    async fn complete(&self, pending: &mut Pending, out: &mut Vec<u8>) {
        let result = match pending.flight.take() {
            Some(flight) => {
                // A slow flight continues in the background for the next client,
                // and in an outage it notices the end.
                let mut landing = pin!(flight.land());
                loop {
                    if let Ok(result) = timeout(STALE_AFTER, &mut landing).await {
                        break result;
                    }
                    // Another query may notice the outage while this one waits.
                    if pending.stale.is_some() || pending.settings.is_outage(pending.destination) {
                        break None;
                    }
                }
            }
            None => None,
        };
        let Pending { settings, filter, .. } = pending;
        let asked = Asked {
            request: &pending.request,
            query: &pending.query,
            client: pending.client,
            who: pending.who,
            started: pending.started,
            limit: pending.limit,
        };
        let (landed, age, outcome) = match (result, &pending.stale) {
            // SERVFAIL is what an upstream says that cannot reach anyone itself.
            (Some(Ok(landed)), stale) if stale.is_none() || landed.code != rcode::SERVFAIL => {
                (landed, Age::Fresh(0), Outcome::Forwarded)
            }
            (Some(Err(error)), stale) if stale.is_none() || error == ResolveError::Bogus => {
                return self.fail(filter, &asked, pending.verdict, out);
            }
            (_, Some(cached)) => (cached.clone(), Age::Stale(STALE_TTL), Outcome::Stale),
            _ => return self.fail(filter, &asked, pending.verdict, out),
        };
        let delivery = Delivery {
            verdict: pending.verdict,
            alias: pending.alias,
            code: landed.code,
            has_cname: landed.has_cname,
            age,
            outcome,
            upstream: landed.upstream.as_deref(),
        };
        out.clear();
        out.extend_from_slice(&landed.message);
        self.deliver(settings, filter, &asked, &delivery, out);
    }

    fn fail(&self, filter: &Filter, asked: &Asked<'_>, verdict: Verdict, out: &mut Vec<u8>) {
        wire::write_local(out, asked.request, asked.query, rcode::SERVFAIL, LocalData::Empty, 0, asked.limit);
        self.report(filter, asked, Outcome::Failed, rcode::SERVFAIL, None, verdict, &asked.query.name);
    }

    /// Turns the stored answer in `out` into a reply, after the checks that
    /// depend on the client.
    fn deliver(
        &self,
        settings: &Settings,
        filter: &Filter,
        asked: &Asked<'_>,
        delivery: &Delivery<'_>,
        out: &mut Vec<u8>,
    ) {
        let Asked { request, query, limit, .. } = asked;
        let Delivery { verdict, alias, mut code, has_cname, age, outcome, upstream } = *delivery;
        // The name of a record exists, whatever an upstream says about it.
        let is_denied = code == rcode::NXDOMAIN && settings.record(query.name.as_str()).is_some();
        if is_denied {
            code = rcode::NOERROR;
        }
        let refused = self.refusal(settings, filter, asked.who, verdict, &query.name, has_cname, code, out);
        if let Some((verdict, matched)) = refused {
            let code = if let Verdict::Rebinding(_) = verdict {
                // Not the usual answer for blocked names: 0.0.0.0 is internal, too.
                wire::write_local(
                    out,
                    request,
                    query,
                    rcode::NOERROR,
                    LocalData::Empty,
                    settings.block_ttl,
                    *limit,
                );
                rcode::NOERROR
            } else {
                let mode = filter.policy.choices(asked.who).block_mode;
                write_blocked(settings, mode, out, request, query, *limit)
            };
            return self.report(filter, asked, Outcome::Blocked, code, None, verdict, &matched);
        }
        if alias {
            let addresses = wire::addresses(out);
            wire::write_local(out, request, query, code, LocalData::Addresses(&addresses), STALE_TTL, *limit);
        } else {
            if matches!(query.qtype, qtype::HTTPS | qtype::SVCB) {
                let is_proxied = asked.who.level >= Level::Connection;
                let unwanted = wire::Unwanted {
                    // The proxy needs a readable server name.
                    ech: is_proxied,
                    // They are addresses like those of an AAAA answer.
                    ipv6_hints: filter.policy.choices(asked.who).block_ipv6,
                    // Firefox would try it first and wait 50 ms for nothing.
                    http3: is_proxied && self.is_redirected(asked.client),
                };
                if unwanted != wire::Unwanted::default()
                    && let Some(stripped) = wire::strip_parameters(out, unwanted)
                {
                    *out = stripped;
                }
            }
            wire::personalize(out, request, query, age, *limit);
            if is_denied {
                wire::set_response_code(out, code);
            }
        }
        self.report(filter, asked, outcome, code, upstream, verdict, &query.name);
    }

    /// Why an answer must not reach a client, and the name that the reason is
    /// about. `verdict` is the one for `name`, which was asked for.
    #[expect(clippy::too_many_arguments, reason = "the question, the answer and who asks")]
    fn refusal(
        &self,
        settings: &Settings,
        filter: &Filter,
        who: Client,
        verdict: Verdict,
        name: &Name,
        has_cname: bool,
        code: u8,
        message: &[u8],
    ) -> Option<(Verdict, Name)> {
        // A first-party name can be an alias of a tracker. An explicit
        // exception for the name itself covers its aliases too.
        if has_cname && verdict.is_undecided() {
            let blocked = wire::cname_targets(message).find_map(|target| {
                let verdict = self.decide(filter, who, target.as_bytes());
                // A policy that blocks every name got here with one of this
                // network, which may lead anywhere.
                let is_blocked = verdict.is_blocked() && !matches!(verdict, Verdict::NotAllowed(_));
                is_blocked.then_some((verdict, target))
            });
            if blocked.is_some() {
                return blocked;
            }
        }
        // Where the answer leads, read only if one of the checks below asks.
        let servers = LazyCell::new(|| {
            let mut servers = wire::addresses(message);
            servers.extend(wire::address_hints(message));
            servers
        });
        // Many names of one operation can share a server.
        if verdict.is_undecided() && code == rcode::NOERROR && filter.rules.has_address_rules() {
            let mut blocked =
                servers.iter().map(|&server| (server, self.decide_address(filter, who, server)));
            if let Some((server, verdict)) = blocked.find(|(_, verdict)| verdict.is_blocked()) {
                let matched = server.to_canonical().to_string().parse().unwrap_or(*name);
                return Some((verdict, matched));
            }
        }
        // Neither an exception to blocking nor a pause is about this, so they
        // do not matter here.
        if settings.is_public_only(name.as_str())
            && let Some(&server) = servers.iter().find(|server| is_internal(**server))
        {
            return Some((Verdict::Rebinding(server), *name));
        }
        None
    }

    #[expect(clippy::too_many_arguments, reason = "mirrors the fields of an event")]
    fn report(
        &self,
        filter: &Filter,
        asked: &Asked<'_>,
        outcome: Outcome,
        code: u8,
        upstream: Option<&str>,
        verdict: Verdict,
        matched: &Name,
    ) {
        self.observer.query(&Event {
            client: asked.client,
            who: asked.who,
            name: &asked.query.name,
            qtype: asked.query.qtype,
            outcome,
            code,
            duration: asked.started.elapsed(),
            upstream,
            verdict,
            matched,
            filter,
        });
    }

    /// Resolves a host for a client of the proxy, which gets no address that DNS
    /// would keep from it. The error is the reason to refuse the connection, and
    /// the name that the reason is about.
    pub async fn addresses_for_client(
        self: &Arc<Self>,
        filter: &Filter,
        who: Client,
        host: &str,
    ) -> Result<Vec<IpAddr>, (Verdict, String)> {
        // DNS never sees an address that a client has instead of a name.
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        let Ok(name) = lower(host).parse::<Name>() else { return Ok(Vec::new()) };
        let verdict = self.decide_host(filter, who, name.as_str());
        if verdict.is_blocked() {
            return Err((verdict, name.as_str().into()));
        }
        let settings = self.settings.load_full();
        let choices = filter.policy.choices(who);
        let safe = settings.safe_name(choices, name.as_str()).and_then(|safe| safe.parse().ok());
        let pool = settings.pool_of(filter, who);
        let answers = match self.look_up(&settings, safe.unwrap_or(name), pool, choices.block_ipv6).await {
            // Like DNS, which answers these itself.
            Found::Record(addresses) => return Ok(addresses),
            Found::Answers(answers) => answers,
        };
        for message in answers.iter().flatten() {
            let code = wire::response_code(message);
            let refused = self.refusal(&settings, filter, who, verdict, &name, true, code, message);
            if let Some((verdict, matched)) = refused {
                return Err((verdict, matched.as_str().into()));
            }
        }
        Ok(addresses_of(&answers))
    }

    /// Resolves a host for the server itself, without policy or logging, and with
    /// the first pool.
    pub async fn addresses(self: &Arc<Self>, host: &str) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse() {
            return vec![ip];
        }
        let Ok(name) = lower(host).parse::<Name>() else { return Vec::new() };
        let settings = self.settings.load_full();
        match self.look_up(&settings, name, 0, settings.block_ipv6).await {
            Found::Record(addresses) => addresses,
            Found::Answers(answers) => addresses_of(&answers),
        }
    }

    /// The name of the user's own record for an address.
    pub fn recorded_name(&self, address: IpAddr) -> Option<Name> {
        self.settings.load().reverse.get(&canonical(address)).copied()
    }

    /// Asks the servers that a route names for the name of an address, and
    /// returns it with its TTL. Without a route for it nobody is asked, and the
    /// fallback of the route is not either, because it may be a public server.
    /// Does not appear in the log, the counters or the cache.
    pub async fn reverse_lookup(&self, address: IpAddr) -> (Option<Name>, u32) {
        let settings = self.settings.load_full();
        let query = Arc::new(Query::new(wire::reverse_name(address), qtype::PTR));
        let Some((pool, _)) = settings.route(query.name.as_str()) else { return (None, 0) };
        let client = self.client_hash(&settings, IpAddr::V4(Ipv4Addr::LOCALHOST));
        let upstreams = &settings.upstreams;
        match upstreams.resolve(pool, Fallback::Never, &query, client, settings.limits, false).await {
            Ok(resolved) => (wire::pointer(&resolved.answer.message, &query.name), resolved.answer.ttl),
            Err(_) => (None, 0),
        }
    }

    /// Asks a device on a network of this machine for its own name.
    pub async fn ask_device(&self, address: IpAddr) -> Option<(Name, u32)> {
        let is_neighbor = mdns::is_neighbor(address, &self.on_link.load());
        if is_neighbor { mdns::name_of(address).await } else { None }
    }

    /// Finds what a name leads to, for a lookup of the server with this pool.
    async fn look_up(
        self: &Arc<Self>,
        settings: &Arc<Settings>,
        name: Name,
        pool: usize,
        block_ipv6: bool,
    ) -> Found {
        let name = match settings.lead(&name) {
            Ok(record) => return Found::Record(record.addresses.clone()),
            Err(target) => *target,
        };
        let pool = settings.pool_in_key(&name, pool);
        // What the cache has for one family, and the flight that may bring more.
        let look_up = |qtype: u16| {
            let query = Arc::new(Query::new(name, qtype));
            let question = Question::new(&query, pool);
            let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
            let destination = settings.destination(&query, pool);
            let fly =
                |is_cached| self.fly(settings, &question, destination?, query.clone(), client, is_cached);
            let mut message = Vec::new();
            // Clients may need an expired answer too, so the cache has to keep it.
            // The first client that asks gets it early, so leave it that.
            let wanted = Refresh { popular: settings.prefetch, expired: false };
            match self.cache.get(question.as_key(), settings.stale, wanted, &mut message) {
                Some(cached) if cached.expired.is_none() => {
                    if cached.refresh {
                        // Dropping it lets it run on its own.
                        drop(fly(true));
                    }
                    Lookup::Fresh(message)
                }
                expired => {
                    let flight = fly(expired.is_some());
                    Lookup::Wait { destination, flight, expired: expired.map(|_| message) }
                }
            }
        };
        let v6 = (!block_ipv6).then(|| look_up(qtype::AAAA));
        let v4 = look_up(qtype::A);
        let has_old_address = v4.has_old_address() || v6.as_ref().is_some_and(Lookup::has_old_address);
        let settle = |lookup: Lookup| {
            async move {
                let (destination, flight, expired) = match lookup {
                    Lookup::Fresh(message) => return Some(message),
                    Lookup::Wait { destination, flight, expired } => (destination, flight, expired),
                };
                // The same limits as for a client in `finish`: with an expired
                // answer at hand, not long, and not at all in a known outage. An
                // old address of one family is enough to stop waiting for the
                // other. A dropped flight goes on.
                let result = match flight {
                    Some(flight) if expired.is_some() || has_old_address => {
                        if destination.is_some_and(|destination| settings.is_outage(destination)) {
                            None
                        } else {
                            timeout(STALE_AFTER, flight.land()).await.ok().flatten()
                        }
                    }
                    Some(flight) => flight.land().await,
                    None => None,
                };
                match result {
                    Some(Ok(landed)) if landed.code != rcode::SERVFAIL => Some(landed.message.to_vec()),
                    Some(Err(ResolveError::Bogus)) => None,
                    _ => expired,
                }
            }
        };
        let (v6, v4) =
            tokio::join!(async { if let Some(v6) = v6 { settle(v6).await } else { None } }, settle(v4));
        Found::Answers([v6, v4])
    }
}

/// The addresses in the answers for IPv6 and IPv4.
fn addresses_of([v6, v4]: &[Option<Vec<u8>>; 2]) -> Vec<IpAddr> {
    let list = |answer: &Option<Vec<u8>>| answer.as_deref().map(wire::addresses).unwrap_or_default();
    // Alternate families so that a broken one costs a single attempt.
    let (mut v6, mut v4) = (list(v6).into_iter(), list(v4).into_iter());
    let mut addresses = Vec::new();
    loop {
        let pair = [v6.next(), v4.next()];
        if pair == [None, None] {
            return addresses;
        }
        addresses.extend(pair.into_iter().flatten());
    }
}

/// Writes the configured kind of block and returns its response code.
fn write_blocked(
    settings: &Settings,
    mode: BlockMode,
    out: &mut Vec<u8>,
    request: &[u8],
    query: &Query,
    limit: usize,
) -> u8 {
    const NULL: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
    let (code, data) = match mode {
        BlockMode::Null => (rcode::NOERROR, LocalData::Addresses(&NULL)),
        BlockMode::Address => (rcode::NOERROR, LocalData::Addresses(&settings.block_addresses)),
        BlockMode::Nodata => (rcode::NOERROR, LocalData::Empty),
        // The name of a record exists, also when its other types are blocked.
        BlockMode::Nxdomain if settings.record(query.name.as_str()).is_none() => {
            (rcode::NXDOMAIN, LocalData::Empty)
        }
        BlockMode::Nxdomain => (rcode::NOERROR, LocalData::Empty),
        BlockMode::Refused => (rcode::REFUSED, LocalData::Empty),
    };
    wire::write_local(out, request, query, code, data, settings.block_ttl, limit);
    code
}

/// Removes a flight from the table even if its task panics.
struct FlightGuard {
    resolver: Arc<Resolver>,
    key: Key,
    settings: Arc<Settings>,
    /// Set when the resolution failed and that is worth remembering.
    failed: Option<Generation>,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut flights = lock(&self.resolver.flights);
        // A resolution under newer settings may have taken the place.
        let is_own = |running: &Running| Arc::ptr_eq(&running.settings, &self.settings);
        if flights.running.get(&self.key).is_some_and(is_own) {
            flights.running.remove(&self.key);
        }
        self.resolver.inflight.store(flights.running.len() as u32, Ordering::Relaxed);
        if self.failed == Some(self.resolver.cache.generation()) {
            flights.remember_failure(self.key.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        upstream::testing::{Behavior, FakeServer, pools},
        wire::Edns,
    };
    use ampulex_filter::Compiler;
    use ampulex_policy::Phase;
    use ampulex_protocol::{
        api::HealthState,
        config::{DeviceConfig, PolicyConfig, RecordConfig, RouteConfig, ScheduleConfig, Strategy, Weekday},
    };

    /// Remembers `(name, outcome)` of every query, and the last verdict.
    #[derive(Default)]
    struct RecordingObserver(Mutex<Vec<(String, Outcome)>>, Mutex<Option<Verdict>>);

    impl Observer for RecordingObserver {
        fn query(&self, event: &Event<'_>) {
            self.0.lock().unwrap().push((event.name.as_str().into(), event.outcome));
            *self.1.lock().unwrap() = Some(event.verdict);
        }
        fn refused(&self) {
            self.0.lock().unwrap().push((String::new(), Outcome::Refused));
        }
    }

    struct Bench {
        resolver: Arc<Resolver>,
        observer: Arc<RecordingObserver>,
        main: FakeServer,
        router: FakeServer,
    }

    fn bench(change: impl FnOnce(&mut Config)) -> Bench {
        let mut config = Config::default();
        config.dns.pool[1].name = "router".into();
        // Off, so that the tests see what an expired answer waits for.
        config.dns.cache.stale_first = false;
        change(&mut config);
        let main = FakeServer::new(1, Behavior::Reply { after_ms: 10 });
        let router = FakeServer::new(2, Behavior::Reply { after_ms: 1 });
        let mut upstreams =
            pools(&[(Strategy::Strict, &[&main], None), (Strategy::Strict, &[&router], None)]);
        upstreams.rename_for_test(&["main", "router"]);
        let policy = PolicyEngine::new(&config);
        let mut compiler = Compiler::new(1, vec!["ads".into()]);
        compiler.add_list(0, false, &b"||ads.com^"[..]).unwrap();
        let rules = policy.domain_rules(Arc::new(compiler.build().unwrap()));
        let observer = Arc::new(RecordingObserver::default());
        let filter = Filter { policy, rules, enabled: true };
        Bench {
            resolver: Resolver::with_upstreams(&config, upstreams, filter, observer.clone()),
            observer,
            main,
            router,
        }
    }

    const CLIENT: &str = "192.168.1.50";

    impl Bench {
        async fn ask_from(&self, client: &str, name: &str, qtype: u16) -> Option<Answer> {
            let query = Query {
                edns: Some(Edns { udp_payload: 1232, dnssec_ok: false }),
                ..Query::new(name.parse().unwrap(), qtype)
            };
            let mut out = Vec::new();
            let request = query.encode(9, false);
            match self.resolver.begin(&request, client.parse().unwrap(), Channel::Udp, &mut out) {
                Step::Reply => {}
                Step::Silent => return None,
                Step::Wait(pending) => self.resolver.finish(pending, &mut out).await,
            }
            let limits = TtlLimits { min: 0, max: u32::MAX, negative: u32::MAX };
            Some(Answer::parse(&out, &query, limits).unwrap())
        }

        async fn ask(&self, name: &str, qtype: u16) -> Answer {
            self.ask_from(CLIENT, name, qtype).await.unwrap()
        }

        async fn address(&self, name: &str) -> String {
            let answer = self.ask(name, qtype::A).await;
            answer.addresses().first().map_or(wire::code_name(answer.code).into(), ToString::to_string)
        }

        fn last_outcome(&self) -> Outcome {
            self.observer.0.lock().unwrap().last().unwrap().1
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_without_a_mac_asks_for_the_neighbor_table() {
        let by_mac = |c: &mut Config| {
            c.device = vec![DeviceConfig {
                id: "tv".into(),
                matches: vec!["aa:bb:cc:dd:ee:ff".into()],
                ..DeviceConfig::default()
            }];
        };
        let missed =
            async |resolver: &Resolver| timeout(Duration::ZERO, resolver.neighbor_missed()).await.is_ok();
        let resolver = bench(|_| {}).resolver;
        resolver.identify(CLIENT.parse().unwrap());
        assert!(!missed(&resolver).await, "asked although no device is matched by MAC address");
        let resolver = bench(by_mac).resolver;
        resolver.identify("127.0.0.1".parse().unwrap());
        assert!(!missed(&resolver).await, "asked for this machine");
        resolver.set_neighbors([(CLIENT.parse().unwrap(), [1; 6])].into());
        resolver.identify(CLIENT.parse().unwrap());
        assert!(!missed(&resolver).await, "asked for a client that is in the table");
        resolver.identify("192.168.1.51".parse().unwrap());
        assert!(missed(&resolver).await, "expected: a new table for an unknown client");
    }

    fn record(name: &str, value: &str) -> RecordConfig {
        RecordConfig { name: name.into(), value: value.into(), ttl: 60 }
    }

    #[tokio::test(start_paused = true)]
    async fn forwards_then_caches() {
        let bench = bench(|_| {});
        assert_eq!(bench.address("example.com").await, "10.0.0.1");
        assert_eq!(bench.last_outcome(), Outcome::Forwarded);
        assert_eq!(bench.address("EXAMPLE.com").await, "10.0.0.1");
        assert_eq!(bench.last_outcome(), Outcome::Cached);
        assert_eq!(bench.main.received(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn blocks_and_pauses() {
        let bench = bench(|_| {});
        assert_eq!(bench.address("x.ads.com").await, "0.0.0.0");
        assert_eq!(bench.last_outcome(), Outcome::Blocked);
        assert_eq!(bench.main.received(), 0);
        bench.resolver.pause(60);
        assert_eq!(bench.address("x.ads.com").await, "10.0.0.1");
        bench.resolver.pause(0);
        assert_eq!(bench.address("x.ads.com").await, "0.0.0.0");
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_runs_on_the_monotonic_clock() {
        let bench = bench(|_| {});
        bench.resolver.pause(60);
        assert_eq!(bench.resolver.paused_seconds(), 60);
        tokio::time::advance(Duration::from_millis(59_500)).await;
        assert_eq!(bench.resolver.paused_seconds(), 1, "half a second is left");
        // Only this clock moved, as when someone sets the wall clock back.
        tokio::time::advance(Duration::from_millis(500)).await;
        assert_eq!(bench.resolver.paused_seconds(), 0, "after 60 s");
        assert_eq!(bench.address("x.ads.com").await, "0.0.0.0");
        bench.resolver.pause(u64::MAX);
        assert!(bench.resolver.paused_seconds() > 1 << 40, "the longest pause does not wrap around");
        bench.resolver.pause(0);
        assert_eq!(bench.resolver.paused_seconds(), 0);
    }

    fn device(id: &str, matches: &[&str]) -> DeviceConfig {
        DeviceConfig {
            id: id.into(),
            matches: matches.iter().map(|m| (*m).into()).collect(),
            ..DeviceConfig::default()
        }
    }

    /// The same rules for other devices, as after a change of the configuration.
    fn filter_for(devices: Vec<DeviceConfig>) -> Filter {
        let policy = PolicyEngine::new(&Config { device: devices, ..Config::default() });
        let mut compiler = Compiler::new(1, vec!["ads".into()]);
        compiler.add_list(0, false, &b"||ads.com^"[..]).unwrap();
        let rules = policy.domain_rules(Arc::new(compiler.build().unwrap()));
        Filter { policy, rules, enabled: true }
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_of_a_device_counts_for_all_its_addresses_and_no_other() {
        const IPV6: &str = "fd00::50";
        const OTHER: &str = "192.168.1.51";
        let bench = bench(|c| c.device = vec![device("laptop", &[CLIENT, IPV6]), device("tablet", &[OTHER])]);
        let address = async |client: &str| {
            let answer = bench.ask_from(client, "x.ads.com", qtype::A).await.unwrap();
            answer.addresses()[0].to_string()
        };
        assert!(bench.resolver.pause_device("laptop", 60));
        assert_eq!(bench.resolver.paused_devices(), [("laptop".into(), 60)]);
        assert_eq!(bench.resolver.paused_seconds(), 0, "the network is not paused");
        for (client, expected) in [(CLIENT, "10.0.0.1"), (IPV6, "10.0.0.1"), (OTHER, "0.0.0.0")] {
            assert_eq!(address(client).await, expected, "{client}");
        }
        let filter = bench.resolver.filter();
        let who = bench.resolver.identify(CLIENT.parse().unwrap());
        assert!(bench.resolver.is_paused(&filter, who), "the proxy asks this");
        let verdict = bench.resolver.decide_host(&filter, who, "x.ads.com");
        assert_eq!(verdict, Verdict::DevicePaused);
        let reason = filter.policy.reason(&filter.rules, verdict, "x.ads.com").unwrap();
        assert_eq!(reason.lists, [ampulex_policy::DEVICE_PAUSE]);

        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(address(CLIENT).await, "0.0.0.0", "after 60 s");
        assert_eq!(bench.resolver.paused_devices(), []);
        assert!(bench.resolver.pause_device("laptop", 60) && bench.resolver.pause_device("laptop", 0));
        assert_eq!(address(CLIENT).await, "0.0.0.0", "after it was resumed");
        assert!(!bench.resolver.pause_device("nobody", 60), "an unknown device has no pause");
    }

    const PHONE: &str = "fd00::60";

    /// `kids` has the client and the phone, and `night` in its schedule.
    fn kids_and_night(c: &mut Config, night: PolicyConfig) {
        let schedule = vec![ScheduleConfig {
            days: vec![Weekday::Mon],
            from: "21:00".into(),
            to: "07:00".into(),
            policy: "night".into(),
        }];
        c.policy = vec![
            PolicyConfig { name: "kids".into(), schedule, ..PolicyConfig::default() },
            PolicyConfig { name: "night".into(), ..night },
        ];
        c.device = vec![DeviceConfig { policy: "kids".into(), ..device("tablet", &[CLIENT, PHONE]) }];
    }

    fn set_phase(bench: &Bench, window: Option<usize>, seconds: u64) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        bench.resolver.filter().policy.set_phase("kids", Phase { window, until: now + seconds });
    }

    #[tokio::test(start_paused = true)]
    async fn no_answer_outlasts_the_policy_that_it_came_from() {
        let bench = bench(|c| {
            kids_and_night(c, PolicyConfig::default());
            c.dns.record = vec![RecordConfig { ttl: 3600, ..record("nas.lan", CLIENT) }];
            c.dns.block.ttl = 3600;
        });
        // Forwarded, cached, local and blocked.
        let ttls = async |client: &str| {
            let mut ttls = Vec::new();
            for name in ["example.com", "example.com", "nas.lan", "x.ads.com"] {
                ttls.push(bench.ask_from(client, name, qtype::A).await.unwrap().ttl);
            }
            ttls
        };
        let usual = ttls("192.168.1.51").await;
        assert!(usual.iter().all(|ttl| *ttl > 100), "TTLs of another device: {usual:?}");
        assert_eq!(ttls(CLIENT).await, usual, "nothing is known about the time");
        for (seconds, expected) in [(100, 99..=100), (3, 10..=10), (0, 10..=10)] {
            set_phase(&bench, None, seconds);
            for client in [CLIENT, PHONE] {
                let ttls = ttls(client).await;
                let is_limited = ttls.iter().all(|ttl| expected.contains(&u64::from(*ttl)));
                assert!(is_limited, "TTLs {seconds} s before a change: {ttls:?} | expected: {expected:?}");
            }
        }
        assert_eq!(ttls("192.168.1.51").await, usual, "another device");
        bench.resolver.filter().policy.set_phase("kids", Phase { window: None, until: u64::MAX });
        assert_eq!(ttls(CLIENT).await, usual, "a policy that counts forever");
    }

    /// The answer arrives when another policy is in place, perhaps for hours.
    #[tokio::test(start_paused = true)]
    async fn an_answer_that_was_on_its_way_when_the_policy_changed_is_short() {
        let bench = bench(|c| kids_and_night(c, PolicyConfig::default()));
        set_phase(&bench, None, 5);
        let query = Query::new("example.com".parse().unwrap(), qtype::A);
        let mut out = Vec::new();
        let client = CLIENT.parse().unwrap();
        let step = bench.resolver.begin(&query.encode(9, false), client, Channel::Udp, &mut out);
        let Step::Wait(pending) = step else { panic!("expected: a query that waits for the upstream") };
        set_phase(&bench, Some(0), 3600);
        bench.resolver.finish(pending, &mut out).await;
        assert_eq!(wire::freshness(&out), 10, "TTL of an answer under the earlier policy");
    }

    #[tokio::test(start_paused = true)]
    async fn a_schedule_also_changes_the_pool() {
        let bench = bench(|c| {
            let pool = Some("router".into());
            kids_and_night(c, PolicyConfig { pool, ..PolicyConfig::default() });
        });
        // The second round comes from the cache.
        for round in 1..=2 {
            for (window, expected) in [(None, "10.0.0.1"), (Some(0), "10.0.0.2")] {
                set_phase(&bench, window, 3600);
                assert_eq!(bench.address("example.com").await, expected, "{window:?} in round {round}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_policy_that_blocks_all_leaves_this_network_alone() {
        let bench = bench(|c| {
            let allow = vec!["school.example".into()];
            kids_and_night(c, PolicyConfig { block_all: true, allow, ..PolicyConfig::default() });
            c.dns.record = vec![record("nas.example", "192.168.1.3"), record("video.example", "cdn.example")];
            let domains = ["lan", "168.192.in-addr.arpa", "office.example"].map(str::to_owned).to_vec();
            c.dns.route = vec![RouteConfig { domains, pool: "router".into(), fallback: None }];
        });
        for (name, by_day, by_night) in [
            ("www.school.example", "10.0.0.1", "10.0.0.1"),
            ("news.example", "10.0.0.1", "0.0.0.0"),
            ("x.ads.com", "0.0.0.0", "0.0.0.0"),
            // Own records, also one that leads to another name.
            ("nas.example", "192.168.1.3", "192.168.1.3"),
            ("video.example", "10.0.0.1", "10.0.0.1"),
            // `dns.local_names`, through a route or not.
            ("printer.lan", "10.0.0.2", "10.0.0.2"),
            ("printer.local", "NXDOMAIN", "NXDOMAIN"),
            ("printer", "NXDOMAIN", "NXDOMAIN"),
            // A route alone does not say that a name is of this network.
            ("www.office.example", "10.0.0.2", "0.0.0.0"),
        ] {
            set_phase(&bench, None, 3600);
            assert_eq!(bench.address(name).await, by_day, "{name} by day");
            set_phase(&bench, Some(0), 3600);
            assert_eq!(bench.address(name).await, by_night, "{name} by night");
        }
        let (filter, resolver) = (bench.resolver.filter(), &bench.resolver);
        let who = resolver.identify(PHONE.parse().unwrap());
        for (host, is_blocked) in [
            ("3.1.168.192.in-addr.arpa", false),
            ("8.8.8.8.in-addr.arpa", true),
            ("192.168.1.3", false),
            ("fd00::3", false),
            ("192.0.2.1", true),
            ("2001:db8::1", true),
        ] {
            assert_eq!(resolver.decide_host(&filter, who, host).is_blocked(), is_blocked, "{host}");
        }
        assert!(resolver.pause_device("tablet", 60));
        assert_eq!(bench.address("news.example").await, "10.0.0.1", "during a pause");
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_stays_with_its_device_until_that_is_removed() {
        let bench = bench(|c| c.device = vec![device("laptop", &[CLIENT])]);
        assert!(bench.resolver.pause_device("laptop", 60));
        // Another device takes its place and its address.
        let moved = [device("tablet", &[CLIENT]), device("laptop", &["192.168.1.51"])];
        bench.resolver.set_filter(filter_for(moved.to_vec()));
        assert_eq!(bench.address("x.ads.com").await, "0.0.0.0", "the tablet is not paused");
        assert_eq!(bench.resolver.paused_devices(), [("laptop".into(), 60)]);
        bench.resolver.set_filter(filter_for(Vec::new()));
        bench.resolver.set_filter(filter_for(moved.to_vec()));
        assert_eq!(bench.resolver.paused_devices(), [], "removing the device ended it");
        for _ in 0..3 {
            assert!(bench.resolver.pause_device("laptop", 60));
        }
        assert_eq!(lock(&bench.resolver.device_pauses).len(), 1, "one pause for each device at most");
    }

    #[tokio::test(start_paused = true)]
    async fn aliases_of_aliases_are_followed_and_loops_end() {
        let bench = bench(|c| {
            c.dns.record = vec![
                record("nas.lan", "192.168.1.2"),
                record("files.lan", "nas.lan"),
                record("docs.lan", "files.lan"),
                record("search.lan", "www.example.com"),
                record("find.lan", "search.lan"),
                record("a.lan", "b.lan"),
                record("b.lan", "a.lan"),
                record("self.example.org", "self.example.org"),
            ];
        });
        let nas = "192.168.1.2".parse::<IpAddr>().unwrap();
        assert_eq!(bench.address("docs.lan").await, "192.168.1.2");
        assert_eq!(bench.resolver.addresses("docs.lan").await, [nas]);
        assert_eq!(bench.address("find.lan").await, "10.0.0.1", "the chain ends at a public name");
        assert_eq!(bench.main.received(), 1);
        for name in ["a.lan", "b.lan", "self.example.org"] {
            let answer = bench.ask(name, qtype::A).await;
            assert_eq!((answer.code, answer.addresses().len()), (rcode::NOERROR, 0), "{name}");
            assert_eq!(bench.resolver.addresses(name).await, [] as [IpAddr; 0], "{name}");
        }
        assert_eq!(bench.main.received(), 1, "a loop must not reach an upstream");
    }

    #[tokio::test(start_paused = true)]
    async fn block_modes() {
        for (mode, code, addresses) in [
            (BlockMode::Nxdomain, rcode::NXDOMAIN, 0),
            (BlockMode::Nodata, rcode::NOERROR, 0),
            (BlockMode::Refused, rcode::REFUSED, 0),
            (BlockMode::Address, rcode::NOERROR, 1),
        ] {
            let bench = bench(|c| {
                c.dns.block.mode = mode;
                c.dns.block.addresses = vec!["192.168.1.9".into()];
            });
            let answer = bench.ask("ads.com", qtype::A).await;
            assert_eq!((answer.code, answer.addresses().len()), (code, addresses), "{mode:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn clients_outside_allowed_networks_are_refused() {
        let bench = bench(|_| {});
        let ask = |client: &'static str| bench.ask_from(client, "example.com", qtype::A);
        assert_eq!(ask("203.0.113.5").await.unwrap().code, rcode::REFUSED);
        assert_eq!(ask("2001:db8::5").await.unwrap().code, rcode::REFUSED);
        assert_eq!(bench.main.received(), 0);
        for client in ["10.1.1.1", "127.0.0.1", "fd00::5", "fe80::5", "::ffff:192.168.0.4"] {
            assert_eq!(ask(client).await.unwrap().code, rcode::NOERROR, "{client}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn on_link_networks_follow_the_interfaces() {
        let bench = bench(|c| c.dns.allow = vec!["onlink".into()]);
        let code = |client: &'static str| async {
            bench.ask_from(client, "example.com", qtype::A).await.unwrap().code
        };
        assert_eq!(code("2001:db8::5").await, rcode::REFUSED);
        bench.resolver.set_on_link(vec!["2001:db8::/64".parse().unwrap()]);
        assert_eq!(code("2001:db8::5").await, rcode::NOERROR);
        assert_eq!(code("192.168.1.5").await, rcode::REFUSED);
    }

    #[tokio::test(start_paused = true)]
    async fn devices_whose_queries_are_redirected_get_answers() {
        for (redirects, expected) in [(false, rcode::REFUSED), (true, rcode::NOERROR)] {
            let bench = bench(|c| {
                c.transparent.enabled = true;
                c.transparent.redirect_dns = redirects;
            });
            let code = |client: &'static str| async {
                bench.ask_from(client, "example.com", qtype::A).await.unwrap().code
            };
            assert_eq!(code("2001:db8::5").await, rcode::REFUSED, "before the redirection works");
            bench.resolver.set_redirected(&["2001:db8::/64".parse().unwrap()]);
            assert_eq!(code("2001:db8::5").await, expected, "redirect_dns: {redirects}");
            assert_eq!(bench.resolver.allows("2001:db8::5".parse().unwrap()), redirects);
            assert_eq!(code("2001:db8:1::5").await, rcode::REFUSED, "another network");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn exempt_clients_have_no_rate_limit() {
        let bench = bench(|c| {
            c.dns.rate_limit = 1;
            c.dns.rate_limit_exempt = vec!["10.0.0.0/24".into(), "fd00::2".into()];
        });
        for (client, expected) in [
            ("10.0.0.9", 10),
            ("::ffff:10.0.0.9", 10),
            ("fd00::2", 10),
            // A burst is twice the rate.
            ("10.0.1.9", 2),
            ("fd00::3", 2),
        ] {
            let mut answers = 0;
            for _ in 0..10 {
                answers += usize::from(bench.ask_from(client, "example.com", qtype::A).await.is_some());
            }
            assert_eq!(answers, expected, "answers for {client}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn identical_queries_share_one_upstream_query() {
        let bench = bench(|_| {});
        let asks = (0..20).map(|_| bench.ask("example.com", qtype::A));
        let mut set = Vec::new();
        for ask in asks {
            set.push(Box::pin(ask));
        }
        let mut done = 0;
        std::future::poll_fn(|context| {
            set.retain_mut(|ask| {
                let ready = std::future::Future::poll(ask.as_mut(), context).is_ready();
                done += usize::from(ready);
                !ready
            });
            if set.is_empty() { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
        })
        .await;
        assert_eq!((done, bench.main.received()), (20, 1));
        assert_eq!(bench.resolver.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn stale_answers_cover_slow_and_dead_upstreams() {
        let bench = bench(|_| {});
        bench.ask("example.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        let servfail = Behavior::Code { code: rcode::SERVFAIL, after_ms: 10 };
        bench.router.set(servfail);
        for behavior in [Behavior::Refuse, servfail, Behavior::Silent, Behavior::Reply { after_ms: 3_000 }] {
            bench.main.set(behavior);
            let started = tokio::time::Instant::now();
            let answer = bench.ask("example.com", qtype::A).await;
            assert_eq!((answer.addresses().len(), answer.ttl), (1, STALE_TTL), "{behavior:?}");
            assert_eq!(bench.last_outcome(), Outcome::Stale);
            assert!(started.elapsed() <= STALE_AFTER + Duration::from_millis(1), "{:?}", started.elapsed());
            tokio::time::sleep(Duration::from_secs(6)).await;
        }
        assert_eq!(bench.ask("example.com", qtype::A).await.ttl, 297, "the slow refresh still landed");
        bench.main.set(Behavior::Refuse);
        assert_eq!(bench.ask("unknown.com", qtype::A).await.code, rcode::SERVFAIL);
    }

    #[tokio::test(start_paused = true)]
    async fn a_recently_expired_address_is_sent_before_its_refresh() {
        let bench = bench(|c| {
            c.dns.cache.stale_first = true;
            c.dns.route =
                vec![RouteConfig { domains: vec!["lan".into()], pool: "router".into(), fallback: None }];
        });
        bench.main.set(Behavior::Reply { after_ms: 50 });
        bench.router.set(Behavior::Reply { after_ms: 50 });
        let ask = async |name: &str, qtype: u16| {
            let started = tokio::time::Instant::now();
            let answer = bench.ask(name, qtype).await;
            assert_eq!(answer.code, rcode::NOERROR, "{name}");
            (started.elapsed().as_millis(), answer.ttl)
        };
        for (name, qtype) in
            [("a.com", qtype::A), ("old.com", qtype::A), ("a.com", qtype::TXT), ("nas.lan", qtype::A)]
        {
            ask(name, qtype).await;
        }
        tokio::time::sleep(Duration::from_secs(400)).await;
        assert_eq!(ask("a.com", qtype::A).await, (0, STALE_TTL), "the first client");
        assert_eq!(bench.last_outcome(), Outcome::Stale);
        assert_eq!(ask("a.com", qtype::A).await, (50, 300), "the second one, during the refresh");
        assert_eq!(ask("a.com", qtype::A).await, (0, 300), "after the refresh");
        assert_eq!(ask("a.com", qtype::TXT).await, (50, 300), "something else than an address");
        assert_eq!(ask("nas.lan", qtype::A).await, (50, 300), "a name with a route");
        tokio::time::sleep(Duration::from_secs(3_600)).await;
        assert_eq!(ask("old.com", qtype::A).await, (50, 300), "expired for longer than the limit");
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_else_uses_up_the_early_answer() {
        let bench = bench(|c| {
            c.dns.cache.stale_first = true;
            c.dns.cache.prefetch = false;
        });
        bench.ask("popular.com", qtype::A).await;
        bench.ask("server.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(290)).await;
        for _ in 0..5 {
            bench.ask("popular.com", qtype::A).await;
        }
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert_eq!(bench.ask("popular.com", qtype::A).await.ttl, STALE_TTL, "popular, without prefetch");
        bench.main.set(Behavior::Silent);
        let server = tokio::spawn({
            let resolver = bench.resolver.clone();
            async move { resolver.addresses("server.com").await }
        });
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        assert_eq!(bench.ask("server.com", qtype::A).await.ttl, STALE_TTL);
        assert_eq!(started.elapsed(), Duration::ZERO, "after a lookup of the server itself");
        server.abort();
    }

    #[test]
    fn a_name_without_an_address_is_not_sent_early() {
        let settings = Settings::new(&Config::default(), pools(&[]));
        let is_early = |qtype: u16, addresses: &[IpAddr]| {
            let query = Query::new("example.com".parse().unwrap(), qtype);
            let mut message = Vec::new();
            let data = LocalData::Addresses(addresses);
            wire::write_local(&mut message, &query.encode(1, false), &query, rcode::NOERROR, data, 300, 1232);
            settings.may_be_stale_first(&query, rcode::NOERROR, &message)
        };
        let address = ["192.0.2.1".parse().unwrap()];
        assert!(is_early(qtype::A, &address));
        assert!(!is_early(qtype::A, &[]), "it may have one now");
        assert!(is_early(qtype::AAAA, &[]), "a name with IPv4 only");
    }

    #[tokio::test(start_paused = true)]
    async fn only_one_client_gets_the_expired_answer_of_a_bogus_name() {
        let bench = bench(|c| c.dns.cache.stale_first = true);
        bench.ask("example.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Bogus);
        assert_eq!(bench.ask("example.com", qtype::A).await.ttl, STALE_TTL);
        tokio::time::sleep(Duration::from_secs(1)).await;
        for _ in 0..2 {
            assert_eq!(bench.ask("example.com", qtype::A).await.code, rcode::SERVFAIL);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_answers_wait_only_once_in_an_outage() {
        let bench = bench(|_| {});
        for name in ["one.com", "two.com", "three.com"] {
            bench.ask(name, qtype::A).await;
        }
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Silent);
        let stale_after = async |name: &str| {
            let started = tokio::time::Instant::now();
            let answer = bench.ask(name, qtype::A).await;
            assert_eq!((answer.ttl, bench.last_outcome()), (STALE_TTL, Outcome::Stale), "{name}");
            started.elapsed()
        };
        assert!(stale_after("one.com").await >= STALE_AFTER, "nobody knows about the outage yet");
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(stale_after("two.com").await, Duration::ZERO, "right after the outage was noticed");

        // The refresh in the background notices the end of the outage.
        tokio::time::sleep(Duration::from_secs(6)).await;
        bench.main.set(Behavior::Reply { after_ms: 10 });
        assert_eq!(stale_after("three.com").await, Duration::ZERO);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(bench.ask("three.com", qtype::A).await.ttl > 200, "the refreshed answer");
        bench.ask("one.com", qtype::A).await;
        assert_eq!(bench.last_outcome(), Outcome::Forwarded, "a name that expired after the outage");
    }

    #[tokio::test(start_paused = true)]
    async fn names_without_an_answer_fail_fast_in_a_known_outage() {
        let bench = bench(|c| {
            c.dns.route = vec![RouteConfig {
                domains: vec!["lan".into()],
                pool: "router".into(),
                fallback: Some("none".into()),
            }];
        });
        bench.main.set(Behavior::Silent);
        let failed_after = async |name: &str| {
            let started = tokio::time::Instant::now();
            assert_eq!(bench.ask(name, qtype::A).await.code, rcode::SERVFAIL, "{name}");
            started.elapsed()
        };
        assert!(failed_after("one.com").await > Duration::from_secs(1), "nobody knows about the outage yet");
        assert_eq!(failed_after("two.com").await, STALE_AFTER);
        bench.main.set(Behavior::Reply { after_ms: 1 });
        bench.ask("up.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(bench.address("up.again").await, "10.0.0.1");
        bench.main.set(Behavior::Silent);
        let later = async {
            tokio::time::sleep(Duration::from_millis(4_000)).await;
            failed_after("later.com").await
        };
        let (first, later) = tokio::join!(failed_after("first.com"), later);
        assert!(
            later < Duration::from_secs(2),
            "after {later:?}, although the first knew it after {first:?}"
        );
        tokio::time::sleep(Duration::from_secs(200)).await;
        assert_eq!(failed_after("three.com").await, STALE_AFTER, "after a while without queries");
        bench.router.set(Behavior::Reply { after_ms: 1_000 });
        assert_eq!(bench.address("nas.lan").await, "10.0.0.2", "a slow pool that is not concerned");

        // Even an answer that is too late for its own client ends it.
        bench.main.set(Behavior::Reply { after_ms: 600 });
        assert_eq!(failed_after("four.com").await, STALE_AFTER);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(bench.address("four.com").await, "10.0.0.1");
        assert_eq!(bench.last_outcome(), Outcome::Cached);
        assert_eq!(bench.address("five.com").await, "10.0.0.1", "slow, but the outage is over");
    }

    /// How long a query for a name without a copy takes to fail while the main
    /// upstream is silent. A known outage cuts this short.
    async fn silent_failure(bench: &Bench, name: &str) -> Duration {
        bench.main.set(Behavior::Silent);
        let started = tokio::time::Instant::now();
        assert_eq!(bench.ask(name, qtype::A).await.code, rcode::SERVFAIL, "{name}");
        started.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn an_upstream_that_refuses_is_no_outage() {
        let bench = bench(|_| {});
        bench.main.set(Behavior::Code { code: rcode::REFUSED, after_ms: 10 });
        assert_eq!(bench.ask("refused.com", qtype::A).await.code, rcode::SERVFAIL);
        let waited = silent_failure(&bench, "other.com").await;
        assert!(waited > Duration::from_secs(1), "failed after {waited:?} | expected: the whole timeout");
    }

    /// The fallback of the main pool can be a server here, which refuses public
    /// names while the internet connection is down.
    #[tokio::test(start_paused = true)]
    async fn a_refusing_fallback_does_not_hide_an_outage() {
        let bench = bench(|c| {
            c.dns.route = vec![RouteConfig {
                domains: vec!["com".into()],
                pool: "main".into(),
                fallback: Some("router".into()),
            }];
        });
        bench.router.set(Behavior::Code { code: rcode::REFUSED, after_ms: 10 });
        silent_failure(&bench, "one.com").await;
        assert_eq!(silent_failure(&bench, "two.com").await, STALE_AFTER, "in a known outage");
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_alone_gets_no_answer_is_no_outage() {
        let bench = bench(|_| {});
        bench.main.set(Behavior::Silent);
        let meanwhile = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            bench.main.set(Behavior::Reply { after_ms: 10 });
            assert_eq!(bench.address("fine.com").await, "10.0.0.1");
        };
        tokio::join!(bench.ask("broken.com", qtype::A), meanwhile);
        let waited = silent_failure(&bench, "other.com").await;
        assert!(waited > Duration::from_secs(1), "failed after {waited:?} | expected: the whole timeout");
    }

    #[tokio::test(start_paused = true)]
    async fn failures_are_remembered_for_a_moment() {
        for behavior in [Behavior::Code { code: rcode::SERVFAIL, after_ms: 10 }, Behavior::Bogus] {
            let bench = bench(|_| {});
            bench.main.set(behavior);
            for _ in 0..3 {
                assert_eq!(bench.ask("broken.com", qtype::A).await.code, rcode::SERVFAIL);
            }
            assert_eq!(bench.resolver.addresses("broken.com").await.len(), 0);
            // One for each type: the lookup of the server also asks for AAAA.
            assert_eq!(bench.main.received(), 2, "queries to an upstream that says {behavior:?}");
            bench.main.set(Behavior::Reply { after_ms: 10 });
            tokio::time::sleep(Duration::from_secs(6)).await;
            assert_eq!(bench.address("broken.com").await, "10.0.0.1", "after {behavior:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn remembered_failures_are_limited_and_flushed() {
        let bench = bench(|_| {});
        let mut flights = Flights::default();
        for n in 0..=FAILURE_LIMIT {
            let query = Query::new(format!("{n}.com").parse().unwrap(), qtype::A);
            flights.remember_failure(Key::from(&Question::new(&query, 0)));
            assert!(flights.failed.len() <= FAILURE_LIMIT, "{} remembered", flights.failed.len());
            assert!(flights.has_failed(Question::new(&query, 0).as_key()), "the newest, {n}");
        }

        bench.main.set(Behavior::Bogus);
        bench.ask("broken.com", qtype::A).await;
        bench.resolver.flush_cache();
        bench.ask("broken.com", qtype::A).await;
        assert_eq!(bench.main.received(), 2, "queries after a flush");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_is_not_remembered_over_an_expired_answer() {
        let bench = bench(|_| {});
        bench.ask("example.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Bogus);
        assert_eq!(bench.ask("example.com", qtype::A).await.code, rcode::SERVFAIL);
        bench.main.set(Behavior::Reply { after_ms: 10 });
        assert_eq!(bench.address("example.com").await, "10.0.0.1", "right after the upstream is fine");
    }

    /// The proxy and list downloads look names up in the same cache.
    #[tokio::test(start_paused = true)]
    async fn lookups_of_the_server_use_and_keep_expired_answers() {
        let bench = bench(|_| {});
        bench.ask("example.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Refuse);
        bench.router.set(Behavior::Refuse);
        assert_eq!(bench.resolver.addresses("example.com").await.len(), 1, "during an outage");
        // Forgotten, so that the next lookup waits for what the upstreams say.
        tokio::time::sleep(RETRY_WAITING_AFTER).await;
        for server in [&bench.main, &bench.router] {
            server.set(Behavior::Code { code: rcode::SERVFAIL, after_ms: 10 });
        }
        assert_eq!(bench.resolver.addresses("example.com").await.len(), 1, "upstreams that say SERVFAIL");
        let answer = bench.ask("example.com", qtype::A).await;
        assert_eq!((answer.addresses().len(), answer.ttl), (1, STALE_TTL), "the answer for a client");
        bench.main.set(Behavior::Bogus);
        let none: [IpAddr; 0] = [];
        assert_eq!(bench.resolver.addresses("example.com").await, none, "after a forged answer");
    }

    #[tokio::test(start_paused = true)]
    async fn expired_answers_help_when_too_many_queries_wait() {
        let bench = bench(|c| c.limits.inflight = 1);
        bench.ask("example.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Silent);
        let query = Query::new("other.com".parse().unwrap(), qtype::A);
        let first = bench.start(&query.encode(1, false));
        assert!(matches!(first, Step::Wait(_)), "the only query that may wait");
        let answer = bench.ask("example.com", qtype::A).await;
        assert_eq!((answer.addresses().len(), answer.ttl), (1, STALE_TTL));
        assert_eq!(bench.last_outcome(), Outcome::Stale);
        assert_eq!(bench.ask("unknown.com", qtype::A).await.code, rcode::SERVFAIL);
    }

    #[tokio::test(start_paused = true)]
    async fn lookups_of_the_server_refresh_popular_names() {
        let bench = bench(|c| c.dns.block_ipv6 = true);
        for _ in 0..5 {
            bench.ask("example.com", qtype::A).await;
        }
        tokio::time::sleep(Duration::from_secs(290)).await;
        // The cache asks for a refresh only once, so this lookup has to start it.
        assert_eq!(bench.resolver.addresses("example.com").await.len(), 1);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(bench.main.received(), 2, "queries to the upstream");
        assert!(bench.ask("example.com", qtype::A).await.ttl > 290, "the refreshed answer");
    }

    #[tokio::test(start_paused = true)]
    async fn bogus_answers_fail_even_with_a_stale_copy() {
        let bench = bench(|_| {});
        bench.ask("example.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Bogus);
        assert_eq!(bench.ask("example.com", qtype::A).await.code, rcode::SERVFAIL);
        assert_eq!(bench.router.received(), 0);
    }

    /// Not every upstream says why it answers with SERVFAIL.
    #[tokio::test(start_paused = true)]
    async fn servfail_after_a_failed_validation_hides_the_stale_copy() {
        let bench = bench(|_| {});
        bench.ask("example.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Unverified);
        let answer = bench.ask("example.com", qtype::A).await;
        assert_eq!((answer.code, answer.addresses().len()), (rcode::SERVFAIL, 0));
        let none: [IpAddr; 0] = [];
        assert_eq!(bench.resolver.addresses("example.com").await, none, "for the server itself");

        // Without a copy to protect, there is nothing to find out.
        let before = bench.main.received();
        assert_eq!(bench.ask("unknown.com", qtype::A).await.code, rcode::SERVFAIL);
        assert_eq!(bench.main.received() - before, 1, "queries for a name without a copy");
    }

    #[tokio::test(start_paused = true)]
    async fn local_names_never_leak() {
        let bench = bench(|_| {});
        for name in
            ["printer", "nas.lan", "x.home.arpa", "1.1.168.192.in-addr.arpa", "1.0.0.127.in-addr.arpa"]
        {
            let qtype = if name.ends_with(".arpa") && name != "x.home.arpa" { qtype::PTR } else { qtype::A };
            assert_eq!(bench.ask(name, qtype).await.code, rcode::NXDOMAIN, "{name}");
        }
        // Names below a private zone, such as those of service discovery, and the zones themselves.
        for (name, qtype) in [
            ("lb._dns-sd._udp.0.1.168.192.in-addr.arpa", qtype::PTR),
            ("1.168.192.in-addr.arpa", qtype::SOA),
            ("10.in-addr.arpa", qtype::NS),
            ("b._dns-sd._udp.31.172.in-addr.arpa", qtype::PTR),
            ("d.f.ip6.arpa", qtype::SOA),
            ("lb._dns-sd._udp.8.e.f.ip6.arpa", qtype::PTR),
            ("printer", qtype::HTTPS),
            ("printer", qtype::SVCB),
        ] {
            assert_eq!(bench.ask(name, qtype).await.code, rcode::NXDOMAIN, "{name}");
        }
        assert_eq!(bench.main.received() + bench.router.received(), 0, "queries that left this network");
        assert_eq!(bench.address("localhost").await, "127.0.0.1");
        for (name, qtype) in [
            ("172.in-addr.arpa", qtype::SOA),
            ("192.in-addr.arpa", qtype::NS),
            ("f.ip6.arpa", qtype::SOA),
            ("com", qtype::NS),
            ("com", qtype::DS),
            ("com", qtype::DNSKEY),
        ] {
            bench.ask(name, qtype).await;
            assert_eq!(bench.last_outcome(), Outcome::Forwarded, "{name}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn names_of_addresses_come_from_the_servers_of_a_route_only() {
        // `tv.lan` in the form of the wire.
        const NAME: Behavior = Behavior::Records(&[(qtype::PTR, b"\x02tv\x03lan\0")]);
        let bench = bench(|c| {
            c.dns.route = vec![RouteConfig {
                domains: vec!["168.192.in-addr.arpa".into(), "d.f.ip6.arpa".into()],
                pool: "router".into(),
                fallback: Some("main".into()),
            }];
            c.dns.record = vec![record("nas.lan", "192.168.1.9"), record("*.apps.lan", "192.168.1.8")];
        });
        bench.main.set(NAME);
        bench.router.set(NAME);
        let look_up = async |address: &str| {
            let (name, ttl) = bench.resolver.reverse_lookup(address.parse().unwrap()).await;
            (name.map(|name| name.as_str().to_owned()), ttl)
        };
        for address in ["10.0.0.5", "172.16.0.5", "fe80::5", "127.0.0.1", "9.9.9.9", "2001:db8::5"] {
            assert_eq!(look_up(address).await, (None, 0), "{address}, without a route");
        }
        assert_eq!(bench.router.received(), 0, "queries to the router without a route");
        for address in ["192.168.1.5", "::ffff:192.168.1.5", "fd00::5"] {
            assert_eq!(look_up(address).await, (Some("tv.lan".into()), 300), "{address}");
        }
        bench.router.set(Behavior::Refuse);
        assert_eq!(look_up("192.168.1.5").await, (None, 0), "expected: no fallback");
        bench.router.set(Behavior::Silent);
        assert_eq!(look_up("192.168.1.5").await, (None, 0), "expected: no fallback");
        assert_eq!(bench.main.received(), 0, "queries that left this network");
        assert!(bench.observer.0.lock().unwrap().is_empty(), "lookups of the server in the log");

        let recorded = |address: &str| bench.resolver.recorded_name(address.parse().unwrap());
        assert_eq!(recorded("192.168.1.9").unwrap().as_str(), "nas.lan");
        assert_eq!(recorded("::ffff:192.168.1.9").unwrap().as_str(), "nas.lan");
        assert!(recorded("192.168.1.8").is_none(), "the parent of a wildcard is no name of its address");
    }

    #[tokio::test(start_paused = true)]
    async fn clients_do_not_discover_the_resolver_of_an_upstream() {
        let bench = bench(|_| {});
        for name in ["_dns.resolver.arpa", "resolver.arpa", "_DNS.Resolver.ARPA"] {
            let answer = bench.ask(name, qtype::SVCB).await;
            assert_eq!((answer.code, bench.last_outcome()), (rcode::NOERROR, Outcome::Local), "{name}");
        }
        assert_eq!(bench.main.received(), 0, "queries that reached the upstream");
        bench.ask("notresolver.arpa", qtype::SVCB).await;
        assert_eq!(bench.main.received(), 1, "queries for another name");
    }

    #[tokio::test(start_paused = true)]
    async fn routes_send_names_to_their_pool() {
        let bench = bench(|c| {
            c.dns.route = vec![RouteConfig {
                domains: vec!["lan".into(), "168.192.in-addr.arpa".into()],
                pool: "router".into(),
                fallback: Some("none".into()),
            }];
        });
        assert_eq!(bench.address("nas.lan").await, "10.0.0.2");
        assert_eq!(bench.ask("1.1.168.192.in-addr.arpa", qtype::PTR).await.code, rcode::NOERROR);
        bench.router.set(Behavior::Refuse);
        assert_eq!(bench.ask("other.lan", qtype::A).await.code, rcode::SERVFAIL);
        assert_eq!(bench.main.received(), 0, "fallback none must not leak");
    }

    #[tokio::test(start_paused = true)]
    async fn records_aliases_wildcards_and_reverse() {
        let bench = bench(|c| {
            c.dns.record = vec![
                record("nas.lan", "192.168.1.2"),
                record("*.apps.lan", "192.168.1.3"),
                record("files.lan", "nas.lan"),
                record("search.lan", "www.example.com"),
            ];
        });
        assert_eq!(bench.address("nas.lan").await, "192.168.1.2");
        assert_eq!(bench.address("a.b.apps.lan").await, "192.168.1.3");
        assert_eq!(bench.address("files.lan").await, "192.168.1.2");
        assert_eq!(bench.address("search.lan").await, "10.0.0.1");
        assert_eq!(bench.ask("nas.lan", qtype::AAAA).await.code, rcode::NOERROR);
        let reverse = bench.ask("2.1.168.192.in-addr.arpa", qtype::PTR).await;
        assert_eq!(reverse.code, rcode::NOERROR);
        assert!(reverse.message.windows(4).any(|w| w == b"\x03nas"));
        for name in ["nas.lan", "files.lan"] {
            let addresses = bench.resolver.addresses(name).await;
            assert_eq!(addresses, ["192.168.1.2".parse::<IpAddr>().unwrap()], "{name}");
        }
    }

    /// The page that checks a name and the proxy say the same.
    #[tokio::test(start_paused = true)]
    async fn a_record_that_leads_to_an_upstream_name_wins_over_a_block() {
        let bench = bench(|c| c.dns.record = vec![record("own.ads.com", "www.example.com")]);
        assert_eq!(bench.address("own.ads.com").await, "10.0.0.1");
        assert_eq!(bench.address("other.ads.com").await, "0.0.0.0");
        let (filter, who) = (bench.resolver.filter(), bench.resolver.identify(CLIENT.parse().unwrap()));
        assert_eq!(bench.resolver.decide_host(&filter, who, "own.ads.com"), Verdict::Default);
    }

    #[tokio::test(start_paused = true)]
    async fn records_hide_only_addresses() {
        let bench = bench(|c| {
            c.dns.record = vec![
                record("home.example.com", "192.168.1.2"),
                record("files.example.com", "home.example.com"),
                record("*.apps.example.com", "192.168.1.3"),
                record("nas.lan", "192.168.1.2"),
            ];
        });
        let names = ["home.example.com", "files.example.com", "a.apps.example.com"];
        for name in names {
            for qtype in [qtype::HTTPS, qtype::SVCB] {
                let answer = bench.ask(name, qtype).await;
                assert_eq!((answer.code, bench.last_outcome()), (rcode::NOERROR, Outcome::Local), "{name}");
            }
        }
        assert_eq!(bench.main.received(), 0, "address types that reached the upstream");
        for name in names {
            for qtype in [qtype::MX, qtype::TXT] {
                bench.ask(name, qtype).await;
                assert_eq!(bench.last_outcome(), Outcome::Forwarded, "{name} {}", wire::type_name(qtype));
            }
        }
        let code = async |name: &str, qtype| wire::code_name(bench.ask(name, qtype).await.code);
        assert_eq!(code("nas.lan", qtype::MX).await, "NOERROR", "a local name");
        assert_eq!(bench.last_outcome(), Outcome::Local);
    }

    /// A record says that its name exists, whatever the upstreams know.
    #[tokio::test(start_paused = true)]
    async fn names_with_a_record_always_exist() {
        let bench = bench(|c| {
            c.dns.block.mode = BlockMode::Nxdomain;
            c.dns.record = vec![
                record("home.example.com", "192.168.1.2"),
                record("search.lan", "gone.example.com"),
                record("files.lan", "gone.lan"),
                record("ads.com", "192.168.1.2"),
            ];
        });
        bench.main.set(Behavior::Code { code: rcode::NXDOMAIN, after_ms: 10 });
        for (name, qtype) in [
            ("home.example.com", qtype::MX),
            ("search.lan", qtype::A),
            ("files.lan", qtype::A),
            ("ads.com", qtype::MX),
        ] {
            for attempt in ["first", "second"] {
                let code = wire::code_name(bench.ask(name, qtype).await.code);
                assert_eq!(code, "NOERROR", "{attempt} answer for {name}");
            }
        }
        assert_eq!(bench.ask("other.example.com", qtype::MX).await.code, rcode::NXDOMAIN);
    }

    /// A public upstream has no business with the name of a machine here.
    #[tokio::test(start_paused = true)]
    async fn records_without_a_dot_keep_their_other_types_local() {
        let bench = bench(|c| {
            c.dns.record = vec![record("nas", "192.168.1.2"), record("box", "192.168.1.3")];
            c.dns.route =
                vec![RouteConfig { domains: vec!["box".into()], pool: "router".into(), fallback: None }];
        });
        for qtype in [qtype::TXT, qtype::MX, qtype::SRV] {
            let code = wire::code_name(bench.ask("nas", qtype).await.code);
            assert_eq!(
                (code, bench.last_outcome()),
                ("NOERROR", Outcome::Local),
                "{}",
                wire::type_name(qtype)
            );
        }
        assert_eq!(bench.main.received() + bench.router.received(), 0, "queries that left for an upstream");
        bench.ask("box", qtype::TXT).await;
        assert_eq!((bench.main.received(), bench.router.received()), (0, 1), "a route that names the label");
    }

    #[tokio::test(start_paused = true)]
    async fn wildcard_records_do_not_name_their_address() {
        let bench = bench(|c| c.dns.record = vec![record("*.apps.lan", "192.168.1.3")]);
        let answer = bench.ask("3.1.168.192.in-addr.arpa", qtype::PTR).await;
        assert_eq!(wire::code_name(answer.code), "NXDOMAIN", "reverse lookup of a wildcard address");
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_ipv6_takes_the_hints_with_it() {
        // mandatory=alpn,ipv6hint; alpn=h2; ipv4hint=9.9.9.9; ipv6hint=fd00::1
        const DATA: &[u8] = &[
            0, 1, 0, 0, 0, 0, 4, 0, 1, 0, 6, 0, 1, 0, 3, 2, b'h', b'2', 0, 4, 0, 4, 9, 9, 9, 9, 0, 6, 0, 16,
            0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        for (is_blocked, hints) in [(false, 2), (true, 1)] {
            let bench = bench(|c| c.dns.block_ipv6 = is_blocked);
            bench.main.set(Behavior::Records(&[(qtype::HTTPS, DATA), (qtype::SVCB, DATA)]));
            for qtype in [qtype::HTTPS, qtype::SVCB] {
                // The second answer comes from the cache.
                for attempt in ["first", "second"] {
                    let answer = bench.ask("example.com", qtype).await;
                    let received = wire::address_hints(&answer.message);
                    assert_eq!(received.len(), hints, "{attempt}, blocked: {is_blocked}: {received:?}");
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn answers_mention_http3_only_to_devices_that_can_use_it() {
        // alpn=h3,h2 and alpn=h2.
        const BOTH: &[u8] = &[0, 1, 0, 0, 1, 0, 6, 2, b'h', b'3', 2, b'h', b'2'];
        const HTTP2: &[u8] = &[0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2'];
        for (network, level, expected) in [
            ("192.168.1.0/24", Level::Connection, HTTP2),
            ("192.168.1.0/24", Level::Inspect, HTTP2),
            ("192.168.1.0/24", Level::Dns, BOTH),
            ("192.168.2.0/24", Level::Connection, BOTH),
        ] {
            let bench = bench(|c| {
                c.proxy.enabled = true;
                c.device = vec![DeviceConfig {
                    id: "pc".into(),
                    matches: vec![CLIENT.into()],
                    level: Some(level),
                    ..DeviceConfig::default()
                }];
            });
            bench.resolver.set_redirected(&[network.parse().unwrap()]);
            bench.main.set(Behavior::Records(&[(qtype::HTTPS, BOTH)]));
            // The second answer comes from the cache.
            for attempt in ["first", "second"] {
                let message = bench.ask("example.com", qtype::HTTPS).await.message;
                let record = wire::Records::new(&message).unwrap().next().unwrap().unwrap();
                let received = &message[record.data..record.end];
                assert_eq!(received, expected, "{attempt}, redirected: {network}, {level:?}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn names_with_spaces_and_utf8_are_resolved_and_blocked() {
        let bench = bench(|_| {});
        for (name, expected) in [("my printer.example.com", "10.0.0.1"), ("caf\u{e9}.ads.com", "0.0.0.0")] {
            assert_eq!(bench.address(name).await, expected, "{name}");
        }
        assert_eq!(bench.observer.0.lock().unwrap()[1], ("caf\u{e9}.ads.com".into(), Outcome::Blocked));
    }

    #[tokio::test(start_paused = true)]
    async fn public_names_cannot_lead_to_the_local_network() {
        const V6: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        // Priority 1, no other name, and a hint: ipv4hint=192.168.1.1.
        const HINT: [u8; 11] = [0, 1, 0, 0, 4, 0, 4, 192, 168, 1, 1];
        type Records = &'static [(u16, &'static [u8])];
        const CASES: [(u16, Records); 4] = [
            (qtype::A, &[(qtype::A, &[192, 168, 1, 1])]),
            // One public address does not make the other harmless.
            (qtype::A, &[(qtype::A, &[9, 9, 9, 9]), (qtype::A, &[0, 0, 0, 0])]),
            (qtype::AAAA, &[(qtype::AAAA, &V6)]),
            (qtype::HTTPS, &[(qtype::HTTPS, &HINT)]),
        ];
        for (qtype, records) in CASES {
            for is_protected in [false, true] {
                let bench = bench(|c| c.dns.rebind_protection = is_protected);
                bench.main.set(Behavior::Records(records));
                // The second answer comes from the cache.
                for wanted in [Outcome::Forwarded, Outcome::Cached] {
                    let answer = bench.ask("evil.com", qtype).await;
                    let received =
                        wire::addresses(&answer.message).len() + wire::address_hints(&answer.message).len();
                    let expected = if is_protected { (0, Outcome::Blocked) } else { (records.len(), wanted) };
                    assert_eq!((received, bench.last_outcome()), expected, "{records:?}");
                    assert_eq!(answer.code, rcode::NOERROR);
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rebind_protection_leaves_public_and_chosen_names_alone() {
        let bench = bench(|c| {
            c.dns.rebind_protection = true;
            c.dns.rebind_exceptions = vec!["Plex.direct".into()];
            c.dns.record = vec![record("nas.example", "192.168.1.2"), record("cloud.example", "dyn.example")];
            c.dns.route = vec![RouteConfig {
                domains: vec!["corp.example".into()],
                pool: "router".into(),
                fallback: None,
            }];
        });
        // The fakes answer with 10.0.0.1 and 10.0.0.2.
        assert_eq!(bench.address("evil.com").await, "NOERROR");
        assert_eq!(bench.address("notplex.direct").await, "NOERROR");
        assert_eq!(bench.address("a.plex.direct").await, "10.0.0.1");
        assert_eq!(bench.address("wiki.corp.example").await, "10.0.0.2");
        assert_eq!(bench.address("nas.example").await, "192.168.1.2");
        assert_eq!(bench.address("cloud.example").await, "10.0.0.1");
        bench.resolver.pause(60);
        assert_eq!(bench.address("evil.com").await, "NOERROR", "a pause is only for blocking");

        // The proxy resolves names for its clients.
        let address = |text: &str| text.parse::<IpAddr>().unwrap();
        let resolver = &bench.resolver;
        let (filter, who) = (resolver.filter(), resolver.identify(address(CLIENT)));
        let for_client = async |host: &str| resolver.addresses_for_client(&filter, who, host).await;
        let refused = Err((Verdict::Rebinding(address("10.0.0.1")), "evil.com".into()));
        assert_eq!(for_client("evil.com").await, refused);
        for (host, expected) in [("a.plex.direct", "10.0.0.1"), ("10.0.0.7", "10.0.0.7")] {
            assert_eq!(for_client(host).await, Ok(vec![address(expected)]), "{host}");
        }
        assert_eq!(resolver.addresses("evil.com").await, [address("10.0.0.1")], "for the server itself");

        bench.main.set(Behavior::Records(&[(qtype::A, &[9, 9, 9, 9])]));
        assert_eq!(bench.address("public.com").await, "9.9.9.9");
    }

    #[tokio::test(start_paused = true)]
    async fn firefox_and_private_relay_have_settings_of_their_own() {
        for (firefox, relay) in [(true, true), (true, false), (false, true), (false, false)] {
            let bench = bench(|c| {
                c.dns.keep_browsers_local = firefox;
                c.dns.block_private_relay = relay;
            });
            for (name, is_refused) in
                [(FIREFOX_CANARY, firefox), (PRIVATE_RELAY[0], relay), (PRIVATE_RELAY[1], relay)]
            {
                let expected = if is_refused { rcode::NXDOMAIN } else { rcode::NOERROR };
                assert_eq!(bench.ask(name, qtype::A).await.code, expected, "{name}, {firefox}, {relay}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn canaries_and_ipv6_blocking() {
        let bench = bench(|c| c.dns.block_ipv6 = true);
        assert_eq!(bench.ask("use-application-dns.net", qtype::A).await.code, rcode::NXDOMAIN);
        let answer = bench.ask("example.com", qtype::AAAA).await;
        assert_eq!((answer.code, answer.addresses().len()), (rcode::NOERROR, 0));
        assert_eq!(bench.main.received(), 0);
    }

    /// The tablet has every setting other than the network, in one family of
    /// addresses as in the other. All answers come from one cache.
    #[tokio::test(start_paused = true)]
    async fn a_policy_can_answer_its_devices_differently() {
        // alpn=h2; ipv4hint=9.9.9.9; ipv6hint=2001:db8::1
        const HINTS: &[u8] = &[
            0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 4, 0, 4, 9, 9, 9, 9, 0, 6, 0, 16, 0x20, 1, 0x0d, 0xb8, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        const IPV6: &[u8] = &[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        const RECORDS: &[(u16, &[u8])] =
            &[(qtype::A, &[9, 9, 9, 9]), (qtype::AAAA, IPV6), (qtype::HTTPS, HINTS)];
        // Whether the policy or the network has the settings that take away more.
        for is_stricter in [true, false] {
            let bench = bench(|c| {
                c.dns.block_ipv6 = !is_stricter;
                c.dns.block_private_relay = !is_stricter;
                c.dns.block.mode = if is_stricter { BlockMode::Null } else { BlockMode::Nxdomain };
                c.policy = vec![ampulex_protocol::config::PolicyConfig {
                    name: "kids".into(),
                    block_ipv6: Some(is_stricter),
                    block_private_relay: Some(is_stricter),
                    block_mode: Some(if is_stricter { BlockMode::Nxdomain } else { BlockMode::Null }),
                    ..Default::default()
                }];
                c.device = vec![DeviceConfig {
                    id: "tablet".into(),
                    matches: vec!["192.168.1.9".into(), "fd00::9".into()],
                    policy: "kids".into(),
                    ..Default::default()
                }];
            });
            bench.main.set(Behavior::Records(RECORDS));
            for (client, is_tablet) in
                [("192.168.1.9", true), ("192.168.1.8", false), ("fd00::9", true), ("fd00::8", false)]
            {
                let is_strict = is_tablet == is_stricter;
                let ask = async |name, qtype| bench.ask_from(client, name, qtype).await.unwrap();
                let blocked = if is_strict { rcode::NXDOMAIN } else { rcode::NOERROR };
                assert_eq!(ask("ads.com", qtype::A).await.code, blocked, "blocked name for {client}");
                let relay = ask(PRIVATE_RELAY[0], qtype::A).await.code;
                assert_eq!(relay, blocked, "Private Relay for {client}");
                let families = if is_strict { 1 } else { 2 };
                let ipv6 = ask("example.com", qtype::AAAA).await.addresses().len();
                assert_eq!(ipv6, families - 1, "IPv6 addresses for {client}");
                let hints = wire::address_hints(&ask("example.com", qtype::HTTPS).await.message);
                assert_eq!(hints.len(), families, "hints for {client}: {hints:?}");
                let filter = bench.resolver.filter();
                let who = bench.resolver.identify(client.parse().unwrap());
                let proxied = bench.resolver.addresses_for_client(&filter, who, "example.com").await.unwrap();
                assert_eq!(proxied.len(), families, "addresses for the proxy of {client}: {proxied:?}");
            }
            // One each of A, AAAA and HTTPS, and A for a name of Private Relay.
            assert_eq!(bench.main.received(), 4, "queries to the upstream");
        }
    }

    /// In the policy "kids" with safe search, by IPv4 and by IPv6.
    const CHILD: [&str; 2] = ["192.168.1.9", "fd00::9"];
    const SAFE_GOOGLE: &str = "forcesafesearch.google.com";

    fn safe_search_bench(change: impl FnOnce(&mut Config)) -> Bench {
        bench(|c| {
            c.policy = vec![ampulex_protocol::config::PolicyConfig {
                name: "kids".into(),
                safe_search: true,
                youtube: Some(ampulex_protocol::config::YoutubeMode::Moderate),
                ..Default::default()
            }];
            c.device = vec![DeviceConfig {
                id: "tablet".into(),
                matches: CHILD.map(Into::into).into(),
                policy: "kids".into(),
                ..Default::default()
            }];
            change(c);
        })
    }

    impl Bench {
        fn last_safe_name(&self) -> Option<&'static str> {
            match *self.observer.1.lock().unwrap() {
                Some(Verdict::SafeSearch { name, .. }) => Some(name),
                _ => None,
            }
        }

        /// The addresses that the proxy uses for a client.
        async fn proxied(&self, client: &str, host: &str) -> Result<Vec<IpAddr>, Verdict> {
            let who = self.resolver.identify(client.parse().unwrap());
            let found = self.resolver.addresses_for_client(&self.resolver.filter(), who, host).await;
            found.map_err(|(verdict, _)| verdict)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn safe_search_gives_the_addresses_of_the_safe_name() {
        const USUAL: &[(u16, &[u8])] = &[(qtype::A, &[9, 9, 9, 9]), (qtype::AAAA, &[0x20; 16])];
        const SAFE: &[(u16, &[u8])] = &[(qtype::A, &[8, 8, 8, 8]), (qtype::AAAA, &[0x26; 16])];
        for (host, safe_name) in
            [("www.google.com", SAFE_GOOGLE), ("www.youtube.com", "restrictmoderate.youtube.com")]
        {
            let bench = safe_search_bench(|_| {});
            let ask = async |client, name, qtype| {
                let answer = bench.ask_from(client, name, qtype).await.unwrap();
                assert_eq!(answer.code, rcode::NOERROR, "{name} for {client}");
                answer.addresses()
            };
            for (qtype, usual, safe) in [
                (qtype::A, "9.9.9.9", "8.8.8.8"),
                (
                    qtype::AAAA,
                    "2020:2020:2020:2020:2020:2020:2020:2020",
                    "2626:2626:2626:2626:2626:2626:2626:2626",
                ),
            ] {
                let (usual, safe): (IpAddr, IpAddr) = (usual.parse().unwrap(), safe.parse().unwrap());
                bench.main.set(Behavior::Records(USUAL));
                assert_eq!(ask(CLIENT, host, qtype).await, [usual], "{host} without safe search");
                assert_eq!(bench.last_safe_name(), None);
                bench.main.set(Behavior::Records(SAFE));
                for (client, outcome) in [(CHILD[0], Outcome::Forwarded), (CHILD[1], Outcome::Cached)] {
                    assert_eq!(ask(client, host, qtype).await, [safe], "{host} for {client}");
                    assert_eq!((bench.last_outcome(), bench.last_safe_name()), (outcome, Some(safe_name)));
                }
                // Everybody shares the answer under its own name.
                assert_eq!(ask(CLIENT, safe_name, qtype).await, [safe]);
                assert_eq!(bench.last_outcome(), Outcome::Cached, "{safe_name}");
                assert_eq!(ask(CLIENT, host, qtype).await, [usual], "{host} without safe search, again");
            }
            let both = |v6: &str, v4: &str| Ok(vec![v6.parse().unwrap(), v4.parse().unwrap()]);
            for client in CHILD {
                let expected = both("2626:2626:2626:2626:2626:2626:2626:2626", "8.8.8.8");
                assert_eq!(bench.proxied(client, host).await, expected, "the proxy for {client}");
            }
            let expected = both("2020:2020:2020:2020:2020:2020:2020:2020", "9.9.9.9");
            assert_eq!(bench.proxied(CLIENT, host).await, expected, "the proxy without safe search");
            assert_eq!(bench.main.received(), 4, "A and AAAA of two names");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn safe_search_leaves_no_way_past_it_in_other_types() {
        let bench = safe_search_bench(|_| {});
        for client in CHILD {
            for qtype in [qtype::HTTPS, qtype::SVCB] {
                let answer = bench.ask_from(client, "www.google.com", qtype).await.unwrap();
                // The number of answers in the header.
                let got = (answer.code, &answer.message[6..8]);
                assert_eq!(got, (rcode::NOERROR, &[0, 0][..]), "{}", wire::type_name(qtype));
                assert_eq!(bench.last_safe_name(), Some(SAFE_GOOGLE));
            }
            let alias = bench.ask_from(client, "www.google.com", qtype::CNAME).await.unwrap();
            assert!(alias.message.windows(16).any(|part| part == b"\x0fforcesafesearch"), "{alias:?}");
        }
        assert_eq!(bench.main.received(), 0, "types for connecting that reached the upstream");
        bench.ask_from(CHILD[0], "www.google.com", qtype::MX).await.unwrap();
        assert_eq!((bench.last_outcome(), bench.last_safe_name()), (Outcome::Forwarded, None));
    }

    #[tokio::test(start_paused = true)]
    async fn without_the_safe_name_the_query_fails() {
        let bench = safe_search_bench(|_| {});
        // The usual answer is at hand.
        assert_eq!(bench.address("www.google.com").await, "10.0.0.1");
        for (behavior, code) in [
            (Behavior::Code { code: rcode::NXDOMAIN, after_ms: 1 }, rcode::NXDOMAIN),
            (Behavior::Code { code: rcode::SERVFAIL, after_ms: 1 }, rcode::SERVFAIL),
            (Behavior::Refuse, rcode::SERVFAIL),
            (Behavior::Bogus, rcode::SERVFAIL),
        ] {
            bench.resolver.flush_cache();
            bench.main.set(Behavior::Reply { after_ms: 1 });
            assert_eq!(bench.address("www.google.com").await, "10.0.0.1");
            let case = format!("{behavior:?}");
            bench.main.set(behavior);
            for client in CHILD {
                let answer = bench.ask_from(client, "www.google.com", qtype::A).await.unwrap();
                assert_eq!((answer.code, answer.addresses().len()), (code, 0), "{case}, {client}");
                assert_eq!(bench.last_safe_name(), Some(SAFE_GOOGLE), "{case}, {client}");
                assert_eq!(bench.proxied(client, "www.google.com").await, Ok(vec![]), "{case}, {client}");
            }
            assert_eq!(bench.address("www.google.com").await, "10.0.0.1", "{case}, without safe search");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_answer_for_safe_search_is_that_of_the_safe_name() {
        const SAFE: &[(u16, &[u8])] = &[(qtype::A, &[8, 8, 8, 8])];
        let bench = safe_search_bench(|c| c.dns.cache.max_ttl = 60);
        bench.address("www.google.com").await;
        bench.main.set(Behavior::Records(SAFE));
        bench.ask_from(CHILD[0], "www.google.com", qtype::A).await.unwrap();
        tokio::time::advance(Duration::from_secs(90)).await;
        bench.main.set(Behavior::Refuse);
        let answer = bench.ask_from(CHILD[0], "www.google.com", qtype::A).await.unwrap();
        assert_eq!(answer.addresses(), ["8.8.8.8".parse::<IpAddr>().unwrap()]);
        assert_eq!((bench.last_outcome(), bench.last_safe_name()), (Outcome::Stale, Some(SAFE_GOOGLE)));
        assert_eq!(bench.address("www.google.com").await, "10.0.0.1", "without safe search");
    }

    #[tokio::test(start_paused = true)]
    async fn blocking_and_own_records_come_before_safe_search() {
        let bench = safe_search_bench(|c| {
            c.filter.rules = vec!["||www.bing.com^".into(), "@@||duckduckgo.com^".into()];
            c.dns.record = vec![
                record("www.ecosia.org", "192.168.1.2"),
                record("pixabay.com", "other.example"),
                record("safesearch.brave.com", "192.168.1.3"),
                record(SAFE_GOOGLE, "google.example"),
            ];
        });
        for client in CHILD {
            for (name, expected, safe_name) in [
                ("www.bing.com", "0.0.0.0", None),
                ("duckduckgo.com", "10.0.0.1", Some("safe.duckduckgo.com")),
                ("www.ecosia.org", "192.168.1.2", None),
                ("pixabay.com", "10.0.0.1", None),
                // Records also count for where safe search leads.
                ("search.brave.com", "192.168.1.3", Some("safesearch.brave.com")),
                ("www.google.com", "10.0.0.1", Some(SAFE_GOOGLE)),
            ] {
                let answer = bench.ask_from(client, name, qtype::A).await.unwrap();
                let got = (answer.addresses()[0].to_string(), bench.last_safe_name());
                assert_eq!(got, (expected.into(), safe_name), "{name} for {client}");
            }
            for qtype in [qtype::HTTPS, qtype::CNAME] {
                bench.ask_from(client, "www.bing.com", qtype).await.unwrap();
                assert_eq!(bench.last_outcome(), Outcome::Blocked, "{}", wire::type_name(qtype));
            }
            assert!(bench.proxied(client, "www.bing.com").await.unwrap_err().is_blocked());
            let brave = bench.proxied(client, "search.brave.com").await;
            assert_eq!(brave, Ok(vec!["192.168.1.3".parse().unwrap()]));
        }
        bench.ask(SAFE_GOOGLE, qtype::A).await;
        assert_eq!(bench.ask("google.example", qtype::A).await.addresses().len(), 1);
        assert_eq!(bench.last_outcome(), Outcome::Cached, "the name that the record leads to");
    }

    #[tokio::test(start_paused = true)]
    async fn safe_search_does_not_depend_on_blocking() {
        let safe_name = async |bench: &Bench| {
            bench.ask_from(CHILD[0], "www.google.com", qtype::A).await.unwrap();
            bench.last_safe_name()
        };
        let paused = safe_search_bench(|_| {});
        paused.resolver.pause(60);
        assert_eq!(safe_name(&paused).await, Some(SAFE_GOOGLE), "during a pause");
        let unblocked = safe_search_bench(|c| c.policy[0].blocking = false);
        assert_eq!(safe_name(&unblocked).await, Some(SAFE_GOOGLE), "with blocking = false");
        let disabled = Filter {
            policy: PolicyEngine::new(&Config {
                policy: vec![ampulex_protocol::config::PolicyConfig {
                    name: "default".into(),
                    safe_search: true,
                    ..Default::default()
                }],
                ..Config::default()
            }),
            rules: DomainRules::default(),
            enabled: false,
        };
        unblocked.resolver.set_filter(disabled);
        assert_eq!(safe_name(&unblocked).await, Some(SAFE_GOOGLE), "with the filter off");
        let everybody = unblocked.resolver.identify(CLIENT.parse().unwrap());
        let filter = unblocked.resolver.filter();
        let found = unblocked.resolver.safe_name(&filter, everybody, "www.google.com");
        assert_eq!(found, Some(SAFE_GOOGLE), "the policy default is for every device");
    }

    #[tokio::test(start_paused = true)]
    async fn answers_of_safe_search_pass_the_usual_checks() {
        // The fake answers with 10.0.0.1.
        let bench = safe_search_bench(|c| {
            c.dns.rebind_protection = true;
            c.policy[0].block_ipv6 = Some(true);
        });
        for client in CHILD {
            let answer = bench.ask_from(client, "www.google.com", qtype::A).await.unwrap();
            assert_eq!((answer.code, answer.addresses().len()), (rcode::NOERROR, 0), "rebinding, {client}");
            assert_eq!(bench.last_outcome(), Outcome::Blocked, "{client}");
            let refused = bench.proxied(client, "www.google.com").await;
            assert_eq!(refused, Err(Verdict::Rebinding("10.0.0.1".parse().unwrap())), "{client}");
            let answer = bench.ask_from(client, "www.google.com", qtype::AAAA).await.unwrap();
            assert_eq!((answer.code, answer.addresses().len()), (rcode::NOERROR, 0), "IPv6, {client}");
        }
        assert_eq!(bench.main.received(), 1, "AAAA stays here");

        // An exception for the name covers the alias behind the safe name.
        let bench = safe_search_bench(|c| c.filter.rules = vec!["@@||www.bing.com^".into()]);
        bench.main.set(Behavior::Alias { target: "track.ads.com" });
        for (name, outcome) in [("www.google.com", Outcome::Blocked), ("www.bing.com", Outcome::Forwarded)] {
            bench.ask_from(CHILD[0], name, qtype::A).await.unwrap();
            assert_eq!(bench.last_outcome(), outcome, "{name}");
            assert_eq!(bench.proxied(CHILD[0], name).await.is_err(), outcome == Outcome::Blocked, "{name}");
        }
    }

    /// One that is no name would leave the usual address in place.
    #[test]
    fn safe_names_are_names() {
        let mut policy = ampulex_protocol::config::PolicyConfig {
            name: "default".into(),
            safe_search: true,
            ..Default::default()
        };
        use ampulex_protocol::config::YoutubeMode::{Moderate, Strict};
        for mode in [Strict, Moderate] {
            policy.youtube = Some(mode);
            let config = Config { policy: vec![policy.clone()], ..Config::default() };
            let engine = PolicyEngine::new(&config);
            let choices = engine.choices(engine.identify(CLIENT.parse().unwrap(), None));
            for host in [
                "www.google.com",
                "www.bing.com",
                "duckduckgo.com",
                "search.brave.com",
                "www.ecosia.org",
                "pixabay.com",
                "api.qwant.com",
                "yandex.ru",
                "ya.ru",
                "www.youtube.com",
            ] {
                let safe = choices.safe_name(host).unwrap_or_else(|| panic!("{host}: expected a safe name"));
                assert!(safe.parse::<Name>().is_ok(), "{host}: invalid name: {safe}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn trackers_behind_an_alias_are_blocked_for_filtered_devices_only() {
        let bench = bench(|c| {
            c.policy = vec![ampulex_protocol::config::PolicyConfig {
                name: "off".into(),
                blocking: false,
                ..Default::default()
            }];
            c.device = vec![DeviceConfig {
                id: "lab".into(),
                matches: vec!["10.0.0.9".into()],
                policy: "off".into(),
                ..Default::default()
            }];
        });
        bench.main.set(Behavior::Alias { target: "track.ads.com" });
        assert_eq!(bench.address("metrics.shop.com").await, "0.0.0.0");
        assert_eq!(bench.last_outcome(), Outcome::Blocked);
        assert_eq!(bench.address("metrics.shop.com").await, "0.0.0.0", "also from the cache");
        let answer = bench.ask_from("10.0.0.9", "metrics.shop.com", qtype::A).await.unwrap();
        assert_eq!(answer.addresses(), ["10.0.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(bench.main.received(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_tracker_behind_an_alias_that_is_no_text_is_blocked() {
        let bench = bench(|_| {});
        bench.main.set(Behavior::Alias { target: "x\u{1}.ads.com" });
        assert_eq!(bench.address("metrics.shop.com").await, "0.0.0.0");
        assert_eq!(bench.last_outcome(), Outcome::Blocked);
    }

    #[tokio::test(start_paused = true)]
    async fn the_root_is_no_name_of_this_network() {
        let bench = bench(|_| {});
        for rtype in [qtype::A, qtype::AAAA, qtype::HTTPS] {
            let answer = bench.ask(".", rtype).await;
            let got = (wire::code_name(answer.code), bench.last_outcome());
            assert_eq!(got, ("NOERROR", Outcome::Forwarded), "type {rtype}");
        }
        assert_eq!(bench.main.received(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn the_server_waits_for_an_expired_address_no_longer_than_a_client() {
        let bench = bench(|_| {});
        for name in ["one.com", "two.com"] {
            bench.ask(name, qtype::A).await;
        }
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Silent);
        let waited = async |name: &str| {
            let started = tokio::time::Instant::now();
            assert_eq!(
                bench.resolver.addresses(name).await.len(),
                1,
                "{name}: expected: the expired address"
            );
            started.elapsed()
        };
        assert_eq!(waited("one.com").await, STALE_AFTER, "nobody knows about the outage yet");
        // The lookup went on, and has noticed it meanwhile.
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(waited("two.com").await, Duration::ZERO, "in a known outage");
    }

    #[tokio::test(start_paused = true)]
    async fn a_query_does_not_join_one_that_runs_under_other_settings() {
        let bench = bench(|_| {});
        bench.main.set(Behavior::Reply { after_ms: 100 });
        let old = bench.begin("example.com");
        // As `configure` does it, here with another upstream.
        let new = FakeServer::new(3, Behavior::Reply { after_ms: 200 });
        let upstreams = pools(&[(Strategy::Strict, &[&new], None)]);
        bench.resolver.settings.store(Arc::new(Settings::new(&Config::default(), upstreams)));
        bench.resolver.flush_cache();
        let fresh = bench.begin("example.com");
        let is_own = matches!(fresh.1.flight, Some(Flight::Own(_)));
        assert!(is_own, "expected: a resolution of its own | received: joined the old one");
        let address = |answer: Answer| answer.addresses()[0].to_string();
        let both = async {
            let old = address(bench.finish(old).await);
            // The end of the old resolution must leave the new one to be joined.
            let joined = bench.begin("example.com");
            assert!(matches!(joined.1.flight, Some(Flight::Joined(_))), "expected: joins the new one");
            (old, address(bench.finish(joined).await))
        };
        let (fresh, (old, joined)) = tokio::join!(bench.finish(fresh), both);
        assert_eq!([old, address(fresh), joined], ["10.0.0.1", "10.0.0.3", "10.0.0.3"]);
        assert_eq!((bench.main.received(), new.received(), bench.resolver.inflight()), (1, 1, 0));
    }

    /// A bench whose main pool keeps each device on one of two upstreams.
    fn sticky_bench() -> (Bench, [FakeServer; 2]) {
        let bench = bench(|_| {});
        let servers = [1, 2].map(|n| FakeServer::new(n, Behavior::Reply { after_ms: 1 }));
        let upstreams = pools(&[(Strategy::Sticky, &[&servers[0], &servers[1]], None)]);
        bench.resolver.settings.store(Arc::new(Settings::new(&Config::default(), upstreams)));
        (bench, servers)
    }

    /// The upstreams that the clients at `addresses` get, each for a new name.
    async fn upstreams_of(bench: &Bench, addresses: &[String]) -> std::collections::BTreeSet<IpAddr> {
        let mut used = std::collections::BTreeSet::new();
        for (n, client) in addresses.iter().enumerate() {
            let name = format!("name{n}.example.com");
            let answer = bench.ask_from(client, &name, qtype::A).await.unwrap();
            used.extend(answer.addresses());
        }
        used
    }

    #[tokio::test(start_paused = true)]
    async fn sticky_tells_the_devices_of_an_ipv6_network_apart() {
        let (bench, _) = sticky_bench();
        let clients: Vec<_> = (1..=32).map(|n| format!("fd00::{n:x}")).collect();
        let used = upstreams_of(&bench, &clients).await;
        assert_eq!(used.len(), 2, "32 devices of one /64 use {used:?} | expected: both upstreams");
    }

    #[tokio::test(start_paused = true)]
    async fn sticky_knows_a_device_by_its_mac_address() {
        let (bench, _) = sticky_bench();
        let mut clients: Vec<_> = (1..=16).map(|n| format!("fd00:{n:x}::{n:x}")).collect();
        clients.push("192.168.1.7".into());
        let table = clients.iter().map(|client| (client.parse().unwrap(), [2, 0, 0, 0, 0, 7]));
        bench.resolver.set_neighbors(table.collect());
        let used = upstreams_of(&bench, &clients).await;
        assert_eq!(used.len(), 1, "one device uses {used:?} | expected: one upstream");
    }

    #[tokio::test(start_paused = true)]
    async fn a_sticky_pool_asks_for_the_neighbor_table() {
        let missed =
            async |resolver: &Resolver| timeout(Duration::ZERO, resolver.neighbor_missed()).await.is_ok();
        let without = bench(|_| {});
        assert!(!without.resolver.needs_neighbors(), "no MAC match and no sticky pool");
        without.ask("example.com", qtype::A).await;
        assert!(!missed(&without.resolver).await, "asked without a sticky pool");

        let (bench, _) = sticky_bench();
        assert!(bench.resolver.needs_neighbors());
        bench.ask_from("127.0.0.1", "one.example.com", qtype::A).await;
        assert!(!missed(&bench.resolver).await, "asked for this machine");
        bench.ask("two.example.com", qtype::A).await;
        assert!(missed(&bench.resolver).await, "expected: a new table for an unknown client");
    }

    /// The child, by IPv4 and IPv6, and a guest use the pool "router", each by
    /// a policy of its own. A policy with the first pool is as one without.
    fn policy_pool_bench(change: impl FnOnce(&mut Config)) -> Bench {
        safe_search_bench(|c| {
            c.policy[0].pool = Some("router".into());
            for (name, pool, address) in [("guests", "router", GUEST), ("adults", "main", ADULT)] {
                c.policy.push(ampulex_protocol::config::PolicyConfig {
                    name: name.into(),
                    pool: Some(pool.into()),
                    ..Default::default()
                });
                c.device.push(DeviceConfig { policy: name.into(), ..device(name, &[address]) });
            }
            change(c);
        })
    }

    const GUEST: &str = "192.168.1.8";
    const ADULT: &str = "192.168.1.7";

    impl Bench {
        /// The address that a client gets, or the response code, and how the
        /// query ended.
        async fn outcome_for(&self, client: &str, name: &str) -> (String, Outcome) {
            let answer = self.ask_from(client, name, qtype::A).await.unwrap();
            let address = answer.addresses().first().map(ToString::to_string);
            (address.unwrap_or_else(|| wire::code_name(answer.code).into()), self.last_outcome())
        }

        fn received(&self) -> (u64, u64) {
            (self.main.received(), self.router.received())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn policies_with_the_same_pool_share_its_answers_and_no_others() {
        let bench = policy_pool_bench(|_| {});
        let order = [CLIENT, CHILD[0], ADULT, CHILD[1], GUEST, CLIENT];
        for (n, client) in order.into_iter().enumerate() {
            let address = if [CLIENT, ADULT].contains(&client) { "10.0.0.1" } else { "10.0.0.2" };
            let outcome = if n < 2 { Outcome::Forwarded } else { Outcome::Cached };
            assert_eq!(bench.outcome_for(client, "example.com").await, (address.into(), outcome), "{client}");
        }
        assert_eq!(bench.received(), (1, 1), "queries to each pool");
        let (main, router) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        for (client, expected) in [(CLIENT, main), (CHILD[0], router), (CHILD[1], router), (GUEST, router)] {
            assert_eq!(bench.proxied(client, "proxied.com").await, Ok(vec![expected]), "the proxy, {client}");
        }
        assert_eq!(bench.resolver.addresses("server.com").await, [main], "a lookup of the server itself");
    }

    #[tokio::test(start_paused = true)]
    async fn the_policy_default_can_have_a_pool() {
        let bench = bench(|c| {
            c.policy = vec![ampulex_protocol::config::PolicyConfig {
                name: "default".into(),
                pool: Some("router".into()),
                ..Default::default()
            }];
        });
        assert_eq!(bench.address("example.com").await, "10.0.0.2");
        let main: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(bench.resolver.addresses("example.com").await, [main], "the server itself has no policy");
    }

    #[tokio::test(start_paused = true)]
    async fn routes_and_local_names_come_before_the_pool_of_a_policy() {
        let bench = policy_pool_bench(|c| {
            let route = |domain: &str, pool: &str| RouteConfig {
                domains: vec![domain.into()],
                pool: pool.into(),
                fallback: Some("none".into()),
            };
            c.dns.route = vec![route("corp.example", "main"), route("home.example", "router")];
        });
        for (name, address) in [("a.corp.example", "10.0.0.1"), ("a.home.example", "10.0.0.2")] {
            for (client, outcome) in
                [(CHILD[0], Outcome::Forwarded), (CLIENT, Outcome::Cached), (GUEST, Outcome::Cached)]
            {
                assert_eq!(
                    bench.outcome_for(client, name).await,
                    (address.into(), outcome),
                    "{name}, {client}"
                );
            }
        }
        let before = bench.received();
        for name in ["printer", "nas.lan"] {
            let expected = ("NXDOMAIN".into(), Outcome::Local);
            assert_eq!(bench.outcome_for(CHILD[0], name).await, expected, "{name}");
        }
        assert_eq!(bench.received(), before, "queries for names that stay on this network");
    }

    #[tokio::test(start_paused = true)]
    async fn names_that_lead_elsewhere_are_asked_from_the_pool_of_the_policy() {
        let bench = policy_pool_bench(|c| c.dns.record = vec![record("cloud.example", "dyn.example")]);
        for (client, address) in [(CLIENT, "10.0.0.1"), (CHILD[0], "10.0.0.2"), (CHILD[1], "10.0.0.2")] {
            for name in ["cloud.example", "www.google.com"] {
                assert_eq!(bench.outcome_for(client, name).await.0, address, "{name} for {client}");
                let proxied = bench.proxied(client, name).await.unwrap();
                assert_eq!(proxied, [address.parse::<IpAddr>().unwrap()], "{name} for {client}, the proxy");
            }
        }
        assert_eq!(bench.last_safe_name(), Some(SAFE_GOOGLE));
        // Of another device without safe search, but with the same pool.
        let expected = ("10.0.0.2".into(), Outcome::Cached);
        assert_eq!(bench.outcome_for(GUEST, SAFE_GOOGLE).await, expected);
        assert_eq!(bench.outcome_for(CLIENT, SAFE_GOOGLE).await, ("10.0.0.1".into(), Outcome::Forwarded));
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_answer_of_another_pool_is_not_used() {
        let bench = policy_pool_bench(|_| {});
        bench.outcome_for(CLIENT, "example.com").await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.router.set(Behavior::Refuse);
        bench.main.set(Behavior::Refuse);
        let failed = ("SERVFAIL".into(), Outcome::Failed);
        assert_eq!(bench.outcome_for(CHILD[0], "example.com").await, failed);
        assert_eq!(bench.proxied(CHILD[0], "example.com").await, Ok(Vec::new()), "the proxy");
        assert_eq!(bench.outcome_for(CLIENT, "example.com").await, ("10.0.0.1".into(), Outcome::Stale));
    }

    #[tokio::test(start_paused = true)]
    async fn a_query_joins_only_one_to_the_same_pool() {
        let bench = policy_pool_bench(|_| {});
        bench.router.set(Behavior::Reply { after_ms: 10 });
        let ask = |client: &'static str| bench.ask_from(client, "example.com", qtype::A);
        let answers = tokio::join!(ask(CLIENT), ask(CHILD[0]), ask(CHILD[1]), ask(GUEST), ask(ADULT));
        let (client, v4, v6, guest, adult) = answers;
        let addresses =
            [client, v4, v6, guest, adult].map(|answer| answer.unwrap().addresses()[0].to_string());
        assert_eq!(addresses, ["10.0.0.1", "10.0.0.2", "10.0.0.2", "10.0.0.2", "10.0.0.1"]);
        assert_eq!(bench.received(), (1, 1), "queries to each pool");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_is_remembered_for_its_pool_only() {
        let bench = policy_pool_bench(|_| {});
        bench.main.set(Behavior::Bogus);
        assert_eq!(bench.outcome_for(CLIENT, "example.com").await.0, "SERVFAIL");
        assert_eq!(bench.outcome_for(CHILD[0], "example.com").await.0, "10.0.0.2");
        bench.router.set(Behavior::Bogus);
        for client in [CHILD[0], CHILD[1], GUEST] {
            assert_eq!(bench.outcome_for(client, "broken.com").await.0, "SERVFAIL", "{client}");
        }
        assert_eq!(bench.received(), (1, 2), "the pool of the child was asked once for broken.com");
        bench.main.set(Behavior::Reply { after_ms: 1 });
        assert_eq!(bench.outcome_for(CLIENT, "broken.com").await.0, "10.0.0.1");
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_asks_the_pool_of_the_answer() {
        for stale_first in [false, true] {
            let bench = policy_pool_bench(|c| c.dns.cache.stale_first = stale_first);
            for _ in 0..5 {
                bench.outcome_for(CHILD[0], "example.com").await;
            }
            // Popular and soon to expire, or expired a moment ago.
            tokio::time::sleep(Duration::from_secs(if stale_first { 400 } else { 290 })).await;
            assert_eq!(bench.outcome_for(CHILD[0], "example.com").await.0, "10.0.0.2");
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(bench.received(), (0, 2), "queries, with stale_first = {stale_first}");
            let refreshed = bench.ask_from(CHILD[1], "example.com", qtype::A).await.unwrap();
            assert!(refreshed.ttl > 290, "TTL {} | expected: that of the refresh", refreshed.ttl);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_outage_of_the_pool_of_a_policy_shortens_the_wait_for_it_alone() {
        let bench = policy_pool_bench(|c| {
            c.dns.record = vec![record("cloud.example", "dyn.example")];
            // The pool may still have a fallback when names with this route fail.
            c.dns.route = vec![RouteConfig {
                domains: vec!["corp.example".into()],
                pool: "router".into(),
                fallback: Some("none".into()),
            }];
        });
        let waited = async |client: &str, name: &str| {
            let started = tokio::time::Instant::now();
            let (_, outcome) = bench.outcome_for(client, name).await;
            (outcome, started.elapsed())
        };
        for name in ["one.com", "two.com"] {
            bench.outcome_for(CHILD[0], name).await;
            bench.outcome_for(CLIENT, name).await;
        }
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.router.set(Behavior::Silent);
        bench.main.set(Behavior::Reply { after_ms: 600 });
        for name in ["a.corp.example", "first.com"] {
            let (outcome, wait) = waited(CHILD[0], name).await;
            assert!(
                outcome == Outcome::Failed && wait > Duration::from_secs(1),
                "{name}: {outcome:?} after {wait:?} | expected: failed after the whole timeout"
            );
        }
        assert_eq!(waited(GUEST, "second.com").await, (Outcome::Failed, STALE_AFTER));
        assert_eq!(waited(CHILD[0], "cloud.example").await, (Outcome::Failed, STALE_AFTER), "a record");
        assert_eq!(waited(CHILD[0], "www.google.com").await, (Outcome::Failed, STALE_AFTER), "safe search");
        assert_eq!(waited(CHILD[1], "one.com").await, (Outcome::Stale, Duration::ZERO));
        let slow = Duration::from_millis(600);
        assert_eq!(waited(CLIENT, "third.com").await, (Outcome::Forwarded, slow), "the first pool works");
        assert_eq!(waited(CLIENT, "one.com").await, (Outcome::Stale, STALE_AFTER), "the first pool is slow");

        bench.router.set(Behavior::Reply { after_ms: 1 });
        waited(CHILD[0], "two.com").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        bench.router.set(Behavior::Reply { after_ms: 600 });
        assert_eq!(waited(CHILD[0], "fourth.com").await, (Outcome::Forwarded, slow), "the outage is over");
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_that_leads_elsewhere_fails_fast_in_a_known_outage() {
        let bench = safe_search_bench(|c| {
            c.dns.record =
                vec![record("cloud.lan", "dyn.example"), record("fast.example", "nas.corp.example")];
            c.dns.route = vec![RouteConfig {
                domains: vec!["corp.example".into()],
                pool: "router".into(),
                fallback: Some("none".into()),
            }];
        });
        silent_failure(&bench, "one.com").await;
        assert_eq!(silent_failure(&bench, "cloud.lan").await, STALE_AFTER, "a record");
        let started = tokio::time::Instant::now();
        assert_eq!(bench.outcome_for(CHILD[0], "www.google.com").await.0, "SERVFAIL");
        assert_eq!(started.elapsed(), STALE_AFTER, "safe search");
        // The pool of the target counts, not that of the name.
        bench.router.set(Behavior::Reply { after_ms: 600 });
        assert_eq!(bench.address("fast.example").await, "10.0.0.2", "a record that leads to another pool");
    }

    #[tokio::test(start_paused = true)]
    async fn each_destination_of_a_policy_is_watched_once() {
        let settings = |change: fn(&mut Config)| {
            let bench = policy_pool_bench(change);
            bench.resolver.settings.load_full()
        };
        let watched = |settings: &Settings| {
            let mut pools: Vec<_> = settings.watches.iter().map(|((pool, _), _)| *pool).collect();
            pools.sort_unstable();
            pools
        };
        let two = settings(|_| {});
        assert_eq!(watched(&two), [0, 1], "two policies share the second pool");
        assert!(!two.policy_pools.contains_key("adults"), "the first pool needs no mention");
        let many = settings(|c| {
            c.policy.clear();
            for n in 0..100 {
                let domains = vec![format!("{n}.example")];
                c.dns.route.push(RouteConfig { domains, pool: "main".into(), fallback: Some("none".into()) });
            }
        });
        assert_eq!(watched(&many), [0, 0], "with and without the fallback");
        assert!(many.policy_pools.is_empty());
    }

    /// A server for single zones refuses the question about the root, and that is
    /// fine for a pool with a route, but not for one that has to resolve any name.
    #[tokio::test(start_paused = true)]
    async fn the_pool_of_a_policy_has_to_resolve_public_names() {
        for (is_used, expected) in [(false, HealthState::Healthy), (true, HealthState::Open)] {
            let bench = policy_pool_bench(|c| {
                if !is_used {
                    c.policy.iter_mut().for_each(|policy| policy.pool = None);
                }
                c.dns.route = vec![RouteConfig {
                    domains: vec!["corp.example".into()],
                    pool: "router".into(),
                    fallback: None,
                }];
            });
            bench.ask("a.corp.example", qtype::A).await;
            bench.router.set(Behavior::Code { code: rcode::REFUSED, after_ms: 1 });
            for _ in 0..5 {
                bench.resolver.settings.load().upstreams.probe_for_test().await;
            }
            let status = bench.resolver.upstream_status();
            assert_eq!(status[1].state, expected, "used by a policy: {is_used}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_proxy_gets_no_address_that_dns_keeps_from_its_client() {
        let bench = bench(|c| {
            c.filter.rules = vec!["||10.0.0.1^".into(), "@@||good.example^".into()];
            c.dns.record = vec![record("nas.example", "10.0.0.1"), record("cloud.example", "dyn.example")];
        });
        let resolver = &bench.resolver;
        let who = resolver.identify(CLIENT.parse().unwrap());
        // The name that the refusal is about, or the addresses.
        let ask = async |host: &str| {
            let found = resolver.addresses_for_client(&resolver.filter(), who, host).await;
            found.map_err(|(verdict, matched)| {
                assert!(verdict.is_blocked(), "{host}: {verdict:?}");
                matched
            })
        };
        let server: IpAddr = "10.0.0.1".parse().unwrap();
        bench.main.set(Behavior::Alias { target: "track.ads.com" });
        assert_eq!(ask("metrics.shop.com").await, Err("track.ads.com".into()), "an alias");
        assert_eq!(ask("metrics.shop.com").await, Err("track.ads.com".into()), "from the cache");
        assert_eq!(ask("cloud.example").await, Err("track.ads.com".into()), "behind a record");
        assert_eq!(ask("ads.com").await, Err("ads.com".into()), "the name itself");
        assert_eq!(ask("good.example").await, Ok(vec![server; 2]), "an exception covers aliases");
        assert_eq!(ask("nas.example").await, Ok(vec![server]), "a record");
        bench.resolver.pause(60);
        assert_eq!(ask("metrics.shop.com").await, Ok(vec![server; 2]), "during a pause");
        bench.resolver.pause(0);

        bench.main.set(Behavior::Reply { after_ms: 1 });
        assert_eq!(ask("fine.com").await, Err("10.0.0.1".into()), "a server with a blocked address");
        let server_itself = resolver.addresses("metrics.shop.com").await;
        assert!(!server_itself.is_empty(), "the server has no rules for its own lookups");
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_resolution_neither_marks_nor_ends_an_outage_of_new_settings() {
        for old_reply in [false, true] {
            let bench = bench(|_| {});
            let answers = Behavior::Reply { after_ms: 100 };
            bench.main.set(if old_reply { answers } else { Behavior::Silent });
            let old = bench.begin("one.com");
            // As `configure` does it, here with another upstream.
            let new = FakeServer::new(3, Behavior::Reply { after_ms: 500 });
            let upstreams = pools(&[(Strategy::Strict, &[&new], None)]);
            bench.resolver.settings.store(Arc::new(Settings::new(&Config::default(), upstreams)));
            bench.resolver.flush_cache();
            let noted = old_reply.then(tokio::time::Instant::now);
            let settings = bench.resolver.settings.load_full();
            let outage = &settings.watch((0, Fallback::Pool)).unwrap().outage;
            *outage.lock().unwrap() = noted;
            bench.finish(old).await;
            let outage = *outage.lock().unwrap();
            assert_eq!(outage, noted, "after an old resolution with a reply: {old_reply}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn new_settings_start_without_an_outage() {
        let bench = bench(|_| {});
        bench.main.set(Behavior::Silent);
        assert_eq!(bench.ask("one.com", qtype::A).await.code, rcode::SERVFAIL);
        let resources = Resources::new(vec![], rustls::RootCertStore::empty());
        bench.resolver.configure(&Config::default(), &resources).unwrap();
        // Its upstreams are on the internet, so a fake takes their place.
        let new = FakeServer::new(3, Behavior::Reply { after_ms: 500 });
        let upstreams = pools(&[(Strategy::Strict, &[&new], None)]);
        bench.resolver.settings.store(Arc::new(Settings::new(&Config::default(), upstreams)));
        assert_eq!(bench.address("two.com").await, "10.0.0.3", "a slower upstream than the outage allows");
    }

    #[tokio::test(start_paused = true)]
    async fn servers_with_a_blocked_address_are_blocked() {
        let bench = bench(|c| c.filter.rules = vec!["||10.0.0.1^".into(), "@@||good.example^".into()]);
        for attempt in ["from the upstream", "from the cache"] {
            assert_eq!(bench.address("shop.example").await, "0.0.0.0", "{attempt}");
            assert_eq!(bench.last_outcome(), Outcome::Blocked, "{attempt}");
        }
        assert_eq!(bench.address("www.good.example").await, "10.0.0.1", "an exception for the name");
        assert_eq!(bench.main.received(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn only_replies_on_an_encrypted_stream_are_padded() {
        let bench = bench(|_| {});
        for (name, channel, is_padded) in [
            ("one.com", Channel::Encrypted, true),
            ("two.com", Channel::Plain, false),
            ("three.com", Channel::Udp, false),
        ] {
            let request = Query::new(name.parse().unwrap(), qtype::A).encode(7, true);
            // Only the first one waits for the upstream.
            for attempt in ["forwarded", "cached"] {
                let mut out = Vec::new();
                match bench.resolver.begin(&request, CLIENT.parse().unwrap(), channel, &mut out) {
                    Step::Wait(pending) => bench.resolver.finish(pending, &mut out).await,
                    Step::Reply => {}
                    Step::Silent => panic!("{name}: no reply"),
                }
                assert_eq!(out.len() == 468, is_padded, "{attempt} reply for {name}: {} bytes", out.len());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn inflight_limit_is_enforced() {
        let bench = bench(|c| c.limits.inflight = 64);
        bench.main.set(Behavior::Silent);
        let mut waiting = Vec::new();
        for n in 0..64 {
            let query = Query::new(format!("host{n}.example").parse().unwrap(), qtype::A);
            let step = bench.start(&query.encode(1, false));
            assert!(matches!(step, Step::Wait(_)), "query {n}");
            waiting.push(step);
        }
        let query = Query::new("one.more.example".parse().unwrap(), qtype::A);
        let step = bench.start(&query.encode(1, false));
        assert!(matches!(step, Step::Reply));
        assert_eq!(bench.last_outcome(), Outcome::Refused);
        drop(waiting);
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(bench.resolver.inflight(), 0);

        // Many clients that wait for one name count one by one.
        let query = Query::new("slow.example".parse().unwrap(), qtype::A).encode(1, false);
        let ask = || bench.start(&query);
        let waiting: Vec<_> = (0..64).map(|_| ask()).collect();
        assert!(waiting.iter().all(|step| matches!(step, Step::Wait(_))));
        assert!(matches!(ask(), Step::Reply));
        drop(waiting);
        assert!(matches!(ask(), Step::Wait(_)));
    }

    #[tokio::test(start_paused = true)]
    async fn the_end_of_a_burst_is_reported_once() {
        let bench = bench(|_| ());
        bench.main.set(Behavior::Silent);
        let query = Query::new("slow.example".parse().unwrap(), qtype::A).encode(1, false);
        let ask = |count| -> Vec<_> { (0..count).map(|_| bench.start(&query)).collect() };
        drop(ask(BURST - 1));
        assert!(!bench.resolver.take_burst(), "{} queries waited | expected: no burst", BURST - 1);
        let waiting = ask(BURST);
        assert!(!bench.resolver.take_burst(), "{BURST} queries are still waiting");
        drop(waiting);
        assert!(bench.resolver.take_burst(), "{BURST} queries waited | expected: a burst");
        assert!(!bench.resolver.take_burst(), "the same burst was reported again");
    }

    #[tokio::test(start_paused = true)]
    async fn answers_of_the_previous_configuration_are_not_cached() {
        for change in ["configure", "flush"] {
            let bench = bench(|_| {});
            bench.main.set(Behavior::Reply { after_ms: 100 });
            let (answer, ()) = tokio::join!(bench.ask("example.com", qtype::A), async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                match change {
                    "configure" => {
                        let resources = Resources::new(vec![], rustls::RootCertStore::empty());
                        bench.resolver.configure(&Config::default(), &resources).unwrap();
                    }
                    _ => bench.resolver.flush_cache(),
                }
            });
            assert_eq!(answer.addresses().len(), 1, "{change}: the waiting client gets its answer");
            assert_eq!(bench.resolver.cache_used(), 0, "bytes in the cache after {change}");
        }
    }

    impl Bench {
        /// Sends a request over UDP and leaves what it takes to answer it.
        fn start(&self, request: &[u8]) -> Step {
            self.resolver.begin(request, CLIENT.parse().unwrap(), Channel::Udp, &mut Vec::new())
        }

        /// Starts a query that must wait. Returns it with its request.
        fn begin(&self, name: &str) -> (Query, Box<Pending>) {
            let query = Query::new(name.parse().unwrap(), qtype::A);
            match self.start(&query.encode(9, false)) {
                Step::Wait(pending) => (query, pending),
                _ => panic!("{name}: answered at once | expected: waits for the upstream"),
            }
        }

        async fn finish(&self, (query, pending): (Query, Box<Pending>)) -> Answer {
            let mut out = Vec::new();
            self.resolver.finish(pending, &mut out).await;
            Answer::parse(&out, &query, TtlLimits { min: 0, max: u32::MAX, negative: u32::MAX }).unwrap()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_joined_query_survives_the_one_that_started_the_resolution() {
        for wait_ms in [None, Some(0), Some(50)] {
            let bench = bench(|_| {});
            bench.main.set(Behavior::Reply { after_ms: 100 });
            let owner = bench.begin("example.com");
            let joined = bench.begin("example.com");
            assert!(matches!(joined.1.flight, Some(Flight::Joined(_))), "the second query joins");
            match wait_ms {
                None => drop(owner),
                Some(ms) => {
                    let cancelled = timeout(Duration::from_millis(ms), bench.finish(owner)).await;
                    assert!(cancelled.is_err(), "cancelled after {ms} ms");
                }
            }
            let answer = timeout(Duration::from_secs(1), bench.finish(joined)).await;
            let answer =
                answer.unwrap_or_else(|_| panic!("owner dropped after {wait_ms:?} ms: still waiting"));
            assert_eq!(answer.addresses().len(), 1, "owner dropped after {wait_ms:?} ms");
            assert_eq!((bench.main.received(), bench.resolver.inflight()), (1, 0));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_refresh_goes_on_for_those_who_joined_after_a_stale_answer() {
        let bench = bench(|c| c.dns.block_ipv6 = true);
        bench.ask("example.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Reply { after_ms: 1_000 });
        let started = tokio::time::Instant::now();
        assert_eq!(bench.ask("example.com", qtype::A).await.ttl, STALE_TTL);
        assert_eq!(started.elapsed(), STALE_AFTER, "time to the stale answer");
        assert_eq!(bench.resolver.inflight(), 1, "the refresh still runs");
        // The server itself joins the refresh, shortly before it ends.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let addresses = timeout(Duration::from_secs(1), bench.resolver.addresses("example.com")).await;
        assert!(!addresses.expect("the refresh ends").is_empty());
        assert_eq!(started.elapsed(), Duration::from_secs(1), "time to the fresh answer");
        assert_eq!((bench.main.received(), bench.resolver.inflight()), (2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_joins_a_finished_resolution() {
        let bench = bench(|_| {});
        // A reply that leaves nothing behind, so only the table could serve it again.
        bench.main.set(Behavior::Code { code: rcode::REFUSED, after_ms: 10 });
        let (owner, joined) = (bench.begin("example.com"), bench.begin("example.com"));
        let later = async {
            assert_eq!(bench.finish(joined).await.code, rcode::SERVFAIL);
            // The announcement is out, so the resolution must have left the table.
            let next = bench.begin("example.com");
            assert!(matches!(next.1.flight, Some(Flight::Own(_))), "joined a finished resolution");
            bench.finish(next).await;
        };
        tokio::join!(later, bench.finish(owner));
        assert_eq!((bench.main.received(), bench.resolver.inflight()), (2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_defect_in_a_resolution_does_not_leave_others_waiting() {
        let bench = bench(|_| {});
        bench.main.set(Behavior::Panic);
        let (owner, joined) = (bench.begin("example.com"), bench.begin("example.com"));
        let resolver = bench.resolver.clone();
        let owner = tokio::spawn(async move { resolver.finish(owner.1, &mut Vec::new()).await });
        let answer = timeout(Duration::from_secs(1), bench.finish(joined)).await.expect("an answer");
        assert_eq!(answer.code, rcode::SERVFAIL);
        assert!(owner.await.unwrap_err().is_panic());
        bench.main.set(Behavior::Reply { after_ms: 1 });
        assert_eq!(bench.address("example.com").await, "10.0.0.1", "the name can be asked again");
        assert_eq!(bench.resolver.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_popular_name_is_refreshed_without_anyone_waiting() {
        let bench = bench(|_| {});
        for _ in 0..5 {
            bench.ask("example.com", qtype::A).await;
        }
        tokio::time::sleep(Duration::from_secs(290)).await;
        assert_eq!(bench.address("example.com").await, "10.0.0.1");
        assert_eq!(bench.last_outcome(), Outcome::Cached);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!((bench.main.received(), bench.resolver.inflight()), (2, 0));
        assert!(bench.ask("example.com", qtype::A).await.ttl > 290, "the refreshed answer");
    }
}
