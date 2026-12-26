//! The path of one query: access, local names, policy, cache, upstreams.

use crate::{
    cache::{Cache, Key, Question, STALE_AFTER, STALE_TTL},
    health::mix,
    limiter::Limiter,
    transport::{Resources, random},
    upstream::{Fallback, ResolveError, Upstreams},
    wire::{self, Age, Answer, LocalData, MAX_MESSAGE, Name, Query, TtlLimits, qtype, rcode},
};
use arc_swap::ArcSwap;
use std::{
    borrow::Borrow,
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tipiti_policy::{Client, DomainRules, PolicyEngine, Verdict};
use tipiti_protocol::{
    api::Outcome,
    config::{BlockMode, Config, Level, NO_FALLBACK},
    net::{Cidr, Network, canonical, is_private},
};
use tokio::{sync::watch, time::timeout};

/// Names that ask whether this network filters DNS. Answering "no such name"
/// keeps the browser or system on this resolver.
const CANARIES: [&str; 3] = ["use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"];
const LOCAL_TTL: u32 = 300;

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
    /// The name the verdict is about: the query, or an alias in its answer.
    pub matched: &'a Name,
    pub filter: &'a Filter,
}

pub trait Observer: Send + Sync {
    fn query(&self, event: &Event<'_>);
    /// A query dropped before it was parsed.
    fn refused(&self);
}

#[derive(Default)]
struct LocalRecord {
    addresses: Vec<IpAddr>,
    alias: Option<Name>,
    ttl: u32,
}

/// Settings derived from one configuration.
struct Settings {
    allow: Vec<Network>,
    rate_limit: u32,
    inflight_limit: u32,
    limits: TtlLimits,
    stale: u32,
    prefetch: bool,
    block_ipv6: bool,
    canaries: bool,
    block_mode: BlockMode,
    block_addresses: Vec<IpAddr>,
    block_ttl: u32,
    records: HashMap<String, LocalRecord>,
    wildcards: HashMap<String, LocalRecord>,
    reverse: HashMap<IpAddr, Name>,
    local_names: HashSet<String>,
    routes: HashMap<String, (usize, Fallback)>,
    upstreams: Upstreams,
}

fn lower(name: &str) -> String {
    tipiti_policy::normalize_host(name)
}

/// The name and its parents, most specific first.
fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors((!name.is_empty()).then_some(name), |n| n.split_once('.').map(|(_, parent)| parent))
}

impl Settings {
    fn new(config: &Config, upstreams: Upstreams) -> Self {
        let dns = &config.dns;
        let mut settings = Self {
            allow: dns.allow.iter().filter_map(|n| n.parse().ok()).collect(),
            rate_limit: dns.rate_limit,
            inflight_limit: config.limits.inflight,
            limits: TtlLimits {
                min: dns.cache.min_ttl,
                max: dns.cache.max_ttl,
                negative: dns.cache.negative_ttl,
            },
            stale: dns.cache.stale,
            prefetch: dns.cache.prefetch,
            block_ipv6: dns.block_ipv6,
            canaries: dns.keep_browsers_local,
            block_mode: dns.block.mode,
            block_addresses: dns.block.addresses.iter().filter_map(|a| a.parse().ok()).collect(),
            block_ttl: dns.block.ttl,
            records: HashMap::new(),
            wildcards: HashMap::new(),
            reverse: HashMap::new(),
            local_names: dns.local_names.iter().map(|n| lower(n)).collect(),
            routes: HashMap::new(),
            upstreams,
        };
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
        for record in &dns.record {
            let name = lower(&record.name);
            let (table, name) = match name.strip_prefix("*.") {
                Some(parent) => (&mut settings.wildcards, parent.to_owned()),
                None => (&mut settings.records, name),
            };
            let entry = table.entry(name.clone()).or_default();
            entry.ttl = record.ttl;
            match (record.value.parse::<IpAddr>(), name.parse::<Name>()) {
                (Ok(ip), Ok(name)) => {
                    entry.addresses.push(ip);
                    settings.reverse.entry(ip).or_insert(name);
                }
                _ => entry.alias = lower(&record.value).parse().ok(),
            }
        }
        settings
    }

    fn allows(&self, ip: IpAddr, on_link: &[Cidr]) -> bool {
        self.allow.iter().any(|network| match network {
            Network::Private => is_private(ip),
            Network::OnLink => ip.is_loopback() || on_link.iter().any(|net| net.contains(ip)),
            Network::Any => true,
            Network::Cidr(net) => net.contains(ip),
        })
    }

    fn record(&self, name: &str) -> Option<&LocalRecord> {
        if self.records.is_empty() && self.wildcards.is_empty() {
            return None;
        }
        self.records
            .get(name)
            .or_else(|| suffixes(name).skip(1).find_map(|parent| self.wildcards.get(parent)))
    }

    fn route(&self, name: &str) -> Option<(usize, Fallback)> {
        if self.routes.is_empty() {
            return None;
        }
        suffixes(name).find_map(|suffix| self.routes.get(suffix)).copied()
    }

    /// Where to resolve a name, or `None` when it must stay on this network.
    fn destination(&self, query: &Query) -> Option<(usize, Fallback)> {
        let name = query.name.as_str();
        if let Some(route) = self.route(name) {
            return Some(route);
        }
        let single_label = !name.contains('.') && matches!(query.qtype, qtype::A | qtype::AAAA);
        let local = single_label
            || suffixes(name).any(|suffix| self.local_names.contains(suffix))
            || wire::reverse_address(name).is_some_and(is_private);
        (!local).then_some((0, Fallback::Pool))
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
    /// The answer belongs to this local record and gets its name.
    alias: bool,
    code: u8,
    has_cname: bool,
    age: Age,
    outcome: Outcome,
    upstream: Option<&'a str>,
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
}

impl Flight {
    /// The result, or `None` when the task that ran the resolution failed.
    async fn land(self) -> Option<FlightResult> {
        match self {
            Self::Own(flight) => Some(flight.await),
            Self::Joined(mut announcement) => {
                announcement.wait_for(Option::is_some).await.ok().and_then(|result| (*result).clone())
            }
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
    /// The answer belongs to this local record and gets its name.
    alias: bool,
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
    filter: ArcSwap<Filter>,
    neighbors: ArcSwap<HashMap<IpAddr, [u8; 6]>>,
    cache: Cache,
    flights: Mutex<HashMap<Key, Announcement>>,
    inflight: AtomicU32,
    /// Client queries waiting for a flight; several can wait for one.
    waiting: AtomicU32,
    /// Whether [`BURST`] was reached since the last [`Resolver::take_burst`].
    had_burst: AtomicBool,
    limiter: Limiter,
    /// Unix seconds until which blocking is paused; 0 when it is not.
    paused_until: AtomicU64,
    started: Instant,
    observer: Arc<dyn Observer>,
}

fn unix_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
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
            filter: ArcSwap::from_pointee(filter),
            neighbors: ArcSwap::default(),
            cache: Cache::new(config.limits.dns_cache.as_usize(), random()),
            flights: Mutex::default(),
            inflight: AtomicU32::new(0),
            waiting: AtomicU32::new(0),
            had_burst: AtomicBool::new(false),
            limiter: Limiter::default(),
            paused_until: AtomicU64::new(0),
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
        self.cache.clear();
        Ok(())
    }

    pub fn set_filter(&self, filter: Filter) {
        self.filter.store(Arc::new(filter));
    }

    pub fn filter(&self) -> Arc<Filter> {
        self.filter.load_full()
    }

    pub fn set_neighbors(&self, table: HashMap<IpAddr, [u8; 6]>) {
        self.neighbors.store(Arc::new(table));
    }

    pub fn neighbors(&self) -> Arc<HashMap<IpAddr, [u8; 6]>> {
        self.neighbors.load_full()
    }

    /// Networks attached to this machine, for the `onlink` access rule.
    pub fn set_on_link(&self, on_link: Vec<Cidr>) {
        self.on_link.store(Arc::new(on_link));
    }

    /// Whether a client gets answers at all.
    pub fn allows(&self, client: IpAddr) -> bool {
        self.settings.load().allows(client, &self.on_link.load())
    }

    /// Pauses blocking for some seconds; 0 resumes it.
    pub fn pause(&self, seconds: u64) {
        let until = if seconds == 0 { 0 } else { unix_seconds().saturating_add(seconds) };
        self.paused_until.store(until, Ordering::Relaxed);
    }

    pub fn paused_seconds(&self) -> u64 {
        match self.paused_until.load(Ordering::Relaxed) {
            0 => 0,
            until => until.saturating_sub(unix_seconds()),
        }
    }

    pub fn cache_used(&self) -> usize {
        self.cache.used_bytes()
    }

    pub fn flush_cache(&self) {
        self.cache.clear();
    }

    pub fn inflight(&self) -> u32 {
        self.inflight.load(Ordering::Relaxed).max(self.waiting.load(Ordering::Relaxed))
    }

    /// Whether many queries had to wait and are done now, for example after an
    /// outage of the upstreams. Says so once for each such time.
    pub fn take_burst(&self) -> bool {
        self.inflight() < BURST && self.had_burst.swap(false, Ordering::Relaxed)
    }

    pub fn upstream_status(&self) -> Vec<tipiti_protocol::api::UpstreamStatus> {
        self.settings.load().upstreams.status()
    }

    pub async fn probe_idle(&self) {
        self.settings.load_full().upstreams.probe_idle().await;
    }

    pub fn identify(&self, client: IpAddr) -> Client {
        self.identify_with(&self.filter.load(), canonical(client))
    }

    fn identify_with(&self, filter: &Filter, client: IpAddr) -> Client {
        let mac = if filter.policy.needs_mac() { self.neighbors.load().get(&client).copied() } else { None };
        filter.policy.identify(client, mac)
    }

    /// Policy for one name, honouring a pause.
    pub fn decide(&self, filter: &Filter, who: Client, name: &[u8]) -> Verdict {
        if self.paused_seconds() > 0 { Verdict::Default } else { filter.decide(who, name) }
    }

    /// Handles a query as far as possible without waiting. Cached, local and
    /// blocked names finish here, without spawning a task.
    pub fn begin(
        self: &Arc<Self>,
        request: &[u8],
        client: IpAddr,
        over_udp: bool,
        out: &mut Vec<u8>,
    ) -> Step {
        let started = Instant::now();
        let client = canonical(client);
        let settings = self.settings.load();
        let allowed = settings.allows(client, &self.on_link.load());
        let now_ms = started.saturating_duration_since(self.started).as_millis() as u64;
        if allowed && !self.limiter.allow(client, settings.rate_limit, now_ms) {
            self.observer.refused();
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
        let limit = if over_udp { query.udp_limit() } else { MAX_MESSAGE };
        if !allowed || query.qclass != 1 {
            self.observer.refused();
            wire::write_local(out, request, &query, rcode::REFUSED, LocalData::Empty, 0, limit);
            return Step::Reply;
        }
        let filter = self.filter.load();
        let who = self.identify_with(&filter, client);
        let asked = Asked { request, query: &query, client, who, started, limit };
        self.answer(&settings, &filter, asked, out)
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
        if let Some(record) = settings.record(name) {
            match record.alias {
                Some(target) if matches!(query.qtype, qtype::A | qtype::AAAA) => {
                    if let Some(record) = settings.record(target.as_str()).filter(|r| r.alias.is_none()) {
                        return local(rcode::NOERROR, LocalData::Addresses(&record.addresses), record.ttl);
                    }
                    alias = Some(Query { name: target, ..*query });
                }
                Some(target) if query.qtype == qtype::CNAME => {
                    return local(rcode::NOERROR, LocalData::Name(&target), record.ttl);
                }
                _ => return local(rcode::NOERROR, LocalData::Addresses(&record.addresses), record.ttl),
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
        if settings.canaries && CANARIES.contains(&name) {
            return local(rcode::NXDOMAIN, LocalData::Empty, LOCAL_TTL);
        }
        if settings.block_ipv6 && query.qtype == qtype::AAAA {
            return local(rcode::NOERROR, LocalData::Empty, LOCAL_TTL);
        }

        let verdict = self.decide(filter, asked.who, name.as_bytes());
        if verdict.is_blocked() {
            let code = write_blocked(settings, out, request, query, limit);
            self.report(filter, &asked, Outcome::Blocked, code, None, verdict, &query.name);
            return Step::Reply;
        }

        let resolved = alias.as_ref().unwrap_or(query);
        let question = Question::new(resolved);
        let mut stale = None;
        if let Some(cached) = self.cache.get(question.as_key(), settings.stale, out) {
            if !cached.expired {
                if cached.refresh && settings.prefetch {
                    // Dropping it lets it run on its own.
                    drop(self.fly(settings, &question, || Arc::new(*resolved), asked.client, true));
                }
                let delivery = Delivery {
                    verdict,
                    alias: alias.is_some(),
                    code: cached.code,
                    has_cname: cached.has_cname,
                    age: Age::Fresh(cached.age),
                    outcome: Outcome::Cached,
                    upstream: None,
                };
                self.deliver(settings, filter, &asked, &delivery, out);
                return Step::Reply;
            }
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
        let flight = if is_full {
            None
        } else {
            self.fly(settings, &question, asked_upstream, asked.client, is_cached)
        };
        let Some(flight) = flight else {
            let local = settings.destination(resolved).is_none();
            if let Some(cached) = stale.filter(|_| !local) {
                let delivery = Delivery {
                    verdict,
                    alias: alias.is_some(),
                    code: cached.code,
                    has_cname: cached.has_cname,
                    age: Age::Stale(STALE_TTL),
                    outcome: Outcome::Stale,
                    upstream: None,
                };
                // `out` still has the expired message.
                self.deliver(settings, filter, &asked, &delivery, out);
                return Step::Reply;
            }
            let (outcome, code) =
                if local { (Outcome::Local, rcode::NXDOMAIN) } else { (Outcome::Refused, rcode::SERVFAIL) };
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
            alias: alias.is_some(),
            settings: settings.clone(),
            filter: filter.clone(),
            _waiting: Waiting::new(self),
        }))
    }

    /// Joins the resolution already running for this question, or prepares one
    /// that runs when the caller waits for it or drops it. `None` means that
    /// the name is local or that too many queries wait. `is_cached` tells that
    /// there is an earlier answer, expired or not.
    fn fly(
        self: &Arc<Self>,
        settings: &Arc<Settings>,
        question: &Question,
        query: impl FnOnce() -> Arc<Query>,
        client: IpAddr,
        is_cached: bool,
    ) -> Option<Flight> {
        let query = query();
        let (pool, fallback) = settings.destination(&query)?;
        let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(announcement) = flights.get(question.as_key()) {
            return Some(Flight::Joined(announcement.clone()));
        }
        if flights.len() >= settings.inflight_limit as usize {
            return None;
        }
        let key = Key::from(question);
        let (sender, receiver) = watch::channel(None);
        flights.insert(key.clone(), receiver);
        self.inflight.store(flights.len() as u32, Ordering::Relaxed);
        drop(flights);
        // An answer under settings that were just replaced is not for the cache.
        // `configure` replaces them before it clears, so ask in the other order.
        let generation = self.cache.generation();
        let is_current = Arc::ptr_eq(settings, &self.settings.load());
        let guard = FlightGuard { resolver: self.clone(), key };
        let settings = settings.clone();
        let client_hash = client_hash(client);
        Some(Flight::Own(OwnFlight(Some(Box::pin(async move {
            let upstreams = &settings.upstreams;
            let result =
                upstreams.resolve(pool, fallback, &query, client_hash, settings.limits, is_cached).await;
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
        let result = match pending.flight.take() {
            // A slow refresh continues in the background for the next client.
            Some(flight) if pending.stale.is_some() => {
                timeout(STALE_AFTER, flight.land()).await.unwrap_or(None)
            }
            Some(flight) => flight.land().await,
            None => None,
        };
        let Pending { settings, filter, .. } = &*pending;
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
        let Delivery { verdict, alias, code, has_cname, age, outcome, upstream } = *delivery;
        // A first-party name can be an alias of a tracker. An explicit
        // exception for the name itself covers its aliases too.
        if has_cname && verdict == Verdict::Default {
            let blocked = wire::cname_targets(out).find_map(|target| {
                let verdict = self.decide(filter, asked.who, target.as_bytes());
                verdict.is_blocked().then_some((target, verdict))
            });
            if let Some((target, verdict)) = blocked {
                let code = write_blocked(settings, out, request, query, *limit);
                return self.report(filter, asked, Outcome::Blocked, code, None, verdict, &target);
            }
        }
        if alias {
            let addresses = wire::addresses(out);
            wire::write_local(out, request, query, code, LocalData::Addresses(&addresses), STALE_TTL, *limit);
        } else {
            let readable =
                matches!(query.qtype, qtype::HTTPS | qtype::SVCB) && asked.who.level >= Level::Connection;
            if readable && let Some(stripped) = wire::strip_ech(out) {
                *out = stripped;
            }
            wire::personalize(out, request, query, age, *limit);
        }
        self.report(filter, asked, outcome, code, upstream, verdict, &query.name);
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

    /// Resolves a host for the server itself or its proxy, without policy or logging.
    pub async fn addresses(self: &Arc<Self>, host: &str) -> Vec<IpAddr> {
        if let Ok(ip) = host.parse() {
            return vec![ip];
        }
        let Ok(name) = lower(host).parse::<Name>() else { return Vec::new() };
        let settings = self.settings.load_full();
        let name = match settings.record(name.as_str()) {
            Some(LocalRecord { alias: Some(target), .. }) => *target,
            Some(record) => return record.addresses.clone(),
            None => name,
        };
        let ask = |qtype: u16| {
            let settings = &settings;
            async move {
                let query = Query::new(name, qtype);
                let question = Question::new(&query);
                let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
                let fly = |is_cached| self.fly(settings, &question, || Arc::new(query), client, is_cached);
                let mut message = Vec::new();
                // Clients may need an expired answer too, so the cache has to keep it.
                match self.cache.get(question.as_key(), settings.stale, &mut message) {
                    Some(cached) if !cached.expired => {
                        if cached.refresh && settings.prefetch {
                            // Dropping it lets it run on its own.
                            drop(fly(true));
                        }
                        Some(wire::addresses(&message))
                    }
                    expired => {
                        let result = match fly(expired.is_some()) {
                            Some(flight) => flight.land().await,
                            None => None,
                        };
                        match result {
                            Some(Ok(landed)) if landed.code != rcode::SERVFAIL => {
                                Some(wire::addresses(&landed.message))
                            }
                            Some(Err(ResolveError::Bogus)) => None,
                            _ => expired.map(|_| wire::addresses(&message)),
                        }
                    }
                }
            }
        };
        let (v6, v4) = tokio::join!(
            async { if settings.block_ipv6 { None } else { ask(qtype::AAAA).await } },
            ask(qtype::A),
        );
        // Alternate families so that a broken one costs a single attempt.
        let (mut v6, mut v4) = (v6.unwrap_or_default().into_iter(), v4.unwrap_or_default().into_iter());
        let mut addresses = Vec::new();
        loop {
            let pair = [v6.next(), v4.next()];
            if pair == [None, None] {
                return addresses;
            }
            addresses.extend(pair.into_iter().flatten());
        }
    }
}

fn client_hash(client: IpAddr) -> u64 {
    match client {
        IpAddr::V4(v4) => mix(u32::from(v4).into()),
        IpAddr::V6(v6) => mix((u128::from(v6) >> 64) as u64),
    }
}

/// Writes the configured kind of block and returns its response code.
fn write_blocked(settings: &Settings, out: &mut Vec<u8>, request: &[u8], query: &Query, limit: usize) -> u8 {
    const NULL: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
    let (code, data) = match settings.block_mode {
        BlockMode::Null => (rcode::NOERROR, LocalData::Addresses(&NULL)),
        BlockMode::Address => (rcode::NOERROR, LocalData::Addresses(&settings.block_addresses)),
        BlockMode::Nodata => (rcode::NOERROR, LocalData::Empty),
        BlockMode::Nxdomain => (rcode::NXDOMAIN, LocalData::Empty),
        BlockMode::Refused => (rcode::REFUSED, LocalData::Empty),
    };
    wire::write_local(out, request, query, code, data, settings.block_ttl, limit);
    code
}

/// Removes a flight from the table even if its task panics.
struct FlightGuard {
    resolver: Arc<Resolver>,
    key: Key,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        let mut flights = self.resolver.flights.lock().unwrap_or_else(PoisonError::into_inner);
        flights.remove(&self.key);
        self.resolver.inflight.store(flights.len() as u32, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        upstream::testing::{Behavior, FakeServer, pools},
        wire::Edns,
    };
    use tipiti_filter::Compiler;
    use tipiti_protocol::config::{DeviceConfig, RecordConfig, RouteConfig, Strategy};

    /// Remembers `(name, outcome)` of every query.
    #[derive(Default)]
    struct RecordingObserver(Mutex<Vec<(String, Outcome)>>);

    impl Observer for RecordingObserver {
        fn query(&self, event: &Event<'_>) {
            self.0.lock().unwrap().push((event.name.as_str().into(), event.outcome));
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
            match self.resolver.begin(&query.encode(9, false), client.parse().unwrap(), true, &mut out) {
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
    async fn rate_limit_drops_silently() {
        let bench = bench(|c| c.dns.rate_limit = 5);
        let mut answered = 0;
        for _ in 0..50 {
            answered += usize::from(bench.ask_from(CLIENT, "example.com", qtype::A).await.is_some());
        }
        assert!((10..=11).contains(&answered), "{answered} answers | expected: a burst of twice the rate");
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

    /// The proxy and list downloads look names up in the same cache.
    #[tokio::test(start_paused = true)]
    async fn lookups_of_the_server_use_and_keep_expired_answers() {
        let bench = bench(|_| {});
        bench.ask("example.com", qtype::A).await;
        tokio::time::sleep(Duration::from_secs(400)).await;
        bench.main.set(Behavior::Refuse);
        bench.router.set(Behavior::Refuse);
        assert_eq!(bench.resolver.addresses("example.com").await.len(), 1, "during an outage");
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
        let resolver = bench.resolver.clone();
        let query = Query::new("other.com".parse().unwrap(), qtype::A);
        let first = resolver.begin(&query.encode(1, false), CLIENT.parse().unwrap(), true, &mut Vec::new());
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
        assert_eq!(bench.main.received() + bench.router.received(), 0);
        assert_eq!(bench.address("localhost").await, "127.0.0.1");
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
        assert_eq!(bench.resolver.addresses("nas.lan").await, ["192.168.1.2".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test(start_paused = true)]
    async fn canaries_and_ipv6_blocking() {
        let bench = bench(|c| c.dns.block_ipv6 = true);
        assert_eq!(bench.ask("use-application-dns.net", qtype::A).await.code, rcode::NXDOMAIN);
        let answer = bench.ask("example.com", qtype::AAAA).await;
        assert_eq!((answer.code, answer.addresses().len()), (rcode::NOERROR, 0));
        assert_eq!(bench.main.received(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn trackers_behind_an_alias_are_blocked_for_filtered_devices_only() {
        let bench = bench(|c| {
            c.policy = vec![tipiti_protocol::config::PolicyConfig {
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
    async fn inflight_limit_is_enforced() {
        let bench = bench(|c| c.limits.inflight = 64);
        bench.main.set(Behavior::Silent);
        let mut waiting = Vec::new();
        let mut out = Vec::new();
        for n in 0..64 {
            let query = Query::new(format!("host{n}.example").parse().unwrap(), qtype::A);
            let step = bench.resolver.begin(&query.encode(1, false), CLIENT.parse().unwrap(), true, &mut out);
            assert!(matches!(step, Step::Wait(_)), "query {n}");
            waiting.push(step);
        }
        let query = Query::new("one.more.example".parse().unwrap(), qtype::A);
        let step = bench.resolver.begin(&query.encode(1, false), CLIENT.parse().unwrap(), true, &mut out);
        assert!(matches!(step, Step::Reply));
        assert_eq!(bench.last_outcome(), Outcome::Refused);
        drop(waiting);
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(bench.resolver.inflight(), 0);

        // Many clients that wait for one name count one by one.
        let query = Query::new("slow.example".parse().unwrap(), qtype::A).encode(1, false);
        let mut ask = || bench.resolver.begin(&query, CLIENT.parse().unwrap(), true, &mut out);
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
        let ask = |count| -> Vec<_> {
            let mut out = Vec::new();
            let mut ask = || bench.resolver.begin(&query, CLIENT.parse().unwrap(), true, &mut out);
            (0..count).map(|_| ask()).collect()
        };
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
        /// Starts a query that must wait. Returns it with its request.
        fn begin(&self, name: &str) -> (Query, Box<Pending>) {
            let query = Query::new(name.parse().unwrap(), qtype::A);
            let step =
                self.resolver.begin(&query.encode(9, false), CLIENT.parse().unwrap(), true, &mut Vec::new());
            match step {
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
        // The server itself takes no stale answers, so it waits for the refresh.
        let addresses = timeout(Duration::from_secs(1), bench.resolver.addresses("example.com")).await;
        assert!(!addresses.expect("the refresh ends").is_empty());
        assert_eq!(started.elapsed(), Duration::from_secs(1), "time to the fresh answer");
        assert_eq!((bench.main.received(), bench.resolver.inflight()), (2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_joins_a_finished_resolution() {
        let bench = bench(|_| {});
        // An answer that is not cached, so only the table could serve it again.
        bench.main.set(Behavior::Code { code: rcode::SERVFAIL, after_ms: 10 });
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
