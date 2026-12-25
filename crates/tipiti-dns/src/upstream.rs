//! Layered pools of upstreams: selection, hedging, fallback and probing.

use crate::{
    health::{Candidate, Health, Millis, Outcome, mix, order},
    transport::{Resources, Transport, TransportError, random},
    wire::{Answer, Name, Query, TtlLimits, qtype, rcode},
};
use std::{
    collections::HashMap,
    fmt,
    future::{Future, poll_fn},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tipiti_protocol::{
    api::{HealthState, UpstreamStatus},
    config::{DnsConfig, NO_FALLBACK, Strategy, UpstreamDetail, UpstreamUrl},
};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

/// Upstreams of a pool in use are measured at least this often.
const PROBE_IDLE_AFTER: Millis = 5 * 60_000;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Known-broken upstreams are asked in quick succession as a last resort.
const DESPERATE_DELAY: Duration = Duration::from_millis(50);

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Something that answers queries. [`Transport`] is the real one.
pub trait Exchange: Send + Sync {
    fn exchange<'a>(&'a self, query: &'a Query) -> BoxFuture<'a, Result<Vec<u8>, TransportError>>;

    /// How long a handshake will probably delay the next query, if at all.
    fn expected_handshake(&self) -> Option<Duration> {
        None
    }
}

impl Exchange for Transport {
    fn exchange<'a>(&'a self, query: &'a Query) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Transport::exchange(self, query)
    }

    fn expected_handshake(&self) -> Option<Duration> {
        Transport::expected_handshake(self)
    }
}

/// Milliseconds since the first use of this clock.
fn now() -> Millis {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    Instant::now().saturating_duration_since(*START).as_millis() as Millis
}

pub struct Upstream {
    pub url: Arc<str>,
    exchange: Box<dyn Exchange>,
    health: Mutex<Health>,
    queries: AtomicU64,
    failures: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl Upstream {
    pub fn new(url: &str, exchange: Box<dyn Exchange>) -> Self {
        Self {
            url: url.into(),
            exchange,
            health: Mutex::default(),
            queries: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            last_error: Mutex::new(None),
        }
    }

    fn health<T>(&self, use_health: impl FnOnce(&mut Health) -> T) -> T {
        use_health(&mut self.health.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn record(&self, outcome: Outcome) {
        // Only failures use it, to spread their next try.
        let is_success = matches!(outcome, Outcome::Success { .. } | Outcome::Overtaken);
        let jitter = if is_success { 0 } else { random() as u32 };
        self.health(|h| h.record(outcome, now(), jitter));
    }

    fn note_error(&self, error: String) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        *self.last_error.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
    }

    /// Measures the upstream with a neutral query that reveals nothing.
    async fn probe(&self) {
        let query = Query::new(Name::ROOT, qtype::NS);
        let started = Instant::now();
        let error = match timeout(PROBE_TIMEOUT, self.exchange.exchange(&query)).await {
            Ok(Ok(raw)) => match judge(&raw, &query, PROBE_LIMITS) {
                Judgement::Accept(_) => return self.record(Outcome::Success { latency_us: micros(started) }),
                Judgement::Servfail(_) => "SERVFAIL".into(),
                Judgement::Bogus => "DNSSEC validation failed".into(),
                Judgement::Reject(error) => error,
            },
            Ok(Err(error)) => error.0,
            Err(_) => "timed out".into(),
        };
        self.note_error(error);
        self.record(Outcome::Failure);
    }
}

const PROBE_LIMITS: TtlLimits = TtlLimits { min: 0, max: 0, negative: 0 };

fn micros(since: Instant) -> u32 {
    since.elapsed().as_micros().min(u32::MAX.into()) as u32
}

struct Pool {
    name: String,
    strategy: Strategy,
    members: Vec<(Arc<Upstream>, u16)>,
    fallback: Option<usize>,
    last_used: AtomicU64,
}

impl Pool {
    /// Whether no upstream is expected to answer.
    fn is_down(&self) -> bool {
        self.members.iter().all(|(upstream, _)| upstream.health(|health| health.is_down()))
    }

    /// Tests upstreams that failed before. Trials run beside the client's
    /// query, so they never slow it down.
    fn start_trials(&self) {
        let time = now();
        self.last_used.store(time, Ordering::Relaxed);
        for (upstream, _) in &self.members {
            let is_due = upstream.health(|health| {
                let is_due = health.trial_due(time);
                if is_due {
                    health.begin_trial(time);
                }
                is_due
            });
            if is_due {
                let upstream = upstream.clone();
                tokio::spawn(async move { upstream.probe().await });
            }
        }
    }
}

/// Where a query may go when its pool fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fallback {
    /// Whatever the pool itself says.
    #[default]
    Pool,
    /// Nowhere: the name must not leave the pool.
    Never,
    To(usize),
}

#[derive(Debug)]
pub struct Resolved {
    pub answer: Answer,
    pub upstream: Arc<str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveError {
    /// The resolver validated the answer and it is forged or broken.
    Bogus,
    Exhausted,
}

pub struct Upstreams {
    pools: Vec<Pool>,
    timeout: Duration,
    /// A reload keeps the health and the connections of unchanged upstreams.
    known: HashMap<Identity, Arc<Upstream>>,
}

/// URL, pinned addresses, and the bootstrap servers if they find the address.
type Identity = (String, Vec<String>, Arc<[SocketAddr]>);

impl fmt::Debug for Upstreams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.pools.iter().map(|p| &p.name)).finish()
    }
}

struct Attempt {
    upstream: Arc<Upstream>,
    started: Instant,
    future: BoxFuture<'static, Result<Vec<u8>, TransportError>>,
}

enum Judgement {
    Accept(Answer),
    Servfail(Answer),
    Bogus,
    Reject(String),
}

fn judge(raw: &[u8], query: &Query, limits: TtlLimits) -> Judgement {
    match Answer::parse(raw, query, limits) {
        Err(error) => Judgement::Reject(error.to_string()),
        Ok(answer) if answer.bogus => Judgement::Bogus,
        Ok(answer) => match answer.code {
            rcode::NOERROR | rcode::NXDOMAIN => Judgement::Accept(answer),
            rcode::SERVFAIL => Judgement::Servfail(answer),
            code => Judgement::Reject(crate::wire::code_name(code).into()),
        },
    }
}

enum PoolResult {
    Done(Resolved),
    Bogus,
    Exhausted,
}

impl Upstreams {
    /// Builds the pools of a configuration, reusing upstreams of `previous`.
    pub fn new(config: &DnsConfig, resources: &Resources, previous: Option<&Self>) -> Result<Self, String> {
        let mut known = HashMap::new();
        let mut build = |detail: &UpstreamDetail| -> Result<Arc<Upstream>, String> {
            let is_address = |url: UpstreamUrl| url.host.parse::<IpAddr>().is_ok();
            let is_found = detail.addresses.is_empty() && !detail.url.parse().is_ok_and(is_address);
            let bootstrap = if is_found { resources.bootstrap.clone() } else { [].into() };
            let key = (detail.url.clone(), detail.addresses.clone(), bootstrap);
            if let Some(existing) = known.get(&key).or_else(|| previous?.known.get(&key)) {
                let existing = Arc::clone(existing);
                known.insert(key, existing.clone());
                return Ok(existing);
            }
            let upstream = Arc::new(Upstream::new(&detail.url, Box::new(Transport::new(detail, resources)?)));
            known.insert(key, upstream.clone());
            Ok(upstream)
        };
        let mut pools = Vec::new();
        for pool in &config.pool {
            let mut members = Vec::new();
            for upstream in &pool.upstreams {
                let detail = upstream.detail();
                members.push((build(&detail)?, detail.weight));
            }
            let fallback = pool.fallback.as_deref().filter(|f| *f != NO_FALLBACK);
            pools.push(Pool {
                name: pool.name.clone(),
                strategy: pool.strategy,
                members,
                fallback: fallback.and_then(|name| config.pool.iter().position(|p| p.name == name)),
                last_used: AtomicU64::new(0),
            });
        }
        Ok(Self { pools, timeout: Duration::from_millis(config.timeout_ms.into()), known })
    }

    pub fn pool_index(&self, name: &str) -> Option<usize> {
        self.pools.iter().position(|p| p.name == name)
    }

    /// The pool and its fallbacks in the order to ask them. Those in which every
    /// upstream is down come last, or each query would wait for them first.
    fn route(&self, pool: usize, fallback: Fallback) -> Vec<usize> {
        let mut route = Vec::with_capacity(2);
        let mut next = Some(pool);
        while let Some(index) = next.filter(|i| *i < self.pools.len() && !route.contains(i)) {
            route.push(index);
            next = match fallback {
                Fallback::Never => None,
                Fallback::To(target) if index == pool => Some(target),
                _ => self.pools[index].fallback,
            };
        }
        if route.len() > 1 {
            // Trials notice when a pool that is passed over works again.
            route.iter().map(|&i| &self.pools[i]).take_while(|p| p.is_down()).for_each(Pool::start_trials);
            route.sort_by_key(|&index| self.pools[index].is_down());
        }
        route
    }

    /// Asks the pool, then its fallbacks. Penalties are applied only when some
    /// upstream answered: if all fail together, the local link is the suspect.
    ///
    /// With `has_expired`, the caller would use an expired answer instead of
    /// SERVFAIL. The result is then `Bogus` if a failed validation is the reason.
    pub async fn resolve(
        &self,
        pool: usize,
        fallback: Fallback,
        query: &Arc<Query>,
        client: u64,
        limits: TtlLimits,
        has_expired: bool,
    ) -> Result<Resolved, ResolveError> {
        let deadline = Instant::now() + self.timeout;
        let mut blamed = Vec::new();
        let mut servfail = None;
        let mut result = Err(ResolveError::Exhausted);
        let mut route = self.route(pool, fallback).into_iter();
        while let Some(index) = route.next() {
            // A pool that stays silent must leave time for the next one.
            let left = deadline.saturating_duration_since(Instant::now());
            let share = if route.len() > 0 { left / 2 } else { left };
            let give_up = Instant::now() + share;
            match self
                .ask_pool(
                    &self.pools[index],
                    query,
                    client,
                    limits,
                    (give_up, deadline),
                    &mut blamed,
                    &mut servfail,
                )
                .await
            {
                PoolResult::Done(resolved) => result = Ok(resolved),
                PoolResult::Bogus => result = Err(ResolveError::Bogus),
                PoolResult::Exhausted => continue,
            }
            break;
        }
        if !matches!(result, Err(ResolveError::Exhausted)) {
            for (upstream, outcome) in blamed.drain(..) {
                upstream.record(outcome);
            }
        }
        match (result, servfail) {
            // Someone did answer, so the client may as well see it.
            (Err(ResolveError::Exhausted), Some(resolved)) => {
                let failed = blamed.into_iter().filter(|(_, outcome)| matches!(outcome, Outcome::Servfail));
                let failed = failed.map(|(upstream, _)| upstream);
                if has_expired && Box::pin(failed_validation(failed, query, limits, deadline)).await {
                    return Err(ResolveError::Bogus);
                }
                Ok(resolved)
            }
            (result, _) => result,
        }
    }

    #[expect(clippy::too_many_arguments, reason = "one call site; the state belongs to one resolution")]
    async fn ask_pool(
        &self,
        pool: &Pool,
        query: &Arc<Query>,
        client: u64,
        limits: TtlLimits,
        (give_up, deadline): (Instant, Instant),
        blamed: &mut Vec<(Arc<Upstream>, Outcome)>,
        servfail: &mut Option<Resolved>,
    ) -> PoolResult {
        pool.start_trials();
        let candidate = |(upstream, weight): &(Arc<Upstream>, u16)| {
            upstream.health(|health| Candidate::new(health, *weight))
        };
        let candidates: Vec<_> = pool.members.iter().map(candidate).collect();
        let chance = if pool.strategy == Strategy::Weighted { random() } else { 0 };
        let mut waiting = order(pool.strategy, &candidates, mix(client), chance).into_iter();
        let mut attempts: Vec<Attempt> = Vec::with_capacity(2);
        let mut launch_at = Instant::now();
        loop {
            while waiting.len() > 0 && (attempts.is_empty() || Instant::now() >= launch_at) {
                let Some(index) = waiting.next().map(usize::from) else { break };
                let upstream = pool.members[index].0.clone();
                launch_at = Instant::now()
                    + match pool.strategy {
                        _ if candidates[index].rank >= 2 => DESPERATE_DELAY,
                        Strategy::Parallel => Duration::ZERO,
                        Strategy::Hedged => match upstream.exchange.expected_handshake() {
                            Some(handshake) => upstream.health(|h| h.cold_hedge_delay(handshake)),
                            None => upstream.health(|h| h.hedge_delay()),
                        },
                        // These strategies choose who answers, so they wait longer before moving on.
                        Strategy::Strict | Strategy::Weighted | Strategy::Sticky => upstream
                            .health(|h| h.hedge_delay() * 4)
                            .clamp(Duration::from_millis(300), Duration::from_millis(1500)),
                    };
                upstream.queries.fetch_add(1, Ordering::Relaxed);
                let (server, query) = (upstream.clone(), query.clone());
                attempts.push(Attempt {
                    upstream,
                    started: Instant::now(),
                    future: Box::pin(async move { server.exchange.exchange(&query).await }),
                });
            }
            if attempts.is_empty() {
                return PoolResult::Exhausted;
            }
            let finished = poll_fn(|context| {
                for (index, attempt) in attempts.iter_mut().enumerate() {
                    if let Poll::Ready(result) = attempt.future.as_mut().poll(context) {
                        return Poll::Ready((index, result));
                    }
                }
                Poll::Pending
            });
            let (index, result) = tokio::select! {
                finished = finished => finished,
                () = sleep_until(launch_at), if waiting.len() > 0 => continue,
                () = sleep_until(give_up) => {
                    for attempt in attempts {
                        attempt.upstream.note_error("timed out".into());
                        blamed.push((attempt.upstream, Outcome::Failure));
                        if give_up < deadline {
                            // On a slow link, the next query needs the connection
                            // that this one has begun.
                            tokio::spawn(timeout_at(deadline, attempt.future));
                        }
                    }
                    return PoolResult::Exhausted;
                }
            };
            let Attempt { upstream, started, .. } = attempts.swap_remove(index);
            // A failure means there is no reason to wait before the next one.
            launch_at = Instant::now();
            let error = match result.map(|raw| judge(&raw, query, limits)) {
                Ok(Judgement::Accept(answer)) => {
                    upstream.record(Outcome::Success { latency_us: micros(started) });
                    finish_in_background(attempts, query, deadline);
                    return PoolResult::Done(Resolved { answer, upstream: upstream.url.clone() });
                }
                // An unvalidated answer from someone else would defeat the check.
                Ok(Judgement::Bogus) => return PoolResult::Bogus,
                Ok(Judgement::Servfail(answer)) => {
                    blamed.push((upstream.clone(), Outcome::Servfail));
                    servfail.get_or_insert(Resolved { answer, upstream: upstream.url.clone() });
                    continue;
                }
                Ok(Judgement::Reject(error)) => error,
                Err(error) => error.0,
            };
            upstream.note_error(error);
            blamed.push((upstream, Outcome::Failure));
        }
    }

    /// Probes upstreams that real traffic did not reach lately. Pools nobody
    /// uses stay silent. Call about once a minute.
    pub async fn probe_idle(&self) {
        let time = now();
        let mut probes = tokio::task::JoinSet::new();
        for pool in &self.pools {
            let used = pool.last_used.load(Ordering::Relaxed);
            if used == 0 || time.saturating_sub(used) > PROBE_IDLE_AFTER {
                continue;
            }
            for (upstream, _) in &pool.members {
                let due = upstream.health(|health| {
                    let due = health.trial_due(time)
                        || health.state() != HealthState::Open
                            && time.saturating_sub(health.last_used()) > PROBE_IDLE_AFTER;
                    if due {
                        health.begin_trial(time);
                    }
                    due
                });
                if due {
                    let upstream = upstream.clone();
                    probes.spawn(async move {
                        // Spread out, so that a pool does not wake every connection at once.
                        tokio::time::sleep(Duration::from_millis(random() % 5_000)).await;
                        upstream.probe().await;
                    });
                }
            }
        }
        while probes.join_next().await.is_some() {}
    }

    pub fn status(&self) -> Vec<UpstreamStatus> {
        let members = self.pools.iter().flat_map(|pool| pool.members.iter().map(move |(u, _)| (pool, u)));
        members
            .map(|(pool, upstream)| {
                let health = upstream.health(|h| h.clone());
                UpstreamStatus {
                    pool: pool.name.clone(),
                    url: upstream.url.to_string(),
                    state: health.state(),
                    latency_us: health.latency_us(),
                    p95_us: health.p95_us(),
                    queries: upstream.queries.load(Ordering::Relaxed),
                    failures: upstream.failures.load(Ordering::Relaxed),
                    last_error: upstream.last_error.lock().unwrap_or_else(PoisonError::into_inner).clone(),
                }
            })
            .collect()
    }
}

/// Whether one of the upstreams that said SERVFAIL did so because the answer did
/// not pass its validation. It then answers when asked not to validate. One that
/// cannot reach the servers of the name fails again.
async fn failed_validation(
    upstreams: impl Iterator<Item = Arc<Upstream>>,
    query: &Query,
    limits: TtlLimits,
    deadline: Instant,
) -> bool {
    if query.checking_disabled {
        return false;
    }
    let mut checks = tokio::task::JoinSet::new();
    for upstream in upstreams {
        let query = Query { checking_disabled: true, ..*query };
        checks.spawn(timeout_at(deadline, async move {
            let raw = upstream.exchange.exchange(&query).await;
            raw.is_ok_and(|raw| matches!(judge(&raw, &query, limits), Judgement::Accept(_)))
        }));
    }
    while let Some(check) = checks.join_next().await {
        if matches!(check, Ok(Ok(true))) {
            return true;
        }
    }
    false
}

/// Lets overtaken attempts finish. Cancelling them would abort handshakes that
/// are merely slow, and the upstream would never get its connection.
fn finish_in_background(attempts: Vec<Attempt>, query: &Arc<Query>, deadline: Instant) {
    for Attempt { upstream, started, future } in attempts {
        upstream.record(Outcome::Overtaken);
        let query = query.clone();
        tokio::spawn(async move {
            let error = match timeout_at(deadline, future).await {
                Ok(Ok(raw)) => match judge(&raw, &query, PROBE_LIMITS) {
                    Judgement::Accept(_) => {
                        return upstream.record(Outcome::Success { latency_us: micros(started) });
                    }
                    Judgement::Servfail(_) | Judgement::Bogus => return upstream.record(Outcome::Servfail),
                    Judgement::Reject(error) => error,
                },
                Ok(Err(error)) => error.0,
                Err(_) => "timed out".into(),
            };
            upstream.note_error(error);
            upstream.record(Outcome::Failure);
        });
    }
}

/// Sends one probe to an upstream that is not part of the configuration yet.
pub async fn test(detail: &UpstreamDetail, resources: &Resources) -> Result<Duration, String> {
    let transport = Transport::new(detail, resources)?;
    let query = Query::new(Name::ROOT, qtype::NS);
    let started = Instant::now();
    let raw = timeout(PROBE_TIMEOUT, transport.exchange(&query))
        .await
        .map_err(|_| format!("no answer within {} seconds", PROBE_TIMEOUT.as_secs()))?
        .map_err(|e| e.0)?;
    match judge(&raw, &query, PROBE_LIMITS) {
        Judgement::Accept(_) => Ok(started.elapsed()),
        Judgement::Servfail(_) => Err("answered SERVFAIL".into()),
        Judgement::Bogus => Err("answered that DNSSEC validation failed".into()),
        Judgement::Reject(error) => Err(format!("answered {error}")),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::wire::testing::response;

    /// What a [`FakeServer`] does with every query.
    #[derive(Clone, Copy, Debug)]
    pub enum Behavior {
        Reply {
            after_ms: u64,
        },
        Code {
            code: u8,
            after_ms: u64,
        },
        /// An alias to `target`, then its address.
        Alias {
            target: &'static str,
        },
        Bogus,
        /// Fails to validate its answer and does not say why.
        Unverified,
        /// Never answers, like a dropped packet.
        Silent,
        Refuse,
        /// A defect in the program.
        Panic,
    }

    /// An upstream whose behaviour tests can change at any time.
    #[derive(Clone)]
    pub struct FakeServer(pub Arc<FakeState>);

    pub struct FakeState {
        pub behavior: Mutex<Behavior>,
        pub received: AtomicU64,
        /// Milliseconds of the handshake that the next query has to wait for.
        pub handshake_ms: AtomicU64,
        address: u8,
    }

    impl FakeServer {
        pub fn new(address: u8, behavior: Behavior) -> Self {
            Self(Arc::new(FakeState {
                behavior: Mutex::new(behavior),
                received: AtomicU64::new(0),
                handshake_ms: AtomicU64::new(0),
                address,
            }))
        }
        pub fn set(&self, behavior: Behavior) {
            *self.0.behavior.lock().unwrap() = behavior;
        }
        /// Closes the connection, so that the next query needs a handshake.
        pub fn disconnect(&self, handshake_ms: u64) {
            self.0.handshake_ms.store(handshake_ms, Ordering::Relaxed);
        }
        pub fn received(&self) -> u64 {
            self.0.received.load(Ordering::Relaxed)
        }
    }

    impl Exchange for FakeServer {
        fn exchange<'a>(&'a self, query: &'a Query) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
            Box::pin(async move {
                self.0.received.fetch_add(1, Ordering::Relaxed);
                let behavior = *self.0.behavior.lock().unwrap();
                let wait = |ms| tokio::time::sleep(Duration::from_millis(ms));
                wait(self.0.handshake_ms.load(Ordering::Relaxed)).await;
                self.0.handshake_ms.store(0, Ordering::Relaxed);
                match behavior {
                    Behavior::Reply { after_ms } => {
                        wait(after_ms).await;
                        let data = vec![10, 0, 0, self.0.address];
                        let records =
                            [(query.qtype, 300, if query.qtype == qtype::A { data } else { Vec::new() })];
                        Ok(response(query, 0, &records, &[]))
                    }
                    Behavior::Code { code, after_ms } => {
                        wait(after_ms).await;
                        Ok(response(query, code, &[], &[]))
                    }
                    Behavior::Alias { target } => {
                        let alias = (qtype::CNAME, 300, crate::wire::testing::wire_name(target));
                        let address = (qtype::A, 300, vec![10, 0, 0, self.0.address]);
                        Ok(response(query, 0, &[alias, address], &[]))
                    }
                    Behavior::Bogus => {
                        let mut raw = response(query, rcode::SERVFAIL, &[], &[]);
                        let length_at = raw.len() - 2;
                        raw[length_at..].copy_from_slice(&[0, 6]);
                        raw.extend_from_slice(&[0, 15, 0, 2, 0, 6]);
                        Ok(raw)
                    }
                    Behavior::Unverified => {
                        let code = if query.checking_disabled { 0 } else { rcode::SERVFAIL };
                        Ok(response(query, code, &[(qtype::A, 300, vec![10, 6, 6, 6])], &[]))
                    }
                    Behavior::Silent => std::future::pending().await,
                    Behavior::Panic => panic!("a fake defect"),
                    Behavior::Refuse => Err(TransportError("connection refused".into())),
                }
            })
        }

        fn expected_handshake(&self) -> Option<Duration> {
            Some(self.0.handshake_ms.load(Ordering::Relaxed)).filter(|&ms| ms > 0).map(Duration::from_millis)
        }
    }

    impl Upstreams {
        pub fn rename_for_test(&mut self, names: &[&str]) {
            for (pool, name) in self.pools.iter_mut().zip(names) {
                pool.name = (*name).into();
            }
        }
    }

    /// Pools of fakes: `(strategy, servers, fallback)`.
    pub fn pools(list: &[(Strategy, &[&FakeServer], Option<usize>)]) -> Upstreams {
        let pools = list.iter().enumerate().map(|(n, (strategy, servers, fallback))| Pool {
            name: format!("pool{n}"),
            strategy: *strategy,
            members: servers
                .iter()
                .map(|s| {
                    (Arc::new(Upstream::new(&format!("fake{}", s.0.address), Box::new((*s).clone()))), 1)
                })
                .collect(),
            fallback: *fallback,
            last_used: AtomicU64::new(0),
        });
        Upstreams { pools: pools.collect(), timeout: Duration::from_secs(5), known: HashMap::new() }
    }
}

#[cfg(test)]
mod tests {
    use super::{testing::*, *};
    use crate::wire::testing::LIMITS;
    use Behavior::*;
    use tipiti_protocol::config::UpstreamConfig;

    fn query() -> Arc<Query> {
        Arc::new(Query::new("example.com".parse().unwrap(), qtype::A))
    }

    async fn ask(upstreams: &Upstreams) -> Result<Resolved, ResolveError> {
        upstreams.resolve(0, Fallback::Pool, &query(), 1, LIMITS, false).await
    }

    fn state(upstreams: &Upstreams, url: &str) -> HealthState {
        upstreams.status().into_iter().find(|s| s.url == url).unwrap().state
    }

    const FAST: Behavior = Reply { after_ms: 10 };

    #[test]
    fn new_bootstrap_servers_replace_only_the_upstreams_that_ask_them() {
        let urls = ["udp://dns.example", "udp://pinned.example", "udp://192.0.2.1", "udp://[2001:db8::1]"];
        let mut config = DnsConfig::default();
        config.pool.truncate(1);
        config.pool[0].upstreams = urls
            .iter()
            .map(|url| {
                let addresses = if url.contains("pinned") { vec!["192.0.2.2".into()] } else { vec![] };
                UpstreamConfig::Detail(UpstreamDetail { url: (*url).into(), addresses, weight: 1 })
            })
            .collect();
        let build = |bootstrap: &str, previous: Option<&Upstreams>| {
            let resources = Resources::new(vec![bootstrap.parse().unwrap()], rustls::RootCertStore::empty());
            Upstreams::new(&config, &resources, previous).unwrap()
        };
        let first = build("192.0.2.53:53", None);
        let kept = |new: &Upstreams| -> Vec<_> {
            let pairs = first.pools[0].members.iter().zip(&new.pools[0].members);
            pairs.map(|((old, _), (new, _))| Arc::ptr_eq(old, new)).collect()
        };
        assert_eq!(kept(&build("192.0.2.53:53", Some(&first))), [true; 4], "kept without a change");
        let changed = build("192.0.2.54:53", Some(&first));
        assert_eq!(kept(&changed), [false, true, true, true], "kept with another bootstrap server");
    }

    #[tokio::test(start_paused = true)]
    async fn hedging_asks_a_second_upstream_only_when_the_first_is_slow() {
        let (a, b) = (FakeServer::new(1, FAST), FakeServer::new(2, Reply { after_ms: 30 }));
        let upstreams = pools(&[(Strategy::Hedged, &[&a, &b], None)]);
        for _ in 0..20 {
            ask(&upstreams).await.unwrap();
        }
        assert_eq!((a.received(), b.received()), (19, 1), "the second is measured once, then left alone");

        a.set(Reply { after_ms: 2_000 });
        let started = Instant::now();
        let resolved = ask(&upstreams).await.unwrap();
        assert_eq!(&*resolved.upstream, "fake2");
        assert!(started.elapsed() < Duration::from_millis(60), "{:?}", started.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn outage_and_recovery() {
        let (a, b) = (FakeServer::new(1, FAST), FakeServer::new(2, Reply { after_ms: 40 }));
        let upstreams = pools(&[(Strategy::Strict, &[&a, &b], None)]);
        assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake1");
        a.set(Refuse);
        for _ in 0..40 {
            assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake2");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert_eq!(state(&upstreams, "fake1"), HealthState::Open);
        assert!(a.received() <= 9, "{} queries reached a dead upstream", a.received());
        a.set(FAST);
        tokio::time::sleep(Duration::from_secs(70)).await;
        ask(&upstreams).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(state(&upstreams, "fake1"), HealthState::Healthy);
        assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake1");
    }

    #[tokio::test(start_paused = true)]
    async fn packet_loss_never_reaches_the_client() {
        for strategy in
            [Strategy::Hedged, Strategy::Strict, Strategy::Weighted, Strategy::Parallel, Strategy::Sticky]
        {
            let (a, b) = (FakeServer::new(1, FAST), FakeServer::new(2, FAST));
            let upstreams = pools(&[(strategy, &[&a, &b], None)]);
            for n in 0..100 {
                a.set(if n % 3 == 0 { Silent } else { FAST });
                let started = Instant::now();
                assert!(ask(&upstreams).await.is_ok(), "{strategy:?} query {n}");
                assert!(
                    started.elapsed() < Duration::from_secs(2),
                    "{strategy:?} took {:?}",
                    started.elapsed()
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_upstream_stops_costing_time() {
        let (a, b) = (FakeServer::new(1, Silent), FakeServer::new(2, Reply { after_ms: 20 }));
        let upstreams = pools(&[(Strategy::Hedged, &[&a, &b], None)]);
        for _ in 0..4 {
            ask(&upstreams).await.unwrap();
        }
        let started = Instant::now();
        ask(&upstreams).await.unwrap();
        assert!(started.elapsed() < Duration::from_millis(25), "{:?}", started.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn total_link_failure_penalizes_nobody() {
        let (a, b, c) = (FakeServer::new(1, Refuse), FakeServer::new(2, Silent), FakeServer::new(3, Refuse));
        let upstreams = pools(&[(Strategy::Hedged, &[&a, &b], Some(1)), (Strategy::Strict, &[&c], None)]);
        for _ in 0..10 {
            assert_eq!(ask(&upstreams).await.unwrap_err(), ResolveError::Exhausted);
        }
        for url in ["fake1", "fake2", "fake3"] {
            assert_eq!(state(&upstreams, url), HealthState::Healthy, "{url}");
        }
        for server in [&a, &b, &c] {
            server.set(FAST);
        }
        let started = Instant::now();
        assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake1");
        assert!(started.elapsed() < Duration::from_millis(20));
    }

    #[tokio::test(start_paused = true)]
    async fn negative_answers_never_trigger_fallback() {
        for code in [rcode::NXDOMAIN, rcode::NOERROR] {
            let (a, b) = (FakeServer::new(1, Code { code, after_ms: 5 }), FakeServer::new(2, FAST));
            let upstreams = pools(&[(Strategy::Strict, &[&a], Some(1)), (Strategy::Strict, &[&b], None)]);
            assert_eq!(ask(&upstreams).await.unwrap().answer.code, code);
            assert_eq!(b.received(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_follows_pool_route_and_never_leaks() {
        let (a, b, c) = (FakeServer::new(1, Refuse), FakeServer::new(2, FAST), FakeServer::new(3, FAST));
        let upstreams = pools(&[
            (Strategy::Strict, &[&a], Some(1)),
            (Strategy::Strict, &[&b], None),
            (Strategy::Strict, &[&c], None),
        ]);
        assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake2");
        let to = |fallback| {
            let u = &upstreams;
            async move { u.resolve(0, fallback, &query(), 1, LIMITS, false).await }
        };
        assert_eq!(&*to(Fallback::To(2)).await.unwrap().upstream, "fake3");
        let before = (b.received(), c.received());
        assert_eq!(to(Fallback::Never).await.unwrap_err(), ResolveError::Exhausted);
        assert_eq!((b.received(), c.received()), before);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_pool_leaves_time_for_its_fallback() {
        let (a, b) = (FakeServer::new(1, FAST), FakeServer::new(2, FAST));
        let upstreams = pools(&[(Strategy::Hedged, &[&a], Some(1)), (Strategy::Hedged, &[&b], None)]);
        let timed = async || {
            let started = Instant::now();
            let upstream = ask(&upstreams).await.map(|resolved| resolved.upstream.to_string());
            (upstream, started.elapsed().as_millis())
        };
        assert_eq!(timed().await, (Ok("fake1".into()), 10));
        a.set(Silent);
        // Half of the 5 seconds, until it is known that the pool is down.
        for n in 0..5 {
            assert_eq!(timed().await, (Ok("fake2".into()), 2_510), "query {n} of the outage");
        }
        for n in 0..100 {
            assert_eq!(timed().await, (Ok("fake2".into()), 10), "query {n} after that");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        // The pool that is down is asked again when there is nothing else.
        b.set(Refuse);
        a.set(FAST);
        assert_eq!(timed().await, (Ok("fake1".into()), 10), "the fallback fails before a trial");
        assert_eq!(timed().await, (Ok("fake1".into()), 10), "the pool answers again");
    }

    /// An upstream that needs a handshake first. Like a real one, it has no
    /// connection when the handshake is cancelled.
    struct FakeHandshake {
        takes: Duration,
        is_connected: std::sync::atomic::AtomicBool,
        server: FakeServer,
    }

    impl Exchange for FakeHandshake {
        fn exchange<'a>(&'a self, query: &'a Query) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
            Box::pin(async move {
                if !self.is_connected.load(Ordering::Relaxed) {
                    tokio::time::sleep(self.takes).await;
                    self.is_connected.store(true, Ordering::Relaxed);
                }
                self.server.exchange(query).await
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_link_connects_although_there_is_a_fallback() {
        for takes in [2_600, 3_500, 4_500].map(Duration::from_millis) {
            let server = FakeServer::new(1, FAST);
            let mut upstreams =
                pools(&[(Strategy::Hedged, &[&server], Some(1)), (Strategy::Hedged, &[&server], None)]);
            for (n, pool) in upstreams.pools.iter_mut().enumerate() {
                let exchange =
                    FakeHandshake { takes, is_connected: Default::default(), server: server.clone() };
                pool.members = vec![(Arc::new(Upstream::new(&format!("slow{n}"), Box::new(exchange))), 1)];
            }
            let _ = ask(&upstreams).await;
            for n in 1..20 {
                assert!(ask(&upstreams).await.is_ok(), "handshakes of {takes:?}: query {n} got no answer");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_pool_that_was_down_returns_after_a_trial() {
        let (a, b) = (FakeServer::new(1, Silent), FakeServer::new(2, FAST));
        let upstreams = pools(&[(Strategy::Strict, &[&a], Some(1)), (Strategy::Strict, &[&b], None)]);
        for _ in 0..10 {
            assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake2");
        }
        assert_eq!(state(&upstreams, "fake1"), HealthState::Open);
        a.set(FAST);
        // The longest pause between trials is 75 seconds.
        for _ in 0..80 {
            ask(&upstreams).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake1");
    }

    #[tokio::test(start_paused = true)]
    async fn names_that_must_not_leave_a_silent_pool_get_the_whole_time() {
        let (a, b) = (FakeServer::new(1, Reply { after_ms: 4_000 }), FakeServer::new(2, FAST));
        let upstreams = pools(&[(Strategy::Strict, &[&a], Some(1)), (Strategy::Strict, &[&b], None)]);
        let never = async || upstreams.resolve(0, Fallback::Never, &query(), 1, LIMITS, false).await;
        assert_eq!(&*never().await.unwrap().upstream, "fake1");
        a.set(Silent);
        for _ in 0..10 {
            assert_eq!(never().await.unwrap_err(), ResolveError::Exhausted);
        }
        assert_eq!(b.received(), 0, "queries that left the pool");
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_cycles_end() {
        let (a, b) = (FakeServer::new(1, Refuse), FakeServer::new(2, Refuse));
        let upstreams = pools(&[(Strategy::Strict, &[&a], Some(1)), (Strategy::Strict, &[&b], Some(0))]);
        assert_eq!(ask(&upstreams).await.unwrap_err(), ResolveError::Exhausted);
        assert_eq!((a.received(), b.received()), (1, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn servfail_tries_another_and_bogus_does_not() {
        let (a, b) =
            (FakeServer::new(1, Code { code: rcode::SERVFAIL, after_ms: 5 }), FakeServer::new(2, FAST));
        let upstreams = pools(&[(Strategy::Strict, &[&a, &b], None)]);
        assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake2");
        b.set(Refuse);
        assert_eq!(ask(&upstreams).await.unwrap().answer.code, rcode::SERVFAIL, "the only answer there is");
        b.set(FAST);
        a.set(Bogus);
        let before = b.received();
        assert_eq!(ask(&upstreams).await.unwrap_err(), ResolveError::Bogus);
        assert_eq!(b.received(), before);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_handshakes_are_not_cancelled() {
        let (a, b) =
            (FakeServer::new(1, Reply { after_ms: 1_000 }), FakeServer::new(2, Reply { after_ms: 5 }));
        let upstreams = pools(&[(Strategy::Hedged, &[&a, &b], None)]);
        assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake2");
        tokio::time::sleep(Duration::from_secs(2)).await;
        let status = upstreams.status();
        assert!(status[0].latency_us >= 500_000, "the slow answer was measured: {}", status[0].latency_us);
        assert_eq!(status[0].state, HealthState::Healthy);
    }

    #[tokio::test(start_paused = true)]
    async fn only_pools_in_use_are_probed() {
        let (a, b, c) = (FakeServer::new(1, FAST), FakeServer::new(2, FAST), FakeServer::new(3, FAST));
        let upstreams = pools(&[(Strategy::Strict, &[&a, &b], None), (Strategy::Strict, &[&c], None)]);
        tokio::time::sleep(Duration::from_secs(1)).await;
        ask(&upstreams).await.unwrap();
        tokio::time::sleep(Duration::from_secs(299)).await;
        ask(&upstreams).await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        upstreams.probe_idle().await;
        assert_eq!((a.received(), b.received(), c.received()), (2, 1, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_handshake_after_a_pause_does_not_bring_in_the_second_upstream() {
        let (a, b) = (FakeServer::new(1, FAST), FakeServer::new(2, Reply { after_ms: 30 }));
        let upstreams = pools(&[(Strategy::Hedged, &[&a, &b], None)]);
        // A busy period, in which the first answers in 10 ms.
        for _ in 0..40 {
            ask(&upstreams).await.unwrap();
        }
        for pause in 1..=8 {
            tokio::time::sleep(Duration::from_secs(33)).await;
            a.disconnect(70);
            b.disconnect(70);
            let before = a.received() + b.received();
            ask(&upstreams).await.unwrap();
            assert_eq!(a.received() + b.received() - before, 1, "upstreams asked after pause {pause}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_upstream_without_a_connection_costs_time_only_once() {
        let (a, b) = (FakeServer::new(1, FAST), FakeServer::new(2, Reply { after_ms: 30 }));
        let upstreams = pools(&[(Strategy::Hedged, &[&a, &b], None)]);
        for _ in 0..40 {
            ask(&upstreams).await.unwrap();
        }
        a.set(Silent);
        a.disconnect(70);
        let mut waits = Vec::new();
        for _ in 0..4 {
            // The handshake never ends, so every query finds no connection.
            a.disconnect(70);
            let started = Instant::now();
            assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake2");
            waits.push(started.elapsed().as_millis());
        }
        // 150 ms before the second is asked, its usual 15 ms, and at last nothing.
        assert_eq!(waits, [150 + 30, 15 + 30, 15 + 30, 30], "milliseconds until the answer");

        // A refused connection is skipped at once, however long handshakes take.
        let (a, b) = (FakeServer::new(1, Refuse), FakeServer::new(2, FAST));
        let upstreams = pools(&[(Strategy::Hedged, &[&a, &b], None)]);
        let started = Instant::now();
        assert_eq!(&*ask(&upstreams).await.unwrap().upstream, "fake2");
        assert_eq!(started.elapsed(), Duration::from_millis(10), "time until the answer");
    }
}
