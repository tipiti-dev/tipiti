//! Two instances that work together. Settings are changed on the first one. The
//! second one asks it every few seconds, takes them into its own configuration
//! file and so works on without it.

mod code;
mod fit;
mod identity;
mod link;
mod share;

use crate::{
    app::App,
    config_file::{ConfigError, Document},
    proxy::OtherProxy,
};
use ampulex_api::{ApiFailure, ApiResult, auth};
use ampulex_platform::{files, interfaces, lock};
use ampulex_protocol::{
    Config,
    api::{
        DevicePause, Empty, PairCertified, PairCode, PairHello, PairJoin, PairJoined, PairKey, PairPeer,
        PairRequest, PairRole, PairStatus, PairSync, PairUpdate, Pauses, TokenScope,
    },
    config::{PairConfig, Preferred},
    net::{InterfaceAddress, is_private},
};
use base64::{Engine, prelude::BASE64_STANDARD};
use code::Code;
use hyper::Method;
pub use identity::Identity;
use link::{CallError, Caller, Link};
use share::{Peer, Sharing};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

const LINK: &str = "pair.json";
/// The configuration of the second instance from before it was the second.
const BEFORE: &str = "before-pairing.toml";
/// The address of the other instance's DNS server. A script of the OpenWrt
/// package, `pair-dhcp`, tells the DHCP server.
const DNS: &str = "pair-dns";
/// How often the second instance asks the first. A pause takes this long to arrive.
const INTERVAL: Duration = Duration::from_secs(3);
/// After this long without a word, the other instance counts as away.
const AWAY_AFTER: Duration = Duration::from_secs(12);
/// How long a code can be used.
const CODE_LIFETIME: Duration = Duration::from_secs(600);
/// Settings that could not be used are tried again after this long.
const RETRY: Duration = Duration::from_secs(60);
/// The seconds by which a pause may differ on both instances.
const PAUSE_TOLERANCE: u64 = 2;

struct Offer {
    secret: String,
    expires: Instant,
}

impl Offer {
    /// Nobody guesses 128 bits, so wrong ones need no count.
    fn fits(&self, secret: &str, now: Instant) -> bool {
        self.expires > now && auth::same(&self.secret, secret)
    }
}

/// What the first instance knows of the second. That there is one is in the
/// credentials, as a token with the scope `pair`.
#[derive(Default)]
struct FirstSide {
    offer: Option<Offer>,
    peer: Option<(PairHello, Instant)>,
}

/// What happened to the last settings of the first instance.
#[derive(Clone)]
struct Taken {
    /// Their revision there.
    revision: String,
    /// The revision of the shared settings here after that. Once it is another
    /// one, somebody has edited the file.
    own: String,
    /// When to try again, if they could not be used.
    retry: Option<Instant>,
}

impl Taken {
    /// Whether the first instance has to send its settings only if they changed.
    fn is_current(&self, own: &str, now: Instant) -> bool {
        self.own == own && self.retry.is_none_or(|retry| retry > now)
    }
}

struct SecondSide {
    link: Link,
    hello: Option<PairHello>,
    seen: Option<Instant>,
    /// When `hello` came. A refusal is an answer, but says nothing new.
    heard: Option<Instant>,
    /// Why the first instance does not answer.
    away: Option<String>,
    /// Why its settings are not in use.
    problem: Option<String>,
    taken: Option<Taken>,
    /// Why the proxy here cannot use the CA of the first instance, and when to
    /// try again.
    ca_problem: Option<(String, Instant)>,
}

impl SecondSide {
    fn new(link: Link) -> Self {
        Self {
            link,
            hello: None,
            seen: None,
            heard: None,
            away: None,
            problem: None,
            taken: None,
            ca_problem: None,
        }
    }

    /// What the first instance last said of itself, and when.
    fn last_hello(&self) -> Option<(PairHello, Instant)> {
        Some((self.hello.clone()?, self.heard?))
    }

    /// It answered, but did not accept the question.
    fn is_refused(&mut self, problem: String) {
        (self.seen, self.problem) = (Some(Instant::now()), Some(problem));
    }
}

/// The settings that both instances share, as the first one sends them.
struct Shared {
    text: String,
    revision: String,
}

pub struct Pairing {
    data: PathBuf,
    pub identity: Arc<Identity>,
    first: Mutex<FirstSide>,
    second: Mutex<Option<SecondSide>>,
    caller: tokio::sync::Mutex<Caller>,
    /// Wakes the second instance's loop after a pairing began or ended.
    changed: Notify,
    shared: Mutex<Option<(Arc<Document>, Arc<Shared>)>>,
    /// What the file [`DNS`] has; empty without one.
    dns: Mutex<String>,
    sharing: Mutex<Sharing>,
    /// Asks for a look at the listeners after this machine took an address.
    pub needs_listener: Notify,
}

fn is_recent(seen: Option<Instant>) -> bool {
    seen.is_some_and(|seen| seen.elapsed() < AWAY_AFTER)
}

impl Pairing {
    pub fn open(data: &Path) -> Self {
        let path = data.join(LINK);
        let link = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string()).map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        };
        let link = link.unwrap_or_else(|error| {
            eprintln!("ampulexd: cannot read {}: {error}; pair the instances again", path.display());
            None
        });
        Self {
            data: data.to_owned(),
            identity: Identity::open(data),
            first: Mutex::default(),
            second: Mutex::new(link.map(SecondSide::new)),
            caller: tokio::sync::Mutex::default(),
            changed: Notify::new(),
            shared: Mutex::default(),
            dns: Mutex::new(std::fs::read_to_string(data.join(DNS)).unwrap_or_default().trim().into()),
            sharing: Mutex::default(),
            needs_listener: Notify::new(),
        }
    }

    fn link(&self) -> Option<Link> {
        lock(&self.second).as_ref().map(|side| side.link.clone())
    }

    /// The name of the first instance, if this is the second one.
    pub fn first_name(&self) -> Option<String> {
        lock(&self.second).as_ref().map(|side| side.link.name.clone())
    }

    /// Changes what is known of the first instance, unless the pairing that
    /// `token` belongs to is over by now.
    fn note<T>(&self, token: &str, change: impl FnOnce(&mut SecondSide) -> T) -> Option<T> {
        lock(&self.second).as_mut().filter(|side| side.link.token == token).map(change)
    }

    fn save(&self, link: &Link) -> Result<(), String> {
        let path = self.data.join(LINK);
        let bytes = serde_json::to_vec(link).map_err(|e| e.to_string())?;
        files::write_private(&path, &bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    /// Keeps the address of the other instance's DNS server in a file. Nothing
    /// is written unless it is another one.
    fn name_dns(&self, address: &str) {
        let mut written = lock(&self.dns);
        if *written == address {
            return;
        }
        let path = self.data.join(DNS);
        let result = match address {
            "" => std::fs::remove_file(&path),
            _ => files::write_atomic(&path, format!("{address}\n").as_bytes()),
        };
        match result {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                eprintln!("ampulexd: cannot change {}: {error}", path.display());
            }
            _ => address.clone_into(&mut written),
        }
    }

    /// What both instances share in `document`, without the defaults: another
    /// version may not know a setting, which matters only if someone uses it.
    fn shared(&self, document: &Arc<Document>) -> Result<Arc<Shared>, ConfigError> {
        let mut last = lock(&self.shared);
        if let Some((of, shared)) = &*last
            && Arc::ptr_eq(of, document)
        {
            return Ok(shared.clone());
        }
        let minimal = Document::parse(String::new())?.with_config(document.config.shared_part())?;
        let shared = Arc::new(Shared { revision: minimal.revision(), text: minimal.text });
        *last = Some((document.clone(), shared.clone()));
        Ok(shared)
    }

    /// Refuses a change of shared settings on the second instance.
    pub fn check_change(first: Option<&str>, old: &Config, new: &Config) -> Result<(), ConfigError> {
        match first {
            Some(first) if old.shared_part() != new.shared_part() => {
                Err(ConfigError::FromFirst(first.to_owned()))
            }
            _ => Ok(()),
        }
    }
}

/// Where another machine can reach these listeners, IPv4 first.
fn reachable(listening: &[SocketAddr], own: &[InterfaceAddress]) -> Vec<SocketAddr> {
    let mut found: Vec<SocketAddr> = Vec::new();
    for listener in listening {
        let is_same = |a: &&InterfaceAddress| a.up && a.address.is_ipv4() == listener.is_ipv4();
        if listener.ip().is_unspecified() {
            found.extend(own.iter().filter(is_same).map(|a| SocketAddr::new(a.address, listener.port())));
        } else {
            found.push(SocketAddr::new(listener.ip(), listener.port()));
        }
    }
    let is_usable = |ip: IpAddr| {
        let is_link_local = match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        };
        is_private(ip) && !is_link_local
    };
    found.retain(|address| is_usable(address.ip()));
    // Both can be on one machine, but another one has no use for this.
    if found.iter().any(|address| !address.ip().is_loopback()) {
        found.retain(|address| !address.ip().is_loopback());
    }
    found.sort_by_key(SocketAddr::is_ipv6);
    let mut known = std::collections::HashSet::new();
    found.retain(|address| known.insert(*address));
    found
}

/// Addresses of the other instance, those in the networks of this one first. One
/// that is also an address here, as of a bridge for containers, leads nowhere.
fn nearest_first(addresses: &[String], own: &[InterfaceAddress]) -> Vec<SocketAddr> {
    let networks = crate::services::on_link(own);
    let mut found: Vec<SocketAddr> = addresses.iter().filter_map(|address| address.parse().ok()).collect();
    found.sort_by_key(|address| {
        let ip = address.ip();
        if own.iter().any(|own| own.address == ip) {
            2
        } else {
            u8::from(!networks.iter().any(|network| network.contains(ip)))
        }
    });
    found
}

/// The address at which devices can use the DNS server of the other instance.
/// DHCP has no place for a port, and this option only for IPv4. `None` while it
/// does not say one, as when it starts. A public one would get the queries of
/// this network.
fn dns_for_devices(listening: &[SocketAddr]) -> Option<String> {
    let usable = |address: &&SocketAddr| {
        let ip = address.ip();
        address.port() == 53 && ip.is_ipv4() && is_private(ip) && !ip.is_loopback()
    };
    listening.iter().find(usable).map(|address| address.ip().to_string())
}

/// Whether devices should use the proxy of the other instance while both work.
fn prefers_other(pair: &PairConfig, is_first: bool, own_memory: u64, other_memory: u64) -> bool {
    match pair.prefer {
        Preferred::First => !is_first,
        Preferred::Second => is_first,
        // Both have to come to the same answer.
        Preferred::Auto if own_memory == other_memory => !is_first,
        Preferred::Auto => other_memory > own_memory,
    }
}

/// Whether this instance has the shared addresses while both could. The first
/// instance decides, because the second may not have its current settings.
fn leads(peer: &PairHello, by_own_settings: impl FnOnce() -> bool) -> bool {
    peer.is_preferred.map_or_else(by_own_settings, |is_preferred| !is_preferred)
}

/// Whether the proxy here, with the root `own`, needs a certificate of the other one.
fn is_certificate_due(own: &str, theirs: &str, needs_certifying: bool) -> bool {
    own != theirs || needs_certifying
}

/// Whether a pause with so many seconds left is not the same one. The answer
/// with them was on its way for a moment.
fn differs(here: u64, there: u64) -> bool {
    (here == 0) != (there == 0) || here.abs_diff(there) > PAUSE_TOLERANCE
}

/// The devices whose pause has to change, with its new time.
fn device_pauses<'a>(here: &'a [(String, u64)], there: &'a [DevicePause]) -> Vec<(&'a str, u64)> {
    let is_over = |(id, _): &&(String, u64)| !there.iter().any(|pause| pause.device == *id);
    let ended = here.iter().filter(is_over).map(|(id, _)| (id.as_str(), 0));
    let seconds = |id: &str| here.iter().find(|(other, _)| other == id).map_or(0, |(_, seconds)| *seconds);
    let changed = there.iter().filter(|pause| differs(seconds(&pause.device), pause.seconds));
    ended.chain(changed.map(|pause| (pause.device.as_str(), pause.seconds))).collect()
}

fn random_secret() -> Result<[u8; 16], ApiFailure> {
    let mut secret = [0; 16];
    aws_lc_rs::rand::fill(&mut secret).map_err(|_| ApiFailure::new(500, "no random numbers available"))?;
    Ok(secret)
}

/// Runs work that waits for the disk outside the async threads.
async fn off_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> ApiResult<T> {
    tokio::task::spawn_blocking(work).await.map_err(|e| ApiFailure::new(500, e.to_string()))
}

fn failed(error: impl ToString) -> ApiFailure {
    ApiFailure::new(500, error.to_string())
}

impl App {
    fn hello(&self) -> PairHello {
        // The shared ones can lead to either instance.
        let shared = self.shared_addresses();
        let mut own = interfaces::addresses().unwrap_or_default();
        own.retain(|own| !shared.contains(&own.address));
        let mut listeners = self.listening();
        listeners.retain(|(_, listener)| !shared.contains(&listener.ip()));
        let mut proxy = self.proxy().listening();
        proxy.retain(|listener| !shared.contains(&listener.ip()));
        let [can_hold, holds] = lock(&self.pairing.sharing).says(Instant::now());
        let memory = ampulex_platform::memory::total();
        let is_preferred = self.is_first().then(|| lock(&self.pairing.first).peer.clone()).flatten();
        let is_preferred =
            is_preferred.map(|(peer, _)| !prefers_other(&self.settings().pair, true, memory, peer.memory));
        let of = |service: &str| {
            let listening: Vec<_> =
                listeners.iter().filter(|(name, _)| name == service).map(|(_, address)| *address).collect();
            reachable(&listening, &own).iter().map(ToString::to_string).collect()
        };
        PairHello {
            name: self.settings().server.name.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
            panel: of("Panel"),
            dns: of("DNS (UDP)"),
            proxy: reachable(&proxy, &own).iter().map(ToString::to_string).collect(),
            ca: self.proxy().ca().map(|(fingerprint, _)| fingerprint),
            memory,
            can_hold,
            holds,
            is_preferred,
        }
    }

    fn shared_addresses(&self) -> Vec<IpAddr> {
        self.settings().pair.addresses.iter().filter_map(|address| address.parse().ok()).collect()
    }

    /// Takes or releases the shared addresses. Runs until the process ends, and
    /// rests while there are none.
    pub async fn hold_shared_addresses(self: Arc<Self>) {
        loop {
            // Before the look, so that no change in between is missed.
            let changed = self.configured.notified();
            if self.shared_addresses().is_empty() && !lock(&self.pairing.sharing).is_active() {
                // Without a problem of addresses that are no longer set.
                *lock(&self.pairing.sharing) = Sharing::default();
                changed.await;
                continue;
            }
            self.decide_on_addresses();
            tokio::time::sleep(share::INTERVAL).await;
        }
    }

    fn decide_on_addresses(&self) {
        if !self.proxy().can_share() {
            if let Some(Err(reason)) = self.proxy().share_result() {
                lock(&self.pairing.sharing).is_impossible(reason);
            }
            return;
        }
        let (is_first, is_second) = (self.is_first(), self.pairing.link().is_some());
        let peer = if is_second {
            lock(&self.pairing.second).as_ref().and_then(SecondSide::last_hello)
        } else {
            lock(&self.pairing.first).peer.clone()
        };
        // At the start, the other one may not have had the time to say anything.
        if (is_first || is_second) && peer.is_none() && self.started.elapsed() < share::SILENCE {
            return;
        }
        let peer = peer.filter(|(_, seen)| seen.elapsed() < share::SILENCE).map(|(hello, _)| hello);
        let own_memory = ampulex_platform::memory::total();
        let peer = peer.as_ref().map(|hello| Peer {
            hello,
            is_preferred: leads(hello, || {
                !prefers_other(&self.settings().pair, is_first, own_memory, hello.memory)
            }),
        });
        let failed = match self.proxy().share_result() {
            Some(Ok(failed)) => Some(failed),
            _ => None,
        };
        let (addresses, listening) =
            (self.shared_addresses(), share::listeners_of("DNS (UDP)", &self.listening()));
        let mut sharing = lock(&self.pairing.sharing);
        let wanted = sharing.step(&addresses, failed.as_deref(), &listening, peer.as_ref(), Instant::now());
        drop(sharing);
        if let Some(wanted) = wanted {
            if wanted.needs_listener {
                self.pairing.needs_listener.notify_one();
            }
            self.proxy().share(wanted.addresses, wanted.announce);
        }
    }

    fn is_first(&self) -> bool {
        self.auth.has_scope(TokenScope::Pair)
    }

    fn must_be_alone(&self) -> ApiResult<()> {
        let name = self.pairing.first_name().or_else(|| self.is_first().then(|| self.second_name()));
        match name {
            Some(name) => Err(ApiFailure::new(
                409,
                format!("this instance is paired with {name:?} already; end that pairing first"),
            )),
            None => Ok(()),
        }
    }

    /// The name of the second instance, as it was when they were paired if it
    /// has not asked since.
    fn second_name(&self) -> String {
        let known = lock(&self.pairing.first).peer.as_ref().map(|(hello, _)| hello.name.clone());
        let token = || self.auth.tokens().into_iter().find(|token| token.scope == Some(TokenScope::Pair));
        known.or_else(|| Some(token()?.name)).unwrap_or_default()
    }

    pub fn pairing_status(&self) -> PairStatus {
        let holds = lock(&self.pairing.sharing).confirmed();
        if let Some(side) = &*lock(&self.pairing.second) {
            let named = || PairHello { name: side.link.name.clone(), ..PairHello::default() };
            let reachable = is_recent(side.seen);
            let away = side.away.clone().filter(|_| !reachable);
            return PairStatus {
                role: PairRole::Second,
                holds,
                peer: Some(PairPeer {
                    hello: side.hello.clone().unwrap_or_else(named),
                    reachable,
                    seen_seconds: side.seen.map(|seen| seen.elapsed().as_secs()),
                    problem: side.problem.clone().or(away),
                }),
            };
        }
        if !self.is_first() {
            return PairStatus { holds, ..PairStatus::default() };
        }
        let (hello, seen) = match lock(&self.pairing.first).peer.clone() {
            Some((hello, seen)) => (Some(hello), Some(seen)),
            None => (None, None),
        };
        let hello = hello.unwrap_or_else(|| PairHello { name: self.second_name(), ..PairHello::default() });
        let peer = PairPeer {
            hello,
            reachable: is_recent(seen),
            seen_seconds: seen.map(|seen| seen.elapsed().as_secs()),
            problem: None,
        };
        PairStatus { role: PairRole::First, peer: Some(peer), holds }
    }

    pub fn pairing_warnings(&self, uptime: Duration) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Some(problem) = lock(&self.pairing.sharing).problem(Instant::now()) {
            warnings.push(format!("This instance cannot hold the shared addresses: {problem}"));
        }
        let PairStatus { role, peer: Some(peer), .. } = self.pairing_status() else { return warnings };
        let name = &peer.hello.name;
        if let Some(problem) = &peer.problem
            && peer.reachable
        {
            warnings.push(format!("This instance does not have the current settings of {name:?}: {problem}"));
        }
        if let Some((problem, _)) =
            lock(&self.pairing.second).as_ref().and_then(|side| side.ca_problem.as_ref())
        {
            warnings.push(format!("The proxy cannot use the CA of {name:?}: {problem}"));
        }
        let mut missing = self.shared_addresses();
        missing.retain(|address| !peer.hello.can_hold.contains(&address.to_string()));
        if !missing.is_empty() && peer.reachable {
            let missing: Vec<_> = missing.iter().map(ToString::to_string).collect();
            warnings.push(format!(
                "The paired instance {name:?} cannot take {} when this one fails. Give devices its own address \
                 as a second DNS server",
                missing.join(" and ")
            ));
        }
        // The other one gets the time that a restart takes.
        if !peer.reachable && uptime > AWAY_AFTER {
            let meaning = match role {
                PairRole::Second => "This one goes on with the last settings",
                _ => "Only this one answers now",
            };
            warnings.push(format!("The paired instance {name:?} does not answer. {meaning}"));
        }
        warnings
    }

    pub async fn make_pair_code(&self, host: Option<SocketAddr>) -> ApiResult<PairCode> {
        self.must_be_alone()?;
        let mut addresses: Vec<SocketAddr> =
            self.hello().panel.iter().filter_map(|address| address.parse().ok()).collect();
        // In a container, only the browser knows an address that works.
        if let Some(host) = host.filter(|host| !host.ip().is_loopback() && !addresses.contains(host)) {
            addresses.insert(0, host);
        }
        if addresses.is_empty() {
            let error = "the other instance cannot reach this one | expected: a panel that listens on an \
                         address of the local network, see panel.bind";
            return Err(ApiFailure::new(409, error));
        }
        addresses.truncate(code::MAX_ADDRESSES);
        let identity = self.pairing.identity.clone();
        let fingerprint = off_thread(move || identity.fingerprint()).await?.map_err(failed)?;
        let secret = random_secret()?;
        let offer = Offer { secret: BASE64_STANDARD.encode(secret), expires: Instant::now() + CODE_LIFETIME };
        lock(&self.pairing.first).offer = Some(offer);
        let code = Code { secret, fingerprint, addresses }.encode();
        Ok(PairCode { code, seconds: CODE_LIFETIME.as_secs() })
    }

    /// On the first instance, when the second one has the code.
    pub async fn accept_second(&self, join: PairJoin) -> ApiResult<PairJoined> {
        self.must_be_alone()?;
        {
            let mut first = lock(&self.pairing.first);
            if !first.offer.as_ref().is_some_and(|offer| offer.fits(&join.secret, Instant::now())) {
                let error =
                    "invalid code: it is used or too old | expected: the last code that this instance showed";
                return Err(ApiFailure::new(403, error));
            }
            first.offer = None;
        }
        let (auth, name) = (self.auth.clone(), join.hello.name.clone());
        let created = off_thread(move || auth.create_token(&name, TokenScope::Pair)).await?;
        let created = created.map_err(failed)?;
        let created = created.ok_or_else(|| ApiFailure::new(409, "too many API tokens; delete one first"))?;
        lock(&self.pairing.first).peer = Some((join.hello, Instant::now()));
        Ok(PairJoined { token: created.token })
    }

    /// On the first instance, every few seconds.
    pub fn update_second(&self, sync: PairSync, pauses: Pauses) -> PairUpdate {
        let shared = self.pairing.shared(&self.document());
        self.divide(&sync.hello, true);
        lock(&self.pairing.first).peer = Some((sync.hello, Instant::now()));
        let (revision, settings) = match shared {
            Ok(shared) if sync.revision.as_ref() == Some(&shared.revision) => (shared.revision.clone(), None),
            Ok(shared) => (shared.revision.clone(), Some(shared.text.clone())),
            Err(error) => {
                eprintln!("ampulexd: cannot send the settings to the paired instance: {error}");
                (sync.revision.unwrap_or_default(), None)
            }
        };
        PairUpdate { hello: self.hello(), revision, settings, pauses }
    }

    /// Makes this the second instance.
    pub async fn join_first(self: &Arc<Self>, request: PairRequest) -> ApiResult<PairStatus> {
        self.must_be_alone()?;
        let code = Code::decode(&request.code).map_err(|e| ApiFailure::new(422, e))?;
        let hello = self.hello();
        let own = hello.panel.iter().filter_map(|address| address.parse().ok());
        if own.into_iter().any(|address: SocketAddr| code.addresses.contains(&address)) {
            let error = "invalid code: this instance made it | expected: the code of the other one";
            return Err(ApiFailure::new(422, error));
        }
        let join = PairJoin { secret: BASE64_STANDARD.encode(code.secret), hello };
        let mut caller = self.pairing.caller.lock().await;
        let server = (&code.addresses[..], code.fingerprint);
        let joined = caller.call::<PairJoined>(server, None, (Method::POST, "/pair/join"), &join).await;
        let joined = joined.map_err(|error| match error {
            CallError::Away(error) => {
                let hint = "Both have to be on the same network, and panel.allow of the other one has to \
                            admit this one";
                ApiFailure::new(502, format!("cannot reach the other instance: {error}. {hint}"))
            }
            CallError::Refused(status, error) => {
                ApiFailure::new(status, format!("the other instance refused: {error}"))
            }
        })?;
        drop(caller);
        let link = Link {
            name: "the first instance".into(),
            addresses: code.addresses,
            fingerprint: code.fingerprint,
            token: joined.token,
            // Devices that trust the CA of this one may use it already.
            shares_ca: !self.settings().proxy.enabled,
        };
        let (app, saved) = (self.clone(), link.clone());
        let text = self.document().text.clone();
        let written = off_thread(move || {
            let before = app.pairing.data.join(BEFORE);
            files::write_private(&before, text.as_bytes())
                .map_err(|e| format!("cannot write {}: {e}", before.display()))?;
            app.pairing.save(&saved)
        });
        written.await?.map_err(failed)?;
        *lock(&self.pairing.second) = Some(SecondSide::new(link));
        self.sync_with_first().await;
        self.pairing.changed.notify_waiters();
        Ok(self.pairing_status())
    }

    /// Ends the pairing on this instance, and on the first one if this is the
    /// second. Settings stay as they are.
    pub async fn end_pairing(self: &Arc<Self>) -> ApiResult<()> {
        if let Some(link) = self.pairing.link() {
            let path = self.pairing.data.join(LINK);
            match off_thread(move || std::fs::remove_file(path)).await? {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(failed(error)),
                _ => {}
            }
            *lock(&self.pairing.second) = None;
            self.proxy().set_other(None, &[]);
            self.pairing.name_dns("");
            self.pairing.changed.notify_waiters();
            let app = self.clone();
            // It may be away, which is a good reason to end the pairing.
            tokio::spawn(async move {
                let mut caller = app.pairing.caller.lock().await;
                let server = (&link.addresses[..], link.fingerprint);
                let call = (Method::DELETE, "/pair");
                let _ = caller.call::<Empty>(server, Some(&link.token), call, &Empty {}).await;
                *caller = Caller::default();
            });
            return Ok(());
        }
        let auth = self.auth.clone();
        off_thread(move || auth.delete_scope(TokenScope::Pair)).await?.map_err(failed)?;
        *lock(&self.pairing.first) = FirstSide::default();
        self.proxy().set_other(None, &[]);
        self.pairing.name_dns("");
        Ok(())
    }

    /// Runs until the process ends, and rests while this is not the second instance.
    pub async fn follow_first(self: Arc<Self>) {
        loop {
            // Before the look, so that no change in between is missed.
            let changed = self.pairing.changed.notified();
            if self.pairing.link().is_none() {
                changed.await;
                continue;
            }
            self.sync_with_first().await;
            // Whoever holds the addresses has to notice soon that the other is gone.
            let shares = !self.settings().pair.addresses.is_empty();
            tokio::select! {
                () = tokio::time::sleep(if shares { share::INTERVAL } else { INTERVAL }) => {}
                () = changed => {}
            }
        }
    }

    async fn sync_with_first(self: &Arc<Self>) {
        let mut caller = self.pairing.caller.lock().await;
        let Some(link) = self.pairing.link() else { return };
        let own = self.pairing.shared(&self.document()).map(|shared| shared.revision.clone());
        let taken = self.pairing.note(&link.token, |side| side.taken.clone()).flatten();
        let is_current = |taken: &Taken| own.as_ref().is_ok_and(|own| taken.is_current(own, Instant::now()));
        let revision = taken.filter(is_current).map(|taken| taken.revision);
        let sync = PairSync { hello: self.hello(), revision };
        let server = (&link.addresses[..], link.fingerprint);
        let call = (Method::POST, "/pair/sync");
        let update = match caller.call::<PairUpdate>(server, Some(&link.token), call, &sync).await {
            Ok(update) => update,
            Err(error) => {
                self.pairing.note(&link.token, |side| match error {
                    CallError::Away(error) => side.away = Some(error),
                    CallError::Refused(401, _) => {
                        side.is_refused(
                            "it does not know this instance any more. Pair both again, or end the pairing \
                             here"
                                .into(),
                        );
                        side.taken = None;
                    }
                    CallError::Refused(_, error) => side.is_refused(error),
                });
                return;
            }
        };
        let first = caller.address().map(|address| address.ip());
        drop(caller);
        let PairUpdate { hello, revision, settings, pauses } = update;
        let addresses: Vec<SocketAddr> = hello.panel.iter().filter_map(|a| a.parse().ok()).collect();
        let result = match settings {
            Some(text) => Some(self.take_settings(&text, first, &link.token).await),
            None => None,
        };
        let own = self.pairing.shared(&self.document()).map(|shared| shared.revision.clone());
        let theirs = hello.clone();
        let changed = self.pairing.note(&link.token, |side| {
            if let Some(result) = result {
                let retry = result.is_err().then(|| Instant::now() + RETRY);
                side.taken = own.ok().map(|own| Taken { revision, own, retry });
                side.problem = result.err();
            }
            let is_changed = side.link.update(&hello.name, &addresses);
            (side.hello, side.seen, side.away) = (Some(hello), Some(Instant::now()), None);
            side.heard = side.seen;
            is_changed.then(|| side.link.clone())
        });
        let Some(changed) = changed else { return };
        self.mirror(&pauses);
        self.divide(&theirs, false);
        self.share_ca(theirs.ca.as_deref()).await;
        if let Some(link) = changed {
            let app = self.clone();
            let saved = tokio::task::spawn_blocking(move || app.pairing.save(&link)).await;
            if let Ok(Err(error)) = saved {
                eprintln!("ampulexd: {error}");
            }
        }
    }

    /// Forgets the other instance after the end of a pairing, which can also come
    /// with its API token or while this one was off. To be called now and then.
    pub fn tidy_pairing(&self) {
        let is_paired = self.is_first() || self.pairing.link().is_some();
        if !is_paired {
            self.proxy().set_other(None, &[]);
        }
        if !is_paired || !self.settings().pair.dhcp {
            self.pairing.name_dns("");
        }
    }

    /// Names the proxy and the DNS server of the other instance beside those here.
    fn divide(&self, other: &PairHello, is_first: bool) {
        let own = interfaces::addresses().unwrap_or_default();
        if !self.settings().pair.dhcp {
            self.pairing.name_dns("");
        } else if let Some(address) = dns_for_devices(&nearest_first(&other.dns, &own)) {
            self.pairing.name_dns(&address);
        }
        let address = nearest_first(&other.proxy, &own).first().copied();
        let pair = &self.settings().pair;
        let own_memory = ampulex_platform::memory::total();
        let other_proxy = address.map(|address| OtherProxy {
            address,
            is_preferred: prefers_other(pair, is_first, own_memory, other.memory),
            share: pair.other_share,
        });
        let addresses: Vec<SocketAddr> = [&other.proxy, &other.panel, &other.dns]
            .into_iter()
            .flatten()
            .filter_map(|a| a.parse().ok())
            .collect();
        self.proxy().set_other(other_proxy, &addresses.iter().map(SocketAddr::ip).collect::<Vec<_>>());
    }

    /// On the second instance, has the first certify the proxy here, unless it
    /// did so for the root with the fingerprint `theirs`.
    async fn share_ca(&self, theirs: Option<&str>) {
        let (Some(theirs), Some((own, needs_certifying))) = (theirs, self.proxy().ca()) else { return };
        let Some(link) = self.pairing.link().filter(|link| link.shares_ca) else { return };
        let is_waiting = |side: &mut SecondSide| {
            side.ca_problem.as_ref().is_some_and(|(_, retry)| *retry > Instant::now())
        };
        if !is_certificate_due(&own, theirs, needs_certifying)
            || self.pairing.note(&link.token, is_waiting) != Some(false)
        {
            return;
        }
        let problem = self.certify_proxy(&link).await.err();
        if problem.is_none() {
            eprintln!("ampulexd: the proxy now uses the CA of {:?}", link.name);
        }
        let problem = problem.map(|problem| (problem, Instant::now() + RETRY));
        self.pairing.note(&link.token, |side| side.ca_problem = problem);
    }

    async fn certify_proxy(&self, link: &Link) -> Result<(), String> {
        let key = PairKey { public_key: self.proxy().joining_key().await? };
        let server = (&link.addresses[..], link.fingerprint);
        let call = (Method::POST, "/pair/certify");
        let mut caller = self.pairing.caller.lock().await;
        let certified = caller.call::<PairCertified>(server, Some(&link.token), call, &key).await;
        drop(caller);
        self.proxy().join_ca(certified.map_err(|e| e.to_string())?).await
    }

    /// On the first instance: lets the proxy of the second inspect for devices
    /// that trust the root certificate of this one.
    pub async fn certify_second(&self, key: PairKey) -> ApiResult<PairCertified> {
        let certified = self.proxy().certify(key.public_key, self.second_name()).await;
        certified.map_err(|error| ApiFailure::new(503, error))
    }

    /// On the second instance, which had a CA of its own in use when it was paired.
    pub async fn use_ca_of_first(self: &Arc<Self>) -> ApiResult<()> {
        let link = {
            let mut second = lock(&self.pairing.second);
            let Some(side) = &mut *second else {
                let error = "this is not the second of two paired instances";
                return Err(ApiFailure::new(409, error));
            };
            side.link.shares_ca = true;
            side.ca_problem = None;
            side.link.clone()
        };
        let app = self.clone();
        off_thread(move || app.pairing.save(&link)).await?.map_err(failed)?;
        self.sync_with_first().await;
        let problem = lock(&self.pairing.second).as_ref().and_then(|side| side.ca_problem.clone());
        problem.map_or(Ok(()), |(problem, _)| Err(ApiFailure::new(503, problem)))
    }

    /// Refuses a new CA on the second instance, which would take that of the
    /// first again.
    pub fn check_rotation(&self) -> ApiResult<()> {
        match self.pairing.link().filter(|link| link.shares_ca) {
            Some(link) => {
                let error = format!("replace the CA on {:?}, which this instance uses too", link.name);
                Err(ApiFailure::new(403, error))
            }
            None => Ok(()),
        }
    }

    /// Uses the settings of the first instance, all of them or none.
    async fn take_settings(
        self: &Arc<Self>,
        text: &str,
        first: Option<IpAddr>,
        token: &str,
    ) -> Result<(), String> {
        let shared: Config = toml::from_str(text).map_err(|e| {
            format!("this version cannot read them: {}. Update the older of the two", e.message())
        })?;
        let shared = match first {
            Some(first) => fit::fit(shared, first, cfg!(feature = "quic")),
            None => shared,
        };
        for list in shared.filter.list.iter().filter(|list| list.enabled) {
            let is_file = !list.url.starts_with("https://") && !list.url.starts_with("http://");
            if is_file && !Path::new(&list.url).exists() {
                return Err(format!("the list {:?} is a file that is missing here: {}", list.id, list.url));
            }
        }
        let is_over = || self.pairing.note(token, |_| ()).is_none();
        let current = self.settings();
        if is_over() || shared.clone().with_local_part(&current) == *current {
            return Ok(());
        }
        let change = move |old: &Document| old.with_config(shared.with_local_part(&old.config));
        self.apply(change, true).await.map(drop).map_err(|error| {
            let issues = error.body.issues.iter().map(|issue| format!("{}: {}", issue.path, issue.message));
            let issues: Vec<_> = issues.collect();
            if issues.is_empty() { error.body.error } else { issues.join("; ") }
        })
    }

    /// Pauses blocking here as it is paused on the first instance.
    fn mirror(&self, wanted: &Pauses) {
        if differs(self.resolver.paused_seconds(), wanted.seconds) {
            self.resolver.pause(wanted.seconds);
        }
        for (id, seconds) in device_pauses(&self.resolver.paused_devices(), &wanted.devices) {
            self.resolver.pause_device(id, seconds);
        }
    }

    /// Refuses a pause on the second instance, which the first one would end
    /// seconds later. While that is away, this one decides.
    pub fn check_pause(&self) -> ApiResult<()> {
        match &*lock(&self.pairing.second) {
            Some(side) if is_recent(side.seen) => {
                Err(ApiFailure::new(403, format!("pause on {:?}, which decides for both", side.link.name)))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(address: &str, up: bool) -> InterfaceAddress {
        InterfaceAddress {
            interface: "eth0".into(),
            address: address.parse().unwrap(),
            prefix: 24,
            index: 1,
            up,
        }
    }

    #[test]
    fn others_get_only_addresses_that_they_can_reach() {
        let all = [
            own("127.0.0.1", true),
            own("::1", true),
            own("fd00::5", true),
            own("fe80::5", true),
            own("192.168.1.5", true),
            own("10.0.0.5", false),
            own("203.0.113.5", true),
        ];
        let found = |listening: &[&str]| {
            let listening: Vec<SocketAddr> = listening.iter().map(|a| a.parse().unwrap()).collect();
            reachable(&listening, &all).iter().map(ToString::to_string).collect::<Vec<_>>()
        };
        assert_eq!(found(&["[::]:8053", "0.0.0.0:8053"]), ["192.168.1.5:8053", "[fd00::5]:8053"]);
        assert_eq!(found(&["127.0.0.1:53", "192.168.1.5:53", "192.168.1.5:53"]), ["192.168.1.5:53"]);
        assert_eq!(found(&["[fe80::5]:53", "203.0.113.5:53"]), [""; 0]);
        assert_eq!(found(&["127.0.0.1:53"]), ["127.0.0.1:53"], "two instances on one machine");
    }

    #[test]
    fn both_instances_prefer_the_same_proxy() {
        let (small, large) = (256 << 20, 8 << 30);
        for (prefer, first, second, expected) in [
            (Preferred::Auto, small, large, "second"),
            (Preferred::Auto, large, small, "first"),
            (Preferred::Auto, large, large, "first"),
            (Preferred::First, small, large, "first"),
            (Preferred::Second, large, small, "second"),
        ] {
            let pair = PairConfig { prefer, ..PairConfig::default() };
            let on_first = if prefers_other(&pair, true, first, second) { "second" } else { "first" };
            let on_second = if prefers_other(&pair, false, second, first) { "first" } else { "second" };
            assert_eq!((on_first, on_second), (expected, expected), "{prefer:?}, {first} and {second} bytes");
        }
    }

    #[test]
    fn the_address_in_the_same_network_counts_before_a_bridge_for_containers() {
        let on = |address: &str, prefix| InterfaceAddress {
            interface: "any".into(),
            address: address.parse().unwrap(),
            prefix,
            index: 1,
            up: true,
        };
        let theirs = ["172.17.0.1:53", "nonsense", "192.168.0.9:53", "192.168.1.2:53"].map(String::from);
        for (own, expected) in [
            (vec![on("192.168.1.1", 24)], ["192.168.1.2:53", "172.17.0.1:53", "192.168.0.9:53"]),
            (
                vec![on("172.17.0.1", 16), on("192.168.1.1", 24)],
                ["192.168.1.2:53", "192.168.0.9:53", "172.17.0.1:53"],
            ),
            (vec![], ["172.17.0.1:53", "192.168.0.9:53", "192.168.1.2:53"]),
        ] {
            let found: Vec<_> = nearest_first(&theirs, &own).iter().map(ToString::to_string).collect();
            assert_eq!(found, expected, "own: {own:?}");
        }
    }

    #[test]
    fn dhcp_gets_an_address_that_devices_can_use() {
        for (listening, expected) in [
            (&["10.0.0.2:53", "[fd00::2]:53"][..], Some("10.0.0.2")),
            (&["[fd00::2]:53", "10.0.0.2:5354", "10.0.0.3:53"], Some("10.0.0.3")),
            (&["127.0.0.1:53"], None),
            (&["8.8.8.8:53"], None),
            (&["10.0.0.2:5354"], None),
            (&[], None),
        ] {
            let listening: Vec<SocketAddr> = listening.iter().map(|a| a.parse().unwrap()).collect();
            assert_eq!(dns_for_devices(&listening).as_deref(), expected, "{listening:?}");
        }
    }

    #[test]
    fn the_file_for_dhcp_changes_only_with_the_address() {
        let data = std::env::temp_dir().join(format!("ampulexd-pair-dns-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        let file = data.join(DNS);
        let pairing = Pairing::open(&data);
        pairing.name_dns("10.0.0.2");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "10.0.0.2\n");
        // Whoever changed it, nothing is written for the same address.
        std::fs::write(&file, "marked").unwrap();
        pairing.name_dns("10.0.0.2");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "marked");
        pairing.name_dns("10.0.0.3");
        Pairing::open(&data).name_dns("10.0.0.3");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "10.0.0.3\n");
        // Also by a process that only found the file.
        Pairing::open(&data).name_dns("");
        assert!(!file.exists(), "expected: no file without a pairing");
        pairing.name_dns("");
        std::fs::remove_dir_all(&data).unwrap();
    }

    /// Or the shared addresses would stay with an instance that released them.
    #[test]
    fn a_refusal_does_not_renew_what_the_first_instance_said() {
        let mut side = SecondSide::new(Link {
            name: "router".into(),
            addresses: Vec::new(),
            fingerprint: [1; 32],
            token: "t".into(),
            shares_ca: false,
        });
        let before = Instant::now();
        (side.hello, side.seen, side.heard) = (Some(PairHello::default()), Some(before), Some(before));
        std::thread::sleep(Duration::from_millis(1));
        side.is_refused("it does not know this instance".into());
        assert!(side.seen > Some(before), "it is there");
        assert_eq!(side.last_hello().map(|(_, heard)| heard), Some(before));
    }

    #[test]
    fn the_first_instance_decides_who_has_the_shared_addresses() {
        let says = |is_preferred| PairHello { is_preferred, ..PairHello::default() };
        assert!(leads(&says(Some(false)), || false), "expected: what it says, not older settings here");
        assert!(!leads(&says(Some(true)), || true), "expected: what it says, not older settings here");
        assert!(leads(&says(None), || true), "the second one leaves it to the settings");
    }

    #[test]
    fn a_certificate_is_due_for_another_root_or_before_it_ends() {
        assert!(!is_certificate_due("AA", "AA", false), "every few seconds");
        assert!(is_certificate_due("AA", "AA", true));
        assert!(is_certificate_due("AA", "BB", false));
    }

    #[test]
    fn a_pause_is_the_same_one_with_about_the_same_time_left() {
        for (here, there, expected) in [
            (0, 0, false),
            (300, 300, false),
            (298, 300, false),
            (297, 300, true),
            (0, 1, true),
            (1, 0, true),
        ] {
            assert_eq!(differs(here, there), expected, "{here} s here, {there} s there");
        }
        let here = [("tv", 60), ("tablet", 300), ("phone", 60)].map(|(id, seconds)| (id.to_owned(), seconds));
        let there = [("tablet", 299), ("phone", 600), ("desk", 30)]
            .map(|(device, seconds)| DevicePause { device: device.into(), seconds });
        assert_eq!(device_pauses(&here, &there), [("tv", 0), ("phone", 600), ("desk", 30)]);
    }

    #[test]
    fn a_code_ends_and_refused_settings_are_tried_again() {
        let (now, later) = (Instant::now(), Instant::now() + RETRY);
        let offer = Offer { secret: "secret".into(), expires: later };
        assert!(offer.fits("secret", now));
        assert!(!offer.fits("another", now));
        assert!(!offer.fits("secret", later), "a code that is too old");

        let taken = |retry| Taken { revision: "r1".into(), own: "own".into(), retry };
        assert!(taken(None).is_current("own", now));
        assert!(!taken(None).is_current("edited", now), "after an edit of the file");
        assert!(taken(Some(later)).is_current("own", now));
        assert!(!taken(Some(now)).is_current("own", later), "after the time to try again");
    }

    #[test]
    fn only_the_second_instance_refuses_changes_and_only_of_shared_settings() {
        let old = Config::default();
        let (mut shared, mut local) = (old.clone(), old.clone());
        shared.filter.rules.push("||ads.example^".into());
        local.panel.session_hours += 1;
        for (first, new, is_refused) in [
            (None, &shared, false),
            (Some("router"), &local, false),
            (Some("router"), &old, false),
            (Some("router"), &shared, true),
        ] {
            let result = Pairing::check_change(first, &old, new);
            assert_eq!(result.is_err(), is_refused, "{first:?}: {result:?}");
            let error = result.err().map(|e| e.to_string()).unwrap_or_default();
            assert_eq!(error.contains("router"), is_refused, "{error}");
        }
    }
}
