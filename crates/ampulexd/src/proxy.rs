//! The core's side of the proxy: runs the process, answers its questions and
//! records what it reports. DNS does not depend on anything here.

use crate::{
    journal::{Journal, ProxyEntry, ProxyKind, unix_seconds},
    lists::Lists,
    services::{on_link, resolve},
    supervisor::{Abilities, Request},
};
use ampulex_dns::Resolver;
use ampulex_platform::firewall::{DeviceRule, EXPIRY_SECONDS, NamePlan, Plan};
use ampulex_platform::{lock, neighbors};
use ampulex_policy::{Action as PolicyAction, Verdict};
use ampulex_protocol::{
    api::{Outcome, PairCertified, PassthroughPair, PassthroughReason, ProxyStatus, Reason},
    config::{Config, Level},
    net::{Cidr, InterfaceAddress, canonical, format_mac, is_internal, is_private, parse_mac},
};
use ampulex_proxy::ipc::{
    self, Action, Bootstrap, Decision, Report, RuleSet, Selection, Settings, ToCore, ToProxy,
};
use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    net::{TcpListener, tcp::OwnedReadHalf},
    sync::{Notify, mpsc, oneshot, watch},
    time::{sleep, timeout},
};

pub use ampulex_proxy::ipc::OtherProxy;

/// Addresses, each with the reason why it could not be taken.
pub type Failures = Vec<(IpAddr, String)>;

pub const IS_BUILT: bool = true;
/// How often to look whether the machine of the other proxy has the same MAC
/// address.
const MACHINE_LOOKUP: Duration = Duration::from_secs(60);
const CANNOT_SHARE: &str = "this instance cannot change its addresses | expected: a start as root, on Linux";

const START_TIMEOUT: Duration = Duration::from_secs(10);
/// Every sign of life of the proxy renews the redirection, so the rules expire
/// when a proxy is silent for this long ...
const STALE: Duration = Duration::from_secs(EXPIRY_SECONDS as u64);
/// ... and after this long it is replaced.
const HUNG: Duration = Duration::from_secs(10);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);
/// How long the proxy may take to make keys and certificates.
const CA_TIMEOUT: Duration = Duration::from_secs(10);
const UNEXPECTED: &str = "the proxy answered something else | expected: the answer about its CA";

/// Failed handshakes before a host is no longer inspected for a device. One
/// may be an accident, such as a page that was closed early.
const FAILURES: u32 = 2;
const FAILURE_WINDOW: u64 = 600;
/// Seconds in which failures count as one. Browsers and apps open several
/// connections at once, and all of them fail for the same reason.
const SAME_ATTEMPT: u64 = 3;
const MAX_PAIRS: usize = 1024;

/// A list goes to the proxy in parts of about this many bytes.
const PART: usize = 64 << 10;
/// Parts that may wait for the proxy. They have a queue of their own, because
/// the one for answers has room for many more messages.
const PARTS_IN_FLIGHT: usize = 3;

/// The proxy's instructions, as the one line it reads from standard input.
pub fn bootstrap_line(bootstrap: &Bootstrap) -> String {
    serde_json::to_string(bootstrap).unwrap_or_default() + "\n"
}

/// The `proxy` command: runs the proxy process itself.
pub fn run_process() -> Result<(), String> {
    ampulex_platform::privileges::name_process(c"ampulexd-proxy");
    ampulex_platform::activity::raise_descriptor_limit();
    ampulex_platform::memory::share_heaps();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| format!("cannot read the instructions: {e}"))?;
    let bootstrap: Bootstrap = serde_json::from_str(&line)
        .map_err(|_| "the proxy is started by ampulexd, not by hand".to_owned())?;
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(2)
        .thread_keep_alive(Duration::from_secs(5))
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    // A task shares a thread with the connections that wait for its answers.
    // Directly in `block_on`, each answer would wake one more thread.
    let run = async { tokio::spawn(ampulex_proxy::run(bootstrap)).await };
    runtime.block_on(run).map_err(|e| format!("the proxy failed: {e}"))?
}

/// Starts and stops the process, directly or through the supervisor.
pub enum Launcher {
    Direct {
        ca: PathBuf,
        child: Mutex<Option<Box<tokio::process::Child>>>,
    },
    /// Only Linux has a supervisor.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code, reason = "there is no supervisor here"))]
    Supervised {
        abilities: Abilities,
        requests: mpsc::Sender<Request>,
        exit: Arc<Mutex<Option<String>>>,
        /// The supervisor's last answer to a redirection, if there was one.
        redirect: Arc<Mutex<Option<Result<(), String>>>>,
        /// Which shared addresses it could not take the last time, and why.
        shared: Arc<Mutex<Option<Failures>>>,
    },
}

impl Launcher {
    pub fn direct(ca: PathBuf) -> Self {
        Self::Direct { ca, child: Mutex::default() }
    }

    /// Talks to the supervisor over standard input.
    #[cfg(target_os = "linux")]
    pub async fn supervised() -> Result<Self, String> {
        use std::os::{fd::AsFd, unix::net::UnixStream as StdStream};
        let failed = |e: std::io::Error| format!("cannot reach the supervisor: {e}");
        let stream = StdStream::from(std::io::stdin().as_fd().try_clone_to_owned().map_err(failed)?);
        stream.set_nonblocking(true).map_err(failed)?;
        let (reader, mut writer) = tokio::net::UnixStream::from_std(stream).map_err(failed)?.into_split();
        let mut reader = ipc::buffered(reader);
        use crate::supervisor::Event;
        let Event::Ready(abilities) =
            ipc::read(&mut reader, crate::supervisor::MAX_MESSAGE).await.map_err(failed)?
        else {
            return Err("the supervisor did not introduce itself".into());
        };
        let (requests, mut queue) = mpsc::channel::<Request>(16);
        tokio::spawn(async move {
            while let Some(request) = queue.recv().await {
                if ipc::write(&mut writer, &request).await.is_err() {
                    return;
                }
            }
        });
        let (exit, redirect, shared) = (Arc::default(), Arc::default(), Arc::default());
        let launcher = Self::Supervised {
            abilities,
            requests,
            exit: Arc::clone(&exit),
            redirect: Arc::clone(&redirect),
            shared: Arc::clone(&shared),
        };
        tokio::spawn(async move {
            while let Ok(event) = ipc::read(&mut reader, crate::supervisor::MAX_MESSAGE).await {
                match event {
                    Event::ProxyExited(status) => *lock(&exit) = Some(status),
                    Event::Redirect(error) => *lock(&redirect) = Some(error.map_or(Ok(()), Err)),
                    Event::Share(failures) => *lock(&shared) = Some(failures),
                    Event::Ready(_) => {}
                }
            }
        });
        Ok(launcher)
    }

    pub fn abilities(&self) -> Abilities {
        match self {
            Self::Direct { .. } => Abilities::default(),
            Self::Supervised { abilities, .. } => abilities.clone(),
        }
    }

    async fn start(&self, port: u16, token: String, name: String) -> Result<(), String> {
        match self {
            Self::Supervised { requests, exit, .. } => {
                *lock(exit) = None;
                let request = Request::StartProxy { port, token, name };
                requests.send(request).await.map_err(|_| "the supervisor is gone".to_owned())
            }
            Self::Direct { ca, child } => {
                let failed = |e: std::io::Error| format!("cannot start the proxy process: {e}");
                let mut command = tokio::process::Command::new(
                    ampulex_platform::privileges::own_program().map_err(failed)?,
                );
                command.arg("proxy").stdin(std::process::Stdio::piped()).kill_on_drop(true);
                let mut process = command.spawn().map_err(failed)?;
                let ca = ca.to_string_lossy().into_owned();
                let line = bootstrap_line(&Bootstrap { port, token, ca, name });
                if let Some(mut stdin) = process.stdin.take() {
                    stdin.write_all(line.as_bytes()).await.map_err(failed)?;
                }
                *lock(child) = Some(Box::new(process));
                Ok(())
            }
        }
    }

    async fn stop(&self) {
        // The answer was about the rules of the process that ends.
        self.forget_redirect();
        match self {
            Self::Supervised { requests, .. } => {
                let _ = requests.send(Request::StopRedirect).await;
                let _ = requests.send(Request::StopProxy).await;
            }
            Self::Direct { child, .. } => {
                let process = lock(child).take();
                if let Some(mut process) = process {
                    let _ = process.kill().await;
                }
            }
        }
    }

    /// How the process ended, if it did.
    fn exit(&self) -> Option<String> {
        match self {
            Self::Supervised { exit, .. } => lock(exit).clone(),
            Self::Direct { child, .. } => {
                lock(child).as_mut().and_then(|c| c.try_wait().ok().flatten()).map(|s| s.to_string())
            }
        }
    }

    /// Installs or renews the redirection.
    fn redirect(&self, plan: Option<&Plan>) {
        if let Self::Supervised { requests, .. } = self {
            let request = plan.map_or(Request::StopRedirect, |p| Request::Redirect(p.clone()));
            // When the supervisor is that far behind, expiry is the right result.
            let _ = requests.try_send(request);
        }
    }

    /// The rules expire now, so an old answer says nothing about later ones.
    fn forget_redirect(&self) {
        if let Self::Supervised { redirect, .. } = self {
            *lock(redirect) = None;
        }
    }

    /// Says every second which shared addresses this machine should have.
    fn share(&self, addresses: Vec<IpAddr>, announce: bool) {
        if let Self::Supervised { requests, shared, .. } = self {
            *lock(shared) = None;
            // When the supervisor is that far behind, it releases them.
            let _ = requests.try_send(Request::Share { addresses, announce });
        }
    }

    /// `None` until the supervisor has answered the last [`Self::share`].
    fn share_result(&self) -> Option<Result<Failures, String>> {
        match self {
            Self::Supervised { shared, .. } => lock(shared).clone().map(Ok),
            Self::Direct { .. } => Some(Err(CANNOT_SHARE.into())),
        }
    }

    /// `None` until the supervisor has answered.
    fn redirect_result(&self) -> Option<Result<(), String>> {
        match self {
            Self::Supervised { redirect, .. } => lock(redirect).clone(),
            Self::Direct { .. } => None,
        }
    }
}

/// What the running proxy should look like.
#[derive(Clone, Debug, PartialEq)]
struct Wanted {
    settings: Settings,
    redirect: Option<Plan>,
    /// Networks of the interfaces in the plan.
    redirected: Vec<Cidr>,
}

#[derive(Default)]
struct State {
    connected: bool,
    error: Option<String>,
    /// Why the last replacement of the CA failed.
    ca_error: Option<String>,
    report: Report,
    /// What earlier processes counted, each of which began at zero.
    earlier: Totals,
    outgoing: Option<mpsc::Sender<ToProxy>>,
    redirecting: bool,
    /// Who waits for the answer to [`ProxyModule::ask`].
    asking: Option<oneshot::Sender<ToCore>>,
}

/// Connections since the start of the daemon.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Totals {
    inspected: u64,
    passed: u64,
    blocked: u64,
}

impl State {
    fn totals(&self) -> Totals {
        let (earlier, report) = (self.earlier, &self.report);
        Totals {
            inspected: earlier.inspected + report.inspected,
            passed: earlier.passed + report.passed,
            blocked: earlier.blocked + report.blocked,
        }
    }

    /// What is left when the process ended, perhaps because of an error.
    fn ended(&self, error: Option<String>) -> Self {
        Self { error, earlier: self.totals(), ..Self::default() }
    }
}

pub struct ProxyModule {
    launcher: Launcher,
    resolver: Arc<Resolver>,
    journal: Arc<Journal>,
    wanted: watch::Sender<Option<Wanted>>,
    /// The proxy of the paired instance.
    other: Mutex<Option<OtherProxy>>,
    /// Its machine, for the firewall, and when that was looked up.
    other_machine: Mutex<Option<(String, Instant)>>,
    state: Mutex<State>,
    /// Held by the one question that waits for its answer.
    turn: tokio::sync::Mutex<()>,
    pairs: Arc<PassthroughFile>,
    local: RwLock<Local>,
    pub rules_changed: Notify,
    resources: PathBuf,
}

/// Addresses and networks of this machine.
#[derive(Default)]
struct Local {
    addresses: HashSet<IpAddr>,
    networks: Vec<Cidr>,
}

/// Devices and hosts that are not inspected, and why.
#[derive(Default)]
struct Passthrough {
    /// Those that refuse our certificate, which stops inspection and is saved,
    /// and those whose origin asks for a client certificate, which is only for
    /// the panel: each connection to such a host asks again.
    pairs: Vec<PassthroughPair>,
    /// Those that refuse our certificate and are inspected all the same, as the
    /// policy says. Only for the panel, so that an app that tries again and
    /// again does not wear out the disk.
    refused: Vec<PassthroughPair>,
    failures: HashMap<(String, String), (u32, u64)>,
}

/// The pairs and the file that keeps them.
struct PassthroughFile {
    path: PathBuf,
    current: Mutex<Passthrough>,
    /// Held during a write, so that an older version never replaces a newer one.
    writing: Mutex<()>,
    /// A write that has not begun yet will include every change until then.
    is_write_due: AtomicBool,
}

impl PassthroughFile {
    fn open(path: PathBuf) -> Arc<Self> {
        let pairs =
            std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let current = Mutex::new(Passthrough { pairs, ..Passthrough::default() });
        Arc::new(Self { path, current, writing: Mutex::default(), is_write_due: AtomicBool::new(false) })
    }

    /// Writes the pairs on another thread. A device can cause this at any time,
    /// and waiting for a slow disk would delay DNS answers.
    fn save(self: &Arc<Self>) {
        if self.is_write_due.swap(true, Ordering::AcqRel) {
            return;
        }
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let _writing = lock(&this.writing);
            this.is_write_due.store(false, Ordering::Release);
            let bytes = {
                let current = lock(&this.current);
                let saved: Vec<_> = current
                    .pairs
                    .iter()
                    .filter(|p| p.reason == PassthroughReason::CertificateRefused)
                    .collect();
                serde_json::to_vec(&saved).unwrap_or_default()
            };
            if let Err(error) = ampulex_platform::files::write_atomic(&this.path, &bytes) {
                eprintln!("ampulexd: cannot write {}: {error}", this.path.display());
            }
        });
    }
}

impl Passthrough {
    /// Whether connections of the pair are no longer inspected.
    fn contains(&self, device: &str, host: &str) -> bool {
        self.pairs.iter().any(|p| {
            p.host == host && p.device == device && p.reason == PassthroughReason::CertificateRefused
        })
    }

    /// Notes that the origin of a pair that stays inspected asks for a client
    /// certificate. An earlier refusal says nothing about its connections now.
    fn asked_inspected(&mut self, device: String, host: String, now: u64) {
        if self.was_refused(&device, &host) {
            self.forget(&device, &host);
        }
        self.asked(device, host, now);
    }

    /// Notes that the origin of a pair asks for a client certificate.
    fn asked(&mut self, device: String, host: String, now: u64) {
        if !self.pairs.iter().any(|p| p.host == host && p.device == device) {
            self.add(PassthroughPair {
                device,
                host,
                since: now,
                reason: PassthroughReason::ClientCertificate,
            });
        }
    }

    /// Lists a pair, in place of what was known about it.
    fn add(&mut self, pair: PassthroughPair) {
        self.forget(&pair.device, &pair.host);
        // Each reason has its own limit: any site can ask for a certificate,
        // and must not push out the pairs that have to stay uninspected.
        let same_reason = |p: &PassthroughPair| p.reason == pair.reason;
        if self.pairs.iter().filter(|p| same_reason(p)).count() >= MAX_PAIRS
            && let Some(oldest) = self.pairs.iter().position(same_reason)
        {
            self.pairs.remove(oldest);
        }
        self.pairs.push(pair);
    }

    /// Drops what is known about a pair.
    fn forget(&mut self, device: &str, host: &str) {
        let is_other = |p: &PassthroughPair| p.host != host || p.device != device;
        self.pairs.retain(is_other);
        self.refused.retain(is_other);
    }

    /// Whether the client refused our certificate for the host and is inspected
    /// all the same, if its policy says so.
    fn was_refused(&self, device: &str, host: &str) -> bool {
        self.contains(device, host) || self.refused.iter().any(|p| p.host == host && p.device == device)
    }

    /// Notes a failed handshake of a pair that stays inspected.
    fn failed_inspected(&mut self, device: String, host: String, now: u64) {
        if self.was_refused(&device, &host) || !self.is_refusal(&device, &host, now) {
            return;
        }
        if self.refused.len() >= MAX_PAIRS {
            self.refused.remove(0);
        }
        // The site may have asked for a client certificate before.
        self.forget(&device, &host);
        let reason = PassthroughReason::CertificateRefused;
        self.refused.push(PassthroughPair { device, host, since: now, reason });
    }

    /// Counts a failed handshake. Returns whether this added a pair.
    fn failed(&mut self, device: String, host: String, now: u64) -> bool {
        if self.contains(&device, &host) || !self.is_refusal(&device, &host, now) {
            return false;
        }
        self.add(PassthroughPair { device, host, since: now, reason: PassthroughReason::CertificateRefused });
        true
    }

    /// Counts a failed handshake. Returns whether there were enough of them.
    fn is_refusal(&mut self, device: &str, host: &str, now: u64) -> bool {
        if self.failures.len() >= MAX_PAIRS {
            self.failures.clear();
        }
        let (count, since) = self.failures.entry((device.to_owned(), host.to_owned())).or_insert((0, now));
        if now.saturating_sub(*since) > FAILURE_WINDOW {
            (*count, *since) = (0, now);
        }
        // With two failures, `since` is when the one before happened.
        if *count > 0 && now.saturating_sub(*since) < SAME_ATTEMPT {
            return false;
        }
        *count += 1;
        if *count < FAILURES {
            return false;
        }
        self.failures.remove(&(device.to_owned(), host.to_owned()));
        true
    }
}

impl Local {
    /// Whether the proxy may connect to `ip` for `client`. Never to this
    /// machine, which may have services that listen only locally, and to
    /// internal addresses and those of attached networks only in the client's
    /// own network. Anything else would bypass a router that separates
    /// networks.
    fn is_reachable(&self, client: IpAddr, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        let is_neighbor = || self.networks.iter().any(|net| net.contains(client) && net.contains(ip));
        // Tailscale's peers have addresses of one, which no network here holds.
        let is_separated = || is_internal(ip) || self.networks.iter().any(|net| net.contains(ip));
        !is_special(ip, &self.addresses) && (!is_separated() || client.is_loopback() || is_neighbor())
    }
}

/// Destinations that belong to this machine or to no one in particular.
fn is_special(ip: IpAddr, own: &HashSet<IpAddr>) -> bool {
    let is_special = match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    is_special || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || own.contains(&ip)
}

/// The machine with these addresses, for the firewall. Its MAC address also
/// covers connections from other addresses, such as temporary ones of IPv6. The
/// table has only addresses that were in use lately. Without any of them, it
/// stays with `known`, or the first address.
fn machine(addresses: &[IpAddr], neighbors: &neighbors::Table, known: Option<String>) -> Option<String> {
    let mac = addresses.iter().find_map(|address| neighbors.get(&canonical(*address)));
    let first = || addresses.first().map(|address| canonical(*address).to_string());
    mac.map(|mac| format_mac(*mac)).or(known).or_else(first)
}

/// Where DNS listens on each interface: one address of each family, a private one
/// if there is one. The kernel would take any address of the interface.
fn name_targets(
    config: &Config,
    interfaces: &[String],
    addresses: &[InterfaceAddress],
) -> Vec<(String, SocketAddr)> {
    let listening = resolve(&config.dns.bind, config.dns.port, addresses);
    let is_served = |own: &&InterfaceAddress| {
        let is_link_local = match own.address {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        };
        let listens = |at: &SocketAddr| {
            at.ip() == own.address || (at.ip().is_unspecified() && at.is_ipv4() == own.address.is_ipv4())
        };
        own.up && !is_link_local && listening.iter().any(listens)
    };
    let mut targets = Vec::new();
    for interface in interfaces {
        let served: Vec<_> =
            addresses.iter().filter(|own| own.interface == *interface).filter(is_served).collect();
        for is_v4 in [true, false] {
            let of_family = || served.iter().filter(|own| own.address.is_ipv4() == is_v4);
            let own = of_family().find(|own| is_private(own.address)).or_else(|| of_family().next());
            targets.extend(own.map(|own| (interface.clone(), SocketAddr::new(own.address, config.dns.port))));
        }
    }
    targets
}

/// The devices to redirect, in the order in which devices are identified.
fn redirect_plan(config: &Config, addresses: &[InterfaceAddress], on_link: &[Cidr]) -> Option<Plan> {
    if !config.transparent.enabled {
        return None;
    }
    let count = config.device.len();
    let mut rules = Vec::new();
    for (index, device) in config.device.iter().enumerate() {
        let redirect = device.level.unwrap_or(config.proxy.default_level) != Level::Dns;
        for matches in &device.matches {
            // As in `PolicyEngine`: an exact address, a MAC, then the smallest
            // network. Of devices with the same address or MAC the last one
            // counts, and of those with the same network the first.
            let order = match matches.parse::<Cidr>() {
                Ok(net) if net == Cidr::host(net.address) => (0, count - index),
                Ok(net) => (2 + 128 - u16::from(net.prefix), index),
                Err(_) => (1, count - index),
            };
            rules.push((order, DeviceRule { matches: matches.clone(), redirect }));
        }
    }
    rules.sort_by_key(|(order, _)| *order);
    // `nft` refuses to delete the same element twice, which every renewal would do.
    let mut interfaces = config.transparent.interfaces.clone();
    interfaces.sort_unstable();
    interfaces.dedup();
    let names = config.transparent.redirect_dns.then(|| NamePlan {
        targets: name_targets(config, &interfaces, addresses),
        exempt: config.transparent.dns_exempt.clone(),
    });
    Some(Plan {
        names,
        interfaces,
        port: config.transparent.port,
        other_proxy: None,
        rules: rules.into_iter().map(|(_, rule)| rule).collect(),
        others: config.proxy.default_level != Level::Dns,
        // The fixed rules of the firewall cover the private ones.
        attached: on_link.iter().filter(|net| !is_private(net.address)).map(ToString::to_string).collect(),
    })
}

fn wanted(
    config: &Config,
    addresses: &[InterfaceAddress],
    can_redirect: bool,
    other: Option<OtherProxy>,
) -> Option<Wanted> {
    let proxy = &config.proxy;
    if !proxy.enabled {
        return None;
    }
    let enroll =
        |port| if config.enroll.enabled { resolve(&config.enroll.bind, port, addresses) } else { Vec::new() };
    let on_link = on_link(addresses);
    let redirect = redirect_plan(config, addresses, &on_link).filter(|_| can_redirect);
    // The kernel redirects to whatever address the interface has.
    let any = |port| vec![SocketAddr::from(([0, 0, 0, 0], port)), SocketAddr::from(([0u16; 8], port))];
    let settings = Settings {
        name: config.server.name.clone(),
        explicit: resolve(&proxy.bind, proxy.port, addresses),
        transparent: redirect.as_ref().map_or_else(Vec::new, |plan| any(plan.port)),
        enroll: enroll(config.enroll.port),
        enroll_test: enroll(config.enroll.test_port),
        proxy_port: proxy.port,
        enroll_test_port: config.enroll.test_port,
        allow: config.dns.allow.iter().filter_map(|network| network.parse().ok()).collect(),
        on_link,
        own_addresses: own_addresses(addresses),
        max_connections: proxy.max_connections,
        over_limit: proxy.over_limit,
        body_buffer: proxy.body_buffer.bytes(),
        download_buffer: proxy.download_buffer,
        cosmetics: proxy.cosmetics,
        scriptlets: proxy.scriptlets,
        full_urls: config.log.full_urls,
        local_names: config.dns.local_names.clone(),
        record_names: config.dns.record.iter().map(|record| record.name.clone()).collect(),
        other,
    };
    let is_redirected =
        |a: &&InterfaceAddress| redirect.as_ref().is_some_and(|plan| plan.interfaces.contains(&a.interface));
    let redirected =
        crate::services::on_link(&addresses.iter().filter(is_redirected).cloned().collect::<Vec<_>>());
    Some(Wanted { settings, redirect, redirected })
}

/// Every address of this machine, each once.
fn own_addresses(addresses: &[InterfaceAddress]) -> Vec<IpAddr> {
    let mut own: Vec<_> = addresses.iter().map(|a| canonical(a.address)).collect();
    own.sort_unstable();
    own.dedup();
    own
}

impl ProxyModule {
    pub fn new(launcher: Launcher, resolver: Arc<Resolver>, journal: Arc<Journal>, data: &Path) -> Arc<Self> {
        Arc::new(Self {
            launcher,
            resolver,
            journal,
            wanted: watch::Sender::new(None),
            other: Mutex::default(),
            other_machine: Mutex::default(),
            state: Mutex::default(),
            turn: tokio::sync::Mutex::default(),
            pairs: PassthroughFile::open(data.join("passthrough.json")),
            local: RwLock::default(),
            rules_changed: Notify::new(),
            resources: data.join("resources.json"),
        })
    }

    pub fn abilities(&self) -> Abilities {
        self.launcher.abilities()
    }

    /// Whether this instance can hold addresses for a pair.
    pub fn can_share(&self) -> bool {
        matches!(self.launcher, Launcher::Supervised { .. })
    }

    /// Asks for the addresses that this machine should have for the pair. To be
    /// repeated every second.
    pub fn share(&self, addresses: Vec<IpAddr>, announce: bool) {
        self.launcher.share(addresses, announce);
    }

    /// What could not be taken with the last [`Self::share`], once that is known.
    /// An error if this instance has no way to hold addresses.
    pub fn share_result(&self) -> Option<Result<Failures, String>> {
        self.launcher.share_result()
    }

    /// Moves the proxy to a configuration; returns at once.
    pub fn configure(&self, config: &Config, addresses: &[InterfaceAddress]) {
        self.learn(addresses);
        let other = lock(&self.other).clone();
        let mut new = wanted(config, addresses, self.launcher.abilities().firewall, other);
        if let Some(plan) = new.as_mut().and_then(|new| new.redirect.as_mut()) {
            plan.other_proxy = self.other_machine();
        }
        self.wanted.send_if_modified(|current| {
            let is_changed = *current != new;
            *current = new;
            is_changed
        });
        self.rules_changed.notify_one();
    }

    /// As [`Self::configure`], but only for what the proxy must not reach and
    /// the firewall must leave alone. The addresses to listen on stay, as new
    /// ones may not be ready yet.
    pub fn configure_networks(&self, config: &Config, addresses: &[InterfaceAddress]) {
        self.learn(addresses);
        let Some(new) = wanted(config, addresses, self.launcher.abilities().firewall, None) else { return };
        self.wanted.send_if_modified(|current| {
            let Some(current) = current else { return false };
            let before = current.clone();
            current.settings.on_link = new.settings.on_link;
            current.settings.own_addresses = new.settings.own_addresses;
            current.redirect = new.redirect;
            if let Some(plan) = &mut current.redirect {
                plan.other_proxy = self.other_machine();
            }
            current.redirected = new.redirected;
            *current != before
        });
    }

    fn other_machine(&self) -> Option<String> {
        lock(&self.other_machine).as_ref().map(|(machine, _)| machine.clone())
    }

    /// Names another proxy beside this one in the automatic proxy configuration.
    /// `addresses` are those at which its machine answers.
    pub fn set_other(&self, other: Option<OtherProxy>, addresses: &[IpAddr]) {
        let address = |other: &Option<OtherProxy>| other.as_ref().map(|other| other.address.ip());
        let before = std::mem::replace(&mut *lock(&self.other), other.clone());
        let known = lock(&self.other_machine).clone().filter(|_| address(&before) == address(&other));
        let is_current = |(machine, since): &(String, Instant)| {
            parse_mac(machine).is_some() && since.elapsed() < MACHINE_LOOKUP
        };
        if other.is_none() {
            *lock(&self.other_machine) = None;
        } else if !known.as_ref().is_some_and(is_current) {
            let known = known.map(|(machine, _)| machine).filter(|machine| parse_mac(machine).is_some());
            let found = machine(addresses, &neighbors::table(), known);
            *lock(&self.other_machine) = found.map(|machine| (machine, Instant::now()));
        }
        self.wanted.send_if_modified(|current| {
            let Some(current) = current else { return false };
            let before = current.clone();
            current.settings.other = other;
            if let Some(plan) = &mut current.redirect {
                plan.other_proxy = self.other_machine();
            }
            *current != before
        });
    }

    /// Where the proxy answers, if it runs.
    pub fn listening(&self) -> Vec<SocketAddr> {
        if !lock(&self.state).connected {
            return Vec::new();
        }
        self.wanted.borrow().as_ref().map(|wanted| wanted.settings.explicit.clone()).unwrap_or_default()
    }

    /// The fingerprint of the root certificate in use, and whether the paired
    /// instance should certify a new key. `None` while the proxy does not run.
    pub fn ca(&self) -> Option<(String, bool)> {
        let state = lock(&self.state);
        let ca = state.report.ca.as_ref().filter(|_| state.connected)?;
        Some((ca.fingerprint.clone(), state.report.needs_certifying))
    }

    /// Notes this machine's addresses, for the decisions about destinations.
    fn learn(&self, addresses: &[InterfaceAddress]) {
        *self.local.write().unwrap_or_else(PoisonError::into_inner) = Local {
            addresses: addresses.iter().map(|a| canonical(a.address)).collect(),
            networks: on_link(addresses),
        };
    }

    /// Whether a host stays inspected for a device that refuses our certificate.
    fn stays_inspected(&self, device: &str, host: &str) -> bool {
        let filter = self.resolver.filter();
        let who = filter.policy.client_of(device);
        let who = who.or_else(|| device.parse().ok().map(|address| self.resolver.identify(address)));
        who.is_some_and(|who| {
            let action = filter.policy.connection(who, Verdict::Default, host.as_bytes(), true);
            action == PolicyAction::Inspect
        })
    }

    pub fn status(&self) -> ProxyStatus {
        let (pairs, refused) = {
            let current = lock(&self.pairs.current);
            (current.pairs.clone(), current.refused.clone())
        };
        // A policy that changed since counts for the older pairs, too.
        let is_inspected = |pair: &PassthroughPair| {
            pair.reason == PassthroughReason::CertificateRefused
                && self.stays_inspected(&pair.device, &pair.host)
        };
        let (mut inspected, passthrough): (Vec<_>, _) = pairs.into_iter().partition(is_inspected);
        inspected.extend(refused.into_iter().filter(is_inspected));
        let state = lock(&self.state);
        let (report, totals) = (&state.report, state.totals());
        let mut error = state.error.clone();
        if error.is_none() {
            let problems: Vec<_> = report.failures.iter().chain(&state.ca_error).cloned().collect();
            error = Some(problems.join("; ")).filter(|problems| !problems.is_empty());
        }
        if state.redirecting && error.is_none() {
            error = self.launcher.redirect_result().and_then(Result::err);
        }
        ProxyStatus {
            running: state.connected,
            error,
            pid: report.pid,
            resident: if state.connected { ampulex_platform::memory::resident(Some(report.pid)) } else { 0 },
            connections: report.connections,
            inspected: totals.inspected,
            passed: totals.passed,
            blocked: totals.blocked,
            rules: report.rules,
            scriptlets: report.scriptlets,
            ca: report.ca.clone(),
            passthrough,
            refused: inspected,
            transparent: state.redirecting && self.launcher.redirect_result() == Some(Ok(())),
        }
    }

    /// Problems for the overview page.
    pub fn warnings(&self, config: &Config) -> Vec<String> {
        if !config.proxy.enabled {
            return Vec::new();
        }
        let status = self.status();
        let mut warnings = Vec::new();
        if let Some(Wanted { settings, .. }) = &*self.wanted.borrow() {
            for (service, is_on, bind, addresses) in [
                ("Proxy", true, &config.proxy.bind, &settings.explicit),
                ("Enrollment page", config.enroll.enabled, &config.enroll.bind, &settings.enroll),
            ] {
                if is_on && addresses.is_empty() {
                    let bind = bind.join(", ");
                    warnings
                        .push(format!("{service} cannot listen on {bind}: {}", crate::services::NO_ADDRESS));
                }
            }
        }
        let names = self.wanted.borrow().as_ref().and_then(|wanted| wanted.redirect.as_ref()?.names.clone());
        if names.is_some_and(|names| names.targets.is_empty()) {
            let interfaces = config.transparent.interfaces.join(", ");
            warnings.push(format!(
                "Queries to other DNS servers are refused, not answered: DNS listens on no address of {interfaces}"
            ));
        }
        if config.transparent.enabled && !self.abilities().firewall {
            warnings.push(
                "Transparent mode is off: it needs Linux, nftables and a daemon started as root".to_owned(),
            );
        }
        if let Some(error) = status.error {
            warnings.push(format!("Proxy: {error}"));
        }
        warnings
    }

    pub fn ca_pem(&self) -> Option<String> {
        Some(lock(&self.state).report.ca_pem.clone()).filter(|pem| !pem.is_empty())
    }

    pub async fn rotate_ca(&self) -> Result<(), String> {
        let outgoing = lock(&self.state).outgoing.clone().ok_or("the proxy is not running")?;
        let old = self.ca_pem();
        lock(&self.state).ca_error = None;
        outgoing.send(ToProxy::RotateCa).await.map_err(|_| "the proxy is not running")?;
        // The new certificate arrives with the next report.
        for _ in 0..50 {
            // A proxy that ended takes its certificate with it.
            if lock(&self.state).outgoing.is_none() {
                return Err("the proxy ended before it replaced the certificate".into());
            }
            if self.ca_pem() != old {
                lock(&self.pairs.current).failures.clear();
                return Ok(());
            }
            if let Some(error) = lock(&self.state).ca_error.clone() {
                return Err(error);
            }
            sleep(Duration::from_millis(100)).await;
        }
        Err("the proxy did not confirm the new certificate in time".into())
    }

    /// Asks the proxy something about its CA and waits for the answer.
    async fn ask(&self, question: ToProxy) -> Result<ToCore, String> {
        let _turn = self.turn.lock().await;
        let (answer, answered) = oneshot::channel();
        let outgoing = {
            let mut state = lock(&self.state);
            state.asking = Some(answer);
            state.outgoing.clone().ok_or("the proxy is not running")?
        };
        outgoing.send(question).await.map_err(|_| "the proxy is not running")?;
        match timeout(CA_TIMEOUT, answered).await {
            Ok(answer) => answer.map_err(|_| "the proxy ended before it answered".into()),
            Err(_) => Err("the proxy did not answer in time".into()),
        }
    }

    /// The public key that the paired instance is to certify.
    pub async fn joining_key(&self) -> Result<String, String> {
        match self.ask(ToProxy::AskJoiningKey).await? {
            ToCore::JoiningKey(key) => key,
            _ => Err(UNEXPECTED.into()),
        }
    }

    /// Certifies the key of the paired instance, so that devices that trust the
    /// root of this one accept it there, too.
    pub async fn certify(&self, public_key: String, name: String) -> Result<PairCertified, String> {
        match self.ask(ToProxy::Certify { public_key, name }).await? {
            ToCore::Certified(certified) => certified,
            _ => Err(UNEXPECTED.into()),
        }
    }

    /// Takes the root of the paired instance in place of the own one.
    pub async fn join_ca(&self, certified: PairCertified) -> Result<(), String> {
        match self.ask(ToProxy::JoinCa(certified)).await? {
            ToCore::CaJoined(joined) => joined,
            _ => Err(UNEXPECTED.into()),
        }
    }

    /// Ends the connections of devices with these policies in the configuration,
    /// which a schedule gave another one.
    pub async fn end_connections(&self, policies: Vec<String>) {
        let outgoing = lock(&self.state).outgoing.clone();
        if let Some(outgoing) = outgoing {
            let _ = outgoing.send(ToProxy::EndConnections { policies }).await;
        }
    }

    pub fn clear_passthrough(&self) {
        *lock(&self.pairs.current) = Passthrough::default();
        self.pairs.save();
    }

    /// Keeps the process as configured, forever.
    pub async fn run(
        self: Arc<Self>,
        lists: Arc<Lists>,
        settings: impl Fn() -> Arc<Config> + Send + Sync + 'static,
    ) {
        let settings: Arc<dyn Fn() -> Arc<Config> + Send + Sync> = Arc::new(settings);
        let mut changes = self.wanted.subscribe();
        let mut retry = FIRST_RETRY;
        loop {
            if changes.wait_for(Option::is_some).await.is_err() {
                return;
            }
            let started = Instant::now();
            let result = self.session(&mut changes, &lists, &settings).await;
            self.launcher.stop().await;
            let was_healthy = started.elapsed() > Duration::from_secs(60);
            let is_wanted = changes.borrow().is_some();
            {
                let mut state = lock(&self.state);
                let error = result.err().filter(|_| is_wanted);
                if let Some(error) = &error {
                    eprintln!("ampulexd: {error}");
                }
                *state = state.ended(error);
            }
            self.resolver.set_redirected(&[]);
            if is_wanted {
                retry = if was_healthy { FIRST_RETRY } else { (retry * 2).min(MAX_RETRY) };
                let _ = timeout(retry, changes.wait_for(Option::is_none)).await;
            }
        }
    }

    /// One life of the process. Ends without error when it is no longer wanted.
    async fn session(
        self: &Arc<Self>,
        changes: &mut watch::Receiver<Option<Wanted>>,
        lists: &Arc<Lists>,
        settings: &Arc<dyn Fn() -> Arc<Config> + Send + Sync>,
    ) -> Result<(), String> {
        let failed = |e: std::io::Error| format!("cannot listen for the proxy process: {e}");
        let Some(mut current) = changes.borrow_and_update().clone() else { return Ok(()) };
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(failed)?;
        let port = listener.local_addr().map_err(failed)?.port();
        let token = ampulex_proxy::random_token();
        self.launcher.start(port, token.clone(), current.settings.name.clone()).await?;
        let accepted = timeout(START_TIMEOUT, accept(&listener, &token)).await;
        let Ok((reader, writer)) = accepted else {
            let reason = self.launcher.exit().unwrap_or_else(|| "no connection within 10 seconds".into());
            return Err(format!("the proxy process did not start: {reason}"));
        };
        drop(listener);

        let (outgoing, queue) = mpsc::channel::<ToProxy>(256);
        let (rule_parts, rule_queue) = mpsc::channel::<ToProxy>(PARTS_IN_FLIGHT);
        let _stop_writing = AbortOnDrop(tokio::spawn(write_messages(writer, queue, rule_queue)));
        let (sender, mut incoming) = mpsc::channel::<ToCore>(256);
        let reading = tokio::spawn(async move {
            let mut reader = ipc::buffered(reader);
            while let Ok(message) = ipc::read(&mut reader, ipc::MAX_TO_CORE).await {
                if sender.send(message).await.is_err() {
                    return;
                }
            }
        });
        let _stop_reading = AbortOnDrop(reading);

        let ended = "the proxy process ended unexpectedly";
        let send = async |message| outgoing.send(message).await.map_err(|_| ended.to_owned());
        send(ToProxy::Configure(Box::new(current.settings.clone()))).await?;
        lock(&self.state).outgoing = Some(outgoing.clone());
        let mut sent_rules = None;
        let mut generation = 0;
        let mut _sending = None;
        // Tells the transfer which lists the proxy wants.
        let mut offer: Option<mpsc::Sender<usize>> = None;
        self.rules_changed.notify_one();
        // The clock of tokio, which tests can pause.
        let mut last_report = tokio::time::Instant::now();
        loop {
            let limit = if lock(&self.state).redirecting { STALE } else { HUNG };
            tokio::select! {
                message = incoming.recv() => match message {
                    Some(ToCore::Status(report)) => {
                        last_report = tokio::time::Instant::now();
                        {
                            let mut state = lock(&self.state);
                            (state.report, state.connected, state.error) = (*report, true, None);
                        }
                        self.renew_redirect(Some(&current));
                    }
                    Some(ToCore::Alive) => {
                        last_report = tokio::time::Instant::now();
                        self.renew_redirect(Some(&current));
                    }
                    Some(ToCore::Fatal(error)) => return Err(format!("the proxy cannot work: {error}")),
                    Some(ToCore::SendRules { generation: wanted, set }) => {
                        // A question about earlier rules needs no answer.
                        if let Some(ask) = offer.as_ref().filter(|_| wanted == generation) {
                            let _ = ask.try_send(set);
                        }
                    }
                    Some(message) => self.handle(message, &outgoing),
                    None => {
                        // The exit status takes a moment to arrive.
                        sleep(Duration::from_millis(100)).await;
                        let status = self.launcher.exit().map_or(String::new(), |s| format!(": {s}"));
                        return Err(format!("{ended}{status}"));
                    }
                },
                changed = changes.changed() => {
                    let new = changes.borrow_and_update().clone();
                    let Some(new) = new.filter(|_| changed.is_ok()) else { return Ok(()) };
                    if new.settings != current.settings {
                        send(ToProxy::Configure(Box::new(new.settings.clone()))).await?;
                    }
                    if new.redirect.is_none() && current.redirect.is_some() {
                        self.launcher.redirect(None);
                    } else if new.redirect != current.redirect && lock(&self.state).redirecting {
                        // A network that appeared is open until the rules name
                        // it, so the next report is too long to wait.
                        self.renew_redirect(Some(&new));
                    }
                    current = new;
                }
                () = self.rules_changed.notified() => {
                    let new = self.rules(lists, &settings());
                    if sent_rules.as_ref() != Some(&new) {
                        generation += 1;
                        // Ends the previous transfer, which has no use any more. What it
                        // already queued has an older generation.
                        // The proxy asks for one set after the other.
                        let (ask, asked) = mpsc::channel(4);
                        let lists = lists.clone();
                        let unreadable = move |id: &str| lists.report_unreadable(id);
                        let sending = send_rules(generation, new.clone(), rule_parts.clone(), asked, unreadable);
                        _sending = Some(AbortOnDrop(tokio::spawn(sending)));
                        offer = Some(ask);
                        sent_rules = Some(new);
                    }
                }
                () = tokio::time::sleep_until(last_report + limit) => {
                    if last_report.elapsed() >= HUNG {
                        return Err("the proxy process stopped responding".into());
                    }
                    self.renew_redirect(None);
                }
            }
        }
    }

    /// Renews the redirection, or remembers that it expired.
    fn renew_redirect(&self, wanted: Option<&Wanted>) {
        // The rules count once the supervisor confirmed them.
        let works = self.launcher.redirect_result() == Some(Ok(()));
        self.resolver.set_redirected(wanted.filter(|_| works).map_or(&[], |wanted| &wanted.redirected));
        let plan = wanted.and_then(|wanted| wanted.redirect.as_ref());
        match plan {
            Some(plan) => self.launcher.redirect(Some(plan)),
            None => self.launcher.forget_redirect(),
        }
        lock(&self.state).redirecting = plan.is_some();
    }

    fn handle(self: &Arc<Self>, message: ToCore, outgoing: &mpsc::Sender<ToProxy>) {
        match message {
            ToCore::Ask { id, client, host, resolve, filter, secure } => {
                let (module, outgoing) = (self.clone(), outgoing.clone());
                tokio::spawn(async move {
                    let decision = module.decide(client, &host, resolve, filter, secure).await;
                    let _ = outgoing.send(ToProxy::Decision { id, decision }).await;
                });
            }
            ToCore::HandshakeFailed { client, host } => {
                let device = self.device(client);
                // As `decide` looks it up.
                let host = ampulex_policy::normalize_host(&host);
                if self.stays_inspected(&device, &host) {
                    lock(&self.pairs.current).failed_inspected(device, host.clone(), unix_seconds());
                } else if lock(&self.pairs.current).failed(device, host.clone(), unix_seconds()) {
                    self.pairs.save();
                }
                // The entry of the decision says `inspected`; this one says what
                // happened instead.
                let reason = Some(Reason {
                    lists: vec!["proxy.refused_certificate".into()],
                    rule: "the device ended the handshake, perhaps because of the certificate".into(),
                });
                self.log(client, host, ProxyKind::Tls, Outcome::Failed, 0, reason, None);
            }
            ToCore::CertificateAccepted { client, host } => {
                let device = self.device(client);
                let host = ampulex_policy::normalize_host(&host);
                let mut current = lock(&self.pairs.current);
                let is_saved = current.contains(&device, &host);
                current.forget(&device, &host);
                drop(current);
                if is_saved {
                    self.pairs.save();
                }
            }
            ToCore::CertificateAsked { client, host } => {
                let device = self.device(client);
                let host = ampulex_policy::normalize_host(&host);
                if self.stays_inspected(&device, &host) {
                    lock(&self.pairs.current).asked_inspected(device, host.clone(), unix_seconds());
                } else {
                    lock(&self.pairs.current).asked(device, host.clone(), unix_seconds());
                }
                // The entry of the decision says `inspected`; this one says what
                // happened instead.
                let reason = Some(Reason {
                    lists: vec!["proxy.client_certificate".into()],
                    rule: "the site asks for a client certificate".into(),
                });
                self.log(client, host, ProxyKind::Tls, Outcome::Passed, 0, reason, None);
            }
            ToCore::CaNotReplaced(error) => {
                let error = format!("The CA was not replaced: {error}");
                eprintln!("ampulexd: {error}");
                lock(&self.state).ca_error = Some(error);
            }
            answer @ (ToCore::JoiningKey(_) | ToCore::Certified(_) | ToCore::CaJoined(_)) => {
                if let Some(asking) = lock(&self.state).asking.take() {
                    let _ = asking.send(answer);
                }
            }
            ToCore::Blocked { client, host, rule, url } => {
                let reason = Some(Reason { lists: vec!["proxy.url_rules".into()], rule });
                self.log(client, host, ProxyKind::Http, Outcome::Blocked, 0, reason, url);
            }
            ToCore::Hello { .. }
            | ToCore::Status(_)
            | ToCore::Alive
            | ToCore::Fatal(_)
            | ToCore::SendRules { .. } => {}
        }
    }

    /// The device id, or the address of a client without one.
    fn device(&self, client: IpAddr) -> String {
        let who = self.resolver.identify(client);
        let filter = self.resolver.filter();
        filter.policy.device_id(who).map_or_else(|| canonical(client).to_string(), str::to_owned)
    }

    async fn decide(
        &self,
        client: IpAddr,
        host: &str,
        resolve: bool,
        filtered: bool,
        secure: bool,
    ) -> Decision {
        let started = Instant::now();
        let host = ampulex_policy::normalize_host(host);
        let filter = self.resolver.filter();
        let who = self.resolver.identify(client);
        let mut verdict = self.resolver.decide_host(&filter, who, &host);
        let (failed_before, was_refused) = {
            let device = self.device(client);
            let current = lock(&self.pairs.current);
            (current.contains(&device, &host), current.was_refused(&device, &host))
        };
        let is_off = !filter.enabled || self.resolver.is_paused(&filter, who);
        let mut action = if resolve && verdict.is_blocked() {
            // The proxy resolves names for its clients, so it must not be a
            // way around the DNS filter, whatever the level of the device.
            Action::Block
        } else if !filtered || is_off {
            Action::Pass
        } else {
            match filter.policy.connection(who, verdict, host.as_bytes(), failed_before) {
                PolicyAction::Block => Action::Block,
                PolicyAction::Passthrough => Action::Pass,
                PolicyAction::Inspect => Action::Inspect,
            }
        };
        let mut addresses = Vec::new();
        // The name that a refusal is about, if not the host, such as an alias.
        let mut matched = None;
        if resolve && action != Action::Block {
            match self.resolver.addresses_for_client(&filter, who, &host).await {
                Ok(found) => addresses = found,
                Err((refusal, name)) => (action, verdict, matched) = (Action::Block, refusal, Some(name)),
            }
            let local = self.local.read().unwrap_or_else(PoisonError::into_inner);
            addresses.retain(|ip| local.is_reachable(canonical(client), *ip));
        }
        let lists = if action == Action::Inspect { filter.policy.url_lists(who).clone() } else { None };
        let matched = matched.as_deref().unwrap_or(&host);
        if resolve
            && action != Action::Block
            && let Some(name) = self.resolver.safe_name(&filter, who, &host)
        {
            verdict = verdict.with_safe_search(name);
        }
        let outcome = match action {
            Action::Block => Outcome::Blocked,
            Action::Pass => Outcome::Passed,
            Action::Inspect => Outcome::Inspected,
        };
        // What passes has a reason only if it leads elsewhere or blocking is paused.
        let is_reason = match action {
            Action::Block => true,
            Action::Pass if verdict == Verdict::DevicePaused => true,
            _ => matches!(verdict, Verdict::SafeSearch { .. }),
        };
        let reason = if is_reason { filter.policy.reason(&filter.rules, verdict, matched) } else { None };
        let duration = started.elapsed().as_micros() as u32;
        let kind = if secure { ProxyKind::Tls } else { ProxyKind::Http };
        self.log(client, host, kind, outcome, duration, reason, None);
        Decision {
            action,
            addresses,
            lists,
            was_refused: was_refused && action == Action::Inspect,
            scheduled_policy: filter.policy.scheduled_policy(who).map(str::to_owned),
        }
    }

    #[expect(clippy::too_many_arguments, reason = "one call per field of the entry reads best")]
    fn log(
        &self,
        client: IpAddr,
        host: String,
        kind: ProxyKind,
        outcome: Outcome,
        duration_us: u32,
        reason: Option<Reason>,
        url: Option<String>,
    ) {
        // A server name can end with a dot.
        let host = ampulex_policy::normalize_host(&host);
        let who = self.resolver.identify(client);
        // The name, as in the DNS entries, or the device would count as two.
        let filter = self.resolver.filter();
        let device = filter.policy.device_name(who).map(str::to_owned);
        let mode = filter.policy.choices(who).log_queries;
        self.journal.proxy(ProxyEntry {
            client,
            device,
            mode,
            host,
            kind,
            outcome,
            duration_us,
            reason,
            url,
        });
    }

    fn rules(&self, lists: &Lists, config: &Config) -> Rules {
        let filter = self.resolver.filter();
        // An engine needs much memory, so it loads only for devices that use it.
        let choices = filter.policy.inspected_url_lists();
        if choices.is_empty() || !config.filter.enabled {
            return Rules::default();
        }
        let stamp = |path: PathBuf| {
            let metadata = std::fs::metadata(&path).ok()?;
            Some((path, metadata.len(), metadata.modified().ok()))
        };
        let files = lists.files(config).into_iter().filter_map(|(id, version, path)| {
            // Most updates change only rules for whole domains, which give the
            // file another size and time but not another version.
            let stamp = if version == 0 { stamp(path)? } else { (path, 0, None) };
            Some(ListFile { id, version, stamp })
        });
        Rules {
            sets: sets(files.collect(), choices.into_iter().cloned()),
            custom: config.filter.rules.join("\n"),
            resources: stamp(self.resources.clone()),
        }
    }
}

type Stamp = (PathBuf, u64, Option<std::time::SystemTime>);

#[derive(Clone, Debug, PartialEq)]
struct ListFile {
    id: String,
    version: u64,
    stamp: Stamp,
}

/// Files with the rules of one engine.
#[derive(Clone, Debug, Default, PartialEq)]
struct FileSet {
    files: Vec<ListFile>,
    /// Choices of lists that come to the same files.
    used_by: Vec<Selection>,
}

/// One set for each choice of lists that has rules of its own.
fn sets(files: Vec<ListFile>, choices: impl Iterator<Item = Selection>) -> Vec<FileSet> {
    // Most DNS lists have only rules for domains.
    let nothing = ampulex_filter::url_hash_of_nothing();
    let files: Vec<_> = files.into_iter().filter(|file| file.version != nothing).collect();
    let mut sets: Vec<FileSet> = Vec::new();
    for choice in choices {
        let is_chosen = |file: &&ListFile| choice.as_ref().is_none_or(|ids| ids.contains(&file.id));
        let files: Vec<_> = files.iter().filter(is_chosen).cloned().collect();
        match sets.iter_mut().find(|set| set.files == files) {
            Some(set) => set.used_by.push(choice),
            None => sets.push(FileSet { files, used_by: vec![choice] }),
        }
    }
    sets
}

/// Identifies the rules of the proxy without holding the lists in memory.
#[derive(Clone, Debug, PartialEq)]
struct Rules {
    sets: Vec<FileSet>,
    custom: String,
    resources: Option<Stamp>,
}

/// No rules at all, which empties the proxy.
impl Default for Rules {
    fn default() -> Self {
        let none = FileSet { files: Vec::new(), used_by: vec![None] };
        Self { sets: vec![none], custom: String::new(), resources: None }
    }
}

impl Rules {
    /// Text that is the same after a restart if the rules of the set are the
    /// same. The proxy gets the resources themselves, so they are not in it.
    fn inputs(&self, set: &FileSet) -> String {
        let files: Vec<_> = set
            .files
            .iter()
            .map(|ListFile { id, version, stamp: (_, size, modified) }| {
                // Tells files of unknown version apart.
                let modified = modified.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
                (id, version, size, modified.map(|t| (t.as_secs(), t.subsec_nanos())))
            })
            .collect();
        serde_json::to_string(&(files, &self.custom)).unwrap_or_default()
    }
}

/// Reads a list without the rules that the core applies itself, which are most
/// of a DNS list.
struct UrlRules<R> {
    reader: R,
    line: Vec<u8>,
}

impl<R: BufRead> UrlRules<R> {
    fn new(reader: R) -> Self {
        Self { reader, line: Vec::new() }
    }

    /// The next part, which ends with a whole line, and whether it is the last.
    fn next_part(&mut self) -> io::Result<(String, bool)> {
        let mut part = String::new();
        while part.len() < PART {
            self.line.clear();
            if self.reader.read_until(b'\n', &mut self.line)? == 0 {
                return Ok((part, true));
            }
            let line = String::from_utf8_lossy(&self.line);
            if !ampulex_filter::is_domain_rule(&line) {
                part.push_str(&line);
            }
        }
        Ok((part, false))
    }
}

async fn off_thread<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work).await.map_err(io::Error::other)?
}

/// Offers sets of rules. Sends the lists of each once the proxy has asked, in
/// parts, so only a few parts are in memory here. Calls `unreadable` with the
/// id of a list that cannot be read to its end.
async fn send_rules(
    generation: u64,
    rules: Rules,
    outgoing: mpsc::Sender<ToProxy>,
    mut asked: mpsc::Receiver<usize>,
    unreadable: impl Fn(&str),
) {
    let describe = |set: &FileSet| RuleSet {
        // The user's own rules are a list, too.
        lists: set.files.len() + 1,
        inputs: rules.inputs(set),
        used_by: set.used_by.clone(),
    };
    let sets = rules.sets.iter().map(describe).collect();
    let resources = match rules.resources {
        Some((path, ..)) => {
            let bytes = off_thread(move || std::fs::read(path)).await;
            Some(String::from_utf8_lossy(&bytes.unwrap_or_default()).into_owned())
        }
        None => None,
    };
    if outgoing.send(ToProxy::BeginRules { generation, sets, resources }).await.is_err() {
        return;
    }
    let mut waiting: Vec<_> = rules.sets.into_iter().map(|set| Some(set.files)).collect();
    // The proxy does not ask for a set that it has from an earlier build.
    while let Some(set) = asked.recv().await {
        // Each set goes out once.
        let Some(files) = waiting.get_mut(set).and_then(Option::take) else { continue };
        let custom = ToProxy::List { generation, text: rules.custom.clone() };
        if outgoing.send(custom).await.is_err() {
            return;
        }
        for ListFile { id, stamp: (path, ..), .. } in files {
            let file = path.clone();
            let open = move || crate::store::open(&file);
            if let Err(error) = send_list(generation, open, &outgoing).await {
                unreadable(&id);
                // Half a list could block what its missing half allows.
                eprintln!(
                    "ampulexd: the proxy works without the URL rules of {}: cannot read it: {error}",
                    path.display()
                );
                if outgoing.send(ToProxy::DropList { generation }).await.is_err() {
                    return;
                }
            }
        }
        ampulex_platform::memory::trim();
    }
}

/// Sends one list. Fails when it cannot be read to its end; then the proxy has
/// to drop the parts it already got.
async fn send_list<R: BufRead + Send + 'static>(
    generation: u64,
    open: impl FnOnce() -> io::Result<R> + Send + 'static,
    outgoing: &mpsc::Sender<ToProxy>,
) -> io::Result<()> {
    let mut rules = UrlRules::new(off_thread(open).await?);
    loop {
        // Other threads only read. If they also waited for the queue, they
        // would go on after a newer transfer ended this one.
        let (reader, (text, is_last)) = off_thread(move || {
            let part = rules.next_part()?;
            Ok((rules, part))
        })
        .await?;
        rules = reader;
        let message = match is_last {
            true => ToProxy::List { generation, text },
            false => ToProxy::ListPart { generation, text },
        };
        // Without a receiver the process is gone, and the session ends.
        if outgoing.send(message).await.is_err() || is_last {
            return Ok(());
        }
    }
}

/// Writes messages to the proxy until nobody sends any more. Rules wait for
/// everything else, so a long transfer delays an answer by one part at most.
async fn write_messages(
    mut writer: impl AsyncWrite + Unpin,
    mut queue: mpsc::Receiver<ToProxy>,
    mut rules: mpsc::Receiver<ToProxy>,
) {
    loop {
        let message = tokio::select! {
            biased;
            Some(message) = queue.recv() => message,
            Some(message) = rules.recv() => message,
            else => return,
        };
        if ipc::write(&mut writer, &message).await.is_err() {
            return;
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Waits for the process that knows the token. Other local programs can reach
/// the port as well, so everyone else is turned away.
async fn accept(listener: &TcpListener, token: &str) -> (OwnedReadHalf, tokio::net::tcp::OwnedWriteHalf) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            sleep(Duration::from_millis(50)).await;
            continue;
        };
        let _ = stream.set_nodelay(true);
        let (mut reader, writer) = stream.into_split();
        let hello = timeout(Duration::from_secs(2), ipc::read::<ToCore>(&mut reader, 1024)).await;
        if matches!(hello, Ok(Ok(ToCore::Hello { token: given })) if ampulex_api::auth::same(&given, token)) {
            return (reader, writer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampulex_protocol::config::{DeviceConfig, PolicyConfig, RefusedCertificate};
    use serde_json::json;

    fn device(matches: &[&str], level: Option<Level>) -> DeviceConfig {
        let matches = matches.iter().map(ToString::to_string).collect();
        DeviceConfig { id: "a".into(), matches, level, ..DeviceConfig::default() }
    }

    #[test]
    fn totals_go_on_when_another_process_starts_to_count() {
        let report = || Report { inspected: 5, passed: 3, blocked: 1, connections: 2, ..Report::default() };
        let mut state = State { report: report(), connected: true, ..State::default() };
        for processes in 1..=3 {
            let expected = Totals { inspected: 5 * processes, passed: 3 * processes, blocked: processes };
            assert_eq!(state.totals(), expected, "while process {processes} runs");
            state = state.ended(Some("it crashed".into()));
            assert_eq!(state.totals(), expected, "after process {processes}");
            assert_eq!((state.connected, state.report.connections), (false, 0), "nothing runs");
            state.report = report();
        }
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn redirection_counts_only_after_the_supervisor_confirmed_it() {
        let (requests, mut received) = mpsc::channel(4);
        let redirect = Arc::new(Mutex::new(None));
        let launcher = Launcher::Supervised {
            abilities: Abilities::default(),
            requests,
            exit: Arc::default(),
            redirect: redirect.clone(),
            shared: Arc::default(),
        };
        let plan = Plan { interfaces: vec!["br-lan".into()], port: 8443, others: true, ..Plan::default() };
        launcher.redirect(Some(&plan));
        assert!(matches!(received.recv().await, Some(Request::Redirect(sent)) if sent == plan));
        assert_eq!(launcher.redirect_result(), None, "asked, but not answered");
        *lock(&redirect) = Some(Ok(()));
        assert_eq!(launcher.redirect_result(), Some(Ok(())));
        launcher.forget_redirect();
        assert_eq!(launcher.redirect_result(), None, "after the rules expired");
        *lock(&redirect) = Some(Ok(()));
        launcher.stop().await;
        assert_eq!(launcher.redirect_result(), None, "for the next process");
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn an_answer_about_addresses_belongs_to_the_last_question() {
        let (requests, mut received) = mpsc::channel(4);
        let shared = Arc::new(Mutex::new(Some(Vec::new())));
        let launcher = Launcher::Supervised {
            abilities: Abilities::default(),
            requests,
            exit: Arc::default(),
            redirect: Arc::default(),
            shared: shared.clone(),
        };
        let address: IpAddr = "10.0.0.53".parse().unwrap();
        launcher.share(vec![address], true);
        assert!(
            matches!(received.recv().await, Some(Request::Share { addresses, announce: true }) if addresses == [address])
        );
        assert_eq!(launcher.share_result(), None, "the answer was to an earlier question");
        *lock(&shared) = Some(vec![(address, "in use".into())]);
        assert_eq!(launcher.share_result(), Some(Ok(vec![(address, "in use".into())])));
    }

    /// The next request to the supervisor, and when it came.
    #[cfg(target_os = "linux")]
    async fn next_request(received: &mut mpsc::Receiver<Request>) -> (Request, tokio::time::Instant) {
        let request = timeout(Duration::from_secs(20), received.recv()).await;
        (request.expect("a request within 20 s").unwrap(), tokio::time::Instant::now())
    }

    /// A running module whose supervisor is the test, once a proxy has connected.
    #[cfg(target_os = "linux")]
    struct FakeProxy {
        module: Arc<ProxyModule>,
        stream: tokio::net::TcpStream,
        requests: mpsc::Receiver<Request>,
        redirect: Arc<Mutex<Option<Result<(), String>>>>,
        directory: PathBuf,
        _running: AbortOnDrop,
    }

    #[cfg(target_os = "linux")]
    async fn fake_proxy(name: &str, config: Config) -> FakeProxy {
        let directory = std::env::temp_dir().join(format!("ampulexd-{name}-{}", std::process::id()));
        let journal = Journal::new(directory.join("log"), &config);
        let policy = ampulex_policy::PolicyEngine::new(&config);
        let rules = policy.domain_rules(Arc::default());
        let filter = ampulex_dns::Filter { policy, rules, enabled: true };
        let resources = ampulex_dns::Resources::new(Vec::new(), ampulex_dns::Resources::public_roots());
        let resolver = Resolver::new(&config, &resources, filter, journal.clone()).unwrap();
        let (requests, mut received) = mpsc::channel(16);
        let redirect = Arc::new(Mutex::new(None));
        let launcher = Launcher::Supervised {
            abilities: Abilities { isolated_ca: true, firewall: true },
            requests,
            exit: Arc::default(),
            redirect: redirect.clone(),
            shared: Arc::default(),
        };
        let module = ProxyModule::new(launcher, resolver, journal, &directory);
        let address = |interface: &str, address: &str| InterfaceAddress {
            interface: interface.into(),
            address: address.parse().unwrap(),
            prefix: 24,
            index: 3,
            up: true,
        };
        module.configure(&config, &[address("br-lan", "192.168.1.1"), address("br-guest", "192.168.2.1")]);
        let lists = Arc::new(Lists::open(directory.join("lists"), true).unwrap());
        let settings = Arc::new(config);
        let running = tokio::spawn(module.clone().run(lists, move || settings.clone()));
        let running = AbortOnDrop(running);

        let (Request::StartProxy { port, token, .. }, _) = next_request(&mut received).await else {
            panic!("expected: StartProxy first");
        };
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        ipc::write(&mut stream, &ToCore::Hello { token }).await.unwrap();
        FakeProxy { module, stream, requests: received, redirect, directory, _running: running }
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn a_failed_replacement_of_the_ca_reaches_who_asked_until_one_works() {
        let mut config = Config::default();
        config.proxy.enabled = true;
        let mut fake = fake_proxy("rotation", config).await;
        let report = |pem: &str| {
            let failures = vec!["Proxy cannot listen".to_owned()];
            ToCore::Status(Box::new(Report { ca_pem: pem.into(), failures, ..Report::default() }))
        };
        ipc::write(&mut fake.stream, &report("old")).await.unwrap();
        while fake.module.ca_pem().is_none() {
            sleep(Duration::from_millis(10)).await;
        }
        for (answer, expected, shown) in [
            (
                ToCore::CaNotReplaced("disk full".into()),
                Err("The CA was not replaced: disk full".to_owned()),
                "Proxy cannot listen; The CA was not replaced: disk full",
            ),
            (report("new"), Ok(()), "Proxy cannot listen"),
        ] {
            let module = fake.module.clone();
            let asking = tokio::spawn(async move { module.rotate_ca().await });
            loop {
                let message = ipc::read::<ToProxy>(&mut fake.stream, ipc::MAX_TO_PROXY);
                let message = timeout(Duration::from_secs(5), message).await.expect("RotateCa").unwrap();
                if matches!(message, ToProxy::RotateCa) {
                    break;
                }
            }
            ipc::write(&mut fake.stream, &answer).await.unwrap();
            assert_eq!(asking.await.unwrap(), expected, "answer to who asked");
            assert_eq!(fake.module.status().error.as_deref(), Some(shown), "in the panel");
        }
        let _ = std::fs::remove_dir_all(&fake.directory);
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn a_proxy_that_ends_has_not_replaced_the_ca() {
        let mut config = Config::default();
        config.proxy.enabled = true;
        let mut fake = fake_proxy("rotation-end", config).await;
        let report = Report { ca_pem: "old".into(), ..Report::default() };
        ipc::write(&mut fake.stream, &ToCore::Status(Box::new(report))).await.unwrap();
        while fake.module.ca_pem().is_none() {
            sleep(Duration::from_millis(10)).await;
        }
        let module = fake.module.clone();
        let asking = tokio::spawn(async move { module.rotate_ca().await });
        while !matches!(ipc::read(&mut fake.stream, ipc::MAX_TO_PROXY).await.unwrap(), ToProxy::RotateCa) {}
        drop(fake.stream);
        let answer = asking.await.unwrap();
        assert_eq!(answer, Err("the proxy ended before it replaced the certificate".to_owned()));
        let _ = std::fs::remove_dir_all(&fake.directory);
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn questions_about_the_ca_get_their_answer_or_an_error() {
        let mut config = Config::default();
        config.proxy.enabled = true;
        let mut fake = fake_proxy("joining", config).await;
        let next_question = async |stream: &mut tokio::net::TcpStream| loop {
            let message = timeout(Duration::from_secs(5), ipc::read(stream, ipc::MAX_TO_PROXY)).await;
            match message.expect("a question within 5 s").unwrap() {
                ToProxy::Configure(_) | ToProxy::BeginRules { .. } => {}
                question => return question,
            }
        };
        let certified = PairCertified { root: "root".into(), intermediate: "intermediate".into() };
        let module = fake.module.clone();
        let asking = tokio::spawn(async move {
            let key = module.joining_key().await;
            (key, module.certify("key".into(), "Mini".into()).await, module.clone())
        });
        assert!(matches!(next_question(&mut fake.stream).await, ToProxy::AskJoiningKey));
        ipc::write(&mut fake.stream, &ToCore::JoiningKey(Ok("key".into()))).await.unwrap();
        let question = next_question(&mut fake.stream).await;
        assert!(
            matches!(&question, ToProxy::Certify { public_key, name } if public_key == "key" && name == "Mini")
        );
        ipc::write(&mut fake.stream, &ToCore::Certified(Ok(certified.clone()))).await.unwrap();
        let (key, answer, module) = asking.await.unwrap();
        assert_eq!((key, answer), (Ok("key".into()), Ok(certified.clone())));

        let joining = tokio::spawn(async move { module.join_ca(certified).await });
        assert!(matches!(next_question(&mut fake.stream).await, ToProxy::JoinCa(_)));
        drop(fake.stream);
        assert_eq!(joining.await.unwrap(), Err("the proxy ended before it answered".into()));
        let _ = std::fs::remove_dir_all(&fake.directory);
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn each_sign_of_life_renews_the_redirection_until_the_proxy_hangs() {
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.transparent.enabled = true;
        config.transparent.interfaces = vec!["br-lan".into()];
        let FakeProxy {
            module,
            stream: mut proxy,
            requests: mut received,
            redirect: answer,
            directory,
            _running,
        } = fake_proxy("signs", config).await;
        let report = Report { pid: std::process::id(), rules: 3, ..Report::default() };
        ipc::write(&mut proxy, &ToCore::Status(Box::new(report))).await.unwrap();
        assert!(matches!(next_request(&mut received).await.0, Request::Redirect(_)));
        let clients: [IpAddr; 2] = ["192.168.1.7".parse().unwrap(), "192.168.2.7".parse().unwrap()];
        // What DNS knows of it decides whether answers mention HTTP/3.
        let redirected = || clients.map(|client| module.resolver.is_redirected(client));
        assert_eq!(redirected(), [false, false], "not confirmed yet");
        *lock(&answer) = Some(Ok(()));
        ipc::write(&mut proxy, &ToCore::Alive).await.unwrap();
        let (renewal, renewed) = next_request(&mut received).await;
        assert!(matches!(renewal, Request::Redirect(_)), "expected: Redirect | received: {renewal:?}");
        assert_eq!(redirected(), [true, false], "only the interface in the settings");
        let status = module.status();
        assert_eq!((status.running, status.rules, status.transparent), (true, 3, true), "the report stays");

        // From here on the proxy hangs: nothing renews the rules any more. Nothing
        // uses the sockets either, so the seconds need not really pass.
        tokio::time::pause();
        sleep(STALE + Duration::from_millis(500)).await;
        assert!(!module.status().transparent, "the panel says that the redirection still works");
        assert_eq!(redirected(), [false, false], "nothing is rejected any more");
        let (request, ended) = next_request(&mut received).await;
        assert!(matches!(request, Request::StopRedirect), "expected: StopRedirect | received: {request:?}");
        let silence = (ended - renewed).as_secs_f32();
        assert!((9.5..12.0).contains(&silence), "replaced after {silence} s | expected: 10");
        assert!(matches!(next_request(&mut received).await.0, Request::StopProxy));
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Answers each question for an IPv4 address with 192.168.1.5.
    async fn private_upstream() -> String {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let url = format!("udp://{}", socket.local_addr().unwrap());
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            while let Ok((length, client)) = socket.recv_from(&mut buffer).await {
                let name_end = 12 + buffer[12..length].iter().position(|byte| *byte == 0).unwrap();
                let mut reply = buffer[..name_end + 5].to_vec();
                let is_v4 = reply[name_end + 1..name_end + 3] == [0, 1];
                reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(is_v4), 0, 0, 0, 0]);
                if is_v4 {
                    reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 192, 168, 1, 5]);
                }
                let _ = socket.send_to(&reply, client).await;
            }
        });
        url
    }

    #[tokio::test]
    async fn the_proxy_is_no_way_around_the_rebind_protection() {
        let nas = IpAddr::from([192, 168, 1, 5]);
        let upstream = private_upstream().await;
        for (is_protected, expected) in [(false, (Action::Pass, vec![nas])), (true, (Action::Block, vec![]))]
        {
            let directory =
                std::env::temp_dir().join(format!("ampulexd-rebind-{is_protected}-{}", std::process::id()));
            let mut config = Config::default();
            config.dns.rebind_protection = is_protected;
            config.dns.pool.truncate(1);
            config.dns.pool[0].fallback = None;
            config.dns.pool[0].upstreams =
                vec![ampulex_protocol::config::UpstreamConfig::Url(upstream.clone())];
            let journal = Journal::new(directory.join("log"), &config);
            let policy = ampulex_policy::PolicyEngine::new(&config);
            let rules = policy.domain_rules(Arc::default());
            // The protection is not a part of blocking.
            let filter = ampulex_dns::Filter { policy, rules, enabled: false };
            let resources = ampulex_dns::Resources::new(Vec::new(), ampulex_dns::Resources::public_roots());
            let resolver = Resolver::new(&config, &resources, filter, journal.clone()).unwrap();
            let launcher = Launcher::direct(directory.join("ca"));
            let module = ProxyModule::new(launcher, resolver, journal, &directory);
            *module.local.write().unwrap() =
                Local { addresses: HashSet::new(), networks: vec!["192.168.1.0/24".parse().unwrap()] };
            let client = IpAddr::from([192, 168, 1, 9]);
            let decision = module.decide(client, "evil.example", true, true, true).await;
            assert_eq!((decision.action, decision.addresses), expected, "protected: {is_protected}");
            let entry = module
                .journal
                .queries(&ampulex_api::QueryFilter { limit: 1, ..Default::default() })
                .entries
                .remove(0);
            let reason = entry.reason.map(|reason| (reason.lists.join(","), reason.rule));
            let wanted = is_protected.then(|| ("dns.rebind_protection".into(), "192.168.1.5".into()));
            assert_eq!(reason, wanted, "in the log, protected: {is_protected}");
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    #[test]
    fn redirection_follows_device_identification() {
        let mut config = Config::default();
        assert_eq!(redirect_plan(&config, &[], &[]), None);
        config.transparent.enabled = true;
        config.transparent.interfaces = vec!["br-lan".into()];
        config.proxy.default_level = Level::Dns;
        config.device = vec![
            device(&["192.168.0.0/16", "192.168.1.0/24"], Some(Level::Connection)),
            device(&["aa:bb:cc:dd:ee:ff"], None),
            device(&["192.168.1.7"], Some(Level::Inspect)),
        ];
        let plan = redirect_plan(&config, &[], &[]).unwrap();
        let rules: Vec<_> = plan.rules.iter().map(|r| (r.matches.as_str(), r.redirect)).collect();
        assert_eq!(
            rules,
            [
                ("192.168.1.7", true),
                ("aa:bb:cc:dd:ee:ff", false),
                ("192.168.1.0/24", true),
                ("192.168.0.0/16", true)
            ]
        );
        assert!(!plan.others);
        config.proxy.enabled = true;
        assert!(wanted(&config, &[], false, None).unwrap().settings.transparent.is_empty());
        assert_eq!(wanted(&config, &[], true, None).unwrap().settings.transparent.len(), 2);
        config.proxy.enabled = false;
        assert_eq!(wanted(&config, &[], true, None), None);
    }

    #[test]
    fn queries_are_redirected_to_where_dns_listens() {
        let on = |interface: &str, address: &str| InterfaceAddress {
            interface: interface.into(),
            address: address.parse().unwrap(),
            prefix: 24,
            index: 3,
            up: true,
        };
        let addresses = [
            on("lo", "127.0.0.1"),
            on("wan", "192.168.0.2"),
            on("br-lan", "fe80::1"),
            on("br-lan", "2001:db8::1"),
            on("br-lan", "fd00::1"),
            on("br-lan", "192.168.1.1"),
            on("guest", "10.0.0.1"),
        ];
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.transparent.enabled = true;
        config.transparent.interfaces = vec!["br-lan".into(), "guest".into()];
        let names = |config: &Config| wanted(config, &addresses, true, None).unwrap().redirect.unwrap().names;
        assert_eq!(names(&config), None);
        config.transparent.redirect_dns = true;
        config.transparent.dns_exempt = vec!["192.168.1.9".into()];
        for (bind, expected) in [
            ("lan", &["br-lan 192.168.1.1:53", "br-lan [fd00::1]:53", "guest 10.0.0.1:53"][..]),
            ("all", &["br-lan 192.168.1.1:53", "br-lan [fd00::1]:53", "guest 10.0.0.1:53"]),
            ("192.168.1.1", &["br-lan 192.168.1.1:53"]),
            ("2001:db8::1", &["br-lan [2001:db8::1]:53"]),
            ("loopback", &[]),
        ] {
            config.dns.bind = vec![bind.into()];
            let names = names(&config).unwrap();
            let targets: Vec<_> = names.targets.iter().map(|(i, address)| format!("{i} {address}")).collect();
            assert_eq!(targets, expected, "dns.bind: {bind}");
            assert_eq!(names.exempt, ["192.168.1.9"]);
        }
    }

    /// The firewall and the policy have to take the same device for a client.
    #[test]
    fn redirection_takes_the_device_that_the_policy_takes() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        for (address, matches) in [
            // An address with a full prefix is exact, so it wins over the MAC.
            ("192.168.1.5", ["192.168.1.5/32", "aa:bb:cc:dd:ee:ff"]),
            ("fd00::5", ["fd00::5/128", "aa:bb:cc:dd:ee:ff"]),
            ("192.168.1.5", ["aa:bb:cc:dd:ee:ff", "192.168.1.5"]),
            ("192.168.1.5", ["192.168.1.5", "192.168.1.5/32"]),
            ("192.168.1.6", ["aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF"]),
            ("192.168.1.6", ["192.168.1.0/24", "192.168.1.0/24"]),
            ("192.168.1.6", ["192.168.0.0/16", "192.168.1.0/24"]),
        ] {
            let mut config = Config::default();
            config.proxy.enabled = true;
            config.proxy.default_level = Level::Dns;
            config.transparent.enabled = true;
            config.transparent.interfaces = vec!["br-lan".into()];
            // The first device is redirected and the second is not.
            config.device =
                vec![device(&matches[..1], Some(Level::Connection)), device(&matches[1..], Some(Level::Dns))];
            let engine = ampulex_policy::PolicyEngine::new(&config);
            let ip: IpAddr = address.parse().unwrap();
            let expected = engine.identify(ip, Some(mac)).level != Level::Dns;
            // Rules apply in order, and the first match counts.
            let is_match = |rule: &&DeviceRule| match rule.matches.parse::<Cidr>() {
                Ok(net) => net.contains(ip),
                Err(_) => ampulex_protocol::net::parse_mac(&rule.matches) == Some(mac),
            };
            let plan = redirect_plan(&config, &[], &[]).unwrap();
            let found = plan.rules.iter().find(is_match).unwrap();
            assert_eq!(found.redirect, expected, "{address} with {matches:?} | the policy: {expected}");
        }
    }

    #[test]
    fn an_interface_that_is_listed_twice_counts_once() {
        let mut config = Config::default();
        config.transparent.enabled = true;
        config.transparent.interfaces = ["br-lan", "br-guest", "br-lan"].map(String::from).into();
        assert_eq!(redirect_plan(&config, &[], &[]).unwrap().interfaces, ["br-guest", "br-lan"]);
    }

    #[test]
    fn the_redirection_leaves_attached_networks_to_the_router() {
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.transparent.enabled = true;
        config.transparent.interfaces = vec!["br-lan".into()];
        let address = |address: &str, prefix| InterfaceAddress {
            interface: "br-guest".into(),
            address: address.parse().unwrap(),
            prefix,
            index: 3,
            up: true,
        };
        let attached = |addresses: &[InterfaceAddress]| {
            wanted(&config, addresses, true, None).unwrap().redirect.unwrap().attached
        };
        let mut addresses = vec![address("192.168.3.1", 24), address("2001:db8:0:1::1", 64)];
        assert_eq!(attached(&addresses), ["2001:db8:0:1::/64"], "private ones have fixed rules");
        // A new address gives another plan, which the supervisor installs.
        addresses.push(address("203.0.113.1", 24));
        assert_eq!(attached(&addresses), ["203.0.113.0/24", "2001:db8:0:1::/64"]);
    }

    #[test]
    fn the_proxy_learns_every_address_of_this_machine() {
        let address = |address: &str, prefix| InterfaceAddress {
            interface: "wan".into(),
            address: address.parse().unwrap(),
            prefix,
            index: 3,
            up: true,
        };
        let mut config = Config::default();
        config.proxy.enabled = true;
        let addresses = [address("192.0.2.77", 32), address("2001:db8::7", 128), address("192.0.2.77", 32)];
        let own = wanted(&config, &addresses, false, None).unwrap().settings.own_addresses;
        let own: Vec<_> = own.iter().map(ToString::to_string).collect();
        assert_eq!(own, ["192.0.2.77", "2001:db8::7"], "expected: each once, also without a network");
    }

    #[test]
    fn internal_addresses_are_reached_only_from_their_own_network() {
        let local = Local { addresses: HashSet::new(), networks: vec!["192.168.1.0/24".parse().unwrap()] };
        let resident = IpAddr::from([192, 168, 1, 9]);
        for (address, expected) in [
            ("100.101.102.103", false),
            ("64:ff9b::192.168.1.2", false),
            ("64:ff9b::100.101.102.103", false),
            ("64:ff9b::93.184.216.34", true),
            ("93.184.216.34", true),
        ] {
            let ip = address.parse().unwrap();
            assert_eq!(local.is_reachable(resident, ip), expected, "{address} from {resident}");
            assert!(local.is_reachable(IpAddr::from([127, 0, 0, 1]), ip), "{address} from this machine");
        }
    }

    #[test]
    fn attached_networks_are_reached_only_from_their_own() {
        let local = Local {
            addresses: HashSet::new(),
            networks: vec!["2001:db8:0:1::/64".parse().unwrap(), "2001:db8:0:2::/64".parse().unwrap()],
        };
        let server: IpAddr = "2001:db8:0:1::10".parse().unwrap();
        for (client, expected) in
            [("2001:db8:0:1::5", true), ("2001:db8:0:2::5", false), ("192.168.1.5", false), ("::1", true)]
        {
            let reached = local.is_reachable(client.parse().unwrap(), server);
            assert_eq!(reached, expected, "client {client} to {server}");
        }
    }

    #[test]
    fn local_services_are_out_of_reach() {
        let local = Local {
            addresses: HashSet::from([IpAddr::from([192, 168, 1, 1])]),
            networks: vec!["192.168.1.0/24".parse().unwrap(), "10.9.0.0/24".parse().unwrap()],
        };
        let guest = IpAddr::from([10, 9, 0, 7]);
        let resident = IpAddr::from([192, 168, 1, 9]);
        for (address, expected) in [
            ("127.0.0.1", false),
            ("::ffff:127.0.0.1", false),
            ("0.0.0.0", false),
            ("169.254.169.254", false),
            ("192.168.1.1", false),
            ("::1", false),
            ("fe80::1", false),
            ("ff02::1", false),
            ("192.168.1.2", true),
            ("93.184.216.34", true),
        ] {
            assert_eq!(local.is_reachable(resident, address.parse().unwrap()), expected, "{address}");
        }
        let nas = IpAddr::from([192, 168, 1, 2]);
        assert!(!local.is_reachable(guest, nas), "another network");
        assert!(local.is_reachable(IpAddr::from([127, 0, 0, 1]), nas), "this machine itself");
        assert!(local.is_reachable(guest, IpAddr::from([93, 184, 216, 34])));
    }

    /// `count` URL rules, each after a rule that only names a domain.
    fn mixed_list(count: usize) -> String {
        (0..count).map(|n| format!("||ads{n}.example^\n/banner{n}/*$script\n")).collect()
    }

    /// A file on a disk that fails after `text`.
    struct FailingDisk {
        text: io::Cursor<Vec<u8>>,
        /// Shows whether some thread still has the file.
        _open: Arc<()>,
    }

    impl io::Read for FailingDisk {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self.text.read(buffer)? {
                0 => Err(io::Error::other("bad sector")),
                count => Ok(count),
            }
        }
    }

    fn list_file(id: &str, version: u64, path: PathBuf) -> ListFile {
        ListFile { id: id.into(), version, stamp: (path, 10, Some(std::time::UNIX_EPOCH)) }
    }

    #[test]
    fn the_description_of_the_rules_differs_with_each_of_them() {
        let base = || {
            let files = vec![list_file("a", 1, "a.txt".into()), list_file("b", 1, "b.txt".into())];
            (FileSet { files, used_by: vec![None] }, "/own/".to_owned())
        };
        let inputs = |(set, custom): (FileSet, String)| {
            Rules { sets: Vec::new(), custom, resources: None }.inputs(&set)
        };
        type Change = fn(&mut (FileSet, String));
        let changes: [(&str, Change); 7] = [
            ("the id of a list", |r| r.0.files[0].id = "c".into()),
            ("the version of a list", |r| r.0.files[0].version = 2),
            ("the size of a file", |r| r.0.files[0].stamp.1 = 11),
            ("the time of a file", |r| r.0.files[0].stamp.2 = None),
            ("one list less", |r| drop(r.0.files.pop())),
            ("the order of the lists", |r| r.0.files.reverse()),
            ("the user's rules", |r| r.1.push('x')),
        ];
        assert_eq!(inputs(base()), inputs(base()));
        for (what, change) in changes {
            let mut changed = base();
            change(&mut changed);
            assert_ne!(inputs(changed), inputs(base()), "the same text after a change of {what}");
        }
    }

    #[tokio::test]
    async fn lists_are_sent_only_when_the_proxy_asks() {
        let set = |id: &str| FileSet { files: Vec::new(), used_by: vec![Some(vec![id.into()])] };
        let rules = Rules { sets: vec![set("a"), set("b")], custom: "/own/".into(), resources: None };
        let (outgoing, mut received) = mpsc::channel(16);
        let (ask, asked) = mpsc::channel(4);
        let sending = tokio::spawn(send_rules(1, rules, outgoing, asked, |_: &str| {}));
        let first = received.recv().await;
        assert!(
            matches!(first, Some(ToProxy::BeginRules { .. })),
            "expected: BeginRules | received: {first:?}"
        );
        let early = timeout(Duration::from_millis(100), received.recv()).await;
        assert!(early.is_err(), "expected: nothing before the proxy asks | received: {early:?}");
        // Nothing comes for a set that was sent already or does not exist.
        for (set, is_sent) in [(1, true), (1, false), (2, false), (0, true)] {
            ask.send(set).await.unwrap();
            let next = timeout(Duration::from_millis(100), received.recv()).await;
            let is_list = matches!(next, Ok(Some(ToProxy::List { .. })));
            assert_eq!(is_list, is_sent, "a list after a question for set {set} | received: {next:?}");
        }
        drop(ask);
        sending.await.unwrap();
    }

    #[test]
    fn choices_with_the_same_url_rules_share_a_set() {
        let nothing = ampulex_filter::url_hash_of_nothing();
        let file = |id: &str, version| list_file(id, version, format!("{id}.txt").into());
        let files = vec![file("dns", nothing), file("ads", 1), file("social", 2)];
        let choice = |ids: &[&str]| Some(ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>());
        let choices = [
            None,
            choice(&["dns"]),
            choice(&["ads"]),
            choice(&["dns", "ads"]),
            choice(&[]),
            choice(&["social", "ads"]),
        ];
        let sets = sets(files, choices.clone().into_iter());
        let sets: Vec<_> = sets
            .iter()
            .map(|set| {
                let ids: Vec<_> = set.files.iter().map(|file| file.id.as_str()).collect();
                let used_by =
                    set.used_by.iter().map(|c| choices.iter().position(|other| other == c).unwrap());
                (ids, used_by.collect::<Vec<_>>())
            })
            .collect();
        let expected = [(vec!["ads", "social"], vec![0, 5]), (vec![], vec![1, 4]), (vec!["ads"], vec![2, 3])];
        assert_eq!(sets, expected, "lists of each set, and the choices that use it");
    }

    #[test]
    fn a_list_is_read_in_parts_without_domain_rules() {
        let mut list = b"! Title: caf\xe9\r\n\r\n".to_vec();
        list.extend_from_slice(mixed_list(10_000).as_bytes());
        list.extend_from_slice(b"0.0.0.0 hosts.example\r\nshop.example##.last");
        let text = String::from_utf8_lossy(&list);
        let expected: String =
            text.split_inclusive('\n').filter(|line| !ampulex_filter::is_domain_rule(line)).collect();
        let mut rules = UrlRules::new(&list[..]);
        let mut parts = Vec::new();
        loop {
            let (part, is_last) = rules.next_part().unwrap();
            assert!(part.len() < PART + 100, "a part has {} bytes | expected: about {PART}", part.len());
            assert!(is_last || part.ends_with('\n'), "a part ends within a line: {part:?}");
            parts.push(part);
            if is_last {
                break;
            }
        }
        assert!(parts.len() >= 3, "parts: {} | expected: 3 or more", parts.len());
        assert!(parts.concat() == expected, "the parts differ from the list without its domain rules");
    }

    #[tokio::test]
    async fn a_list_that_cannot_be_read_is_dropped_and_the_others_arrive() {
        let directory = std::env::temp_dir().join(format!("ampulexd-rules-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let (missing, good) = (directory.join("missing.txt"), directory.join("good.txt"));
        std::fs::write(&good, crate::store::tests::gzip(&mixed_list(1))).unwrap();
        let files = vec![list_file("missing", 1, missing), list_file("good", 1, good)];
        let set = FileSet { files, used_by: vec![None] };
        let custom = "||own.example^\nown.example##.ad".into();
        let rules = Rules { sets: vec![set.clone()], custom, resources: None };
        let inputs = rules.inputs(&set);
        let (outgoing, mut received) = mpsc::channel(16);
        let (ask, asked) = mpsc::channel(4);
        ask.send(0).await.unwrap();
        drop(ask);
        let reported = Mutex::new(Vec::new());
        send_rules(7, rules, outgoing, asked, |id: &str| lock(&reported).push(id.to_owned())).await;
        assert_eq!(*lock(&reported), ["missing"], "lists to download again");
        let mut messages = Vec::new();
        while let Some(message) = received.recv().await {
            messages.push(message);
        }
        let expected = [
            ToProxy::BeginRules {
                generation: 7,
                sets: vec![RuleSet { lists: 3, inputs, used_by: vec![None] }],
                resources: None,
            },
            // The user's own rules arrive as they are.
            ToProxy::List { generation: 7, text: "||own.example^\nown.example##.ad".into() },
            ToProxy::DropList { generation: 7 },
            ToProxy::List { generation: 7, text: "/banner0/*$script\n".into() },
        ];
        assert_eq!(format!("{messages:?}"), format!("{expected:?}"));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn a_read_error_in_the_middle_of_a_list_does_not_finish_it() {
        let list = mixed_list(5_000);
        let disk = FailingDisk { text: io::Cursor::new(list.into_bytes()), _open: Arc::default() };
        let (outgoing, mut received) = mpsc::channel(16);
        let result = send_list(1, move || Ok(io::BufReader::new(disk)), &outgoing).await;
        assert_eq!(result.unwrap_err().to_string(), "bad sector");
        drop(outgoing);
        let mut parts = 0;
        while let Some(message) = received.recv().await {
            let is_part = matches!(message, ToProxy::ListPart { generation: 1, .. });
            assert!(is_part, "expected: only ListPart | received: {message:?}");
            parts += 1;
        }
        assert!(parts > 0, "parts before the error: {parts} | expected: 1 or more");
    }

    #[tokio::test]
    async fn an_ended_transfer_leaves_no_thread_behind() {
        let open = Arc::new(());
        let disk =
            FailingDisk { text: io::Cursor::new(mixed_list(100_000).into_bytes()), _open: open.clone() };
        let (outgoing, received) = mpsc::channel(1);
        let sending = tokio::spawn(async move {
            let _ = send_list(1, move || Ok(io::BufReader::new(disk)), &outgoing).await;
        });
        let sending = AbortOnDrop(sending);
        // The queue is full and nobody takes anything, as with a frozen proxy.
        while received.is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
        drop(sending);
        for _ in 0..200 {
            if Arc::strong_count(&open) == 1 {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("the list is still open after 2 s | expected: closed when the transfer ends");
    }

    #[tokio::test]
    async fn answers_do_not_wait_for_the_rules_in_the_queue() {
        let (outgoing, queue) = mpsc::channel(4);
        let (rules, rule_queue) = mpsc::channel(PARTS_IN_FLIGHT);
        for n in 0..PARTS_IN_FLIGHT {
            let part = ToProxy::ListPart { generation: n as u64, text: "x".repeat(PART) };
            rules.try_send(part).unwrap();
        }
        let is_full = rules.try_send(ToProxy::DropList { generation: 9 }).is_err();
        assert!(is_full, "the queue accepts more than {PARTS_IN_FLIGHT} parts");
        // Has room for less than one part, like a proxy that is busy.
        let (near, mut far) = tokio::io::duplex(1024);
        let writing = tokio::spawn(write_messages(near, queue, rule_queue));
        while rules.capacity() == 0 {
            tokio::task::yield_now().await;
        }
        outgoing.try_send(ToProxy::RotateCa).unwrap();
        drop((outgoing, rules));
        let mut order = Vec::new();
        while let Ok(message) = ipc::read::<ToProxy>(&mut far, ipc::MAX_TO_PROXY).await {
            order.push(match message {
                ToProxy::ListPart { generation, .. } => format!("part {generation}"),
                other => format!("{other:?}"),
            });
        }
        assert_eq!(order, ["part 0", "RotateCa", "part 1", "part 2"]);
        writing.await.unwrap();
    }

    #[test]
    fn repeated_failures_stop_inspection() {
        let mut pairs = Passthrough::default();
        let fail = |pairs: &mut Passthrough, now| pairs.failed("tv".into(), "pinned.example".into(), now);
        assert!(!fail(&mut pairs, 0));
        assert!(!fail(&mut pairs, FAILURE_WINDOW + 1));
        assert!(!pairs.contains("tv", "pinned.example"), "old failures do not count");
        assert!(fail(&mut pairs, FAILURE_WINDOW + 1 + SAME_ATTEMPT), "a new pair has to be saved");
        assert!(pairs.contains("tv", "pinned.example"));
        assert!(!pairs.contains("phone", "pinned.example"));
        assert!(!fail(&mut pairs, FAILURE_WINDOW * 2), "a known pair needs no other write");
        for n in 0..MAX_PAIRS + 5 {
            for now in [0, SAME_ATTEMPT] {
                pairs.failed("tv".into(), format!("{n}.example"), now);
            }
        }
        assert_eq!(pairs.pairs.len(), MAX_PAIRS);
    }

    /// A browser opens several connections at once, and each fails.
    #[test]
    fn failures_at_the_same_time_count_as_one() {
        let mut pairs = Passthrough::default();
        let mut fail = |now| pairs.failed("tv".into(), "pinned.example".into(), now);
        let added: Vec<bool> = [100, 100, 100 + SAME_ATTEMPT - 1].map(&mut fail).to_vec();
        assert_eq!(added, [false; 3], "whether failures within {SAME_ATTEMPT} s added a pair");
        assert!(fail(100 + SAME_ATTEMPT), "a failure of a later attempt has to add the pair");
    }

    #[test]
    fn pairs_with_a_client_certificate_are_only_listed() {
        let mut pairs = Passthrough::default();
        let refuse = |pairs: &mut Passthrough, host: &str| {
            for now in [0, SAME_ATTEMPT] {
                pairs.failed("tv".into(), host.into(), now);
            }
        };
        refuse(&mut pairs, "pinned.example");
        pairs.asked("tv".into(), "bank.example".into(), 1);
        pairs.asked("tv".into(), "bank.example".into(), 2);
        assert!(!pairs.contains("tv", "bank.example"), "the next connection has to ask again");
        // A refused pair says more than a question for a certificate.
        pairs.asked("tv".into(), "pinned.example".into(), 3);
        assert!(pairs.contains("tv", "pinned.example"));
        let listed: Vec<_> = pairs.pairs.iter().map(|p| (p.host.as_str(), p.since, p.reason)).collect();
        assert_eq!(
            listed,
            [
                ("pinned.example", SAME_ATTEMPT, PassthroughReason::CertificateRefused),
                ("bank.example", 1, PassthroughReason::ClientCertificate),
            ]
        );
        // Sites that ask cannot push out the pairs that stop inspection.
        for n in 0..MAX_PAIRS + 5 {
            pairs.asked("tv".into(), format!("{n}.example"), 4);
        }
        assert!(pairs.contains("tv", "pinned.example"), "pushed out by sites that ask for a certificate");
        assert_eq!(pairs.pairs.len(), MAX_PAIRS + 1, "one refused and the limit of those that ask");
        // A host that stops asking and is refused then is listed once.
        refuse(&mut pairs, "1000.example");
        assert!(pairs.contains("tv", "1000.example"));
        assert_eq!(pairs.pairs.iter().filter(|p| p.host == "1000.example").count(), 1);
    }

    /// A module with the default configuration that keeps its files in `directory`.
    fn module_in(directory: &Path) -> Arc<ProxyModule> {
        module_with(directory, &Config::default())
    }

    fn module_with(directory: &Path, config: &Config) -> Arc<ProxyModule> {
        std::fs::create_dir_all(directory).unwrap();
        let journal = Journal::new(directory.join("log"), config);
        let policy = ampulex_policy::PolicyEngine::new(config);
        let rules = policy.domain_rules(Arc::default());
        let filter = ampulex_dns::Filter { policy, rules, enabled: true };
        let resources = ampulex_dns::Resources::new(Vec::new(), ampulex_dns::Resources::public_roots());
        let resolver = Resolver::new(config, &resources, filter, journal.clone()).unwrap();
        ProxyModule::new(Launcher::direct(directory.join("ca")), resolver, journal, directory)
    }

    /// DNS answers a name with a record before it asks the rules.
    #[tokio::test]
    async fn a_blocked_name_with_a_record_leads_where_the_record_says() {
        let directory = std::env::temp_dir().join(format!("ampulexd-record-{}", std::process::id()));
        let mut config = Config::default();
        config.filter.rules = vec!["||ads.com^".into()];
        config.dns.record = vec![ampulex_protocol::config::RecordConfig {
            name: "own.ads.com".into(),
            value: "93.184.215.14".into(),
            ttl: 60,
        }];
        let module = module_with(&directory, &config);
        let client = IpAddr::from([192, 168, 1, 9]);
        let own = module.decide(client, "own.ads.com", true, false, true).await;
        assert_eq!((own.action, own.addresses), (Action::Pass, vec!["93.184.215.14".parse().unwrap()]));
        let other = module.decide(client, "other.ads.com", true, false, true).await;
        assert_eq!((other.action, other.addresses), (Action::Block, vec![]));
        let _ = std::fs::remove_dir_all(directory);
    }

    /// The proxy resolves names itself, so it must not be a way around the
    /// services that DNS blocks, whatever the level.
    #[tokio::test]
    async fn blocked_services_are_blocked_at_every_level() {
        let directory = std::env::temp_dir().join(format!("ampulexd-services-{}", std::process::id()));
        let mut config = Config::default();
        config.proxy.enabled = true;
        let services = vec!["youtube".into()];
        config.policy = vec![PolicyConfig { name: "kids".into(), services, ..Default::default() }];
        let devices = [
            ("192.168.1.10", Level::Dns),
            ("192.168.1.11", Level::Connection),
            ("192.168.1.12", Level::Inspect),
            ("fd00::10", Level::Dns),
            ("fd00::12", Level::Inspect),
        ];
        config.device = devices
            .iter()
            .enumerate()
            .map(|(n, (address, level))| DeviceConfig {
                id: format!("d{n}"),
                matches: vec![(*address).into()],
                policy: "kids".into(),
                level: Some(*level),
                ..Default::default()
            })
            .collect();
        let module = module_with(&directory, &config);
        for (address, level) in devices {
            let client = address.parse().unwrap();
            let decision = module.decide(client, "www.youtube.com", true, true, true).await;
            assert_eq!(decision.action, Action::Block, "{address} with {level:?}");
        }
        let entries =
            module.journal.queries(&ampulex_api::QueryFilter { limit: 10, ..Default::default() }).entries;
        assert_eq!(entries.len(), devices.len());
        for entry in entries {
            let lists = entry.reason.map(|reason| reason.lists).unwrap_or_default();
            assert_eq!(lists, ["policy:kids", "service:YouTube"], "{}", entry.client);
        }
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn a_paused_device_is_neither_blocked_nor_inspected() {
        let directory = std::env::temp_dir().join(format!("ampulexd-pause-{}", std::process::id()));
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.filter.rules = vec!["||ads.com^".into()];
        config.device = vec![DeviceConfig {
            id: "laptop".into(),
            matches: vec!["192.168.1.9".into()],
            level: Some(Level::Inspect),
            ..DeviceConfig::default()
        }];
        let module = module_with(&directory, &config);
        let laptop = IpAddr::from([192, 168, 1, 9]);
        let action = async |host: &str| module.decide(laptop, host, false, true, true).await.action;
        assert_eq!((action("ads.com").await, action("a.com").await), (Action::Block, Action::Inspect));
        assert!(module.resolver.pause_device("laptop", 60));
        assert_eq!((action("ads.com").await, action("a.com").await), (Action::Pass, Action::Pass));
        let logged = module.journal.queries(&ampulex_api::QueryFilter { limit: 1, ..Default::default() });
        let reason = logged.entries[0].reason.as_ref().expect("a reason in the log");
        assert_eq!(reason.lists, [ampulex_policy::DEVICE_PAUSE]);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn the_proxy_follows_the_policy_that_a_schedule_puts_in_place() {
        let directory = std::env::temp_dir().join(format!("ampulexd-schedule-{}", std::process::id()));
        let mut config = Config::default();
        config.proxy.enabled = true;
        let window = ampulex_protocol::config::ScheduleConfig {
            days: vec![ampulex_protocol::config::Weekday::Mon],
            from: "21:00".into(),
            to: "07:00".into(),
            policy: "night".into(),
        };
        config.policy = vec![
            PolicyConfig { name: "kids".into(), schedule: vec![window], ..Default::default() },
            PolicyConfig {
                name: "night".into(),
                block_all: true,
                allow: vec!["school.example".into()],
                lists: Some(Vec::new()),
                ..Default::default()
            },
        ];
        config.filter.list[0].enabled = true;
        config.device = vec![DeviceConfig {
            id: "tablet".into(),
            matches: vec!["192.168.1.9".into(), "fd00::9".into()],
            policy: "kids".into(),
            level: Some(Level::Inspect),
            ..Default::default()
        }];
        let module = module_with(&directory, &config);
        let decide = async |client: &str, host: &str| {
            let decision = module.decide(client.parse().unwrap(), host, false, true, true).await;
            (decision.action, decision.lists, decision.scheduled_policy)
        };
        let kids = || Some("kids".to_owned());
        for client in ["192.168.1.9", "fd00::9"] {
            assert_eq!(decide(client, "news.example").await, (Action::Inspect, None, kids()), "{client}");
        }
        let phase = ampulex_policy::Phase { window: Some(0), until: u64::MAX };
        module.resolver.filter().policy.set_phase("kids", phase);
        for client in ["192.168.1.9", "fd00::9"] {
            assert_eq!(decide(client, "news.example").await, (Action::Block, None, kids()), "{client}");
            let allowed = (Action::Inspect, Some(Vec::new()), kids());
            assert_eq!(decide(client, "www.school.example").await, allowed, "{client}");
        }
        // Without a name inside TLS, the proxy asks about the address.
        for (host, action) in [("192.168.1.3", Action::Inspect), ("192.0.2.1", Action::Block)] {
            assert_eq!(decide("192.168.1.9", host).await.0, action, "{host}");
        }
        assert_eq!(decide("192.168.1.10", "news.example").await.2, None, "a device without a schedule");
        assert!(module.resolver.pause_device("tablet", 60));
        assert_eq!(decide("192.168.1.9", "news.example").await.0, Action::Pass, "during a pause");

        // Without a process there is nobody to tell.
        module.end_connections(vec!["kids".into()]).await;
        let (outgoing, mut received) = mpsc::channel(1);
        lock(&module.state).outgoing = Some(outgoing);
        module.end_connections(vec!["kids".into()]).await;
        let message = received.try_recv().unwrap();
        assert!(
            matches!(&message, ToProxy::EndConnections { policies } if policies == &["kids"]),
            "received: {message:?} | expected: EndConnections"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn safe_search_counts_for_the_proxy_at_every_level() {
        let directory = std::env::temp_dir().join(format!("ampulexd-safe-search-{}", std::process::id()));
        let safe: Vec<IpAddr> = vec!["93.184.215.14".parse().unwrap(), "2001:db8::14".parse().unwrap()];
        let mut config = Config::default();
        config.proxy.enabled = true;
        // So that the test needs no upstream.
        config.dns.record = safe
            .iter()
            .map(|address| ampulex_protocol::config::RecordConfig {
                name: "forcesafesearch.google.com".into(),
                value: address.to_string(),
                ttl: 60,
            })
            .collect();
        config.policy = vec![ampulex_protocol::config::PolicyConfig {
            name: "default".into(),
            safe_search: true,
            ..Default::default()
        }];
        let client = IpAddr::from([192, 168, 1, 9]);
        for (level, action) in
            [(Level::Dns, Action::Pass), (Level::Connection, Action::Pass), (Level::Inspect, Action::Inspect)]
        {
            config.proxy.default_level = level;
            let module = module_with(&directory, &config);
            let decision = module.decide(client, "www.google.com", true, true, true).await;
            assert_eq!((decision.action, &decision.addresses), (action, &safe), "{level:?}");
            let filter = ampulex_api::QueryFilter { limit: 1, ..Default::default() };
            let reason = module.journal.queries(&filter).entries.remove(0).reason.unwrap();
            let expected = ("policy.safe_search", "forcesafesearch.google.com");
            assert_eq!((reason.lists[0].as_str(), reason.rule.as_str()), expected, "in the log, {level:?}");
        }
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn new_networks_leave_the_listen_addresses_alone() {
        let directory = std::env::temp_dir().join(format!("ampulexd-networks-{}", std::process::id()));
        let module = module_in(&directory);
        let address = |address: &str| InterfaceAddress {
            interface: "br-lan".into(),
            address: address.parse().unwrap(),
            prefix: 64,
            index: 3,
            up: true,
        };
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.proxy.bind = vec!["if:br-lan".into()];
        module.configure(&config, &[address("fd00::1")]);
        module.configure_networks(&config, &[address("fd00::1"), address("2001:db8:2::1")]);
        let settings = module.wanted.borrow().clone().unwrap().settings;
        assert_eq!(settings.on_link, ["2001:db8:2::/64", "fd00::/64"].map(|net| net.parse().unwrap()));
        assert_eq!(settings.own_addresses.len(), 2, "{:?}", settings.own_addresses);
        let listening: Vec<_> = settings.explicit.iter().map(ToString::to_string).collect();
        assert_eq!(listening, ["[fd00::1]:8080"], "expected: only what was bound before");
        let resident = "fd00::9".parse().unwrap();
        assert!(!module.local.read().unwrap().is_reachable(resident, "2001:db8:2::9".parse().unwrap()));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn the_other_proxy_stays_known_when_the_configuration_changes() {
        let directory = std::env::temp_dir().join(format!("ampulexd-other-{}", std::process::id()));
        let module = module_in(&directory);
        let other = OtherProxy { address: "10.0.0.2:8080".parse().unwrap(), is_preferred: true, share: 5 };
        let known = || module.wanted.borrow().as_ref().and_then(|wanted| wanted.settings.other.clone());
        let mut config = Config::default();
        module.set_other(Some(other.clone()), &[]);
        module.configure(&config, &[]);
        assert_eq!(known(), None, "the proxy here is off");
        config.proxy.enabled = true;
        module.configure(&config, &[]);
        assert_eq!(known(), Some(other.clone()));
        module.configure_networks(&config, &[]);
        assert_eq!(known(), Some(other));
        module.set_other(None, &[]);
        assert_eq!(known(), None);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn a_machine_is_known_by_its_mac_address() {
        let table = [("10.0.0.2".parse().unwrap(), [2, 0, 0, 0, 0, 9])].into();
        for (addresses, known, expected) in [
            (&["10.0.0.2"][..], None, Some("02:00:00:00:00:09")),
            (&["::ffff:10.0.0.2"], None, Some("02:00:00:00:00:09")),
            (&["192.168.9.1", "10.0.0.2"], None, Some("02:00:00:00:00:09")),
            (&["10.0.0.2"], Some("02:00:00:00:00:01"), Some("02:00:00:00:00:09")),
            (&["10.0.0.3"], Some("02:00:00:00:00:01"), Some("02:00:00:00:00:01")),
            (&["10.0.0.3", "fd00::3"], None, Some("10.0.0.3")),
            (&[], None, None),
        ] {
            let parsed: Vec<_> = addresses.iter().map(|address| address.parse().unwrap()).collect();
            let found = machine(&parsed, &table, known.map(Into::into));
            assert_eq!(found.as_deref(), expected, "{addresses:?}, before: {known:?}");
        }
    }

    /// It would get certificates that it does not trust, and filter twice.
    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn connections_of_the_other_proxy_are_not_redirected() {
        let directory = std::env::temp_dir().join(format!("ampulexd-direct-{}", std::process::id()));
        let mut module = Arc::into_inner(module_in(&directory)).unwrap();
        module.launcher = Launcher::Supervised {
            abilities: Abilities { firewall: true, ..Abilities::default() },
            requests: mpsc::channel(4).0,
            exit: Arc::default(),
            redirect: Arc::default(),
            shared: Arc::default(),
        };
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.transparent.enabled = true;
        config.transparent.interfaces = vec!["br-lan".into()];
        // No machine of a real network has this address.
        let other = OtherProxy { address: "192.0.2.2:8080".parse().unwrap(), is_preferred: true, share: 0 };
        let exempt = || module.wanted.borrow().clone().unwrap().redirect.unwrap().other_proxy;
        module.configure(&config, &[]);
        assert_eq!(exempt(), None, "without another one");
        let addresses = [other.address.ip()];
        module.set_other(Some(other), &addresses);
        assert_eq!(exempt().as_deref(), Some("192.0.2.2"), "as soon as it is known");
        module.configure(&config, &[]);
        assert_eq!(exempt().as_deref(), Some("192.0.2.2"), "after new settings");
        module.configure_networks(&config, &[]);
        assert_eq!(exempt().as_deref(), Some("192.0.2.2"), "after new addresses");
        module.set_other(None, &[]);
        assert_eq!(exempt(), None, "after it went away");
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn a_proxy_that_listens_nowhere_is_a_warning() {
        let directory = std::env::temp_dir().join(format!("ampulexd-nowhere-{}", std::process::id()));
        let module = module_in(&directory);
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.proxy.bind = vec!["if:br-lna".into()];
        config.enroll.enabled = true;
        config.enroll.bind = vec!["localhost".into()];
        module.configure(&config, &[]);
        let nowhere = "Proxy cannot listen on if:br-lna: no matching address exists on this machine";
        assert_eq!(module.warnings(&config), [nowhere]);
        config.enroll.bind = vec!["if:br-lna".into()];
        module.configure(&config, &[]);
        assert_eq!(module.warnings(&config).len(), 2, "{:?}", module.warnings(&config));
        config.enroll.enabled = false;
        config.proxy.bind = vec!["localhost".into()];
        module.configure(&config, &[]);
        assert_eq!(module.warnings(&config), [""; 0]);
        let _ = std::fs::remove_dir_all(directory);
    }

    #[tokio::test]
    async fn a_refused_host_is_listed_as_the_lookup_spells_it() {
        let directory = std::env::temp_dir().join(format!("ampulexd-spelling-{}", std::process::id()));
        let module = module_in(&directory);
        let client = IpAddr::from([192, 168, 1, 9]);
        let device = module.device(client);
        // An earlier failure, so that the next one adds the pair.
        let before = unix_seconds() - SAME_ATTEMPT - 1;
        lock(&module.pairs.current).failed(device.clone(), "pinned.example".into(), before);
        let (outgoing, _sent) = mpsc::channel(1);
        module.handle(ToCore::HandshakeFailed { client, host: "Pinned.Example.".into() }, &outgoing);
        let listed: Vec<_> = module.status().passthrough.into_iter().map(|p| p.host).collect();
        assert_eq!(listed, ["pinned.example"], "hosts that are not inspected");
        let _ = std::fs::remove_dir_all(directory);
    }

    /// A device in both families with a policy that says what a refusal does.
    fn refusing_config(what: RefusedCertificate) -> Config {
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.policy =
            vec![PolicyConfig { name: "kids".into(), refused_certificate: what, ..Default::default() }];
        config.device = vec![DeviceConfig {
            id: "tablet".into(),
            matches: vec!["192.168.1.9".into(), "fd00::9".into()],
            policy: "kids".into(),
            level: Some(Level::Inspect),
            ..Default::default()
        }];
        config
    }

    /// Hosts that connect without inspection, and those that get no connection.
    fn listed(module: &ProxyModule) -> (Vec<String>, Vec<String>) {
        let hosts = |pairs: Vec<PassthroughPair>| pairs.into_iter().map(|p| p.host).collect();
        let status = module.status();
        (hosts(status.passthrough), hosts(status.refused))
    }

    #[tokio::test]
    async fn the_policy_decides_what_a_refused_certificate_does() {
        for (what, client) in [
            (RefusedCertificate::Pass, "192.168.1.9"),
            (RefusedCertificate::Pass, "fd00::9"),
            (RefusedCertificate::Block, "192.168.1.9"),
            (RefusedCertificate::Block, "fd00::9"),
        ] {
            let case = format!("{what:?} for {client}");
            let directory = std::env::temp_dir().join(format!(
                "ampulexd-refused-{what:?}-{}-{}",
                client.replace([':', '.'], "-"),
                std::process::id()
            ));
            let module = module_with(&directory, &refusing_config(what));
            let client: IpAddr = client.parse().unwrap();
            let (outgoing, _sent) = mpsc::channel(1);
            let decide = async || {
                let decision = module.decide(client, "pinned.example", false, true, true).await;
                (decision.action, decision.was_refused)
            };
            assert_eq!(decide().await, (Action::Inspect, false), "{case}: before");
            // The first refusal was some time ago.
            let before = unix_seconds() - SAME_ATTEMPT - 1;
            lock(&module.pairs.current).is_refusal("tablet", "pinned.example", before);
            module.handle(ToCore::HandshakeFailed { client, host: "Pinned.example".into() }, &outgoing);

            let entry =
                module.journal.queries(&ampulex_api::QueryFilter { limit: 1, ..Default::default() }).entries;
            let reason = entry[0].reason.as_ref().map(|reason| reason.lists.join(","));
            assert_eq!(
                (entry[0].outcome, reason.as_deref()),
                (Outcome::Failed, Some("proxy.refused_certificate")),
                "{case}"
            );
            let host = vec!["pinned.example".to_owned()];
            if what == RefusedCertificate::Pass {
                assert_eq!(decide().await, (Action::Pass, false), "{case}");
                assert_eq!(listed(&module), (host, vec![]), "{case}");
            } else {
                assert_eq!(decide().await, (Action::Inspect, true), "{case}");
                assert_eq!(listed(&module), (vec![], host), "{case}");
                // The certificate was installed.
                module
                    .handle(ToCore::CertificateAccepted { client, host: "pinned.example".into() }, &outgoing);
                assert_eq!(decide().await, (Action::Inspect, false), "{case}: accepted");
                assert_eq!(listed(&module), (vec![], vec![]), "{case}: accepted");
            }
            let _ = std::fs::remove_dir_all(directory);
        }
    }

    #[tokio::test]
    async fn pairs_from_before_follow_the_policy() {
        let directory = std::env::temp_dir().join(format!("ampulexd-saved-pairs-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let mut config = refusing_config(RefusedCertificate::Block);
        config.proxy.exclude = vec!["excluded.example".into()];
        let pair = |device: &str, host: &str| json!({ "device": device, "host": host, "since": 1, "reason": "certificate-refused" });
        // The phone is no device of the configuration, so its address stands for it.
        let saved = json!([
            pair("tablet", "pinned.example"),
            pair("tablet", "excluded.example"),
            pair("192.168.1.8", "pinned.example"),
            pair("removed", "pinned.example"),
        ]);
        std::fs::write(directory.join("passthrough.json"), saved.to_string()).unwrap();
        let module = module_with(&directory, &config);
        let tablet = IpAddr::from([192, 168, 1, 9]);
        let decision = module.decide(tablet, "pinned.example", false, true, true).await;
        assert_eq!((decision.action, decision.was_refused), (Action::Inspect, true));
        let decision = module.decide(tablet, "excluded.example", false, true, true).await;
        assert_eq!((decision.action, decision.was_refused), (Action::Pass, false));
        let status = module.status();
        let refused: Vec<_> = status.refused.iter().map(|p| (&*p.device, &*p.host)).collect();
        assert_eq!(refused, [("tablet", "pinned.example")]);
        assert_eq!(status.passthrough.len(), 3, "{:?}", status.passthrough);
        module.clear_passthrough();
        assert_eq!(listed(&module), (vec![], vec![]));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn an_inspected_pair_is_listed_for_its_last_reason() {
        let refuse = |pairs: &mut Passthrough| {
            for now in [0, SAME_ATTEMPT] {
                pairs.failed_inspected("tablet".into(), "a.example".into(), now);
            }
        };
        let ask = |pairs: &mut Passthrough| pairs.asked_inspected("tablet".into(), "a.example".into(), 1);
        let listed = |pairs: &Passthrough| {
            let asking = pairs.pairs.iter().filter(|p| p.reason == PassthroughReason::ClientCertificate);
            (pairs.pairs.len(), asking.count(), pairs.refused.len())
        };
        let mut pairs = Passthrough::default();
        refuse(&mut pairs);
        assert_eq!(listed(&pairs), (0, 0, 1), "refused");
        ask(&mut pairs);
        assert_eq!(listed(&pairs), (1, 1, 0), "the site asks after a refusal");
        refuse(&mut pairs);
        assert_eq!(listed(&pairs), (0, 0, 1), "refused after the site asked");
        // One that was saved while the policy let it pass.
        let mut pairs = Passthrough::default();
        for now in [0, SAME_ATTEMPT] {
            pairs.failed("tablet".into(), "a.example".into(), now);
        }
        ask(&mut pairs);
        assert_eq!(listed(&pairs), (1, 1, 0), "the site asks after an earlier refusal");
    }

    #[test]
    fn pairs_that_stay_inspected_are_limited() {
        let mut pairs = Passthrough::default();
        for n in 0..MAX_PAIRS + 5 {
            for now in [0, SAME_ATTEMPT, 2 * SAME_ATTEMPT] {
                pairs.failed_inspected("tablet".into(), format!("{n}.example"), now);
            }
        }
        assert_eq!((pairs.refused.len(), pairs.pairs.len()), (MAX_PAIRS, 0));
        assert_eq!(pairs.refused[0].host, "5.example", "the oldest leave first");
    }

    #[tokio::test]
    async fn a_question_for_a_client_certificate_is_logged_and_listed_but_not_saved() {
        let directory = std::env::temp_dir().join(format!("ampulexd-asked-{}", std::process::id()));
        let module = module_in(&directory);
        let client = IpAddr::from([192, 168, 1, 9]);
        let (outgoing, _sent) = mpsc::channel(1);
        module.handle(ToCore::CertificateAsked { client, host: "Bank.example.".into() }, &outgoing);

        let listed = module.status().passthrough.remove(0);
        assert_eq!(
            (listed.device.as_str(), listed.host.as_str(), listed.reason),
            ("192.168.1.9", "bank.example", PassthroughReason::ClientCertificate)
        );
        let entry = module
            .journal
            .queries(&ampulex_api::QueryFilter { limit: 1, ..Default::default() })
            .entries
            .remove(0);
        let reason = entry.reason.map(|reason| (reason.lists.join(","), reason.rule));
        let wanted = ("proxy.client_certificate".into(), "the site asks for a client certificate".into());
        assert_eq!(
            (entry.domain.as_str(), entry.outcome, reason),
            ("bank.example", Outcome::Passed, Some(wanted))
        );

        // A refusal saves the file, which must not take this pair along.
        for now in [0, SAME_ATTEMPT] {
            lock(&module.pairs.current).failed("tv".into(), "pinned.example".into(), now);
        }
        module.pairs.save();
        let saved = || lock(&PassthroughFile::open(directory.join("passthrough.json")).current).pairs.clone();
        for _ in 0..500 {
            if !saved().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let saved: Vec<_> = saved().into_iter().map(|p| p.host).collect();
        assert_eq!(saved, ["pinned.example"], "hosts in the file");
        let _ = std::fs::remove_dir_all(directory);
    }

    /// One thread runs DNS and this, so waiting for the disk would stop both.
    #[tokio::test]
    async fn pairs_survive_a_restart_without_waiting_for_the_disk() {
        let path = std::env::temp_dir().join(format!("ampulexd-pairs-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = PassthroughFile::open(path.clone());
        let fail = |host: &str| {
            for now in [0, SAME_ATTEMPT] {
                lock(&file.current).failed("tv".into(), host.into(), now);
            }
            file.save();
        };
        {
            // Like a disk that is busy with an earlier write.
            let _slow_disk = lock(&file.writing);
            (0..50).for_each(|n| fail(&format!("{n}.example")));
            assert!(!path.exists());
        }
        let saved = || lock(&PassthroughFile::open(path.clone()).current).pairs.len();
        for _ in 0..500 {
            if saved() == 50 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(saved(), 50, "pairs in the file");
        std::fs::remove_file(path).unwrap();
    }

    /// Answers each question for an IPv4 address with an alias to
    /// `track.ads.com`, which has the address 93.184.215.14.
    async fn aliasing_upstream() -> String {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let url = format!("udp://{}", socket.local_addr().unwrap());
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            while let Ok((length, client)) = socket.recv_from(&mut buffer).await {
                let name_end = 12 + buffer[12..length].iter().position(|byte| *byte == 0).unwrap();
                let mut reply = buffer[..name_end + 5].to_vec();
                let is_v4 = reply[name_end + 1..name_end + 3] == [0, 1];
                reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 2 * u8::from(is_v4), 0, 0, 0, 0]);
                if is_v4 {
                    reply.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 1, 0, 0, 15]);
                    reply.extend(*b"\x05track\x03ads\x03com\0");
                    reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 93, 184, 215, 14]);
                }
                let _ = socket.send_to(&reply, client).await;
            }
        });
        url
    }

    #[tokio::test]
    async fn the_proxy_is_no_way_around_blocking_behind_an_alias() {
        let directory = std::env::temp_dir().join(format!("ampulexd-alias-{}", std::process::id()));
        let mut config = Config::default();
        config.filter.rules = vec!["||ads.com^".into()];
        config.dns.pool.truncate(1);
        config.dns.pool[0].fallback = None;
        config.dns.pool[0].upstreams =
            vec![ampulex_protocol::config::UpstreamConfig::Url(aliasing_upstream().await)];
        let journal = Journal::new(directory.join("log"), &config);
        let policy = ampulex_policy::PolicyEngine::new(&config);
        let rules = policy.domain_rules(Arc::default());
        let filter = ampulex_dns::Filter { policy, rules, enabled: true };
        let resources = ampulex_dns::Resources::new(Vec::new(), ampulex_dns::Resources::public_roots());
        let resolver = Resolver::new(&config, &resources, filter, journal.clone()).unwrap();
        let launcher = Launcher::direct(directory.join("ca"));
        let module = ProxyModule::new(launcher, resolver, journal, &directory);
        let client = IpAddr::from([192, 168, 1, 9]);
        let decision = module.decide(client, "metrics.shop.com", true, true, true).await;
        assert_eq!((decision.action, decision.addresses), (Action::Block, vec![]));
        let entry = module
            .journal
            .queries(&ampulex_api::QueryFilter { limit: 1, ..Default::default() })
            .entries
            .remove(0);
        let reason = entry.reason.map(|reason| reason.rule);
        let got = (entry.domain.as_str(), entry.outcome, reason.as_deref());
        assert_eq!(got, ("metrics.shop.com", Outcome::Blocked, Some("||ads.com^")), "in the log");
        let _ = std::fs::remove_dir_all(directory);
    }
}
