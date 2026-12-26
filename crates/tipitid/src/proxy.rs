//! The core's side of the proxy: runs the process, answers its questions and
//! records what it reports. DNS does not depend on anything here.

use crate::{
    journal::{Journal, ProxyEntry, ProxyKind, unix_seconds},
    lists::Lists,
    services::{on_link, resolve},
    supervisor::{Abilities, Request},
};
use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tipiti_dns::Resolver;
use tipiti_platform::firewall::{DeviceRule, EXPIRY_SECONDS, Plan};
use tipiti_policy::Action as PolicyAction;
use tipiti_protocol::{
    api::{Outcome, PassthroughPair, ProxyStatus, Reason},
    config::{Config, Level},
    net::{Cidr, InterfaceAddress, canonical, is_private},
};
use tipiti_proxy::ipc::{
    self, Action, Bootstrap, Decision, Report, RuleSet, Selection, Settings, ToCore, ToProxy,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    net::{TcpListener, tcp::OwnedReadHalf},
    sync::{Notify, mpsc, watch},
    time::{sleep, timeout},
};

pub const IS_BUILT: bool = true;

const START_TIMEOUT: Duration = Duration::from_secs(10);
/// Every sign of life of the proxy renews the redirection, so the rules expire
/// when a proxy is silent for this long ...
const STALE: Duration = Duration::from_secs(EXPIRY_SECONDS as u64);
/// ... and after this long it is replaced.
const HUNG: Duration = Duration::from_secs(10);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);

/// Failed handshakes before a host is no longer inspected for a device. One
/// may be an accident, such as a page that was closed early.
const FAILURES: u32 = 2;
const FAILURE_WINDOW: u64 = 600;
const MAX_PAIRS: usize = 1024;

/// A list goes to the proxy in parts of about this many bytes.
const PART: usize = 64 << 10;
/// Parts that may wait for the proxy. They have a queue of their own, because
/// the one for answers has room for many more messages.
const PARTS_IN_FLIGHT: usize = 3;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The proxy's instructions, as the one line it reads from standard input.
pub fn bootstrap_line(bootstrap: &Bootstrap) -> String {
    serde_json::to_string(bootstrap).unwrap_or_default() + "\n"
}

/// The `proxy` command: runs the proxy process itself.
pub fn run_process() -> Result<(), String> {
    tipiti_platform::privileges::name_process(c"tipitid-proxy");
    tipiti_platform::activity::raise_descriptor_limit();
    tipiti_platform::memory::share_heaps();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| format!("cannot read the instructions: {e}"))?;
    let bootstrap: Bootstrap =
        serde_json::from_str(&line).map_err(|_| "the proxy is started by tipitid, not by hand".to_owned())?;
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
    let run = async { tokio::spawn(tipiti_proxy::run(bootstrap)).await };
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
        let (exit, redirect) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
        let (last_exit, last_redirect) = (exit.clone(), redirect.clone());
        tokio::spawn(async move {
            while let Ok(event) = ipc::read(&mut reader, crate::supervisor::MAX_MESSAGE).await {
                match event {
                    Event::ProxyExited(status) => *lock(&last_exit) = Some(status),
                    Event::Redirect(error) => *lock(&last_redirect) = Some(error.map_or(Ok(()), Err)),
                    Event::Ready(_) => {}
                }
            }
        });
        Ok(Self::Supervised { abilities, requests, exit, redirect })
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
                let mut command =
                    tokio::process::Command::new(tipiti_platform::privileges::own_program().map_err(failed)?);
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
}

#[derive(Default)]
struct State {
    connected: bool,
    error: Option<String>,
    report: Report,
    outgoing: Option<mpsc::Sender<ToProxy>>,
    redirecting: bool,
}

pub struct ProxyModule {
    launcher: Launcher,
    resolver: Arc<Resolver>,
    journal: Arc<Journal>,
    wanted: watch::Sender<Option<Wanted>>,
    state: Mutex<State>,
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

/// Devices and hosts that are not inspected because they refuse our certificate.
#[derive(Default)]
struct Passthrough {
    pairs: Vec<PassthroughPair>,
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
        let current = Mutex::new(Passthrough { pairs, failures: HashMap::new() });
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
            let bytes = serde_json::to_vec(&lock(&this.current).pairs).unwrap_or_default();
            if let Err(error) = tipiti_platform::files::write_atomic(&this.path, &bytes) {
                eprintln!("tipitid: cannot write {}: {error}", this.path.display());
            }
        });
    }
}

impl Passthrough {
    fn contains(&self, device: &str, host: &str) -> bool {
        self.pairs.iter().any(|p| p.host == host && p.device == device)
    }

    /// Counts a failed handshake. Returns whether this added a pair.
    fn failed(&mut self, device: String, host: String, now: u64) -> bool {
        if self.contains(&device, &host) {
            return false;
        }
        if self.failures.len() >= MAX_PAIRS {
            self.failures.clear();
        }
        let (count, since) = self.failures.entry((device.clone(), host.clone())).or_insert((0, now));
        if now.saturating_sub(*since) > FAILURE_WINDOW {
            (*count, *since) = (0, now);
        }
        *count += 1;
        if *count < FAILURES {
            return false;
        }
        self.failures.remove(&(device.clone(), host.clone()));
        if self.pairs.len() >= MAX_PAIRS {
            self.pairs.remove(0);
        }
        self.pairs.push(PassthroughPair { device, host, since: now });
        true
    }
}

impl Local {
    /// Whether the proxy may connect to `ip` for `client`. Never to this
    /// machine, which may have services that listen only locally, and to
    /// private addresses only in the client's own network. Anything else would
    /// bypass a router that separates networks.
    fn is_reachable(&self, client: IpAddr, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        let is_neighbor = || self.networks.iter().any(|net| net.contains(client) && net.contains(ip));
        !is_special(ip, &self.addresses) && (!is_private(ip) || client.is_loopback() || is_neighbor())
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

/// The devices to redirect, in the order in which devices are identified.
fn redirect_plan(config: &Config) -> Option<Plan> {
    if !config.transparent.enabled {
        return None;
    }
    let is_mac = |text: &str| tipiti_protocol::net::parse_mac(text).is_some();
    let prefix = |text: &str| text.split_once('/').and_then(|(_, p)| p.parse::<u8>().ok());
    let mut rules = Vec::new();
    for device in &config.device {
        let redirect = device.level.unwrap_or(config.proxy.default_level) != Level::Dns;
        for matches in &device.matches {
            let order = match prefix(matches) {
                _ if is_mac(matches) => 1,
                None => 0,
                Some(prefix) => 200 - u16::from(prefix),
            };
            rules.push((order, DeviceRule { matches: matches.clone(), redirect }));
        }
    }
    rules.sort_by_key(|(order, _)| *order);
    // `nft` refuses to delete the same element twice, which every renewal would do.
    let mut interfaces = config.transparent.interfaces.clone();
    interfaces.sort_unstable();
    interfaces.dedup();
    Some(Plan {
        interfaces,
        port: config.transparent.port,
        rules: rules.into_iter().map(|(_, rule)| rule).collect(),
        others: config.proxy.default_level != Level::Dns,
    })
}

fn wanted(config: &Config, addresses: &[InterfaceAddress], can_redirect: bool) -> Option<Wanted> {
    let proxy = &config.proxy;
    if !proxy.enabled {
        return None;
    }
    let enroll =
        |port| if config.enroll.enabled { resolve(&config.enroll.bind, port, addresses) } else { Vec::new() };
    let redirect = redirect_plan(config).filter(|_| can_redirect);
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
        allow: config.dns.allow.clone(),
        on_link: on_link(addresses).iter().map(ToString::to_string).collect(),
        max_connections: proxy.max_connections,
        over_limit: proxy.over_limit,
        body_buffer: proxy.body_buffer.bytes(),
        cosmetics: proxy.cosmetics,
        scriptlets: proxy.scriptlets,
        full_urls: config.log.full_urls,
    };
    Some(Wanted { settings, redirect })
}

fn random_token() -> String {
    (0..4).map(|_| format!("{:016x}", tipiti_dns::transport::random())).collect()
}

impl ProxyModule {
    pub fn new(launcher: Launcher, resolver: Arc<Resolver>, journal: Arc<Journal>, data: &Path) -> Arc<Self> {
        Arc::new(Self {
            launcher,
            resolver,
            journal,
            wanted: watch::Sender::new(None),
            state: Mutex::default(),
            pairs: PassthroughFile::open(data.join("passthrough.json")),
            local: RwLock::default(),
            rules_changed: Notify::new(),
            resources: data.join("resources.json"),
        })
    }

    pub fn abilities(&self) -> Abilities {
        self.launcher.abilities()
    }

    /// Moves the proxy to a configuration; returns at once.
    pub fn configure(&self, config: &Config, addresses: &[InterfaceAddress]) {
        *self.local.write().unwrap_or_else(PoisonError::into_inner) = Local {
            addresses: addresses.iter().map(|a| canonical(a.address)).collect(),
            networks: on_link(addresses),
        };
        let new = wanted(config, addresses, self.launcher.abilities().firewall);
        self.wanted.send_if_modified(|current| {
            let is_changed = *current != new;
            *current = new;
            is_changed
        });
        self.rules_changed.notify_one();
    }

    pub fn status(&self) -> ProxyStatus {
        let state = lock(&self.state);
        let report = &state.report;
        let mut error = state.error.clone();
        if error.is_none() && !report.failures.is_empty() {
            error = Some(report.failures.join("; "));
        }
        if state.redirecting && error.is_none() {
            error = self.launcher.redirect_result().and_then(Result::err);
        }
        ProxyStatus {
            running: state.connected,
            error,
            pid: report.pid,
            resident: if state.connected { tipiti_platform::memory::resident(Some(report.pid)) } else { 0 },
            connections: report.connections,
            inspected: report.inspected,
            passed: report.passed,
            blocked: report.blocked,
            rules: report.rules,
            scriptlets: report.scriptlets,
            ca: report.ca.clone(),
            passthrough: lock(&self.pairs.current).pairs.clone(),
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
        outgoing.send(ToProxy::RotateCa).await.map_err(|_| "the proxy is not running")?;
        // The new certificate arrives with the next report.
        for _ in 0..50 {
            if self.ca_pem() != old {
                lock(&self.pairs.current).failures.clear();
                return Ok(());
            }
            sleep(Duration::from_millis(100)).await;
        }
        Err("the proxy did not confirm the new certificate in time".into())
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
                    eprintln!("tipitid: {error}");
                }
                *state = State { error, ..State::default() };
            }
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
        let token = random_token();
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
        let mut last_report = Instant::now();
        loop {
            let limit = if lock(&self.state).redirecting { STALE } else { HUNG };
            tokio::select! {
                message = incoming.recv() => match message {
                    Some(ToCore::Status(report)) => {
                        last_report = Instant::now();
                        {
                            let mut state = lock(&self.state);
                            (state.report, state.connected, state.error) = (*report, true, None);
                        }
                        self.renew_redirect(current.redirect.as_ref());
                    }
                    Some(ToCore::Alive) => {
                        last_report = Instant::now();
                        self.renew_redirect(current.redirect.as_ref());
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
                () = tokio::time::sleep_until((last_report + limit).into()) => {
                    if last_report.elapsed() >= HUNG {
                        return Err("the proxy process stopped responding".into());
                    }
                    self.renew_redirect(None);
                }
            }
        }
    }

    /// Renews the redirection, or remembers that it expired.
    fn renew_redirect(&self, plan: Option<&Plan>) {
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
                let is_new = lock(&self.pairs.current).failed(device, host, unix_seconds());
                if is_new {
                    self.pairs.save();
                }
            }
            ToCore::Blocked { client, host, rule, url } => {
                let reason = Some(Reason { lists: vec!["url".into()], rule });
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
        let host = tipiti_policy::normalize_host(host);
        let filter = self.resolver.filter();
        let who = self.resolver.identify(client);
        let verdict = self.resolver.decide(&filter, who, host.as_bytes());
        let failed_before = lock(&self.pairs.current).contains(&self.device(client), &host);
        let is_off = !filter.enabled || self.resolver.paused_seconds() > 0;
        let action = if resolve && verdict.is_blocked() {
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
        if resolve && action != Action::Block {
            addresses = self.resolver.addresses(&host).await;
            let local = self.local.read().unwrap_or_else(PoisonError::into_inner);
            addresses.retain(|ip| local.is_reachable(canonical(client), *ip));
        }
        let lists = if action == Action::Inspect { filter.policy.url_lists(who).clone() } else { None };
        let (outcome, reason) = match action {
            Action::Block => (Outcome::Blocked, filter.policy.reason(&filter.rules, verdict, &host)),
            Action::Pass => (Outcome::Passed, None),
            Action::Inspect => (Outcome::Inspected, None),
        };
        let duration = started.elapsed().as_micros() as u32;
        let kind = if secure { ProxyKind::Tls } else { ProxyKind::Http };
        self.log(client, host, kind, outcome, duration, reason, None);
        Decision { action, addresses, lists }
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
        let who = self.resolver.identify(client);
        // The name, as in the DNS entries, or the device would count as two.
        let device = self.resolver.filter().policy.device_name(who).map(str::to_owned);
        self.journal.proxy(ProxyEntry { client, device, host, kind, outcome, duration_us, reason, url });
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
    let nothing = tipiti_filter::url_hash_of_nothing();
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
            if !tipiti_filter::is_domain_rule(&line) {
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
                    "tipitid: the proxy works without the URL rules of {}: cannot read it: {error}",
                    path.display()
                );
                if outgoing.send(ToProxy::DropList { generation }).await.is_err() {
                    return;
                }
            }
        }
        tipiti_platform::memory::trim();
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
        if matches!(hello, Ok(Ok(ToCore::Hello { token: given })) if tipiti_api::auth::same(&given, token)) {
            return (reader, writer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tipiti_protocol::config::DeviceConfig;

    fn device(matches: &[&str], level: Option<Level>) -> DeviceConfig {
        let matches = matches.iter().map(ToString::to_string).collect();
        DeviceConfig { id: "a".into(), matches, level, ..DeviceConfig::default() }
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
        };
        let plan = Plan { interfaces: vec!["br-lan".into()], port: 8443, rules: Vec::new(), others: true };
        launcher.redirect(Some(&plan));
        assert!(matches!(received.recv().await, Some(Request::Redirect(sent)) if sent == plan));
        assert_eq!(launcher.redirect_result(), None, "asked, but not answered");
        *lock(&redirect) = Some(Ok(()));
        assert_eq!(launcher.redirect_result(), Some(Ok(())));
        launcher.forget_redirect();
        assert_eq!(launcher.redirect_result(), None, "after the rules expired");
    }

    /// The next request to the supervisor, and when it came.
    #[cfg(target_os = "linux")]
    async fn next_request(received: &mut mpsc::Receiver<Request>) -> (Request, Instant) {
        let request = timeout(Duration::from_secs(20), received.recv()).await;
        (request.expect("a request within 20 s").unwrap(), Instant::now())
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn each_sign_of_life_renews_the_redirection_until_the_proxy_hangs() {
        let directory = std::env::temp_dir().join(format!("tipitid-signs-{}", std::process::id()));
        let mut config = Config::default();
        config.proxy.enabled = true;
        config.transparent.enabled = true;
        config.transparent.interfaces = vec!["br-lan".into()];
        let journal = Journal::new(directory.join("log"), &config);
        let policy = tipiti_policy::PolicyEngine::new(&config);
        let rules = policy.domain_rules(Arc::default());
        let filter = tipiti_dns::Filter { policy, rules, enabled: true };
        let resources = tipiti_dns::Resources::new(Vec::new(), tipiti_dns::Resources::public_roots());
        let resolver = Resolver::new(&config, &resources, filter, journal.clone()).unwrap();
        let (requests, mut received) = mpsc::channel(16);
        let answer = Arc::new(Mutex::new(None));
        let launcher = Launcher::Supervised {
            abilities: Abilities { isolated_ca: true, firewall: true },
            requests,
            exit: Arc::default(),
            redirect: answer.clone(),
        };
        let module = ProxyModule::new(launcher, resolver, journal, &directory);
        module.configure(&config, &[]);
        let lists = Arc::new(Lists::open(directory.join("lists"), true).unwrap());
        let settings = Arc::new(config);
        let running = tokio::spawn(module.clone().run(lists, move || settings.clone()));
        let _stop = AbortOnDrop(running);

        let (Request::StartProxy { port, token, .. }, _) = next_request(&mut received).await else {
            panic!("expected: StartProxy first");
        };
        let mut proxy = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        ipc::write(&mut proxy, &ToCore::Hello { token }).await.unwrap();
        let report = Report { pid: std::process::id(), rules: 3, ..Report::default() };
        ipc::write(&mut proxy, &ToCore::Status(Box::new(report))).await.unwrap();
        assert!(matches!(next_request(&mut received).await.0, Request::Redirect(_)));
        *lock(&answer) = Some(Ok(()));
        ipc::write(&mut proxy, &ToCore::Alive).await.unwrap();
        let (renewal, renewed) = next_request(&mut received).await;
        assert!(matches!(renewal, Request::Redirect(_)), "expected: Redirect | received: {renewal:?}");
        let status = module.status();
        assert_eq!((status.running, status.rules, status.transparent), (true, 3, true), "the report stays");

        // From here on the proxy hangs: nothing renews the rules any more.
        sleep(STALE + Duration::from_millis(500)).await;
        assert!(!module.status().transparent, "the panel says that the redirection still works");
        let (request, ended) = next_request(&mut received).await;
        assert!(matches!(request, Request::StopRedirect), "expected: StopRedirect | received: {request:?}");
        let silence = (ended - renewed).as_secs_f32();
        assert!((9.5..12.0).contains(&silence), "replaced after {silence} s | expected: 10");
        assert!(matches!(next_request(&mut received).await.0, Request::StopProxy));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn redirection_follows_device_identification() {
        let mut config = Config::default();
        assert_eq!(redirect_plan(&config), None);
        config.transparent.enabled = true;
        config.transparent.interfaces = vec!["br-lan".into()];
        config.proxy.default_level = Level::Dns;
        config.device = vec![
            device(&["192.168.0.0/16", "192.168.1.0/24"], Some(Level::Connection)),
            device(&["aa:bb:cc:dd:ee:ff"], None),
            device(&["192.168.1.7"], Some(Level::Inspect)),
        ];
        let plan = redirect_plan(&config).unwrap();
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
        assert!(wanted(&config, &[], false).unwrap().settings.transparent.is_empty());
        assert_eq!(wanted(&config, &[], true).unwrap().settings.transparent.len(), 2);
        config.proxy.enabled = false;
        assert_eq!(wanted(&config, &[], true), None);
    }

    #[test]
    fn an_interface_that_is_listed_twice_counts_once() {
        let mut config = Config::default();
        config.transparent.enabled = true;
        config.transparent.interfaces = ["br-lan", "br-guest", "br-lan"].map(String::from).into();
        assert_eq!(redirect_plan(&config).unwrap().interfaces, ["br-guest", "br-lan"]);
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
        let nothing = tipiti_filter::url_hash_of_nothing();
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
            text.split_inclusive('\n').filter(|line| !tipiti_filter::is_domain_rule(line)).collect();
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
        let directory = std::env::temp_dir().join(format!("tipitid-rules-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let (missing, good) = (directory.join("missing.txt"), directory.join("good.txt"));
        std::fs::write(&good, mixed_list(1)).unwrap();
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
        assert!(fail(&mut pairs, FAILURE_WINDOW + 2), "a new pair has to be saved");
        assert!(pairs.contains("tv", "pinned.example"));
        assert!(!pairs.contains("phone", "pinned.example"));
        assert!(!fail(&mut pairs, FAILURE_WINDOW + 3), "a known pair needs no other write");
        for n in 0..MAX_PAIRS + 5 {
            for now in [0, 1] {
                pairs.failed("tv".into(), format!("{n}.example"), now);
            }
        }
        assert_eq!(pairs.pairs.len(), MAX_PAIRS);
    }

    /// One thread runs DNS and this, so waiting for the disk would stop both.
    #[tokio::test]
    async fn pairs_survive_a_restart_without_waiting_for_the_disk() {
        let path = std::env::temp_dir().join(format!("tipitid-pairs-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = PassthroughFile::open(path.clone());
        let fail = |host: &str| {
            for now in [0, 1] {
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
}
