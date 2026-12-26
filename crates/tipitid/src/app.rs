//! The running daemon: owns every module and applies configuration changes.

use crate::{
    config_file::{ConfigError, ConfigFile, Document},
    fetch::{self, Lookup},
    journal::Journal,
    lists::Lists,
    panel_tls,
    proxy::{self, Launcher, ProxyModule},
    services::{self, Services},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, PoisonError, RwLock},
    time::{Duration, Instant},
};
use tipiti_api::{Access, ApiFailure, ApiResult, Assets, Auth, Backend, Panel, QueryFilter};
use tipiti_dns::{Filter, Resolver, Resources, server::TcpSlots, upstream};
use tipiti_filter::DomainSet;
use tipiti_platform::{interfaces, memory, neighbors};
use tipiti_policy::{PolicyEngine, normalize_host};
use tipiti_protocol::{
    Config,
    api::*,
    config::{ConfigIssue, Profile, TlsMode, UpstreamDetail, is_host_name},
    net::format_mac,
};
use tokio::sync::{Mutex, Notify, broadcast};

const INTERFACE_INTERVAL: Duration = Duration::from_secs(15);
const NEIGHBOR_INTERVAL: Duration = Duration::from_secs(30);
const PROBE_INTERVAL: Duration = Duration::from_secs(60);
const FLUSH_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct Paths {
    pub config: PathBuf,
    pub data: PathBuf,
    /// Panel files of a separate package, for builds without an embedded panel.
    pub panel: Option<PathBuf>,
    /// Files of the proxy process, above all the CA key.
    pub proxy: Option<PathBuf>,
    /// Lists and logs, when they should not be with the rest of the data.
    pub cache: Option<PathBuf>,
}

impl Paths {
    /// Lists and logs. Everything here can be lost without harm.
    pub fn cache(&self) -> &Path {
        self.cache.as_deref().unwrap_or(&self.data)
    }

    /// When the proxy has its own user, its directory cannot be inside the
    /// data directory: whoever owns the parent can replace what is in it.
    pub fn proxy(&self, is_isolated: bool) -> PathBuf {
        let beside = || {
            let mut path = self.data.clone().into_os_string();
            path.push("-proxy");
            path.into()
        };
        self.proxy.clone().unwrap_or_else(|| if is_isolated { beside() } else { self.data.join("proxy") })
    }
}

pub struct App {
    paths: Paths,
    file: ConfigFile,
    document: RwLock<Arc<Document>>,
    /// Held while a configuration is applied, so changes never interleave.
    services: Mutex<Services>,
    listeners: RwLock<Vec<ListenerStatus>>,
    /// Why the configured panel certificate is not in use.
    panel_problem: RwLock<Option<String>>,
    pub resolver: Arc<Resolver>,
    pub journal: Arc<Journal>,
    pub lists: Arc<Lists>,
    proxy: Arc<ProxyModule>,
    pub auth: Arc<Auth>,
    panel: OnceLock<Arc<Panel<App>>>,
    slots: Arc<TcpSlots>,
    /// Wakes the periodic work that rests while its feature is off.
    configured: Notify,
    started: Instant,
}

/// Reads or replaces a value that is only ever swapped whole.
fn read<T: Clone>(lock: &RwLock<T>) -> T {
    lock.read().unwrap_or_else(PoisonError::into_inner).clone()
}
fn write<T>(lock: &RwLock<T>, value: T) {
    *lock.write().unwrap_or_else(PoisonError::into_inner) = value;
}

fn resources(config: &Config) -> Resources {
    let bootstrap = config.dns.bootstrap.iter().filter_map(|a| a.parse::<IpAddr>().ok());
    Resources::new(bootstrap.map(|ip| SocketAddr::new(ip, 53)).collect(), Resources::public_roots())
}

fn filter(config: &Config, compiled: Arc<DomainSet>) -> Filter {
    let policy = PolicyEngine::new(config);
    let rules = policy.domain_rules(compiled);
    Filter { policy, rules, enabled: config.filter.enabled }
}

impl From<ConfigError> for ApiFailure {
    fn from(error: ConfigError) -> Self {
        match error {
            ConfigError::Parse(error) => Self::new(422, error),
            ConfigError::Invalid(issues) => Self::invalid_config(issues),
            ConfigError::Conflict => Self::new(409, error.to_string()),
            ConfigError::Io(_) => Self::new(500, error.to_string()),
        }
    }
}

impl App {
    /// Loads everything and binds the listeners. `initial` is written on first start.
    pub async fn start(paths: Paths, initial: Config, launcher: Launcher) -> Result<Arc<Self>, String> {
        tipiti_platform::files::create_private_directory(&paths.data)
            .map_err(|e| format!("cannot create {}: {e}", paths.data.display()))?;
        tipiti_platform::files::create_private_directory(paths.cache())
            .map_err(|e| format!("cannot create {}: {e}", paths.cache().display()))?;
        let file = ConfigFile::new(&paths.config);
        let document = file.load(&initial).map_err(|e| format!("{}:\n{e}", paths.config.display()))?;
        let config = &*document.config;
        let journal = Journal::new(paths.cache().join("log"), config);
        let has_disk = !tipiti_platform::files::is_in_memory(paths.cache());
        let lists = Lists::open(paths.cache().join("lists"), has_disk)
            .map_err(|e| format!("cannot open the list directory: {e}"))?;
        let resolver = Resolver::new(
            config,
            &resources(config),
            filter(config, lists.open_compiled()),
            journal.clone(),
        )?;
        let auth =
            Auth::open(paths.data.join("auth.json")).map_err(|e| format!("cannot read auth.json: {e}"))?;
        let proxy = ProxyModule::new(launcher, resolver.clone(), journal.clone(), &paths.data);
        let app = Arc::new(Self {
            file,
            document: RwLock::new(Arc::new(document)),
            services: Mutex::default(),
            listeners: RwLock::default(),
            panel_problem: RwLock::default(),
            resolver,
            journal,
            lists: Arc::new(lists),
            proxy,
            auth: Arc::new(auth),
            panel: OnceLock::new(),
            slots: Arc::default(),
            configured: Notify::new(),
            started: Instant::now(),
            paths,
        });
        let config = app.settings();
        let panel = Panel::new(
            app.clone(),
            app.auth.clone(),
            Assets::new(app.paths.panel.clone()),
            app.access_or_fallback(&config)?,
        );
        let _ = app.panel.set(panel);
        app.slots.set_limit(config.limits.tcp_connections);
        let mut services = app.services.lock().await;
        let issues = app.bind(&mut services, &config).await?;
        drop(services);
        // One dead service is a warning; a daemon without DNS is useless.
        for issue in &issues {
            eprintln!("tipitid: {}: {}", issue.path, issue.message);
        }
        if issues.iter().any(|i| i.path == "dns.bind") {
            return Err("DNS could not start".into());
        }
        Ok(app)
    }

    pub fn settings(&self) -> Arc<Config> {
        read(&self.document).config.clone()
    }

    /// Like [`access`](Self::access), but a certificate that cannot be used
    /// does not keep DNS from starting.
    fn access_or_fallback(&self, config: &Config) -> Result<Access, String> {
        self.access(config).or_else(|error| {
            eprintln!("tipitid: {error}; using a self-signed certificate");
            write(&self.panel_problem, Some(format!("The panel uses a self-signed certificate: {error}")));
            let mut fallback = config.clone();
            (fallback.panel.cert, fallback.panel.key) = Default::default();
            self.access(&fallback)
        })
    }

    fn access(&self, config: &Config) -> Result<Access, String> {
        let panel = &config.panel;
        let acceptor = match panel.tls {
            TlsMode::Off => None,
            _ => Some(panel_tls::acceptor(panel, &self.paths.data, &config.server.name)?),
        };
        Ok(Access {
            allow: panel.allow.iter().filter_map(|n| n.parse().ok()).collect(),
            on_link: services::on_link(&interfaces::addresses().unwrap_or_default()),
            tls: panel.tls,
            acceptor,
            hosts: panel.hosts.iter().map(|h| normalize_host(h)).collect(),
            session: Duration::from_secs(u64::from(panel.session_hours) * 3600),
        })
    }

    /// Binds listeners for `config` and returns the services left without any address.
    async fn bind(&self, services: &mut Services, config: &Config) -> Result<Vec<ConfigIssue>, String> {
        let addresses =
            interfaces::addresses().map_err(|e| format!("cannot list network interfaces: {e}"))?;
        self.resolver.set_on_link(services::on_link(&addresses));
        let panel = self.panel.get().ok_or("the panel is not ready")?;
        let plan = services::plan(config, &addresses);
        let (statuses, issues) = services.apply(&plan, &self.resolver, &self.slots, panel).await;
        write(&self.listeners, statuses);
        self.proxy.configure(config, &addresses);
        self.write_local_access(services.local_panel());
        Ok(issues)
    }

    /// Tells the `tipiti` command where the API is. Only the owner of the data
    /// directory can read it.
    fn write_local_access(&self, address: Option<SocketAddr>) {
        let path = self.paths.data.join("local.json");
        let Some(address) = address else {
            let _ = std::fs::remove_file(path);
            return;
        };
        let content = serde_json::json!({ "address": address.to_string(), "token": self.auth.local_token() });
        if std::fs::read(&path).is_ok_and(|old| old == content.to_string().as_bytes()) {
            return;
        }
        if let Err(error) = tipiti_platform::files::write_private(&path, content.to_string().as_bytes()) {
            eprintln!("tipitid: cannot write {}: {error}", path.display());
        }
    }

    /// Applies a document to the running modules. On failure, the previous
    /// configuration is running again when this returns. A client that closes
    /// its connection meanwhile does not leave half of the change behind.
    async fn apply(
        self: &Arc<Self>,
        change: impl FnOnce(&Document) -> Result<Document, ConfigError> + Send + 'static,
        save: bool,
    ) -> ApiResult<Applied> {
        let app = self.clone();
        to_the_end(async move { app.apply_now(change, save).await }).await
    }

    async fn apply_now(
        self: &Arc<Self>,
        change: impl FnOnce(&Document) -> Result<Document, ConfigError>,
        save: bool,
    ) -> ApiResult<Applied> {
        let mut services = self.services.lock().await;
        let old = read(&self.document);
        let new = Arc::new(change(&old)?);
        let config = &*new.config;
        let access = self.access(config).map_err(|message| {
            ApiFailure::invalid_config(vec![ConfigIssue { path: "panel.cert".into(), message }])
        })?;
        self.resolver.configure(config, &resources(config)).map_err(|e| ApiFailure::new(422, e))?;
        let result = match self.bind(&mut services, config).await {
            Ok(issues) if issues.is_empty() => {
                if save {
                    // The disk can take long, and DNS uses this thread.
                    let (app, new) = (self.clone(), new.clone());
                    let saved = tokio::task::spawn_blocking(move || app.file.save(&new)).await;
                    saved.unwrap_or_else(|e| Err(ConfigError::Io(e.into()))).map_err(ApiFailure::from)
                } else {
                    Ok(())
                }
            }
            Ok(issues) => Err(ApiFailure::invalid_config(issues)),
            Err(error) => Err(ApiFailure::new(500, error)),
        };
        if let Err(error) = result {
            let config = &*old.config;
            if let Err(error) = self.resolver.configure(config, &resources(config)) {
                eprintln!("tipitid: cannot restore the previous upstreams: {error}");
            }
            if let Err(error) = self.bind(&mut services, config).await {
                eprintln!("tipitid: cannot restore the previous listeners: {error}");
            }
            return Err(error);
        }
        if let Some(panel) = self.panel.get() {
            panel.set_access(access);
            write(&self.panel_problem, None);
        }
        let compiled = self.resolver.filter().rules.compiled().clone();
        self.resolver.set_filter(filter(config, compiled));
        self.slots.set_limit(config.limits.tcp_connections);
        self.journal.configure(config);
        let revision = new.revision();
        let restart = config.server.workers != old.config.server.workers;
        write(&self.document, new);
        self.configured.notify_waiters();
        // Compiles or downloads whatever the new settings need.
        self.lists.wake();
        let mut warnings: Vec<_> = self.listener_warnings();
        if restart {
            warnings.push("server.workers takes effect after a restart".into());
        }
        Ok(Applied { revision, warnings })
    }

    fn listener_warnings(&self) -> Vec<String> {
        let failed = read(&self.listeners).into_iter().filter_map(|l| Some((l.service, l.address, l.error?)));
        failed
            .map(|(service, address, error)| format!("{service} cannot listen on {address}: {error}"))
            .collect()
    }

    /// Runs periodic work until the process ends.
    pub fn spawn_background(self: &Arc<Self>) {
        let app = self.clone();
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(INTERFACE_INTERVAL);
            ticks.tick().await;
            loop {
                ticks.tick().await;
                let mut services = app.services.lock().await;
                let config = app.settings();
                let retry = !app.listener_warnings().is_empty();
                if (retry || services::follows_interfaces(&config))
                    && let Err(error) = app.bind(&mut services, &config).await
                {
                    eprintln!("tipitid: {error}");
                }
            }
        });

        let app = self.clone();
        tokio::spawn(async move {
            // The table is read only when a device is matched by MAC address.
            let is_needed = || app.resolver.filter().policy.needs_mac();
            let read = || async {
                if let Ok(table) = tokio::task::spawn_blocking(neighbors::table).await {
                    app.resolver.set_neighbors(table);
                }
            };
            repeat_while_needed(&app.configured, NEIGHBOR_INTERVAL, is_needed, read).await;
        });

        let app = self.clone();
        let (module, lists) = (self.proxy.clone(), self.lists.clone());
        tokio::spawn(module.run(lists, move || app.settings()));

        let app = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(PROBE_INTERVAL).await;
                app.resolver.probe_idle().await;
                if memory::KEEPS_FREED && app.resolver.take_burst() {
                    // It takes milliseconds, which would delay DNS here.
                    let _ = tokio::task::spawn_blocking(memory::trim).await;
                }
            }
        });

        tokio::spawn(self.journal.clone().write_disk_log(FLUSH_INTERVAL));

        let app = self.clone();
        tokio::spawn(async move {
            let tls = fetch::tls_connector();
            let lookup = ResolverLookup(app.resolver.clone());
            loop {
                let config = app.settings();
                app.compile_lists(&config).await;
                for lists in app.lists.due_groups(&config) {
                    app.lists.update(lists, &config, &lookup, &tls).await;
                    app.compile_lists(&config).await;
                }
                app.lists.wait(&config).await;
            }
        });
    }

    async fn compile_lists(self: &Arc<Self>, config: &Arc<Config>) {
        let (app, config) = (self.clone(), config.clone());
        let seed = tipiti_dns::transport::random();
        let compiled = tokio::task::spawn_blocking(move || app.lists.compile(&config, seed)).await;
        if let Ok(Some(set)) = compiled {
            // The configuration may have changed while the lists compiled.
            let _services = self.services.lock().await;
            self.resolver.set_filter(filter(&self.settings(), set));
        }
        // Its rules can change without the set. It ignores the same ones.
        self.proxy.rules_changed.notify_one();
    }

    /// Reads the configuration file again, after a signal or on request.
    pub async fn reload(self: &Arc<Self>) -> ApiResult<Applied> {
        let app = self.clone();
        self.apply(move |_| app.file.load(&app.settings()), false).await
    }

    pub fn shutdown(&self) {
        self.journal.flush();
        let _ = std::fs::remove_file(self.paths.data.join("local.json"));
    }

    fn limit_uses(&self, config: &Config) -> Vec<LimitUse> {
        let limits = &config.limits;
        let compiled = self.resolver.filter().rules.compiled().size_bytes() as u64;
        let mut uses = vec![
            ("limits.dns_cache", self.resolver.cache_used() as u64, limits.dns_cache.bytes()),
            ("limits.lists", compiled, limits.lists.bytes()),
            ("limits.log_memory", self.journal.memory_used() as u64, limits.log_memory.bytes()),
            ("limits.tcp_connections", self.slots.used().into(), limits.tcp_connections.into()),
            ("limits.inflight", self.resolver.inflight().into(), limits.inflight.into()),
        ];
        if config.proxy.enabled {
            let used = self.proxy.status().connections;
            uses.push(("proxy.max_connections", used.into(), config.proxy.max_connections.into()));
        }
        if limits.log_disk.bytes() > 0 {
            uses.push(("limits.log_disk", self.journal.disk_used(), limits.log_disk.bytes()));
        }
        uses.into_iter().map(|(path, used, limit)| LimitUse { path: path.into(), used, limit }).collect()
    }

    fn warnings(&self, config: &Config, memory: &MemoryUse) -> Vec<String> {
        let mut warnings = self.listener_warnings();
        warnings.extend(read(&self.panel_problem));
        warnings.extend(self.lists.warnings(config));
        warnings.extend(self.proxy.warnings(config));
        let limits = &config.limits;
        let total = limits.dns_cache.bytes() + limits.lists.bytes() + limits.log_memory.bytes();
        // Part of the limits is already in use and counted as unavailable.
        if memory.available > 0 && total > memory.available + memory.resident {
            warnings.push(format!(
                "The memory limits allow {} MiB, but only {} MiB are available",
                total >> 20,
                memory.available >> 20
            ));
        }
        if !config.filter.enabled {
            warnings.push("Filtering is turned off".into());
        }
        warnings
    }
}

/// Does `work` every `interval`. While it is not needed, waits for a change of
/// the configuration instead of asking again and again.
async fn repeat_while_needed<F: Future<Output = ()>>(
    configured: &Notify,
    interval: Duration,
    is_needed: impl Fn() -> bool,
    work: impl Fn() -> F,
) {
    loop {
        // Before the check, so that no change in between is missed.
        let changed = configured.notified();
        if is_needed() {
            work().await;
            tokio::time::sleep(interval).await;
        } else {
            changed.await;
        }
    }
}

/// Lets list downloads use the daemon's own upstreams.
struct ResolverLookup(Arc<Resolver>);

impl Lookup for ResolverLookup {
    async fn addresses(&self, host: &str) -> Vec<IpAddr> {
        self.0.addresses(host).await
    }
}

/// The API talks to a shared `App`, so the methods that apply changes need the `Arc`.
struct Shared<'a>(&'a App);

impl Shared<'_> {
    fn app(&self) -> ApiResult<Arc<App>> {
        self.0.panel.get().map(|p| p.backend.clone()).ok_or_else(|| ApiFailure::new(503, "still starting"))
    }
}

impl Backend for App {
    fn name(&self) -> String {
        self.settings().server.name.clone()
    }

    fn capabilities(&self) -> Capabilities {
        let abilities = self.proxy.abilities();
        Capabilities {
            proxy: proxy::IS_BUILT,
            quic: cfg!(feature = "quic"),
            transparent: abilities.firewall,
            isolated_ca: abilities.isolated_ca,
            mac_matching: neighbors::SUPPORTED,
            platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        }
    }

    async fn apply_profile(&self, profile: Profile) -> ApiResult<()> {
        let limits = Config::for_profile(profile).limits;
        let app = Shared(self).app()?;
        let change = move |old: &Document| old.with_config(Config { limits, ..Config::clone(&old.config) });
        app.apply(change, true).await.map(drop)
    }

    fn status(&self) -> Status {
        let config = self.settings();
        let memory = MemoryUse {
            resident: memory::resident(None),
            available: memory::available(),
            limits: self.limit_uses(&config),
        };
        let paused_seconds = self.resolver.paused_seconds();
        Status {
            uptime_seconds: self.started.elapsed().as_secs(),
            blocking: config.filter.enabled && paused_seconds == 0,
            paused_seconds,
            counters: self.journal.counters(),
            listeners: read(&self.listeners),
            warnings: self.warnings(&config, &memory),
            blocked_domains: self.resolver.filter().rules.compiled().len() as u64,
            memory,
        }
    }

    async fn stats(&self, minutes: u32) -> Stats {
        let journal = self.journal.clone();
        let stats = tokio::task::spawn_blocking(move || journal.stats(minutes)).await;
        stats.unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()))
    }

    fn subscribe(&self) -> broadcast::Receiver<Arc<QueryEntry>> {
        self.journal.subscribe()
    }

    async fn queries(&self, filter: QueryFilter) -> QueryPage {
        let journal = self.journal.clone();
        tokio::task::spawn_blocking(move || journal.queries(&filter))
            .await
            .unwrap_or(QueryPage { entries: Vec::new(), next: None })
    }

    async fn clear_queries(&self) -> ApiResult<()> {
        let journal = self.journal.clone();
        let cleared = tokio::task::spawn_blocking(move || journal.clear()).await.map_err(io::Error::other);
        cleared.flatten().map_err(|e| ApiFailure::new(500, format!("cannot delete the log: {e}")))
    }

    fn config(&self) -> ConfigDocument {
        let document = read(&self.document);
        ConfigDocument {
            revision: document.revision(),
            config: Config::clone(&document.config),
            defaults: Some(Config::default()),
        }
    }

    fn raw_config(&self) -> RawConfig {
        let document = read(&self.document);
        RawConfig { revision: document.revision(), toml: document.text.clone() }
    }

    async fn put_config(&self, new: ConfigDocument) -> ApiResult<Applied> {
        let change = move |old: &Document| {
            if new.revision != old.revision() {
                return Err(ConfigError::Conflict);
            }
            old.with_config(new.config)
        };
        Shared(self).app()?.apply(change, true).await
    }

    async fn put_raw_config(&self, raw: RawConfig) -> ApiResult<Applied> {
        let change = move |old: &Document| {
            if raw.revision != old.revision() {
                return Err(ConfigError::Conflict);
            }
            Document::parse(raw.toml)
        };
        Shared(self).app()?.apply(change, true).await
    }

    async fn reload_config(&self) -> ApiResult<Applied> {
        Shared(self).app()?.reload().await
    }

    fn upstreams(&self) -> Vec<UpstreamStatus> {
        self.resolver.upstream_status()
    }

    async fn test_upstream(&self, test: UpstreamTest) -> UpstreamTestResult {
        let detail = UpstreamDetail { url: test.url, addresses: test.addresses, weight: 1 };
        match upstream::test(&detail, &resources(&self.settings())).await {
            Ok(latency) => {
                UpstreamTestResult { ok: true, latency_us: latency.as_micros() as u32, error: None }
            }
            Err(error) => UpstreamTestResult { ok: false, latency_us: 0, error: Some(error) },
        }
    }

    fn lists(&self) -> Vec<ListStatus> {
        self.lists.status(&self.settings())
    }

    fn update_lists(&self, id: Option<String>) -> ApiResult<()> {
        if let Some(id) = &id
            && !self.settings().filter.list.iter().any(|l| l.id == *id)
        {
            return Err(ApiFailure::new(404, format!("no such list: {id:?}")));
        }
        self.lists.request_update(id);
        Ok(())
    }

    fn check(&self, request: CheckRequest) -> ApiResult<CheckResult> {
        let domain = normalize_host(request.domain.trim());
        if !is_host_name(&domain) {
            return Err(ApiFailure::new(
                422,
                format!("invalid domain: {domain:?} | expected: a name such as example.com"),
            ));
        }
        let client = match request.client.as_deref().filter(|c| !c.is_empty()) {
            None => IpAddr::from([127, 0, 0, 1]),
            Some(text) => text.parse().map_err(|_| {
                ApiFailure::new(422, format!("invalid client: {text:?} | expected: an IP address"))
            })?,
        };
        let filter = self.resolver.filter();
        let who = self.resolver.identify(client);
        let verdict = self.resolver.decide(&filter, who, domain.as_bytes());
        Ok(CheckResult {
            blocked: verdict.is_blocked(),
            policy: filter.policy.policy_name(who).into(),
            reason: filter.policy.reason(&filter.rules, verdict, &domain),
        })
    }

    fn devices(&self) -> Vec<SeenDevice> {
        let filter = self.resolver.filter();
        let table = neighbors::table();
        let mut devices: Vec<_> = self
            .journal
            .seen()
            .into_iter()
            .map(|(ip, seen)| {
                let mac = table.get(&ip).copied();
                let who = filter.policy.identify(ip, mac);
                SeenDevice {
                    address: ip.to_string(),
                    mac: mac.map(format_mac),
                    device: filter.policy.device_id(who).map(str::to_owned),
                    level: who.level,
                    last_seen: seen.last,
                    queries: seen.queries,
                    blocked: seen.blocked,
                }
            })
            .collect();
        devices.sort_by_key(|d| std::cmp::Reverse(d.last_seen));
        devices
    }

    fn interfaces(&self) -> ApiResult<Vec<Interface>> {
        let addresses = interfaces::addresses()
            .map_err(|e| ApiFailure::new(500, format!("cannot list interfaces: {e}")))?;
        let mut found: Vec<Interface> = Vec::new();
        for address in addresses {
            let text = format!("{}/{}", address.address, address.prefix);
            match found.iter_mut().find(|i| i.name == address.interface) {
                Some(interface) => interface.addresses.push(text),
                None => found.push(Interface {
                    name: address.interface,
                    addresses: vec![text],
                    loopback: address.address.is_loopback(),
                    up: address.up,
                }),
            }
        }
        Ok(found)
    }

    fn pause(&self, seconds: u64) {
        self.resolver.pause(seconds);
    }

    fn flush_cache(&self) {
        self.resolver.flush_cache();
    }

    async fn proxy(&self) -> ProxyStatus {
        self.proxy.status()
    }

    fn proxy_ca(&self) -> ApiResult<String> {
        self.proxy.ca_pem().ok_or_else(|| ApiFailure::new(404, "the CA is created when the proxy first runs"))
    }

    async fn rotate_ca(&self) -> ApiResult<()> {
        self.proxy.rotate_ca().await.map_err(|e| ApiFailure::new(503, e))
    }

    async fn clear_passthrough(&self) -> ApiResult<()> {
        self.proxy.clear_passthrough();
        Ok(())
    }
}

/// Default places for the configuration and the data directory.
pub fn default_paths() -> Paths {
    let from_env = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let (config, data) = if cfg!(windows) {
        let base = from_env("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into()).join("Tipiti");
        (base.join("tipiti.toml"), base.join("data"))
    } else {
        (Path::new("/etc/tipiti/tipiti.toml").into(), Path::new("/var/lib/tipiti").into())
    };
    Paths {
        config: from_env("TIPITI_CONFIG").unwrap_or(config),
        data: from_env("TIPITI_DATA").unwrap_or(data),
        panel: from_env("TIPITI_PANEL").or_else(|| cfg!(unix).then(|| "/usr/share/tipiti/panel".into())),
        proxy: from_env("TIPITI_PROXY_DATA"),
        cache: from_env("TIPITI_CACHE"),
    }
}

/// Runs `work` in a task of its own, so that it ends even if the caller does not
/// wait for it.
async fn to_the_end<T: Send + 'static>(
    work: impl Future<Output = ApiResult<T>> + Send + 'static,
) -> ApiResult<T> {
    let failed = |error| Err(ApiFailure::new(500, format!("the change was interrupted: {error}")));
    tokio::spawn(work).await.unwrap_or_else(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_change_is_completed_without_its_client() {
        let is_complete = Arc::new(AtomicBool::new(false));
        let done = is_complete.clone();
        let change = to_the_end(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            done.store(true, Ordering::Relaxed);
            Ok(())
        });
        assert!(tokio::time::timeout(Duration::from_secs(1), change).await.is_err(), "the client waited");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(is_complete.load(Ordering::Relaxed), "the change stopped with its client");
    }

    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    #[tokio::test(start_paused = true)]
    async fn periodic_work_rests_until_the_configuration_needs_it() {
        let (configured, is_needed) = (Notify::new(), AtomicBool::new(false));
        let (checks, runs) = (AtomicU32::new(0), AtomicU32::new(0));
        let needed = || {
            checks.fetch_add(1, Ordering::Relaxed);
            is_needed.load(Ordering::Relaxed)
        };
        let work = || async {
            runs.fetch_add(1, Ordering::Relaxed);
        };
        let counts = || (checks.load(Ordering::Relaxed), runs.load(Ordering::Relaxed));
        let test = async {
            tokio::time::sleep(Duration::from_secs(3600)).await;
            assert_eq!(counts(), (1, 0), "checks and runs in an hour in which it is not needed");
            is_needed.store(true, Ordering::Relaxed);
            configured.notify_waiters();
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(counts(), (2, 1), "it starts with the change");
            tokio::time::sleep(NEIGHBOR_INTERVAL * 3).await;
            assert_eq!(counts(), (5, 4), "it repeats");
        };
        tokio::select! {
            () = repeat_while_needed(&configured, NEIGHBOR_INTERVAL, needed, work) => {}
            () = test => {}
        }
    }
}
