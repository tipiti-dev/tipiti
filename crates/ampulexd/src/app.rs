//! The running daemon: owns every module and applies configuration changes.

use crate::{
    authorities::{self, Authorities, Problem},
    certificate::{self, Encrypted},
    config_file::{self, ConfigError, ConfigFile, Document},
    fetch::{self, Lookup},
    journal::{Journal, unix_micros, unix_seconds},
    lists::Lists,
    log_export::{self, LogExport},
    metrics::{self, Snapshot},
    names::{self, Names},
    pair::Pairing,
    proxy::{self, Launcher, ProxyModule},
    schedules,
    services::{self, Services, Unbound},
};
use ampulex_api::{Access, ApiFailure, ApiResult, Assets, Auth, Backend, Panel, QueryFilter};
use ampulex_dns::{Filter, Resolver, Resources, server::TcpSlots, upstream};
use ampulex_filter::DomainSet;
use ampulex_platform::{files, interfaces, memory, neighbors};
use ampulex_policy::{PolicyEngine, normalize_host};
use ampulex_protocol::{
    Config,
    api::*,
    config::{ConfigIssue, Profile, TlsMode, UpstreamDetail, host_name},
    net::{InterfaceAddress, format_mac},
    paths::{DNS_ADDRESS, LOCAL_ACCESS, program_data},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock, PoisonError, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{Mutex, Notify, broadcast},
    task::JoinError,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const INTERFACE_INTERVAL: Duration = Duration::from_secs(15);
const NEIGHBOR_INTERVAL: Duration = Duration::from_secs(30);
/// The least time between two runs of periodic work that is asked to run early,
/// such as reading the neighbor table again for clients that are not in it.
const EARLY_PAUSE: Duration = Duration::from_secs(1);
/// Changes of interfaces come in groups, and one look covers them.
const INTERFACE_SETTLE: Duration = Duration::from_millis(500);
const PROBE_INTERVAL: Duration = Duration::from_secs(60);
const FLUSH_INTERVAL: Duration = Duration::from_secs(5);
/// How often the files of the certificates are looked at.
const CERTIFICATE_INTERVAL: Duration = Duration::from_secs(3600);
/// Older entries are hidden at once, so this is only about deleting them.
const EXPIRY_INTERVAL: Duration = Duration::from_secs(3600);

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
    /// Services that listen nowhere although they are on.
    unbound: RwLock<Vec<&'static str>>,
    /// Why the configured panel certificate is not in use.
    panel_problem: RwLock<Option<String>>,
    /// The certificate in the panel's access rules.
    certificate: RwLock<Certificate>,
    /// The certificate of the listeners for encrypted DNS.
    encrypted: Encrypted,
    trusted: RwLock<Trusted>,
    /// Held by the one search of the log that runs.
    searches: Arc<Mutex<()>>,
    /// Own rules and chosen services that do nothing, found when they were applied.
    ignored_rules: RwLock<Arc<[String]>>,
    pub resolver: Arc<Resolver>,
    pub journal: Arc<Journal>,
    pub lists: Arc<Lists>,
    names: Arc<Names>,
    proxy: Arc<ProxyModule>,
    pub auth: Arc<Auth>,
    pub pairing: Pairing,
    panel: OnceLock<Arc<Panel<App>>>,
    slots: Arc<TcpSlots>,
    /// Wakes the periodic work that rests while its feature is off.
    pub configured: Notify,
    pub started: Instant,
    /// Held while the daemon runs, so that nobody restores a backup meanwhile.
    #[cfg(feature = "backup")]
    _lock: Option<std::fs::File>,
}

#[derive(Clone, Default)]
struct Certificate {
    acceptor: Option<TlsAcceptor>,
    written: certificate::Written,
}

/// Whom upstreams and list downloads trust.
#[derive(Clone)]
struct Trusted {
    authorities: Arc<Authorities>,
    /// For list downloads.
    tls: TlsConnector,
    /// Why not all of the configured files are in use.
    problem: Option<String>,
}

impl Trusted {
    fn new(authorities: Authorities, problem: Option<String>) -> Self {
        let tls = fetch::tls_connector(authorities.roots());
        Self { authorities: Arc::new(authorities), tls, problem }
    }
}

/// What the panel accepts, on a machine with these interface addresses.
fn access(config: &Config, acceptor: Option<TlsAcceptor>, addresses: &[InterfaceAddress]) -> Access {
    let panel = &config.panel;
    Access {
        allow: panel.allow.iter().filter_map(|n| n.parse().ok()).collect(),
        on_link: services::on_link(addresses),
        tls: panel.tls,
        acceptor,
        hosts: panel.hosts.iter().map(|h| normalize_host(h)).collect(),
        session: Duration::from_secs(u64::from(panel.session_hours) * 3600),
    }
}

/// Whether the resolver has to take new settings, which empties its cache.
fn changes_resolver(old: &Config, new: &Config) -> bool {
    let limits = |config: &Config| (config.limits.inflight, config.limits.dns_cache);
    old.dns != new.dns || limits(old) != limits(new) || !policy_pools(old).eq(policy_pools(new))
}

/// The policies that name a pool, and that pool.
fn policy_pools(config: &Config) -> impl Iterator<Item = (&str, &str)> {
    config.policy.iter().filter_map(|policy| Some((&*policy.name, policy.pool.as_deref()?)))
}

/// Reads or replaces a value that is only ever swapped whole.
fn read<T: Clone>(lock: &RwLock<T>) -> T {
    lock.read().unwrap_or_else(PoisonError::into_inner).clone()
}
fn write<T>(lock: &RwLock<T>, value: T) {
    *lock.write().unwrap_or_else(PoisonError::into_inner) = value;
}

fn resources(config: &Config, authorities: &Authorities) -> Resources {
    let bootstrap = config.dns.bootstrap.iter().filter_map(|a| a.parse::<IpAddr>().ok());
    Resources::new(bootstrap.map(|ip| SocketAddr::new(ip, 53)).collect(), authorities.roots())
}

fn filter(config: &Config, compiled: Arc<DomainSet>) -> Filter {
    let policy = PolicyEngine::new(config);
    // Before its first query, as a window may be open.
    schedules::apply(config, &policy, unix_seconds());
    let rules = policy.domain_rules(compiled);
    Filter { policy, rules, enabled: config.filter.enabled }
}

/// Chosen services that do nothing. Reads the catalog of services if there are
/// any, so call it only for new settings.
fn service_warnings(config: &Config) -> impl Iterator<Item = String> {
    ampulex_policy::unknown_services(config).into_iter().map(|(policy, id)| {
        format!(
            "The service {id:?} of policy {policy:?} has no effect | expected: a service that this version knows"
        )
    })
}

/// Own rules and chosen services that do nothing. The proxy knows more kinds of rules, so with it
/// this cannot tell for most. Parses every rule, so call it only for new settings.
fn rule_warnings(config: &Config) -> Arc<[String]> {
    let expected = |rule: &str| {
        if ampulex_filter::is_redirect(rule) {
            Some("an address that blocks, such as 0.0.0.0, or a [[dns.record]] entry for another")
        } else if !config.proxy.enabled && !ampulex_filter::is_applicable(rule) {
            Some("a rule for names, such as ||example.com^")
        } else {
            None
        }
    };
    let rules = config.filter.rules.iter();
    rules
        .filter_map(|rule| Some(format!("The rule {rule:?} has no effect | expected: {}", expected(rule)?)))
        .chain(service_warnings(config))
        .collect()
}

/// A configuration that is ready to be applied.
struct Prepared {
    new: Arc<Document>,
    access_rules: Access,
    certificate: Certificate,
    /// Why the panel's certificate is the one from before.
    panel_error: Option<String>,
    encrypted: certificate::Prepared,
    trusted: Trusted,
    filter: Filter,
    ignored_rules: Arc<[String]>,
}

impl From<ConfigError> for ApiFailure {
    fn from(error: ConfigError) -> Self {
        match error {
            ConfigError::Parse(error) => Self::new(422, error),
            ConfigError::Invalid(issues) => Self::invalid_config(issues),
            ConfigError::Conflict(_) => Self::new(409, error.to_string()),
            ConfigError::FromFirst(_) => Self::new(403, error.to_string()),
            ConfigError::Io(_) => Self::new(500, error.to_string()),
        }
    }
}

impl App {
    /// Loads everything and binds the listeners. `initial` is written on first start.
    pub async fn start(paths: Paths, initial: Config, launcher: Launcher) -> Result<Arc<Self>, String> {
        files::create_private_directory(&paths.data)
            .map_err(|e| format!("cannot create {}: {e}", paths.data.display()))?;
        #[cfg(feature = "backup")]
        let lock = crate::backup::claim(&paths.data)?;
        files::create_private_directory(paths.cache())
            .map_err(|e| format!("cannot create {}: {e}", paths.cache().display()))?;
        let file = ConfigFile::new(&paths.config);
        let document = file.load(&initial).map_err(|e| format!("{}:\n{e}", paths.config.display()))?;
        let config = &*document.config;
        let journal = Journal::new(paths.cache().join("log"), config);
        let has_disk = !files::is_in_memory(paths.cache());
        let lists = Lists::open(paths.cache().join("lists"), has_disk)
            .map_err(|e| format!("cannot open the list directory: {e}"))?;
        let (authorities, problems) =
            Authorities::load(&config.server.extra_authorities, &Authorities::default());
        let trusted = Trusted::new(authorities, authorities::describe(&problems));
        if let Some(problem) = &trusted.problem {
            eprintln!("ampulexd: {problem}");
        }
        let resolver = Resolver::new(
            config,
            &resources(config, &trusted.authorities),
            filter(config, lists.open_compiled()),
            journal.clone(),
        )?;
        let auth =
            Auth::open(paths.data.join("auth.json")).map_err(|e| format!("cannot read auth.json: {e}"))?;
        let proxy = ProxyModule::new(launcher, resolver.clone(), journal.clone(), &paths.data);
        let ignored_rules = RwLock::new(rule_warnings(config));
        let app = Arc::new(Self {
            file,
            document: RwLock::new(Arc::new(document)),
            services: Mutex::default(),
            listeners: RwLock::default(),
            unbound: RwLock::default(),
            panel_problem: RwLock::default(),
            certificate: RwLock::default(),
            encrypted: Encrypted::default(),
            trusted: RwLock::new(trusted),
            searches: Arc::default(),
            ignored_rules,
            resolver,
            journal,
            lists: Arc::new(lists),
            names: Arc::default(),
            proxy,
            auth: Arc::new(auth),
            pairing: Pairing::open(&paths.data),
            panel: OnceLock::new(),
            slots: Arc::default(),
            configured: Notify::new(),
            started: Instant::now(),
            paths,
            #[cfg(feature = "backup")]
            _lock: lock,
        });
        let config = app.settings();
        let (rules, certificate) = app.access_or_fallback(&config)?;
        write(&app.certificate, certificate);
        app.encrypted.start(&config, &app.paths.data)?;
        let panel = Panel::new(app.clone(), app.auth.clone(), Assets::new(app.paths.panel.clone()), rules);
        let _ = app.panel.set(panel);
        app.slots.set_limit(config.limits.tcp_connections);
        app.export_log(&config);
        let mut services = app.services.lock().await;
        let unbound = app.bind(&mut services, &config).await?;
        drop(services);
        // One dead service is a warning; a daemon without DNS is useless. The
        // interface for it may still come, as that of a VPN after a start.
        for Unbound { issue, .. } in &unbound {
            eprintln!("ampulexd: {}: {}", issue.path, issue.message);
        }
        if unbound.iter().any(|u| u.issue.path == "dns.bind" && !u.is_waiting) {
            return Err("DNS could not start".into());
        }
        Ok(app)
    }

    /// The API talks to a shared `App`, so the methods that apply changes need the `Arc`.
    fn shared(&self) -> ApiResult<Arc<App>> {
        self.panel.get().map(|p| p.backend.clone()).ok_or_else(|| ApiFailure::new(503, "still starting"))
    }

    pub fn settings(&self) -> Arc<Config> {
        read(&self.document).config.clone()
    }

    pub fn proxy(&self) -> &ProxyModule {
        &self.proxy
    }

    pub fn document(&self) -> Arc<Document> {
        read(&self.document)
    }

    /// The services that listen, with their addresses.
    pub fn listening(&self) -> Vec<(String, SocketAddr)> {
        let listeners = read(&self.listeners).into_iter().filter(|listener| listener.error.is_none());
        listeners.filter_map(|listener| Some((listener.service, listener.address.parse().ok()?))).collect()
    }

    /// Like [`access`](Self::access), but a certificate that cannot be used
    /// does not keep DNS from starting.
    fn access_or_fallback(&self, config: &Config) -> Result<(Access, Certificate), String> {
        self.access(config).or_else(|error| {
            eprintln!("ampulexd: {error}; using a self-signed certificate");
            write(&self.panel_problem, Some(format!("The panel uses a self-signed certificate: {error}")));
            let mut fallback = config.clone();
            (fallback.panel.cert, fallback.panel.key) = Default::default();
            // With the times unknown, the hourly check tries the configured one.
            let (rules, certificate) = self.access(&fallback)?;
            Ok((rules, Certificate { written: Default::default(), ..certificate }))
        })
    }

    /// [`access`], where a paired instance gets the certificate that it knows.
    fn access_rules(
        &self,
        config: &Config,
        acceptor: Option<TlsAcceptor>,
        addresses: &[InterfaceAddress],
    ) -> Access {
        access(config, self.pairing.identity.acceptor(acceptor), addresses)
    }

    fn access(&self, config: &Config) -> Result<(Access, Certificate), String> {
        let panel = &config.panel;
        let (acceptor, written) = match panel.tls {
            TlsMode::Off => (None, Default::default()),
            _ => {
                let (acceptor, written) =
                    certificate::panel_acceptor(panel, &self.paths.data, &config.server.name)?;
                (Some(acceptor), written)
            }
        };
        let addresses = interfaces::addresses().unwrap_or_default();
        Ok((self.access_rules(config, acceptor.clone(), &addresses), Certificate { acceptor, written }))
    }

    /// Like [`access`](Self::access), but while the settings name the same
    /// files, a certificate that does not load any more does not stop a change:
    /// the one in use stays, and the error says why.
    fn access_or_kept(
        &self,
        old: &Config,
        config: &Config,
    ) -> Result<(Access, Certificate, Option<String>), String> {
        let loaded = self.access(config).map(|(rules, certificate)| (rules, certificate, None));
        loaded.or_else(|error| {
            let kept = read(&self.certificate);
            let is_same = certificate::panel_files(&old.panel) == certificate::panel_files(&config.panel);
            if !is_same || kept.acceptor.is_none() {
                return Err(error);
            }
            let addresses = interfaces::addresses().unwrap_or_default();
            Ok((self.access_rules(config, kept.acceptor.clone(), &addresses), kept, Some(error)))
        })
    }

    /// Takes a certificate that was renewed on disk, or renews the generated
    /// one. Returns whether there is one.
    fn reload_certificate(&self, config: &Config) -> bool {
        let mut certificate = read(&self.certificate);
        let data = &self.paths.data;
        let name = &config.server.name;
        let written = &mut certificate.written;
        let mut problem = read(&self.panel_problem);
        let renewed = certificate::renewed_panel(&config.panel, data, name, written, &mut problem);
        write(&self.panel_problem, problem);
        let Some(acceptor) = renewed else { return false };
        certificate.acceptor = Some(acceptor);
        write(&self.certificate, certificate);
        true
    }

    /// The authorities of `config`. A file that the setting had before does not
    /// stop a change when it does not load any more.
    fn trusted_by(&self, old: &Config, config: &Config) -> Result<Trusted, Vec<ConfigIssue>> {
        let paths = &config.server.extra_authorities;
        let (authorities, problems) = Authorities::load(paths, &read(&self.trusted).authorities);
        let is_new = |problem: &&Problem| !old.server.extra_authorities.contains(&paths[problem.index]);
        let issues: Vec<_> = problems
            .iter()
            .filter(is_new)
            .map(|problem| ConfigIssue {
                path: format!("server.extra_authorities.{}", problem.index),
                message: problem.error.clone(),
            })
            .collect();
        if issues.is_empty() {
            Ok(Trusted::new(authorities, authorities::describe(&problems)))
        } else {
            Err(issues)
        }
    }

    /// Lets list downloads use these authorities. The resolver has them already.
    fn trust(&self, trusted: Trusted) {
        let old = read(&self.trusted);
        if trusted.problem.is_some() && trusted.problem != old.problem {
            eprintln!("ampulexd: {}", trusted.problem.as_deref().unwrap_or_default());
        }
        let is_new = trusted.authorities != old.authorities;
        write(&self.trusted, trusted);
        if is_new {
            self.lists.retry_failed();
        }
    }

    /// Takes authorities whose files changed on disk or were missing before.
    /// Call it with the services locked, so that no change comes in between.
    async fn reload_authorities(self: &Arc<Self>, config: &Arc<Config>) {
        let (app, same) = (self.clone(), config.clone());
        let loaded = tokio::task::spawn_blocking(move || app.trusted_by(&same, &same)).await;
        let Ok(Ok(trusted)) = loaded else { return };
        if trusted.authorities != read(&self.trusted).authorities {
            let resources = resources(config, &trusted.authorities);
            if let Err(error) = self.resolver.configure(config, &resources) {
                return eprintln!("ampulexd: cannot use the new authorities: {error}");
            }
        }
        self.trust(trusted);
    }

    /// Sends new entries of the log to the server that `config` names, if any.
    fn export_log(self: &Arc<Self>, config: &Config) {
        let server = config.log.export.as_ref().and_then(|export| export.url.parse().ok());
        self.journal.export_to(server, |server| {
            let app = self.clone();
            let roots = move || read(&app.trusted).authorities.roots();
            LogExport::start(server, ResolverLookup(self.resolver.clone()), roots)
        });
    }

    /// Binds listeners for `config` and returns the services left without any address.
    async fn bind(&self, services: &mut Services, config: &Config) -> Result<Vec<Unbound>, String> {
        let addresses =
            interfaces::addresses().map_err(|e| format!("cannot list network interfaces: {e}"))?;
        self.resolver.set_on_link(services::on_link(&addresses));
        let panel = self.panel.get().ok_or("the panel is not ready")?;
        let plan = services::plan(config, &addresses);
        let certificate = &self.encrypted.certificate;
        let (statuses, mut unbound) =
            services.apply(&plan, &self.resolver, &self.slots, certificate, panel).await;
        if config.dns.encrypted.https && !cfg!(feature = "https") {
            let message = "invalid value: true | expected: false, as this build has no DNS over HTTPS";
            let issue = ConfigIssue { path: "dns.encrypted.https".into(), message: message.into() };
            unbound.push(Unbound { service: "DNS (HTTPS)", issue, is_waiting: false });
        }
        write(&self.listeners, statuses);
        write(&self.unbound, unbound.iter().map(|u| u.service).collect());
        self.proxy.configure(config, &addresses);
        self.write_local_access(services.local_panel());
        self.write_dns_address(crate::local_target(&services.dns_addresses()));
        Ok(unbound)
    }

    /// Tells the `ampulex` command where the API is. Only the owner of the data
    /// directory can read it.
    fn write_local_access(&self, address: Option<SocketAddr>) {
        let content = address.map(
            |address| serde_json::json!({ "address": address.to_string(), "token": self.auth.local_token() }),
        );
        self.publish(LOCAL_ACCESS, content.map(|content| content.to_string()), files::write_private);
    }

    /// Tells `ampulexd health` where to ask.
    fn write_dns_address(&self, address: Option<SocketAddr>) {
        self.publish(DNS_ADDRESS, address.map(|address| address.to_string()), files::write_atomic);
    }

    /// Keeps a file in the data directory for other programs of this machine.
    /// Without content there is none.
    fn publish(&self, name: &str, content: Option<String>, write: fn(&Path, &[u8]) -> io::Result<()>) {
        let path = self.paths.data.join(name);
        let Some(content) = content else {
            let _ = std::fs::remove_file(path);
            return;
        };
        if std::fs::read(&path).is_ok_and(|old| old == content.as_bytes()) {
            return;
        }
        if let Err(error) = write(&path, content.as_bytes()) {
            eprintln!("ampulexd: cannot write {}: {error}", path.display());
        }
    }

    /// Applies a document to the running modules. On failure, the previous
    /// configuration is running again when this returns. A client that closes
    /// its connection meanwhile does not leave half of the change behind.
    pub async fn apply(
        self: &Arc<Self>,
        change: impl FnOnce(&Document) -> Result<Document, ConfigError> + Send + 'static,
        save: bool,
    ) -> ApiResult<Applied> {
        let app = self.clone();
        to_the_end(async move { app.apply_now(change, save).await }).await
    }

    async fn apply_now(
        self: &Arc<Self>,
        change: impl FnOnce(&Document) -> Result<Document, ConfigError> + Send + 'static,
        save: bool,
    ) -> ApiResult<Applied> {
        let mut services = self.services.lock().await;
        let old = read(&self.document);
        // With many rules or devices this takes long, and DNS uses this thread.
        // The lock stays held, so saves keep their order.
        let prepared = {
            let (app, old) = (self.clone(), old.clone());
            tokio::task::spawn_blocking(move || app.prepare(&old.config, change(&old)?))
        };
        let prepared = prepared.await.map_err(|error| ApiFailure::new(500, error.to_string()))??;
        let Prepared {
            new,
            access_rules,
            certificate,
            panel_error,
            encrypted,
            trusted,
            filter,
            ignored_rules,
        } = prepared;
        let config = &*new.config;
        let old_trusted = read(&self.trusted);
        let old_filter = self.resolver.filter();
        let has_new_authorities = trusted.authorities != old_trusted.authorities;
        let is_new_resolver = has_new_authorities || changes_resolver(&old.config, config);
        if is_new_resolver {
            let resources = resources(config, &trusted.authorities);
            self.resolver.configure(config, &resources).map_err(|e| ApiFailure::new(422, e))?;
            self.names.forget();
        }
        // Policy and rules change together, and at once with the settings, which
        // know the pool of a policy by its name.
        self.resolver.set_filter(filter);
        let unbound_before = read(&self.unbound);
        let bound = self.bind(&mut services, config).await.map(|unbound| {
            // A service that did not listen before either is no reason to refuse
            // a change, which may have nothing to do with it. A warning says so.
            let caused = unbound.into_iter().filter(|u| !unbound_before.contains(&u.service));
            let mut issues: Vec<_> = caused.map(|u| u.issue).collect();
            // The same for UDP and TCP.
            issues.dedup();
            issues
        });
        let result = match bound {
            Ok(issues) if issues.is_empty() => {
                if save {
                    // The disk can take long, and DNS uses this thread.
                    let (app, old, new) = (self.clone(), old.clone(), new.clone());
                    let saved = tokio::task::spawn_blocking(move || app.file.save(&new, &old.text)).await;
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
            let resources = || resources(config, &old_trusted.authorities);
            if is_new_resolver && let Err(error) = self.resolver.configure(config, &resources()) {
                eprintln!("ampulexd: cannot restore the previous upstreams: {error}");
            }
            // A window may have opened or closed since.
            schedules::apply(config, &old_filter.policy, unix_seconds());
            self.resolver.set_filter(old_filter);
            if let Err(error) = self.bind(&mut services, config).await {
                eprintln!("ampulexd: cannot restore the previous listeners: {error}");
            }
            return Err(error);
        }
        if let Some(panel) = self.panel.get() {
            panel.set_access(access_rules);
            write(&self.certificate, certificate);
            // A problem that is already known says more.
            let problem = panel_error.map(|error| {
                read(&self.panel_problem).unwrap_or_else(|| {
                    let new = certificate::kept_panel_problem(&error);
                    eprintln!("ampulexd: {new}");
                    new
                })
            });
            write(&self.panel_problem, problem);
        }
        self.encrypted.take(encrypted);
        self.trust(trusted);
        self.slots.set_limit(config.limits.tcp_connections);
        self.journal.configure(config);
        self.export_log(config);
        let revision = new.revision();
        let restart = config.server.workers != old.config.server.workers;
        let panel = config.panel.clone();
        let mut warnings = ignored_rules.to_vec();
        // Nothing else tells the one who saves that a certificate did not load.
        warnings.extend(read(&self.panel_problem));
        warnings.extend(self.encrypted.problem());
        warnings.extend(read(&self.trusted).problem);
        write(&self.ignored_rules, ignored_rules);
        write(&self.document, new);
        self.configured.notify_waiters();
        // Binding told the proxy before its rules were in place.
        self.proxy.rules_changed.notify_one();
        // Compiles or downloads whatever the new settings need.
        self.lists.wake();
        warnings.extend(self.listener_warnings());
        if restart {
            warnings.push("server.workers takes effect after a restart".into());
        }
        Ok(Applied { revision, warnings, panel })
    }

    /// What applying `document` needs and only takes time to make. Changes
    /// nothing, and belongs off the async threads.
    fn prepare(&self, old: &Config, document: Document) -> ApiResult<Prepared> {
        let config = &*document.config;
        let loaded = self.access_or_kept(old, config);
        let (access_rules, certificate, panel_error) = loaded.map_err(|message| {
            ApiFailure::invalid_config(vec![ConfigIssue { path: "panel.cert".into(), message }])
        })?;
        let encrypted = self.encrypted.prepare(old, config, &self.paths.data).map_err(|message| {
            ApiFailure::invalid_config(vec![ConfigIssue { path: "dns.encrypted.cert".into(), message }])
        })?;
        let trusted = self.trusted_by(old, config).map_err(ApiFailure::invalid_config)?;
        let filter = filter(config, self.resolver.filter().rules.compiled().clone());
        let ignored_rules = rule_warnings(config);
        let new = Arc::new(document);
        Ok(Prepared {
            new,
            access_rules,
            certificate,
            panel_error,
            encrypted,
            trusted,
            filter,
            ignored_rules,
        })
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
            let mut certificate_checked = Instant::now();
            let mut changes = interfaces::Changes::watch();
            loop {
                app.tidy_pairing();
                tokio::select! {
                    _ = ticks.tick() => {}
                    // In case the system does not tell of changes.
                    () = app.pairing.needs_listener.notified() => {}
                    () = changes.changed() => {
                        // The proxy hears of each change at once: a network that
                        // appeared is open until it knows it, and one rarely
                        // comes alone. Listeners wait until the addresses have
                        // settled.
                        let settled = tokio::time::Instant::now() + INTERFACE_SETTLE;
                        loop {
                            {
                                let _services = app.services.lock().await;
                                if let Ok(addresses) = interfaces::addresses() {
                                    app.proxy.configure_networks(&app.settings(), &addresses);
                                }
                            }
                            tokio::select! {
                                // First, so that changes without end do not hold up the listeners.
                                biased;
                                () = tokio::time::sleep_until(settled) => break,
                                () = changes.changed() => {}
                            }
                        }
                    }
                }
                let mut services = app.services.lock().await;
                let config = app.settings();
                let retry = !app.listener_warnings().is_empty();
                let follows = services::follows_interfaces(&config);
                if (retry || follows)
                    && let Err(error) = app.bind(&mut services, &config).await
                {
                    eprintln!("ampulexd: {error}");
                }
                let mut is_renewed = false;
                if certificate_checked.elapsed() >= CERTIFICATE_INTERVAL {
                    certificate_checked = Instant::now();
                    let (this, settings) = (app.clone(), config.clone());
                    let check = tokio::task::spawn_blocking(move || {
                        this.encrypted.renew(&settings, &this.paths.data);
                        this.reload_certificate(&settings)
                    });
                    is_renewed = check.await.unwrap_or(false);
                    app.reload_authorities(&config).await;
                }
                // Binding tells DNS about new networks; the panel needs them too.
                if (follows || is_renewed)
                    && let Some(panel) = app.panel.get()
                    && let Ok(addresses) = interfaces::addresses()
                {
                    let acceptor = read(&app.certificate).acceptor;
                    panel.set_access(app.access_rules(&config, acceptor, &addresses));
                }
            }
        });

        let app = self.clone();
        tokio::spawn(async move {
            // The table is read only when MAC addresses are of use.
            let is_needed = || app.resolver.needs_neighbors();
            let read = || async {
                if let Ok(table) = tokio::task::spawn_blocking(neighbors::table).await {
                    app.resolver.set_neighbors(table);
                }
            };
            let missed = || app.resolver.neighbor_missed();
            repeat_while_needed(&app.configured, NEIGHBOR_INTERVAL, is_needed, read, missed).await;
        });

        let app = self.clone();
        tokio::spawn(async move {
            let mut before = schedules::InEffect::new();
            loop {
                // Before the look, so that no change in between is missed.
                let changed = app.configured.notified();
                match app.follow_schedules(&mut before).await {
                    Some(wait) => drop(tokio::time::timeout(wait, changed).await),
                    None => changed.await,
                }
            }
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

        tokio::spawn(self.clone().follow_first());
        tokio::spawn(self.clone().hold_shared_addresses());
        tokio::spawn(self.journal.clone().write_disk_log(FLUSH_INTERVAL));
        // DNS answers meanwhile.
        let journal = self.journal.clone();
        tokio::task::spawn_blocking(move || journal.restore());

        let app = self.clone();
        tokio::spawn(async move {
            let is_needed = || app.settings().log.keep_days > 0;
            let expire = || async {
                let journal = app.journal.clone();
                let _ = tokio::task::spawn_blocking(move || journal.expire()).await;
            };
            repeat_while_needed(&app.configured, EXPIRY_INTERVAL, is_needed, expire, std::future::pending)
                .await;
        });

        let app = self.clone();
        tokio::spawn(async move {
            let lookup = ResolverLookup(app.resolver.clone());
            let compile = |config: Arc<Config>| {
                let app = app.clone();
                async move { app.compile_lists(&config).await }
            };
            app.lists.keep_current(&lookup, || read(&app.trusted).tls, || app.settings(), compile).await;
        });
    }

    /// Puts the policies of the windows that are open in place, and ends the
    /// connections of devices whose policy changed since `before`. Returns when
    /// to look again, or `None` without any schedule.
    async fn follow_schedules(&self, before: &mut schedules::InEffect) -> Option<Duration> {
        // Filter and configuration belong together while it is held.
        let services = self.services.lock().await;
        let engine = self.resolver.filter();
        schedules::apply(&self.settings(), &engine.policy, unix_seconds());
        drop(services);
        let now = schedules::in_effect(&engine.policy);
        let changed = schedules::changed(before, &now);
        *before = now;
        if !changed.is_empty() {
            self.proxy.end_connections(changed).await;
        }
        let until = engine.policy.phases().map(|(.., until)| until).min()?;
        let left = Duration::from_micros(until.saturating_mul(1_000_000).saturating_sub(unix_micros()));
        // Never at once again, whatever the clock does.
        Some(left.clamp(Duration::from_millis(1), Duration::from_secs(schedules::LOOK_AGAIN)))
    }

    async fn compile_lists(self: &Arc<Self>, config: &Arc<Config>) {
        let (app, config) = (self.clone(), config.clone());
        let seed = ampulex_dns::transport::random();
        let compiled = tokio::task::spawn_blocking(move || app.lists.compile(&config, seed)).await;
        if let Ok(Some(set)) = compiled {
            // The configuration may have changed while the lists compiled.
            let _services = self.services.lock().await;
            let config = self.settings();
            if let Ok(filter) = tokio::task::spawn_blocking(move || filter(&config, set)).await {
                self.resolver.set_filter(filter);
            }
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
        self.write_local_access(None);
        self.write_dns_address(None);
    }

    /// What to call these clients in the panel. The user's own record comes
    /// first. Other names that are not known yet are there at a later call.
    fn device_names(&self, clients: impl Iterator<Item = IpAddr>) -> HashMap<IpAddr, Box<str>> {
        let mut recorded = HashMap::new();
        let mut others = Vec::new();
        for client in clients {
            match self.resolver.recorded_name(client) {
                Some(name) => drop(recorded.insert(client, name.as_str().into())),
                None => others.push(client),
            }
        }
        let resolver = self.resolver.clone();
        let mut names = self.names.look(&others, move |client| {
            let resolver = resolver.clone();
            async move { names::find(resolver.reverse_lookup(client), resolver.ask_device(client)).await }
        });
        names.extend(recorded);
        names::shorten(&mut names, &self.settings().dns.local_names);
        names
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
        warnings.extend(self.encrypted.problem());
        warnings.extend(read(&self.trusted).problem);
        warnings.extend(self.lists.warnings(config));
        warnings.extend(self.proxy.warnings(config));
        warnings.extend(read(&self.ignored_rules).iter().cloned());
        warnings.extend(self.journal.disk_problem());
        warnings.extend(self.journal.export().and_then(|export| export.problem()));
        warnings.extend(self.pairing_warnings(self.started.elapsed()));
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
        if schedules::is_waiting(config, unix_seconds()) {
            warnings.push(
                "The clock of this machine is behind, so the schedules of policies wait until it is set"
                    .into(),
            );
        }
        warnings
    }
}

/// Does `work` every `interval`, and after [`EARLY_PAUSE`] when it is asked
/// `early`. While it is not needed, waits for a change of the configuration
/// instead of asking again and again.
async fn repeat_while_needed<F: Future<Output = ()>, E: Future<Output = ()>>(
    configured: &Notify,
    interval: Duration,
    is_needed: impl Fn() -> bool,
    work: impl Fn() -> F,
    early: impl Fn() -> E,
) {
    loop {
        // Before the check, so that no change in between is missed.
        let changed = configured.notified();
        if is_needed() {
            work().await;
            tokio::time::sleep(EARLY_PAUSE).await;
            tokio::select! {
                () = tokio::time::sleep(interval - EARLY_PAUSE) => {}
                () = early() => {}
            }
        } else {
            changed.await;
        }
    }
}

/// Runs one search after another off the async threads, so that they leave the
/// other blocking work its threads. The flag of a search is set when nobody
/// waits for its result any more, for example after the panel was closed.
async fn in_turn<T: Send + 'static>(
    turns: Arc<Mutex<()>>,
    search: impl FnOnce(&AtomicBool) -> T + Send + 'static,
) -> Result<T, JoinError> {
    struct Abandoned(Arc<AtomicBool>);
    impl Drop for Abandoned {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let abandoned = Abandoned(Arc::default());
    let turn = turns.lock_owned().await;
    let cancelled = abandoned.0.clone();
    tokio::task::spawn_blocking(move || {
        // Held until the thread is free, also without anyone who waits.
        let _turn = turn;
        search(&cancelled)
    })
    .await
}

/// Lets list downloads use the daemon's own upstreams.
struct ResolverLookup(Arc<Resolver>);

impl Lookup for ResolverLookup {
    async fn addresses(&self, host: &str) -> Vec<IpAddr> {
        self.0.addresses(host).await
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
            transparent: abilities.firewall,
            isolated_ca: abilities.isolated_ca,
            mac_matching: neighbors::SUPPORTED,
        }
    }

    async fn apply_profile(&self, profile: Profile) -> ApiResult<()> {
        let limits = Config::for_profile(profile).limits;
        let app = self.shared()?;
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
            listeners: outgoing_first(read(&self.listeners), &interfaces::outgoing()),
            warnings: self.warnings(&config, &memory),
            blocked_domains: self.resolver.filter().rules.compiled().len() as u64,
            memory,
        }
    }

    fn metrics(&self) -> String {
        let config = self.settings();
        metrics::render(&Snapshot {
            dns: self.journal.dns_totals(),
            upstreams: self.resolver.upstream_status(),
            lists: self.lists.status(&config),
            limits: self.limit_uses(&config),
            proxy: (proxy::IS_BUILT && config.proxy.enabled).then(|| self.proxy.status()),
            log_export: self.log_export(),
            blocking: config.filter.enabled && self.resolver.paused_seconds() == 0,
            resident: memory::resident(None),
            // Not kept from the start, when the clock of a router is often wrong.
            started: unix_micros().saturating_sub(self.started.elapsed().as_micros() as u64) / 1_000_000,
        })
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
        in_turn(self.searches.clone(), move |cancelled| journal.queries_unless(&filter, cancelled))
            .await
            .unwrap_or(QueryPage { entries: Vec::new(), next: None })
    }

    async fn clear_queries(&self) -> ApiResult<()> {
        let journal = self.journal.clone();
        let cleared = tokio::task::spawn_blocking(move || journal.clear()).await.map_err(io::Error::other);
        cleared.flatten().map_err(|e| ApiFailure::new(500, format!("cannot delete the log: {e}")))
    }

    fn log_export(&self) -> LogExportStatus {
        self.journal.export().map(|export| export.status()).unwrap_or_default()
    }

    async fn test_log_export(&self, test: LogExportTest) -> ApiResult<LogExportTestResult> {
        let server = test.url.parse().map_err(|error: String| ApiFailure::new(422, error))?;
        let roots = &|| read(&self.trusted).authorities.roots();
        Ok(log_export::test(&server, &ResolverLookup(self.resolver.clone()), roots).await)
    }

    fn config(&self) -> ConfigDocument {
        let document = read(&self.document);
        ConfigDocument {
            revision: document.revision(),
            config: Config::clone(&document.config),
            defaults: Some(Config::default()),
            first: self.pairing.first_name(),
        }
    }

    fn raw_config(&self) -> RawConfig {
        let document = read(&self.document);
        RawConfig { revision: document.revision(), toml: document.text.clone() }
    }

    async fn put_config(&self, new: ConfigDocument) -> ApiResult<Applied> {
        let first = self.pairing.first_name();
        let change = move |old: &Document| {
            if new.revision != old.revision() {
                return Err(ConfigError::Conflict(config_file::STALE));
            }
            Pairing::check_change(first.as_deref(), &old.config, &new.config)?;
            old.with_config(new.config)
        };
        self.shared()?.apply(change, true).await
    }

    async fn put_raw_config(&self, raw: RawConfig) -> ApiResult<Applied> {
        let first = self.pairing.first_name();
        let change = move |old: &Document| {
            if raw.revision != old.revision() {
                return Err(ConfigError::Conflict(config_file::STALE));
            }
            let new = Document::parse(raw.toml)?;
            Pairing::check_change(first.as_deref(), &old.config, &new.config)?;
            Ok(new)
        };
        self.shared()?.apply(change, true).await
    }

    async fn check_config(&self, text: ConfigText) -> ApiResult<CheckedConfig> {
        let (first, old) = (self.pairing.first_name(), self.settings());
        // Many rules take long, and DNS uses this thread.
        let check = move || {
            let config = config_file::parse(&text.toml)?;
            Pairing::check_change(first.as_deref(), &old, &config)?;
            Ok::<_, ConfigError>(CheckedConfig { missing: config_file::missing_files(&config), config })
        };
        let checked = tokio::task::spawn_blocking(check).await;
        Ok(checked.map_err(|error| ApiFailure::new(500, error.to_string()))??)
    }

    async fn reload_config(&self) -> ApiResult<Applied> {
        self.shared()?.reload().await
    }

    fn upstreams(&self) -> Vec<UpstreamStatus> {
        self.resolver.upstream_status()
    }

    async fn test_upstream(&self, test: UpstreamTest) -> UpstreamTestResult {
        let detail = UpstreamDetail { url: test.url, addresses: test.addresses, weight: 1 };
        match upstream::test(&detail, &resources(&self.settings(), &read(&self.trusted).authorities)).await {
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

    fn services(&self) -> Vec<Service> {
        ampulex_policy::services()
    }

    fn check(&self, request: CheckRequest) -> ApiResult<CheckResult> {
        let domain = normalize_host(request.domain.trim());
        host_name(&domain).map_err(|error| ApiFailure::new(422, error))?;
        let client = match request.client.as_deref().filter(|c| !c.is_empty()) {
            None => IpAddr::from([127, 0, 0, 1]),
            Some(text) => text.parse().map_err(|_| {
                ApiFailure::new(422, format!("invalid client: {text:?} | expected: an IP address"))
            })?,
        };
        let filter = self.resolver.filter();
        let who = self.resolver.identify(client);
        let verdict = self.resolver.decide_host(&filter, who, &domain);
        let safe_name = self.resolver.safe_name(&filter, who, &domain).filter(|_| !verdict.is_blocked());
        Ok(CheckResult {
            blocked: verdict.is_blocked(),
            policy: filter.policy.policy_name(who).into(),
            reason: filter.policy.reason(&filter.rules, verdict, &domain),
            safe_name: safe_name.map(str::to_owned),
        })
    }

    fn devices(&self) -> Vec<SeenDevice> {
        let filter = self.resolver.filter();
        let table = neighbors::table();
        let pauses: HashMap<_, _> = self.resolver.paused_devices().into_iter().collect();
        let mut seen = self.journal.seen();
        seen.sort_by_key(|(_, seen)| std::cmp::Reverse(seen.last));
        let names = self.device_names(seen.iter().map(|(ip, _)| *ip));
        seen.into_iter()
            .map(|(ip, seen)| {
                let mac = table.get(&ip).copied();
                let who = filter.policy.identify(ip, mac);
                let device = filter.policy.device_id(who);
                SeenDevice {
                    address: ip.to_string(),
                    name: names.get(&ip).map(|name| name.as_ref().into()),
                    mac: mac.map(format_mac),
                    device: device.map(str::to_owned),
                    paused_seconds: device.and_then(|id| pauses.get(id)).copied().unwrap_or(0),
                    level: who.level,
                    last_seen: seen.last,
                    queries: seen.queries,
                    blocked: seen.blocked,
                }
            })
            .collect()
    }

    fn schedules(&self) -> Vec<PolicyInEffect> {
        let filter = self.resolver.filter();
        // No time is known while the clock is wrong.
        let is_known =
            |until: &u64| *until != u64::MAX && !schedules::is_waiting(&self.settings(), unix_seconds());
        let phases = filter.policy.phases().map(|(policy, in_effect, until)| PolicyInEffect {
            policy: policy.into(),
            in_effect: in_effect.into(),
            until: Some(until).filter(is_known),
        });
        phases.collect()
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

    fn pauses(&self) -> Pauses {
        let devices = self.resolver.paused_devices().into_iter();
        Pauses {
            seconds: self.resolver.paused_seconds(),
            devices: devices.map(|(device, seconds)| DevicePause { device, seconds }).collect(),
        }
    }

    fn pause(&self, PauseRequest { seconds, device }: PauseRequest) -> ApiResult<()> {
        self.check_pause()?;
        let Some(id) = device else {
            self.resolver.pause(seconds);
            return Ok(());
        };
        if self.resolver.pause_device(&id, seconds) {
            Ok(())
        } else {
            let error = format!("no such device: {id:?} | expected: the id of a configured device");
            Err(ApiFailure::new(404, error))
        }
    }

    fn flush_cache(&self) {
        self.resolver.flush_cache();
    }

    fn pair_status(&self) -> PairStatus {
        self.pairing_status()
    }

    async fn pair_code(&self, host: Option<SocketAddr>) -> ApiResult<PairCode> {
        self.make_pair_code(host).await
    }

    async fn join_pair(&self, request: PairRequest) -> ApiResult<PairStatus> {
        let app = self.shared()?;
        to_the_end(async move { app.join_first(request).await }).await
    }

    async fn leave_pair(&self) -> ApiResult<()> {
        let app = self.shared()?;
        to_the_end(async move { app.end_pairing().await }).await
    }

    async fn accept_pair(&self, join: PairJoin) -> ApiResult<PairJoined> {
        let app = self.shared()?;
        to_the_end(async move { app.accept_second(join).await }).await
    }

    fn sync_pair(&self, sync: PairSync) -> PairUpdate {
        self.update_second(sync, self.pauses())
    }

    async fn certify_pair(&self, key: PairKey) -> ApiResult<PairCertified> {
        self.certify_second(key).await
    }

    async fn share_pair_ca(&self) -> ApiResult<()> {
        let app = self.shared()?;
        to_the_end(async move { app.use_ca_of_first().await }).await
    }

    fn proxy(&self) -> ProxyStatus {
        self.proxy.status()
    }

    fn proxy_ca(&self) -> ApiResult<String> {
        self.proxy.ca_pem().ok_or_else(|| ApiFailure::new(404, "the CA is created when the proxy first runs"))
    }

    async fn rotate_ca(&self) -> ApiResult<()> {
        self.check_rotation()?;
        self.proxy.rotate_ca().await.map_err(|e| ApiFailure::new(503, e))
    }

    fn clear_passthrough(&self) {
        self.proxy.clear_passthrough();
    }
}

/// Default places for the configuration and the data directory.
pub fn default_paths() -> Paths {
    let from_env = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let config =
        if cfg!(windows) { program_data().join("ampulex.toml") } else { "/etc/ampulex/ampulex.toml".into() };
    Paths {
        config: from_env("AMPULEX_CONFIG").unwrap_or(config),
        data: ampulex_protocol::paths::default_data(),
        panel: from_env("AMPULEX_PANEL").or_else(|| cfg!(unix).then(|| "/usr/share/ampulex/panel".into())),
        proxy: from_env("AMPULEX_PROXY_DATA"),
        cache: from_env("AMPULEX_CACHE"),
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

/// For each service, the addresses in `outgoing` first. People and the panel take
/// the first that fits, and a bridge for containers is often the lowest one.
fn outgoing_first(mut listeners: Vec<ListenerStatus>, outgoing: &[IpAddr]) -> Vec<ListenerStatus> {
    let is_other = |listener: &ListenerStatus| {
        let address = listener.address.parse::<SocketAddr>();
        !address.is_ok_and(|address| outgoing.contains(&address.ip()))
    };
    for service in listeners.chunk_by_mut(|a, b| a.service == b.service) {
        service.sort_by_key(is_other);
    }
    listeners
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_settings_have_an_open_window_from_their_first_query() {
        let mut config = Config::default();
        config.server.time_zone = "UTC".into();
        let schedule = serde_json::json!([{ "from": "08:00", "to": "08:00", "policy": "always" }]);
        config.policy = serde_json::from_value(serde_json::json!([
            { "name": "default", "schedule": schedule },
            { "name": "always" },
        ]))
        .unwrap();
        let filter = filter(&config, Arc::default());
        let client = filter.policy.identify("192.168.1.2".parse().unwrap(), None);
        assert_eq!(filter.policy.policy_name(client), "always");
    }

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

    use std::sync::atomic::AtomicU32;

    #[tokio::test]
    async fn searches_run_in_turn_and_learn_that_nobody_waits() {
        let turns = Arc::new(Mutex::new(()));
        let (started, has_started) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let (seen, is_cancelled) = tokio::sync::oneshot::channel();
        let first = in_turn(turns.clone(), move |cancelled| {
            let _ = started.send(());
            let _ = blocked.recv();
            let _ = seen.send(cancelled.load(Ordering::Relaxed));
        });
        // Ends by dropping `first`, as a server does when its client leaves.
        tokio::select! {
            _ = first => panic!("expected: a search that goes on | received: its end"),
            _ = has_started => {}
        }
        assert!(turns.try_lock().is_err(), "another search may start beside an abandoned one");
        release.send(()).unwrap();
        assert!(is_cancelled.await.unwrap(), "expected: the flag set | received: not set");
        let next = in_turn(turns, |cancelled| cancelled.load(Ordering::Relaxed)).await;
        assert!(!next.unwrap(), "a search with a waiting client is cancelled");
    }

    #[test]
    fn own_rules_without_effect_are_named() {
        let mut config = Config::default();
        config.filter.rules =
            ["||ads.example^", "/^ads?[.]/", "||a.example^$third-party", "/ads(/"].map(String::from).into();
        let warnings = rule_warnings(&config);
        let has = |rule: &str| warnings.iter().any(|warning| warning.contains(rule));
        assert!(
            warnings.len() == 2 && has("\"||a.example^$third-party\"") && has("\"/ads(/\""),
            "warnings: {warnings:?} | expected: one for each of the last two rules"
        );
        config.proxy.enabled = true;
        assert_eq!(rule_warnings(&config)[..], [""; 0], "the proxy may apply them");
        config.filter.rules = vec!["192.168.1.10 nas.example".into()];
        let warnings = rule_warnings(&config);
        assert!(
            warnings.len() == 1 && warnings[0].contains("[[dns.record]]"),
            "warnings: {warnings:?} | expected: one that names dns.record, also with the proxy"
        );
    }

    #[test]
    fn services_that_the_catalog_lost_are_named() {
        let mut config = Config::default();
        let services = vec!["youtube".into(), "gone".into()];
        config.policy = vec![ampulex_protocol::config::PolicyConfig {
            name: "kids".into(),
            services,
            ..Default::default()
        }];
        let warnings = rule_warnings(&config);
        assert!(
            warnings.len() == 1 && warnings[0].contains("\"gone\" of policy \"kids\""),
            "warnings: {warnings:?} | expected: one for \"gone\""
        );
    }

    #[test]
    fn a_bridge_for_containers_comes_after_the_network_card() {
        let listener = |(service, address): (&str, &str)| ListenerStatus {
            service: service.into(),
            address: address.into(),
            error: None,
        };
        let listeners = [
            ("DNS (UDP)", "127.0.0.1:53"),
            ("DNS (UDP)", "172.17.0.1:53"),
            ("DNS (UDP)", "192.168.1.2:53"),
            ("Panel", "172.17.0.1:8053"),
            ("Panel", "192.168.1.2:8053"),
        ];
        let sorted = outgoing_first(listeners.map(listener).into(), &["192.168.1.2".parse().unwrap()]);
        let sorted: Vec<_> = sorted.iter().map(|l| (l.service.as_str(), l.address.as_str())).collect();
        let expected = [listeners[2], listeners[0], listeners[1], listeners[4], listeners[3]];
        assert_eq!(sorted, expected);
    }

    #[test]
    fn the_panel_knows_the_networks_of_the_current_interfaces() {
        let mut config = Config::default();
        config.panel.allow = vec!["onlink".into()];
        let interface = |address: &str, prefix| InterfaceAddress {
            interface: "eth0".into(),
            index: 2,
            address: address.parse().unwrap(),
            prefix,
            up: true,
        };
        for addresses in [vec![interface("192.168.1.2", 24)], vec![interface("2001:db8::2", 64)]] {
            let found = access(&config, None, &addresses);
            assert_eq!(found.on_link, services::on_link(&addresses), "networks of {addresses:?}");
            assert_eq!(found.allow.len(), 1, "allow list");
        }
    }

    #[test]
    fn only_what_the_resolver_uses_reaches_it() {
        let old = Config::default();
        type Change = fn(&mut Config);
        let changes: [(Change, bool); 8] = [
            (|c| c.filter.rules.push("ads.example".into()), false),
            (|c| c.panel.port += 1, false),
            (|c| c.log.anonymize = true, false),
            (|c| c.dns.cache.max_ttl += 1, true),
            (|c| c.dns.pool[0].name = "other".into(), true),
            (|c| c.limits.inflight += 1, true),
            (|c| c.limits.dns_cache = ampulex_protocol::ByteSize::mib(9), true),
            (|c| c.limits.log_disk = ampulex_protocol::ByteSize::mib(9), false),
        ];
        for (n, (change, expected)) in changes.into_iter().enumerate() {
            let mut new = old.clone();
            change(&mut new);
            assert_eq!(changes_resolver(&old, &new), expected, "change {n}");
        }
    }

    #[test]
    fn a_policy_reaches_the_resolver_only_with_its_pool() {
        use ampulex_protocol::config::PolicyConfig;
        let with = |name: &str, pool: Option<&str>, safe_search: bool| {
            let pool = pool.map(str::to_owned);
            let policy = PolicyConfig { name: name.into(), pool, safe_search, ..Default::default() };
            Config { policy: vec![policy], ..Config::default() }
        };
        for (old, new, expected) in [
            (with("kids", None, false), with("children", None, true), false),
            (with("kids", Some("reserve"), false), with("kids", Some("reserve"), true), false),
            (with("kids", None, false), with("kids", Some("reserve"), false), true),
            (with("kids", Some("reserve"), false), with("kids", None, false), true),
            (with("kids", Some("reserve"), false), with("kids", Some("main"), false), true),
            (with("kids", Some("reserve"), false), with("children", Some("reserve"), false), true),
        ] {
            let (from, to) = (policy_pools(&old).next(), policy_pools(&new).next());
            assert_eq!(changes_resolver(&old, &new), expected, "from {from:?} to {to:?}");
        }
    }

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
            () = repeat_while_needed(&configured, NEIGHBOR_INTERVAL, needed, work, std::future::pending) => {}
            () = test => {}
        }
    }

    #[tokio::test(start_paused = true)]
    async fn early_requests_are_served_once_a_second_at_most() {
        let (configured, missed, runs) = (Notify::new(), Notify::new(), AtomicU32::new(0));
        let work = || async {
            runs.fetch_add(1, Ordering::Relaxed);
        };
        let test = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            for _ in 0..50 {
                missed.notify_one();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(runs.load(Ordering::Relaxed), 1, "runs within a second of the first");
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(runs.load(Ordering::Relaxed), 2, "runs after a second with requests");
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert_eq!(runs.load(Ordering::Relaxed), 2, "runs without another request");
        };
        tokio::select! {
            () = repeat_while_needed(&configured, NEIGHBOR_INTERVAL, || true, work, || missed.notified()) => {}
            () = test => {}
        }
    }
}
