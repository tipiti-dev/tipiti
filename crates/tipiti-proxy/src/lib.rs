//! The proxy process. It holds the CA key and handles untrusted traffic, so it
//! runs apart from DNS: if it crashes, names still resolve.

mod connection;
mod enroll;
mod exchange;
#[cfg(not(fuzzing))]
mod hello;
#[cfg(fuzzing)]
pub mod hello;
pub mod ipc;
mod link;
mod origin;
mod relay;
mod saved;
mod sessions;
mod state;
mod upkeep;

use aws_lc_rs::hmac;
use ipc::{Bootstrap, Report, Settings, ToCore, ToProxy};
use link::Link;
use saved::SavedRules;
use state::Shared;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tipiti_ca::Authority;
use tipiti_filter::url::{CompiledRules, RuleTexts, RulesKey, UrlEngine};
use tipiti_platform::listen::{Listeners, ReadyListener};
use tokio::{net::TcpStream, task::JoinHandle};

/// Short, because redirected traffic depends on noticing silence quickly.
pub const REPORT_INTERVAL: Duration = Duration::from_secs(1);

impl Shared {
    fn renew_intermediate(&self) {
        let name = self.settings.load().name.clone();
        match Authority::open(&self.ca_directory, &name) {
            Ok(authority) => self.authority.store(Arc::new(authority)),
            Err(error) => eprintln!("tipitid: cannot renew the intermediate certificate: {error}"),
        }
    }
}

/// Listeners of the proxy process.
#[derive(Default)]
struct Services {
    explicit: Listeners,
    transparent: Listeners,
    enroll: Listeners,
    enroll_test: Listeners,
}

fn accept<F: Future<Output = ()> + Send + 'static>(
    shared: &Arc<Shared>,
    address: SocketAddr,
    handle: impl Fn(Arc<Shared>, TcpStream, SocketAddr) -> F + Send + Sync + 'static,
) -> io::Result<JoinHandle<()>> {
    let listener = ReadyListener::open(address)?;
    let shared = shared.clone();
    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) if shared.allows(peer.ip()) => {
                    tokio::spawn(handle(shared.clone(), stream, peer));
                }
                Ok(_) => {}
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }))
}

impl Services {
    async fn apply(&mut self, shared: &Arc<Shared>, settings: &Settings) -> Vec<String> {
        let explicit = self.explicit.apply(&settings.explicit, |address| {
            accept(shared, address, |shared, stream, peer| async move {
                if let Some(slot) = shared.take_slot(peer.ip()) {
                    connection::explicit(shared, stream, peer, slot).await;
                }
            })
        });
        let explicit = explicit.await;
        let transparent = self.transparent.apply(&settings.transparent, |address| {
            accept(shared, address, |shared, stream, peer| async move {
                if let Some(slot) = shared.take_slot(peer.ip()) {
                    connection::transparent(shared, stream, peer, slot).await;
                }
            })
        });
        let transparent = transparent.await;
        let enroll = self.enroll.apply(&settings.enroll, |address| {
            accept(shared, address, |shared, stream, peer| async move {
                // The page is small, so visitors count as ordinary connections.
                if let Some(_slot) = shared.take_slot(peer.ip()) {
                    enroll::serve(shared, stream).await;
                }
            })
        });
        let enroll = enroll.await;
        let test = self.enroll_test.apply(&settings.enroll_test, |address| {
            accept(shared, address, |shared, stream, peer| async move {
                if let Some(_slot) = shared.take_slot(peer.ip()) {
                    let _ = enroll::serve_test(shared, stream).await;
                }
            })
        });
        let test = test.await;
        let failures = [
            ("Proxy", explicit),
            ("Transparent proxy", transparent),
            ("Enrollment page", enroll),
            ("Trust test", test),
        ];
        failures
            .into_iter()
            .flat_map(|(service, failures)| {
                failures
                    .into_iter()
                    .map(move |f| format!("{service} cannot listen on {}: {}", f.address, f.error))
            })
            .collect()
    }
}

/// The message of this second: a report if it differs from the last one.
fn sign_of_life(last: &mut Option<Report>, report: Report) -> ToCore {
    if last.as_ref() == Some(&report) {
        return ToCore::Alive;
    }
    *last = Some(report.clone());
    ToCore::Status(Box::new(report))
}

/// Runs until the core goes away.
pub async fn run(bootstrap: Bootstrap) -> Result<(), String> {
    run_with_roots(bootstrap, state::public_roots()).await
}

/// Like [`run`], with other authorities for origin servers. For tests.
pub async fn run_with_roots(bootstrap: Bootstrap, roots: rustls::RootCertStore) -> Result<(), String> {
    let ca_directory = PathBuf::from(bootstrap.ca);
    let (link, mut incoming) = Link::connect(bootstrap.port, bootstrap.token)
        .await
        .map_err(|e| format!("cannot reach the core: {e}"))?;
    let authority = match Authority::open(&ca_directory, &bootstrap.name) {
        Ok(authority) => authority,
        Err(error) => {
            // The panel should show the reason, so the core has to get it first.
            let _ = link.send(ToCore::Fatal(error.clone())).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            return Err(error);
        }
    };
    // The first message always carries the settings.
    let settings = match link::receive(&link, &mut incoming).await {
        Ok(ToProxy::Configure(settings)) => *settings,
        Ok(_) => return Err("the core did not send settings first".into()),
        Err(error) => return Err(format!("the core closed the connection: {error}")),
    };
    let shared = Arc::new(Shared {
        settings: arc_swap::ArcSwap::from_pointee(settings),
        link: link.clone(),
        engine: arc_swap::ArcSwapOption::empty(),
        authority: arc_swap::ArcSwap::from_pointee(authority),
        // A directory of its own, so that cleaning up never touches the CA.
        saved_rules: SavedRules::new(ca_directory.join("url-rules")),
        ca_directory,
        origin_tls: state::origin_tls(roots),
        path_key: hmac::Key::new(hmac::HMAC_SHA256, state::random_token().as_bytes()),
        totals: state::Totals::default(),
        connections: Default::default(),
        per_client: Default::default(),
        failures: Default::default(),
    });
    let mut services = Services::default();
    let settings = shared.settings.load_full();
    shared.failures.store(Arc::new(services.apply(&shared, &settings).await));

    let reporter = shared.clone();
    tokio::spawn(async move {
        let mut upkeep = upkeep::Upkeep::default();
        // One process serves one connection, so a new core gets a full report.
        let mut last = None;
        for count in 0u64.. {
            if reporter.link.send(sign_of_life(&mut last, reporter.report())).await.is_err() {
                return;
            }
            // The intermediate certificate ends once a year, and this process
            // may run for longer than that.
            if count % 3600 == 3599 && reporter.authority.load().needs_renewal() {
                reporter.renew_intermediate();
            }
            upkeep.step(&reporter);
            tokio::time::sleep(REPORT_INTERVAL).await;
        }
    });

    let mut pending = PendingRules::default();
    loop {
        let message = match link::receive(&link, &mut incoming).await {
            Ok(message) => message,
            // The core ended or was replaced, so this process has no purpose.
            Err(_) => return Ok(()),
        };
        match message {
            ToProxy::Decision { id, decision } => link.answer(id, decision),
            ToProxy::Configure(settings) => {
                let settings = Arc::new(*settings);
                shared.settings.store(settings.clone());
                shared.failures.store(Arc::new(services.apply(&shared, &settings).await));
            }
            ToProxy::BeginRules { generation, lists, inputs, resources } => {
                if pending.begin(generation, lists, &inputs, resources) {
                    pending.reuse_or_ask(&shared);
                }
            }
            ToProxy::ListPart { generation, text } => pending.add_part(generation, &text),
            ToProxy::List { generation, text } => {
                if pending.finish_list(generation, Some(text)) {
                    pending.build_when_complete(&shared);
                }
            }
            ToProxy::DropList { generation } => {
                if pending.finish_list(generation, None) {
                    pending.build_when_complete(&shared);
                }
            }
            ToProxy::RotateCa => {
                let name = shared.settings.load().name.clone();
                match Authority::rotate(&shared.ca_directory, &name) {
                    Ok(authority) => shared.authority.store(Arc::new(authority)),
                    Err(error) => {
                        shared.failures.store(Arc::new(vec![format!("The CA was not replaced: {error}")]))
                    }
                }
            }
        }
    }
}

/// The generation of the latest set of rules. Builds compare with it before
/// they take effect, because an earlier one may finish later.
#[derive(Clone, Default)]
struct Latest(Arc<Mutex<u64>>);

impl Latest {
    fn lock(&self) -> MutexGuard<'_, u64> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is(&self, generation: u64) -> bool {
        *self.lock() == generation
    }

    /// Puts an engine to use unless a newer set has begun.
    fn install(&self, generation: u64, engine: UrlEngine, shared: &Shared) -> bool {
        let latest = self.lock();
        let is_latest = *latest == generation;
        if is_latest {
            shared.engine.store(Some(Arc::new(engine)));
        }
        is_latest
    }
}

/// Lists arrive one by one; the engine is built when all are there.
#[derive(Default)]
struct PendingRules {
    latest: Latest,
    generation: u64,
    /// Lists that are still to come.
    expected: usize,
    /// `None` when a list is missing, so the result is not for later use.
    key: Option<RulesKey>,
    texts: RuleTexts,
    resources: Resources,
}

/// The text of `resources.json`. A build needs it, and so does opening a file,
/// which happens on another thread. Whichever succeeds takes it away.
type Resources = Arc<Mutex<Option<Arc<str>>>>;

fn lock_resources(resources: &Resources) -> MutexGuard<'_, Option<Arc<str>>> {
    resources.lock().unwrap_or_else(PoisonError::into_inner)
}

impl PendingRules {
    /// Expects the lists of a new set. Returns `false` for a set older than
    /// the current one: the core may have queued it before it was cancelled.
    fn begin(&mut self, generation: u64, expected: usize, inputs: &str, resources: Option<String>) -> bool {
        if generation < self.generation {
            return false;
        }
        *self.latest.lock() = generation;
        let key = Some(saved::key(inputs, resources.as_deref()));
        let (latest, resources) = (self.latest.clone(), Arc::new(Mutex::new(resources.map(Arc::from))));
        *self = Self { latest, generation, expected, key, resources, ..Self::default() };
        true
    }

    fn expects(&self, generation: u64) -> bool {
        generation == self.generation && self.expected > 0
    }

    fn add_part(&mut self, generation: u64, text: &str) {
        if self.expects(generation) {
            self.texts.add(text);
        }
    }

    /// Ends a list with its last part, or drops it. Returns `false` for a list
    /// of another set.
    fn finish_list(&mut self, generation: u64, last: Option<String>) -> bool {
        let is_current = self.expects(generation);
        if is_current {
            match last {
                Some(last) => {
                    self.texts.add(&last);
                    self.texts.end_list();
                }
                None => {
                    self.texts.drop_list();
                    self.key = None;
                }
            }
            self.expected -= 1;
        }
        is_current
    }

    fn build_when_complete(&mut self, shared: &Arc<Shared>) {
        if self.expected > 0 {
            return;
        }
        let (texts, resources) = (std::mem::take(&mut self.texts), lock_resources(&self.resources).take());
        let (latest, generation) = (self.latest.clone(), self.generation);
        let key = self.key.take();
        let shared = shared.clone();
        // Takes seconds with large lists; the previous engine works meanwhile.
        tokio::task::spawn_blocking(move || {
            // Without a key nothing looks at the one in the result.
            let compiled = texts.compile(&key.unwrap_or_default());
            if let Err(error) = install(&shared, &latest, generation, compiled, key, resources.as_deref()) {
                eprintln!("tipitid: the new URL rules cannot be used: {error}");
            }
            tipiti_platform::memory::trim();
        });
    }

    /// Uses the file of an earlier build if it has the same rules. Otherwise
    /// asks the core for the lists.
    fn reuse_or_ask(&self, shared: &Arc<Shared>) {
        let (latest, generation) = (self.latest.clone(), self.generation);
        let (key, resources, shared) = (self.key, self.resources.clone(), shared.clone());
        tokio::spawn(async move {
            let opener = shared.clone();
            let open = move || {
                let install = |engine| latest.install(generation, engine, &opener);
                key.is_some_and(|key| reuse(&opener.saved_rules, &key, &resources, install))
            };
            if !tokio::task::spawn_blocking(open).await.unwrap_or(false) {
                let _ = shared.link.send(ToCore::SendRules { generation }).await;
            }
        });
    }
}

/// Puts the rules of an earlier build to use. Returns `false` if there are none
/// for `key`; the resources then stay for the build.
fn reuse(
    saved: &SavedRules,
    key: &RulesKey,
    resources: &Resources,
    install: impl FnOnce(UrlEngine) -> bool,
) -> bool {
    let _in_use = saved.lock();
    let text = lock_resources(resources).clone();
    let Some((engine, file)) = saved.open(key, text.as_deref()) else { return false };
    *lock_resources(resources) = None;
    if install(engine) {
        saved.remove_others(Some(&file));
    }
    true
}

/// Puts new rules to use, from a file if possible. `key` is for the next
/// start; without one the rules are incomplete and not worth keeping.
fn install(
    shared: &Shared,
    latest: &Latest,
    generation: u64,
    compiled: CompiledRules,
    key: Option<RulesKey>,
    resources: Option<&str>,
) -> io::Result<()> {
    // An empty engine needs no file. The rules of the last one stay, because
    // the user may turn inspection on again.
    let Some(key) = key.filter(|_| compiled.rules > 0) else {
        latest.install(generation, compiled.into_engine(saved::scriptlets(), resources)?, shared);
        return Ok(());
    };
    let saved = &shared.saved_rules;
    let _in_use = saved.lock();
    if !latest.is(generation) {
        return Ok(());
    }
    let (engine, file) = saved.save(compiled, &key, resources)?;
    if latest.install(generation, engine, shared) {
        // Without a new file the old one is out of date as well, and removing
        // it may make the room that was missing.
        saved.remove_others(file.as_deref());
    } else if let Some(file) = file {
        let _ = std::fs::remove_file(file);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_is_sent_first_and_when_it_changed() {
        let mut last = None;
        let idle = Report { pid: 7, ..Report::default() };
        let busy = Report { connections: 1, ..idle.clone() };
        let sent = [&idle, &idle, &idle, &busy, &busy, &idle].map(|report| {
            match sign_of_life(&mut last, report.clone()) {
                ToCore::Status(sent) => Some(sent.connections),
                ToCore::Alive => None,
                other => panic!("expected: Status or Alive | received: {other:?}"),
            }
        });
        assert_eq!(sent, [Some(0), None, None, Some(1), None, Some(0)]);
    }

    #[test]
    fn an_older_set_that_arrives_late_is_ignored() {
        let mut pending = PendingRules::default();
        assert!(pending.begin(2, 1, "new", None));
        assert!(!pending.begin(1, 1, "old", None), "the older set replaced the newer one");
        assert!(!pending.finish_list(1, Some("/old.js".into())));
        assert!(pending.finish_list(2, Some("/new.js".into())), "the newer set lost its list");
        assert_eq!(pending.expected, 0, "a list of the older set counts for the newer one");
        assert_eq!(std::mem::take(&mut pending.texts).compile(&[0; 32]).rules, 1);
        assert!(pending.latest.is(2));
        assert!(pending.begin(3, 1, "newest", None));
    }

    #[test]
    fn reused_rules_release_the_resources_and_a_build_still_gets_them() {
        let directory = std::env::temp_dir().join(format!("tipiti-reuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let saved = SavedRules::new(directory.clone());
        let mut texts = RuleTexts::default();
        texts.add("/ad.js\n");
        let (built, file) = saved.save(texts.compile(&[1; 32]), &[1; 32], Some("[]")).unwrap();
        drop(built);
        assert!(file.is_some(), "the rules were not saved");
        for (key, is_saved) in [([2; 32], false), ([1; 32], true)] {
            let resources: Resources = Arc::new(Mutex::new(Some("[]".into())));
            let mut installed = None;
            let is_reused =
                reuse(&saved, &key, &resources, |engine| installed.replace(engine.rules).is_none());
            assert_eq!((is_reused, installed), (is_saved, is_saved.then_some(1)), "key {}", key[0]);
            let is_kept = lock_resources(&resources).is_some();
            assert_eq!(is_kept, !is_saved, "key {}: the resources are still in memory", key[0]);
        }
        let _ = std::fs::remove_dir_all(directory);
    }
}
