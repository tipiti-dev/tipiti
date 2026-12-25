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
mod state;

use aws_lc_rs::hmac;
use ipc::{Bootstrap, Settings, ToCore, ToProxy};
use link::Link;
use state::Shared;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tipiti_ca::Authority;
use tipiti_filter::url::{Scriptlet, UrlEngine};
use tipiti_platform::{
    activity,
    listen::{self, Listeners},
};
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
    let listener = listen::tcp(address)?;
    let shared = shared.clone();
    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) if shared.allows(peer.ip()) => {
                    activity::keep_alive(&stream);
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
    let settings = match link::receive(&mut incoming).await {
        Ok(ToProxy::Configure(settings)) => *settings,
        Ok(_) => return Err("the core did not send settings first".into()),
        Err(error) => return Err(format!("the core closed the connection: {error}")),
    };
    let shared = Arc::new(Shared {
        settings: arc_swap::ArcSwap::from_pointee(settings),
        link: link.clone(),
        engine: arc_swap::ArcSwapOption::empty(),
        authority: arc_swap::ArcSwap::from_pointee(authority),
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
        for count in 0u64.. {
            if reporter.link.send(ToCore::Status(Box::new(reporter.report()))).await.is_err() {
                return;
            }
            // The intermediate certificate ends once a year, and this process
            // may run for longer than that.
            if count % 3600 == 3599 && reporter.authority.load().needs_renewal() {
                reporter.renew_intermediate();
            }
            tokio::time::sleep(REPORT_INTERVAL).await;
        }
    });

    let mut pending = PendingRules::default();
    loop {
        let message = match link::receive(&mut incoming).await {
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
            ToProxy::BeginRules { generation, lists, resources } => {
                pending.begin(generation, lists, resources);
                pending.build_when_complete(&shared);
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

/// Lists arrive one by one; the engine is built when all are there.
#[derive(Default)]
struct PendingRules {
    /// The latest set. Builds compare with it before they take effect, because
    /// an earlier one may finish later.
    latest: Arc<Mutex<u64>>,
    generation: u64,
    expected: usize,
    lists: Vec<String>,
    /// The parts of the list that is arriving.
    partial: String,
    resources: Option<String>,
}

impl PendingRules {
    fn begin(&mut self, generation: u64, expected: usize, resources: Option<String>) {
        *self.latest.lock().unwrap_or_else(PoisonError::into_inner) = generation;
        *self = Self { latest: self.latest.clone(), generation, expected, resources, ..Self::default() };
    }

    fn expects(&self, generation: u64) -> bool {
        generation == self.generation && self.lists.len() < self.expected
    }

    fn add_part(&mut self, generation: u64, text: &str) {
        if self.expects(generation) {
            self.partial.push_str(text);
        }
    }

    /// Ends a list with its last part, or drops it. Returns `false` for a list
    /// of another set.
    fn finish_list(&mut self, generation: u64, last: Option<String>) -> bool {
        let is_current = self.expects(generation);
        if is_current {
            let mut list = std::mem::take(&mut self.partial);
            match last {
                Some(last) if list.is_empty() => list = last,
                Some(last) => list.push_str(&last),
                None => list = String::new(),
            }
            self.lists.push(list);
        }
        is_current
    }

    fn build_when_complete(&mut self, shared: &Arc<Shared>) {
        if self.lists.len() < self.expected {
            return;
        }
        self.expected = 0;
        let (lists, resources) = (std::mem::take(&mut self.lists), self.resources.take());
        let (latest, generation) = (self.latest.clone(), self.generation);
        let shared = shared.clone();
        // Takes seconds with large lists; the previous engine works meanwhile.
        tokio::task::spawn_blocking(move || {
            let scriptlets = tipiti_rewrite::scriptlets::BUILT_IN.iter().map(|s| Scriptlet {
                name: s.name,
                aliases: s.aliases,
                source: s.source,
            });
            let engine = UrlEngine::new(lists, scriptlets, resources.as_deref());
            {
                let latest = latest.lock().unwrap_or_else(PoisonError::into_inner);
                if *latest == generation {
                    shared.engine.store(Some(Arc::new(engine)));
                }
            }
            tipiti_platform::memory::trim();
        });
    }
}
