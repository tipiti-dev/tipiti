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
mod rules;
mod saved;
mod sessions;
mod state;
mod upkeep;

use aws_lc_rs::hmac;
use ipc::{Bootstrap, Report, Settings, ToCore, ToProxy};
use link::Link;
use rules::RuleLoader;
use saved::SavedRules;
use state::Shared;
use std::{future::Future, io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tipiti_ca::Authority;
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
        engines: Default::default(),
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

    let rules = RuleLoader::default();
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
            ToProxy::BeginRules { generation, sets, resources } => {
                rules.begin(&shared, generation, sets, resources);
            }
            ToProxy::ListPart { generation, text } => rules.add_part(generation, &text),
            ToProxy::List { generation, text } => rules.finish_list(generation, Some(&text)),
            ToProxy::DropList { generation } => rules.finish_list(generation, None),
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
}
