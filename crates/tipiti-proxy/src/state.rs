//! What all connections of the proxy share.

use crate::{
    ipc::{Report, Settings},
    link::Link,
    rules::Engines,
    saved::SavedRules,
    sessions::OriginSessions,
};
use arc_swap::ArcSwap;
use aws_lc_rs::hmac;
use rustls::{ClientConfig, RootCertStore, client::Resumption};
use std::{
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};
use tipiti_ca::Authority;
use tipiti_platform::activity::Activity;
use tipiti_protocol::{
    api::CaStatus,
    config::OverLimit,
    net::{Cidr, Network, canonical, is_private},
};

/// Connections above the limit still pass, unfiltered, up to this many times it.
const HARD_LIMIT_FACTOR: u32 = 4;
/// Connections every client may have, whatever the limit for all is.
const MIN_PER_CLIENT: u32 = 16;
/// Hosts to which new connections can skip the certificates. Each needs up to
/// about 10 KB.
const ORIGIN_SESSIONS: usize = 128;
/// Phones keep push connections silent for almost half an hour.
const IDLE: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
pub struct Totals {
    pub inspected: AtomicU64,
    pub passed: AtomicU64,
    pub blocked: AtomicU64,
}

pub struct Shared {
    pub settings: ArcSwap<Settings>,
    pub link: Arc<Link>,
    pub engines: ArcSwap<Engines>,
    pub saved_rules: SavedRules,
    pub authority: ArcSwap<Authority>,
    pub ca_directory: PathBuf,
    /// Trusts only public authorities, never our own.
    pub origin_tls: Arc<ClientConfig>,
    /// Makes the paths of our own requests inside inspected pages.
    pub path_key: hmac::Key,
    pub totals: Totals,
    pub connections: AtomicU32,
    pub per_client: Mutex<HashMap<IpAddr, u32>>,
    pub failures: ArcSwap<Vec<String>>,
}

pub fn origin_tls(roots: RootCertStore) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|_| unreachable!("aws-lc-rs supports the default TLS versions"))
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = Resumption::store(Arc::new(OriginSessions::new(ORIGIN_SESSIONS)));
    Arc::new(config)
}

pub fn public_roots() -> RootCertStore {
    RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

/// 128 unpredictable bits as text.
pub fn random_token() -> String {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).expect("the system random generator must work; nonces depend on it");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A counted connection.
pub struct Slot {
    shared: Arc<Shared>,
    client: IpAddr,
    /// Over the limit: connect, but do not spend resources on filtering.
    pub unfiltered: bool,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.shared.connections.fetch_sub(1, Ordering::Relaxed);
        let mut clients = self.shared.per_client.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = clients.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.client);
            }
        }
    }
}

/// Keeps a connection counted, and knows when it was last in use. Everything
/// that outlives the first handler, such as a tunnel, holds a copy.
#[derive(Clone)]
pub struct Held {
    pub slot: Arc<Slot>,
    pub activity: Arc<Activity>,
}

impl Held {
    /// Runs `work` until it ends or the client's connection is idle too long.
    pub async fn run(self, work: impl Future<Output = ()> + Unpin) {
        self.activity.until_idle(IDLE, work).await;
    }
}

impl Shared {
    /// `None` means that the connection has to be refused.
    pub fn take_slot(self: &Arc<Self>, client: IpAddr) -> Option<Slot> {
        let settings = self.settings.load();
        let client = canonical(client);
        let of_client = {
            let mut clients = self.per_client.lock().unwrap_or_else(PoisonError::into_inner);
            let count = clients.entry(client).or_default();
            *count += 1;
            *count
        };
        let mut slot = Slot { shared: self.clone(), client, unfiltered: false };
        let before = self.connections.fetch_add(1, Ordering::Relaxed);
        // One device must not use up what the others need.
        if of_client > (settings.max_connections / 2).max(MIN_PER_CLIENT) {
            return None;
        }
        if before < settings.max_connections {
            return Some(slot);
        }
        slot.unfiltered = true;
        let within = before < settings.max_connections.saturating_mul(HARD_LIMIT_FACTOR);
        (settings.over_limit == OverLimit::Passthrough && within).then_some(slot)
    }

    /// Path of our own requests in pages of `host`. It differs for each client
    /// and host, because the page can read it: one path for all sites would
    /// let them recognize the same person.
    pub fn page_path(&self, client: IpAddr, host: &str) -> String {
        let tag = hmac::sign(&self.path_key, format!("{client} {host}").as_bytes());
        let hex = tag.as_ref()[..16].iter().fold(String::new(), |text, byte| text + &format!("{byte:02x}"));
        format!("/.well-known/{hex}")
    }

    pub fn allows(&self, client: IpAddr) -> bool {
        let settings = self.settings.load();
        let client = canonical(client);
        settings.allow.iter().filter_map(|n| n.parse().ok()).any(|network| match network {
            Network::Private => is_private(client),
            Network::OnLink => {
                client.is_loopback()
                    || settings
                        .on_link
                        .iter()
                        .filter_map(|n| n.parse::<Cidr>().ok())
                        .any(|net| net.contains(client))
            }
            Network::Any => true,
            Network::Cidr(net) => net.contains(client),
        })
    }

    pub fn report(&self) -> Report {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let authority = self.authority.load();
        let engines = self.engines.load();
        Report {
            pid: std::process::id(),
            connections: self.connections.load(Ordering::Relaxed),
            inspected: get(&self.totals.inspected),
            passed: get(&self.totals.passed),
            blocked: get(&self.totals.blocked),
            // Sets have most rules in common, so a sum would say little.
            rules: engines.iter().map(|e| e.rules).max().unwrap_or(0),
            scriptlets: engines.iter().map(|e| e.scriptlets as u32).max().unwrap_or(0),
            ca: Some(CaStatus {
                fingerprint: authority.fingerprint(),
                expires: authority.root_expires().max(0) as u64,
                intermediate_expires: authority.intermediate_expires().max(0) as u64,
                root_offline: authority.root_is_offline(),
            }),
            ca_pem: authority.root_pem(),
            failures: self.failures.load().to_vec(),
        }
    }
}
