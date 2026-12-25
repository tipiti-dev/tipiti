//! TLS sessions of origins, so that new connections skip the certificates.
//!
//! rustls has a store as well, but it reserves 8 tickets for each host and
//! forgets hosts in the order in which they came, however often they are used.
//! A page can need dozens of hosts.

use rustls::{
    NamedGroup,
    client::{ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue},
    pki_types::ServerName,
};
use std::{
    fmt,
    sync::{Mutex, PoisonError},
};

/// Browsers open up to six connections to a host without HTTP/2 at once, and a
/// ticket works for one of them.
const MAX_TICKETS: usize = 8;
/// The tickets of all hosts together, for each host that fits in. Servers send
/// two for each connection, and a ticket can hold a certificate chain of its own.
const AVERAGE_TICKETS: usize = 2;

struct Host {
    name: ServerName<'static>,
    group: Option<NamedGroup>,
    tls12: Option<Tls12ClientSessionValue>,
    /// The newest is at the end.
    tls13: Vec<Tls13ClientSessionValue>,
}

pub struct OriginSessions {
    /// The host that was used last is at the end.
    hosts: Mutex<Vec<Host>>,
    max_hosts: usize,
}

impl OriginSessions {
    pub fn new(max_hosts: usize) -> Self {
        Self { hosts: Mutex::default(), max_hosts }
    }

    /// Looks up a host, which counts as a use of it.
    fn find<T>(&self, name: &ServerName<'_>, get: impl FnOnce(&mut Host) -> Option<T>) -> Option<T> {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        let index = hosts.iter().rposition(|host| host.name == *name)?;
        hosts[index..].rotate_left(1);
        hosts.last_mut().and_then(get)
    }

    /// Changes a host, which takes the place of the least recently used one if
    /// it is new.
    fn change(&self, name: ServerName<'static>, change: impl FnOnce(&mut Host)) {
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        let mut host = match hosts.iter().rposition(|host| host.name == name) {
            Some(index) => hosts.remove(index),
            None => {
                if hosts.len() >= self.max_hosts {
                    hosts.remove(0);
                }
                Host { name, group: None, tls12: None, tls13: Vec::new() }
            }
        };
        change(&mut host);
        hosts.push(host);
        let tickets: usize = hosts.iter().map(|host| host.tls13.len()).sum();
        if tickets > self.max_hosts * AVERAGE_TICKETS
            && let Some(host) = hosts.iter_mut().max_by_key(|host| host.tls13.len())
        {
            host.tls13.remove(0);
        }
    }
}

impl ClientSessionStore for OriginSessions {
    fn set_kx_hint(&self, name: ServerName<'static>, group: NamedGroup) {
        self.change(name, |host| host.group = Some(group));
    }

    fn kx_hint(&self, name: &ServerName<'_>) -> Option<NamedGroup> {
        self.find(name, |host| host.group)
    }

    fn set_tls12_session(&self, name: ServerName<'static>, session: Tls12ClientSessionValue) {
        self.change(name, |host| host.tls12 = Some(session));
    }

    fn tls12_session(&self, name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.find(name, |host| host.tls12.clone())
    }

    fn remove_tls12_session(&self, name: &ServerName<'static>) {
        self.find(name, |host| host.tls12.take());
    }

    fn insert_tls13_ticket(&self, name: ServerName<'static>, ticket: Tls13ClientSessionValue) {
        self.change(name, |host| {
            if host.tls13.len() >= MAX_TICKETS {
                host.tls13.remove(0);
            }
            host.tls13.push(ticket);
        });
    }

    /// Removes the ticket, because using it twice would let observers link the
    /// connections.
    fn take_tls13_ticket(&self, name: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.find(name, |host| host.tls13.pop())
    }
}

impl fmt::Debug for OriginSessions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Sessions are secret.
        formatter.write_str("OriginSessions")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
    use rustls::{
        ClientConfig, ClientConnection, HandshakeKind, RootCertStore, ServerConfig, ServerConnection,
        SupportedProtocolVersion,
        client::Resumption,
        pki_types::PrivateKeyDer,
        version::{TLS12, TLS13},
    };
    use std::sync::Arc;

    const HOSTS: usize = 5;

    /// Origins below `site.example` with one certificate for all.
    struct FakeOrigin {
        server: ServerConfig,
        client: Arc<ClientConfig>,
    }

    impl FakeOrigin {
        fn new(version: &'static SupportedProtocolVersion) -> Self {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let certificate =
                CertificateParams::new(vec!["*.site.example".to_owned()]).unwrap().self_signed(&key).unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(certificate.der().clone()).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut server = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![certificate.der().clone()],
                    PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                )
                .unwrap();
            server.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().unwrap();
            let mut client = Arc::unwrap_or_clone(crate::state::origin_tls(roots));
            client.resumption = Resumption::store(Arc::new(OriginSessions::new(HOSTS)));
            Self { server, client: Arc::new(client) }
        }

        /// Connects in memory. The server sends `tickets` if it speaks TLS 1.3.
        fn connect(&self, name: &str, tickets: usize) -> HandshakeKind {
            let mut server = self.server.clone();
            server.send_tls13_tickets = tickets;
            let mut server = ServerConnection::new(Arc::new(server)).unwrap();
            let name = ServerName::try_from(name.to_owned()).unwrap();
            let mut client = ClientConnection::new(self.client.clone(), name).unwrap();
            while client.wants_write() || server.wants_write() {
                let mut bytes = Vec::new();
                while client.wants_write() {
                    client.write_tls(&mut bytes).unwrap();
                }
                let mut rest = &bytes[..];
                while !rest.is_empty() {
                    server.read_tls(&mut rest).unwrap();
                    server.process_new_packets().unwrap();
                }
                bytes.clear();
                while server.wants_write() {
                    server.write_tls(&mut bytes).unwrap();
                }
                let mut rest = &bytes[..];
                while !rest.is_empty() {
                    client.read_tls(&mut rest).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
            client.handshake_kind().expect("a complete handshake")
        }
    }

    #[test]
    fn many_hosts_resume_and_the_least_recently_used_is_forgotten() {
        let names: Vec<String> = (0..=HOSTS).map(|n| format!("host{n}.site.example")).collect();
        for version in [&TLS12, &TLS13] {
            let origin = FakeOrigin::new(version);
            for (round, expected) in [HandshakeKind::Full, HandshakeKind::Resumed].into_iter().enumerate() {
                for name in &names[..HOSTS] {
                    assert_eq!(origin.connect(name, 2), expected, "{version:?}, round {round}, {name}");
                }
            }
            // Host 0 came first but is used again, so host 1 has to go.
            for (index, expected) in [
                (0, HandshakeKind::Resumed),
                (HOSTS, HandshakeKind::Full),
                (0, HandshakeKind::Resumed),
                (2, HandshakeKind::Resumed),
                (1, HandshakeKind::Full),
            ] {
                let kind = origin.connect(&names[index], 2);
                assert_eq!(kind, expected, "{version:?}, after one host too many, {}", names[index]);
            }
        }
    }

    #[test]
    fn tickets_are_limited_and_work_once() {
        let names: Vec<String> = (0..HOSTS).map(|n| format!("host{n}.site.example")).collect();
        // All hosts together get as many tickets as if each had two.
        // Fewer hosts share them evenly.
        for (hosts, expected) in [(1, vec![8]), (2, vec![5, 5]), (HOSTS, vec![2; HOSTS])] {
            let origin = FakeOrigin::new(&TLS13);
            for name in &names[..hosts] {
                assert_eq!(origin.connect(name, MAX_TICKETS + 3), HandshakeKind::Full);
            }
            let resumes = |name: &String| origin.connect(name, 0) == HandshakeKind::Resumed;
            let received: Vec<usize> =
                names[..hosts].iter().map(|name| (0..100).take_while(|_| resumes(name)).count()).collect();
            assert_eq!(received, expected, "connections to each of {hosts} hosts that resumed");
        }
    }
}
