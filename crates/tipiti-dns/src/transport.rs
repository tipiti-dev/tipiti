//! Ways to send one query to one upstream server.

mod connect;
mod https;
#[cfg(feature = "quic")]
mod quic;
mod stream;
mod udp;

pub use connect::{Connector, client_tls, connect_any};

use crate::wire::Query;
use std::{fmt, future::Future, io, pin::Pin, time::Duration};
use tipiti_protocol::config::{UpstreamDetail, UpstreamUrl};

/// Connections close after this long without a query, to free their buffers.
const IDLE: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Debug)]
pub struct TransportError(pub String);

impl TransportError {
    fn new(what: &str, error: impl fmt::Display) -> Self {
        Self(format!("{what}: {error}"))
    }
}
impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for TransportError {}
impl From<io::Error> for TransportError {
    fn from(error: io::Error) -> Self {
        Self(error.to_string())
    }
}

enum Kind {
    Udp,
    Stream(stream::Shared),
    Https(https::Shared),
    #[cfg(feature = "quic")]
    Quic(quic::Shared),
}

/// Boxed for each kind of transport: one future for all of them would reserve
/// the space of a TLS handshake for a query over UDP.
type Exchange<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, TransportError>> + Send + 'a>>;

/// One upstream server over one transport.
pub struct Transport {
    connector: Connector,
    kind: Kind,
}

impl Transport {
    pub fn new(upstream: &UpstreamDetail, resources: &connect::Resources) -> Result<Self, String> {
        let url: UpstreamUrl = upstream.url.parse()?;
        let addresses = upstream.addresses.iter().filter_map(|a| a.parse().ok()).collect();
        let kind = match url.scheme {
            "udp" => Kind::Udp,
            "tcp" | "tls" => Kind::Stream(stream::Shared::default()),
            "https" => Kind::Https(https::Shared::default()),
            #[cfg(feature = "quic")]
            "quic" => Kind::Quic(quic::Shared::default()),
            scheme => {
                return Err(format!(
                    "invalid upstream: {:?} | expected: a build with {scheme} support",
                    upstream.url
                ));
            }
        };
        Ok(Self { connector: Connector::new(url, addresses, resources), kind })
    }

    /// How long the handshake will probably take that the next query has to
    /// wait for. `None` when it can leave at once, or when nobody knows.
    pub fn expected_handshake(&self) -> Option<Duration> {
        let is_open = match &self.kind {
            Kind::Udp => true,
            Kind::Stream(shared) => shared.is_open(),
            Kind::Https(shared) => shared.is_open(),
            #[cfg(feature = "quic")]
            Kind::Quic(shared) => shared.is_open(),
        };
        if is_open { None } else { self.connector.handshake() }
    }

    /// Sends the query and returns the raw answer. Cancelling is safe.
    pub fn exchange<'a>(&'a self, query: &'a Query) -> Exchange<'a> {
        let connector = &self.connector;
        match &self.kind {
            Kind::Udp => Box::pin(udp::exchange(connector, query)),
            Kind::Stream(shared) => Box::pin(stream::exchange(connector, shared, query)),
            Kind::Https(shared) => Box::pin(https::exchange(connector, shared, query)),
            #[cfg(feature = "quic")]
            Kind::Quic(shared) => Box::pin(quic::exchange(connector, shared, query)),
        }
    }
}

pub use connect::Resources;

/// Unpredictable 64 bits.
pub fn random() -> u64 {
    use aws_lc_rs::rand::SecureRandom;
    let mut bytes = [0; 8];
    // The system generator only fails on a broken system; the counter keeps
    // ids distinct even then.
    if aws_lc_rs::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        return crate::health::mix(COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    }
    u64::from_ne_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::qtype;

    /// Thousands of queries wait at once when the internet connection fails.
    #[test]
    fn a_waiting_query_reserves_no_room_for_a_handshake() {
        const LIMIT: usize = 1024;
        let resources = Resources::new(vec![], rustls::RootCertStore::empty());
        let query = Query::new("example.com".parse().unwrap(), qtype::A);
        let mut urls = vec!["udp://127.0.0.1", "tcp://127.0.0.1", "tls://127.0.0.1", "https://127.0.0.1/"];
        if cfg!(feature = "quic") {
            urls.push("quic://127.0.0.1");
        }
        for url in urls {
            let detail = UpstreamDetail { url: url.into(), addresses: vec![], weight: 1 };
            let transport = Transport::new(&detail, &resources).unwrap();
            let size = size_of_val(&*transport.exchange(&query));
            assert!(size <= LIMIT, "{url}: {size} bytes | expected: at most {LIMIT}");
        }
    }
}
