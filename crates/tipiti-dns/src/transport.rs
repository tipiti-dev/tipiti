//! Ways to send one query to one upstream server.

mod connect;
mod https;
#[cfg(feature = "quic")]
mod quic;
mod stream;
mod udp;

pub use connect::{Connector, client_tls, connect_any};

use crate::wire::Query;
use std::{fmt, io, time::Duration};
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

    /// Sends the query and returns the raw answer. Cancelling is safe.
    pub async fn exchange(&self, query: &Query) -> Result<Vec<u8>, TransportError> {
        let connector = &self.connector;
        match &self.kind {
            Kind::Udp => udp::exchange(connector, query).await,
            Kind::Stream(shared) => stream::exchange(connector, shared, query).await,
            Kind::Https(shared) => https::exchange(connector, shared, query).await,
            #[cfg(feature = "quic")]
            Kind::Quic(shared) => quic::exchange(connector, shared, query).await,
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
