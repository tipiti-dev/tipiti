use super::{CONNECT_TIMEOUT, TransportError, udp};
use crate::wire::{Answer, Name, Query, TtlLimits, qtype};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tipiti_protocol::config::UpstreamUrl;
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{TlsConnector, client::TlsStream};

/// Next address when the previous one has not connected yet.
const NEXT_ADDRESS_AFTER: Duration = Duration::from_millis(250);
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(2);

/// Shared by all transports of a configuration.
#[derive(Clone)]
pub struct Resources {
    pub bootstrap: Arc<[SocketAddr]>,
    pub tls: Arc<ClientConfig>,
    /// QUIC needs TLS 1.3 only, so it has its own configuration.
    #[cfg(feature = "quic")]
    pub quic: quinn::ClientConfig,
}

impl Resources {
    pub fn new(bootstrap: Vec<SocketAddr>, roots: RootCertStore) -> Self {
        let roots = Arc::new(roots);
        Self {
            bootstrap: bootstrap.into(),
            #[cfg(feature = "quic")]
            quic: super::quic::client_config(roots.clone()),
            tls: Arc::new(client_tls(roots, &[])),
        }
    }

    /// Certificate authorities trusted by Mozilla, built into the binary so
    /// that routers without a certificate store work too.
    pub fn public_roots() -> RootCertStore {
        RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
    }
}

/// TLS client settings with a small session cache.
pub fn client_tls(roots: Arc<RootCertStore>, alpn: &[&[u8]]) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|_| unreachable!("aws-lc-rs supports the default TLS versions"))
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.resumption = rustls::client::Resumption::in_memory_sessions(16);
    config
}

struct Resolved {
    addresses: Vec<IpAddr>,
    expires: Instant,
}

/// Finds the addresses of an upstream and connects to them.
pub struct Connector {
    pub url: UpstreamUrl,
    pinned: Vec<IpAddr>,
    resolved: Mutex<Option<Resolved>>,
    /// Microseconds that the last handshake took; 0 before the first.
    handshake_us: AtomicU32,
    resources: Resources,
}

impl Connector {
    pub fn new(url: UpstreamUrl, mut pinned: Vec<IpAddr>, resources: &Resources) -> Self {
        if let Ok(ip) = url.host.parse() {
            pinned = vec![ip];
        }
        let resources = resources.clone();
        Self { url, pinned, resolved: Mutex::new(None), handshake_us: AtomicU32::new(0), resources }
    }

    /// How long the last handshake took.
    pub fn handshake(&self) -> Option<Duration> {
        match self.handshake_us.load(Ordering::Relaxed) {
            0 => None,
            micros => Some(Duration::from_micros(micros.into())),
        }
    }

    /// Runs `connect` and remembers how long it took. Finding the address is
    /// rare and may be slow, so it happens before.
    pub async fn measured<T>(
        &self,
        connect: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        self.addresses().await?;
        let started = Instant::now();
        let connection = connect.await?;
        let micros = started.elapsed().as_micros().clamp(1, u32::MAX.into()) as u32;
        self.handshake_us.store(micros, Ordering::Relaxed);
        Ok(connection)
    }

    #[cfg(feature = "quic")]
    pub fn quic_config(&self) -> quinn::ClientConfig {
        self.resources.quic.clone()
    }

    pub async fn addresses(&self) -> Result<Vec<SocketAddr>, TransportError> {
        let port = self.url.port;
        let with_port = |list: &[IpAddr]| list.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
        if !self.pinned.is_empty() {
            return Ok(with_port(&self.pinned));
        }
        let old = {
            let resolved = self.resolved.lock().unwrap_or_else(PoisonError::into_inner);
            match &*resolved {
                Some(r) if r.expires > Instant::now() => return Ok(with_port(&r.addresses)),
                Some(r) => with_port(&r.addresses),
                None => Vec::new(),
            }
        };
        // Rare, and large: every waiting query would reserve the space.
        match Box::pin(self.bootstrap()).await {
            Ok((addresses, ttl)) => {
                let found = with_port(&addresses);
                let expires = Instant::now() + Duration::from_secs(ttl.clamp(300, 86_400).into());
                *self.resolved.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(Resolved { addresses, expires });
                Ok(found)
            }
            // Addresses of DNS providers rarely change; old ones beat none.
            Err(_) if !old.is_empty() => Ok(old),
            Err(error) => Err(error),
        }
    }

    /// Asks the bootstrap servers in turn. The answer is only a hint: TLS
    /// still proves that the server is the right one.
    async fn bootstrap(&self) -> Result<(Vec<IpAddr>, u32), TransportError> {
        let name: Name = self.url.host.parse().map_err(|e| TransportError::new("bootstrap", e))?;
        let limits = TtlLimits { min: 0, max: 86_400, negative: 60 };
        let ask = |server: SocketAddr, qtype: u16| async move {
            let query = Query::new(name, qtype);
            let raw = timeout(BOOTSTRAP_TIMEOUT, udp::exchange_with(server, &query)).await.ok()?.ok()?;
            Answer::parse(&raw, &query, limits).ok()
        };
        for &server in self.resources.bootstrap.iter() {
            let (v4, v6) = tokio::join!(ask(server, qtype::A), ask(server, qtype::AAAA));
            let ttl =
                [&v4, &v6].into_iter().flatten().filter(|a| a.ttl > 0).map(|a| a.ttl).min().unwrap_or(0);
            let addresses: Vec<_> = [v4, v6].into_iter().flatten().flat_map(|a| a.addresses()).collect();
            if !addresses.is_empty() {
                return Ok((addresses, ttl));
            }
        }
        Err(TransportError(format!("bootstrap found no address for {:?}", self.url.host)))
    }

    pub fn server_name(&self) -> Result<ServerName<'static>, TransportError> {
        ServerName::try_from(self.url.host.clone()).map_err(|e| TransportError::new("server name", e))
    }

    pub async fn tcp(&self) -> Result<TcpStream, TransportError> {
        let addresses = self.addresses().await?;
        let stream = timeout(CONNECT_TIMEOUT, connect_any(&addresses))
            .await
            .map_err(|_| TransportError("connection timed out".into()))??;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    pub async fn tls(&self, alpn: &[&[u8]]) -> Result<TlsStream<TcpStream>, TransportError> {
        let stream = self.tcp().await?;
        let mut config = ClientConfig::clone(&self.resources.tls);
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let handshake = TlsConnector::from(Arc::new(config)).connect(self.server_name()?, stream);
        timeout(CONNECT_TIMEOUT, handshake)
            .await
            .map_err(|_| TransportError("TLS handshake timed out".into()))?
            .map_err(|e| TransportError::new("TLS", e))
    }
}

/// Tries addresses in order, starting the next one early when one is slow.
pub async fn connect_any(addresses: &[SocketAddr]) -> Result<TcpStream, TransportError> {
    let mut attempts = tokio::task::JoinSet::new();
    let mut remaining = addresses.iter().copied();
    let mut last_error = TransportError("no address to connect to".into());
    loop {
        let next = remaining.next();
        if let Some(address) = next {
            attempts.spawn(async move {
                TcpStream::connect(address).await.map_err(|e| TransportError::new(&address.to_string(), e))
            });
        }
        let waiting = remaining.len() > 0;
        tokio::select! {
            joined = attempts.join_next() => match joined {
                Some(Ok(Ok(stream))) => return Ok(stream),
                Some(Ok(Err(error))) => last_error = error,
                Some(Err(error)) => last_error = TransportError::new("connect", error),
                None => return Err(last_error),
            },
            () = tokio::time::sleep(NEXT_ADDRESS_AFTER), if waiting => {}
        }
        if attempts.is_empty() && !waiting {
            return Err(last_error);
        }
    }
}
