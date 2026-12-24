//! Connections to origin servers.

use crate::state::Shared;
use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::{Request, Response, body::Incoming, client::conn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, sync::Mutex, time::timeout};
use tokio_rustls::{TlsConnector, client::TlsStream};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Browsers accept this much; some news sites send more than 16 KB.
pub const MAX_HEADERS: u32 = 256 << 10;
const NEXT_ADDRESS_AFTER: Duration = Duration::from_millis(250);

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

/// Tries the addresses in order, starting the next one early when one is slow.
pub async fn connect(addresses: &[IpAddr], port: u16) -> io::Result<TcpStream> {
    let mut attempts = tokio::task::JoinSet::new();
    let mut remaining = addresses.iter().map(|ip| SocketAddr::new(*ip, port));
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "the name has no usable address");
    let race = async {
        loop {
            if let Some(address) = remaining.next() {
                attempts.spawn(TcpStream::connect(address));
            }
            let more = remaining.len() > 0;
            tokio::select! {
                joined = attempts.join_next() => match joined {
                    Some(Ok(Ok(stream))) => return Ok(stream),
                    Some(Ok(Err(error))) => last_error = error,
                    Some(Err(error)) => last_error = io::Error::other(error),
                    None => return Err(last_error),
                },
                () = tokio::time::sleep(NEXT_ADDRESS_AFTER), if more => {}
            }
            if attempts.is_empty() && !more {
                return Err(last_error);
            }
        }
    };
    let stream =
        timeout(CONNECT_TIMEOUT, race).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let _ = stream.set_nodelay(true);
    tipiti_platform::activity::keep_alive(&stream);
    Ok(stream)
}

/// TLS to the origin with full verification. `alpn` is what the client offered.
pub async fn connect_tls(
    shared: &Shared,
    addresses: &[IpAddr],
    port: u16,
    name: &str,
    alpn: &[Vec<u8>],
) -> io::Result<TlsStream<TcpStream>> {
    let stream = connect(addresses, port).await?;
    let mut config = shared.origin_tls.as_ref().clone();
    config.alpn_protocols = alpn.to_vec();
    let name = ServerName::try_from(name.to_owned()).map_err(io::Error::other)?;
    timeout(CONNECT_TIMEOUT, TlsConnector::from(Arc::new(config)).connect(name, stream)).await?
}

enum Sender {
    Http1(conn::http1::SendRequest<Body>),
    Http2(conn::http2::SendRequest<Body>),
}

/// How to reach the origin again when it closed an idle connection.
pub struct Target {
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub name: String,
    /// Protocols for TLS; `None` is plain HTTP.
    pub alpn: Option<Vec<Vec<u8>>>,
}

/// The origin side of one client connection.
pub struct Origin {
    target: Target,
    sender: Mutex<Option<Sender>>,
}

fn is_http2(stream: &TlsStream<TcpStream>) -> bool {
    stream.get_ref().1.alpn_protocol() == Some(b"h2")
}

async fn start(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    http2: bool,
) -> hyper::Result<Sender> {
    if http2 {
        let (sender, connection) = conn::http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(256 << 10)
            .initial_connection_window_size(1 << 20)
            .max_header_list_size(MAX_HEADERS)
            .handshake(TokioIo::new(stream))
            .await?;
        tokio::spawn(connection);
        return Ok(Sender::Http2(sender));
    }
    let (sender, connection) = conn::http1::Builder::new()
        .preserve_header_case(true)
        .max_buf_size(128 << 10)
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(connection.with_upgrades());
    Ok(Sender::Http1(sender))
}

impl Origin {
    pub fn new(target: Target) -> Self {
        Self { target, sender: Mutex::new(None) }
    }

    /// Uses a connection that is already verified.
    pub async fn with_stream(target: Target, stream: TlsStream<TcpStream>) -> hyper::Result<Self> {
        let http2 = is_http2(&stream);
        Ok(Self { target, sender: Mutex::new(Some(start(stream, http2).await?)) })
    }

    async fn reconnect(&self, shared: &Shared) -> Result<Sender, BoxError> {
        let Target { addresses, port, name, alpn } = &self.target;
        Ok(match alpn {
            None => start(connect(addresses, *port).await?, false).await?,
            Some(alpn) => {
                let stream = connect_tls(shared, addresses, *port, name, alpn).await?;
                let http2 = is_http2(&stream);
                start(stream, http2).await?
            }
        })
    }

    pub async fn send(
        &self,
        shared: &Shared,
        request: Request<Body>,
    ) -> Result<Response<Incoming>, BoxError> {
        let mut guard = self.sender.lock().await;
        let usable = match guard.as_mut() {
            Some(Sender::Http1(sender)) => sender.ready().await.is_ok(),
            Some(Sender::Http2(sender)) => sender.ready().await.is_ok(),
            None => false,
        };
        if !usable {
            *guard = Some(self.reconnect(shared).await?);
        }
        match guard.as_mut() {
            Some(Sender::Http2(sender)) => {
                let mut sender = sender.clone();
                // Streams are independent, so other requests need not wait.
                drop(guard);
                Ok(sender.send_request(request).await?)
            }
            Some(Sender::Http1(sender)) => Ok(sender.send_request(request).await?),
            None => Err("no connection to the origin".into()),
        }
    }
}
