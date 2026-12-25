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

/// Connects to one of the addresses.
pub async fn connect(addresses: &[IpAddr], port: u16) -> io::Result<TcpStream> {
    let stream = first_success(addresses, |ip| TcpStream::connect(SocketAddr::new(ip, port))).await?;
    let _ = stream.set_nodelay(true);
    tipiti_platform::activity::keep_alive(&stream);
    Ok(stream)
}

/// Tries the addresses in order, starting the next one early when one is slow.
async fn first_success<S, F>(addresses: &[IpAddr], attempt: impl Fn(IpAddr) -> F) -> io::Result<S>
where
    S: Send + 'static,
    F: Future<Output = io::Result<S>> + Send + 'static,
{
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "the name has no usable address");
    let Some((first, remaining)) = addresses.split_first() else { return Err(last_error) };
    // Almost always the only attempt, so it does without a task of its own.
    let mut first = std::pin::pin!(attempt(*first));
    let mut is_first_active = true;
    let mut others = tokio::task::JoinSet::new();
    let mut remaining = remaining.iter();
    let race = async {
        loop {
            let more = remaining.len() > 0;
            tokio::select! {
                result = &mut first, if is_first_active => match result {
                    Ok(stream) => return Ok(stream),
                    Err(error) => (is_first_active, last_error) = (false, error),
                },
                Some(joined) = others.join_next(), if !others.is_empty() => match joined {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(error)) => last_error = error,
                    Err(error) => last_error = io::Error::other(error),
                },
                () = tokio::time::sleep(NEXT_ADDRESS_AFTER), if more => {}
            }
            if let Some(address) = remaining.next() {
                others.spawn(attempt(*address));
            } else if others.is_empty() && !is_first_active {
                return Err(last_error);
            }
        }
    };
    timeout(CONNECT_TIMEOUT, race).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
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
            // Boxed, because every request would have room for a handshake otherwise.
            *guard = Some(Box::pin(self.reconnect(shared)).await?);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tokio::time::Instant;

    #[derive(Clone, Copy)]
    enum Behavior {
        Silent,
        Refuses,
        AnswersAfter(Duration),
    }
    use Behavior::*;

    /// Runs attempts on hosts that behave as told. Returns the number of the
    /// host that answered, or the error, then when each attempt started and
    /// when everything was over, in milliseconds.
    async fn race_of(hosts: &[Behavior]) -> (Result<usize, String>, Vec<u128>, u128) {
        let addresses: Vec<IpAddr> = (0..hosts.len()).map(|n| [192, 0, 2, n as u8].into()).collect();
        let (begin, started) = (Instant::now(), StdMutex::new(Vec::new()));
        let result = first_success(&addresses, |ip| {
            let number = addresses.iter().position(|a| *a == ip).unwrap();
            started.lock().unwrap().push(begin.elapsed().as_millis());
            let behavior = hosts[number];
            async move {
                match behavior {
                    Silent => std::future::pending().await,
                    Refuses => Err(io::Error::other(format!("{number} refused"))),
                    AnswersAfter(delay) => {
                        tokio::time::sleep(delay).await;
                        Ok(number)
                    }
                }
            }
        });
        let result = result.await.map_err(|error| error.to_string());
        (result, started.into_inner().unwrap(), begin.elapsed().as_millis())
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_address_delays_the_next_by_a_quarter_second() {
        let now = AnswersAfter(Duration::ZERO);
        let (result, started, _) = race_of(&[Silent, Silent, now]).await;
        assert_eq!((result, started), (Ok(2), vec![0, 250, 500]));
        // The first attempt goes on while others run.
        let slow = AnswersAfter(Duration::from_millis(400));
        let (result, started, end) = race_of(&[slow, Silent]).await;
        assert_eq!((result, started, end), (Ok(0), vec![0, 250], 400));
        // Fast enough, so nothing else is tried.
        let (result, started, _) = race_of(&[AnswersAfter(Duration::from_millis(200)), now]).await;
        assert_eq!((result, started), (Ok(0), vec![0]));
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_that_refuses_starts_the_next_at_once() {
        let now = AnswersAfter(Duration::ZERO);
        let (result, started, _) = race_of(&[Refuses, Refuses, now]).await;
        assert_eq!((result, started), (Ok(2), vec![0, 0, 0]));
        // Also while an earlier one is still silent.
        let (result, started, _) = race_of(&[Silent, Refuses, now]).await;
        assert_eq!((result, started), (Ok(2), vec![0, 250, 250]));
    }

    #[tokio::test(start_paused = true)]
    async fn failed_attempts_end_with_the_last_error_or_after_ten_seconds() {
        let (result, _, end) = race_of(&[Refuses, Refuses]).await;
        assert_eq!((result, end), (Err("1 refused".into()), 0));
        let (result, _, end) = race_of(&[Refuses]).await;
        assert_eq!((result, end), (Err("0 refused".into()), 0));
        let (result, ..) = race_of(&[]).await;
        assert_eq!(result, Err("the name has no usable address".into()));
        for hosts in [&[Silent][..], &[Silent, Refuses], &[Refuses, Silent]] {
            let (result, _, end) = race_of(hosts).await;
            assert!(result.is_err(), "{result:?} | expected: a timeout");
            assert_eq!(end, CONNECT_TIMEOUT.as_millis());
        }
    }
}
