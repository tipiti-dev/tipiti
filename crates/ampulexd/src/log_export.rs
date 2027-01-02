//! Sends entries to a log server: syslog messages (RFC 5424) with one JSON
//! object each, over TLS (RFC 5425), TCP (RFC 6587) or UDP (RFC 5426).
//!
//! Syslog confirms nothing. Entries that were handed to the system just before
//! a connection broke can be lost, and nothing here can count them.

use crate::{fetch::Lookup, journal::unix_micros};
use ampulex_platform::{activity, lock, machine};
use ampulex_protocol::{
    api::{LogExportState, LogExportStatus, LogExportTestResult, Outcome, QueryEntry, Reason},
    log_server::{LogServer, LogTransport},
};
use rustls::{RootCertStore, pki_types::ServerName};
use serde::Serialize;
use std::{
    collections::VecDeque,
    fmt::Write as _,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UdpSocket,
    sync::mpsc,
    task::AbortHandle,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::TlsConnector;

/// Bytes of messages that may wait. About 1,500 queries.
const MAX_WAITING: usize = 512 << 10;
/// What a waiting message needs besides its text, about.
const OVERHEAD: usize = 32;
/// The longest message. More does not fit in a datagram.
const MAX_MESSAGE: usize = 60 << 10;
/// Messages are collected up to this size while the connection is busy.
const BATCH: usize = 16 << 10;
/// How long a test waits for the server to close the connection, as it does
/// when it wants a certificate from us.
const OBJECTION: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
struct Times {
    /// For looking up the name, connecting and the handshake together.
    connect: Duration,
    /// For a batch that the server does not take.
    send: Duration,
    /// The pause after a failure. Each further one doubles it.
    first_pause: Duration,
    longest_pause: Duration,
    /// After a connection of this length, pauses begin short again.
    steady: Duration,
}

const TIMES: Times = Times {
    connect: Duration::from_secs(10),
    send: Duration::from_secs(30),
    first_pause: Duration::from_secs(1),
    longest_pause: Duration::from_secs(60),
    steady: Duration::from_secs(60),
};

/// The authorities that count at this moment. Not a type parameter, which would
/// put the code for connections into the program twice.
type Roots<'a> = &'a (dyn Fn() -> RootCertStore + Send + Sync);

/// Sending to one server. It ends when this is dropped, with what still waits.
pub struct LogExport {
    server: LogServer,
    host_name: String,
    shared: Arc<Shared>,
    queue: mpsc::UnboundedSender<Box<str>>,
    task: AbortHandle,
}

#[derive(Default)]
struct Shared {
    connection: Mutex<(LogExportState, Option<String>)>,
    /// Bytes and messages that were accepted and not sent yet.
    waiting_bytes: AtomicUsize,
    waiting: AtomicU64,
    sent: AtomicU64,
    dropped: AtomicU64,
}

impl Shared {
    fn set_state(&self, state: LogExportState, error: Option<String>) {
        *lock(&self.connection) = (state, error);
    }

    /// Makes room for others, after the message was sent or given up.
    fn release(&self, message: &str) {
        self.waiting_bytes.fetch_sub(message.len() + OVERHEAD, Ordering::Relaxed);
        self.waiting.fetch_sub(1, Ordering::Relaxed);
    }
}

impl LogExport {
    /// Connects at once, so that a mistake shows before the first entry. Needs
    /// the runtime.
    pub fn start(
        server: LogServer,
        lookup: impl Lookup + Send + 'static,
        roots: impl Fn() -> RootCertStore + Send + Sync + 'static,
    ) -> Self {
        Self::start_with(server, lookup, roots, TIMES)
    }

    fn start_with(
        server: LogServer,
        lookup: impl Lookup + Send + 'static,
        roots: impl Fn() -> RootCertStore + Send + Sync + 'static,
        times: Times,
    ) -> Self {
        let shared = Arc::new(Shared::default());
        shared.set_state(LogExportState::Connecting, None);
        let (queue, receiver) = mpsc::unbounded_channel();
        let sender = Sender {
            server: server.clone(),
            shared: shared.clone(),
            queue: receiver,
            unsent: VecDeque::new(),
        };
        let task = tokio::spawn(sender.run(lookup, roots, times)).abort_handle();
        Self { server, host_name: host_name(), shared, queue, task }
    }

    pub fn server(&self) -> &LogServer {
        &self.server
    }

    /// Queues what happened at the time `micros`, and never waits. `kind` is
    /// the MSGID, by which the server tells queries from other things.
    /// `content` is asked only if there is room, and becomes a JSON object.
    pub fn send<T: Serialize>(&self, kind: &str, micros: u64, content: impl FnOnce() -> T) {
        let shared = &self.shared;
        // One message may go past the limit, so that the size does not have to
        // be known here: an outage then costs no work for each query.
        if shared.waiting_bytes.load(Ordering::Relaxed) < MAX_WAITING {
            let message = message(&self.host_name, kind, micros, &content());
            if message.len() <= MAX_MESSAGE {
                shared.waiting_bytes.fetch_add(message.len() + OVERHEAD, Ordering::Relaxed);
                shared.waiting.fetch_add(1, Ordering::Relaxed);
                // The task has the other end for as long as this exists.
                let _ = self.queue.send(message.into());
                return;
            }
        }
        shared.dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn status(&self) -> LogExportStatus {
        let (state, error) = lock(&self.shared.connection).clone();
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let Shared { sent, dropped, waiting, .. } = &*self.shared;
        LogExportStatus { state, error, sent: read(sent), dropped: read(dropped), waiting: read(waiting) }
    }

    /// What the panel says while the server does not get the entries.
    pub fn problem(&self) -> Option<String> {
        let LogExportStatus { state, error, dropped, .. } = self.status();
        (state == LogExportState::Failed).then(|| {
            let error = error.unwrap_or_default();
            format!(
                "The log server {} does not get entries: {error}; {dropped} dropped so far",
                self.server.host
            )
        })
    }
}

impl Drop for LogExport {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// This machine's name as RFC 5424 allows it, or `-`.
fn host_name() -> String {
    let name = machine::host_name().unwrap_or_default();
    let name: String = name.chars().filter(char::is_ascii_graphic).take(255).collect();
    if name.is_empty() { "-".into() } else { name }
}

/// A message in the format of RFC 5424, without what separates it from others.
fn message(host_name: &str, kind: &str, micros: u64, content: &impl Serialize) -> String {
    /// Facility `daemon` and severity `informational`.
    const PRIORITY: u8 = 3 * 8 + 6;
    let time = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1000)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let (year, month, day) = time.to_calendar_date();
    let (hour, minute, second, micro) = time.to_hms_micro();
    let month = u8::from(month);
    let id = std::process::id();
    let mut message = format!(
        "<{PRIORITY}>1 {year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micro:06}Z \
         {host_name} ampulex {id} {kind} - "
    );
    // Text that is not ASCII would need a byte order mark, which JSON parsers
    // refuse. JSON has another way to write it.
    for character in serde_json::to_string(content).unwrap_or_default().chars() {
        if character.is_ascii() {
            message.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                let _ = write!(message, "\\u{unit:04x}");
            }
        }
    }
    message
}

trait Channel: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Channel for T {}

enum Connection {
    Stream(Box<dyn Channel>),
    Datagrams(UdpSocket),
}

impl Connection {
    async fn open(server: &LogServer, lookup: &impl Lookup, roots: Roots<'_>) -> Result<Self, String> {
        let LogServer { transport, host, port } = server;
        let addresses: Vec<_> =
            lookup.addresses(host).await.into_iter().map(|ip| SocketAddr::new(ip, *port)).collect();
        if addresses.is_empty() {
            return Err(format!("cannot resolve {host}"));
        }
        if *transport == LogTransport::Udp {
            return Self::datagrams(&addresses).await.map_err(|error| error.to_string());
        }
        let stream = ampulex_dns::transport::connect_any(&addresses).await.map_err(|e| e.to_string())?;
        activity::keep_alive(&stream);
        activity::give_up_after(&stream, TIMES.send);
        if *transport == LogTransport::Tcp {
            return Ok(Self::Stream(Box::new(stream)));
        }
        let name = ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
        let tls = ampulex_dns::transport::client_tls(Arc::new(roots()), &[]);
        let stream = TlsConnector::from(Arc::new(tls)).connect(name, stream).await;
        Ok(Self::Stream(Box::new(stream.map_err(|e| format!("TLS with {host}: {e}"))?)))
    }

    /// For the first address that this machine has a route to.
    async fn datagrams(addresses: &[SocketAddr]) -> io::Result<Self> {
        let mut failure = io::ErrorKind::AddrNotAvailable.into();
        for address in addresses {
            let any = match address.ip() {
                IpAddr::V4(_) => IpAddr::from(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(_) => IpAddr::from(Ipv6Addr::UNSPECIFIED),
            };
            let socket = UdpSocket::bind((any, 0)).await?;
            match socket.connect(address).await {
                Ok(()) => return Ok(Self::Datagrams(socket)),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    /// Sends from the front of `messages`, removes what was sent and passes it
    /// to `sent`.
    async fn send(
        &mut self,
        messages: &mut VecDeque<Box<str>>,
        mut sent: impl FnMut(Box<str>),
    ) -> io::Result<()> {
        match self {
            Self::Stream(stream) => {
                let mut frames = Vec::with_capacity(messages.iter().map(|message| message.len() + 6).sum());
                for message in &*messages {
                    frames.extend_from_slice(format!("{} ", message.len()).as_bytes());
                    frames.extend_from_slice(message.as_bytes());
                }
                stream.write_all(&frames).await?;
                stream.flush().await?;
                messages.drain(..).for_each(sent);
            }
            Self::Datagrams(socket) => {
                while let Some(message) = messages.front() {
                    socket.send(message.as_bytes()).await?;
                    messages.pop_front().into_iter().for_each(&mut sent);
                }
            }
        }
        Ok(())
    }

    /// Waits until the connection ends, and says why. Log servers say nothing,
    /// so all else that arrives is ignored.
    async fn ended(&mut self) -> String {
        let mut ignored = [0; 256];
        loop {
            let received = match self {
                Self::Stream(stream) => stream.read(&mut ignored).await,
                // An empty datagram is no end.
                Self::Datagrams(socket) => socket.recv(&mut ignored).await.map(|_| 1),
            };
            match received {
                Ok(0) => return "the server closed the connection".into(),
                Ok(_) => {}
                // TLS without its own farewell, as many servers end it.
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    return "the server closed the connection".into();
                }
                Err(error) => return error.to_string(),
            }
        }
    }
}

/// The task that has the connection.
struct Sender {
    server: LogServer,
    shared: Arc<Shared>,
    queue: mpsc::UnboundedReceiver<Box<str>>,
    /// Taken out of the queue. What a broken connection may have lost goes
    /// again over the next one, so the server can get an entry twice.
    unsent: VecDeque<Box<str>>,
}

impl Sender {
    async fn run(
        mut self,
        lookup: impl Lookup,
        roots: impl Fn() -> RootCertStore + Send + Sync,
        times: Times,
    ) {
        let mut pause = times.first_pause;
        // Of sending the same messages.
        let mut failures = 0;
        loop {
            let opened = timeout(times.connect, Connection::open(&self.server, &lookup, &roots)).await;
            let error = match opened {
                Ok(Ok(mut connection)) => {
                    self.shared.set_state(LogExportState::Connected, None);
                    let since = Instant::now();
                    let error = self.deliver(&mut connection, times.send, &mut failures).await;
                    if since.elapsed() >= times.steady {
                        pause = times.first_pause;
                    }
                    error
                }
                Ok(Err(error)) => error,
                Err(_) => "the server did not answer in time".into(),
            };
            self.shared.set_state(LogExportState::Failed, Some(error));
            sleep(pause).await;
            pause = (pause * 2).min(times.longest_pause);
        }
    }

    /// Sends messages until the connection ends, and says why.
    async fn deliver(&mut self, connection: &mut Connection, limit: Duration, failures: &mut u32) -> String {
        loop {
            if self.unsent.is_empty() {
                let message = tokio::select! {
                    // First, so that nothing is sent to a server that has left.
                    biased;
                    error = connection.ended() => return error,
                    Some(message) = self.queue.recv() => message,
                };
                let mut size = message.len();
                self.unsent.push_back(message);
                while size < BATCH
                    && let Ok(message) = self.queue.try_recv()
                {
                    size += message.len();
                    self.unsent.push_back(message);
                }
            }
            let before = self.unsent.len();
            let sent = |message: Box<str>| {
                self.shared.release(&message);
                self.shared.sent.fetch_add(1, Ordering::Relaxed);
            };
            let error = match timeout(limit, connection.send(&mut self.unsent, sent)).await {
                Ok(Ok(())) => {
                    *failures = 0;
                    continue;
                }
                Ok(Err(error)) => error.to_string(),
                Err(_) => format!("the server took nothing for {} s", limit.as_secs()),
            };
            *failures = if self.unsent.len() < before { 1 } else { *failures + 1 };
            if *failures > 1 {
                self.give_up(connection);
                *failures = 0;
            }
            return error;
        }
    }

    /// Drops what two connections could not send, or it would hold up the rest
    /// for good, as when the server refuses its size.
    fn give_up(&mut self, connection: &Connection) {
        let count = match connection {
            Connection::Stream(_) => self.unsent.len(),
            Connection::Datagrams(_) => 1,
        };
        for message in self.unsent.drain(..count) {
            self.shared.release(&message);
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// An entry with every field that a query can have, for the setup of a server.
fn sample(micros: u64) -> QueryEntry {
    QueryEntry {
        id: micros,
        time: micros / 1000,
        client: "192.0.2.1".into(),
        device: Some("Test".into()),
        domain: "ads.example.com".into(),
        kind: "A".into(),
        outcome: Outcome::Blocked,
        code: "NOERROR".into(),
        duration_us: 100,
        upstream: None,
        reason: Some(Reason { lists: vec!["custom".into()], rule: "||ads.example.com^".into() }),
        url: None,
    }
}

/// Sends a made-up entry over a connection of its own, with the MSGID `test`.
pub async fn test(server: &LogServer, lookup: &impl Lookup, roots: Roots<'_>) -> LogExportTestResult {
    let micros = unix_micros();
    let message = message(&host_name(), "test", micros, &sample(micros));
    let attempt = async {
        let mut connection = Connection::open(server, lookup, roots).await?;
        let mut messages = VecDeque::from([message.as_str().into()]);
        connection.send(&mut messages, drop).await.map_err(|e| e.to_string())?;
        match timeout(OBJECTION, connection.ended()).await {
            Ok(error) => Err(error),
            Err(_) => Ok(()),
        }
    };
    let result = timeout(TIMES.connect, attempt).await;
    let error = result.unwrap_or_else(|_| Err("the server did not answer in time".into())).err();
    LogExportTestResult { ok: error.is_none(), message, error }
}

#[cfg(test)]
mod tests;
