//! DNS over TCP and TLS, with many queries sharing one connection.

use super::{Connector, IDLE, TransportError};
use crate::wire::{HEADER, Query};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Mutex as AsyncMutex, mpsc, oneshot},
    time::{Duration, Instant, timeout},
};

/// What an open connection waits for.
#[derive(Default)]
struct Unanswered {
    queries: HashMap<u16, oneshot::Sender<Vec<u8>>>,
    /// When the oldest query since the last answer was sent. Queries that were
    /// given up count too, because they tell the same about the connection.
    silent_since: Option<Instant>,
}

/// `None` when the connection is closed.
type Waiting = Arc<Mutex<Option<Unanswered>>>;
const QUEUE: usize = 64;
/// Ids in flight on one connection; far more than one household needs.
const MAX_PENDING: usize = 1024;
/// A connection that owes an answer for this long gets no new queries. A lost
/// path reports no error for many minutes.
const MAX_SILENCE: Duration = Duration::from_secs(5);

/// Handle to a running connection.
#[derive(Clone)]
struct Connection {
    outgoing: mpsc::Sender<Vec<u8>>,
    waiting: Waiting,
}

#[derive(Default)]
pub struct Shared {
    current: AsyncMutex<Option<Connection>>,
}

impl Shared {
    /// No while someone else connects, too: that takes just as long.
    pub fn is_open(&self) -> bool {
        self.current.try_lock().is_ok_and(|current| current.as_ref().is_some_and(Connection::is_open))
    }
}

/// Removes the entry of a cancelled query.
struct Pending<'a> {
    waiting: &'a Waiting,
    id: u16,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(waiting) = self.waiting.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
            waiting.queries.remove(&self.id);
        }
    }
}

fn framed(message: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(message.len() + 2);
    frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let length = reader.read_u16().await?;
    let mut message = vec![0; length.into()];
    reader.read_exact(&mut message).await?;
    Ok(message)
}

impl Connection {
    fn start(stream: impl AsyncRead + AsyncWrite + Send + 'static) -> Self {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (outgoing, mut queue) = mpsc::channel::<Vec<u8>>(QUEUE);
        let waiting: Waiting = Arc::new(Mutex::new(Some(Unanswered::default())));
        let shared = waiting.clone();
        tokio::spawn(async move {
            let write = async {
                // Ends after a quiet period, when the peer is gone, or when
                // the upstream itself is dropped.
                while let Ok(Some(frame)) = timeout(IDLE, queue.recv()).await {
                    if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
            };
            let read = async {
                while let Ok(message) = read_frame(&mut reader).await {
                    if message.len() < HEADER {
                        break;
                    }
                    let id = u16::from_be_bytes([message[0], message[1]]);
                    let sender =
                        shared.lock().unwrap_or_else(PoisonError::into_inner).as_mut().and_then(|waiting| {
                            let sender = waiting.queries.remove(&id);
                            waiting.silent_since = (!waiting.queries.is_empty()).then(Instant::now);
                            sender
                        });
                    if let Some(sender) = sender {
                        let _ = sender.send(message);
                    }
                }
            };
            tokio::select! { () = write => {}, () = read => {} }
            // Dropping the senders tells every waiting query to retry.
            shared.lock().unwrap_or_else(PoisonError::into_inner).take();
        });
        Self { outgoing, waiting }
    }

    fn is_open(&self) -> bool {
        let waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let is_silent = |since: Instant| since.elapsed() >= MAX_SILENCE;
        !self.outgoing.is_closed() && waiting.as_ref().is_some_and(|w| !w.silent_since.is_some_and(is_silent))
    }

    async fn exchange(&self, query: &Query, padded: bool) -> Result<Vec<u8>, TransportError> {
        let closed = || TransportError("connection closed".into());
        let (sender, receiver) = oneshot::channel();
        let id = {
            let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            let waiting = waiting.as_mut().ok_or_else(closed)?;
            if waiting.queries.len() >= MAX_PENDING {
                return Err(TransportError("too many queries on one connection".into()));
            }
            let mut id = super::random() as u16;
            while waiting.queries.contains_key(&id) {
                id = id.wrapping_add(1);
            }
            waiting.queries.insert(id, sender);
            waiting.silent_since.get_or_insert_with(Instant::now);
            id
        };
        let _pending = Pending { waiting: &self.waiting, id };
        self.outgoing.send(framed(&query.encode(id, padded))).await.map_err(|_| closed())?;
        receiver.await.map_err(|_| closed())
    }
}

pub async fn exchange(
    connector: &Connector,
    shared: &Shared,
    query: &Query,
) -> Result<Vec<u8>, TransportError> {
    let padded = connector.url.scheme == "tls";
    // A reused connection may have been closed by the server just now, which
    // says nothing about its health. Try once more on a fresh one.
    for _ in 0..2 {
        let (connection, reused) = {
            let mut current = shared.current.lock().await;
            match current.as_ref().filter(|c| c.is_open()) {
                Some(connection) => (connection.clone(), true),
                None => {
                    let connection = if padded {
                        Connection::start(Box::pin(connector.measured(connector.tls(&[b"dot"]))).await?)
                    } else {
                        Connection::start(Box::pin(connector.measured(connector.tcp())).await?)
                    };
                    *current = Some(connection.clone());
                    (connection, false)
                }
            }
        };
        match connection.exchange(query, padded).await {
            Err(_) if reused && !connection.is_open() => {}
            result => return result,
        }
    }
    Err(TransportError("connection closed".into()))
}

/// One query on a connection of its own.
pub async fn exchange_once(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    query: &Query,
) -> Result<Vec<u8>, TransportError> {
    let id = super::random() as u16;
    stream.write_all(&framed(&query.encode(id, false))).await?;
    let answer = read_frame(&mut stream).await?;
    if answer.len() < HEADER || answer[..2] != id.to_be_bytes() {
        return Err(TransportError("answer has the wrong id".into()));
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::qtype;
    use tokio::time::sleep;

    /// Sends a query and gives up after `patience`, as the resolver does.
    async fn ask(connection: &Connection, patience: Duration) -> bool {
        let query = Query::new("example.com".parse().unwrap(), qtype::A);
        timeout(patience, connection.exchange(&query, false)).await.is_ok_and(|answer| answer.is_ok())
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_stopped_answering_gets_no_new_queries() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let connection = Connection::start(near);
        // Answers the first query, then only takes them, like a lost path.
        tokio::spawn(async move {
            let query = read_frame(&mut far).await.unwrap();
            far.write_all(&framed(&query)).await.unwrap();
            while read_frame(&mut far).await.is_ok() {}
        });
        assert!(ask(&connection, MAX_SILENCE).await, "the first query is answered");
        sleep(MAX_SILENCE * 2).await;
        assert!(connection.is_open(), "a pause without queries is no silence");

        let second = Duration::from_secs(1);
        for n in 1..5 {
            assert!(!ask(&connection, second).await, "query {n} is lost");
            assert!(connection.is_open(), "too early to tell after {n} s");
        }
        assert!(!ask(&connection, second).await);
        assert!(!connection.is_open(), "still open after {MAX_SILENCE:?} without an answer");
    }

    #[tokio::test(start_paused = true)]
    async fn one_lost_query_does_not_condemn_a_connection_that_answers_others() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let connection = Connection::start(near);
        tokio::spawn(async move {
            read_frame(&mut far).await.unwrap();
            while let Ok(query) = read_frame(&mut far).await {
                far.write_all(&framed(&query)).await.unwrap();
            }
        });
        let answered = async {
            for _ in 0..10 {
                sleep(Duration::from_secs(1)).await;
                assert!(ask(&connection, MAX_SILENCE).await);
                assert!(connection.is_open(), "it just answered");
            }
        };
        let (lost, ()) = tokio::join!(ask(&connection, MAX_SILENCE * 3), answered);
        assert!(!lost, "the first query is never answered");
    }
}
