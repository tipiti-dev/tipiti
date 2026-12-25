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
    time::timeout,
};

type Waiting = Arc<Mutex<Option<HashMap<u16, oneshot::Sender<Vec<u8>>>>>>;
const QUEUE: usize = 64;
/// Ids in flight on one connection; far more than one household needs.
const MAX_PENDING: usize = 1024;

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
            waiting.remove(&self.id);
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
        let waiting: Waiting = Arc::new(Mutex::new(Some(HashMap::new())));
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
                    let sender = shared
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .as_mut()
                        .and_then(|waiting| waiting.remove(&id));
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
        !self.outgoing.is_closed() && self.waiting.lock().unwrap_or_else(PoisonError::into_inner).is_some()
    }

    async fn exchange(&self, query: &Query, padded: bool) -> Result<Vec<u8>, TransportError> {
        let closed = || TransportError("connection closed".into());
        let (sender, receiver) = oneshot::channel();
        let id = {
            let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            let waiting = waiting.as_mut().ok_or_else(closed)?;
            if waiting.len() >= MAX_PENDING {
                return Err(TransportError("too many queries on one connection".into()));
            }
            let mut id = super::random() as u16;
            while waiting.contains_key(&id) {
                id = id.wrapping_add(1);
            }
            waiting.insert(id, sender);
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
