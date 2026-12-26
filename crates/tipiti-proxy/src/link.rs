//! The proxy's side of the connection to the core.

use crate::ipc::{self, Action, Decision, ToCore, ToProxy};
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::BufReader,
    net::{TcpStream, tcp::OwnedReadHalf},
    sync::{mpsc, oneshot},
    time::timeout,
};

const QUEUE: usize = 1024;
/// Longer than the core needs, even when its upstreams are slow.
const DECISION_TIMEOUT: Duration = Duration::from_secs(10);

/// The messages of the core.
pub type Incoming = BufReader<OwnedReadHalf>;

/// Sends questions and events to the core.
pub struct Link {
    outgoing: mpsc::Sender<ToCore>,
    waiting: Mutex<HashMap<u64, oneshot::Sender<Decision>>>,
    next_id: AtomicU64,
}

impl Link {
    pub async fn connect(port: u16, token: String) -> io::Result<(Arc<Self>, Incoming)> {
        let stream = TcpStream::connect(("127.0.0.1", port)).await?;
        stream.set_nodelay(true)?;
        let (reader, mut writer) = stream.into_split();
        ipc::write(&mut writer, &ToCore::Hello { token }).await?;
        let (outgoing, mut queue) = mpsc::channel(QUEUE);
        tokio::spawn(async move {
            while let Some(message) = queue.recv().await {
                if ipc::write(&mut writer, &message).await.is_err() {
                    return;
                }
            }
        });
        Ok((
            Arc::new(Self { outgoing, waiting: Mutex::default(), next_id: AtomicU64::new(1) }),
            ipc::buffered(reader),
        ))
    }

    /// Asks the core about a connection. Without an answer nothing is
    /// inspected, and nothing can be reached either.
    pub async fn ask(
        &self,
        client: IpAddr,
        host: &str,
        resolve: bool,
        filter: bool,
        secure: bool,
    ) -> Decision {
        let nothing = Decision { action: Action::Pass, addresses: Vec::new(), lists: None };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = oneshot::channel();
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner).insert(id, sender);
        let question = ToCore::Ask { id, client, host: host.into(), resolve, filter, secure };
        let answer = async {
            self.outgoing.send(question).await.ok()?;
            receiver.await.ok()
        };
        let decision = timeout(DECISION_TIMEOUT, answer).await.ok().flatten();
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        decision.unwrap_or(nothing)
    }

    pub fn answer(&self, id: u64, decision: Decision) {
        let waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        if let Some(sender) = waiting {
            let _ = sender.send(decision);
        }
    }

    /// Reports an event; drops it when the core is far behind.
    pub fn tell(&self, message: ToCore) {
        let _ = self.outgoing.try_send(message);
    }

    /// Fails when the core is gone.
    pub async fn send(&self, message: ToCore) -> Result<(), ()> {
        self.outgoing.send(message).await.map_err(|_| ())
    }
}

/// Reads the next message of the core. Fails when the core is gone.
pub async fn receive(link: &Link, reader: &mut Incoming) -> io::Result<ToProxy> {
    tokio::select! {
        message = ipc::read(reader, ipc::MAX_TO_PROXY) => message,
        // The writer ends when the core is gone, and closes its half of the
        // socket. On Windows the other half can then wait forever, while the
        // system goes on calling it ready, which costs two CPU cores.
        () = link.outgoing.closed() => Err(io::ErrorKind::BrokenPipe.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// On Windows this waited forever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn receiving_ends_after_the_writer_has_ended() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (link, mut reader) = Link::connect(port, "token".into()).await.unwrap();
        let pause = Duration::from_millis(50);
        // The proxy has waited for messages before.
        assert!(timeout(pause, receive(&link, &mut reader)).await.is_err(), "nobody sent a message");
        // Closing with unread data resets the connection, like a killed core.
        let (core, _) = listener.accept().await.unwrap();
        core.readable().await.unwrap();
        drop(core);
        // The proxy is busy and does not read, but its reports go on.
        let lost = async {
            while link.send(ToCore::Fatal("report".into())).await.is_ok() {
                tokio::time::sleep(pause).await;
            }
            tokio::time::sleep(pause).await;
        };
        timeout(Duration::from_secs(10), lost).await.expect("the writer notices the lost connection");
        let received = timeout(Duration::from_secs(5), receive(&link, &mut reader)).await;
        assert!(received.expect("reading ends as well").is_err(), "nobody sent a message");
    }
}
