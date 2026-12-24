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
    net::{TcpStream, tcp::OwnedReadHalf},
    sync::{mpsc, oneshot},
    time::timeout,
};

const QUEUE: usize = 1024;
/// Longer than the core needs, even when its upstreams are slow.
const DECISION_TIMEOUT: Duration = Duration::from_secs(10);

/// Sends questions and events to the core.
pub struct Link {
    outgoing: mpsc::Sender<ToCore>,
    waiting: Mutex<HashMap<u64, oneshot::Sender<Decision>>>,
    next_id: AtomicU64,
}

impl Link {
    pub async fn connect(port: u16, token: String) -> io::Result<(Arc<Self>, OwnedReadHalf)> {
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
        Ok((Arc::new(Self { outgoing, waiting: Mutex::default(), next_id: AtomicU64::new(1) }), reader))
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
        let nothing = Decision { action: Action::Pass, addresses: Vec::new() };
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

/// Reads the next message of the core.
pub async fn receive(reader: &mut OwnedReadHalf) -> io::Result<ToProxy> {
    ipc::read(reader, ipc::MAX_TO_PROXY).await
}
