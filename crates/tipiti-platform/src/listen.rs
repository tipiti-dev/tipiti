//! A group of listeners that can move to other addresses while running.

use crate::activity::probes;
use socket2::SockRef;
use std::{collections::BTreeMap, io, net::SocketAddr};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    task::JoinHandle,
};

/// Why an address is not being served.
#[derive(Debug)]
pub struct BindFailure {
    pub address: SocketAddr,
    pub error: io::Error,
}

/// Running listeners of one service, keyed by address.
#[derive(Default)]
pub struct Listeners {
    active: BTreeMap<SocketAddr, JoinHandle<()>>,
}

fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port()
        && a.is_ipv4() == b.is_ipv4()
        && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

async fn stop(task: JoinHandle<()>) {
    task.abort();
    // The address is free only after the task has dropped its socket.
    let _ = task.await;
}

impl Listeners {
    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.active.keys().copied()
    }

    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }

    /// Moves to exactly the `wanted` addresses. Unchanged listeners keep
    /// running, and new ones start before old ones stop whenever the system
    /// allows it. Addresses that cannot be bound are returned.
    pub async fn apply(
        &mut self,
        wanted: &[SocketAddr],
        start: impl Fn(SocketAddr) -> io::Result<JoinHandle<()>>,
    ) -> Vec<BindFailure> {
        // A finished task no longer serves its address.
        self.active.retain(|_, task| !task.is_finished());
        let mut failures = Vec::new();
        for &address in wanted {
            if self.active.contains_key(&address) {
                continue;
            }
            // Moving between a wildcard and a specific address needs the old
            // socket gone first, because both claim the same port.
            let blocking: Vec<_> = self
                .active
                .keys()
                .copied()
                .filter(|old| overlaps(*old, address) && !wanted.contains(old))
                .collect();
            for old in &blocking {
                if let Some(task) = self.active.remove(old) {
                    stop(task).await;
                }
            }
            match start(address) {
                Ok(task) => {
                    self.active.insert(address, task);
                }
                Err(error) => {
                    failures.push(BindFailure { address, error });
                    for old in blocking {
                        if let Ok(task) = start(old) {
                            self.active.insert(old, task);
                        }
                    }
                }
            }
        }
        let stale: Vec<_> = self.active.keys().copied().filter(|a| !wanted.contains(a)).collect();
        for address in stale {
            // Keep serving somewhere when nothing new could start.
            if failures.len() == wanted.len() && !wanted.is_empty() {
                break;
            }
            if let Some(task) = self.active.remove(&address) {
                stop(task).await;
            }
        }
        failures
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        self.active.values().for_each(JoinHandle::abort);
    }
}

/// Opens a TCP listener. IPv6 sockets never accept IPv4 connections.
pub fn tcp(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => {
            let socket = TcpSocket::new_v6()?;
            SockRef::from(&socket).set_only_v6(true)?;
            socket
        }
    };
    // On Unix this only skips the TIME_WAIT delay. On Windows it would let
    // another process share the port.
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(256)
}

/// Accepts connections that send small messages at once and notice a peer that
/// vanished.
pub struct ReadyListener {
    listener: TcpListener,
    /// Accepted connections have the options of the listener.
    is_inherited: bool,
}

/// `TCP_NODELAY` and keep-alive, for a connection or a listener.
fn set_options(socket: &SockRef<'_>) -> io::Result<()> {
    // One failure must not keep the other option from being set.
    let nodelay = socket.set_tcp_nodelay(true);
    socket.set_tcp_keepalive(&probes()).and(nodelay)
}

impl ReadyListener {
    /// Opens a listener like [`tcp`].
    pub fn open(address: SocketAddr) -> io::Result<Self> {
        let listener = tcp(address)?;
        // Only Linux copies all of these options to accepted connections. That
        // saves four system calls for each of them.
        let is_inherited = cfg!(target_os = "linux") && set_options(&SockRef::from(&listener)).is_ok();
        Ok(Self { listener, is_inherited })
    }

    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, peer) = self.listener.accept().await?;
        if !self.is_inherited {
            let _ = set_options(&SockRef::from(&stream));
        }
        Ok((stream, peer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::activity::{PROBE_AFTER, PROBE_INTERVAL};

    fn serve(address: SocketAddr) -> io::Result<JoinHandle<()>> {
        let listener = tcp(address)?;
        Ok(tokio::spawn(async move { while listener.accept().await.is_ok() {} }))
    }

    async fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn moves_between_specific_and_wildcard_addresses() {
        let port = free_port().await;
        let specific = SocketAddr::from(([127, 0, 0, 1], port));
        let wildcard = SocketAddr::from(([0, 0, 0, 0], port));
        let mut listeners = Listeners::default();
        for wanted in [specific, wildcard, specific] {
            assert!(listeners.apply(&[wanted], serve).await.is_empty(), "{wanted}");
            assert_eq!(listeners.addresses().collect::<Vec<_>>(), [wanted]);
            TcpStream::connect(specific).await.unwrap();
        }
        assert!(listeners.apply(&[], serve).await.is_empty());
        assert!(TcpStream::connect(specific).await.is_err());
    }

    #[tokio::test]
    async fn failed_move_keeps_the_old_listener() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old = SocketAddr::from(([127, 0, 0, 1], free_port().await));
        let mut listeners = Listeners::default();
        listeners.apply(&[old], serve).await;
        let failures = listeners.apply(&[taken.local_addr().unwrap()], serve).await;
        assert_eq!(failures.len(), 1);
        TcpStream::connect(old).await.unwrap();
    }

    #[tokio::test]
    async fn accepted_connections_have_their_options_on_every_system() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let mut listener = ReadyListener::open(address.parse().unwrap()).unwrap();
            // Without inheritance, as on other systems, the result is the same.
            for is_inherited in [listener.is_inherited, false] {
                if !is_inherited {
                    let plain = tcp(address.parse().unwrap()).unwrap();
                    listener = ReadyListener { listener: plain, is_inherited };
                }
                let target = listener.listener.local_addr().unwrap();
                let (client, accepted) = tokio::join!(TcpStream::connect(target), listener.accept());
                let (_client, (stream, _)) = (client.unwrap(), accepted.unwrap());
                let socket = SockRef::from(&stream);
                let case = format!("{address}, inherited: {is_inherited}");
                assert!(socket.tcp_nodelay().unwrap(), "{case} | small messages wait");
                assert!(socket.keepalive().unwrap(), "{case} | no keep-alive");
                // Windows does not tell the times.
                #[cfg(unix)]
                assert_eq!(
                    (socket.tcp_keepalive_time().unwrap(), socket.tcp_keepalive_interval().unwrap()),
                    (PROBE_AFTER, PROBE_INTERVAL),
                    "{case}"
                );
            }
        }
    }
}
