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

/// What Linux answers without IPv6 (`EAFNOSUPPORT`), which has no [`io::ErrorKind`].
const NO_ADDRESS_FAMILY: i32 = 97;

impl BindFailure {
    /// Whether an address that only stands for "IPv6, too" does not exist
    /// because IPv6 is off: `localhost` includes `::1`, and `::` stands for all.
    /// A specific address that is missing is a failure like any other.
    pub fn is_missing_loopback(&self) -> bool {
        let is_missing =
            matches!(self.error.kind(), io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported)
                || self.error.raw_os_error() == Some(NO_ADDRESS_FAMILY);
        let ip = self.address.ip();
        self.address.is_ipv6() && (ip.is_loopback() || ip.is_unspecified()) && is_missing
    }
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

    /// Stops the listeners that are not `wanted` any more and hold a port that
    /// other listeners have `claimed`, so that those can take it.
    async fn release(&mut self, wanted: &[SocketAddr], claimed: &[SocketAddr]) {
        let is_given_up =
            |old: &SocketAddr| !wanted.contains(old) && claimed.iter().any(|new| overlaps(*old, *new));
        let given_up: Vec<_> = self.active.keys().copied().filter(is_given_up).collect();
        for address in given_up {
            if let Some(task) = self.active.remove(&address) {
                stop(task).await;
            }
        }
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

/// Frees the ports that pass from one group of listeners to another, before any
/// group moves to the addresses it wants: two services can exchange their ports
/// in one change.
pub async fn release_claimed<const N: usize>(mut groups: [(&mut Listeners, &[SocketAddr]); N]) {
    let wanted: [&[SocketAddr]; N] = std::array::from_fn(|n| groups[n].1);
    for (n, (listeners, own)) in groups.iter_mut().enumerate() {
        let others = wanted.iter().enumerate().filter(|(other, _)| *other != n);
        let claimed: Vec<_> = others.flat_map(|(_, addresses)| addresses.iter().copied()).collect();
        listeners.release(own, &claimed).await;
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
    use crate::test_ports::free_port;
    use std::time::{Duration, Instant};

    /// How long a program that another test starts may hold our sockets. Until
    /// it runs, it has a copy of each, and their ports stay in use.
    const COPIES_GONE: Duration = Duration::from_secs(2);

    /// Asks again until it is so, or no copy can be the reason any more.
    fn is_soon(mut is_so: impl FnMut() -> bool) -> bool {
        let started = Instant::now();
        while !is_so() {
            if started.elapsed() > COPIES_GONE {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        true
    }

    /// Opens a listener whose port may have been ours a moment ago.
    fn reopened(address: SocketAddr) -> io::Result<TcpListener> {
        let mut result = tcp(address);
        let is_in_use =
            |result: &io::Result<_>| result.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::AddrInUse);
        is_soon(|| {
            if is_in_use(&result) {
                result = tcp(address);
            }
            !is_in_use(&result)
        });
        result
    }

    fn serve(address: SocketAddr) -> io::Result<JoinHandle<()>> {
        let listener = reopened(address)?;
        Ok(tokio::spawn(async move { while listener.accept().await.is_ok() {} }))
    }

    #[test]
    fn only_a_loopback_that_ipv6_would_add_can_be_missing() {
        use io::ErrorKind::{AddrInUse, AddrNotAvailable, Unsupported};
        let failed = |address: &str, error: io::Error| {
            BindFailure { address: address.parse().unwrap(), error }.is_missing_loopback()
        };
        for (address, error, expected) in [
            ("[::1]:53", io::Error::from(AddrNotAvailable), true),
            ("[::]:53", io::Error::from(Unsupported), true),
            ("[::1]:53", io::Error::from_raw_os_error(NO_ADDRESS_FAMILY), true),
            ("[::1]:53", io::Error::from(AddrInUse), false),
            ("127.0.0.1:53", io::Error::from(AddrNotAvailable), false),
            ("[fd00::1]:53", io::Error::from(AddrNotAvailable), false),
            ("[fd00::1]:53", io::Error::from_raw_os_error(NO_ADDRESS_FAMILY), false),
        ] {
            let case = format!("{address}: {error}");
            assert_eq!(failed(address, error), expected, "ignored, {case}");
        }
    }

    #[tokio::test]
    async fn moves_between_specific_and_wildcard_addresses() {
        let port = free_port();
        let specific = SocketAddr::from(([127, 0, 0, 1], port));
        let wildcard = SocketAddr::from(([0, 0, 0, 0], port));
        let mut listeners = Listeners::default();
        for wanted in [specific, wildcard, specific] {
            assert!(listeners.apply(&[wanted], serve).await.is_empty(), "{wanted}");
            assert_eq!(listeners.addresses().collect::<Vec<_>>(), [wanted]);
            TcpStream::connect(specific).await.unwrap();
        }
        assert!(listeners.apply(&[], serve).await.is_empty());
        assert!(is_soon(|| std::net::TcpStream::connect(specific).is_err()), "{specific} still listens");
    }

    #[tokio::test]
    async fn gives_up_only_the_ports_that_others_take_over() {
        let port = free_port();
        let old = SocketAddr::from(([127, 0, 0, 1], port));
        let wildcard = SocketAddr::from(([0, 0, 0, 0], port));
        let mut listeners = Listeners::default();
        listeners.apply(&[old], serve).await;
        // Still wanted here, or nobody else's port.
        listeners.release(&[old], &[wildcard]).await;
        listeners.release(&[], &[SocketAddr::from(([127, 0, 0, 2], port))]).await;
        assert_eq!(listeners.addresses().collect::<Vec<_>>(), [old]);
        listeners.release(&[], &[wildcard]).await;
        assert!(listeners.is_empty());
        reopened(wildcard).unwrap();
    }

    #[tokio::test]
    async fn groups_can_exchange_their_ports() {
        let address = || SocketAddr::from(([127, 0, 0, 1], free_port()));
        let (one, two) = (address(), address());
        let (mut first, mut second) = (Listeners::default(), Listeners::default());
        assert!(first.apply(&[one], serve).await.is_empty());
        assert!(second.apply(&[two], serve).await.is_empty());
        release_claimed([(&mut first, &[two]), (&mut second, &[one])]).await;
        for (listeners, wanted) in [(&mut first, two), (&mut second, one)] {
            let failures = listeners.apply(&[wanted], serve).await;
            assert!(failures.is_empty(), "{wanted}: {failures:?} | expected: the port to be free");
            assert_eq!(listeners.addresses().collect::<Vec<_>>(), [wanted]);
        }
    }

    #[tokio::test]
    async fn failed_move_keeps_the_old_listener() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old = SocketAddr::from(([127, 0, 0, 1], free_port()));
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
