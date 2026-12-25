//! UDP sockets for servers. Datagrams arrive in batches, and replies leave
//! from the address the query was sent to, even on wildcard sockets.

use quinn_udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSockRef, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr, UdpSocket},
};

/// Queries are small; anything longer than this is not a DNS query.
pub const DATAGRAM: usize = 1536;
const BATCH: usize = if BATCH_SIZE < 16 { BATCH_SIZE } else { 16 };
/// Room for a burst from a whole household while the task is busy.
const SOCKET_BUFFER: usize = 512 << 10;

/// A socket that the runtime watches only for arriving datagrams. The system
/// reports a socket as writable again after every datagram it sends, and each
/// report would wake the daemon for nothing.
#[cfg(unix)]
type Arrivals = tokio::io::unix::AsyncFd<UdpSocket>;

#[cfg(unix)]
fn watch_arrivals(socket: UdpSocket) -> io::Result<Arrivals> {
    // SAFETY: a `UdpSocket` keeps its descriptor open and never changes it.
    let watched = unsafe { Arrivals::register_with_interest(socket, tokio::io::Interest::READABLE) };
    Ok(watched?)
}

#[cfg(unix)]
struct Watched(Arrivals);

#[cfg(unix)]
impl Watched {
    fn new(socket: UdpSocket) -> io::Result<Self> {
        watch_arrivals(socket).map(Self)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().local_addr()
    }

    /// Calls `receive`, which takes up to `BATCH` datagrams, once some may be there.
    async fn receive(
        &self,
        mut receive: impl FnMut(UdpSockRef<'_>) -> io::Result<usize>,
    ) -> io::Result<usize> {
        // Readiness is no part of the task's budget. Without this, a flood of
        // full batches would keep the other tasks of the thread waiting.
        tokio::task::consume_budget().await;
        loop {
            let mut ready = self.0.readable().await?;
            let received = receive(self.0.get_ref().into());
            // Fewer than there was room for means that the queue was empty, so
            // no second call has to find that out. This clears only what was
            // seen before the call: a datagram that came since is still reported.
            match received {
                Ok(count) if count < BATCH => ready.clear_ready(),
                Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ready.clear_ready();
                    continue;
                }
                _ => {}
            }
            return received;
        }
    }

    fn try_send(&self, send: impl FnOnce(UdpSockRef<'_>) -> io::Result<()>) -> io::Result<()> {
        send(self.0.get_ref().into())
    }

    async fn send(&self, mut send: impl FnMut(UdpSockRef<'_>) -> io::Result<()>) -> io::Result<()> {
        send_patiently(|| send(self.0.get_ref().into())).await
    }
}

/// Tries again a few times when the send buffer is full. Nothing reports that
/// there is room again, and only a flood fills the buffer.
#[cfg(any(unix, test))]
async fn send_patiently(mut send: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    for pause in [1, 5, 25] {
        match send() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
            }
            sent => return sent,
        }
    }
    send()
}

#[cfg(not(unix))]
struct Watched(tokio::net::UdpSocket);

#[cfg(not(unix))]
impl Watched {
    fn new(socket: UdpSocket) -> io::Result<Self> {
        tokio::net::UdpSocket::from_std(socket).map(Self)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    async fn receive(
        &self,
        mut receive: impl FnMut(UdpSockRef<'_>) -> io::Result<usize>,
    ) -> io::Result<usize> {
        self.0.async_io(tokio::io::Interest::READABLE, || receive((&self.0).into())).await
    }

    fn try_send(&self, send: impl FnOnce(UdpSockRef<'_>) -> io::Result<()>) -> io::Result<()> {
        self.0.try_io(tokio::io::Interest::WRITABLE, || send((&self.0).into()))
    }

    async fn send(&self, mut send: impl FnMut(UdpSockRef<'_>) -> io::Result<()>) -> io::Result<()> {
        self.0.async_io(tokio::io::Interest::WRITABLE, || send((&self.0).into())).await
    }
}

pub struct ServerSocket {
    socket: Watched,
    state: UdpSocketState,
}

/// Reusable receive buffers for one socket.
pub struct Batch {
    storage: Box<[u8]>,
    meta: [RecvMeta; BATCH],
    len: usize,
}

impl Default for Batch {
    fn default() -> Self {
        Self { storage: vec![0; DATAGRAM * BATCH].into(), meta: [RecvMeta::default(); BATCH], len: 0 }
    }
}

/// Where a datagram came from and which local address received it.
#[derive(Clone, Copy, Debug)]
pub struct Peer {
    pub address: SocketAddr,
    pub local: Option<IpAddr>,
}

impl Batch {
    pub fn iter(&self) -> impl Iterator<Item = (Peer, &[u8])> {
        self.meta[..self.len].iter().zip(self.storage.chunks(DATAGRAM)).map(|(meta, buffer)| {
            (Peer { address: meta.addr, local: meta.dst_ip }, &buffer[..meta.len.min(DATAGRAM)])
        })
    }
}

impl ServerSocket {
    /// Must run inside a Tokio runtime.
    pub fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(address), Type::DGRAM, Some(Protocol::UDP))?;
        if address.is_ipv6() {
            // IPv4 has its own socket, so replies never mix address families.
            socket.set_only_v6(true)?;
        }
        // Larger buffers are an optimization; systems may cap or refuse them.
        let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
        socket.set_nonblocking(true)?;
        socket.bind(&address.into())?;
        let socket = UdpSocket::from(socket);
        let state = UdpSocketState::new((&socket).into())?;
        disable_coalescing(&socket, &state);
        Ok(Self { socket: Watched::new(socket)?, state })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub async fn receive(&self, batch: &mut Batch) -> io::Result<()> {
        batch.len = 0;
        let mut chunks = batch.storage.chunks_mut(DATAGRAM);
        let mut buffers: [IoSliceMut<'_>; BATCH] =
            std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap_or_default()));
        let (state, meta) = (&self.state, &mut batch.meta);
        batch.len = loop {
            let received = self.socket.receive(|socket| state.recv(socket, &mut buffers, meta)).await;
            match received {
                Ok(count) => break count,
                // Windows reports an unreachable client on the next receive.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        };
        Ok(())
    }

    /// Sends without waiting. A full buffer drops the reply; the client retries.
    pub fn try_reply(&self, peer: Peer, contents: &[u8]) -> io::Result<()> {
        self.socket.try_send(|socket| self.state.try_send(socket, &transmit(peer, contents)))
    }

    /// Sends, waiting a little for room in a full buffer.
    pub async fn reply(&self, peer: Peer, contents: &[u8]) -> io::Result<()> {
        self.socket.send(|socket| self.state.try_send(socket, &transmit(peer, contents))).await
    }
}

fn transmit(peer: Peer, contents: &[u8]) -> Transmit<'_> {
    Transmit { destination: peer.address, ecn: None, contents, segment_size: None, src_ip: peer.local }
}

/// Longer than any answer that an upstream may send over UDP.
const MAX_ANSWER: usize = 4096;

/// A socket for one question to one server.
pub struct QuerySocket {
    #[cfg(unix)]
    socket: Arrivals,
    #[cfg(not(unix))]
    socket: tokio::net::UdpSocket,
}

impl QuerySocket {
    /// Connects a new socket and sends the first datagram. The port is random,
    /// because a forged answer must match it. Must run inside a Tokio runtime.
    pub fn send_first(server: SocketAddr, contents: &[u8]) -> io::Result<Self> {
        let socket = with_random_port(|_is_random| {
            let socket = Socket::new(Domain::for_address(server), Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_nonblocking(true)?;
            #[cfg(windows)]
            if _is_random {
                randomize_port(&socket);
            }
            // Unix picks the port in the same way when a socket only connects.
            #[cfg(not(unix))]
            socket.bind(&any_port(server).into())?;
            socket.connect(&server.into())?;
            Ok(socket)
        })?;
        // The runtime does not watch the socket yet, which is fine: the buffer
        // is empty. A datagram that does not fit anyway counts as lost.
        match socket.send(contents) {
            Err(error) if error.kind() != io::ErrorKind::WouldBlock => return Err(error),
            _ => {}
        }
        #[cfg(unix)]
        let socket = watch_arrivals(socket.into())?;
        #[cfg(not(unix))]
        let socket = tokio::net::UdpSocket::from_std(socket.into())?;
        Ok(Self { socket })
    }

    pub async fn send(&self, contents: &[u8]) -> io::Result<()> {
        #[cfg(unix)]
        return send_patiently(|| self.socket.get_ref().send(contents).map(drop)).await;
        #[cfg(not(unix))]
        self.socket.send(contents).await.map(drop)
    }

    /// Waits for a datagram and hands it to `read`. The buffer lives only
    /// during that call, because thousands of queries can wait in an outage.
    pub async fn receive<T>(&self, read: impl Fn(&[u8]) -> T) -> io::Result<T> {
        #[cfg(unix)]
        return self
            .socket
            .async_io(tokio::io::Interest::READABLE, |socket| {
                let mut buffer = [0; MAX_ANSWER];
                socket.recv(&mut buffer).map(|length| read(&buffer[..length]))
            })
            .await;
        #[cfg(not(unix))]
        loop {
            self.socket.readable().await?;
            let mut buffer = [0; MAX_ANSWER];
            match self.socket.try_recv(&mut buffer) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                received => return received.map(|length| read(&buffer[..length])),
            }
        }
    }
}

#[cfg(not(unix))]
fn any_port(server: SocketAddr) -> SocketAddr {
    use std::net::{Ipv4Addr, Ipv6Addr};
    if server.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() }
}

/// How often to ask for a random port.
const RANDOM_TRIES: usize = 8;

/// Calls `create` with whether the port has to be random. Windows sometimes finds
/// no random port and reports a lack of buffers, although most ports are free.
/// If that goes on, any port is better than a lost query.
fn with_random_port<T>(mut create: impl FnMut(bool) -> io::Result<T>) -> io::Result<T> {
    const WSAENOBUFS: i32 = 10055;
    for _ in 0..RANDOM_TRIES {
        match create(true) {
            Err(error) if cfg!(windows) && error.raw_os_error() == Some(WSAENOBUFS) => {}
            created => return created,
        }
    }
    create(false)
}

/// Windows hands out ports one after the other unless it is asked not to.
#[cfg(windows)]
fn randomize_port(socket: &Socket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SO_RANDOMIZE_PORT, SOL_SOCKET, setsockopt};
    let on: i32 = 1;
    // SAFETY: the socket is open, and the pointer and length describe `on`.
    // An answer still has to match the id if a system lacks this option.
    unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_RANDOMIZE_PORT,
            (&raw const on).cast(),
            size_of::<i32>() as i32,
        );
    }
}

/// `quinn-udp` lets the kernel merge datagrams of one flow, which suits QUIC.
/// Here every datagram is its own query and buffers hold only one.
#[cfg(target_os = "linux")]
fn disable_coalescing(socket: &UdpSocket, _: &UdpSocketState) {
    use std::os::fd::AsRawFd;
    let off: libc::c_int = 0;
    // SAFETY: the descriptor is open and the option value is a valid c_int.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            (&raw const off).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(windows)]
fn disable_coalescing(socket: &UdpSocket, state: &UdpSocketState) {
    let _ = state.set_gro(socket.into(), false);
}

#[cfg(not(any(target_os = "linux", windows)))]
fn disable_coalescing(_: &UdpSocket, _: &UdpSocketState) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, time::Duration};
    use tokio::{net::UdpSocket, time::timeout};

    /// A server on the loopback interface and a client connected to it.
    async fn pair() -> (ServerSocket, UdpSocket) {
        let server = ServerSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server.local_addr().unwrap()).await.unwrap();
        (server, client)
    }

    #[tokio::test]
    async fn a_datagram_after_a_short_batch_is_received() {
        let (server, client) = pair().await;
        let mut batch = Batch::default();
        for round in 0..200u8 {
            for _ in 0..3 {
                client.send(&[round]).await.unwrap();
            }
            let mut received = 0;
            while received < 3 {
                let waited = timeout(Duration::from_secs(5), server.receive(&mut batch)).await;
                waited.unwrap_or_else(|_| panic!("round {round}: {received} of 3 datagrams")).unwrap();
                assert!(batch.iter().all(|(_, data)| data == [round]));
                received += batch.iter().count();
            }
        }
    }

    /// Datagrams arrive while the server is between its call and clearing the
    /// readiness. One that is overlooked would leave its client waiting.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_datagram_is_overlooked_while_others_arrive() {
        let (server, _) = pair().await;
        let address = server.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            let mut batch = Batch::default();
            loop {
                server.receive(&mut batch).await.unwrap();
                for (peer, data) in batch.iter() {
                    server.reply(peer, data).await.unwrap();
                }
            }
        });
        let clients: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(move || {
                    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                    client.connect(address).unwrap();
                    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    for n in 0..1_000u32 {
                        client.send(&n.to_be_bytes()).unwrap();
                        let mut echo = [0; 4];
                        client.recv(&mut echo).unwrap_or_else(|e| panic!("datagram {n}: {e}"));
                        assert_eq!(echo, n.to_be_bytes());
                    }
                })
            })
            .collect();
        tokio::task::spawn_blocking(|| clients.into_iter().for_each(|client| client.join().unwrap()))
            .await
            .unwrap();
        serving.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_short_batch_needs_no_second_call_and_a_full_one_does() {
        let (server, client) = pair().await;
        let mut batch = Batch::default();
        for sent in [1, BATCH] {
            for _ in 0..sent {
                client.send(b"query").await.unwrap();
            }
            server.receive(&mut batch).await.unwrap();
            assert_eq!(batch.iter().count(), sent);
            let is_ready = timeout(Duration::ZERO, server.socket.0.readable()).await.is_ok();
            assert_eq!(is_ready, sent == BATCH, "readable after a batch of {sent}");
        }
    }

    #[tokio::test]
    async fn a_flood_leaves_turns_for_other_tasks() {
        let (server, client) = pair().await;
        let turns = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let counter = turns.clone();
        tokio::spawn(async move {
            loop {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });
        for _ in 0..BATCH * 2 {
            client.send(b"query").await.unwrap();
        }
        let before = turns.load(std::sync::atomic::Ordering::Relaxed);
        let mut batch = Batch::default();
        for _ in 0..1_000 {
            server.receive(&mut batch).await.unwrap();
            for _ in batch.iter() {
                client.try_send(b"query").unwrap();
            }
        }
        let turns = turns.load(std::sync::atomic::Ordering::Relaxed) - before;
        assert!(turns >= 5, "{turns} turns during 1,000 full batches | expected: at least 5");
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_waits_for_room_only_for_a_moment() {
        let full = || io::Result::Err(io::ErrorKind::WouldBlock.into());
        let calls = Cell::new(0);
        let started = tokio::time::Instant::now();
        let fake_buffer = |free_at: u32| {
            calls.set(calls.get() + 1);
            if calls.get() >= free_at { Ok(()) } else { full() }
        };
        send_patiently(|| fake_buffer(3)).await.unwrap();
        assert_eq!((calls.replace(0), started.elapsed().as_millis()), (3, 6), "calls and milliseconds");

        let error = send_patiently(|| fake_buffer(u32::MAX)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!((calls.replace(0), started.elapsed().as_millis()), (4, 6 + 31), "calls and milliseconds");

        let unreachable = send_patiently(|| {
            calls.set(calls.get() + 1);
            Err(io::ErrorKind::HostUnreachable.into())
        });
        assert_eq!(unreachable.await.unwrap_err().kind(), io::ErrorKind::HostUnreachable);
        assert_eq!(calls.get(), 1, "other errors are not tried again");
    }

    #[cfg(windows)]
    #[test]
    fn a_query_is_not_lost_when_windows_finds_no_random_port() {
        for (failures, expected) in [(0, (1, true)), (3, (4, true)), (100, (RANDOM_TRIES + 1, false))] {
            let mut calls = 0;
            let is_random = with_random_port(|is_random| {
                calls += 1;
                let has_failed = is_random && calls <= failures;
                if has_failed { Err(io::Error::from_raw_os_error(10055)) } else { Ok(is_random) }
            });
            assert_eq!((calls, is_random.unwrap()), expected, "(calls, random) after {failures} failures");
        }
        let mut calls = 0;
        let refused = with_random_port(|_| -> io::Result<()> {
            calls += 1;
            Err(io::ErrorKind::PermissionDenied.into())
        });
        assert_eq!((calls, refused.unwrap_err().kind()), (1, io::ErrorKind::PermissionDenied));
    }

    #[tokio::test]
    async fn wildcard_socket_replies_from_the_queried_address() {
        let server = ServerSocket::bind("0.0.0.0:0".parse().unwrap()).unwrap();
        let port = server.local_addr().unwrap().port();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A connected socket only accepts replies from this exact address.
        client.connect(("127.0.0.1", port)).await.unwrap();
        for n in 0..40u8 {
            client.send(&[n; 40]).await.unwrap();
        }
        let mut batch = Batch::default();
        let mut seen = 0;
        while seen < 40 {
            server.receive(&mut batch).await.unwrap();
            for (peer, data) in batch.iter() {
                assert_eq!(data, [seen; 40], "datagrams must not be merged");
                server.reply(peer, data).await.unwrap();
                seen += 1;
            }
        }
        let mut buffer = [0; 64];
        for n in 0..40u8 {
            let len = client.recv(&mut buffer).await.unwrap();
            assert_eq!(buffer[..len], [n; 40]);
        }
    }

    #[tokio::test]
    async fn query_sockets_have_random_ports_and_hear_only_their_server() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            // Some containers have no IPv6.
            let Ok(server) = UdpSocket::bind(address).await else { continue };
            let stranger = UdpSocket::bind(address).await.unwrap();
            let mut ports = Vec::new();
            let mut buffer = [0; 64];
            let mut sockets = Vec::new();
            for n in 0..50u8 {
                let socket = QuerySocket::send_first(server.local_addr().unwrap(), &[n]).unwrap();
                let (length, client) = server.recv_from(&mut buffer).await.unwrap();
                assert_eq!(buffer[..length], [n]);
                ports.push(client.port());
                stranger.send_to(b"forged", client).await.unwrap();
                server.send_to(&[n, n], client).await.unwrap();
                assert_eq!(socket.receive(<[u8]>::to_vec).await.unwrap(), [n, n]);
                socket.send(b"again").await.unwrap();
                assert_eq!(server.recv_from(&mut buffer).await.unwrap(), (5, client));
                sockets.push(socket);
            }
            let neighbours = ports.windows(2).filter(|pair| pair[0].abs_diff(pair[1]) <= 2).count();
            assert!(neighbours < 5, "ports {ports:?} | expected: random, not one after the other");
            ports.sort_unstable();
            ports.dedup();
            assert_eq!(ports.len(), sockets.len(), "every query has a port of its own");
        }
    }
}
