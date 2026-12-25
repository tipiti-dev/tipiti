//! UDP sockets for servers. Datagrams arrive in batches, and replies leave
//! from the address the query was sent to, even on wildcard sockets.

use quinn_udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::{io::Interest, net::UdpSocket};

/// Queries are small; anything longer than this is not a DNS query.
pub const DATAGRAM: usize = 1536;
const BATCH: usize = if BATCH_SIZE < 16 { BATCH_SIZE } else { 16 };
/// Room for a burst from a whole household while the task is busy.
const SOCKET_BUFFER: usize = 512 << 10;

pub struct ServerSocket {
    socket: UdpSocket,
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
        let socket = UdpSocket::from_std(socket.into())?;
        let state = UdpSocketState::new((&socket).into())?;
        disable_coalescing(&socket, &state);
        Ok(Self { socket, state })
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
            let received = self
                .socket
                .async_io(Interest::READABLE, || state.recv((&self.socket).into(), &mut buffers, meta))
                .await;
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
        let transmit = Transmit {
            destination: peer.address,
            ecn: None,
            contents,
            segment_size: None,
            src_ip: peer.local,
        };
        self.socket.try_io(Interest::WRITABLE, || self.state.try_send((&self.socket).into(), &transmit))
    }

    pub async fn reply(&self, peer: Peer, contents: &[u8]) -> io::Result<()> {
        let transmit = Transmit {
            destination: peer.address,
            ecn: None,
            contents,
            segment_size: None,
            src_ip: peer.local,
        };
        self.socket
            .async_io(Interest::WRITABLE, || self.state.try_send((&self.socket).into(), &transmit))
            .await
    }
}

/// A socket connected to a DNS server. Its port is random, because a forged
/// answer must match it. Must run inside a Tokio runtime.
pub fn query_socket(server: SocketAddr) -> io::Result<UdpSocket> {
    let any_port: SocketAddr =
        if server.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let socket = with_random_port(|_is_random| {
        let socket = Socket::new(Domain::for_address(server), Type::DGRAM, Some(Protocol::UDP))?;
        #[cfg(windows)]
        if _is_random {
            randomize_port(&socket);
        }
        socket.set_nonblocking(true)?;
        socket.bind(&any_port.into())?;
        socket.connect(&server.into())?;
        Ok(socket)
    })?;
    UdpSocket::from_std(socket.into())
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
    async fn query_sockets_have_random_ports() {
        for server in ["127.0.0.1:53", "[::1]:53"] {
            // Some containers have no IPv6.
            let Ok(first) = query_socket(server.parse().unwrap()) else { continue };
            let mut sockets = vec![first];
            sockets.extend((1..50).map(|_| query_socket(server.parse().unwrap()).unwrap()));
            let mut ports: Vec<_> = sockets.iter().map(|s| s.local_addr().unwrap().port()).collect();
            let neighbours = ports.windows(2).filter(|pair| pair[0].abs_diff(pair[1]) <= 2).count();
            assert!(neighbours < 5, "ports {ports:?} | expected: random, not one after the other");
            ports.sort_unstable();
            ports.dedup();
            assert_eq!(ports.len(), sockets.len(), "every query has a port of its own");
        }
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
}
