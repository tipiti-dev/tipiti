//! UDP sockets for servers. Datagrams arrive in batches, and replies leave
//! from the address the query was sent to, even on wildcard sockets.

use quinn_udp::{BATCH_SIZE, RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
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
