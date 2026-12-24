//! UDP and TCP listeners in front of the resolver.

use crate::{
    resolver::{Resolver, Step},
    wire::HEADER,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};
use tipiti_platform::{
    listen,
    udp::{Batch, ServerSocket},
};
use tipiti_protocol::net::canonical;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};

/// Idle TCP clients are disconnected after this long.
const TCP_IDLE: Duration = Duration::from_secs(10);
/// Answers one TCP client may have outstanding.
const TCP_PIPELINE: usize = 32;
/// Connections every client may have, whatever the limit for all is.
const MIN_PER_CLIENT: u32 = 8;

/// Connections in use, shared by all TCP listeners.
#[derive(Default)]
pub struct TcpSlots {
    used: AtomicU32,
    limit: AtomicU32,
    clients: Mutex<HashMap<IpAddr, u32>>,
}

impl TcpSlots {
    pub fn set_limit(&self, limit: u32) {
        self.limit.store(limit, Ordering::Relaxed);
    }

    pub fn used(&self) -> u32 {
        self.used.load(Ordering::Relaxed)
    }

    fn take(self: &Arc<Self>, client: IpAddr) -> Option<TcpSlot> {
        let of_client = {
            let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
            let count = clients.entry(client).or_default();
            *count += 1;
            *count
        };
        let slot = TcpSlot(self.clone(), client);
        let before = self.used.fetch_add(1, Ordering::Relaxed);
        let limit = self.limit.load(Ordering::Relaxed);
        // One client must not keep the others out. A forwarder on this
        // machine asks for everyone.
        let share = if client.is_loopback() { limit } else { (limit / 4).max(MIN_PER_CLIENT) };
        (before < limit && of_client <= share).then_some(slot)
    }
}

/// One used connection of a client; dropping it frees the slot.
struct TcpSlot(Arc<TcpSlots>, IpAddr);

impl Drop for TcpSlot {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::Relaxed);
        let mut clients = self.0.clients.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = clients.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.1);
            }
        }
    }
}

/// Serves UDP on one address until the task is aborted or the socket fails.
pub fn serve_udp(resolver: Arc<Resolver>, address: SocketAddr) -> io::Result<JoinHandle<()>> {
    let socket = Arc::new(ServerSocket::bind(address)?);
    Ok(tokio::spawn(async move {
        let mut batch = Batch::default();
        let mut out = Vec::with_capacity(1232);
        while socket.receive(&mut batch).await.is_ok() {
            for (peer, request) in batch.iter() {
                match resolver.begin(request, peer.address.ip(), true, &mut out) {
                    Step::Reply => {
                        let _ = socket.try_reply(peer, &out);
                    }
                    Step::Silent => {}
                    Step::Wait(pending) => {
                        let (resolver, socket) = (resolver.clone(), socket.clone());
                        tokio::spawn(async move {
                            let mut out = Vec::new();
                            resolver.finish(pending, &mut out).await;
                            let _ = socket.reply(peer, &out).await;
                        });
                    }
                }
            }
        }
    }))
}

/// Serves TCP on one address until the task is aborted.
pub fn serve_tcp(
    resolver: Arc<Resolver>,
    slots: Arc<TcpSlots>,
    address: SocketAddr,
) -> io::Result<JoinHandle<()>> {
    let listener = listen::tcp(address)?;
    Ok(tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    // Strangers would only hold a slot. Above the limit the
                    // connection closes at once, too.
                    let client = canonical(peer.ip());
                    if !resolver.allows(client) {
                        continue;
                    }
                    let Some(slot) = slots.take(client) else { continue };
                    let resolver = resolver.clone();
                    tokio::spawn(async move {
                        let _ = serve_stream(resolver, stream, peer).await;
                        drop(slot);
                    });
                }
                // Usually out of descriptors; give other tasks time to free some.
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }))
}

fn frame(message: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(message.len() + 2);
    frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

async fn serve_stream(resolver: Arc<Resolver>, stream: TcpStream, peer: SocketAddr) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let (mut reader, mut writer) = stream.into_split();
    let (replies, mut queue) = mpsc::channel::<Vec<u8>>(TCP_PIPELINE);
    let write = async move {
        while let Some(reply) = queue.recv().await {
            timeout(TCP_IDLE, writer.write_all(&reply)).await??;
        }
        io::Result::Ok(())
    };
    let read = async move {
        let mut request = Vec::new();
        let mut out = Vec::new();
        loop {
            let length = match timeout(TCP_IDLE, reader.read_u16()).await {
                Ok(Ok(length)) => usize::from(length),
                // Closed or idle: outstanding answers are still written.
                _ => return io::Result::Ok(()),
            };
            if length < HEADER {
                return Ok(());
            }
            request.resize(length, 0);
            timeout(TCP_IDLE, reader.read_exact(&mut request)).await??;
            // Reserving first bounds both answers and tasks of this client.
            let Ok(permit) = replies.clone().reserve_owned().await else { return Ok(()) };
            match resolver.begin(&request, peer.ip(), false, &mut out) {
                Step::Reply => drop(permit.send(frame(&out))),
                Step::Silent => return Ok(()),
                Step::Wait(pending) => {
                    let resolver = resolver.clone();
                    tokio::spawn(async move {
                        let mut out = Vec::new();
                        resolver.finish(pending, &mut out).await;
                        permit.send(frame(&out));
                    });
                }
            }
        }
    };
    let (read, write) = tokio::join!(read, write);
    read.and(write)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_client_cannot_take_all_slots() {
        let slots = Arc::new(TcpSlots::default());
        slots.set_limit(64);
        let (greedy, other) = (IpAddr::from([192, 168, 1, 2]), IpAddr::from([192, 168, 1, 3]));
        let mut held: Vec<_> = (0..16).map(|_| slots.take(greedy).unwrap()).collect();
        assert!(slots.take(greedy).is_none(), "a quarter of the limit");
        assert!(slots.take(other).is_some());
        held.pop();
        assert!(slots.take(greedy).is_some(), "a freed slot can be used again");
        drop(held);
        let local: Vec<_> = (0..64).map(|_| slots.take(IpAddr::from([127, 0, 0, 1])).unwrap()).collect();
        assert!(slots.take(other).is_none(), "the limit for all");
        drop(local);
        assert_eq!((slots.used(), slots.clients.lock().unwrap().len()), (0, 0));
    }
}
