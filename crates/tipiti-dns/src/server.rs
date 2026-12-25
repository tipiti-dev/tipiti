//! UDP and TCP listeners in front of the resolver.

use crate::{
    resolver::{Resolver, Step},
    wire::HEADER,
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    pin::pin,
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
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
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
    let (reader, writer) = stream.into_split();
    serve_halves(resolver, reader, writer, peer.ip()).await
}

async fn serve_halves(
    resolver: Arc<Resolver>,
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    client: IpAddr,
) -> io::Result<()> {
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
            match resolver.begin(&request, client, false, &mut out) {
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
    let (mut read, mut write) = (pin!(read), pin!(write));
    tokio::select! {
        // No more queries, but the answers to earlier ones may still come.
        read = &mut read => read.and(write.await),
        // Nobody can get an answer any more. Reading must end now: on Windows
        // it could go on without an end and keep the processor busy.
        written = &mut write => written,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        resolver::{Event, Filter, Observer},
        transport::Resources,
        wire::{LocalData, Query, qtype, write_local},
    };
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tipiti_filter::Compiler;
    use tipiti_policy::PolicyEngine;
    use tipiti_protocol::{Config, config::RecordConfig};
    use tokio::{
        io::{duplex, split},
        net::UdpSocket,
        time::Instant,
    };

    struct IgnoringObserver;

    impl Observer for IgnoringObserver {
        fn query(&self, _: &Event<'_>) {}
        fn refused(&self) {}
    }

    /// Answers `nas.lan` itself and asks `upstream` for everything else.
    fn resolver(upstream: SocketAddr) -> Arc<Resolver> {
        let mut config = Config::default();
        config.dns.record =
            vec![RecordConfig { name: "nas.lan".into(), value: "192.168.1.2".into(), ttl: 60 }];
        config.dns.pool.truncate(1);
        config.dns.pool[0].fallback = None;
        config.dns.pool[0].upstreams =
            vec![tipiti_protocol::config::UpstreamConfig::Url(format!("udp://{upstream}"))];
        let policy = PolicyEngine::new(&config);
        let rules = policy.domain_rules(Arc::new(Compiler::new(1, vec![]).build().unwrap()));
        let filter = Filter { policy, rules, enabled: true };
        let resources = Resources::new(vec![], rustls::RootCertStore::empty());
        Resolver::new(&config, &resources, filter, Arc::new(IgnoringObserver)).unwrap()
    }

    fn framed_query(name: &str) -> Vec<u8> {
        frame(&Query::new(name.parse().unwrap(), qtype::A).encode(7, false))
    }

    /// The writing half of a connection whose client is gone.
    struct LostConnection;

    impl AsyncWrite for LostConnection {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reading_ends_when_an_answer_cannot_be_written() {
        let (mut client, server) = duplex(1 << 10);
        // The reading half stays open and silent, as it can on Windows.
        let (reader, _writer) = split(server);
        client.write_all(&framed_query("nas.lan")).await.unwrap();
        let started = Instant::now();
        let resolver = resolver("127.0.0.1:9".parse().unwrap());
        let served = serve_halves(resolver, reader, LostConnection, IpAddr::from([127, 0, 0, 1])).await;
        assert_eq!(served.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(started.elapsed(), Duration::ZERO, "time from the lost answer to the end of reading");
    }

    #[tokio::test]
    async fn a_client_that_only_stops_asking_gets_its_answers() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = resolver(upstream.local_addr().unwrap());
        // Programs that intercept local connections close a half-closed one, so no real socket.
        let (mut client, server) = duplex(1 << 10);
        let (reader, writer) = split(server);
        let server = tokio::spawn(serve_halves(resolver, reader, writer, IpAddr::from([127, 0, 0, 1])));

        client.write_all(&framed_query("example.com")).await.unwrap();
        client.write_all(&framed_query("example.org")).await.unwrap();
        client.shutdown().await.unwrap();
        let mut buffer = [0; 1500];
        let mut waiting = Vec::new();
        for _ in 0..2 {
            let (length, from) = upstream.recv_from(&mut buffer).await.unwrap();
            waiting.push((buffer[..length].to_vec(), from));
        }
        // The server has seen the end of the queries before the answers come.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!server.is_finished(), "connection: closed | expected: open, two answers are outstanding");
        for (request, from) in waiting {
            let query = Query::parse(&request).unwrap();
            let mut answer = Vec::new();
            write_local(&mut answer, &request, &query, 0, LocalData::Empty, 60, 1232);
            upstream.send_to(&answer, from).await.unwrap();
        }
        let mut answers = Vec::new();
        client.read_to_end(&mut answers).await.unwrap();
        let first = usize::from(u16::from_be_bytes([answers[0], answers[1]])) + 2;
        let second = usize::from(u16::from_be_bytes([answers[first], answers[first + 1]])) + 2;
        assert_eq!(answers.len(), first + second, "two whole answers");
        server.await.unwrap().unwrap();
    }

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
