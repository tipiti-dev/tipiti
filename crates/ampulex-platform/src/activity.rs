//! Ends connections on which nothing moves.
//!
//! Without this, a peer that vanished or that never reads would hold its
//! connection, and the slot that limits their number, forever.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::Instant,
};

/// After one side finished, the other gets this long between bytes.
const HALF_CLOSED: Duration = Duration::from_secs(60);

/// When bytes last moved on a [`Watched`] stream.
#[derive(Debug)]
pub struct Activity {
    started: Instant,
    /// Milliseconds after `started`.
    last: AtomicU64,
    half_closed: AtomicBool,
}

impl Activity {
    fn touch(&self) {
        self.last.store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    /// Runs `work` until it ends or until nothing moved for `idle`.
    ///
    /// `work` has to be pinned by the caller. Every asynchronous function that
    /// takes a future by value has room for it twice, and through a few of
    /// them each connection would pay for the state of its work four times.
    pub async fn until_idle<T>(&self, idle: Duration, work: impl Future<Output = T> + Unpin) -> Option<T> {
        let watch = async {
            loop {
                let limit =
                    if self.half_closed.load(Ordering::Relaxed) { idle.min(HALF_CLOSED) } else { idle };
                let end = self.started + Duration::from_millis(self.last.load(Ordering::Relaxed)) + limit;
                if end <= Instant::now() {
                    return;
                }
                // Looks again early enough to notice that one side finished.
                tokio::time::sleep_until(end.min(Instant::now() + HALF_CLOSED)).await;
            }
        };
        tokio::select! {
            result = work => Some(result),
            () = watch => None,
        }
    }
}

/// A stream that records when bytes move.
pub struct Watched<S> {
    stream: S,
    activity: Arc<Activity>,
}

impl<S> Watched<S> {
    pub fn new(stream: S) -> (Self, Arc<Activity>) {
        let activity = Arc::new(Activity {
            started: Instant::now(),
            last: AtomicU64::new(0),
            half_closed: AtomicBool::new(false),
        });
        (Self { stream, activity: activity.clone() }, activity)
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Records that bytes moved past this type, straight to or from the
    /// stream inside it.
    pub fn touch(&self) {
        self.activity.touch();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(context, buffer))?;
        if buffer.filled().len() == before && buffer.remaining() > 0 {
            self.activity.half_closed.store(true, Ordering::Relaxed);
        }
        self.activity.touch();
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(Pin::new(&mut self.stream).poll_write(context, bytes))?;
        self.activity.touch();
        Poll::Ready(Ok(count))
    }
    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.activity.half_closed.store(true, Ordering::Relaxed);
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(Pin::new(&mut self.stream).poll_write_vectored(context, buffers))?;
        self.activity.touch();
        Poll::Ready(Ok(count))
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

pub(crate) const PROBE_AFTER: Duration = Duration::from_secs(60);
pub(crate) const PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// How the system looks for peers that vanished without closing.
pub(crate) fn probes() -> socket2::TcpKeepalive {
    socket2::TcpKeepalive::new().with_time(PROBE_AFTER).with_interval(PROBE_INTERVAL)
}

/// Lets the system notice peers that vanished without closing.
pub fn keep_alive(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&probes());
}

/// Ends a connection whose peer confirms nothing for `timeout` although data is
/// on the way. Other systems than Linux take minutes, as they decide.
pub fn give_up_after<'s>(stream: impl Into<socket2::SockRef<'s>>, timeout: Duration) {
    let socket = stream.into();
    #[cfg(target_os = "linux")]
    let _ = socket.set_tcp_user_timeout(Some(timeout));
    #[cfg(not(target_os = "linux"))]
    let _ = (socket, timeout);
}

/// Raises the number of files and connections this process may have open to
/// what the system permits. The usual start value of 1024 is less than the
/// configurable limits of connections.
pub fn raise_descriptor_limit() {
    #[cfg(unix)]
    // SAFETY: both calls get a valid structure.
    unsafe {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max.min(65_536).max(limit.rlim_cur);
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::pin;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional, duplex};

    const IDLE: Duration = Duration::from_secs(600);

    /// Copies between two in-memory connections and returns their far ends.
    fn relay() -> (tokio::io::DuplexStream, tokio::io::DuplexStream, tokio::task::JoinHandle<bool>) {
        let (client, near) = duplex(64);
        let (origin, mut far) = duplex(64);
        let (mut near, activity) = Watched::new(near);
        let copy = tokio::spawn(async move {
            activity.until_idle(IDLE, pin!(copy_bidirectional(&mut near, &mut far))).await.is_some()
        });
        (client, origin, copy)
    }

    #[tokio::test(start_paused = true)]
    async fn silence_ends_a_relay_and_traffic_keeps_it() {
        let (mut client, mut origin, copy) = relay();
        let started = Instant::now();
        for _ in 0..5 {
            tokio::time::sleep(IDLE - Duration::from_secs(1)).await;
            client.write_all(b"x").await.unwrap();
            origin.read_u8().await.unwrap();
        }
        assert!(!copy.is_finished());
        assert!(!copy.await.unwrap(), "it ended because nothing moved");
        assert_eq!(started.elapsed().as_secs(), 5 * (IDLE.as_secs() - 1) + IDLE.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_relay_ends_sooner() {
        let (mut client, _origin, copy) = relay();
        let started = Instant::now();
        client.shutdown().await.unwrap();
        assert!(!copy.await.unwrap());
        assert!(started.elapsed() <= 2 * HALF_CLOSED, "{:?}", started.elapsed());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_peer_that_confirms_nothing_is_given_up() {
        // Without a port, which another test may have just found to be free.
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        give_up_after(&socket, IDLE);
        assert_eq!(socket.tcp_user_timeout().unwrap(), Some(IDLE));
    }

    #[tokio::test(start_paused = true)]
    async fn finished_work_is_returned() {
        let (_, activity) = Watched::new(duplex(1).0);
        assert_eq!(activity.until_idle(IDLE, pin!(async { 7 })).await, Some(7));
    }
}
