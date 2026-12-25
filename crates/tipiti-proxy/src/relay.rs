//! Copies bytes between two connections. Most tunnels are idle most of the
//! time, so the buffer belongs to the thread, and a connection holds memory
//! only for data that the other side does not take yet.

use std::{
    cell::Cell,
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::coop::poll_proceed,
};

/// Bytes read at once, and the most that waits for a slow side.
const BUFFER: usize = 16 << 10;

thread_local! {
    /// Taken out while in use. A stream that itself contains a relay finds
    /// nothing here and gets a buffer of its own.
    static SPARE: Cell<Option<Box<[u8]>>> = const { Cell::new(None) };
}

fn retry<T>(mut attempt: impl FnMut() -> Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    loop {
        match attempt() {
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Returns the number of bytes; zero is the end.
fn read(
    context: &mut Context<'_>,
    reader: &mut (impl AsyncRead + Unpin),
    buffer: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut buffer = ReadBuf::new(buffer);
    ready!(retry(|| Pin::new(&mut *reader).poll_read(context, &mut buffer)))?;
    Poll::Ready(Ok(buffer.filled().len()))
}

/// Never returns zero for `bytes` that are not empty.
fn write(
    context: &mut Context<'_>,
    writer: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
) -> Poll<io::Result<usize>> {
    match ready!(retry(|| Pin::new(&mut *writer).poll_write(context, bytes)))? {
        0 => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        count => Poll::Ready(Ok(count)),
    }
}

/// The way from one side to the other.
#[derive(Default)]
struct Direction {
    /// Data that the writer did not take, at most `BUFFER` bytes.
    unsent: Vec<u8>,
    needs_flush: bool,
    /// The reader has no more data.
    has_ended: bool,
    /// The writer knows it, too.
    is_done: bool,
}

impl Direction {
    /// Moves what can be moved now. Ready means that this direction is done.
    fn poll(
        &mut self,
        context: &mut Context<'_>,
        reader: &mut (impl AsyncRead + Unpin),
        writer: &mut (impl AsyncWrite + Unpin),
        buffer: &mut [u8],
    ) -> Poll<io::Result<()>> {
        while !self.is_done {
            // Two fast sides must not keep the thread from other connections.
            let budget = ready!(poll_proceed(context));
            if !self.unsent.is_empty() {
                if let Poll::Ready(count) = write(context, writer, &self.unsent)? {
                    budget.made_progress();
                    self.needs_flush = true;
                    self.unsent.drain(..count);
                    if self.unsent.is_empty() {
                        self.unsent = Vec::new();
                    }
                    continue;
                }
                let room = buffer.len() - self.unsent.len();
                if self.has_ended || room == 0 {
                    return Poll::Pending;
                }
                // Reading on is the only way to notice that the reader closed
                // while the writer is stuck. Such a connection ends sooner.
                let count = ready!(read(context, reader, &mut buffer[..room]))?;
                budget.made_progress();
                self.has_ended = count == 0;
                self.unsent.reserve_exact(count);
                self.unsent.extend_from_slice(&buffer[..count]);
            } else if self.has_ended {
                if self.needs_flush {
                    ready!(retry(|| Pin::new(&mut *writer).poll_flush(context)))?;
                    self.needs_flush = false;
                }
                ready!(retry(|| Pin::new(&mut *writer).poll_shutdown(context)))?;
                budget.made_progress();
                self.is_done = true;
            } else if let Poll::Ready(count) = read(context, reader, buffer)? {
                budget.made_progress();
                self.has_ended = count == 0;
                let mut data = &buffer[..count];
                while !data.is_empty() {
                    let Poll::Ready(count) = write(context, writer, data)? else {
                        self.unsent = data.to_vec();
                        break;
                    };
                    self.needs_flush = true;
                    data = &data[count..];
                }
            } else {
                // The answer to these bytes may be what the reader waits for.
                if self.needs_flush {
                    ready!(retry(|| Pin::new(&mut *writer).poll_flush(context)))?;
                    budget.made_progress();
                    self.needs_flush = false;
                }
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Copies in both directions. When one side ends, the other can still send.
/// Returns when both have ended, or at the first error.
pub async fn relay(
    a: &mut (impl AsyncRead + AsyncWrite + Unpin),
    b: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<()> {
    let (mut there, mut back) = (Direction::default(), Direction::default());
    poll_fn(|context| {
        let mut buffer = SPARE.take().unwrap_or_else(|| vec![0; BUFFER].into());
        let there = there.poll(context, a, b, &mut buffer);
        let back = back.poll(context, b, a, &mut buffer);
        SPARE.set(Some(buffer));
        match (there?, back?) {
            (Poll::Ready(()), Poll::Ready(())) => Poll::Ready(Ok(())),
            _ => Poll::Pending,
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tipiti_platform::activity::Watched;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, BufStream, DuplexStream, duplex},
        time::{Instant, timeout},
    };

    /// Longer than everything these tests wait for.
    const LONG: Duration = Duration::from_secs(1800);

    /// Bytes that show it when some are lost, repeated or swapped.
    fn pattern(length: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        std::iter::repeat_with(next).take(length).collect()
    }

    /// A relay between two connections, and their far ends.
    fn start(capacity: usize) -> (DuplexStream, DuplexStream, tokio::task::JoinHandle<io::Result<()>>) {
        let ((client, mut a), (origin, mut b)) = (duplex(capacity), duplex(capacity));
        let work = tokio::spawn(async move { relay(&mut a, &mut b).await });
        (client, origin, work)
    }

    #[tokio::test]
    async fn large_transfers_in_both_directions_at_once_arrive_intact() {
        // Smaller and larger than the buffer, and no divisor of it.
        for capacity in [777, 50_000] {
            let (client, origin, work) = start(capacity);
            let (up, down) = (pattern(BUFFER * 40 + 7, 1), pattern(BUFFER * 30 + 11, 2));
            let exchange = async |stream: DuplexStream, send: &[u8]| {
                let (mut reader, mut writer) = tokio::io::split(stream);
                let mut received = Vec::new();
                let sending = async {
                    writer.write_all(send).await.unwrap();
                    writer.shutdown().await.unwrap();
                };
                tokio::join!(sending, async { reader.read_to_end(&mut received).await.unwrap() });
                received
            };
            let (at_client, at_origin) = tokio::join!(exchange(client, &up), exchange(origin, &down));
            assert!(at_origin == up, "capacity {capacity}: the origin got other bytes than the client sent");
            assert!(
                at_client == down,
                "capacity {capacity}: the client got other bytes than the origin sent"
            );
            work.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn each_side_can_go_on_after_the_other_ended() {
        for client_ends_first in [true, false] {
            let (client, origin, work) = start(64);
            let (mut first, mut second) = if client_ends_first { (client, origin) } else { (origin, client) };
            first.write_all(b"question").await.unwrap();
            first.shutdown().await.unwrap();
            let mut received = Vec::new();
            second.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"question", "client ends first: {client_ends_first}");
            for part in ["late ", "answer"] {
                tokio::task::yield_now().await;
                second.write_all(part.as_bytes()).await.unwrap();
            }
            assert!(!work.is_finished(), "client ends first: {client_ends_first} | the relay ended early");
            second.shutdown().await.unwrap();
            received.clear();
            first.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"late answer", "client ends first: {client_ends_first}");
            work.await.unwrap().unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn data_that_waited_when_the_sender_closed_still_arrives() {
        let ((mut client, mut a), (mut origin, mut b)) = (duplex(1 << 16), duplex(64));
        tokio::spawn(async move { relay(&mut a, &mut b).await });
        let sent = pattern(5000, 5);
        client.write_all(&sent).await.unwrap();
        client.shutdown().await.unwrap();
        // The relay knows about the end long before it can send the rest.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut received = Vec::new();
        origin.read_to_end(&mut received).await.unwrap();
        assert!(received == sent, "{} bytes arrived | expected: the {} sent", received.len(), sent.len());
    }

    /// The slot of such a connection has to be free after a minute or two,
    /// not after half an hour.
    #[tokio::test(start_paused = true)]
    async fn a_side_that_closes_is_noticed_while_the_other_does_not_read() {
        for client_closes in [true, false] {
            let (mut closing, near) = duplex(1 << 16);
            // Takes 64 bytes, and nobody reads them.
            let (_stuck, mut far) = duplex(64);
            let (mut near, activity) = Watched::new(near);
            let started = Instant::now();
            let work = tokio::spawn(async move {
                let copy = async {
                    if client_closes {
                        relay(&mut near, &mut far).await
                    } else {
                        relay(&mut far, &mut near).await
                    }
                };
                activity.until_idle(LONG, copy).await.is_some()
            });
            closing.write_all(&[1; 1000]).await.unwrap();
            // The relay already waits for the stuck side by then.
            tokio::time::sleep(Duration::from_secs(1)).await;
            closing.write_all(&[2; 1000]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            closing.shutdown().await.unwrap();
            assert!(
                !work.await.unwrap(),
                "expected: ended for lack of activity | received: a finished relay"
            );
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(150),
                "client closes: {client_closes} | the connection ended after {elapsed:?} | expected: about 2 min"
            );
        }
    }

    /// Always has data, up to a limit, and counts what was taken from it.
    /// Accepts everything, and never sends or takes less than it is asked to.
    struct Endless {
        left: usize,
        taken: Arc<AtomicUsize>,
    }

    impl AsyncRead for Endless {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let count = self.left.min(buffer.remaining());
            buffer.put_slice(&vec![7; count]);
            self.left -= count;
            self.taken.fetch_add(count, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Endless {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_reader_costs_one_buffer_and_does_not_stop_the_other_direction() {
        let taken = Arc::new(AtomicUsize::new(0));
        let (mut answers, sink) = duplex(1024);
        let source = Endless { left: BUFFER * 50, taken: taken.clone() };
        let mut fast = tokio::io::join(source, sink);
        let (mut stuck, mut near) = duplex(64);
        let work = tokio::spawn(async move { relay(&mut fast, &mut near).await });
        for _ in 0..5 {
            stuck.write_all(b"hello").await.unwrap();
            let mut received = [0; 5];
            let result = timeout(LONG, answers.read_exact(&mut received)).await;
            assert!(result.is_ok(), "the direction that is not stuck stopped as well");
            assert_eq!(&received, b"hello");
        }
        let taken = taken.load(Ordering::Relaxed);
        let limit = BUFFER + 64;
        assert!(taken <= limit, "{taken} bytes taken for a reader that is stuck | expected: at most {limit}");
        drop(stuck);
        assert!(work.await.unwrap().is_err(), "expected: an error, because the reader is gone");
    }

    #[tokio::test]
    async fn two_fast_sides_leave_time_for_other_tasks() {
        let taken = Arc::new(AtomicUsize::new(0));
        let total = BUFFER * 5000;
        let (mut a, mut b) =
            (Endless { left: total, taken: taken.clone() }, Endless { left: 0, taken: Arc::default() });
        let work = tokio::spawn(async move { relay(&mut a, &mut b).await });
        // This runtime has one thread, so this continues only when the relay
        // gives way.
        tokio::task::yield_now().await;
        let before = taken.load(Ordering::Relaxed);
        assert!(
            before > 0 && before < total / 2,
            "bytes moved before another task ran: {before} | expected: some, but less than half of {total}"
        );
        work.await.unwrap().unwrap();
        assert_eq!(taken.load(Ordering::Relaxed), total);
    }

    /// Every second call fails, as when a signal arrives.
    struct Interrupting<S> {
        stream: S,
        calls: usize,
    }

    impl<S> Interrupting<S> {
        fn interrupts(&mut self) -> bool {
            self.calls += 1;
            self.calls % 2 == 1
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Interrupting<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.interrupts() {
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            Pin::new(&mut self.stream).poll_read(context, buffer)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Interrupting<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.interrupts() {
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            Pin::new(&mut self.stream).poll_write(context, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.interrupts() {
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            Pin::new(&mut self.stream).poll_flush(context)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.interrupts() {
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            Pin::new(&mut self.stream).poll_shutdown(context)
        }
    }

    #[tokio::test]
    async fn interrupted_calls_are_repeated() {
        let ((mut client, a), (mut origin, b)) = (duplex(100), duplex(100));
        let work = tokio::spawn(async move {
            let mut a = Interrupting { stream: a, calls: 0 };
            let mut b = Interrupting { stream: b, calls: 0 };
            relay(&mut a, &mut b).await
        });
        let sent = pattern(5000, 3);
        let mut received = Vec::new();
        let sending = async {
            client.write_all(&sent).await.unwrap();
            client.shutdown().await.unwrap();
        };
        tokio::join!(sending, async { origin.read_to_end(&mut received).await.unwrap() });
        assert!(received == sent, "{} bytes arrived | expected: the {} sent", received.len(), sent.len());
        origin.shutdown().await.unwrap();
        work.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn data_is_flushed_before_the_relay_waits() {
        let ((mut client, mut a), (mut origin, b)) = (duplex(1024), duplex(1024));
        // Keeps small writes until it is flushed.
        let mut b = BufStream::new(b);
        tokio::spawn(async move { relay(&mut a, &mut b).await });
        client.write_all(b"ping").await.unwrap();
        let mut received = [0; 4];
        let result = timeout(LONG, origin.read_exact(&mut received)).await;
        assert!(result.is_ok(), "4 bytes stayed in the buffer of the writer | expected: flushed");
        assert_eq!(&received, b"ping");
    }

    /// Moves other data through a relay of its own whenever it is used, like
    /// a tunnel inside a tunnel.
    struct Nested<S> {
        stream: S,
        moved: Arc<AtomicUsize>,
    }

    impl<S> Nested<S> {
        fn run_relay(&self, context: &mut Context<'_>) {
            let mut a = Endless { left: BUFFER, taken: self.moved.clone() };
            let mut b = Endless { left: BUFFER, taken: self.moved.clone() };
            let _ = std::pin::pin!(relay(&mut a, &mut b)).poll(context);
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Nested<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let result = Pin::new(&mut self.stream).poll_read(context, buffer);
            self.run_relay(context);
            result
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Nested<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.run_relay(context);
            Pin::new(&mut self.stream).poll_write(context, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(context)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(context)
        }
    }

    #[tokio::test]
    async fn a_relay_inside_a_relay_does_not_share_its_buffer() {
        let ((mut client, a), (mut origin, b)) = (duplex(3000), duplex(3000));
        let moved = Arc::new(AtomicUsize::new(0));
        let (inner_a, inner_b) = (moved.clone(), moved.clone());
        let work = tokio::spawn(async move {
            let mut a = Nested { stream: a, moved: inner_a };
            let mut b = Nested { stream: b, moved: inner_b };
            relay(&mut a, &mut b).await
        });
        let sent = pattern(BUFFER * 3, 4);
        let mut received = Vec::new();
        let sending = async {
            client.write_all(&sent).await.unwrap();
            client.shutdown().await.unwrap();
        };
        tokio::join!(sending, async { origin.read_to_end(&mut received).await.unwrap() });
        assert!(received == sent, "the inner relay changed the bytes of the outer one");
        assert!(moved.load(Ordering::Relaxed) > 0, "the inner relay moved nothing");
        drop(origin);
        work.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_idle_relay_holds_no_buffer() {
        let (mut a, mut b) = (duplex(1).0, duplex(1).0);
        let size = size_of_val(&relay(&mut a, &mut b));
        assert!(size < 256, "the future of a relay has {size} bytes | expected: less than 256");

        // Even after data had to wait.
        let mut direction = Direction { unsent: vec![1; BUFFER], ..Direction::default() };
        let (_client, mut reader) = duplex(64);
        let (_origin, mut writer) = duplex(BUFFER);
        let mut buffer = vec![0; BUFFER];
        let poll = poll_fn(|context| {
            Poll::Ready(direction.poll(context, &mut reader, &mut writer, &mut buffer).is_pending())
        });
        assert!(poll.await, "expected: waiting for more data");
        assert_eq!(direction.unsent.capacity(), 0, "bytes still allocated after all were sent");
    }
}
