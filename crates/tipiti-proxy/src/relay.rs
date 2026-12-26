//! Copies bytes between two connections. Most tunnels are idle most of the
//! time, so the buffer belongs to the thread, and a connection holds memory
//! only for data that the other side does not take yet.
//!
//! Bulk data between two plain TCP connections stays in the kernel where the
//! system can do that.

use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use std::{
    cell::Cell,
    future::poll_fn,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tipiti_platform::{
    activity::Watched,
    pipe::{self, Drained, InTransit},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    task::coop::poll_proceed,
    time::{Instant, Sleep, sleep},
};

/// Bytes read at once, and the most that waits for a slow side.
const BUFFER: usize = 16 << 10;

/// How often a paced direction looks for data.
const PACE: Duration = Duration::from_millis(1);
/// What has to arrive in each `PACE` on average before waiting pays off: this
/// many bytes, about 33 Mbit/s, in this many reads.
const PACED_BYTES: usize = 4 << 10;
const PACED_READS: u32 = 3;
/// Time without another try after pacing did not pay off.
const PACE_REST: Duration = Duration::from_millis(20);

thread_local! {
    /// Taken out while in use. A stream that itself contains a relay finds
    /// nothing here and gets a buffer of its own.
    static SPARE: Cell<Option<Box<[u8]>>> = const { Cell::new(None) };
}

/// Streams that may be a plain TCP connection underneath.
pub trait Direct {
    /// The connection, if nothing else holds or changes its data.
    fn tcp(&self) -> Option<&TcpStream>;
    /// Records that data moved past this stream.
    fn touch(&self) {}
}

impl Direct for TcpStream {
    fn tcp(&self) -> Option<&TcpStream> {
        Some(self)
    }
}

impl<S: Direct> Direct for Watched<S> {
    fn tcp(&self) -> Option<&TcpStream> {
        self.get_ref().tcp()
    }
    fn touch(&self) {
        Watched::touch(self);
    }
}

/// The data may be encrypted, and `hyper` may still hold some.
impl Direct for TokioIo<Upgraded> {
    fn tcp(&self) -> Option<&TcpStream> {
        None
    }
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

/// Data that a line delivers packet by packet wakes the relay for each of them.
/// A steady stream is therefore collected and moved once in a while.
#[derive(Default)]
struct Pace {
    /// Start of the period that is measured, or the end of a rest.
    since: Option<Instant>,
    /// Bytes that arrived in the period.
    moved: usize,
    /// Counts of reads at its start, of this direction and of the other one.
    reads: (u32, u32),
    /// Runs while the system does not report every packet.
    timer: Option<Pin<Box<Sleep>>>,
}

/// The way from one side to the other.
#[derive(Default)]
struct Direction {
    /// Data that the writer did not take, at most `BUFFER` bytes unless the
    /// kernel gave back what was in transit.
    unsent: Vec<u8>,
    /// Later data that is still in the kernel.
    in_transit: Option<InTransit>,
    /// The part of `unsent` that comes before `in_transit`. The rest is later.
    ahead: usize,
    /// The latest read filled the buffer, so more is probably waiting.
    is_bulk: bool,
    /// Times that data arrived.
    reads: u32,
    pace: Pace,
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
        reader: &mut (impl AsyncRead + Direct + Unpin),
        writer: &mut (impl AsyncWrite + Direct + Unpin),
        buffer: &mut [u8],
        reads_of_other: u32,
    ) -> Poll<io::Result<()>> {
        while !self.is_done {
            // Two fast sides must not keep the thread from other connections.
            let budget = ready!(poll_proceed(context));
            if self.send_waiting(context, writer)?.is_ready()
                || self.start_transit(context, reader, writer)?.is_ready()
            {
                budget.made_progress();
            } else if self.in_transit.is_some() || !self.unsent.is_empty() {
                let room = buffer.len().saturating_sub(self.unsent.len());
                if self.has_ended || room == 0 {
                    return Poll::Pending;
                }
                // Reading on is the only way to notice that the reader closed
                // while the writer is stuck. Such a connection ends sooner.
                let count = ready!(read(context, reader, &mut buffer[..room]))?;
                budget.made_progress();
                self.has_ended = count == 0;
                self.is_bulk = count == room;
                self.count(count);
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
                self.is_bulk = count == buffer.len();
                self.count(count);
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
                ready!(self.poll_pace(context, reader, writer, reads_of_other))?;
                budget.made_progress();
            }
        }
        Poll::Ready(Ok(()))
    }

    fn count(&mut self, bytes: usize) {
        self.reads = self.reads.wrapping_add(1);
        self.pace.moved += bytes;
    }

    /// Called when all that was reported is done. Ready when there is more.
    fn poll_pace(
        &mut self,
        context: &mut Context<'_>,
        reader: &impl Direct,
        writer: &impl Direct,
        reads_of_other: u32,
    ) -> Poll<io::Result<()>> {
        let (Some(from), Some(_)) = (reader.tcp(), writer.tcp()) else { return Poll::Pending };
        if let Some(timer) = &mut self.pace.timer {
            ready!(timer.as_mut().poll(context));
            let mut found = pipe::look(from)?;
            let moved = self.pace.moved + found.as_ref().map_or(0, InTransit::held);
            // Someone who answers waits for our data to do so.
            let is_answered = reads_of_other.wrapping_sub(self.pace.reads.1) > 2;
            if moved < PACED_BYTES / 2 || is_answered {
                pipe::report_from(from, 1);
                self.pace = Pace { since: Some(Instant::now() + PACE_REST), ..Pace::default() };
                // From here on the system reports everything, but perhaps not
                // what came before.
                if found.is_none() {
                    found = pipe::look(from)?;
                }
            } else {
                timer.as_mut().reset(Instant::now() + PACE);
                (self.pace.moved, self.pace.reads) = (0, (self.reads, reads_of_other));
            }
            let Some(found) = found else {
                // The timer has to be asked again to wake this task.
                return if self.pace.timer.is_some() { Poll::Ready(Ok(())) } else { Poll::Pending };
            };
            self.reads = self.reads.wrapping_add(1);
            reader.touch();
            (self.in_transit, self.ahead) = (Some(found), 0);
            return Poll::Ready(Ok(()));
        }
        let now = Instant::now();
        let start = Pace { since: Some(now), moved: 0, reads: (self.reads, reads_of_other), timer: None };
        let Some(since) = self.pace.since else {
            self.pace = start;
            return Poll::Pending;
        };
        let Some(elapsed) = now.checked_duration_since(since).filter(|e| *e >= 2 * PACE) else {
            return Poll::Pending;
        };
        let periods = u32::try_from(elapsed.as_millis() / PACE.as_millis()).unwrap_or(u32::MAX);
        let reads = self.reads.wrapping_sub(self.pace.reads.0);
        let of_other = reads_of_other.wrapping_sub(self.pace.reads.1);
        let is_steady = self.pace.moved / PACED_BYTES >= periods as usize
            && reads / PACED_READS >= periods
            // Requests and answers in turn would each have to wait.
            && of_other <= reads / 4;
        self.pace = start;
        if !is_steady || !pipe::report_from(from, BUFFER as i32 * 4) {
            return Poll::Pending;
        }
        self.pace.timer = Some(Box::pin(sleep(PACE)));
        Poll::Ready(Ok(()))
    }

    /// Sends some of the data that the writer did not take before. Pending if
    /// it still takes none, or if there is none.
    fn send_waiting(
        &mut self,
        context: &mut Context<'_>,
        writer: &mut (impl AsyncWrite + Direct + Unpin),
    ) -> Poll<io::Result<()>> {
        if self.in_transit.is_none() {
            self.ahead = self.unsent.len();
        }
        if self.ahead > 0 {
            let count = ready!(write(context, writer, &self.unsent[..self.ahead]))?;
            self.needs_flush = true;
            self.ahead -= count;
            self.unsent.drain(..count);
            if self.unsent.is_empty() {
                self.unsent = Vec::new();
            }
            return Poll::Ready(Ok(()));
        }
        let (Some(transit), Some(to)) = (&mut self.in_transit, writer.tcp()) else { return Poll::Pending };
        match ready!(transit.poll_drain(context, to))? {
            Drained::Sent => writer.touch(),
            Drained::Returned(data) => drop(self.unsent.splice(..0, data)),
        }
        if transit.held() == 0 {
            self.in_transit = None;
        }
        Poll::Ready(Ok(()))
    }

    /// Moves bulk data into the kernel's hands, if it can do that. Everything
    /// else, such as the end of the data, is left to a read.
    fn start_transit(
        &mut self,
        context: &mut Context<'_>,
        reader: &impl Direct,
        writer: &impl Direct,
    ) -> Poll<io::Result<()>> {
        if !self.is_bulk || self.has_ended || self.in_transit.is_some() {
            return Poll::Pending;
        }
        let (Some(from), Some(_)) = (reader.tcp(), writer.tcp()) else { return Poll::Pending };
        self.in_transit = ready!(pipe::poll_fill(context, from))?;
        // Copying is cheaper for little data.
        self.is_bulk = self.in_transit.as_ref().is_some_and(|transit| transit.held() >= BUFFER);
        if self.in_transit.is_none() {
            return Poll::Pending;
        }
        self.ahead = self.unsent.len();
        self.count(self.in_transit.as_ref().map_or(0, InTransit::held));
        reader.touch();
        Poll::Ready(Ok(()))
    }
}

/// Copies in both directions. When one side ends, the other can still send.
/// Returns when both have ended, or at the first error.
pub async fn relay(
    a: &mut (impl AsyncRead + AsyncWrite + Direct + Unpin),
    b: &mut (impl AsyncRead + AsyncWrite + Direct + Unpin),
) -> io::Result<()> {
    let (mut there, mut back) = (Direction::default(), Direction::default());
    poll_fn(|context| {
        let mut buffer = SPARE.take().unwrap_or_else(|| vec![0; BUFFER].into());
        let (reads_there, reads_back) = (there.reads, back.reads);
        let there = there.poll(context, a, b, &mut buffer, reads_back);
        let back = back.poll(context, b, a, &mut buffer, reads_there);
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
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, BufStream, DuplexStream, Join, duplex},
        time::{Instant, timeout},
    };

    /// Streams whose data has to pass through their code.
    macro_rules! indirect {
        ($($stream:ty $(, $parameter:ident)*;)*) => {
            $(impl<$($parameter),*> Direct for $stream {
                fn tcp(&self) -> Option<&TcpStream> {
                    None
                }
            })*
        };
    }
    indirect! {
        DuplexStream;
        BufStream<DuplexStream>;
        Endless;
        Join<R, W>, R, W;
        Interrupting<S>, S;
        Nested<S>, S;
    }

    /// Longer than everything these tests wait for.
    const LONG: Duration = Duration::from_secs(1800);

    /// Bytes that show it when some are lost, repeated or swapped.
    pub(super) fn pattern(length: usize, seed: u64) -> Vec<u8> {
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
                activity.until_idle(LONG, std::pin::pin!(copy)).await.is_some()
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
        assert!(size < 320, "the future of a relay has {size} bytes | expected: less than 320");

        // Even after data had to wait.
        let mut direction = Direction { unsent: vec![1; BUFFER], ..Direction::default() };
        let (_client, mut reader) = duplex(64);
        let (_origin, mut writer) = duplex(BUFFER);
        let mut buffer = vec![0; BUFFER];
        let poll = poll_fn(|context| {
            Poll::Ready(direction.poll(context, &mut reader, &mut writer, &mut buffer, 0).is_pending())
        });
        assert!(poll.await, "expected: waiting for more data");
        assert_eq!(direction.unsent.capacity(), 0, "bytes still allocated after all were sent");
    }
}

/// Transfers inside the kernel, which other systems do not have.
#[cfg(all(test, target_os = "linux"))]
mod kernel_tests {
    use super::{tests::pattern, *};
    use std::{pin::pin, time::Duration};
    use tipiti_platform::pipe::testing;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpSocket,
        time::timeout,
    };

    const LONG: Duration = Duration::from_secs(1800);

    /// Two ends of a connection over the network stack. What the second one
    /// sends has little room on the way, unless the system decides otherwise.
    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let (listener, client) = (TcpSocket::new_v4().unwrap(), TcpSocket::new_v4().unwrap());
        listener.set_send_buffer_size(4096).unwrap();
        client.set_recv_buffer_size(4096).unwrap();
        listener.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = listener.listen(1).unwrap();
        let client = client.connect(listener.local_addr().unwrap());
        let (client, accepted) = tokio::join!(client, listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    /// Reads to the end, with a pause now and then if `is_slow`.
    async fn receive(mut reader: impl AsyncRead + Unpin, is_slow: bool) -> Vec<u8> {
        let mut received = Vec::new();
        while reader.read_buf(&mut received).await.unwrap() > 0 {
            if is_slow && received.len().is_multiple_of(7) {
                tokio::time::sleep(Duration::from_micros(300)).await;
            }
            received.reserve(100_000);
        }
        received
    }

    /// Sends other data in each direction through a relay between sockets.
    async fn exchange_over_sockets(is_slow: bool, seed: u64) {
        let ((client, near), (origin, mut far)) = (tcp_pair().await, tcp_pair().await);
        let (mut near, activity) = Watched::new(near);
        let work =
            tokio::spawn(async move { activity.until_idle(LONG, pin!(relay(&mut near, &mut far))).await });
        let (up, down) = (pattern(2_000_001, seed), pattern(3_000_003, seed + 1));
        let exchange = async |stream: TcpStream, send: &[u8], is_slow| {
            let (reader, mut writer) = stream.into_split();
            let sending = async {
                writer.write_all(send).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            tokio::join!(sending, receive(reader, is_slow)).1
        };
        let (at_client, at_origin) =
            tokio::join!(exchange(client, &up, is_slow), exchange(origin, &down, false));
        assert!(at_origin == up, "slow: {is_slow} | the origin got other bytes than the client sent");
        assert!(at_client == down, "slow: {is_slow} | the client got other bytes than the origin sent");
        work.await.unwrap().expect("not idle").unwrap();
    }

    fn block_on(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(test);
    }

    #[tokio::test]
    async fn large_transfers_between_sockets_arrive_intact() {
        for (is_slow, seed) in [(false, 10), (true, 20)] {
            exchange_over_sockets(is_slow, seed).await;
        }
        let exchanges = (0..8).map(|n| tokio::spawn(exchange_over_sockets(n % 2 == 0, 100 + 2 * n)));
        for exchange in exchanges.collect::<Vec<_>>() {
            exchange.await.unwrap();
        }
        assert!(testing::fills() > 0, "no data stayed in the kernel");
    }

    #[test]
    fn data_is_copied_when_the_system_refuses_to_move_it() {
        testing::with_each_refusal(|refuse| {
            refuse();
            block_on(exchange_over_sockets(false, 30));
            assert_eq!(testing::fills(), 0, "times that data stayed in the kernel");
        });
    }

    /// Sends `sent` as a line of a certain speed would deliver it: in packets
    /// of `size` bytes, `gap` apart. The sender has a thread of its own.
    fn send_slowly(mut origin: std::net::TcpStream, sent: Vec<u8>, size: usize, gap: Duration) {
        use std::io::Write;
        std::thread::spawn(move || {
            for packet in sent.chunks(size) {
                origin.write_all(packet).unwrap();
                // Never catches up, which would be a burst.
                let written = std::time::Instant::now();
                while written.elapsed() < gap {
                    std::hint::spin_loop();
                }
            }
            // Keeps the connection open, so that its end reports nothing.
            std::thread::sleep(Duration::from_secs(20));
        });
    }

    /// The end of a relay on which the client reads, and one where the origin
    /// sends.
    async fn paced_pair() -> (TcpStream, std::net::TcpStream) {
        let ((client, mut near), (origin, mut far)) = (tcp_pair().await, tcp_pair().await);
        origin.set_nodelay(true).unwrap();
        let origin = origin.into_std().unwrap();
        origin.set_nonblocking(false).unwrap();
        tokio::spawn(async move { relay(&mut near, &mut far).await });
        (client, origin)
    }

    #[tokio::test]
    async fn a_steady_stream_is_collected_and_its_last_bytes_do_not_wait() {
        let (mut client, origin) = paced_pair().await;
        let (sent, before) = (pattern(6_000_001, 40), testing::looks());
        send_slowly(origin, sent.clone(), 1448, Duration::from_micros(50));
        let mut received = vec![0; sent.len()];
        let complete = timeout(Duration::from_secs(10), client.read_exact(&mut received)).await;
        assert!(complete.is_ok(), "the last bytes did not arrive while the connection stayed open");
        assert!(received == sent, "the client got other bytes than the origin sent");
        let looks = testing::looks() - before;
        assert!(looks > 5, "{looks} collections in 200 ms or more | expected: more than 5");
    }

    #[tokio::test]
    async fn a_slow_stream_is_not_delayed() {
        let (mut client, origin) = paced_pair().await;
        let (sent, before) = (pattern(200_000, 41), testing::looks());
        send_slowly(origin, sent.clone(), 1448, Duration::from_millis(1));
        client.read_exact(&mut vec![0; sent.len()]).await.unwrap();
        assert_eq!(testing::looks() - before, 0, "collections at 12 Mbit/s");
    }

    /// Pacing would add a millisecond to every turn.
    #[tokio::test]
    async fn requests_and_answers_in_turn_are_not_delayed() {
        let ((mut client, mut near), (mut origin, mut far)) = (tcp_pair().await, tcp_pair().await);
        tokio::spawn(async move { relay(&mut near, &mut far).await });
        let before = testing::looks();
        let mut buffer = [0; 4096];
        for _ in 0..5_000 {
            client.write_all(&[1; 100]).await.unwrap();
            origin.read_exact(&mut buffer[..100]).await.unwrap();
            origin.write_all(&[2; 4096]).await.unwrap();
            client.read_exact(&mut buffer).await.unwrap();
        }
        assert_eq!(testing::looks() - before, 0, "collections between requests and answers");
    }

    #[tokio::test]
    async fn small_messages_stay_out_of_the_kernels_pipes() {
        let ((mut client, mut near), (mut origin, mut far)) = (tcp_pair().await, tcp_pair().await);
        let work = tokio::spawn(async move { relay(&mut near, &mut far).await });
        let mut buffer = [0; 1000];
        for size in [1, 100, 1000] {
            client.write_all(&vec![3; size]).await.unwrap();
            origin.read_exact(&mut buffer[..size]).await.unwrap();
        }
        drop((client, origin));
        work.await.unwrap().unwrap();
        assert_eq!(testing::fills(), 0, "pipes filled for messages of at most 1000 bytes");
    }

    #[tokio::test]
    async fn data_of_a_cancelled_connection_never_reaches_another() {
        for round in 0..20 {
            let ((client, mut near), (mut origin, mut far)) = (tcp_pair().await, tcp_pair().await);
            let mut work = Box::pin(async move { relay(&mut near, &mut far).await });
            let secret = vec![0xEE; 1 << 18];
            // Nobody reads at the client, so the relay is left with data.
            let sending = async {
                while timeout(Duration::from_millis(30), origin.write_all(&secret)).await.is_ok() {}
            };
            tokio::select! { _ = &mut work => panic!("the relay ended"), () = sending => {} }
            drop((work, client));

            let ((mut client, mut near), (mut origin, mut far)) = (tcp_pair().await, tcp_pair().await);
            let sent = vec![0x11; 1 << 20];
            let exchange = async {
                let sending = async {
                    origin.write_all(&sent).await.unwrap();
                    origin.shutdown().await.unwrap();
                };
                let received = tokio::join!(sending, receive(&mut client, false)).1;
                client.shutdown().await.unwrap();
                received
            };
            let (received, result) = tokio::join!(exchange, relay(&mut near, &mut far));
            result.unwrap();
            assert!(received == sent, "round {round} | {} bytes, others than were sent", received.len());
        }
        assert!(testing::fills() > 0, "no data stayed in the kernel");
    }

    #[tokio::test]
    async fn a_receiver_that_is_gone_ends_the_relay() {
        let ((client, mut near), (mut origin, mut far)) = (tcp_pair().await, tcp_pair().await);
        let mut work = Box::pin(relay(&mut near, &mut far));
        let sending = async {
            while timeout(Duration::from_millis(300), origin.write_all(&[7; 50_000])).await.is_ok() {}
        };
        tokio::select! { _ = &mut work => panic!("the relay ended"), () = sending => {} }
        drop(client);
        let result = timeout(Duration::from_secs(5), work).await;
        assert!(matches!(result, Ok(Err(_))), "{result:?} | expected: an error, because the client is gone");
    }

    /// A transfer from `origin` to `client` in the middle.
    struct Stuck {
        direction: Direction,
        origin: TcpStream,
        far: TcpStream,
        near: TcpStream,
        client: TcpStream,
        sent: Vec<u8>,
    }

    impl Stuck {
        /// Sends bulk data until the client, which does not read, takes no
        /// more of it.
        async fn new() -> Self {
            let ((client, near), (origin, far)) = (tcp_pair().await, tcp_pair().await);
            let mut stuck =
                Self { direction: Direction::default(), origin, far, near, client, sent: Vec::new() };
            while stuck.direction.in_transit.is_none() {
                // As after a read that filled the buffer.
                stuck.direction.is_bulk = true;
                stuck.send(3000).await;
                stuck.step().await;
            }
            stuck
        }

        async fn send(&mut self, length: usize) {
            let part = pattern(length, 1 + self.sent.len() as u64);
            self.origin.write_all(&part).await.unwrap();
            self.sent.extend(part);
            self.far.readable().await.unwrap();
        }

        /// Polls once; whether the transfer is done.
        async fn step(&mut self) -> bool {
            let Self { direction, far, near, .. } = self;
            let mut buffer = vec![0; BUFFER];
            poll_fn(|context| Poll::Ready(direction.poll(context, far, near, &mut buffer, 0)))
                .await
                .map(Result::unwrap)
                .is_ready()
        }

        async fn step_until(&mut self, what: &str, is_reached: impl Fn(&Direction) -> bool) {
            let steps = async {
                while !is_reached(&self.direction) {
                    self.step().await;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            assert!(timeout(Duration::from_secs(10), steps).await.is_ok(), "never happened: {what}");
        }

        /// Lets the client read, and checks that it gets everything in order.
        async fn finish(mut self) {
            self.origin.shutdown().await.unwrap();
            let Self { mut direction, mut far, mut near, client, sent, .. } = self;
            let mut buffer = vec![0; BUFFER];
            let moving = poll_fn(|context| direction.poll(context, &mut far, &mut near, &mut buffer, 0));
            let (received, result) = tokio::join!(receive(client, false), moving);
            result.unwrap();
            assert!(received == sent, "{} bytes arrived | expected: the {} sent", received.len(), sent.len());
        }
    }

    #[tokio::test]
    async fn a_sender_that_closes_is_noticed_while_its_data_is_stuck() {
        let mut stuck = Stuck::new().await;
        stuck.send(500).await;
        stuck.step_until("500 more bytes were read", |direction| direction.unsent.len() >= 500).await;
        stuck.origin.shutdown().await.unwrap();
        stuck.step_until("the end was noticed", |direction| direction.has_ended).await;
        assert!(!stuck.direction.is_done, "the client did not get everything yet");
        assert!(stuck.direction.in_transit.is_some(), "no data in the kernel");
        stuck.finish().await;
    }

    #[test]
    fn data_that_the_kernel_gives_back_stays_in_order() {
        testing::with_each_refusal(|refuse| {
            block_on(async {
                let mut stuck = Stuck::new().await;
                stuck.send(500).await;
                stuck.step_until("500 more bytes were read", |direction| direction.unsent.len() >= 500).await;
                refuse();
                stuck.finish().await;
            });
        });
    }

    #[tokio::test]
    async fn a_stuck_transfer_holds_a_limited_amount() {
        let mut stuck = Stuck::new().await;
        // Much more than there is room for on the way.
        let data = vec![1; 1 << 20];
        let _ = timeout(Duration::from_millis(100), stuck.origin.write_all(&data)).await;
        for _ in 0..20 {
            stuck.step().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let in_transit = stuck.direction.in_transit.as_ref().map_or(0, InTransit::held);
        let unsent = stuck.direction.unsent.len();
        assert!(in_transit <= 64 << 10, "{in_transit} bytes in the kernel | expected: at most 64 KiB");
        assert!(unsent <= BUFFER, "{unsent} bytes in memory | expected: at most {BUFFER}");
    }

    #[tokio::test(start_paused = true)]
    async fn data_that_stays_in_the_kernel_counts_as_activity() {
        let ((_client, near), (mut origin, far)) = (tcp_pair().await, tcp_pair().await);
        let ((mut near, of_near), (mut far, of_far)) = (Watched::new(near), Watched::new(far));
        tokio::time::advance(LONG - Duration::from_secs(1)).await;
        origin.write_all(&[1; 100]).await.unwrap();
        far.get_ref().readable().await.unwrap();
        let mut direction = Direction { is_bulk: true, ..Direction::default() };
        let mut buffer = vec![0; BUFFER];
        let poll = poll_fn(|context| {
            Poll::Ready(direction.poll(context, &mut far, &mut near, &mut buffer, 0).is_pending())
        });
        assert!(poll.await, "expected: waiting for more data");
        assert_eq!(testing::fills(), 1, "times that data stayed in the kernel");
        for (side, activity) in [("receiver", of_near), ("sender", of_far)] {
            let result =
                timeout(Duration::from_secs(60), activity.until_idle(LONG, std::future::pending::<()>()));
            assert!(result.await.is_err(), "the {side} counts as idle right after a transfer");
        }
    }

    /// The client is slower than the origin all the time, so there is always
    /// data that waits.
    #[tokio::test]
    async fn a_slow_client_does_not_end_transfers_in_the_kernel() {
        let mut stuck = Stuck::new().await;
        let (sent, before) = (pattern(1 << 20, 9), testing::fills());
        stuck.sent.extend(&sent);
        let Stuck { mut direction, mut origin, mut far, mut near, client, sent: all, .. } = stuck;
        let mut buffer = vec![0; BUFFER];
        let moving = poll_fn(|context| direction.poll(context, &mut far, &mut near, &mut buffer, 0));
        let sending = async {
            origin.write_all(&sent).await.unwrap();
            origin.shutdown().await.unwrap();
        };
        let ((), received, result) = tokio::join!(sending, receive(client, true), moving);
        result.unwrap();
        assert!(received == all, "{} bytes arrived | expected: the {} sent", received.len(), all.len());
        let fills = testing::fills() - before;
        assert!(fills >= 10, "{fills} transfers in the kernel for 1 MiB | expected: at least 10");
    }
}
