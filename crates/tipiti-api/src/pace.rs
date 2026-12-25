//! How long a client of the panel may take.
//!
//! A browser that asks again every few seconds should keep its connection,
//! because a new one costs a TLS handshake. But a client that sends its request
//! byte by byte must not hold one of the few connections. So a quiet connection
//! may stay between two requests, and a request that began has to arrive soon.

use hyper::{
    Request, Response,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, ready},
    time::Duration,
};
use tipiti_platform::activity::Watched;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::{Instant, sleep_until},
};

/// The first request has this long from the start of the connection, later ones
/// from their first byte.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Longer than the slowest poll of the panel, which is 60 seconds. Live events
/// are sent more often, so other silent clients are stuck.
const IDLE: Duration = Duration::from_secs(75);

#[derive(Clone, Copy)]
enum Phase {
    Head { began: Instant },
    Answering,
    BetweenRequests,
}

/// What a connection is waiting for.
struct Pace {
    phase: Mutex<Phase>,
    head_began: Notify,
}

impl Pace {
    fn new() -> Arc<Self> {
        let phase = Mutex::new(Phase::Head { began: Instant::now() });
        Arc::new(Self { phase, head_began: Notify::new() })
    }

    fn phase(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn received(&self) {
        let mut phase = self.phase();
        if matches!(*phase, Phase::BetweenRequests) {
            *phase = Phase::Head { began: Instant::now() };
            self.head_began.notify_one();
        }
    }

    /// The head is complete. The answer ends when the result is dropped.
    fn answer(self: &Arc<Self>) -> Answering {
        *self.phase() = Phase::Answering;
        Answering(self.clone())
    }

    /// Returns when the head of a request takes too long.
    async fn head_is_overdue(&self) {
        loop {
            let phase = *self.phase();
            match phase {
                Phase::Head { began } if began.elapsed() >= HEAD_TIMEOUT => return,
                Phase::Head { began } => sleep_until(began + HEAD_TIMEOUT).await,
                Phase::Answering | Phase::BetweenRequests => self.head_began.notified().await,
            }
        }
    }
}

struct Answering(Arc<Pace>);

impl Drop for Answering {
    fn drop(&mut self) {
        *self.0.phase() = Phase::BetweenRequests;
    }
}

/// The body of an answer. HTTP drops it once it has taken everything.
struct AnswerBody<B> {
    body: B,
    _answering: Answering,
}

impl<B: Body<Data = Bytes> + Unpin> Body for AnswerBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        Pin::new(&mut self.body).poll_frame(context)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Reports to [`Pace`] when bytes arrive.
struct PacedStream<S> {
    stream: S,
    pace: Arc<Pace>,
}

impl<S: AsyncRead + Unpin> AsyncRead for PacedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(context, buffer))?;
        if buffer.filled().len() > before {
            self.pace.received();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PacedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(context, buffers)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// Answers the requests of one connection until either side ends it or the
/// client takes too long.
pub async fn serve<B, F>(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    handle: impl Fn(Request<Incoming>) -> F,
) -> io::Result<()>
where
    B: Body<Data = Bytes, Error = Infallible> + Unpin + 'static,
    F: Future<Output = Response<B>>,
{
    let pace = Pace::new();
    let (stream, activity) = Watched::new(PacedStream { stream, pace: pace.clone() });
    let service = service_fn(|request| {
        let answering = pace.answer();
        let answer = handle(request);
        async move { Ok::<_, Infallible>(answer.await.map(|body| AnswerBody { body, _answering: answering })) }
    });
    let mut connection = std::pin::pin!(
        http1::Builder::new()
            // Would also count the time between requests.
            .header_read_timeout(None)
            .max_buf_size(32 << 10)
            .serve_connection(TokioIo::new(stream), service)
    );
    tokio::select! {
        // A client that does not read its answers would otherwise stay forever.
        result = activity.until_idle(IDLE, connection.as_mut()) => result.unwrap_or(Ok(())).map_err(io::Error::other),
        () = pace.head_is_overdue() => Err(io::ErrorKind::TimedOut.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{Full, StreamBody, combinators::BoxBody};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
        time::sleep,
    };

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: a\r\n\r\n";

    /// Sends one frame a second, 100 times.
    struct SlowEvents {
        sent: u32,
        next: Pin<Box<tokio::time::Sleep>>,
    }

    impl futures_core::Stream for SlowEvents {
        type Item = Result<Frame<Bytes>, Infallible>;
        fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if self.sent == 100 {
                return Poll::Ready(None);
            }
            ready!(self.next.as_mut().poll(context));
            self.sent += 1;
            self.next.as_mut().reset(Instant::now() + Duration::from_secs(1));
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"event")))))
        }
    }

    fn connect() -> (DuplexStream, tokio::task::JoinHandle<io::Result<()>>) {
        let (client, server) = duplex(1 << 16);
        let handle = |request: Request<Incoming>| async move {
            let body = match request.uri().path() {
                "/events" => {
                    let next = Box::pin(sleep(Duration::from_secs(1)));
                    BoxBody::new(StreamBody::new(SlowEvents { sent: 0, next }))
                }
                _ => BoxBody::new(Full::new(Bytes::from_static(b"ok"))),
            };
            Response::new(body)
        };
        (client, tokio::spawn(serve(server, handle)))
    }

    async fn ask(client: &mut DuplexStream) {
        client.write_all(REQUEST).await.unwrap();
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\nok") {
            let read = client.read_buf(&mut answer).await.unwrap();
            assert!(read > 0, "expected: an answer | received: the end after {answer:?}");
        }
    }

    /// Seconds until the server closes the connection.
    async fn seconds_until_closed(mut client: DuplexStream) -> u64 {
        let started = Instant::now();
        let mut rest = Vec::new();
        let _ = client.read_to_end(&mut rest).await;
        started.elapsed().as_secs()
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_stays_between_the_polls_of_the_panel() {
        let (mut client, server) = connect();
        for seconds in [0, 15, 30, 60, 60] {
            sleep(Duration::from_secs(seconds)).await;
            ask(&mut client).await;
        }
        assert!(!server.is_finished());
        assert_eq!(seconds_until_closed(client).await, IDLE.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_without_a_first_request_is_closed_soon() {
        let (client, _server) = connect();
        assert_eq!(seconds_until_closed(client).await, HEAD_TIMEOUT.as_secs());
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_arrives_byte_by_byte_is_cut_off() {
        for asked_before in [false, true] {
            let (mut client, server) = connect();
            if asked_before {
                ask(&mut client).await;
                sleep(Duration::from_secs(50)).await;
            }
            let started = Instant::now();
            for byte in REQUEST {
                if client.write_all(&[*byte]).await.is_err() {
                    break;
                }
                sleep(Duration::from_secs(1)).await;
            }
            assert!(server.await.unwrap().is_err(), "asked before: {asked_before}");
            let elapsed = started.elapsed().as_secs();
            assert!(
                (10..=11).contains(&elapsed),
                "asked before: {asked_before} | closed after {elapsed} s | expected: 10"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_answer_is_not_cut_off_when_the_next_request_is_early() {
        let (mut client, server) = connect();
        client.write_all(b"GET /events HTTP/1.1\r\nhost: a\r\n\r\n").await.unwrap();
        sleep(Duration::from_secs(5)).await;
        // Half of the next request, long before the answer ends.
        client.write_all(&REQUEST[..5]).await.unwrap();
        sleep(Duration::from_secs(90)).await;
        assert!(!server.is_finished(), "closed during the answer");
        sleep(Duration::from_secs(10)).await;
        client.write_all(&REQUEST[5..]).await.unwrap();
        let mut answers = Vec::new();
        while !answers.ends_with(b"\r\n\r\nok") {
            assert!(client.read_buf(&mut answers).await.unwrap() > 0, "closed before the second answer");
        }
        assert_eq!(answers.windows(5).filter(|w| w == b"event").count(), 100);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_is_closed() {
        let (client, server) = duplex(16);
        let handle = |_| async { Response::new(Full::new(Bytes::from(vec![0; 1 << 20]))) };
        let server = tokio::spawn(serve(server, handle));
        let (_read, mut write) = tokio::io::split(client);
        write.write_all(REQUEST).await.unwrap();
        let started = Instant::now();
        assert!(server.await.unwrap().is_ok());
        assert_eq!(started.elapsed().as_secs(), IDLE.as_secs());
    }
}
