//! Pipes and `splice`.

use super::Drained;
use std::{
    cell::Cell,
    io::{self, Read},
    os::fd::{AsRawFd, RawFd},
    ptr::null_mut,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
};
use tokio::{io::Interest, net::TcpStream};

/// Bytes moved at once, and the most that waits for a slow receiver.
const LIMIT: usize = 64 << 10;
/// Capacity to ask for. Every packet takes a page of it, however small the
/// packet is, so the usual 16 pages hold far less than `LIMIT`.
const CAPACITY: libc::c_int = 256 << 10;
/// Pipes at the same time. Each needs two descriptors, and one whose receiver
/// is slow keeps them.
const MAX_PIPES: usize = 64;
/// At most one of so many descriptors of the process belongs to a pipe. The
/// others are for connections, which fail without them.
const DESCRIPTORS_PER_PIPE_END: usize = 32;
static PIPES: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// An empty pipe for the next transfer.
    static SPARE: Cell<Option<Pipe>> = const { Cell::new(None) };
    /// The system refused `splice`, and will refuse it again. Filters of
    /// system calls belong to threads, so each thread finds out by itself.
    static IS_REFUSED: Cell<bool> = const { Cell::new(false) };
}

fn max_pipes(descriptors: usize) -> usize {
    MAX_PIPES.min(descriptors / DESCRIPTORS_PER_PIPE_END / 2)
}

/// Descriptors that the process may have open. It raises the limit when it
/// starts and leaves it alone afterwards.
fn descriptor_limit() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: the call gets a valid structure.
        let result = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
        if result == 0 { usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX) } else { 0 }
    })
}

/// Counts a pipe in `taken`.
struct Permit(&'static AtomicUsize);

impl Permit {
    fn take(taken: &'static AtomicUsize, max: usize) -> Option<Self> {
        let permit = Self(taken);
        // Too many: dropping the permit takes this one back.
        (taken.fetch_add(1, Ordering::Relaxed) < max).then_some(permit)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Pipe {
    reader: io::PipeReader,
    writer: io::PipeWriter,
    _permit: Permit,
}

impl Pipe {
    /// `None` when there are enough, or no descriptors left.
    fn open(taken: &'static AtomicUsize, max: usize) -> Option<Self> {
        let permit = Permit::take(taken, max)?;
        let (reader, writer) = io::pipe().ok()?;
        // SAFETY: changes only the pipe that was just made. It works with its
        // first capacity as well if the system does not allow more.
        unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETPIPE_SZ, CAPACITY) };
        Some(Self { reader, writer, _permit: permit })
    }
}

fn splice(from: RawFd, to: RawFd, count: usize) -> io::Result<usize> {
    // SAFETY: the kernel checks the descriptors, and without offsets no
    // memory of this process is involved.
    let moved = unsafe { libc::splice(from, null_mut(), to, null_mut(), count, libc::SPLICE_F_NONBLOCK) };
    usize::try_from(moved).map_err(|_| io::Error::last_os_error())
}

/// Tells a system or a filter that does not permit `splice` from a connection
/// that failed. Connections do not fail with these errors.
fn is_refusal(error: &io::Error) -> bool {
    let refusals = [libc::EINVAL, libc::ENOSYS, libc::EPERM, libc::EACCES, libc::EOPNOTSUPP];
    error.raw_os_error().is_some_and(|code| refusals.contains(&code))
}

/// Data that left one connection and did not reach the other yet.
pub struct InTransit {
    /// `None` once it is empty and serves other transfers.
    pipe: Option<Pipe>,
    held: usize,
}

/// Makes the system report received data only from this amount on. It always
/// reports the end and errors, and a full buffer. Refuses more than one byte if
/// [`look`] would not find the rest.
pub fn report_from(stream: &TcpStream, bytes: i32) -> bool {
    if bytes > 1 && IS_REFUSED.get() {
        return false;
    }
    // SAFETY: the kernel reads one integer of the given size.
    let result = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVLOWAT,
            (&raw const bytes).cast(),
            size_of::<i32>() as libc::socklen_t,
        )
    };
    result == 0
}

/// Like [`poll_fill`], but asks the connection itself, for data that the system
/// did not report because of [`report_from`]. `None` when there is none.
pub fn look(from: &TcpStream) -> io::Result<Option<InTransit>> {
    if IS_REFUSED.get() {
        return Ok(None);
    }
    let Some(pipe) = SPARE.take().or_else(|| Pipe::open(&PIPES, max_pipes(descriptor_limit()))) else {
        return Ok(None);
    };
    let result = loop {
        match splice(from.as_raw_fd(), pipe.writer.as_raw_fd(), LIMIT) {
            // The end is reported, and left to a read.
            Ok(0) => break Ok(None),
            Ok(held) => {
                #[cfg(any(test, feature = "test-util"))]
                testing::LOOKS.set(testing::LOOKS.get() + 1);
                return Ok(Some(InTransit { pipe: Some(pipe), held }));
            }
            Err(error) => match error.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory => break Ok(None),
                _ if is_refusal(&error) => {
                    IS_REFUSED.set(true);
                    break Ok(None);
                }
                _ => break Err(error),
            },
        }
    };
    SPARE.set(Some(pipe));
    result
}

/// Takes data that `from` received. `None` means that an ordinary read has to
/// do it, which also tells the end of the data.
pub fn poll_fill(context: &mut Context<'_>, from: &TcpStream) -> Poll<io::Result<Option<InTransit>>> {
    if IS_REFUSED.get() {
        return Poll::Ready(Ok(None));
    }
    // Only an empty pipe is filled: a full one gives the same error as a
    // connection without data.
    let Some(pipe) = SPARE.take().or_else(|| Pipe::open(&PIPES, max_pipes(descriptor_limit()))) else {
        return Poll::Ready(Ok(None));
    };
    let result = loop {
        if from.poll_read_ready(context)?.is_pending() {
            break Poll::Pending;
        }
        match from.try_io(Interest::READABLE, || splice(from.as_raw_fd(), pipe.writer.as_raw_fd(), LIMIT)) {
            Ok(0) => break Poll::Ready(Ok(None)),
            Ok(held) => {
                #[cfg(any(test, feature = "test-util"))]
                testing::FILLS.set(testing::FILLS.get() + 1);
                return Poll::Ready(Ok(Some(InTransit { pipe: Some(pipe), held })));
            }
            Err(error) => match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => {}
                // A read may still work.
                io::ErrorKind::OutOfMemory => break Poll::Ready(Ok(None)),
                _ if is_refusal(&error) => {
                    IS_REFUSED.set(true);
                    return Poll::Ready(Ok(None));
                }
                // The system reports the error of a connection only once. A
                // read would take it for the regular end of the data.
                _ => break Poll::Ready(Err(error)),
            },
        }
    };
    // Nothing went into the pipe.
    SPARE.set(Some(pipe));
    result
}

impl InTransit {
    /// Bytes that did not reach the other connection yet.
    pub fn held(&self) -> usize {
        self.held
    }

    /// Sends what `to` takes now.
    pub fn poll_drain(&mut self, context: &mut Context<'_>, to: &TcpStream) -> Poll<io::Result<Drained>> {
        let Some(pipe) = &mut self.pipe else { return Poll::Ready(Ok(Drained::Sent)) };
        loop {
            ready!(to.poll_write_ready(context))?;
            match to.try_io(Interest::WRITABLE, || splice(pipe.reader.as_raw_fd(), to.as_raw_fd(), self.held))
            {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(moved) => {
                    self.held -= moved;
                    if self.held == 0 {
                        SPARE.set(self.pipe.take());
                    }
                    return Poll::Ready(Ok(Drained::Sent));
                }
                Err(error) => match error.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => {}
                    _ if is_refusal(&error) => {
                        IS_REFUSED.set(true);
                        let mut data = vec![0; self.held];
                        pipe.reader.read_exact(&mut data)?;
                        (self.pipe, self.held) = (None, 0);
                        return Poll::Ready(Ok(Drained::Returned(data)));
                    }
                    _ => return Poll::Ready(Err(error)),
                },
            }
        }
    }
}

/// For tests, also of other crates.
#[cfg(any(test, feature = "test-util"))]
pub mod testing {
    use super::*;

    thread_local! {
        pub(super) static FILLS: Cell<usize> = const { Cell::new(0) };
        pub(super) static LOOKS: Cell<usize> = const { Cell::new(0) };
    }

    /// How often this thread put data into a pipe.
    pub fn fills() -> usize {
        FILLS.get()
    }

    /// How often this thread found data that the system had not reported.
    pub fn looks() -> usize {
        LOOKS.get()
    }

    /// Makes `splice` fail in this thread from now on, as a filter of system
    /// calls does in containers and services.
    fn refuse_splice(error: libc::c_int) {
        let load_number = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        let skip_unless_equal = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        let answer = (libc::BPF_RET | libc::BPF_K) as u16;
        let refusal = libc::SECCOMP_RET_ERRNO | error as u32;
        let mut filter = [
            libc::sock_filter { code: load_number, jt: 0, jf: 0, k: 0 },
            libc::sock_filter { code: skip_unless_equal, jt: 0, jf: 1, k: libc::SYS_splice as u32 },
            libc::sock_filter { code: answer, jt: 0, jf: 0, k: refusal },
            libc::sock_filter { code: answer, jt: 0, jf: 0, k: libc::SECCOMP_RET_ALLOW },
        ];
        let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_mut_ptr() };
        // SAFETY: the kernel copies the filter, which outlives the calls.
        let result = unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &raw const program)
        };
        assert_eq!(result, 0, "cannot install the filter: {}", io::Error::last_os_error());
    }

    /// Runs `test` once for every way in which the system can refuse. It does
    /// so from the moment when `test` calls its argument.
    pub fn with_each_refusal(test: fn(&dyn Fn())) {
        for error in [libc::EINVAL, libc::ENOSYS, libc::EPERM] {
            // A thread of its own, because the filter stays until it ends.
            let result = std::thread::spawn(move || test(&|| refuse_splice(error))).join();
            assert!(result.is_ok(), "failed when splice gives: {}", io::Error::from_raw_os_error(error));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::SockRef;
    use std::future::poll_fn;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (client, accepted) = tokio::join!(client, listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    /// Data in transit that a connection received.
    async fn filled(data: &[u8]) -> InTransit {
        let (mut sender, receiver) = tcp_pair().await;
        sender.write_all(data).await.unwrap();
        let transit = poll_fn(|context| poll_fill(context, &receiver)).await.unwrap();
        transit.expect("splice works here")
    }

    fn spare() -> Option<RawFd> {
        let spare = SPARE.take();
        let descriptor = spare.as_ref().map(|pipe| pipe.reader.as_raw_fd());
        SPARE.set(spare);
        descriptor
    }

    #[test]
    fn the_number_of_pipes_is_limited() {
        static TAKEN: AtomicUsize = AtomicUsize::new(0);
        let open = || Pipe::open(&TAKEN, MAX_PIPES);
        let pipes: Vec<_> = std::iter::from_fn(open).take(MAX_PIPES + 1).collect();
        assert_eq!(pipes.len(), MAX_PIPES);
        assert!(open().is_none(), "one more than {MAX_PIPES} pipes");
        drop(pipes);
        assert_eq!(TAKEN.load(Ordering::Relaxed), 0, "pipes counted after all were closed");
        assert!(open().is_some(), "no pipe after all were closed");
        // Pipes leave the descriptors to connections when there are few.
        for (descriptors, expected) in [(65_536, 64), (4096, 64), (1024, 16), (63, 0), (0, 0)] {
            assert_eq!(max_pipes(descriptors), expected, "pipes with {descriptors} descriptors");
        }
    }

    #[tokio::test]
    async fn a_pipe_serves_again_only_when_it_is_empty() {
        let mut transit = filled(b"data").await;
        assert_eq!(transit.held(), 4);
        let pipe = transit.pipe.as_ref().unwrap().reader.as_raw_fd();
        assert_eq!(spare(), None, "a pipe in use must not serve others");
        let (near, mut far) = tcp_pair().await;
        poll_fn(|context| transit.poll_drain(context, &near)).await.unwrap();
        assert_eq!((transit.held(), spare()), (0, Some(pipe)), "bytes held, pipe for the next transfer");
        let mut received = [0; 4];
        far.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"data");
        drop(transit);

        // Dropped with data in it, like a connection that is cancelled.
        let transit = filled(b"secret").await;
        assert_eq!(transit.pipe.as_ref().unwrap().reader.as_raw_fd(), pipe, "the spare pipe is used");
        drop(transit);
        assert_eq!(spare(), None, "a pipe with data was kept");
    }

    #[tokio::test]
    async fn a_pipe_that_was_partly_sent_is_closed_on_cancellation() {
        let (near, _far) = tcp_pair().await;
        let mut sent = 0;
        // Nobody reads, so a transfer gets stuck after a while.
        let transit = loop {
            let mut transit = filled(&[7; 40_000]).await;
            let all = transit.held();
            let is_stuck = poll_fn(|context| {
                while transit.held() > 0 {
                    if transit.poll_drain(context, &near)?.is_pending() {
                        return Poll::Ready(Ok::<_, io::Error>(true));
                    }
                }
                Poll::Ready(Ok(false))
            });
            let is_stuck = is_stuck.await.unwrap();
            sent += all - transit.held();
            if is_stuck {
                break transit;
            }
        };
        assert!(sent > 0 && transit.held() > 0, "{sent} bytes sent, {} held", transit.held());
        drop(transit);
        assert_eq!(spare(), None, "a pipe with data was kept");
    }

    #[tokio::test]
    async fn a_failed_receiver_does_not_leave_its_data_to_others() {
        let mut transit = filled(b"secret").await;
        let (near, far) = tcp_pair().await;
        SockRef::from(&far).set_linger(Some(std::time::Duration::ZERO)).unwrap();
        drop(far);
        near.readable().await.unwrap();
        let result = poll_fn(|context| transit.poll_drain(context, &near)).await;
        assert!(result.is_err(), "{result:?} | expected: an error, because the receiver is gone");
        drop(transit);
        assert_eq!(spare(), None, "a pipe with data was kept");
    }

    #[tokio::test]
    async fn the_end_is_left_to_a_read_and_an_error_is_reported() {
        let (sender, receiver) = tcp_pair().await;
        drop(sender);
        let result = poll_fn(|context| poll_fill(context, &receiver)).await;
        assert!(matches!(result, Ok(None)), "at the end | expected: no data and no error");
        assert!(spare().is_some(), "an empty pipe was not kept");

        let (sender, receiver) = tcp_pair().await;
        SockRef::from(&sender).set_linger(Some(std::time::Duration::ZERO)).unwrap();
        drop(sender);
        let error = poll_fn(|context| poll_fill(context, &receiver)).await.err().map(|error| error.kind());
        assert_eq!(error, Some(io::ErrorKind::ConnectionReset), "after a reset");
        assert!(spare().is_some(), "an empty pipe was not kept");
    }

    #[test]
    fn refused_data_comes_back_and_no_pipe_is_used_again() {
        testing::with_each_refusal(|refuse| {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let mut transit = filled(b"data").await;
                refuse();
                let (near, mut sender) = tcp_pair().await;
                let result = poll_fn(|context| transit.poll_drain(context, &near)).await;
                assert!(
                    matches!(&result, Ok(Drained::Returned(data)) if data == b"data"),
                    "{result:?} | expected: the data"
                );
                assert_eq!(transit.held(), 0);
                sender.write_all(b"more").await.unwrap();
                let result = poll_fn(|context| poll_fill(context, &near)).await;
                assert!(matches!(result, Ok(None)), "expected: a read has to do it");
                assert_eq!(spare(), None);
            });
        });
    }
}
