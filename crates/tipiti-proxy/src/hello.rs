//! Reads the server name from a TLS ClientHello before anything is decrypted.

use crate::relay::Direct;
use bytes::{Buf, Bytes};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::{Instant, timeout_at},
};

/// Post-quantum key shares make a ClientHello about 2 KB; this leaves room.
const MAX_HELLO: usize = 32 << 10;
/// Some protocols let the server speak first, so silence means "not TLS".
const SILENCE: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    /// Lowercase server name, if the client sent a valid one.
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Hello(ClientHello),
    /// More bytes are needed.
    Partial,
    NotTls,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(count)?;
        self.0 = tail;
        Some(head)
    }
    /// A big-endian number of `size` bytes.
    fn number(&mut self, size: usize) -> Option<usize> {
        Some(self.take(size)?.iter().fold(0, |n, b| n << 8 | usize::from(*b)))
    }
    /// A vector with a length prefix of `size` bytes.
    fn vector(&mut self, size: usize) -> Option<Reader<'a>> {
        let length = self.number(size)?;
        self.take(length).map(Reader)
    }
}

pub fn parse(bytes: &[u8]) -> Parsed {
    // The handshake message may be spread over several records.
    let mut message = Vec::new();
    let mut records = Reader(bytes);
    loop {
        if records.0.is_empty() {
            return if bytes.len() < MAX_HELLO { Parsed::Partial } else { Parsed::NotTls };
        }
        if records.0[0] != 22 || records.0.get(1).is_some_and(|major| *major != 3) {
            return Parsed::NotTls;
        }
        let complete = (|| {
            records.take(3)?;
            records.vector(2)
        })();
        let Some(record) = complete else {
            return if bytes.len() < MAX_HELLO { Parsed::Partial } else { Parsed::NotTls };
        };
        if record.0.is_empty() {
            return Parsed::NotTls;
        }
        message.extend_from_slice(record.0);
        if message[0] != 1 {
            return Parsed::NotTls;
        }
        let mut handshake = Reader(&message[1..]);
        if let Some(mut body) = handshake.vector(3) {
            return parse_body(&mut body).map_or(Parsed::NotTls, Parsed::Hello);
        }
    }
}

fn parse_body(body: &mut Reader<'_>) -> Option<ClientHello> {
    let mut hello = ClientHello::default();
    // Version and random, session id, cipher suites, compression methods.
    body.take(34)?;
    body.vector(1)?;
    body.vector(2)?;
    body.vector(1)?;
    if body.0.is_empty() {
        return Some(hello);
    }
    let mut extensions = body.vector(2)?;
    while !extensions.0.is_empty() {
        let kind = extensions.number(2)?;
        let mut data = extensions.vector(2)?;
        match kind {
            0 => {
                let mut names = data.vector(2)?;
                while !names.0.is_empty() {
                    let is_host = names.number(1)? == 0;
                    let name = names.vector(2)?;
                    let name = std::str::from_utf8(name.0).ok().filter(|n| is_host && is_host_name(n));
                    hello.server_name = hello.server_name.or(name.map(str::to_ascii_lowercase));
                }
            }
            16 => {
                let mut protocols = data.vector(2)?;
                while !protocols.0.is_empty() {
                    hello.alpn.push(protocols.vector(1)?.0.to_vec());
                }
            }
            _ => {}
        }
    }
    Some(hello)
}

fn is_host_name(name: &str) -> bool {
    tipiti_protocol::config::is_host_name(name)
}

/// A stream whose first bytes were already read.
pub struct Rewind<S> {
    head: Bytes,
    stream: S,
}

impl<S> Rewind<S> {
    pub fn new(stream: S) -> Self {
        Self::with_head(Bytes::new(), stream)
    }

    /// `head` comes before everything that the stream still receives.
    pub fn with_head(head: Bytes, stream: S) -> Self {
        // Even an empty part of a buffer would keep all of it.
        let head = if head.is_empty() { Bytes::new() } else { head };
        Self { head, stream }
    }
}

impl<S: Direct> Direct for Rewind<S> {
    fn tcp(&self) -> Option<&TcpStream> {
        self.stream.tcp().filter(|_| self.head.is_empty())
    }
    fn touch(&self) {
        self.stream.touch();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.head.is_empty() {
            return Pin::new(&mut self.stream).poll_read(context, buffer);
        }
        let count = self.head.len().min(buffer.remaining());
        buffer.put_slice(&self.head[..count]);
        self.head.advance(count);
        if self.head.is_empty() {
            // An empty rest would keep all the bytes.
            self.head = Bytes::new();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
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
    /// Without this, rustls sends every record with a system call of its own.
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// Reads up to a complete ClientHello and puts the bytes back. `None` means
/// that the client does not speak TLS.
pub async fn peek<S: AsyncRead + Unpin>(stream: S) -> io::Result<(Rewind<S>, Option<ClientHello>)> {
    let mut stream = Rewind::new(stream);
    let mut bytes = Vec::new();
    let deadline = Instant::now() + SILENCE;
    let hello = loop {
        // Not an array: that would be part of every tunnel until it ends.
        bytes.reserve(4096);
        let count = match timeout_at(deadline, stream.read_buf(&mut bytes)).await {
            Ok(result) => result?,
            Err(_) => break None,
        };
        match parse(&bytes) {
            Parsed::Hello(hello) => break Some(hello),
            Parsed::NotTls => break None,
            Parsed::Partial if count == 0 => break None,
            Parsed::Partial => {}
        }
    };
    stream.head = bytes.into();
    Ok((stream, hello))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::{ClientConfig, ClientConnection, RootCertStore};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    /// A real ClientHello from rustls.
    pub fn client_hello(name: &str, alpn: &[&[u8]]) -> Vec<u8> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let mut client =
            ClientConnection::new(Arc::new(config), name.to_owned().try_into().unwrap()).unwrap();
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn real_hello() {
        let bytes = client_hello("www.Example.com", &[b"h2", b"http/1.1"]);
        let expected = ClientHello {
            server_name: Some("www.example.com".into()),
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        assert_eq!(parse(&bytes), Parsed::Hello(expected.clone()));
        for length in 0..bytes.len() {
            assert_eq!(parse(&bytes[..length]), Parsed::Partial, "{length} bytes");
        }
        // The same message split over records of 100 bytes.
        let mut split = Vec::new();
        for part in bytes[5..].chunks(100) {
            split.extend_from_slice(&[22, 3, 1, 0, part.len() as u8]);
            split.extend_from_slice(part);
        }
        assert_eq!(parse(&split), Parsed::Hello(expected));
    }

    #[test]
    fn other_protocols() {
        for bytes in [
            &b"GET / HTTP/1.1\r\n"[..],
            b"SSH-2.0-x",
            b"\x16\x02\x00\x00\x01\x01",
            b"\x16\x03\x01\x00\x00",
            b"\x16\x03\x01\x00\x01\x02",
        ] {
            assert_eq!(parse(bytes), Parsed::NotTls, "{bytes:?}");
        }
        assert_eq!(parse(&client_hello("192.0.2.1", &[])), Parsed::Hello(ClientHello::default()));
    }

    #[test]
    fn mutated_hellos_never_panic() {
        let bytes = client_hello("example.com", &[b"h2"]);
        let mut state = 88_172_645_463_325_252u64;
        for _ in 0..100_000 {
            let mut damaged = bytes.clone();
            for _ in 0..3 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let at = state as usize % damaged.len();
                damaged[at] = (state >> 32) as u8;
            }
            parse(&damaged);
        }
    }

    /// Reports when it is freed.
    struct Head {
        bytes: Vec<u8>,
        _owner: Arc<()>,
    }

    impl AsRef<[u8]> for Head {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    #[tokio::test]
    async fn the_first_bytes_are_freed_once_they_are_read() {
        let owners = Arc::new(());
        let (_client, server) = tokio::io::duplex(16);
        let mut stream = Rewind::new(server);
        stream.head = Bytes::from_owner(Head { bytes: b"hello".to_vec(), _owner: owners.clone() });
        let mut first = [0; 4];
        stream.read_exact(&mut first).await.unwrap();
        assert_eq!((&first, Arc::strong_count(&owners)), (b"hell", 2), "one byte is still needed");
        assert_eq!(stream.read_u8().await.unwrap(), b'o');
        assert_eq!(Arc::strong_count(&owners), 1, "the bytes are still in memory after they were read");
    }

    #[test]
    fn waiting_for_a_hello_needs_little_room() {
        let size = size_of_val(&peek(tokio::io::empty()));
        assert!(size < 512, "the future of peek has {size} bytes | expected: less than 512");
    }

    #[tokio::test(start_paused = true)]
    async fn several_buffers_leave_in_one_write_that_counts_as_activity() {
        use tipiti_platform::activity::Watched;
        use tokio::io::AsyncWriteExt;
        const IDLE: Duration = Duration::from_secs(600);
        let (mut client, server) = tokio::io::duplex(64);
        let (server, activity) = Watched::new(server);
        let mut stream = Rewind::new(server);
        assert!(stream.is_write_vectored(), "rustls would write each record on its own");
        let download = async {
            for _ in 0..3 {
                tokio::time::sleep(IDLE - Duration::from_secs(1)).await;
                let buffers = [io::IoSlice::new(b"one"), io::IoSlice::new(b"two")];
                assert_eq!(stream.write_vectored(&buffers).await.unwrap(), 6, "bytes of both buffers");
                let mut received = [0; 6];
                client.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"onetwo");
            }
        };
        assert!(
            activity.until_idle(IDLE, std::pin::pin!(download)).await.is_some(),
            "an active download ended as idle"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn peeking_loses_nothing() {
        use tokio::io::AsyncWriteExt;
        let hello = client_hello("example.com", &[]);
        for (sent, is_tls) in [(hello.clone(), true), (b"hi".to_vec(), false), (Vec::new(), false)] {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            client.write_all(&sent).await.unwrap();
            let (mut stream, found) = peek(server).await.unwrap();
            assert_eq!(found.is_some(), is_tls);
            client.write_all(b"after").await.unwrap();
            drop(client);
            let mut all = Vec::new();
            stream.read_to_end(&mut all).await.unwrap();
            assert_eq!(all, [&sent[..], b"after"].concat());
        }
    }

    #[test]
    fn an_empty_head_does_not_keep_the_buffer_it_is_from() {
        let mut buffer = Bytes::from(vec![1; 8192]);
        let end = buffer.split_off(8192);
        let _stream = Rewind::with_head(end, ());
        assert!(buffer.is_unique(), "8192 bytes stay allocated for an empty head");
    }

    #[tokio::test]
    async fn a_stream_is_direct_only_after_its_head_was_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let mut stream = Rewind::with_head(Bytes::from_static(b"head"), stream);
        let mut received = [0; 3];
        stream.read_exact(&mut received).await.unwrap();
        assert!(stream.tcp().is_none(), "the last byte of the head would be skipped");
        stream.read_exact(&mut received[..1]).await.unwrap();
        assert!(stream.tcp().is_some(), "nothing is left to read before the connection itself");
    }
}
