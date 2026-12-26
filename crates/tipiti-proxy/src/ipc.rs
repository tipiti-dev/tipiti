//! Messages between the core and the proxy process.
//!
//! The proxy connects to a loopback port of the core and proves itself with a
//! one-time token that only its parent process knows. Frames are a 32-bit
//! length followed by JSON.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use tipiti_protocol::{api::CaStatus, config::OverLimit};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Largest message from the proxy, which handles untrusted traffic.
pub const MAX_TO_CORE: usize = 1 << 20;
/// Largest message from the core; it has to fit the user's own rules and
/// resources, and the longest line of a list.
pub const MAX_TO_PROXY: usize = 1 << 30;

/// Bytes of the length before each message.
const LENGTH: usize = size_of::<u32>();
/// Buffer for the messages of a connection. Longer ones are read directly.
const READ_BUFFER: usize = 1 << 10;

/// The first line on the proxy's standard input.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bootstrap {
    /// Loopback port of the core.
    pub port: u16,
    pub token: String,
    /// Directory of the certificate authority.
    pub ca: String,
    pub name: String,
}

/// Everything the proxy needs to know from the configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub name: String,
    pub explicit: Vec<SocketAddr>,
    pub transparent: Vec<SocketAddr>,
    pub enroll: Vec<SocketAddr>,
    pub enroll_test: Vec<SocketAddr>,
    pub proxy_port: u16,
    pub enroll_test_port: u16,
    /// Networks that may use the proxy, in configuration syntax.
    pub allow: Vec<String>,
    pub on_link: Vec<String>,
    pub max_connections: u32,
    pub over_limit: OverLimit,
    pub body_buffer: u64,
    pub cosmetics: bool,
    pub scriptlets: bool,
    pub full_urls: bool,
}

/// Ids of the lists that a policy chose, or `None` for all of them.
pub type Selection = Option<Vec<String>>;

/// Rules that share an engine.
#[derive(Debug, Serialize, Deserialize)]
pub struct RuleSet {
    /// How many follow after the proxy asked.
    pub lists: usize,
    /// Differs whenever the lists or the user's own rules differ.
    pub inputs: String,
    pub used_by: Vec<Selection>,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ToProxy {
    Configure(Box<Settings>),
    /// Starts new rules. If the proxy asks for a set with `SendRules`, its lists
    /// follow, one after the other. Messages of an earlier generation may still
    /// arrive in between.
    BeginRules {
        generation: u64,
        /// The first one also serves selections that are not known (yet).
        sets: Vec<RuleSet>,
        resources: Option<String>,
    },
    /// The next part of a long list; more of it follows.
    ListPart {
        generation: u64,
        text: String,
    },
    /// The last part of a list, or all of it.
    List {
        generation: u64,
        text: String,
    },
    /// Takes the place of `List` when the core could not read the list to its
    /// end. The parts sent so far do not count.
    DropList {
        generation: u64,
    },
    Decision {
        id: u64,
        decision: Decision,
    },
    RotateCa,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ToCore {
    Hello {
        token: String,
    },
    /// The proxy cannot work and ends.
    Fatal(String),
    /// Asks what to do with a connection of `client` to `host`.
    Ask {
        id: u64,
        client: IpAddr,
        host: String,
        resolve: bool,
        filter: bool,
        secure: bool,
    },
    /// Asks for the lists of one of the new sets, by its position. The proxy
    /// does not ask when it still has the same rules from an earlier build.
    SendRules {
        generation: u64,
        set: usize,
    },
    /// The client did not accept our certificate.
    HandshakeFailed {
        client: IpAddr,
        host: String,
    },
    /// A URL rule blocked a request.
    Blocked {
        client: IpAddr,
        host: String,
        rule: String,
        url: Option<String>,
    },
    /// The first sign of life, and later ones when something in it changed.
    Status(Box<Report>),
    /// The report is still the same. This or `Status` comes every second;
    /// silence means that the proxy hangs.
    Alive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Block,
    Pass,
    Inspect,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub action: Action,
    /// Addresses the proxy may connect to. Empty when there are none.
    pub addresses: Vec<IpAddr>,
    /// Whose URL rules apply to an inspected connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lists: Selection,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub pid: u32,
    pub connections: u32,
    pub inspected: u64,
    pub passed: u64,
    pub blocked: u64,
    pub rules: u64,
    pub scriptlets: u32,
    pub ca: Option<CaStatus>,
    pub ca_pem: String,
    /// Addresses that could not be served.
    pub failures: Vec<String>,
}

pub async fn write<T: Serialize>(writer: &mut (impl AsyncWrite + Unpin), message: &T) -> io::Result<()> {
    // In one piece: a length on its own would wake the reader for nothing.
    let mut frame = Vec::with_capacity(256);
    frame.extend_from_slice(&[0; LENGTH]);
    serde_json::to_writer(&mut frame, message).map_err(io::Error::other)?;
    let length = u32::try_from(frame.len() - LENGTH).map_err(io::Error::other)?;
    frame[..LENGTH].copy_from_slice(&length.to_be_bytes());
    writer.write_all(&frame).await?;
    writer.flush().await
}

/// Lets [`read`] take a short message, or several, in one system call.
pub fn buffered<R: AsyncRead>(reader: R) -> BufReader<R> {
    BufReader::with_capacity(READ_BUFFER, reader)
}

pub async fn read<T: DeserializeOwned>(reader: &mut (impl AsyncRead + Unpin), limit: usize) -> io::Result<T> {
    let length = reader.read_u32().await? as usize;
    if length > limit {
        return Err(io::Error::other(format!("message has {length} bytes | expected: at most {limit}")));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll, ready},
    };
    use tokio::io::{DuplexStream, ReadBuf};

    /// Counts the reads and writes that moved bytes.
    struct CountingCalls {
        stream: DuplexStream,
        calls: usize,
    }

    impl AsyncRead for CountingCalls {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            ready!(Pin::new(&mut self.stream).poll_read(context, buffer))?;
            self.calls += 1;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for CountingCalls {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let count = ready!(Pin::new(&mut self.stream).poll_write(context, bytes))?;
            self.calls += 1;
            Poll::Ready(Ok(count))
        }
        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(context)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(context)
        }
    }

    #[tokio::test]
    async fn a_message_takes_one_write_and_waiting_messages_one_read() {
        let (near, far) = tokio::io::duplex(1 << 20);
        let mut writer = CountingCalls { stream: near, calls: 0 };
        let mut reader = buffered(CountingCalls { stream: far, calls: 0 });
        for generation in 0..5 {
            write(&mut writer, &ToCore::SendRules { generation, set: 0 }).await.unwrap();
        }
        assert_eq!(writer.calls, 5, "writes for 5 messages");
        for expected in 0..5 {
            let message = read(&mut reader, 100).await.unwrap();
            assert!(
                matches!(message, ToCore::SendRules { generation, .. } if generation == expected),
                "{message:?} | expected: generation {expected}"
            );
        }
        assert_eq!(reader.get_ref().calls, 1, "reads for 5 short messages");
    }

    #[tokio::test]
    async fn messages_around_the_size_of_the_buffer_arrive_in_order() {
        // A short pipe also splits lengths and texts at every position.
        let (mut near, far) = tokio::io::duplex(7);
        let mut reader = buffered(far);
        let around = READ_BUFFER - 60..READ_BUFFER + 60;
        let lengths = move || around.clone().chain([0, 100_000, 1]);
        let writing = tokio::spawn({
            let lengths = lengths.clone();
            async move {
                for length in lengths() {
                    write(&mut near, &ToCore::Fatal("x".repeat(length))).await.unwrap();
                }
            }
        });
        for length in lengths() {
            let message = read(&mut reader, MAX_TO_CORE).await.unwrap();
            let ToCore::Fatal(text) = message else { panic!("{message:?} | expected: Fatal") };
            assert_eq!(text.len(), length);
        }
        writing.await.unwrap();
    }

    #[tokio::test]
    async fn frames_round_trip_and_respect_the_limit() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        write(&mut a, &ToProxy::List { generation: 1, text: "||a.com^".into() }).await.unwrap();
        assert!(matches!(read(&mut b, 100).await.unwrap(), ToProxy::List { text, .. } if text == "||a.com^"));
        write(&mut a, &ToCore::Hello { token: "x".repeat(200) }).await.unwrap();
        assert!(read::<ToCore>(&mut b, 100).await.unwrap_err().to_string().contains("at most 100"));
    }
}
