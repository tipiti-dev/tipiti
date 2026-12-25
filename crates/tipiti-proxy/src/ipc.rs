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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest message from the proxy, which handles untrusted traffic.
pub const MAX_TO_CORE: usize = 1 << 20;
/// Largest message from the core; it has to fit the user's own rules and
/// resources, and the longest line of a list.
pub const MAX_TO_PROXY: usize = 1 << 30;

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

#[derive(Debug, Serialize, Deserialize)]
pub enum ToProxy {
    Configure(Box<Settings>),
    /// Starts a new set of rules. If the proxy asks with `SendRules`, `lists`
    /// lists of the same generation follow, one after the other. Messages of
    /// an earlier set may still arrive in between.
    BeginRules {
        generation: u64,
        lists: usize,
        /// Differs whenever the lists or the user's own rules differ.
        inputs: String,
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
    /// Asks for the lists of a new set of rules. The proxy does not ask when
    /// it still has the same rules from an earlier build.
    SendRules {
        generation: u64,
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
    /// Sent every second; silence means that the proxy hangs.
    Status(Box<Report>),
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
    let body = serde_json::to_vec(message).map_err(io::Error::other)?;
    let length = u32::try_from(body.len()).map_err(io::Error::other)?;
    writer.write_all(&length.to_be_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await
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

    #[tokio::test]
    async fn frames_round_trip_and_respect_the_limit() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        write(&mut a, &ToProxy::List { generation: 1, text: "||a.com^".into() }).await.unwrap();
        assert!(matches!(read(&mut b, 100).await.unwrap(), ToProxy::List { text, .. } if text == "||a.com^"));
        write(&mut a, &ToCore::Hello { token: "x".repeat(200) }).await.unwrap();
        assert!(read::<ToCore>(&mut b, 100).await.unwrap_err().to_string().contains("at most 100"));
    }
}
