//! Where the query log is sent.

use crate::config::host_and_port;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogTransport {
    /// RFC 5425.
    Tls,
    /// RFC 6587, with the length before each message.
    Tcp,
    /// RFC 5426, with one message in each datagram.
    Udp,
}

impl LogTransport {
    /// Each with its scheme and usual port.
    const ALL: [(Self, &str, u16); 3] =
        [(Self::Tls, "tls", 6514), (Self::Tcp, "tcp", 514), (Self::Udp, "udp", 514)];
}

/// The address of a syslog server, such as `tls://logs.example.com:6514`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogServer {
    pub transport: LogTransport,
    /// A name in lowercase, or an IP address without brackets.
    pub host: String,
    pub port: u16,
}

impl std::str::FromStr for LogServer {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let parse = || {
            let (scheme, rest) = text.split_once("://")?;
            let (transport, _, usual) = LogTransport::ALL.into_iter().find(|(_, name, _)| *name == scheme)?;
            let (host, port) = host_and_port(rest.strip_suffix('/').unwrap_or(rest), usual)?;
            Some(Self { transport, host, port })
        };
        // Without the text when it may have a password, which has no place here.
        let shown = if text.contains('@') { "an address with a login".into() } else { format!("{text:?}") };
        parse().ok_or_else(|| {
            format!("invalid log server: {shown} | expected: tls://, tcp:// or udp:// with a host")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_servers_have_a_scheme_a_host_and_a_port() {
        use LogTransport::*;
        for (text, transport, host, port) in [
            ("tls://Logs.example.com", Tls, "logs.example.com", 6514),
            ("tls://logs.example.com:6515/", Tls, "logs.example.com", 6515),
            ("tcp://192.168.1.9", Tcp, "192.168.1.9", 514),
            ("udp://[2001:db8::9]:1514", Udp, "2001:db8::9", 1514),
            ("udp://[2001:db8::9]", Udp, "2001:db8::9", 514),
        ] {
            let expected = LogServer { transport, host: host.into(), port };
            assert_eq!(text.parse(), Ok(expected), "{text}");
        }
        for text in [
            "",
            "tls://",
            "logs.example.com:6514",
            "https://logs.example.com",
            "TLS://logs.example.com",
            "tls://logs.example.com:0",
            "tls://logs.example.com:65536",
            "tls://logs.example.com/path",
            "tcp://2001:db8::9",
            "udp://192.168.1.300",
            "tls://logs example",
        ] {
            let error = text.parse::<LogServer>().expect_err(text);
            assert!(error.contains(&format!("{text:?}")) && error.contains("expected: tls://"), "{error}");
        }
        let error = "tls://ana:secret@logs.example.com".parse::<LogServer>().unwrap_err();
        assert!(!error.contains("secret") && error.contains("with a login"), "{error}");
    }
}
