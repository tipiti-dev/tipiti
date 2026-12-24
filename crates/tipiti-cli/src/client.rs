//! A minimal HTTP client for the daemon on this machine. Without TLS or an
//! async runtime, the command stays small enough for a router.

use serde_json::Value;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    time::Duration,
};
use tipiti_protocol::{API_PREFIX, api::ApiError};

pub struct Client {
    address: SocketAddr,
    token: String,
}

impl Client {
    /// Uses the address and token that the running daemon wrote to its data directory.
    pub fn open(data: &Path) -> Result<Self, String> {
        let path = data.join("local.json");
        let text = std::fs::read(&path).map_err(|error| match error.kind() {
            std::io::ErrorKind::PermissionDenied => {
                format!(
                    "cannot read {}: run this command as the user of the daemon or as root",
                    path.display()
                )
            }
            _ => {
                format!("cannot read {}: {error}. Is tipitid running with its panel enabled?", path.display())
            }
        })?;
        let value: Value =
            serde_json::from_slice(&text).map_err(|e| format!("invalid {}: {e}", path.display()))?;
        let field = |name: &str| {
            value[name].as_str().ok_or_else(|| format!("invalid {}: no {name:?}", path.display()))
        };
        let address = field("address")?.parse().map_err(|e| format!("invalid {}: {e}", path.display()))?;
        Ok(Self { address, token: field("token")?.into() })
    }

    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let failed = |e: std::io::Error| format!("cannot reach tipitid at {}: {e}", self.address);
        let mut stream = TcpStream::connect_timeout(&self.address, Duration::from_secs(5)).map_err(failed)?;
        stream.set_read_timeout(Some(Duration::from_secs(60))).map_err(failed)?;
        let body = body.map(Value::to_string).unwrap_or_default();
        let request = format!(
            "{method} {API_PREFIX}{path} HTTP/1.1\r\nhost: {}\r\nauthorization: Bearer {}\r\nconnection: close\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            self.address,
            self.token,
            body.len()
        );
        stream.write_all(request.as_bytes()).map_err(failed)?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).map_err(failed)?;
        let (status, body) = parse_response(&response)?;
        if status == 200 {
            return serde_json::from_slice(&body).map_err(|e| format!("invalid answer from tipitid: {e}"));
        }
        Err(match serde_json::from_slice::<ApiError>(&body) {
            Ok(error) if error.issues.len() > 1 => error
                .issues
                .iter()
                .map(|i| format!("{}: {}", i.path, i.message))
                .collect::<Vec<_>>()
                .join("\n"),
            Ok(error) => error.error,
            Err(_) if status == 308 => {
                "the panel requires HTTPS; set panel.tls to \"auto\" to use this command".into()
            }
            Err(_) => format!("HTTP status {status}"),
        })
    }
}

/// Status and body of a complete response, with chunked bodies joined.
fn parse_response(response: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let invalid = || "invalid answer from tipitid".to_owned();
    let split = response.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(invalid)?;
    let head = std::str::from_utf8(&response[..split]).map_err(|_| invalid())?;
    let mut body = &response[split + 4..];
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or_else(invalid)?;
    if !head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        return Ok((status, body.to_vec()));
    }
    let mut joined = Vec::new();
    loop {
        let end = body.windows(2).position(|w| w == b"\r\n").ok_or_else(invalid)?;
        let size = std::str::from_utf8(&body[..end]).ok().and_then(|s| usize::from_str_radix(s, 16).ok());
        let size = size.ok_or_else(invalid)?;
        if size == 0 {
            return Ok((status, joined));
        }
        joined.extend_from_slice(body.get(end + 2..end + 2 + size).ok_or_else(invalid)?);
        body = body.get(end + 4 + size..).ok_or_else(invalid)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses() {
        let plain = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
        assert_eq!(parse_response(plain).unwrap(), (200, b"{}".to_vec()));
        let chunked = b"HTTP/1.1 422 X\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_response(chunked).unwrap(), (422, b"abcde".to_vec()));
        for bad in [&b"nonsense"[..], b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nff\r\nabc"] {
            assert!(parse_response(bad).is_err());
        }
    }
}
