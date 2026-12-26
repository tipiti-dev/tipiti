//! A small HTTPS client for list downloads. It resolves names through the
//! daemon itself, so updates work even when this machine uses Tipiti for DNS.

use crate::store::{Limits, Stored, store};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, Response, StatusCode, Uri, body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use std::{
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::TlsConnector;

const MAX_REDIRECTS: usize = 5;
/// Longest silence during a transfer.
const STALL: Duration = Duration::from_secs(30);
/// Bytes read at once, and the longest head of a response. By default this
/// grows to 400 KiB on a fast connection, for each part that waits to be stored.
const READ_BUFFER: usize = 64 << 10;

/// Validators from the previous download.
#[derive(Clone, Debug, Default)]
pub struct Validators {
    pub etag: Option<String>,
    pub modified: Option<String>,
}

#[derive(Debug)]
pub enum Fetched {
    NotModified,
    Saved(Validators, Stored),
}

/// Resolves a host name for a download.
pub trait Lookup: Sync {
    fn addresses(&self, host: &str) -> impl Future<Output = Vec<IpAddr>> + Send;
}

/// Parts of a body as they arrive, or why it ended early.
struct Parts {
    queue: mpsc::Receiver<Result<Bytes, String>>,
    part: Bytes,
}

impl Read for Parts {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while self.part.is_empty() {
            match self.queue.blocking_recv() {
                Some(part) => self.part = part.map_err(io::Error::other)?,
                None => return Ok(0),
            }
        }
        let length = buffer.len().min(self.part.len());
        buffer[..length].copy_from_slice(&self.part.split_to(length));
        Ok(length)
    }
}

/// By default the system collects several megabytes of a fast download that is
/// stored slowly, in memory that it cannot take back. This much is enough for
/// 300 KB/s from the other side of the world.
fn limit_backlog(stream: &TcpStream) {
    // Without the limit the download works too.
    let _ = socket2::SockRef::from(stream).set_recv_buffer_size(READ_BUFFER);
}

fn header(response: &Response<Incoming>, name: &str) -> Option<String> {
    response.headers().get(name)?.to_str().ok().map(str::to_owned)
}

/// Downloads `url` and stores the list at `path`, following redirects.
pub async fn fetch(
    lookup: &impl Lookup,
    tls: &TlsConnector,
    url: &str,
    validators: &Validators,
    limits: Limits,
    path: &Path,
) -> Result<Fetched, String> {
    let mut uri: Uri = url.parse().map_err(|_| format!("invalid URL: {url:?}"))?;
    for _ in 0..=MAX_REDIRECTS {
        let response = timeout(STALL, request(lookup, tls, &uri, validators))
            .await
            .map_err(|_| format!("{} did not answer in time", uri.host().unwrap_or_default()))??;
        match response.status() {
            StatusCode::OK => return save(response, limits, path).await,
            StatusCode::NOT_MODIFIED => return Ok(Fetched::NotModified),
            status if status.is_redirection() => {
                let location = header(&response, "location").ok_or("redirect without a location")?;
                uri = redirect(&uri, &location)?;
            }
            status => return Err(format!("HTTP status {status}")),
        }
    }
    Err("too many redirects".into())
}

fn redirect(from: &Uri, location: &str) -> Result<Uri, String> {
    let invalid = || format!("invalid redirect: {location:?}");
    let (scheme, authority) = (from.scheme_str().unwrap_or("https"), from.authority().ok_or_else(invalid)?);
    let target: Uri = if let Some(rest) = location.strip_prefix("//") {
        format!("{scheme}://{rest}").parse()
    } else if location.starts_with('/') {
        format!("{scheme}://{authority}{location}").parse()
    } else {
        location.parse()
    }
    .map_err(|_| invalid())?;
    // Losing encryption on the way would let anyone on the path edit the list.
    if scheme == "https" && target.scheme_str() != Some("https") {
        return Err(format!("{} | expected: another https URL", invalid()));
    }
    Ok(target)
}

async fn request(
    lookup: &impl Lookup,
    tls: &TlsConnector,
    uri: &Uri,
    validators: &Validators,
) -> Result<Response<Incoming>, String> {
    let secure = uri.scheme_str() == Some("https");
    let authority = uri.authority().ok_or_else(|| format!("invalid URL: {uri} has no host"))?;
    let host = authority.host().trim_matches(['[', ']']);
    let port = authority.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let addresses: Vec<SocketAddr> =
        lookup.addresses(host).await.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
    if addresses.is_empty() {
        return Err(format!("cannot resolve {host}"));
    }
    let stream = tipiti_dns::transport::connect_any(&addresses).await.map_err(|e| e.to_string())?;
    limit_backlog(&stream);
    let mut request = Request::get(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header("host", authority.as_str())
        .header("user-agent", concat!("tipiti/", env!("CARGO_PKG_VERSION")))
        .header("accept-encoding", "gzip");
    if let Some(etag) = &validators.etag {
        request = request.header("if-none-match", etag);
    }
    if let Some(modified) = &validators.modified {
        request = request.header("if-modified-since", modified);
    }
    let request = request.body(Empty::<Bytes>::new()).map_err(|e| e.to_string())?;
    if secure {
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let stream = tls.connect(name, stream).await.map_err(|e| format!("TLS with {host}: {e}"))?;
        send(stream, request).await
    } else {
        send(stream, request).await
    }
}

async fn send(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    request: Request<Empty<Bytes>>,
) -> Result<Response<Incoming>, String> {
    let handshake = http1::Builder::new().max_buf_size(READ_BUFFER).handshake(TokioIo::new(stream)).await;
    let (mut sender, connection) = handshake.map_err(|e| format!("HTTP: {e}"))?;
    // Ends by itself once the response body is read or dropped.
    tokio::spawn(connection);
    sender.send_request(request).await.map_err(|e| format!("HTTP: {e}"))
}

async fn save(response: Response<Incoming>, limits: Limits, path: &Path) -> Result<Fetched, String> {
    let validators =
        Validators { etag: header(&response, "etag"), modified: header(&response, "last-modified") };
    let declared = header(&response, "content-length").and_then(|l| l.parse::<u64>().ok());
    if declared.is_some_and(|length| length > limits.text) {
        return Err(format!(
            "the list has {} bytes | expected: at most {} (limits.list_download)",
            declared.unwrap_or(0),
            limits.text
        ));
    }
    let gzip = header(&response, "content-encoding").is_some_and(|e| e.eq_ignore_ascii_case("gzip"));
    // Decompressing and checking a list could delay DNS answers here.
    let (parts, queue) = mpsc::channel(1);
    let path = path.to_owned();
    let storing =
        tokio::task::spawn_blocking(move || store(Parts { queue, part: Bytes::new() }, gzip, limits, &path));
    let mut body = response.into_body();
    loop {
        // An interrupted transfer is an error here, never a short list.
        let part = match timeout(STALL, body.frame()).await {
            Err(_) => Err("the download stalled".to_owned()),
            Ok(Some(Err(error))) => Err(format!("the download was interrupted: {error}")),
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => Ok(data),
                Err(_trailers) => continue,
            },
            Ok(None) => break,
        };
        let is_last = part.is_err();
        // Without a receiver, storing has failed already.
        if parts.send(part).await.is_err() || is_last {
            break;
        }
    }
    drop(parts);
    let stored = storing.await.map_err(|e| format!("the update failed: {e}"))??;
    Ok(Fetched::Saved(validators, stored))
}

pub fn tls_connector() -> TlsConnector {
    let roots = Arc::new(tipiti_dns::Resources::public_roots());
    TlsConnector::from(Arc::new(tipiti_dns::transport::client_tls(roots, &[b"http/1.1"])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    struct LoopbackLookup;
    impl Lookup for LoopbackLookup {
        async fn addresses(&self, _: &str) -> Vec<IpAddr> {
            vec![IpAddr::from([127, 0, 0, 1])]
        }
    }

    /// Serves canned responses by path; returns the port.
    async fn server(responses: &'static [(&'static str, &'static str)]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let length = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..length]).into_owned();
                let path = request.split(' ').nth(1).unwrap();
                let mut response = responses.iter().find(|(p, _)| *p == path).unwrap().1;
                if request.contains("if-none-match: \"v1\"") {
                    response = "HTTP/1.1 304 Not Modified\r\n\r\n";
                }
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        port
    }

    async fn get(
        port: u16,
        path: &str,
        validators: Validators,
        text: u64,
    ) -> (Result<Fetched, String>, String) {
        let file = std::env::temp_dir().join(format!("tipiti-fetch-{port}{}.gz", path.replace('/', "-")));
        let url = format!("http://list.example:{port}{path}");
        let limits = Limits { text, file: u64::MAX };
        let result = fetch(&LoopbackLookup, &tls_connector(), &url, &validators, limits, &file).await;
        let mut content = String::new();
        let _ = crate::store::open(&file).and_then(|mut list| list.read_to_string(&mut content));
        let _ = std::fs::remove_file(file);
        (result, content)
    }

    #[tokio::test]
    async fn downloads_redirects_and_conditional_requests() {
        let port = server(&[
            ("/old", "HTTP/1.1 302 Found\r\nlocation: /new\r\ncontent-length: 0\r\n\r\n"),
            ("/new", "HTTP/1.1 200 OK\r\netag: \"v1\"\r\ncontent-length: 9\r\n\r\n||ads.x^\n"),
        ])
        .await;
        let (result, content) = get(port, "/old", Validators::default(), 100).await;
        let Ok(Fetched::Saved(validators, _)) = result else { panic!("{result:?}") };
        assert_eq!((content.as_str(), validators.etag.as_deref()), ("||ads.x^\n", Some("\"v1\"")));
        assert!(matches!(get(port, "/new", validators, 100).await.0, Ok(Fetched::NotModified)));
    }

    /// Linux doubles the size for its own data.
    #[tokio::test]
    async fn little_of_a_download_waits_in_the_system() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        limit_backlog(&stream);
        let size = socket2::SockRef::from(&stream).recv_buffer_size().unwrap();
        assert!((READ_BUFFER..=2 * READ_BUFFER).contains(&size), "a receive buffer of {size} bytes");
    }

    #[tokio::test]
    async fn bad_transfers_are_errors() {
        let port = server(&[
            ("/cut", "HTTP/1.1 200 OK\r\ncontent-length: 500\r\n\r\n||ads.x^\n"),
            ("/big", "HTTP/1.1 200 OK\r\ncontent-length: 500\r\n\r\n"),
            ("/grows", "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n0123456789012345678901234567890"),
            ("/gone", "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n"),
            ("/loop", "HTTP/1.1 302 Found\r\nlocation: /loop\r\ncontent-length: 0\r\n\r\n"),
        ])
        .await;
        for (path, limit, expected) in [
            ("/cut", 1000, "interrupted"),
            ("/big", 20, "500 bytes"),
            ("/grows", 20, "larger"),
            ("/gone", 20, "404"),
            ("/loop", 20, "too many redirects"),
        ] {
            let error = get(port, path, Validators::default(), limit).await.0.unwrap_err();
            assert!(error.contains(expected), "{path}: {error}");
        }
    }

    #[test]
    fn redirects_never_drop_encryption() {
        let from: Uri = "https://a.example/x".parse().unwrap();
        assert_eq!(redirect(&from, "/y").unwrap().to_string(), "https://a.example/y");
        assert_eq!(redirect(&from, "//b.example/z").unwrap().to_string(), "https://b.example/z");
        assert!(redirect(&from, "http://a.example/y").is_err());
        assert!(redirect(&from, "file:///etc/passwd").is_err());
    }
}
