//! A small HTTPS client for list downloads. It resolves names through the
//! daemon itself, so updates work even when this machine uses Tipiti for DNS.

use bytes::Bytes;
use flate2::write::GzDecoder;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, Response, StatusCode, Uri, body::Incoming, client::conn::http1};
use hyper_util::rt::TokioIo;
use std::{
    fs::File,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use tokio_rustls::TlsConnector;

const MAX_REDIRECTS: usize = 5;
/// Longest silence during a transfer.
const STALL: Duration = Duration::from_secs(30);

/// Validators from the previous download.
#[derive(Clone, Debug, Default)]
pub struct Validators {
    pub etag: Option<String>,
    pub modified: Option<String>,
}

#[derive(Debug)]
pub enum Fetched {
    NotModified,
    Saved(Validators),
}

/// Resolves a host name for a download.
pub trait Lookup: Sync {
    fn addresses(&self, host: &str) -> impl Future<Output = Vec<IpAddr>> + Send;
}

/// Refuses to write more than the limit, also after decompression.
struct LimitedFile {
    file: io::BufWriter<File>,
    remaining: u64,
}

impl Write for LimitedFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len() as u64)
            .ok_or_else(|| io::Error::other("the list is larger than limits.list_download"))?;
        self.file.write_all(bytes)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

enum Sink {
    Plain(LimitedFile),
    Gzip(Box<GzDecoder<LimitedFile>>),
}

impl Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(file) => file.write_all(bytes),
            Self::Gzip(decoder) => decoder.write_all(bytes),
        }
    }
    fn finish(self) -> io::Result<()> {
        match self {
            Self::Plain(mut file) => file.flush(),
            Self::Gzip(decoder) => decoder.finish()?.flush(),
        }
    }
}

fn header(response: &Response<Incoming>, name: &str) -> Option<String> {
    response.headers().get(name)?.to_str().ok().map(str::to_owned)
}

/// Downloads `url` to `path`, following redirects.
pub async fn fetch(
    lookup: &impl Lookup,
    tls: &TlsConnector,
    url: &str,
    validators: &Validators,
    limit: u64,
    path: &Path,
) -> Result<Fetched, String> {
    let mut uri: Uri = url.parse().map_err(|_| format!("invalid URL: {url:?}"))?;
    for _ in 0..=MAX_REDIRECTS {
        let response = timeout(STALL, request(lookup, tls, &uri, validators))
            .await
            .map_err(|_| format!("{} did not answer in time", uri.host().unwrap_or_default()))??;
        match response.status() {
            StatusCode::OK => return save(response, limit, path).await,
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
    let (mut sender, connection) =
        http1::handshake(TokioIo::new(stream)).await.map_err(|e| format!("HTTP: {e}"))?;
    // Ends by itself once the response body is read or dropped.
    tokio::spawn(connection);
    sender.send_request(request).await.map_err(|e| format!("HTTP: {e}"))
}

async fn save(response: Response<Incoming>, limit: u64, path: &Path) -> Result<Fetched, String> {
    let validators =
        Validators { etag: header(&response, "etag"), modified: header(&response, "last-modified") };
    let declared = header(&response, "content-length").and_then(|l| l.parse::<u64>().ok());
    if declared.is_some_and(|length| length > limit) {
        return Err(format!(
            "the list has {} bytes | expected: at most {limit} (limits.list_download)",
            declared.unwrap_or(0)
        ));
    }
    let gzip = header(&response, "content-encoding").is_some_and(|e| e.eq_ignore_ascii_case("gzip"));
    let file = File::create(path).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    let file = LimitedFile { file: io::BufWriter::new(file), remaining: limit };
    let mut sink = if gzip { Sink::Gzip(Box::new(GzDecoder::new(file))) } else { Sink::Plain(file) };
    let mut body = response.into_body();
    loop {
        // An interrupted transfer is an error here, never a short list.
        let frame = timeout(STALL, body.frame()).await.map_err(|_| "the download stalled".to_owned())?;
        match frame {
            None => break,
            Some(Err(error)) => return Err(format!("the download was interrupted: {error}")),
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    sink.write(data).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    sink.finish().map_err(|e| format!("the download is damaged: {e}"))?;
    Ok(Fetched::Saved(validators))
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
        limit: u64,
    ) -> (Result<Fetched, String>, String) {
        let file = std::env::temp_dir().join(format!("tipiti-fetch-{port}{}", path.replace('/', "-")));
        let url = format!("http://list.example:{port}{path}");
        let result = fetch(&LoopbackLookup, &tls_connector(), &url, &validators, limit, &file).await;
        let content = std::fs::read_to_string(&file).unwrap_or_default();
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
        let Ok(Fetched::Saved(validators)) = result else { panic!("{result:?}") };
        assert_eq!((content.as_str(), validators.etag.as_deref()), ("||ads.x^\n", Some("\"v1\"")));
        assert!(matches!(get(port, "/new", validators, 100).await.0, Ok(Fetched::NotModified)));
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
