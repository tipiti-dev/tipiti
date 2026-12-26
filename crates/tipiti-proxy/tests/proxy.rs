//! The whole proxy between real clients and origins, with a scripted core.

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{Request, Response, StatusCode, body::Frame, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use std::{
    collections::HashMap,
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tipiti_protocol::config::OverLimit;
use tipiti_proxy::ipc::{self, Action, Bootstrap, Decision, Report, RuleSet, Settings, ToCore, ToProxy};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PAGE: &str =
    "<html><head><script src=\"/app.js\"></script></head><body><div class=\"ad\">x</div></body></html>";
static NEXT: AtomicU32 = AtomicU32::new(0);

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A public authority that exists only in these tests.
struct FakeAuthority {
    issuer: Issuer<'static, KeyPair>,
    der: CertificateDer<'static>,
}

impl FakeAuthority {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let der = params.self_signed(&key).unwrap().der().clone();
        Self { issuer: Issuer::new(params, key), der }
    }

    fn server(&self, name: &str, expired: bool, alpn: &[&[u8]]) -> Arc<ServerConfig> {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        if expired {
            params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(20);
            params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(10);
        }
        let certificate = params.signed_by(&key, &self.issuer).unwrap();
        let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }
}

/// How much of the endless download the origin managed to send.
static ENDLESS: AtomicUsize = AtomicUsize::new(0);

async fn origin_response(
    mut request: Request<Incoming>,
) -> Result<Response<UnsyncBoxBody<Bytes, Infallible>>, Infallible> {
    let host = request.headers().get("host").map(|h| h.to_str().unwrap().to_owned());
    let builder = Response::builder();
    Ok(match request.uri().path() {
        "/page" => builder
            .header("content-type", "text/html; charset=utf-8")
            .header("content-length", PAGE.len())
            .header("content-security-policy", "script-src 'self'")
            .header("alt-svc", "h3=\":443\"")
            .body(Full::from(PAGE).boxed_unsync())
            .unwrap(),
        "/headers" => {
            let received = request.headers().get("cookie").map_or(0, |c| c.len());
            let body = Full::from(received.to_string()).boxed_unsync();
            builder.header("x-large", "y".repeat(40_000)).body(body).unwrap()
        }
        "/endless" => {
            let body = StreamBody::new(Endless);
            builder.body(body.boxed_unsync()).unwrap()
        }
        "/socket" => {
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let mut stream = TokioIo::new(upgrade.await.unwrap());
                let mut buffer = [0; 4];
                while stream.read_exact(&mut buffer).await.is_ok() {
                    buffer.reverse();
                    stream.write_all(&buffer).await.unwrap();
                }
            });
            builder
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .body(Empty::new().boxed_unsync())
                .unwrap()
        }
        path => builder
            .body(Full::from(format!("{path} for {}", host.unwrap_or_default())).boxed_unsync())
            .unwrap(),
    })
}

struct Endless;

impl futures_core::Stream for Endless {
    type Item = Result<Frame<Bytes>, Infallible>;
    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        ENDLESS.fetch_add(64 << 10, Ordering::Relaxed);
        std::task::Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&[7; 64 << 10])))))
    }
}

async fn origin(tls: Option<Arc<ServerConfig>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                let http1 = hyper::server::conn::http1::Builder::new();
                let service = service_fn(origin_response);
                let Some(tls) = tls else {
                    let _ = http1.serve_connection(TokioIo::new(stream), service).with_upgrades().await;
                    return;
                };
                let Ok(stream) = TlsAcceptor::from(tls).accept(stream).await else { return };
                if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                    let mut http2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                    http2.max_header_list_size(1 << 20);
                    let _ = http2.serve_connection(TokioIo::new(stream), service).await;
                } else {
                    let _ = http1.serve_connection(TokioIo::new(stream), service).with_upgrades().await;
                }
            });
        }
    });
    port
}

/// Plays the core: answers questions from a table and records events.
struct FakeCore {
    proxy: SocketAddr,
    enroll: SocketAddr,
    settings: Settings,
    to_proxy: mpsc::UnboundedSender<ToProxy>,
    events: mpsc::UnboundedReceiver<ToCore>,
    report: Arc<Mutex<Report>>,
    /// Seconds in which the proxy had nothing new to report.
    alive: Arc<AtomicU32>,
    /// Generations and sets whose lists the proxy asked for.
    asked: Arc<Mutex<Vec<(u64, usize)>>>,
    /// The lists that apply to a host, if not all of them.
    chosen: Arc<Mutex<HashMap<String, Vec<String>>>>,
    process: JoinHandle<Result<(), String>>,
    server: JoinHandle<()>,
    directory: PathBuf,
}

impl Drop for FakeCore {
    fn drop(&mut self) {
        self.process.abort();
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// An address below the range that systems hand out for port 0, so that no
/// parallel test can get it between this check and its use.
async fn free_address() -> SocketAddr {
    static NEXT_PORT: AtomicU32 = AtomicU32::new(0);
    loop {
        let offset = std::process::id() * 64 + NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        let address = SocketAddr::new(LOCALHOST, 12_000 + (offset % 18_000) as u16);
        if TcpListener::bind(address).await.is_ok() {
            return address;
        }
    }
}

/// One set of rules for everyone.
fn begin_rules(generation: u64, lists: usize, inputs: &str) -> ToProxy {
    let set = RuleSet { lists, inputs: inputs.into(), used_by: vec![None] };
    ToProxy::BeginRules { generation, sets: vec![set], resources: None }
}

impl FakeCore {
    async fn start(
        authority: &FakeAuthority,
        actions: &[(&str, Action)],
        change: impl FnOnce(&mut Settings),
    ) -> Self {
        let actions: HashMap<String, Action> = actions.iter().map(|(h, a)| ((*h).to_owned(), *a)).collect();
        let (proxy, enroll, test) = (free_address().await, free_address().await, free_address().await);
        let mut settings = Settings {
            name: "Home".into(),
            explicit: vec![proxy],
            transparent: Vec::new(),
            enroll: vec![enroll],
            enroll_test: vec![test],
            proxy_port: proxy.port(),
            enroll_test_port: test.port(),
            allow: vec!["private".into()],
            on_link: Vec::new(),
            max_connections: 100,
            over_limit: OverLimit::Refuse,
            body_buffer: 1 << 20,
            cosmetics: true,
            scriptlets: true,
            full_urls: true,
        };
        change(&mut settings);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (to_proxy, mut outgoing) = mpsc::unbounded_channel::<ToProxy>();
        let (event, events) = mpsc::unbounded_channel();
        let report = Arc::new(Mutex::new(Report::default()));
        let (latest, answers) = (report.clone(), to_proxy.clone());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let questions = asked.clone();
        let chosen = Arc::new(Mutex::new(HashMap::new()));
        let choices: Arc<Mutex<HashMap<String, Vec<String>>>> = chosen.clone();
        let alive = Arc::new(AtomicU32::new(0));
        let quiet_seconds = alive.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut reader, mut writer) = stream.into_split();
            let hello = ipc::read::<ToCore>(&mut reader, ipc::MAX_TO_CORE).await.unwrap();
            assert!(matches!(hello, ToCore::Hello { token } if token == "secret"));
            let send = async {
                while let Some(message) = outgoing.recv().await {
                    ipc::write(&mut writer, &message).await.unwrap();
                }
            };
            let receive = async {
                while let Ok(message) = ipc::read::<ToCore>(&mut reader, ipc::MAX_TO_CORE).await {
                    match message {
                        ToCore::Ask { id, host, filter, .. } => {
                            let action = if filter { actions.get(&host).copied() } else { None };
                            let decision = Decision {
                                action: action.unwrap_or(Action::Pass),
                                addresses: vec![LOCALHOST],
                                lists: choices.lock().unwrap().get(&host).cloned(),
                            };
                            answers.send(ToProxy::Decision { id, decision }).unwrap();
                        }
                        ToCore::Status(new) => *latest.lock().unwrap() = *new,
                        ToCore::Alive => {
                            quiet_seconds.fetch_add(1, Ordering::Relaxed);
                        }
                        ToCore::SendRules { generation, set } => {
                            questions.lock().unwrap().push((generation, set))
                        }
                        other => drop(event.send(other)),
                    }
                }
            };
            tokio::join!(send, receive);
        });
        to_proxy.send(ToProxy::Configure(Box::new(settings.clone()))).unwrap();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!("tipiti-proxy-{}-{id}", std::process::id()));
        let mut roots = RootCertStore::empty();
        roots.add(authority.der.clone()).unwrap();
        let bootstrap = Bootstrap {
            port,
            token: "secret".into(),
            ca: directory.to_str().unwrap().into(),
            name: "Home".into(),
        };
        let process = tokio::spawn(tipiti_proxy::run_with_roots(bootstrap, roots));
        let mut core = Self {
            proxy,
            enroll,
            settings,
            to_proxy,
            events,
            report,
            alive,
            asked,
            chosen,
            process,
            server,
            directory,
        };
        core.wait("the first report", |r| r.ca.is_some()).await;
        assert_eq!(core.report.lock().unwrap().failures, Vec::<String>::new());
        core
    }

    async fn wait(&mut self, what: &str, ready: impl Fn(&Report) -> bool) {
        for _ in 0..200 {
            if ready(&self.report.lock().unwrap()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {what}: {:?}", self.report.lock().unwrap());
    }

    async fn load(&mut self, rules: &str) {
        self.to_proxy.send(begin_rules(1, 1, rules)).unwrap();
        self.to_proxy.send(ToProxy::List { generation: 1, text: rules.into() }).unwrap();
        self.wait("the rules", |r| r.rules > 0).await;
    }

    /// Offers one list as the real core does. Returns whether the proxy asked
    /// for it.
    async fn offer(&mut self, generation: u64, inputs: &str, rules: &str) -> bool {
        let expected = rules.lines().count() as u64;
        self.to_proxy.send(begin_rules(generation, 1, inputs)).unwrap();
        for _ in 0..200 {
            if self.asked.lock().unwrap().contains(&(generation, 0)) {
                self.to_proxy.send(ToProxy::List { generation, text: rules.into() }).unwrap();
                self.wait("the new rules", |r| r.rules == expected).await;
                return true;
            }
            if self.report.lock().unwrap().rules == expected {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the proxy neither asked for set {generation} nor used a file");
    }

    /// Files with compiled rules.
    fn saved(&self) -> Vec<PathBuf> {
        let files = std::fs::read_dir(self.directory.join("url-rules")).unwrap();
        files.map(|file| file.unwrap().path()).collect()
    }

    /// Roots of a device that trusts the public authority and maybe the proxy.
    fn device_roots(&self, authority: &FakeAuthority, enrolled: bool) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(authority.der.clone()).unwrap();
        if enrolled {
            let pem = self.report.lock().unwrap().ca_pem.clone();
            roots.add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()).unwrap();
        }
        roots
    }

    async fn tunnel(&self, host: &str, port: u16) -> (u16, TcpStream) {
        let mut stream = TcpStream::connect(self.proxy).await.unwrap();
        let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nhost: {host}:{port}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        let status = std::str::from_utf8(&head[9..12]).unwrap().parse().unwrap();
        (status, stream)
    }

    async fn tls(
        &self,
        roots: RootCertStore,
        name: &str,
        port: u16,
        alpn: &[&[u8]],
    ) -> std::io::Result<TlsStream<TcpStream>> {
        let (status, stream) = self.tunnel(name, port).await;
        assert_eq!(status, 200);
        connect_tls(stream, roots, name, alpn).await
    }

    async fn next_event(&mut self) -> ToCore {
        timeout(Duration::from_secs(5), self.events.recv()).await.expect("an event in time").unwrap()
    }
}

async fn connect_tls(
    stream: TcpStream,
    roots: RootCertStore,
    name: &str,
    alpn: &[&[u8]],
) -> std::io::Result<TlsStream<TcpStream>> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let name = ServerName::try_from(name.to_owned()).unwrap();
    TlsConnector::from(Arc::new(config)).connect(name, stream).await
}

fn get(uri: &str, kind: &str) -> Request<Empty<Bytes>> {
    let host = uri.split('/').nth(2).unwrap_or("site.example").to_owned();
    Request::builder()
        .uri(uri)
        .header("host", host)
        .header("sec-fetch-dest", kind)
        .body(Empty::new())
        .unwrap()
}

async fn text(response: Response<Incoming>) -> String {
    String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

async fn http1(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> hyper::client::conn::http1::SendRequest<Empty<Bytes>> {
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(connection.with_upgrades());
    sender
}

/// The issuer that a client sees; ours has a recognizable name.
fn is_ours(stream: &TlsStream<TcpStream>) -> bool {
    let certificate = &stream.get_ref().1.peer_certificates().unwrap()[0];
    certificate.windows(17).any(|w| w == b"Home intermediate")
}

const RULES: &str =
    "||site.example^*/ad.js$script\nsite.example##.ad\nsite.example##+js(set-constant, tracker, noopFunc)\n";

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_proxy_repeats_only_that_it_is_alive() {
    let authority = FakeAuthority::new();
    let mut core = FakeCore::start(&authority, &[], |_| {}).await;
    // Would be overwritten by another report.
    core.report.lock().unwrap().pid = 1;
    for _ in 0..100 {
        if core.alive.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        core.alive.load(Ordering::Relaxed) >= 2,
        "no sign of life within 5 s | expected: one each second"
    );
    assert_eq!(core.report.lock().unwrap().pid, 1, "the same report came again");
    core.load(RULES).await;
    assert_eq!(core.report.lock().unwrap().pid, std::process::id(), "a change brings a whole report");
}

#[tokio::test(flavor = "multi_thread")]
async fn passes_blocks_and_inspects() {
    let authority = FakeAuthority::new();
    let port = origin(Some(authority.server("site.example", false, &[b"h2", b"http/1.1"]))).await;
    let mut core = FakeCore::start(
        &authority,
        &[("site.example", Action::Inspect), ("bad.example", Action::Block)],
        |_| {},
    )
    .await;
    core.load(RULES).await;

    // A blocked tunnel is refused, and so is a blocked name inside another tunnel.
    assert_eq!(core.tunnel("bad.example", port).await.0, 403);
    let (_, stream) = core.tunnel("other.example", port).await;
    assert!(connect_tls(stream, core.device_roots(&authority, true), "bad.example", &[]).await.is_err());

    // HTTP/2 end to end, with a rewritten page.
    let stream = core
        .tls(core.device_roots(&authority, true), "site.example", port, &[b"h2", b"http/1.1"])
        .await
        .unwrap();
    assert!(is_ours(&stream));
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .max_header_list_size(1 << 20)
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let site = format!("https://site.example:{port}");
    let page = sender.send_request(get(&format!("{site}/page"), "document")).await.unwrap();
    let policy = page.headers()["content-security-policy"].to_str().unwrap().to_owned();
    assert!(policy.starts_with("script-src 'self' 'nonce-"), "{policy}");
    assert!(!page.headers().contains_key("alt-svc") && !page.headers().contains_key("content-length"));
    let html = text(page).await;
    assert!(html.contains(".ad{display:none!important}") && html.contains("tipitiSetConstant"), "{html}");
    assert!(
        html.ends_with(
            "<script src=\"/app.js\"></script></head><body><div class=\"ad\">x</div></body></html>"
        )
    );

    // Some sites send more than the 16 KB that HTTP/2 libraries accept by default.
    let mut request = get(&format!("{site}/headers"), "empty");
    request.headers_mut().insert("cookie", "z".repeat(40_000).parse().unwrap());
    let large = sender.send_request(request).await.unwrap();
    assert_eq!((large.status(), text(large).await.as_str()), (StatusCode::OK, "40000"));

    let blocked = sender.send_request(get(&format!("{site}/ad.js"), "script")).await.unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    match core.next_event().await {
        ToCore::Blocked { host, rule, url, .. } => {
            assert_eq!((host.as_str(), rule.as_str()), ("site.example", "||site.example^*/ad.js$script"));
            assert_eq!(url, Some(format!("{site}/ad.js")));
        }
        other => panic!("expected: Blocked | received: {other:?}"),
    }
    let other = sender.send_request(get(&format!("{site}/data"), "empty")).await.unwrap();
    assert_eq!(other.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn untouched_hosts_keep_their_own_certificate() {
    let authority = FakeAuthority::new();
    let port = origin(Some(authority.server("bank.example", false, &[b"http/1.1"]))).await;
    let core = FakeCore::start(&authority, &[], |_| {}).await;
    let stream = core.tls(core.device_roots(&authority, false), "bank.example", port, &[]).await.unwrap();
    assert!(!is_ours(&stream));
    let answer = http1(stream).await.send_request(get("/hello", "empty")).await.unwrap();
    assert_eq!(text(answer).await, "/hello for site.example");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_origin_certificates_still_fail_for_the_client() {
    let (authority, stranger) = (FakeAuthority::new(), FakeAuthority::new());
    for (problem, server) in [
        ("expired", authority.server("site.example", true, &[])),
        ("unknown issuer", stranger.server("site.example", false, &[])),
        ("wrong name", authority.server("else.example", false, &[])),
    ] {
        let port = origin(Some(server)).await;
        let core = FakeCore::start(&authority, &[("site.example", Action::Inspect)], |_| {}).await;
        let result = core.tls(core.device_roots(&authority, true), "site.example", port, &[]).await;
        let error = result.map(|_| ()).expect_err(problem).to_string();
        assert!(error.contains("invalid peer certificate"), "{problem}: {error}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn protocols_other_than_http_pass_through() {
    let authority = FakeAuthority::new();
    let port = origin(Some(authority.server("site.example", false, &[b"imap", b"http/1.1"]))).await;
    let core = FakeCore::start(&authority, &[("site.example", Action::Inspect)], |_| {}).await;
    for (protocol, inspected) in [(&b"imap"[..], false), (b"http/1.1", true)] {
        let roots = core.device_roots(&authority, true);
        let stream = core.tls(roots, "site.example", port, &[protocol]).await.unwrap();
        let name = protocol.escape_ascii();
        assert_eq!(is_ours(&stream), inspected, "whether a connection for {name} was inspected");
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(protocol));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_certificates_are_reported() {
    let authority = FakeAuthority::new();
    let port = origin(Some(authority.server("site.example", false, &[]))).await;
    let mut core = FakeCore::start(&authority, &[("site.example", Action::Inspect)], |_| {}).await;
    assert!(core.tls(core.device_roots(&authority, false), "site.example", port, &[]).await.is_err());
    match core.next_event().await {
        ToCore::HandshakeFailed { client, host } => {
            assert_eq!((client, host.as_str()), (LOCALHOST, "site.example"))
        }
        other => panic!("expected: HandshakeFailed | received: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn websockets_work_through_inspection() {
    let authority = FakeAuthority::new();
    let port = origin(Some(authority.server("site.example", false, &[b"http/1.1"]))).await;
    let mut core = FakeCore::start(&authority, &[("site.example", Action::Inspect)], |_| {}).await;
    core.load(RULES).await;
    let stream =
        core.tls(core.device_roots(&authority, true), "site.example", port, &[b"http/1.1"]).await.unwrap();
    let request = Request::builder()
        .uri("/socket")
        .header("host", "site.example")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .body(Empty::new())
        .unwrap();
    let response = http1(stream).await.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut socket = TokioIo::new(hyper::upgrade::on(response).await.unwrap());
    socket.write_all(b"ping").await.unwrap();
    let mut answer = [0; 4];
    socket.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"gnip");

    // The upgraded connection counts until it closes, not only until the
    // answer that upgraded it.
    tokio::time::sleep(2 * tipiti_proxy::REPORT_INTERVAL).await;
    assert_eq!(core.report.lock().unwrap().connections, 1);
    drop(socket);
    core.wait("the connection to end", |r| r.connections == 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_client_cannot_use_all_connections() {
    let authority = FakeAuthority::new();
    let core = FakeCore::start(&authority, &[], |s| s.max_connections = 64).await;
    let mut open = Vec::new();
    for _ in 0..32 {
        let mut stream = TcpStream::connect(core.proxy).await.unwrap();
        stream.write_all(b"GET /proxy.pac HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        assert!(stream.read(&mut [0; 16]).await.unwrap() > 0);
        open.push(stream);
    }
    let mut stream = TcpStream::connect(core.proxy).await.unwrap();
    let _ = stream.write_all(b"GET /proxy.pac HTTP/1.1\r\nhost: x\r\n\r\n").await;
    assert_eq!(stream.read(&mut [0; 16]).await.unwrap_or(0), 0, "connection 33 of one client");
}

#[tokio::test(flavor = "multi_thread")]
async fn sites_cannot_compare_the_path_of_the_page_script() {
    let authority = FakeAuthority::new();
    let port = origin(None).await;
    let hosts = [("one.example", Action::Inspect), ("two.example", Action::Inspect)];
    let mut core = FakeCore::start(&authority, &hosts, |_| {}).await;
    core.load("##.generic-ad\n").await;
    let mut paths = Vec::new();
    for host in ["one.example", "two.example", "one.example"] {
        let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
        let page = sender.send_request(get(&format!("http://{host}:{port}/page"), "document")).await.unwrap();
        let html = text(page).await;
        let path = html.split("/.well-known/").nth(1).unwrap_or_else(|| panic!("no page script: {html}"));
        paths.push(path[..32].to_owned());
    }
    assert_ne!(paths[0], paths[1]);
    assert_eq!(paths[0], paths[2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_clients_do_not_make_the_proxy_buffer() {
    let authority = FakeAuthority::new();
    let port = origin(Some(authority.server("site.example", false, &[b"http/1.1"]))).await;
    let core = FakeCore::start(&authority, &[("site.example", Action::Inspect)], |_| {}).await;
    let stream =
        core.tls(core.device_roots(&authority, true), "site.example", port, &[b"http/1.1"]).await.unwrap();
    let mut sender = http1(stream).await;
    let response = sender.send_request(get("/endless", "empty")).await.unwrap();
    // Nobody reads the body, so the origin must come to a halt. A slow machine
    // needs a while to fill the buffers of the system, which hold most of it.
    // A busy one also pauses in between, so one quiet second is not a halt.
    let (mut sent, mut quiet_seconds) = (0, 0);
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = std::mem::replace(&mut sent, ENDLESS.load(Ordering::Relaxed));
        assert!(sent < 24 << 20, "{sent} bytes left the origin");
        quiet_seconds = if sent == before { quiet_seconds + 1 } else { 0 };
        if quiet_seconds == 3 {
            break;
        }
    }
    assert_eq!(quiet_seconds, 3, "the origin keeps sending: {sent} bytes so far");
    drop(response);
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_http_is_filtered_and_forwarded() {
    let authority = FakeAuthority::new();
    let port = origin(None).await;
    let mut core = FakeCore::start(
        &authority,
        &[("site.example", Action::Inspect), ("bad.example", Action::Block)],
        |_| {},
    )
    .await;
    core.load(RULES).await;
    let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
    let page =
        sender.send_request(get(&format!("http://site.example:{port}/page"), "document")).await.unwrap();
    assert!(text(page).await.contains(".ad{display:none!important}"));
    sender.ready().await.unwrap();
    let blocked = sender.send_request(get(&format!("http://bad.example:{port}/"), "document")).await.unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
    drop(text(blocked).await);
    sender.ready().await.unwrap();
    let other =
        sender.send_request(get(&format!("http://other.example:{port}/x"), "document")).await.unwrap();
    assert_eq!(text(other).await, format!("/x for other.example:{port}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_above_the_limit() {
    let authority = FakeAuthority::new();
    let port = origin(Some(authority.server("site.example", false, &[]))).await;
    for (over_limit, expected) in [(OverLimit::Refuse, None), (OverLimit::Passthrough, Some(false))] {
        let core = FakeCore::start(&authority, &[("site.example", Action::Inspect)], |s| {
            (s.max_connections, s.over_limit) = (1, over_limit);
        })
        .await;
        let roots = || core.device_roots(&authority, true);
        let first = core.tls(roots(), "site.example", port, &[]).await.unwrap();
        assert!(is_ours(&first));
        let mut second = TcpStream::connect(core.proxy).await.unwrap();
        second
            .write_all(format!("CONNECT site.example:{port} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut head = [0; 256];
        let count = second.read(&mut head).await.unwrap_or(0);
        let seen = if count == 0 {
            None
        } else {
            Some(is_ours(&connect_tls(second, roots(), "site.example", &[]).await.unwrap()))
        };
        assert_eq!(seen, expected, "{over_limit:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn enrollment_page_and_trust_test() {
    let authority = FakeAuthority::new();
    let core = FakeCore::start(&authority, &[], |_| {}).await;
    let mut sender = http1(TcpStream::connect(core.enroll).await.unwrap()).await;
    let host = core.enroll.to_string();
    let mut fetch = async |path: &str| {
        let request = Request::builder().uri(path).header("host", &host).body(Empty::new()).unwrap();
        sender.ready().await.unwrap();
        let response = sender.send_request(request).await.unwrap();
        (
            response.headers()["content-type"].to_str().unwrap().to_owned(),
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    };
    let report = core.report.lock().unwrap().clone();
    let (_, page) = fetch("/").await;
    let page = std::str::from_utf8(&page).unwrap();
    assert!(page.contains(&report.ca.unwrap().fingerprint) && !page.contains("<script"));
    let (kind, der) = fetch("/tipiti-ca.crt").await;
    assert_eq!(kind, "application/x-x509-ca-cert");
    assert_eq!(der, CertificateDer::from_pem_slice(report.ca_pem.as_bytes()).unwrap().as_ref());
    assert_eq!(fetch("/tipiti-ca.mobileconfig").await.0, "application/x-apple-aspen-config");
    let (_, pac) = fetch("/proxy.pac").await;
    let expected = format!("PROXY 127.0.0.1:{}; DIRECT", core.proxy.port());
    assert!(std::str::from_utf8(&pac).unwrap().contains(&expected));

    for (enrolled, trusted) in [(true, true), (false, false)] {
        let stream = TcpStream::connect(core.settings.enroll_test[0]).await.unwrap();
        let result = connect_tls(stream, core.device_roots(&authority, enrolled), "127.0.0.1", &[]).await;
        assert_eq!(result.is_ok(), trusted);
    }
}

/// Two updates in quick succession, with their messages mixed in the queue.
#[tokio::test(flavor = "multi_thread")]
async fn overlapping_rule_updates_keep_every_list_of_the_latest() {
    let authority = FakeAuthority::new();
    let mut core = FakeCore::start(&authority, &[], |_| {}).await;
    let begin = |generation| begin_rules(generation, 2, "");
    let list = |generation, name: &str, rules: usize| ToProxy::List {
        generation,
        text: (0..rules).map(|n| format!("/{name}{n}/*$script\n")).collect(),
    };
    for message in [
        begin(1),
        list(1, "old-a", 1),
        begin(2),
        list(2, "new-a", 3),
        list(1, "old-b", 1),
        begin(1),
        list(1, "old-c", 1),
        list(2, "new-b", 4),
        list(1, "late", 1),
    ] {
        core.to_proxy.send(message).unwrap();
    }
    core.wait("the rules", |r| r.rules > 0).await;
    // A wrong engine would replace the right one within the next reports.
    tokio::time::sleep(tipiti_proxy::REPORT_INTERVAL * 3).await;
    let rules = core.report.lock().unwrap().rules;
    assert_eq!(rules, 7, "rules in use: {rules} | expected: the 7 of both lists of the latest update");
}

#[tokio::test(flavor = "multi_thread")]
async fn saved_rules_replace_the_transfer_until_an_input_changes() {
    let authority = FakeAuthority::new();
    let port = origin(None).await;
    let mut core = FakeCore::start(&authority, &[("site.example", Action::Inspect)], |_| {}).await;
    assert!(core.offer(1, "a", "/one/*$script\n/two/*$script\n").await, "the first set has to be sent");
    let first = core.saved();
    assert_eq!(first.len(), 1, "files: {first:?} | expected: one");
    let scriptlets = core.report.lock().unwrap().scriptlets;

    // As when inspection is turned off for a while.
    assert!(core.offer(2, "", "").await);
    assert!(!core.offer(3, "a", "/one/*$script\n/two/*$script\n").await, "the same set was sent again");
    assert_eq!(core.saved(), first);
    let report = core.report.lock().unwrap().clone();
    assert_eq!((report.rules, report.scriptlets), (2, scriptlets), "rules and scriptlets after reuse");
    let mut sender = http1(TcpStream::connect(core.proxy).await.unwrap()).await;
    let request = get(&format!("http://site.example:{port}/one/x.js"), "script");
    assert_eq!(sender.send_request(request).await.unwrap().status(), StatusCode::FORBIDDEN);

    assert!(core.offer(4, "b", "/one/*$script\n").await, "another set has to be sent");
    // Nothing uses the first file any more, so this set can remove the second
    // where the system did not allow it before.
    assert!(core.offer(5, "", "").await);
    let current = core.saved().into_iter().find(|file| !first.contains(file)).expect("a new file");
    let mut bytes = std::fs::read(&current).unwrap();
    bytes[100] ^= 1;
    std::fs::write(&current, bytes).unwrap();
    assert!(core.offer(6, "b", "/one/*$script\n").await, "a damaged file was used");
    let saved = core.saved();
    assert!(saved.len() == 1 && saved[0] != current, "files: {saved:?} | expected: only a new one");
}

#[tokio::test(flavor = "multi_thread")]
async fn builds_at_the_same_time_leave_only_the_file_of_the_latest() {
    let authority = FakeAuthority::new();
    let mut core = FakeCore::start(&authority, &[], |_| {}).await;
    // The last set is the smallest, so earlier builds tend to finish later.
    for generation in 1..=6 {
        let rules = if generation == 6 { 3 } else { 2_000 };
        let text = (0..rules).map(|n| format!("/set{generation}/{n}/*$script\n")).collect();
        let inputs = generation.to_string();
        core.to_proxy.send(begin_rules(generation, 1, &inputs)).unwrap();
        core.to_proxy.send(ToProxy::List { generation, text }).unwrap();
    }
    core.wait("the latest rules", |r| r.rules == 3).await;
    tokio::time::sleep(tipiti_proxy::REPORT_INTERVAL * 3).await;
    let rules = core.report.lock().unwrap().rules;
    assert_eq!(rules, 3, "rules in use: {rules} | expected: the 3 of the latest set");
    let saved = core.saved();
    assert_eq!(saved.len(), 1, "files: {saved:?} | expected: one");
    assert!(core.offer(7, "", "").await);
    let text = "/set6/0/*$script\n/set6/1/*$script\n/set6/2/*$script\n";
    assert!(!core.offer(8, "6", text).await, "the file is not the one of the latest set");
}

#[tokio::test(flavor = "multi_thread")]
async fn each_choice_of_lists_has_its_own_rules() {
    let authority = FakeAuthority::new();
    let port = origin(None).await;
    let hosts = [("all.example", Action::Inspect), ("few.example", Action::Inspect)];
    let core = FakeCore::start(&authority, &hosts, |_| {}).await;
    core.chosen.lock().unwrap().insert("few.example".into(), vec!["few".into()]);
    // One connection for the whole test, so its rules change while it is open.
    let sender = tokio::sync::Mutex::new(http1(TcpStream::connect(core.proxy).await.unwrap()).await);
    let is_blocked = async |host: &str, path: &str| {
        let mut sender = sender.lock().await;
        sender.ready().await.unwrap();
        let request = get(&format!("http://{host}:{port}/{path}/x.js"), "script");
        let response = sender.send_request(request).await.unwrap();
        let status = response.status();
        drop(text(response).await);
        status == StatusCode::FORBIDDEN
    };
    let until = async |what: &str, is_so: &dyn Fn() -> bool| {
        for _ in 0..200 {
            if is_so() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {what}");
    };
    let was_asked = |generation, set| core.asked.lock().unwrap().contains(&(generation, set));
    let begin = |generation, sets: &[(&str, Option<&str>)]| {
        let set = |(inputs, id): &(&str, Option<&str>)| RuleSet {
            lists: 1,
            inputs: (*inputs).into(),
            used_by: vec![id.map(|id| vec![id.to_owned()])],
        };
        let sets = sets.iter().map(set).collect();
        core.to_proxy.send(ToProxy::BeginRules { generation, sets, resources: None }).unwrap();
    };
    let list = |generation, text: &str| {
        core.to_proxy.send(ToProxy::List { generation, text: text.into() }).unwrap();
    };

    begin(1, &[("all", None), ("few", Some("few"))]);
    until("a question for the first set", &|| was_asked(1, 0)).await;
    assert!(!was_asked(1, 1), "asked for the second set before the first one was built");
    list(1, "/one/*$script\n/two/*$script\n");
    until("a question for the second set", &|| was_asked(1, 1)).await;
    assert!(is_blocked("few.example", "two").await, "the first set stands in until the second is there");
    list(1, "/one/*$script\n");
    until("two files", &|| core.saved().len() == 2).await;
    for _ in 0..100 {
        if !is_blocked("few.example", "two").await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let results = async || {
        let mut results = Vec::new();
        for (host, path) in [("all", "one"), ("all", "two"), ("few", "one"), ("few", "two")] {
            results.push(is_blocked(&format!("{host}.example"), path).await);
        }
        results
    };
    assert_eq!(results().await, [true, true, true, false], "all: one, two | few: one, two");

    // Both come from their files, and a set that is gone takes its file along.
    begin(2, &[("few", Some("few")), ("all", None)]);
    begin(3, &[("all", None), ("few", Some("few"))]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(results().await, [true, true, true, false], "after a repeated offer");
    begin(4, &[("few", Some("few"))]);
    until("one file", &|| core.saved().len() == 1).await;
    let asked = core.asked.lock().unwrap().clone();
    assert_eq!(asked, [(1, 0), (1, 1)], "questions for (generation, set)");
}

#[tokio::test(flavor = "multi_thread")]
async fn incomplete_rules_are_not_kept_for_later() {
    let authority = FakeAuthority::new();
    let mut core = FakeCore::start(&authority, &[], |_| {}).await;
    let begin = begin_rules(1, 2, "a");
    let list = ToProxy::List { generation: 1, text: "/one/*$script\n".into() };
    for message in [begin, list, ToProxy::DropList { generation: 1 }] {
        core.to_proxy.send(message).unwrap();
    }
    core.wait("the rules", |r| r.rules == 1).await;
    assert!(!core.directory.join("url-rules").exists(), "a set without one of its lists was saved");
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_work_without_a_place_for_the_file() {
    let authority = FakeAuthority::new();
    let mut core = FakeCore::start(&authority, &[], |_| {}).await;
    std::fs::write(core.directory.join("url-rules"), "not a directory").unwrap();
    assert!(core.offer(1, "a", "/one/*$script\n").await);
    assert!(core.offer(2, "", "").await);
    assert!(core.offer(3, "a", "/one/*$script\n").await, "there is no file to use");
}

/// Long lists arrive in parts, and one of them breaks off.
#[tokio::test(flavor = "multi_thread")]
async fn lists_in_parts_count_only_when_they_are_complete() {
    let authority = FakeAuthority::new();
    let mut core = FakeCore::start(&authority, &[], |_| {}).await;
    let begin = |generation| begin_rules(generation, 3, "");
    let part = |generation, text: &str| ToProxy::ListPart { generation, text: text.into() };
    let list = |generation, text: &str| ToProxy::List { generation, text: text.into() };
    for message in [
        begin(1),
        part(1, "/old/*$script\n"),
        begin(2),
        part(2, "/a1/*$script\n/a2/*$scr"),
        part(1, "/late/*$script\n"),
        part(2, "ipt\n/a3/*$script\n"),
        list(2, "/a4/*$script"),
        part(2, "/broken1/*$script\n/broken2/*$script\n"),
        ToProxy::DropList { generation: 1 },
        ToProxy::DropList { generation: 2 },
        list(2, "/c1/*$script\n"),
        // Nothing is expected any more.
        part(2, "/extra/*$script\n"),
        ToProxy::DropList { generation: 2 },
    ] {
        core.to_proxy.send(message).unwrap();
    }
    core.wait("the rules", |r| r.rules > 0).await;
    tokio::time::sleep(tipiti_proxy::REPORT_INTERVAL * 3).await;
    let rules = core.report.lock().unwrap().rules;
    assert_eq!(rules, 5, "rules in use: {rules} | expected: 4 of the list in parts and 1 of the last");
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_change_while_running_and_the_process_ends_with_the_core() {
    let authority = FakeAuthority::new();
    let mut core = FakeCore::start(&authority, &[], |_| {}).await;
    let old = core.report.lock().unwrap().ca.clone().unwrap().fingerprint;
    core.to_proxy.send(ToProxy::RotateCa).unwrap();
    core.wait("a new CA", |r| r.ca.as_ref().unwrap().fingerprint != old).await;

    let mut settings = core.settings.clone();
    settings.enroll.clear();
    settings.allow = vec!["203.0.113.0/24".into()];
    core.to_proxy.send(ToProxy::Configure(Box::new(settings))).unwrap();
    for _ in 0..100 {
        if TcpStream::connect(core.enroll).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(TcpStream::connect(core.enroll).await.is_err());
    // Clients outside the allowed networks get nothing.
    let mut stream = TcpStream::connect(core.proxy).await.unwrap();
    let _ = stream.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await;
    assert_eq!(stream.read(&mut [0; 16]).await.unwrap_or(0), 0);

    core.server.abort();
    let ended =
        timeout(Duration::from_secs(5), &mut core.process).await.expect("the proxy ends with the core");
    assert_eq!(ended.unwrap(), Ok(()));
}
