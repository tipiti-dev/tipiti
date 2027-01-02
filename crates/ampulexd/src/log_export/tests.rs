use super::*;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::PrivateKeyDer;
use std::sync::atomic::AtomicU32;
use tokio::{
    io::{DuplexStream, duplex},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

const QUICK: Times = Times {
    connect: Duration::from_secs(5),
    send: Duration::from_secs(5),
    first_pause: Duration::from_millis(20),
    longest_pause: Duration::from_millis(50),
    steady: Duration::from_secs(60),
};

/// Every name is this machine.
#[derive(Default)]
struct LoopbackLookup;

impl Lookup for LoopbackLookup {
    async fn addresses(&self, _: &str) -> Vec<IpAddr> {
        vec![IpAddr::from([127, 0, 0, 1])]
    }
}

/// Finds no name, and counts how often it is asked.
struct FailingLookup(Arc<AtomicU32>);

impl Lookup for FailingLookup {
    async fn addresses(&self, _: &str) -> Vec<IpAddr> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Vec::new()
    }
}

fn server(scheme: &str, port: u16) -> LogServer {
    format!("{scheme}://logs.test:{port}").parse().unwrap()
}

fn start(server: LogServer) -> LogExport {
    LogExport::start_with(server, LoopbackLookup, RootCertStore::empty, QUICK)
}

async fn listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Reads one message with its length before it, as RFC 6587 and RFC 5425 say.
async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut length = 0;
    loop {
        match stream.read_u8().await.expect("a length") {
            b' ' => break,
            digit @ b'0'..=b'9' => length = length * 10 + usize::from(digit - b'0'),
            other => panic!("received: {:?} | expected: a digit of the length", char::from(other)),
        }
    }
    let mut message = vec![0; length];
    stream.read_exact(&mut message).await.expect("a whole message");
    String::from_utf8(message).unwrap()
}

/// The JSON of a message.
fn content(message: &str) -> serde_json::Value {
    let (_, json) = message.split_once(" - ").unwrap_or_else(|| panic!("no content: {message}"));
    serde_json::from_str(json).unwrap_or_else(|error| panic!("{error}: {json}"))
}

async fn wait_for(export: &LogExport, what: &str, is_done: impl Fn(&LogExportStatus) -> bool) {
    let waiting = async {
        while !is_done(&export.status()) {
            sleep(Duration::from_millis(5)).await;
        }
    };
    let result = timeout(Duration::from_secs(10), waiting).await;
    result.unwrap_or_else(|_| panic!("received: {:?} | expected: {what}", export.status()));
}

#[test]
fn messages_have_the_format_of_rfc_5424() {
    let entry = QueryEntry { device: Some("Zoë 📱\n\"2\"".into()), ..sample(1_798_848_000_000_042) };
    let message = message("router", "query", entry.id, &entry);
    let (header, json) = message.split_once(" - ").unwrap();
    let id = std::process::id();
    assert_eq!(header, format!("<30>1 2027-01-02T00:00:00.000042Z router ampulex {id} query"));
    assert!(message.is_ascii() && !message.contains('\n'), "{message}");
    assert!(json.contains(r#""device":"Zo\u00eb \ud83d\udcf1\n\"2\"""#), "{json}");
    assert_eq!(serde_json::from_str::<QueryEntry>(json).unwrap(), entry, "the fields of the API");
}

#[test]
fn the_host_name_is_one_word() {
    let name = host_name();
    assert!(!name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic()), "{name:?}");
}

#[tokio::test]
async fn entries_arrive_over_tcp_in_order() {
    let (listener, port) = listener().await;
    let export = start(server("tcp", port));
    let (mut stream, _) = listener.accept().await.unwrap();
    wait_for(&export, "connected before the first entry", |s| s.state == LogExportState::Connected).await;
    for n in 0..300 {
        export.send("query", n, || n);
    }
    for n in 0..300 {
        assert_eq!(content(&read_frame(&mut stream).await), n);
    }
    wait_for(&export, "300 sent and none waiting", |s| (s.sent, s.waiting, s.dropped) == (300, 0, 0)).await;
    assert_eq!(export.shared.waiting_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(export.problem(), None);
    drop(export);
    assert_eq!(stream.read(&mut [0; 1]).await.unwrap_or(0), 0, "the connection ends with the setting");
}

#[tokio::test]
async fn each_entry_has_its_own_datagram() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let export = start(server("udp", socket.local_addr().unwrap().port()));
    let mut buffer = vec![0; 1 << 16];
    // One after another, because Windows loses local datagrams of a burst.
    for n in 0..5 {
        export.send("query", n, || n);
        let length = timeout(Duration::from_secs(5), socket.recv(&mut buffer)).await.unwrap().unwrap();
        let message = String::from_utf8(buffer[..length].to_vec()).unwrap();
        assert!(message.starts_with("<30>1 "), "no length before it: {message}");
        assert_eq!(content(&message), n);
    }
}

#[tokio::test]
async fn entries_wait_for_a_server_that_is_away() {
    let (listener, port) = listener().await;
    drop(listener);
    let export = start(server("tcp", port));
    export.send("query", 1, || "first");
    wait_for(&export, "failed with the reason", |s| s.state == LogExportState::Failed && s.error.is_some())
        .await;
    assert_eq!(export.status().waiting, 1);
    let problem = export.problem().unwrap();
    assert!(problem.contains("logs.test") && problem.contains("0 dropped"), "{problem}");

    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
    assert_eq!(content(&read_frame(&mut stream).await), "first");
    wait_for(&export, "connected without an error", |s| {
        s.state == LogExportState::Connected && s.error.is_none() && s.sent == 1
    })
    .await;
    // The server starts again.
    drop(stream);
    let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
    export.send("query", 2, || "second");
    assert_eq!(content(&read_frame(&mut stream).await), "second");
}

#[tokio::test(start_paused = true)]
async fn what_does_not_fit_is_dropped_and_counted() {
    let export = LogExport::start(server("tcp", 514), FailingLookup(Arc::default()), RootCertStore::empty);
    let text = "x".repeat(1000);
    let size = message(&export.host_name, "query", 0, &text).len() + OVERHEAD;
    let fitting = MAX_WAITING.div_ceil(size) as u64;
    for _ in 0..fitting {
        export.send("query", 0, || &text);
    }
    let counts = |export: &LogExport| (export.status().waiting, export.status().dropped);
    assert_eq!(counts(&export), (fitting, 0), "up to the limit");
    for _ in 0..10 {
        export.send("query", 0, || -> &str { panic!("expected: no work for an entry without room") });
    }
    assert_eq!(counts(&export), (fitting, 10), "at the limit");
    assert!(export.shared.waiting_bytes.load(Ordering::Relaxed) < MAX_WAITING + size);
}

#[tokio::test]
async fn a_message_has_a_largest_size() {
    let (listener, port) = listener().await;
    let export = start(server("tcp", port));
    let (mut stream, _) = listener.accept().await.unwrap();
    let rest = message(&export.host_name, "query", 0, &"").len();
    for (length, expected) in [(MAX_MESSAGE, (1, 0)), (MAX_MESSAGE + 1, (1, 1))] {
        export.send("query", 0, || "x".repeat(length - rest));
        if expected.1 == 0 {
            assert_eq!(read_frame(&mut stream).await.len(), length);
        }
        wait_for(&export, "the long one dropped", |s| (s.sent, s.dropped) == expected).await;
    }
}

#[tokio::test(start_paused = true)]
async fn pauses_between_attempts_grow_up_to_a_minute() {
    let asked = Arc::new(AtomicU32::new(0));
    let export = LogExport::start(server("tcp", 514), FailingLookup(asked.clone()), RootCertStore::empty);
    // At 0, 1, 3, 7, 15, 31 and 63 seconds, and then every minute.
    let started = Instant::now();
    for (at, expected) in
        [(500, 1), (1_500, 2), (3_500, 3), (7_500, 4), (62_500, 6), (63_500, 7), (122_500, 7), (123_500, 8)]
    {
        tokio::time::sleep_until(started + Duration::from_millis(at)).await;
        assert_eq!(asked.load(Ordering::Relaxed), expected, "attempts after {at} ms");
    }
    assert_eq!(export.status().error.as_deref(), Some("cannot resolve logs.test"));
}

/// A task without its loop, with these messages in its queue.
fn sender(messages: &[&str]) -> (Sender, Arc<Shared>, mpsc::UnboundedSender<Box<str>>) {
    let shared = Arc::new(Shared::default());
    let (queue, receiver) = mpsc::unbounded_channel();
    for message in messages {
        shared.waiting_bytes.fetch_add(message.len() + OVERHEAD, Ordering::Relaxed);
        shared.waiting.fetch_add(1, Ordering::Relaxed);
        queue.send((*message).into()).unwrap();
    }
    let sender = Sender {
        server: server("tcp", 514),
        shared: shared.clone(),
        queue: receiver,
        unsent: VecDeque::new(),
    };
    (sender, shared, queue)
}

/// A connection that holds 8 bytes, and the end of the server.
fn narrow() -> (Connection, DuplexStream) {
    let (near, far) = duplex(8);
    (Connection::Stream(Box::new(near)), far)
}

#[tokio::test(start_paused = true)]
async fn an_entry_that_was_cut_off_is_sent_again_as_a_whole() {
    let (mut sender, shared, _queue) = sender(&["first message", "second message"]);
    let (mut connection, mut far) = narrow();
    let mut failures = 0;
    let closing = async {
        // In the middle of the first one.
        far.read_exact(&mut [0; 10]).await.unwrap();
        drop(far);
    };
    let (error, ()) = tokio::join!(sender.deliver(&mut connection, TIMES.send, &mut failures), closing);
    assert!(!error.is_empty() && shared.sent.load(Ordering::Relaxed) == 0, "{error:?}");

    let (mut connection, mut far) = narrow();
    let reading = async {
        assert_eq!(read_frame(&mut far).await, "first message");
        assert_eq!(read_frame(&mut far).await, "second message");
        drop(far);
    };
    tokio::join!(sender.deliver(&mut connection, TIMES.send, &mut failures), reading);
    let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
    assert_eq!((read(&shared.sent), read(&shared.dropped), read(&shared.waiting)), (2, 0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_server_that_takes_nothing_does_not_hold_up_the_rest_for_good() {
    let (mut sender, shared, queue) = sender(&["first message", "second message"]);
    let mut failures = 0;
    for dropped in [0, 2] {
        let (mut connection, _far) = narrow();
        let started = Instant::now();
        let error = sender.deliver(&mut connection, TIMES.send, &mut failures).await;
        assert_eq!(error, "the server took nothing for 30 s");
        assert_eq!(started.elapsed(), TIMES.send);
        assert_eq!(shared.dropped.load(Ordering::Relaxed), dropped);
    }
    assert_eq!(shared.waiting_bytes.load(Ordering::Relaxed), 0, "their room is free again");
    queue.send("third message".into()).unwrap();
    let (mut connection, mut far) = narrow();
    let reading = async {
        assert_eq!(read_frame(&mut far).await, "third message");
        drop(far);
    };
    tokio::join!(sender.deliver(&mut connection, TIMES.send, &mut failures), reading);
}

/// A server for `logs.test` with a certificate of its own authority.
struct FakeTlsServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    roots: RootCertStore,
    port: u16,
}

impl FakeTlsServer {
    async fn start() -> Self {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let authority = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let certificate =
            CertificateParams::new(vec!["logs.test".into()]).unwrap().signed_by(&key, &authority).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(authority.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let (listener, port) = listener().await;
        Self { listener, acceptor: TlsAcceptor::from(Arc::new(config)), roots, port }
    }
}

#[tokio::test]
async fn tls_needs_a_certificate_of_a_known_authority_for_the_name() {
    let fake = FakeTlsServer::start().await;
    for (name, roots, expected) in [
        ("logs.test", fake.roots.clone(), None),
        ("other.test", fake.roots.clone(), Some("not valid for name")),
        ("logs.test", ampulex_dns::Resources::public_roots(), Some("UnknownIssuer")),
    ] {
        let server: LogServer = format!("tls://{name}:{}", fake.port).parse().unwrap();
        let export = LogExport::start_with(server, LoopbackLookup, move || roots.clone(), QUICK);
        export.send("query", 1, || "secret");
        let (stream, _) = fake.listener.accept().await.unwrap();
        let accepted = fake.acceptor.accept(stream).await;
        match expected {
            None => assert_eq!(content(&read_frame(&mut accepted.unwrap()).await), "secret"),
            Some(expected) => {
                assert!(accepted.is_err(), "{name}: the handshake was completed");
                wait_for(&export, "failed", |s| s.state == LogExportState::Failed).await;
                let error = export.status().error.unwrap();
                assert!(
                    error.contains("TLS with") && error.contains(expected),
                    "{error} | expected: {expected}"
                );
                assert_eq!(export.status().sent, 0);
            }
        }
    }
}

#[tokio::test]
async fn a_test_sends_one_made_up_entry_and_reports_an_objection() {
    let (listener, port) = listener().await;
    let to = server("tcp", port);
    let receiving = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let message = read_frame(&mut stream).await;
        // Kept open, as log servers do.
        (message, stream)
    };
    let (result, (message, _stream)) =
        tokio::join!(test(&to, &LoopbackLookup, &RootCertStore::empty), receiving);
    assert_eq!((result.ok, result.error, &result.message), (true, None, &message));
    assert!(message.contains(" test - ") && content(&message)["domain"] == "ads.example.com", "{message}");

    let refusing = async { drop(listener.accept().await.unwrap()) };
    let (result, ()) = tokio::join!(test(&to, &LoopbackLookup, &RootCertStore::empty), refusing);
    assert!(!result.ok && result.error.is_some(), "{result:?} | expected: why the connection ended");
    drop(listener);
    let result = test(&to, &LoopbackLookup, &RootCertStore::empty).await;
    assert!(!result.ok && result.error.is_some(), "{result:?} | expected: why there is no connection");
}
