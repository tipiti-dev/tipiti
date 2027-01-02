//! The real binary, driven over its real sockets.

use ampulex_dns::wire::{Answer, LocalData, Query, TtlLimits, qtype, rcode, write_local};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

#[path = "../../ampulex-proxy/tests/ports/mod.rs"]
mod ports;
use ports::free_port;

static NEXT: AtomicU32 = AtomicU32::new(0);

/// Windows answers `WSAENOBUFS` now and then when it is asked for a port,
/// although ports are free.
const WSAENOBUFS: i32 = 10055;

/// Does `open` again after that error, a few times.
fn retry_without_buffers<T>(mut open: impl FnMut() -> std::io::Result<T>) -> T {
    let mut attempts = 5;
    loop {
        match open() {
            Ok(opened) => return opened,
            Err(error) if error.raw_os_error() == Some(WSAENOBUFS) && attempts > 1 => attempts -= 1,
            Err(error) => panic!("cannot open a socket: {error}"),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_socket_is_asked_for_again_only_without_buffers() {
    for (error, failures, expected) in
        [(WSAENOBUFS, 4, Some(5)), (WSAENOBUFS, 5, None), (WSAENOBUFS + 1, 1, None)]
    {
        let mut calls = 0;
        let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            retry_without_buffers(|| {
                calls += 1;
                let failed = calls <= failures;
                if failed { Err(std::io::Error::from_raw_os_error(error)) } else { Ok(calls) }
            })
        }));
        assert_eq!(opened.ok(), expected, "error {error}, {failures} times");
    }
}

/// A DNS server that answers every A query with 192.0.2.1, and every reverse
/// lookup with `tv.lan`.
struct FakeUpstream {
    port: u16,
    received: Arc<AtomicU32>,
    /// Set to make it end, which closes its port.
    stop: Arc<AtomicBool>,
}

impl FakeUpstream {
    fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let received = Arc::new(AtomicU32::new(0));
        let counter = received.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        socket.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0; 1500];
            while !stopped.load(Ordering::Relaxed) {
                let Ok((length, peer)) = socket.recv_from(&mut buffer) else { continue };
                let query = Query::parse(&buffer[..length]).unwrap();
                counter.fetch_add(1, Ordering::Relaxed);
                let mut out = Vec::new();
                let address = [IpAddr::from([192, 0, 2, 1])];
                let name = "tv.lan".parse().unwrap();
                let data = match query.qtype {
                    qtype::PTR => LocalData::Name(&name),
                    _ => LocalData::Addresses(&address),
                };
                write_local(&mut out, &buffer[..length], &query, 0, data, 300, 1232);
                let _ = socket.send_to(&out, peer);
            }
        });
        Self { port, received, stop }
    }
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.head
            .lines()
            .find_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case(name)))
            .map(|h| h.1)
    }
}

fn http(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&Value>) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let body = body.map(Value::to_string).unwrap_or_default();
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nconnection: close\r\ncontent-length: {}\r\n", body.len());
    if !headers.iter().any(|(name, _)| *name == "host") {
        request += &format!("host: 127.0.0.1:{port}\r\n");
    }
    if !body.is_empty() && !headers.iter().any(|(name, _)| *name == "content-type") {
        request += "content-type: application/json\r\n";
    }
    for (name, value) in headers {
        request += &format!("{name}: {value}\r\n");
    }
    stream.write_all(format!("{request}\r\n{body}").as_bytes()).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let response = String::from_utf8_lossy(&response).into_owned();
    let (head, body) =
        response.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no HTTP response: {response:?}"));
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    Reply { status, head: head.into(), body: body.into() }
}

struct Daemon {
    child: Child,
    directory: PathBuf,
    dns: u16,
    panel: u16,
    token: String,
}

impl Daemon {
    /// Starts a daemon with one local list that blocks `ads.example`.
    fn start(upstream: &FakeUpstream, extra: &str) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!("ampulexd-e2e-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let list = directory.join("list.txt");
        fs::write(&list, "||ads.example^\n||tracker.example^$third-party\n").unwrap();
        let (dns, panel) = (free_port(), free_port());
        fs::write(
            directory.join("ampulex.toml"),
            format!(
                "# keep this comment\n[dns]\nbind = [\"127.0.0.1\"]\nport = {dns}\n\n\
                 [[dns.pool]]\nname = \"main\"\nupstreams = [\"udp://127.0.0.1:{}\"]\n\n\
                 [panel]\nbind = [\"127.0.0.1\"]\nport = {panel}\n\n\
                 [[filter.list]]\nid = \"local\"\nurl = '{}'\n{extra}",
                upstream.port,
                list.display()
            ),
        )
        .unwrap();
        let child = Self::spawn(&directory);
        let mut daemon = Self { child, directory, dns, panel, token: String::new() };
        daemon.wait_for_access();
        daemon.wait("the list to compile", |d| d.api("GET", "/status", None).json()["blocked_domains"] == 1);
        daemon
    }

    fn spawn(directory: &Path) -> Child {
        // A file cannot fill up and block the daemon as an unread pipe would.
        let output = fs::File::create(directory.join("output.txt")).unwrap();
        Command::new(env!("CARGO_BIN_EXE_ampulexd"))
            .args([
                "--config".into(),
                directory.join("ampulex.toml"),
                "--data".into(),
                directory.join("data"),
            ])
            .stderr(output)
            .spawn()
            .unwrap()
    }

    fn wait_for_access(&mut self) {
        self.wait("the local access file", |d| d.directory.join("data/local.json").is_file());
        let access = fs::read(self.directory.join("data/local.json")).unwrap();
        self.token = serde_json::from_slice::<Value>(&access).unwrap()["token"].as_str().unwrap().into();
    }

    /// Ends the daemon without a warning, so that it can start again.
    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Its next start is over once this file is there again.
        let _ = fs::remove_file(self.directory.join("data/local.json"));
    }

    fn start_again(&mut self) {
        self.child = Self::spawn(&self.directory);
        self.wait_for_access();
    }

    fn wait(&mut self, what: &str, ready: impl Fn(&Self) -> bool) {
        let started = Instant::now();
        while !ready(self) {
            assert!(self.child.try_wait().unwrap().is_none(), "the daemon exited while waiting for {what}");
            assert!(started.elapsed() < Duration::from_secs(20), "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn api(&self, method: &str, path: &str, body: Option<&Value>) -> Reply {
        let bearer = format!("Bearer {}", self.token);
        http(self.panel, method, &format!("/api/v1{path}"), &[("authorization", &bearer)], body)
    }

    fn resolve_at(&self, port: u16, name: &str, over_tcp: bool) -> Option<Answer> {
        let query = Query::new(name.parse().unwrap(), qtype::A);
        let request = query.encode(7, false);
        let mut buffer = vec![0; 1500];
        let length = if over_tcp {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
            stream.write_all(&(request.len() as u16).to_be_bytes()).unwrap();
            stream.write_all(&request).unwrap();
            let mut length = [0; 2];
            stream.read_exact(&mut length).unwrap();
            let length = usize::from(u16::from_be_bytes(length));
            stream.read_exact(&mut buffer[..length]).unwrap();
            length
        } else {
            // Only the daemon may answer. The port may have been its own a moment
            // ago, and a late reply of an upstream would arrive here.
            let socket = retry_without_buffers(|| {
                let socket = UdpSocket::bind("127.0.0.1:0")?;
                socket.connect(("127.0.0.1", port))?;
                Ok(socket)
            });
            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            // Windows loses some local datagrams, even without Ampulex. There,
            // ask again as real clients do.
            let attempts = if cfg!(windows) { 3 } else { 1 };
            (0..attempts).find_map(|_| {
                socket.send(&request).unwrap();
                socket.recv(&mut buffer).ok()
            })?
        };
        let limits = TtlLimits { min: 0, max: u32::MAX, negative: u32::MAX };
        Some(Answer::parse(&buffer[..length], &query, limits).unwrap())
    }

    fn resolve(&self, name: &str) -> String {
        let answer = self.resolve_at(self.dns, name, false).expect("an answer over UDP");
        answer.addresses().first().map_or_else(|| format!("code {}", answer.code), ToString::to_string)
    }

    fn config_text(&self) -> String {
        fs::read_to_string(self.directory.join("ampulex.toml")).unwrap()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            let output = fs::read_to_string(self.directory.join("output.txt")).unwrap_or_default();
            eprintln!("output of the daemon:\n{output}");
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn resolves_blocks_explains_and_pauses() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");
    assert_eq!(daemon.resolve("sub.ads.example"), "0.0.0.0");
    assert_eq!(daemon.resolve_at(daemon.dns, "example.com", true).unwrap().addresses().len(), 1);
    assert_eq!(upstream.received.load(Ordering::Relaxed), 1);

    let entries = daemon.api("GET", "/queries?outcome=blocked", None).json()["entries"].clone();
    assert_eq!(entries[0]["domain"], "sub.ads.example");
    assert_eq!(entries[0]["reason"], json!({ "lists": ["local"], "rule": "||ads.example^" }));
    let check = daemon.api("POST", "/check", Some(&json!({ "domain": "ADS.example." }))).json();
    assert_eq!((&check["blocked"], &check["policy"]), (&json!(true), &json!("default")));
    let list = &daemon.api("GET", "/lists", None).json()[0];
    assert_eq!((&list["domains"], &list["skipped"]), (&json!(1), &json!(1)));

    assert_eq!(daemon.api("POST", "/pause", Some(&json!({ "seconds": 60 }))).status, 200);
    assert_eq!(daemon.resolve("sub.ads.example"), "192.0.2.1");
    assert_eq!(daemon.api("GET", "/status", None).json()["blocking"], false);
    daemon.api("POST", "/pause", Some(&json!({ "seconds": 0 })));
    assert_eq!(daemon.resolve("sub.ads.example"), "0.0.0.0");
    assert_eq!(daemon.api("DELETE", "/queries", None).status, 200);
    assert_eq!(daemon.api("GET", "/queries", None).json()["entries"], json!([]));
}

#[test]
fn pauses_blocking_for_one_device() {
    let upstream = FakeUpstream::start();
    let device = |id: &str, address: &str| format!("[[device]]\nid = \"{id}\"\nmatch = [\"{address}\"]\n");
    let daemon =
        Daemon::start(&upstream, &(device("laptop", "127.0.0.1") + &device("tablet", "192.168.1.40")));
    let pause = |device: &str, seconds: u64| {
        daemon.api("POST", "/pause", Some(&json!({ "seconds": seconds, "device": device })))
    };
    assert_eq!(pause("tablet", 60).status, 200, "a device that was never seen");
    assert_eq!(daemon.resolve("ads.example"), "0.0.0.0");
    assert_eq!(pause("laptop", 60).status, 200);
    assert_eq!(daemon.resolve("ads.example"), "192.0.2.1");
    let entry = &daemon.api("GET", "/queries", None).json()["entries"][0];
    assert_eq!(entry["reason"]["lists"], json!(["pause:device"]));
    assert_eq!(daemon.api("GET", "/status", None).json()["blocking"], true, "the network goes on");
    let pauses = daemon.api("GET", "/pause", None).json();
    let ids: Vec<_> = pauses["devices"].as_array().unwrap().iter().map(|d| &d["device"]).collect();
    assert_eq!((&pauses["seconds"], ids), (&json!(0), vec![&json!("laptop"), &json!("tablet")]));
    let seen = daemon.api("GET", "/devices", None).json()[0]["paused_seconds"].as_u64();
    assert!(seen.is_some_and(|left| (1..=60).contains(&left)), "left: {seen:?} | expected: 1 to 60");

    let refused = pause("phone", 60);
    let error = refused.json()["error"].as_str().unwrap_or_default().to_owned();
    assert!(refused.status == 404 && error.contains("\"phone\""), "{}: {error}", refused.status);
    assert_eq!(pause("laptop", 0).status, 200);
    assert_eq!(daemon.resolve("ads.example"), "0.0.0.0");
}

#[test]
fn safe_search_is_in_the_log_and_the_check() {
    let upstream = FakeUpstream::start();
    let policy = "[[policy]]\nname = \"default\"\nsafe_search = true\nyoutube = \"strict\"";
    let daemon = Daemon::start(&upstream, policy);
    for (name, safe_name) in [
        ("www.google.com", Some("forcesafesearch.google.com")),
        ("www.youtube.com", Some("restrict.youtube.com")),
        ("example.com", None),
    ] {
        assert_eq!(daemon.resolve(name), "192.0.2.1");
        let entry = daemon.api("GET", "/queries?limit=1", None).json()["entries"][0].clone();
        assert_eq!(entry["domain"], name);
        let reason = safe_name.map(|safe| json!({ "lists": ["policy.safe_search"], "rule": safe }));
        assert_eq!(entry.get("reason"), reason.as_ref(), "{name}");
        let check = daemon.api("POST", "/check", Some(&json!({ "domain": name }))).json();
        assert_eq!(check["blocked"], false, "{name}");
        assert_eq!(check.get("safe_name"), safe_name.map(Value::from).as_ref(), "{name}");
    }
}

#[test]
fn metrics_count_what_was_answered_for_a_token_that_can_do_nothing_else() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    // The second answer comes from the cache.
    for name in ["private.example", "private.example", "sub.ads.example"] {
        daemon.resolve(name);
    }
    let new = json!({ "name": "prometheus", "scope": "metrics" });
    let created = daemon.api("POST", "/tokens", Some(&new)).json();
    assert_eq!(daemon.api("GET", "/tokens", None).json()[0]["scope"], "metrics");
    let bearer = format!("Bearer {}", created["token"].as_str().unwrap());
    let get = |path: &str| {
        http(daemon.panel, "GET", &format!("/api/v1{path}"), &[("authorization", &bearer)], None)
    };
    for path in ["/status", "/events", "/config"] {
        assert_eq!(get(path).status, 403, "{path}");
    }
    let answer = get("/metrics");
    assert_eq!(answer.status, 200, "{}", answer.body);
    let has = |line: &str| answer.body.lines().any(|found| found == line);
    for outcome in ["forwarded", "cached", "blocked"] {
        for metric in ["ampulex_dns_queries_total", "ampulex_dns_duration_seconds_count"] {
            let line = format!("{metric}{{outcome=\"{outcome}\"}} 1");
            assert!(has(&line), "expected: {line} | received:\n{}", answer.body);
        }
    }
    let port = upstream.port;
    assert!(has(&format!("ampulex_upstream_healthy{{pool=\"main\",upstream=\"udp://127.0.0.1:{port}\"}} 1")));
    assert!(has("ampulex_list_domains{list=\"local\"} 1") && has("ampulex_blocking 1"), "{}", answer.body);
    assert!(!answer.body.contains("private.example"), "a name from the log: {}", answer.body);
    assert!(!answer.body.contains("ampulex_proxy_"), "the proxy is off: {}", answer.body);
}

#[test]
fn a_health_check_is_not_a_query() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    let health = Command::new(env!("CARGO_BIN_EXE_ampulexd"))
        .args(["--data".into(), daemon.directory.join("data")])
        .arg("health")
        .output()
        .unwrap();
    assert!(health.status.success(), "{}", String::from_utf8_lossy(&health.stderr));
    let status = daemon.api("GET", "/status", None).json();
    assert_eq!(status["counters"]["queries"], 0, "{status}");
    assert_eq!(daemon.api("GET", "/queries", None).json()["entries"], serde_json::json!([]));
}

#[test]
fn a_client_has_the_name_that_the_network_or_a_record_gives_it() {
    let route = "[[dns.route]]\ndomains = [\"127.in-addr.arpa\"]\npool = \"main\"\nfallback = \"none\"\n";
    let record = "[[dns.record]]\nname = \"desk.lan\"\nvalue = \"127.0.0.1\"\n";
    let name = |daemon: &Daemon| daemon.api("GET", "/devices", None).json()[0]["name"].clone();

    let upstream = FakeUpstream::start();
    let mut daemon = Daemon::start(&upstream, route);
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");
    daemon.wait("the name of the client", |d| name(d) == "tv");
    assert_eq!(upstream.received.load(Ordering::Relaxed), 2, "expected: one query and one lookup");
    let counters = daemon.api("GET", "/status", None).json()["counters"].clone();
    assert_eq!((&counters["queries"], &counters["forwarded"]), (&json!(1), &json!(1)), "{counters}");
    let log = daemon.api("GET", "/queries", None).json()["entries"].clone();
    assert_eq!((log.as_array().unwrap().len(), &log[0]["domain"]), (1, &json!("example.com")), "{log}");
    // A name that was known does not outlive the route it came over.
    let mut document = daemon.api("GET", "/config", None).json();
    document["config"]["dns"]["route"] = json!([]);
    let sent = json!({ "revision": document["revision"], "config": document["config"] });
    assert_eq!(daemon.api("PUT", "/config", Some(&sent)).status, 200);
    assert_eq!(name(&daemon), Value::Null, "a name after its route was removed");

    for (extra, expected) in [("", Value::Null), (&format!("{route}{record}"), json!("desk"))] {
        let upstream = FakeUpstream::start();
        let daemon = Daemon::start(&upstream, extra);
        daemon.resolve("example.com");
        for _ in 0..4 {
            assert_eq!(name(&daemon), expected, "with {extra:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(upstream.received.load(Ordering::Relaxed), 1, "lookups with {extra:?}");
    }
}

#[test]
fn an_event_stream_carries_what_was_asked_for() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    // The kinds of events that arrive while a name is asked.
    let kinds = |parameters: &str| {
        let mut stream = TcpStream::connect(("127.0.0.1", daemon.panel)).unwrap();
        stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let (port, token) = (daemon.panel, &daemon.token);
        write!(
            stream,
            "GET /api/v1/events{parameters} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nauthorization: Bearer {token}\r\n\r\n"
        )
        .unwrap();
        let mut received = Vec::new();
        let mut buffer = [0; 4096];
        let started = Instant::now();
        let mut reads = 0;
        // Longer than the interval of the status. A query that Windows loses
        // can take all of that time, so there is a least number of reads too.
        while started.elapsed() < Duration::from_millis(2500) || reads < 10 {
            reads += 1;
            daemon.resolve("sub.ads.example");
            match stream.read(&mut buffer) {
                Ok(length) => received.extend_from_slice(&buffer[..length]),
                Err(error) => assert!(
                    matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
                    "{error}"
                ),
            }
        }
        let text = String::from_utf8_lossy(&received);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        ["query", "status"].map(|kind| text.contains(&format!("event: {kind}\n")))
    };
    // Each stream is open for seconds, so they are read at the same time.
    let cases = [("", [true, true]), ("?only=query", [true, false]), ("?only=status", [false, true])];
    std::thread::scope(|scope| {
        for (parameters, expected) in cases {
            let kinds = &kinds;
            scope.spawn(move || {
                assert_eq!(kinds(parameters), expected, "query and status events for {parameters:?}");
            });
        }
    });
    assert_eq!(daemon.api("GET", "/events?only=all", None).status, 400);
}

#[test]
fn losing_the_active_upstream_under_load_fails_no_query() {
    let (first, second) = (FakeUpstream::start(), FakeUpstream::start());
    let daemon = Daemon::start(&first, "");
    let mut document = daemon.api("GET", "/config", None).json();
    let upstreams = [&first, &second].map(|u| format!("udp://127.0.0.1:{}", u.port));
    document["config"]["dns"]["pool"][0]["upstreams"] = json!(upstreams);
    document["config"]["dns"]["rate_limit"] = json!(0);
    assert_eq!(daemon.api("PUT", "/config", Some(&document)).status, 200);

    let until = Instant::now() + Duration::from_secs(4);
    let asked = std::thread::scope(|scope| {
        let clients: Vec<_> = (0..8)
            .map(|client| {
                let daemon = &daemon;
                scope.spawn(move || {
                    let mut asked = 0;
                    while Instant::now() < until {
                        assert_eq!(daemon.resolve(&format!("n{asked}.c{client}.example")), "192.0.2.1");
                        asked += 1;
                    }
                    asked
                })
            })
            .collect();
        std::thread::sleep(Duration::from_secs(1));
        // Whichever is in use ends; the other one has to take over.
        let counts = [&first, &second].map(|u| u.received.load(Ordering::Relaxed));
        let active = if counts[0] >= counts[1] { &first } else { &second };
        assert!(active.received.load(Ordering::Relaxed) > 0);
        active.stop.store(true, Ordering::Relaxed);
        clients.into_iter().map(|c| c.join().unwrap()).sum::<u32>()
    });
    assert!(asked > 100, "only {asked} queries were asked");
}

#[test]
fn login_and_browser_protections() {
    let upstream = FakeUpstream::start();
    let mut daemon = Daemon::start(&upstream, "");
    let port = daemon.panel;
    let path = |p: &str| format!("/api/v1{p}");
    let password = json!({ "password": "correct horse" });

    assert_eq!(http(port, "GET", &path("/info"), &[], None).json()["setup_required"], true);
    assert_eq!(http(port, "GET", &path("/status"), &[], None).status, 401);
    let guess = json!({ "token": "guess", "password": "correct horse" });
    assert_eq!(http(port, "POST", &path("/setup"), &[], Some(&guess)).status, 401);

    // The password can also be set from the command line.
    daemon.kill();
    let mut command = Command::new(env!("CARGO_BIN_EXE_ampulexd"))
        .args(["--data".into(), daemon.directory.join("data"), "set-password".into()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    command.stdin.take().unwrap().write_all(b"correct horse\n").unwrap();
    assert!(command.wait().unwrap().success());
    daemon.start_again();

    let login = |headers: &[(&str, &str)]| http(port, "POST", &path("/login"), headers, Some(&password));
    assert_eq!(login(&[("sec-fetch-site", "cross-site")]).status, 403);
    assert_eq!(login(&[("origin", "https://evil.example")]).status, 403);
    assert_eq!(login(&[("content-type", "text/plain")]).status, 415);
    let session = login(&[]);
    assert_eq!(session.status, 200);
    let cookie = session.header("set-cookie").unwrap();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"), "{cookie}");
    let cookie = cookie.split(';').next().unwrap();
    let csrf = session.json()["csrf"].as_str().unwrap().to_owned();

    let pause = json!({ "seconds": 0 });
    let change = |headers: &[(&str, &str)]| http(port, "POST", &path("/pause"), headers, Some(&pause)).status;
    assert_eq!(http(port, "GET", &path("/status"), &[("cookie", cookie)], None).status, 200);
    assert_eq!(change(&[("cookie", cookie)]), 403);
    assert_eq!(change(&[("cookie", cookie), ("x-ampulex-csrf", "0")]), 403);
    assert_eq!(change(&[("cookie", cookie), ("x-ampulex-csrf", &csrf)]), 200);

    // DNS rebinding: the attacker's name resolves to this server.
    for host in ["evil.example", "evil.example:8053", ""] {
        assert_eq!(http(port, "GET", &path("/info"), &[("host", host)], None).status, 421, "{host:?}");
    }
    let page = http(port, "GET", "/", &[("host", "localhost")], None);
    assert_eq!(page.status, 200);
    assert!(page.header("content-security-policy").unwrap().contains("frame-ancestors 'none'"));
}

#[test]
fn configuration_changes_are_atomic() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    let document = daemon.api("GET", "/config", None).json();
    let before = daemon.config_text();
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut document = daemon.api("GET", "/config", None).json();
        change(&mut document["config"]);
        daemon.api("PUT", "/config", Some(&document))
    };

    // Invalid values and addresses that cannot be bound change nothing.
    let invalid = edit(&|c| c["limits"]["dns_cache"] = json!("1KiB"));
    assert_eq!((invalid.status, &invalid.json()["issues"][0]["path"]), (422, &json!("limits.dns_cache")));
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken_port = taken.local_addr().unwrap().port();
    let unbindable = edit(&|c| c["dns"]["port"] = json!(taken_port));
    assert_eq!((unbindable.status, &unbindable.json()["issues"][0]["path"]), (422, &json!("dns.bind")));
    let missing = edit(&|c| c["dns"]["bind"] = json!(["203.0.113.99"]));
    assert_eq!(missing.status, 422);
    // UDP and TCP fail alike, which is one thing to tell.
    assert_eq!(missing.json()["issues"].as_array().map(Vec::len), Some(1), "{}", missing.json());
    assert_eq!(daemon.config_text(), before);
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");

    // A new port takes over without a restart, and the file keeps its comments.
    let moved = free_port();
    assert_eq!(edit(&|c| c["dns"]["port"] = json!(moved)).status, 200);
    assert_eq!(daemon.resolve_at(moved, "example.com", false).unwrap().addresses().len(), 1);
    assert!(TcpStream::connect(("127.0.0.1", daemon.dns)).is_err());
    assert_eq!(
        daemon.config_text(),
        before.replace(&format!("port = {}\n\n[[dns", daemon.dns), &format!("port = {moved}\n\n[[dns"))
    );

    // Editing from an old copy is refused.
    assert_eq!(daemon.api("PUT", "/config", Some(&document)).status, 409);

    // Custom rules and records work at once.
    let ok = edit(&|c| {
        c["filter"]["rules"] = json!(["custom.example", "@@||fine.ads.example^"]);
        c["dns"]["record"] = json!([{ "name": "nas.lan", "value": "192.168.7.7", "ttl": 60 }]);
    });
    assert_eq!(ok.status, 200, "{}", ok.body);
    let resolve = |name: &str| daemon.resolve_at(moved, name, false).unwrap();
    assert_eq!(resolve("a.custom.example").addresses(), ["0.0.0.0".parse::<IpAddr>().unwrap()]);
    assert_eq!(resolve("fine.ads.example").addresses(), ["192.0.2.1".parse::<IpAddr>().unwrap()]);
    assert_eq!(resolve("nas.lan").addresses(), ["192.168.7.7".parse::<IpAddr>().unwrap()]);
    assert_eq!(resolve("other.lan").code, rcode::NXDOMAIN);

    // A record comes before the rules, and the check of a name says so too.
    let own = json!([{ "name": "own.custom.example", "value": "192.168.7.8", "ttl": 60 }]);
    assert_eq!(edit(&|c| c["dns"]["record"] = own.clone()).status, 200);
    assert_eq!(resolve("own.custom.example").addresses(), ["192.168.7.8".parse::<IpAddr>().unwrap()]);
    for (name, blocked) in [("own.custom.example", false), ("a.custom.example", true)] {
        let check = daemon.api("POST", "/check", Some(&json!({ "domain": name })));
        assert_eq!(check.json()["blocked"], json!(blocked), "{name}: {}", check.body);
    }

    // The raw editor follows the same rules.
    let mut raw = daemon.api("GET", "/config/raw", None).json();
    raw["toml"] = json!("[dns]\nbogus = 1");
    let error = daemon.api("PUT", "/config/raw", Some(&raw));
    assert_eq!(error.status, 422);
    assert!(error.body.contains("bogus"), "{}", error.body);
    assert_eq!(daemon.config_text().lines().next(), Some("# keep this comment"));

    // A file that was edited by hand is not overwritten before a reload.
    let edited = format!("{}# added by hand\n", daemon.config_text());
    fs::write(daemon.directory.join("ampulex.toml"), &edited).unwrap();
    let refused = edit(&|c| c["filter"]["rules"] = json!([]));
    assert_eq!(refused.status, 409, "{}", refused.body);
    assert!(refused.body.contains("the file was edited; reload it first"), "{}", refused.body);
    assert_eq!(daemon.config_text(), edited);
    assert_eq!(daemon.api("POST", "/config/reload", None).status, 200);
    assert_eq!(edit(&|c| c["filter"]["rules"] = json!([])).status, 200);

    // A change of the file can move the panel, and the answer says where to.
    let mut raw = daemon.api("GET", "/config/raw", None).json();
    let port = free_port();
    let text = raw["toml"].as_str().unwrap();
    raw["toml"] = json!(text.replace(&format!("port = {}", daemon.panel), &format!("port = {port}")));
    let applied = daemon.api("PUT", "/config/raw", Some(&raw));
    assert_eq!(
        (applied.status, &applied.json()["panel"]["port"]),
        (200, &json!(port)),
        "expected: the new panel port | received: {}",
        applied.body
    );
}

#[test]
fn a_policy_blocks_services_and_the_log_names_them() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    let services = daemon.api("GET", "/services", None).json();
    let youtube = json!({ "id": "youtube", "name": "YouTube", "group": "streaming" });
    assert!(services.as_array().unwrap().contains(&youtube), "{services} | expected: {youtube} in it");

    assert_eq!(daemon.resolve("www.youtube.com"), "192.0.2.1");
    let mut document = daemon.api("GET", "/config", None).json();
    document["config"]["policy"] = json!([{ "name": "default", "services": ["youtube", "gone"] }]);
    let applied = daemon.api("PUT", "/config", Some(&document));
    assert_eq!(applied.status, 200, "{}", applied.body);
    let names_the_unknown = |warnings: &Value| {
        let warnings = warnings.as_array().unwrap().iter().filter_map(Value::as_str);
        warnings.filter(|warning| warning.contains("The service \"gone\"")).count() == 1
    };
    assert!(names_the_unknown(&applied.json()["warnings"]), "{}", applied.body);
    let status = daemon.api("GET", "/status", None);
    assert!(names_the_unknown(&status.json()["warnings"]), "{}", status.body);
    assert_eq!(daemon.resolve("www.youtube.com"), "0.0.0.0");
    assert_eq!(daemon.resolve("www.tiktok.com"), "192.0.2.1");

    let page = daemon.api("GET", "/queries?outcome=blocked", None).json();
    let reason = json!({ "lists": ["policy:default", "service:YouTube"], "rule": "||youtube.com^" });
    assert_eq!(page["entries"][0]["reason"], reason, "{page}");
    assert_eq!(daemon.api("POST", "/config/reload", None).status, 200, "the unknown service stops a reload");
}

/// A time zone in which it will be 12:00 in so many seconds.
fn zone_with_noon_in(seconds: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let west = (now + seconds + 12 * 3600) % 86_400;
    format!("XXX{}:{:02}:{:02}", west / 3600, west / 60 % 60, west % 60)
}

#[test]
fn a_schedule_replaces_the_policy_of_a_device() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "[[device]]\nid = \"tv\"\nmatch = [\"127.0.0.1\"]\n");
    assert_eq!(daemon.api("GET", "/schedules", None).json(), json!([]));
    let save = |change: &dyn Fn(&mut Value)| {
        let mut document = daemon.api("GET", "/config", None).json();
        change(&mut document["config"]);
        daemon.api("PUT", "/config", Some(&document))
    };
    let with_schedule = |config: &mut Value| {
        let window = json!({ "from": "12:00", "to": "11:00", "policy": "night" });
        config["policy"] = json!([
            { "name": "kids", "schedule": [window] },
            { "name": "night", "block_all": true, "allow": ["school.example"] },
        ]);
        config["device"][0]["policy"] = json!("kids");
    };
    let refused = save(&with_schedule);
    assert_eq!(refused.status, 422, "without a time zone: {}", refused.body);
    assert_eq!(refused.json()["issues"][0]["path"], "server.time_zone", "{}", refused.body);

    let zone = zone_with_noon_in(4);
    let saved = save(&|config| {
        with_schedule(config);
        config["server"]["time_zone"] = json!(zone);
    });
    assert_eq!(saved.status, 200, "{}", saved.body);
    let in_effect = || {
        let schedules = daemon.api("GET", "/schedules", None).json();
        assert_eq!(schedules[0]["policy"], "kids", "{schedules}");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let left = schedules[0]["until"].as_u64().unwrap().saturating_sub(now);
        (schedules[0]["in_effect"].as_str().unwrap().to_owned(), left)
    };
    assert!(matches!(in_effect(), (policy, 0..=4) if policy == "kids"), "{:?}", in_effect());
    let answer = daemon.resolve_at(daemon.dns, "news.example", false).unwrap();
    assert_eq!(answer.addresses().len(), 1);
    assert!(answer.ttl <= 10, "TTL: {} | expected: no more than the smallest one", answer.ttl);

    let started = Instant::now();
    while in_effect().0 != "night" {
        assert!(started.elapsed() < Duration::from_secs(20), "the window did not open: {:?}", in_effect());
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!((82_000..=82_800).contains(&in_effect().1), "{:?} | expected: about 23 hours", in_effect());
    assert_eq!(daemon.resolve("news.example"), "0.0.0.0");
    assert_eq!(daemon.resolve("www.school.example"), "192.0.2.1");
    let check = daemon.api("POST", "/check", Some(&json!({ "domain": "news.example" }))).json();
    let reason = json!({ "lists": ["policy:night"], "rule": "block_all" });
    assert_eq!((&check["policy"], &check["reason"]), (&json!("night"), &reason), "{check}");
    let page = daemon.api("GET", "/queries?outcome=blocked", None).json();
    assert_eq!(page["entries"][0]["reason"], reason, "in the log: {page}");

    // Other settings do not take the window away, not even for a moment.
    assert_eq!(save(&|config| config["filter"]["rules"] = json!(["x.example"])).status, 200);
    assert_eq!(daemon.resolve("news.example"), "0.0.0.0", "after another change");
    assert_eq!(save(&|config| config["policy"][0]["schedule"] = json!([])).status, 200);
    assert_eq!(daemon.resolve("news.example"), "192.0.2.1", "without the schedule");
}

/// The pool of a policy stays in use while both get other names in one save, and
/// when a save is refused after the modules had its settings.
#[test]
fn a_policy_uses_its_pool() {
    let (main, family) = (FakeUpstream::start(), FakeUpstream::start());
    let daemon = Daemon::start(
        &main,
        &format!(
            "[[dns.pool]]\nname = \"family\"\nupstreams = [\"udp://127.0.0.1:{}\"]\n\
             [[policy]]\nname = \"kids\"\npool = \"family\"\n\
             [[device]]\nid = \"tablet\"\nmatch = [\"127.0.0.1\"]\npolicy = \"kids\"\n",
            family.port
        ),
    );
    let received = |upstream: &FakeUpstream| upstream.received.load(Ordering::Relaxed);
    let asked_family = |name: &str| {
        let before = (received(&main), received(&family));
        assert_eq!(daemon.resolve(name), "192.0.2.1");
        assert_eq!(received(&main), before.0, "queries to the first pool for {name}");
        assert!(received(&family) > before.1, "{name} did not reach the pool of the policy");
    };
    asked_family("one.example");

    let missing = save(&daemon, daemon.panel, |config| config["policy"][0]["pool"] = json!("gone"));
    assert_eq!((missing.status, &missing.json()["issues"][0]["path"]), (422, &json!("policy.0.pool")));

    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let refused = save(&daemon, daemon.panel, |config| {
        config["policy"] = json!([{ "name": "other" }]);
        config["device"][0]["policy"] = json!("other");
        config["dns"]["port"] = json!(port);
    });
    assert_eq!(refused.status, 422, "{}", refused.body);
    asked_family("two.example");

    let renamed = save(&daemon, daemon.panel, |config| {
        config["dns"]["pool"][1]["name"] = json!("filtered");
        config["policy"][0]["name"] = json!("children");
        config["policy"][0]["pool"] = json!("filtered");
        config["device"][0]["policy"] = json!("children");
    });
    assert_eq!(renamed.status, 200, "{}", renamed.body);
    asked_family("three.example");
}

#[test]
fn only_changes_of_dns_settings_empty_the_cache() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut document = daemon.api("GET", "/config", None).json();
        change(&mut document["config"]);
        let reply = daemon.api("PUT", "/config", Some(&document));
        assert_eq!(reply.status, 200, "{}", reply.body);
    };
    let warnings = || daemon.api("GET", "/status", None).json()["warnings"].to_string();
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");
    let asked = upstream.received.load(Ordering::Relaxed);

    edit(&|c| c["filter"]["rules"] = json!(["||a.example^$third-party"]));
    assert!(warnings().contains("has no effect"), "{}", warnings());
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");
    assert_eq!(upstream.received.load(Ordering::Relaxed), asked, "questions after a change of rules");

    edit(&|c| c["dns"]["cache"]["max_ttl"] = json!(3600));
    assert!(warnings().contains("has no effect"), "{}", warnings());
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");
    assert!(upstream.received.load(Ordering::Relaxed) > asked, "an answer from before the TTL limit");

    edit(&|c| c["filter"]["rules"] = json!([]));
    assert!(!warnings().contains("has no effect"), "{}", warnings());
}

type TlsStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// Connects to a port of this machine as `localhost`, trusting only the
/// certificate in `pem`. `None` when nothing listens or another one is shown.
fn tls(port: u16, pem: &[u8], protocol: &[u8]) -> Option<TlsStream> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(pem).unwrap()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![protocol.to_vec()];
    let socket = TcpStream::connect(("127.0.0.1", port)).ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let client = rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap()).unwrap();
    let mut stream = rustls::StreamOwned::new(client, socket);
    stream.conn.complete_io(&mut stream.sock).ok()?;
    Some(stream)
}

/// The addresses that DNS over TLS gives for `name`.
fn over_tls(port: u16, pem: &[u8], name: &str) -> Vec<IpAddr> {
    let mut stream = tls(port, pem, b"dot").expect("a TLS connection");
    let query = Query::new(name.parse().unwrap(), qtype::A);
    let request = query.encode(7, false);
    stream.write_all(&(request.len() as u16).to_be_bytes()).unwrap();
    stream.write_all(&request).unwrap();
    let mut length = [0; 2];
    stream.read_exact(&mut length).unwrap();
    let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut reply).unwrap();
    let limits = TtlLimits { min: 0, max: u32::MAX, negative: u32::MAX };
    Answer::parse(&reply, &query, limits).unwrap().addresses()
}

#[test]
fn encrypted_dns_is_turned_on_and_off_without_a_restart() {
    let upstream = FakeUpstream::start();
    let (tls_port, https_port) = (free_port(), free_port());
    let ports = format!("[dns.encrypted]\ntls_port = {tls_port}\nhttps_port = {https_port}\n");
    let daemon = Daemon::start(&upstream, &ports);
    for port in [tls_port, https_port] {
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err(), "port {port} while off");
    }
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut document = daemon.api("GET", "/config", None).json();
        change(&mut document["config"]["dns"]["encrypted"]);
        daemon.api("PUT", "/config", Some(&document))
    };
    let listeners = || daemon.api("GET", "/status", None).json()["listeners"].to_string();

    let reply = edit(&|c| c["tls"] = json!(true));
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(listeners().contains("DNS (TLS)"), "{}", listeners());
    let generated = fs::read(daemon.directory.join("data/panel-tls.pem")).unwrap();
    let address: IpAddr = "192.0.2.1".parse().unwrap();
    assert_eq!(over_tls(tls_port, &generated, "example.com"), [address]);
    // The same policy as over UDP.
    assert_eq!(over_tls(tls_port, &generated, "ads.example"), ["0.0.0.0".parse::<IpAddr>().unwrap()]);

    let reply = edit(&|c| c["https"] = json!(true));
    if cfg!(feature = "https") {
        assert_eq!(reply.status, 200, "{}", reply.body);
        let mut stream = tls(https_port, &generated, b"http/1.1").expect("a TLS connection");
        let request = Query::new("example.com".parse().unwrap(), qtype::A).encode(7, false);
        let head = format!(
            "POST /dns-query HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\
             content-type: application/dns-message\r\ncontent-length: {}\r\n\r\n",
            request.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&request).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&response));
    } else {
        assert_eq!(reply.status, 422, "{}", reply.body);
        assert_eq!(reply.json()["issues"][0]["path"], "dns.encrypted.https");
    }

    // A port that another program has changes nothing.
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken_port = taken.local_addr().unwrap().port();
    let refused = edit(&|c| c["tls_port"] = json!(taken_port));
    assert_eq!(
        (refused.status, &refused.json()["issues"][0]["path"]),
        (422, &json!("dns.encrypted.tls_port"))
    );
    assert_eq!(over_tls(tls_port, &generated, "example.com"), [address]);

    // A certificate of its own, and then a renewed one in the same file.
    let own = daemon.directory.join("own.pem");
    let write_own = || {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let pem = made.signing_key.serialize_pem() + &made.cert.pem();
        fs::write(&own, &pem).unwrap();
        pem.into_bytes()
    };
    let first = write_own();
    let reply = edit(&|c| {
        c["cert"] = json!(own.display().to_string());
        c["key"] = json!(own.display().to_string());
    });
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(over_tls(tls_port, &first, "example.com"), [address]);
    let renewed = write_own();
    assert_eq!(daemon.api("POST", "/config/reload", None).status, 200);
    assert_eq!(over_tls(tls_port, &renewed, "example.com"), [address]);
    assert!(tls(tls_port, &first, b"dot").is_none(), "the certificate from before");

    // Open connections must not outlive the listener.
    let mut held = vec![tls(tls_port, &renewed, b"dot").expect("a TLS connection")];
    if cfg!(feature = "https") {
        held.push(tls(https_port, &renewed, b"h2").expect("a TLS connection"));
    }
    let reply = edit(&|c| {
        c["tls"] = json!(false);
        c["https"] = json!(false);
    });
    assert_eq!(reply.status, 200, "{}", reply.body);
    for stream in &mut held {
        let mut rest = Vec::new();
        let end = stream.read_to_end(&mut rest);
        let is_open = end.as_ref().is_err_and(|e| {
            matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
        });
        assert!(!is_open, "connection: open after turning it off | expected: closed");
    }
    for port in [tls_port, https_port] {
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err(), "port {port} after turning it off");
    }
    assert!(!listeners().contains("DNS (TLS)"), "{}", listeners());
}

/// Another program has the port of DNS over TLS when the daemon starts.
#[test]
fn a_service_that_cannot_listen_does_not_block_other_changes() {
    let upstream = FakeUpstream::start();
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = taken.local_addr().unwrap().port();
    let daemon = Daemon::start(&upstream, &format!("[dns.encrypted]\ntls = true\ntls_port = {tls_port}\n"));

    let reply = save(&daemon, daemon.panel, |config| config["filter"]["rules"] = json!(["||own.example^"]));
    assert_eq!(reply.status, 200, "an unrelated change: {}", reply.body);
    let warnings = reply.json()["warnings"].to_string();
    assert!(warnings.contains("DNS (TLS) cannot listen on"), "{warnings}");
    assert_eq!(daemon.resolve("own.example"), "0.0.0.0");

    drop(taken);
    let reply =
        save(&daemon, daemon.panel, |config| config["dns"]["encrypted"]["tls_port"] = json!(free_port()));
    assert_eq!((reply.status, &reply.json()["warnings"]), (200, &json!([])), "{}", reply.body);
    // Now it works, so a change that ends it is refused.
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let reply = save(&daemon, daemon.panel, |config| config["dns"]["encrypted"]["tls_port"] = json!(port));
    assert_eq!(reply.status, 422, "{}", reply.body);
}

#[test]
fn a_bind_setting_without_an_address_is_reported() {
    let upstream = FakeUpstream::start();
    let mut daemon = Daemon::start(&upstream, "");
    // The panel would be gone, and with it the way to put this right.
    for section in ["panel", "dns"] {
        let reply = save(&daemon, daemon.panel, |config| config[section]["bind"] = json!(["if:br-lna"]));
        let issue = reply.json()["issues"][0].clone();
        assert_eq!(
            (reply.status, &issue["path"]),
            (422, &json!(format!("{section}.bind"))),
            "{}",
            reply.body
        );
        assert!(issue["message"].to_string().contains("if:br-lna: no matching address"), "{issue}");
    }
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");

    // At the start the interface may only be late, so the daemon waits for it.
    daemon.kill();
    let text = daemon.config_text().replacen("bind = [\"127.0.0.1\"]", "bind = [\"if:br-lna\"]", 1);
    fs::write(daemon.directory.join("ampulex.toml"), text).unwrap();
    daemon.start_again();
    let status = daemon.api("GET", "/status", None).json();
    let dns = &status["listeners"][0];
    assert_eq!((&dns["service"], &dns["address"]), (&json!("DNS (UDP)"), &json!("if:br-lna")), "{status}");
    assert!(dns["error"].to_string().contains("no matching address"), "{dns}");
    let reply = save(&daemon, daemon.panel, |config| config["dns"]["bind"] = json!(["127.0.0.1"]));
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");
}

#[test]
fn a_log_server_gets_exactly_what_the_log_gets() {
    /// One message, with its length before it.
    fn read_entry(stream: &mut TcpStream) -> Value {
        let mut length = String::new();
        let mut byte = [0];
        loop {
            stream.read_exact(&mut byte).expect("a message");
            if byte[0] == b' ' {
                break;
            }
            length.push(char::from(byte[0]));
        }
        let mut message = vec![0; length.parse().unwrap()];
        stream.read_exact(&mut message).unwrap();
        let message = String::from_utf8(message).unwrap();
        let (header, json) = message.split_once(" - ").unwrap();
        assert!(header.starts_with("<30>1 ") && header.ends_with(" query"), "{header}");
        serde_json::from_str(json).unwrap()
    }
    let upstream = FakeUpstream::start();
    let device = "[[device]]\nid = \"laptop\"\nname = \"Laptop\"\nmatch = [\"127.0.0.1\"]\n";
    let daemon = Daemon::start(&upstream, device);
    let state = || daemon.api("GET", "/log/export", None).json()["state"].clone();
    let metrics = || daemon.api("GET", "/metrics", None).body;
    assert_eq!(state(), "off");
    assert!(!metrics().contains("log_export"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("tcp://{}", listener.local_addr().unwrap());
    let reply = save(&daemon, daemon.panel, |config| {
        config["log"] = json!({
            "queries": "blocked", "keep_days": 0, "exclude": ["secret.ads.example"],
            "anonymize": true, "full_urls": false, "export": { "url": url },
        });
    });
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(
        daemon.config_text().contains(&format!("[log.export]\nurl = \"{url}\"")),
        "{}",
        daemon.config_text()
    );
    let (mut stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    for name in ["example.com", "secret.ads.example", "ads.example", "sub.ads.example"] {
        daemon.resolve(name);
    }
    let received = [read_entry(&mut stream), read_entry(&mut stream)];
    let client = json!(["ads.example", "sub.ads.example"]);
    assert_eq!(json!([received[0]["domain"], received[1]["domain"]]), client);
    assert_eq!((&received[0]["client"], received[0].get("device")), (&json!("127.0.0.0"), None));
    let mut logged = daemon.api("GET", "/queries", None).json()["entries"].clone();
    logged.as_array_mut().unwrap().reverse();
    assert_eq!(logged, json!(received), "the log here and the log server");
    assert!(metrics().contains("ampulex_log_export_dropped_total 0\n"), "{}", metrics());

    // Another setting leaves the connection alone.
    assert_eq!(save(&daemon, daemon.panel, |config| config["log"]["keep_days"] = json!(1)).status, 200);
    daemon.resolve("ads.example");
    assert_eq!(read_entry(&mut stream)["domain"], "ads.example");
    let reply = save(&daemon, daemon.panel, |config| {
        config["log"].as_object_mut().unwrap().remove("export");
    });
    assert_eq!((reply.status, state()), (200, json!("off")));
    assert_eq!(stream.read(&mut [0]).unwrap_or(0), 0, "expected: a closed connection");
    let refused = daemon.api("POST", "/log/export/test", Some(&json!({ "url": "logs.example" })));
    assert!(refused.status == 422 && refused.body.contains("invalid log server"), "{}", refused.body);
}

/// Saves a changed configuration through the panel on `port`.
fn save(daemon: &Daemon, port: u16, change: impl FnOnce(&mut Value)) -> Reply {
    let bearer = format!("Bearer {}", daemon.token);
    let headers = [("authorization", &*bearer)];
    let mut document = http(port, "GET", "/api/v1/config", &headers, None).json();
    change(&mut document["config"]);
    http(port, "PUT", "/api/v1/config", &headers, Some(&document))
}

#[test]
fn services_can_trade_ports_in_one_save() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    let (first, second) = (daemon.panel, free_port());
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken_port = taken.local_addr().unwrap().port();
    // The panel moves away and DNS over TLS takes its port.
    let moved = |c: &mut Value| {
        c["panel"]["port"] = json!(second);
        c["dns"]["encrypted"]["tls"] = json!(true);
        c["dns"]["encrypted"]["tls_port"] = json!(first);
    };
    // When something else in the same save fails, both ports stay as they were.
    let refused = save(&daemon, first, |c| {
        moved(c);
        c["dns"]["port"] = json!(taken_port);
    });
    assert_eq!(refused.status, 422, "{}", refused.body);
    assert_eq!(daemon.api("GET", "/status", None).status, 200, "the panel after the refused save");
    let reply = save(&daemon, first, moved);
    assert_eq!(reply.status, 200, "{}", reply.body);
    let generated = fs::read(daemon.directory.join("data/panel-tls.pem")).unwrap();
    let address: IpAddr = "192.0.2.1".parse().unwrap();
    assert_eq!(over_tls(first, &generated, "example.com"), [address]);
    // And the two swap back.
    let reply = save(&daemon, second, |c| {
        c["panel"]["port"] = json!(first);
        c["dns"]["encrypted"]["tls_port"] = json!(second);
    });
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(over_tls(second, &generated, "example.com"), [address]);
    assert_eq!(daemon.api("GET", "/status", None).status, 200);
}

#[test]
fn a_broken_certificate_does_not_block_other_settings() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, &format!("[dns.encrypted]\ntls_port = {}\n", free_port()));
    let own = |name: &str| {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let path = daemon.directory.join(name);
        fs::write(&path, made.signing_key.serialize_pem() + &made.cert.pem()).unwrap();
        (path.display().to_string(), made.cert.pem().into_bytes())
    };
    let ((panel, _), (dns, dns_pem)) = (own("panel.pem"), own("dns.pem"));
    let reply = save(&daemon, daemon.panel, |c| {
        (c["panel"]["cert"], c["panel"]["key"]) = (json!(panel), json!(panel));
        c["dns"]["encrypted"]["tls"] = json!(true);
        (c["dns"]["encrypted"]["cert"], c["dns"]["encrypted"]["key"]) = (json!(dns), json!(dns));
    });
    assert_eq!(reply.status, 200, "{}", reply.body);
    let port = daemon.api("GET", "/config", None).json()["config"]["dns"]["encrypted"]["tls_port"]
        .as_u64()
        .unwrap() as u16;

    fs::write(&panel, "half a file").unwrap();
    fs::write(&dns, "half a file").unwrap();
    let reply = save(&daemon, daemon.panel, |c| c["dns"]["block_ipv6"] = json!(true));
    assert_eq!(reply.status, 200, "{}", reply.body);
    let reload = daemon.api("POST", "/config/reload", None);
    assert_eq!(reload.status, 200, "{}", reload.body);
    let status = daemon.api("GET", "/status", None);
    let printed = fs::read_to_string(daemon.directory.join("output.txt")).unwrap();
    for expected in ["The panel cannot load", "Encrypted DNS cannot load"] {
        for (at, reply) in [("save", &reply), ("reload", &reload), ("status", &status)] {
            let warnings = reply.json()["warnings"].to_string();
            assert!(warnings.contains(expected), "{at}: {warnings} | expected: {expected}");
        }
        assert_eq!(printed.matches(expected).count(), 1, "printed: {printed} | expected once: {expected}");
    }
    assert_eq!(over_tls(port, &dns_pem, "example.com").len(), 1, "the certificate from before");
    // A change of the certificate settings is still checked.
    for (section, path) in [("panel", "panel.cert"), ("dns", "dns.encrypted.cert")] {
        let gone = daemon.directory.join("gone.pem").display().to_string();
        let refused = save(&daemon, daemon.panel, |c| {
            let target = if section == "panel" { &mut c["panel"] } else { &mut c["dns"]["encrypted"] };
            (target["cert"], target["key"]) = (json!(gone), json!(gone));
        });
        assert_eq!((refused.status, &refused.json()["issues"][0]["path"]), (422, &json!(path)));
    }
}

#[test]
fn panel_can_require_https() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    let mut document = daemon.api("GET", "/config", None).json();
    document["config"]["panel"]["tls"] = json!("required");
    assert_eq!(daemon.api("PUT", "/config", Some(&document)).status, 200);
    let host = format!("localhost:{}", daemon.panel);
    let redirect = http(daemon.panel, "GET", "/x?y=1", &[("host", &host)], None);
    assert_eq!(redirect.status, 308);
    assert_eq!(redirect.header("location"), Some(&*format!("https://{host}/x?y=1")));
    assert_eq!(http(daemon.panel, "GET", "/", &[("host", "evil.example")], None).status, 421);
}

#[test]
fn a_missing_panel_certificate_does_not_stop_dns() {
    let upstream = FakeUpstream::start();
    let mut daemon = Daemon::start(&upstream, "");
    daemon.kill();
    let config = daemon.config_text().replace("[panel]\n", "[panel]\ncert = 'gone.pem'\nkey = 'gone.key'\n");
    fs::write(daemon.directory.join("ampulex.toml"), config).unwrap();
    daemon.start_again();
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");
    let warnings = daemon.api("GET", "/status", None).json()["warnings"].to_string();
    assert!(warnings.contains("gone.pem"), "{warnings}");
}

#[test]
#[cfg(unix)]
fn a_signal_ends_the_daemon_while_blocking_work_goes_on() {
    let upstream = FakeUpstream::start();
    let mut daemon = Daemon::start(&upstream, "");
    // A list that is read for as long as this test holds the other end open.
    let list = daemon.directory.join("list.txt");
    fs::remove_file(&list).unwrap();
    assert!(Command::new("mkfifo").arg(&list).status().unwrap().success(), "cannot make a pipe");
    assert_eq!(daemon.api("POST", "/lists/update", Some(&json!({}))).status, 200);
    let (opened, is_read) = std::sync::mpsc::channel();
    // Opening to write returns once the daemon has opened the pipe to read.
    std::thread::spawn(move || opened.send(fs::OpenOptions::new().write(true).open(list)));
    let writer = is_read.recv_timeout(Duration::from_secs(20)).expect("the daemon to read the list");
    let pid = daemon.child.id().to_string();
    assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success(), "cannot signal");
    let signalled = Instant::now();
    let status = loop {
        if let Some(status) = daemon.child.try_wait().unwrap() {
            break status;
        }
        let waited = signalled.elapsed();
        assert!(waited < Duration::from_secs(10), "still runs {waited:?} after SIGTERM | expected: an exit");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status} | expected: success");
    drop(writer);
}

#[test]
fn the_health_check_asks_the_running_daemon() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    let health = || {
        let data = daemon.directory.join("data");
        let config = daemon.directory.join("ampulex.toml");
        Command::new(env!("CARGO_BIN_EXE_ampulexd"))
            .args(["health".into(), "--config".into(), config, "--data".into(), data])
            .status()
            .unwrap()
            .success()
    };
    assert!(health(), "a running daemon | expected: healthy");
    // An edit that was not loaded yet, then one that cannot be read at all.
    let edited = daemon.config_text().replace(&format!("port = {}\n", daemon.dns), "port = 1\n");
    for text in [edited.as_str(), "not a configuration"] {
        fs::write(daemon.directory.join("ampulex.toml"), text).unwrap();
        assert!(health(), "with {text:?} in the file | expected: healthy, as the daemon still answers");
    }
}

/// A save that takes long, here because a certificate is read from a pipe, is
/// no reason for DNS to wait.
#[test]
#[cfg(unix)]
fn dns_answers_while_settings_are_saved() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    let (cert, key) = (daemon.directory.join("cert.pem"), daemon.directory.join("key.pem"));
    assert!(Command::new("mkfifo").arg(&cert).status().unwrap().success(), "cannot make a pipe");
    fs::write(&key, "").unwrap();
    let mut settings = daemon.api("GET", "/config", None).json();
    settings["config"]["panel"]["cert"] = json!(cert);
    settings["config"]["panel"]["key"] = json!(key);
    let (opened, is_read) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let save = scope.spawn(|| daemon.api("PUT", "/config", Some(&settings)));
        // Opening to write returns once the daemon has opened the pipe to read.
        scope.spawn(|| opened.send(fs::OpenOptions::new().write(true).open(&cert)));
        let writer =
            is_read.recv_timeout(Duration::from_secs(20)).expect("the daemon to read the certificate");
        let answer = daemon.resolve_at(daemon.dns, "sub.ads.example", false);
        drop(writer);
        assert!(answer.is_some(), "no DNS answer during a save | expected: one");
        assert_eq!(save.join().unwrap().status, 422, "an empty certificate");
    });
}

#[test]
fn help_into_a_closed_pipe_ends_quietly() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_ampulexd")).arg("--help").stdout(writer).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success() && error.is_empty(), "{}: {error} | expected: success", output.status);
}

/// A daemon that is still starting: it waits for its certificate, which comes
/// from a pipe, after it has read the configuration.
#[cfg(unix)]
struct SlowStart {
    daemon: Daemon,
    certificate: fs::File,
}

#[cfg(unix)]
impl SlowStart {
    fn new(upstream: &FakeUpstream) -> Self {
        let mut daemon = Daemon::start(upstream, "");
        daemon.kill();
        let (cert, key) = (daemon.directory.join("cert.pem"), daemon.directory.join("key.pem"));
        assert!(Command::new("mkfifo").arg(&cert).status().unwrap().success(), "cannot make a pipe");
        fs::write(&key, "").unwrap();
        let paths = format!("[panel]\ncert = '{}'\nkey = '{}'\n", cert.display(), key.display());
        let config = daemon.config_text().replace("[panel]\n", &paths);
        fs::write(daemon.directory.join("ampulex.toml"), config).unwrap();
        daemon.child = Daemon::spawn(&daemon.directory);
        let (opened, is_read) = std::sync::mpsc::channel();
        // Opening to write returns once the daemon has opened the pipe to read.
        std::thread::spawn(move || opened.send(fs::OpenOptions::new().write(true).open(cert)));
        let certificate =
            is_read.recv_timeout(Duration::from_secs(20)).expect("the daemon to read the certificate");
        Self { daemon, certificate: certificate.unwrap() }
    }

    fn signal(&self, name: &str) {
        let pid = self.daemon.child.id().to_string();
        assert!(Command::new("kill").args([name, &pid]).status().unwrap().success(), "cannot signal");
    }
}

#[test]
#[cfg(unix)]
fn a_reload_during_the_start_is_done_after_it() {
    let upstream = FakeUpstream::start();
    let start = SlowStart::new(&upstream);
    let daemon = &start.daemon;
    // Only a reload can bring this rule: the start has read the file already.
    let config: String = daemon
        .config_text()
        .lines()
        .filter(|line| !line.starts_with("cert = ") && !line.starts_with("key = "))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(daemon.directory.join("ampulex.toml"), config + "[filter]\nrules = [\"later.example\"]\n")
        .unwrap();
    start.signal("-HUP");
    let SlowStart { mut daemon, certificate } = start;
    // Empty, so the start goes on with a certificate of its own.
    drop(certificate);
    daemon.wait("the reload", |d| {
        fs::read_to_string(d.directory.join("output.txt")).unwrap().contains("configuration reloaded")
    });
    daemon.wait("the new rule", |d| d.resolve("later.example") == "0.0.0.0");
}

#[test]
#[cfg(unix)]
fn a_slow_start_ends_on_sigterm() {
    let upstream = FakeUpstream::start();
    let mut start = SlowStart::new(&upstream);
    start.signal("-TERM");
    let signalled = Instant::now();
    while start.daemon.child.try_wait().unwrap().is_none() {
        let waited = signalled.elapsed();
        assert!(waited < Duration::from_secs(10), "still runs {waited:?} after SIGTERM | expected: an exit");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn starting_without_a_usable_dns_address_fails() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let address: SocketAddr = taken.local_addr().unwrap();
    let directory = std::env::temp_dir().join(format!("ampulexd-e2e-taken-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let config = directory.join("ampulex.toml");
    fs::write(
        &config,
        format!("[dns]\nbind = [\"127.0.0.1\"]\nport = {}\n[panel]\nenabled = false\n", address.port()),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ampulexd"))
        .args(["--config".into(), config, "--data".into(), directory.join("data")])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&directory);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && error.contains(&address.to_string()), "{error}");
}

/// A daemon with a name, so that messages can be told apart.
fn named(upstream: &FakeUpstream, name: &str, extra: &str) -> Daemon {
    Daemon::start(upstream, &format!("{extra}\n[server]\nname = \"{name}\"\n"))
}

/// Lets `second` take its settings from `first`.
fn pair(first: &Daemon, second: &Daemon) -> Reply {
    let code = first.api("POST", "/pair/code", None);
    assert_eq!(code.status, 200, "{}", code.body);
    second.api("POST", "/pair", Some(&json!({ "code": code.json()["code"] })))
}

fn change_config(daemon: &Daemon, change: impl Fn(&mut Value)) -> Reply {
    let mut document = daemon.api("GET", "/config", None).json();
    change(&mut document["config"]);
    daemon.api("PUT", "/config", Some(&document))
}

#[test]
fn a_second_instance_follows_the_first_and_works_without_it() {
    let upstream = FakeUpstream::start();
    let mut first = named(&upstream, "router", "");
    let mut second = named(&upstream, "mini", "[limits]\ninflight = 777\n");
    let own_rule = |c: &mut Value| c["filter"]["rules"] = json!(["||own.example^"]);
    assert_eq!(change_config(&first, own_rule).status, 200);
    let paired = pair(&first, &second);
    assert_eq!(paired.status, 200, "{}", paired.body);
    let paired = paired.json();
    assert_eq!((&paired["role"], &paired["peer"]["hello"]["name"]), (&json!("second"), &json!("router")));
    assert_eq!(paired["peer"].get("problem"), None, "{paired}");
    assert_eq!(second.resolve("own.example"), "0.0.0.0", "settings arrive with the pairing");
    let status = first.api("GET", "/pair", None).json();
    assert_eq!((&status["role"], &status["peer"]["hello"]["name"]), (&json!("first"), &json!("mini")));

    // What belongs to the machine stays, and only that can be changed there.
    let document = second.api("GET", "/config", None).json();
    assert_eq!(document["first"], "router");
    assert_eq!(first.api("GET", "/config", None).json().get("first"), None);
    let config = &document["config"];
    assert_eq!((&config["server"]["name"], &config["limits"]["inflight"]), (&json!("mini"), &json!(777)));
    assert!(second.config_text().contains("# keep this comment"), "{}", second.config_text());
    let refused = change_config(&second, |c| c["filter"]["rules"] = json!([]));
    assert!(refused.status == 403 && refused.body.contains("router"), "{}: {}", refused.status, refused.body);
    let raw = second.api("GET", "/config/raw", None).json();
    let text = raw["toml"].as_str().unwrap().replace("||own.example^", "||other.example^");
    let edited = json!({ "revision": raw["revision"], "toml": text });
    assert_eq!(second.api("PUT", "/config/raw", Some(&edited)).status, 403);
    assert_eq!(change_config(&second, |c| c["limits"]["inflight"] = json!(778)).status, 200);

    // Later changes and pauses follow within seconds.
    let rules = |c: &mut Value| c["filter"]["rules"] = json!(["||later.example^"]);
    assert_eq!(change_config(&first, rules).status, 200);
    second.wait("a later change", |d| d.resolve("later.example") == "0.0.0.0");
    let pause = |seconds: u64| json!({ "seconds": seconds });
    let refused = second.api("POST", "/pause", Some(&pause(60)));
    assert!(refused.status == 403 && refused.body.contains("router"), "{}", refused.body);
    first.api("POST", "/pause", Some(&pause(60)));
    second.wait("the pause", |d| d.resolve("later.example") == "192.0.2.1");
    first.api("POST", "/pause", Some(&pause(0)));
    second.wait("the end of the pause", |d| d.resolve("later.example") == "0.0.0.0");

    // Somebody edits the file of the second. The first one corrects that.
    let text = second.config_text().replace("||later.example^", "||edited.example^");
    fs::write(second.directory.join("ampulex.toml"), text).unwrap();
    assert_eq!(second.api("POST", "/config/reload", None).status, 200);
    second.wait("the correction", |d| d.resolve("later.example") == "0.0.0.0");
    // DNS uses it a moment before the file has it.
    second.wait("the correction in the file", |d| d.config_text().contains("||later.example^"));

    // The second one starts and works while the first one is away.
    first.kill();
    second.kill();
    let written = second.config_text();
    second.start_again();
    assert_eq!(second.resolve("later.example"), "0.0.0.0");
    assert_eq!(second.api("POST", "/pause", Some(&pause(60))).status, 200, "nobody else decides now");
    let has_warning = |d: &Daemon| {
        let warnings = d.api("GET", "/status", None).json()["warnings"].to_string();
        warnings.contains("router") && warnings.contains("does not answer")
    };
    second.wait("a warning about the first", has_warning);
    first.start_again();
    second
        .wait("the first to come back", |d| d.api("GET", "/pair", None).json()["peer"]["reachable"] == true);
    assert!(!has_warning(&second));
    second.wait("the pause to end as on the first", |d| d.resolve("later.example") == "0.0.0.0");
    assert_eq!(second.config_text(), written, "nothing changed, so nothing is written");

    // Independent again, with the settings that it has.
    assert_eq!(second.api("DELETE", "/pair", None).status, 200);
    first.wait("the first to hear of it", |d| d.api("GET", "/pair", None).json()["role"] == "alone");
    assert_eq!(second.api("GET", "/pair", None).json()["role"], "alone");
    assert_eq!(second.resolve("later.example"), "0.0.0.0");
    assert_eq!(change_config(&second, |c| c["filter"]["rules"] = json!([])).status, 200);
}

#[test]
fn an_instance_alone_names_no_other_dns_server() {
    let upstream = FakeUpstream::start();
    let mut daemon = named(&upstream, "router", "");
    daemon.kill();
    // As after the token of the other one was deleted.
    let file = daemon.directory.join("data/pair-dns");
    fs::write(&file, "192.168.1.20\n").unwrap();
    daemon.start_again();
    daemon.wait("the end of the file", |_| !file.exists());
}

#[test]
fn an_instance_that_cannot_share_addresses_says_so_and_so_does_the_other() {
    let upstream = FakeUpstream::start();
    let (mut first, second) = (named(&upstream, "router", ""), named(&upstream, "mini", ""));
    assert_eq!(pair(&first, &second).status, 200);
    let warnings = |d: &Daemon| d.api("GET", "/status", None).json()["warnings"].to_string();
    assert!(!warnings(&first).contains("shared addresses"), "{}", warnings(&first));
    // Without a supervisor, nobody has the right to.
    let changed = change_config(&first, |c| c["pair"]["addresses"] = json!(["10.255.255.53"]));
    assert_eq!(changed.status, 200, "{}", changed.body);
    first.wait("both warnings", |d| {
        let warnings = warnings(d);
        warnings.contains("This instance cannot hold the shared addresses")
            && warnings.contains("\\\"mini\\\" cannot take 10.255.255.53")
    });
}

#[test]
fn a_code_pairs_two_instances_once() {
    let upstream = FakeUpstream::start();
    let first = named(&upstream, "router", "");
    let (mut second, third) = (named(&upstream, "mini", ""), named(&upstream, "other", ""));
    let own = pair(&first, &first);
    assert!(own.status == 422 && own.body.contains("this instance made it"), "{}", own.body);
    let wrong = second.api("POST", "/pair", Some(&json!({ "code": "abc" })));
    assert!(wrong.status == 422 && wrong.body.contains("invalid code"), "{}", wrong.body);

    let code = first.api("POST", "/pair/code", None).json()["code"].clone();
    let join = json!({ "code": code });
    let hello = json!({ "name": "stranger", "version": "1", "panel": [], "dns": [] });
    let guess = json!({ "secret": "AAAAAAAAAAAAAAAAAAAAAA==", "hello": hello });
    assert_eq!(first.api("POST", "/pair/join", Some(&guess)).status, 403);
    assert_eq!(second.api("POST", "/pair", Some(&join)).status, 200);
    let used = third.api("POST", "/pair", Some(&join));
    assert_eq!(used.status, 409, "{}", used.body);
    for daemon in [&first, &second] {
        let refused = daemon.api("POST", "/pair/code", None);
        assert!(refused.status == 409 && refused.body.contains("paired with"), "{}", refused.body);
    }
    assert_eq!(first.api("GET", "/tokens", None).json()[0]["scope"], "pair");
    let token = json!({ "name": "x", "scope": "pair" });
    assert_eq!(first.api("POST", "/tokens", Some(&token)).status, 422);

    // Ended on the first, the second one says so until somebody decides.
    assert_eq!(first.api("DELETE", "/pair", None).status, 200);
    second.wait("the refusal", |d| {
        let problem = d.api("GET", "/pair", None).json()["peer"]["problem"].to_string();
        problem.contains("does not know this instance")
    });
    assert_eq!(second.api("DELETE", "/pair", None).status, 200);
    let used = third.api("POST", "/pair", Some(&join));
    assert!(used.status == 403 && used.body.contains("invalid code"), "{}", used.body);
}

#[test]
fn settings_that_do_not_work_on_the_second_instance_change_nothing_there() {
    let upstream = FakeUpstream::start();
    let first = named(&upstream, "router", "");
    let mut second = named(&upstream, "mini", "");
    assert_eq!(pair(&first, &second).status, 200);
    let list = first.directory.join("only-here.txt");
    fs::write(&list, "||only.example^\n").unwrap();
    let changed = change_config(&first, |c| {
        let list = json!({ "id": "only", "url": list, "enabled": true, "kind": "block" });
        c["filter"]["list"].as_array_mut().unwrap().push(list);
        c["filter"]["rules"] = json!(["||new.example^"]);
    });
    assert_eq!(changed.status, 200, "{}", changed.body);
    // On one machine, the file is missing for both.
    fs::remove_file(&list).unwrap();
    second.wait("the reason", |d| {
        let pair = d.api("GET", "/pair", None).json();
        pair["peer"]["problem"].as_str().is_some_and(|p| p.contains("only-here.txt"))
            || d.resolve("new.example") == "0.0.0.0" && panic!("the file was still there: {pair}")
    });
    assert_eq!(second.resolve("new.example"), "192.0.2.1", "all settings or none");
    let warnings = second.api("GET", "/status", None).json()["warnings"].to_string();
    assert!(warnings.contains("does not have the current settings"), "{warnings}");
}

#[cfg(feature = "proxy")]
mod proxy {
    use super::*;

    fn connect(port: u16, target: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        stream.write_all(format!("CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n\r\n").as_bytes()).unwrap();
        let mut head = [0; 12];
        stream.read_exact(&mut head).unwrap();
        String::from_utf8_lossy(&head[9..]).into_owned()
    }

    fn kill(pid: u64) {
        let pid = pid.to_string();
        let status = if cfg!(windows) {
            Command::new("taskkill").args(["/F", "/PID", &pid]).stdout(Stdio::null()).status()
        } else {
            Command::new("kill").args(["-9", &pid]).status()
        };
        assert!(status.unwrap().success(), "cannot kill process {pid}");
    }

    fn proxy(daemon: &Daemon) -> Value {
        daemon.api("GET", "/proxy", None).json()
    }

    /// Turns the proxy on and returns its port and that of the enrollment page.
    fn enable_proxy(daemon: &mut Daemon) -> (u16, u16) {
        let (port, enroll, test) = (free_port(), free_port(), free_port());
        let reply = change_config(daemon, |c| {
            for (section, ports) in
                [("proxy", json!({ "port": port })), ("enroll", json!({ "port": enroll, "test_port": test }))]
            {
                c[section]["enabled"] = json!(true);
                c[section]["bind"] = json!(["127.0.0.1"]);
                c[section].as_object_mut().unwrap().extend(ports.as_object().unwrap().clone());
            }
        });
        assert_eq!(reply.status, 200, "{}", reply.body);
        daemon.wait("the proxy", |d| proxy(d)["running"] == true);
        (port, enroll)
    }

    #[test]
    fn two_proxies_work_as_one() {
        let upstream = FakeUpstream::start();
        let (mut first, mut second) = (named(&upstream, "router", ""), named(&upstream, "mini", ""));
        assert_eq!(pair(&first, &second).status, 200);
        let (first_port, first_page) = enable_proxy(&mut first);
        let fingerprint = |d: &Daemon| proxy(d)["ca"]["fingerprint"].clone();
        let (second_port, second_page) = enable_proxy(&mut second);
        second.wait("the CA of the first", |d| fingerprint(d) == fingerprint(&first));
        assert_eq!(proxy(&second)["ca"]["joined"], true);
        assert_eq!(first.api("GET", "/proxy/ca", None).body, second.api("GET", "/proxy/ca", None).body);

        // Each script names both, and the same one first.
        let choice = |port: u16| {
            let script = http(port, "GET", "/proxy.pac", &[], None).body;
            script.lines().next().unwrap_or_default().to_owned()
        };
        let [own, other] = [first_port, second_port].map(|port| format!("PROXY 127.0.0.1:{port}"));
        let (first_then_second, second_then_first) =
            (format!("{own}; {other}; DIRECT"), format!("{other}; {own}; DIRECT"));
        let expected =
            format!("var proxy = \"{first_then_second}\", other = \"{second_then_first}\", share = 0;");
        for (daemon, page) in [(&mut first, first_page), (&mut second, second_page)] {
            daemon.wait("both proxies in the script", |_| choice(page) == expected);
        }
        let prefer = |c: &mut Value| c["pair"] = json!({ "prefer": "second", "other_share": 20 });
        assert_eq!(change_config(&first, prefer).status, 200);
        let expected =
            format!("var proxy = \"{second_then_first}\", other = \"{first_then_second}\", share = 20;");
        for (daemon, page) in [(&mut first, first_page), (&mut second, second_page)] {
            daemon.wait("the other preference", |_| choice(page) == expected);
        }

        // A new CA is made on the first one, and the second one follows.
        let refused = second.api("POST", "/proxy/ca/rotate", None);
        assert!(refused.status == 403 && refused.body.contains("router"), "{}", refused.body);
        let before = fingerprint(&first);
        assert_eq!(first.api("POST", "/proxy/ca/rotate", None).status, 200);
        second.wait("the new CA", |d| fingerprint(d) != before && fingerprint(d) == fingerprint(&first));

        // Alone again, the CA stays, because devices trust it.
        assert_eq!(second.api("DELETE", "/pair", None).status, 200);
        second.wait("a script without the other", |_| !choice(second_page).contains(&own));
        assert_eq!(fingerprint(&second), fingerprint(&first));
        assert_eq!(second.api("POST", "/proxy/ca/rotate", None).status, 200);
        assert_eq!(proxy(&second)["ca"]["joined"], false);
    }

    #[test]
    fn a_ca_that_devices_may_trust_is_replaced_only_when_asked_for() {
        let upstream = FakeUpstream::start();
        let (mut first, mut second) = (named(&upstream, "router", ""), named(&upstream, "mini", ""));
        enable_proxy(&mut first);
        enable_proxy(&mut second);
        let fingerprint = |d: &Daemon| proxy(d)["ca"]["fingerprint"].clone();
        let own = fingerprint(&second);
        assert_eq!(second.api("POST", "/pair/ca", None).status, 409, "not paired yet");
        assert_eq!(pair(&first, &second).status, 200);
        let peer = second.api("GET", "/pair", None).json()["peer"]["hello"].clone();
        assert_eq!(peer["ca"], fingerprint(&first));
        assert_eq!(fingerprint(&second), own, "without being asked");
        let reply = second.api("POST", "/pair/ca", None);
        assert_eq!(reply.status, 200, "{}", reply.body);
        second.wait("the CA of the first", |d| fingerprint(d) == fingerprint(&first));
        assert!(second.directory.join("data/proxy/before-pairing").is_dir(), "the own CA is kept");
    }

    /// The list downloads can take up to an hour, and the proxy must not wait
    /// for them.
    #[test]
    fn own_rules_reach_the_proxy_while_a_list_is_downloading() {
        let upstream = FakeUpstream::start();
        let port = free_port();
        let daemon = Daemon::start(
            &upstream,
            &format!(
                "[proxy]\nenabled = true\nbind = [\"127.0.0.1\"]\nport = {port}\n[enroll]\nenabled = false\n\
                 [[device]]\nid = \"me\"\nmatch = [\"127.0.0.1\"]\npolicy = \"default\"\nlevel = \"inspect\"\n"
            ),
        );
        let rules = |d: &Daemon| proxy(d)["rules"].as_u64().unwrap_or(0);
        let started = Instant::now();
        while rules(&daemon) == 0 {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the proxy has no rules: {}",
                proxy(&daemon)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let before = rules(&daemon);
        // Takes the request and never answers.
        let stuck = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/list.txt", stuck.local_addr().unwrap());
        let reply = save(&daemon, daemon.panel, |c| {
            c["filter"]["list"].as_array_mut().unwrap().push(json!({ "id": "stuck", "url": url }));
        });
        assert_eq!(reply.status, 200, "{}", reply.body);
        let _download = stuck.accept().unwrap();
        // Twice, because the proxy also hears of changes every 15 seconds.
        for (count, own) in
            [(1, json!(["/first/*$script"])), (2, json!(["/first/*$script", "/second/*$script"]))]
        {
            let reply = save(&daemon, daemon.panel, |c| c["filter"]["rules"] = own);
            assert_eq!(reply.status, 200, "{}", reply.body);
            let saved = Instant::now();
            while rules(&daemon) != before + count {
                assert!(
                    saved.elapsed() < Duration::from_secs(5),
                    "rules of the proxy: {} | expected: {} with own rule {count}",
                    rules(&daemon),
                    before + count
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    #[test]
    fn runs_beside_dns_and_only_when_enabled() {
        let upstream = FakeUpstream::start();
        let mut daemon = Daemon::start(&upstream, "");
        let (port, enroll, test) = (free_port(), free_port(), free_port());
        assert_eq!(proxy(&daemon)["running"], false);
        assert_eq!(daemon.api("GET", "/proxy/ca", None).status, 404);
        assert!(!daemon.directory.join("data/proxy").exists(), "nothing is created before it is needed");

        let enable = |daemon: &Daemon, enabled: bool| {
            let mut document = daemon.api("GET", "/config", None).json();
            let config = &mut document["config"];
            config["proxy"]["enabled"] = json!(enabled);
            config["proxy"]["bind"] = json!(["127.0.0.1"]);
            config["proxy"]["port"] = json!(port);
            config["enroll"]["bind"] = json!(["127.0.0.1"]);
            config["enroll"]["port"] = json!(enroll);
            config["enroll"]["test_port"] = json!(test);
            config["device"] = json!([{ "id": "me", "name": "Me", "match": ["127.0.0.1"], "policy": "default", "level": "inspect" }]);
            let answer = daemon.api("PUT", "/config", Some(&document));
            assert_eq!(answer.status, 200, "{}", answer.body);
        };
        enable(&daemon, true);
        // One list and one custom rule set, loaded because a device is inspected.
        daemon.wait("the proxy", |d| proxy(d)["running"] == true && proxy(d)["rules"].as_u64() > Some(0));
        let status = proxy(&daemon);
        assert_eq!(status["error"], Value::Null, "{status}");
        assert!(status["scriptlets"].as_u64() > Some(5), "{status}");
        assert!(status["resident"].as_u64() > Some(1 << 20), "{status}");

        // The name is filtered here as well, and nothing local can be reached.
        assert_eq!(connect(port, "sub.ads.example:443"), "403");
        assert_eq!(connect(port, &format!("127.0.0.1:{}", daemon.panel)), "502");
        assert_eq!(connect(port, &format!("localhost:{}", daemon.panel)), "502");
        assert_eq!(connect(port, "good.example:443"), "200");
        let log = daemon.api("GET", "/queries?outcome=blocked", None).json();
        assert_eq!(
            (&log["entries"][0]["domain"], &log["entries"][0]["kind"]),
            (&json!("sub.ads.example"), &json!("TLS"))
        );
        // DNS and proxy entries belong to the same device, under its name.
        daemon.resolve("good.example");
        let log = daemon.api("GET", "/queries", None).json();
        for kind in ["TLS", "A"] {
            let entry = log["entries"].as_array().unwrap().iter().find(|entry| entry["kind"] == kind);
            let entry = entry.unwrap_or_else(|| panic!("no entry of kind {kind}: {log}"));
            assert_eq!(entry["device"], "Me", "device of the newest {kind} entry");
        }

        let pem = daemon.api("GET", "/proxy/ca", None);
        assert!(pem.body.starts_with("-----BEGIN CERTIFICATE-----"), "{}", pem.body);
        assert_eq!(daemon.api("POST", "/proxy/ca/rotate", None).status, 200);
        let rotated = daemon.api("GET", "/proxy/ca", None);
        assert_eq!(rotated.status, 200, "{}", rotated.body);
        assert_ne!(rotated.body, pem.body);
        for leftover in ["next", "next.tmp"] {
            let path = daemon.directory.join("data/proxy").join(leftover);
            assert!(!path.exists(), "the rotation was confirmed before {leftover} was gone");
        }
        let page = http(enroll, "GET", "/", &[], None);
        assert!(page.body.contains(proxy(&daemon)["ca"]["fingerprint"].as_str().unwrap()));

        // The root key can move offline without stopping inspection.
        let command = |name: &str| {
            let data = daemon.directory.join("data");
            Command::new(env!("CARGO_BIN_EXE_ampulexd")).arg(name).arg("--data").arg(data).output().unwrap()
        };
        let key = command("export-ca-key");
        assert!(String::from_utf8_lossy(&key.stdout).starts_with("-----BEGIN PRIVATE KEY-----"));
        assert!(command("remove-ca-key").status.success());
        assert!(!command("export-ca-key").status.success());

        let rules_directory = daemon.directory.join("data/proxy/url-rules");
        let saved = || -> Vec<_> {
            let files = std::fs::read_dir(&rules_directory).unwrap();
            files.map(|file| file.unwrap().file_name()).collect()
        };
        let (rules_file, rules) = (saved(), proxy(&daemon)["rules"].clone());
        assert_eq!(rules_file.len(), 1, "files with compiled rules: {rules_file:?} | expected: one");

        // DNS does not notice when the process dies, and a new one starts.
        let old = proxy(&daemon)["pid"].as_u64().unwrap();
        kill(old);
        for n in 0..20 {
            assert_eq!(daemon.resolve(&format!("host{n}.example")), "192.0.2.1");
        }
        daemon.wait("a new proxy", |d| {
            let status = proxy(d);
            status["running"] == true && status["pid"].as_u64() != Some(old)
        });
        assert_eq!(proxy(&daemon)["ca"]["root_offline"], true);
        // Every build has a file of its own, so the same name means no build.
        daemon.wait("the saved rules", |d| proxy(d)["rules"] == rules);
        assert_eq!(saved(), rules_file, "the new process built the same rules again");

        enable(&daemon, false);
        daemon.wait("the proxy to end", |d| proxy(d)["running"] == false && proxy(d)["pid"] == 0);
        for port in [port, enroll, test] {
            // A supervisor ends the process a moment after it was asked to.
            daemon.wait("the port to close", |_| TcpStream::connect(("127.0.0.1", port)).is_err());
        }
    }
}

/// A certificate authority at home and the servers with its certificates.
struct HomeAuthority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl HomeAuthority {
    fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        Self { issuer: rcgen::Issuer::new(params, key), pem }
    }

    /// Serves TLS as `name` on a new port, each connection on its own thread.
    fn serve(&self, name: &str, handle: impl Fn(&mut dyn ReadWrite) + Send + Sync + 'static) -> u16 {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        let certificate = params.signed_by(&key, &self.issuer).unwrap().der().clone();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key.serialize_der().try_into().unwrap())
            .unwrap();
        let (config, handle) = (Arc::new(config), Arc::new(handle));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                let (config, handle) = (config.clone(), handle.clone());
                std::thread::spawn(move || {
                    let server = rustls::ServerConnection::new(config).unwrap();
                    handle(&mut rustls::StreamOwned::new(server, socket));
                });
            }
        });
        port
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Answers each query over TLS with 192.0.2.2 until the client leaves.
fn answer_queries(stream: &mut dyn ReadWrite) {
    let mut length = [0; 2];
    while stream.read_exact(&mut length).is_ok() {
        let mut request = vec![0; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut request).unwrap();
        let query = Query::parse(&request).unwrap();
        let mut reply = Vec::new();
        let address = [IpAddr::from([192, 0, 2, 2])];
        write_local(&mut reply, &request, &query, 0, LocalData::Addresses(&address), 300, 1232);
        stream.write_all(&(reply.len() as u16).to_be_bytes()).unwrap();
        stream.write_all(&reply).unwrap();
        stream.flush().unwrap();
    }
}

/// Answers a request with a list that blocks `home-ads.example`.
fn send_list(stream: &mut dyn ReadWrite) {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read_exact(&mut byte).is_err() {
            return;
        }
        head.push(byte[0]);
    }
    let list = "||home-ads.example^\n";
    let reply =
        format!("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{list}", list.len());
    let _ = stream.write_all(reply.as_bytes()).and_then(|()| stream.flush());
}

#[test]
fn own_authorities_are_trusted_without_a_restart() {
    let plain = FakeUpstream::start();
    let mut daemon = Daemon::start(&plain, "");
    let home = HomeAuthority::new();
    let (dns_port, list_port) =
        (home.serve("dns.home.example", answer_queries), home.serve("lists.home.example", send_list));
    let reply = save(&daemon, daemon.panel, |c| {
        c["dns"]["pool"][0]["upstreams"] =
            json!([{ "url": format!("tls://dns.home.example:{dns_port}"), "addresses": ["127.0.0.1"] }]);
        c["dns"]["record"] = json!([{ "name": "lists.home.example", "value": "127.0.0.1" }]);
        let list = json!({ "id": "home", "url": format!("https://lists.home.example:{list_port}/ads") });
        c["filter"]["list"].as_array_mut().unwrap().push(list);
    });
    assert_eq!(reply.status, 200, "{}", reply.body);
    let list_error = |d: &Daemon| d.api("GET", "/lists", None).json()[1]["error"].to_string();
    daemon.wait("the first download to fail", |d| list_error(d).contains("UnknownIssuer"));
    assert_eq!(daemon.resolve("example.com"), "code 2", "an upstream of an unknown authority");

    let file = daemon.directory.join("home-ca.pem");
    let trust = |daemon: &Daemon| {
        save(daemon, daemon.panel, |c| c["server"]["extra_authorities"] = json!([file.display().to_string()]))
    };
    let refused = trust(&daemon);
    let path = &refused.json()["issues"][0]["path"];
    assert_eq!((refused.status, path), (422, &json!("server.extra_authorities.0")), "a missing file");
    fs::write(&file, &home.pem).unwrap();
    let reply = trust(&daemon);
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(daemon.resolve("example.com"), "192.0.2.2");
    daemon.wait("the list from home", |d| d.resolve("home-ads.example") == "0.0.0.0");

    // The name still has to fit.
    let other = json!({ "url": format!("tls://other.example:{dns_port}"), "addresses": ["127.0.0.1"] });
    let test = daemon.api("POST", "/upstreams/test", Some(&other));
    assert!(test.body.contains("not valid for name"), "{} | expected: an error about the name", test.body);

    // The file is gone: what is in use stays, until a start cannot read it.
    fs::remove_file(&file).unwrap();
    let warnings = |reply: &Reply| reply.json()["warnings"].to_string();
    let reply = save(&daemon, daemon.panel, |c| c["dns"]["block_ipv6"] = json!(true));
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(warnings(&reply).contains("home-ca.pem"), "{}", reply.body);
    assert_eq!(daemon.resolve("two.example.com"), "192.0.2.2");
    daemon.kill();
    daemon.start_again();
    assert_eq!(daemon.resolve("three.example.com"), "code 2");
    assert_eq!(daemon.resolve("lists.home.example"), "127.0.0.1", "what needs no upstream");
    let status = daemon.api("GET", "/status", None);
    assert!(warnings(&status).contains("home-ca.pem"), "{}", status.body);

    // A reload takes the file once it is back.
    fs::write(&file, &home.pem).unwrap();
    assert_eq!(daemon.api("POST", "/config/reload", None).status, 200);
    assert_eq!(daemon.resolve("four.example.com"), "192.0.2.2");
    let status = daemon.api("GET", "/status", None);
    assert!(!warnings(&status).contains("home-ca.pem"), "{}", status.body);
}

/// Runs the command on the files of a daemon.
fn command(directory: &Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ampulexd"))
        .args(arguments)
        .arg("--config")
        .arg(directory.join("ampulex.toml"))
        .arg("--data")
        .arg(directory.join("data"))
        .output()
        .unwrap()
}

#[cfg(not(feature = "backup"))]
#[test]
fn a_build_without_backups_says_so() {
    let directory = std::env::temp_dir().join("ampulexd-no-backup");
    for name in ["backup", "restore"] {
        let output = command(&directory, &[name, "ampulex.backup"]);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && error.contains("this build has no command"), "{output:?}");
    }
}

#[cfg(feature = "backup")]
#[test]
fn a_backup_of_a_running_daemon_brings_everything_back() {
    let upstream = FakeUpstream::start();
    let mut daemon = Daemon::start(&upstream, "");
    let printed = fs::read_to_string(daemon.directory.join("output.txt")).unwrap();
    let token = printed.lines().find_map(|line| line.split_once("setup token: ")).unwrap().1;
    let password = json!({ "token": token, "password": "a long password" });
    assert_eq!(daemon.api("POST", "/setup", Some(&password)).status, 200);
    let created = daemon.api("POST", "/tokens", Some(&json!({ "name": "script", "scope": "full" }))).json();
    let config = fs::read(daemon.directory.join("ampulex.toml")).unwrap();
    let backup = daemon.directory.join("ampulex.backup");
    let backup = backup.to_str().unwrap();

    let output = command(&daemon.directory, &["backup", backup]);
    assert!(output.status.success(), "backup: {output:?}");
    assert_eq!(daemon.resolve("free.example"), "192.0.2.1", "DNS goes on");
    let output = command(&daemon.directory, &["restore", backup]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && error.contains("ampulexd is running"), "restore: {output:?}");

    let changed = change_config(&daemon, |config| config["server"]["name"] = "changed".into());
    assert_eq!(changed.status, 200, "{}", changed.body);
    let id = daemon.api("GET", "/tokens", None).json()[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(daemon.api("DELETE", &format!("/tokens/{id}"), None).status, 200);
    daemon.kill();
    let output = command(&daemon.directory, &["restore", backup]);
    assert!(output.status.success(), "restore: {output:?}");
    assert_eq!(fs::read(daemon.directory.join("ampulex.toml")).unwrap(), config);

    daemon.start_again();
    daemon.token = created["token"].as_str().unwrap().into();
    assert_eq!(daemon.api("GET", "/status", None).status, 200, "with the token that was deleted");
    let login =
        http(daemon.panel, "POST", "/api/v1/login", &[], Some(&json!({ "password": "a long password" })));
    assert_eq!(login.status, 200, "{}", login.body);
    assert_eq!(daemon.resolve("ads.example"), "0.0.0.0", "the lists are still there");
}

#[test]
fn a_file_of_settings_is_checked_before_it_is_used() {
    let upstream = FakeUpstream::start();
    let daemon = Daemon::start(&upstream, "");
    let before = daemon.api("GET", "/config", None).json();
    let missing = daemon.directory.join("gone.pem").display().to_string();
    let toml = format!("[server]\nname = \"new\"\nextra_authorities = ['{missing}']\n");
    let checked = daemon.api("POST", "/config/check", Some(&json!({ "toml": toml })));
    assert_eq!(checked.status, 200, "{}", checked.body);
    assert_eq!(checked.json()["config"]["server"]["name"], "new");
    let expected = json!([{ "path": "server.extra_authorities.0", "file": missing }]);
    assert_eq!(checked.json()["missing"], expected);

    let refused = daemon.api("POST", "/config/check", Some(&json!({ "toml": "[dns]\nport = 0\n" })));
    assert_eq!((refused.status, &refused.json()["issues"][0]["path"]), (422, &json!("dns.port")));
    assert_eq!(daemon.api("GET", "/config", None).json(), before, "nothing was changed");
}
