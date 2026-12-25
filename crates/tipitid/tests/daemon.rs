//! The real binary, driven over its real sockets.

use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tipiti_dns::wire::{Answer, LocalData, Query, TtlLimits, qtype, rcode, write_local};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A port below the range that systems hand out for port 0, so that no
/// parallel test can get it between this check and its use.
fn free_port() -> u16 {
    static NEXT_PORT: AtomicU32 = AtomicU32::new(0);
    loop {
        let offset = std::process::id() * 64 + NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        let port = 12_000 + (offset % 18_000) as u16;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() && UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// A DNS server that answers every A query with 192.0.2.1.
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
                write_local(
                    &mut out,
                    &buffer[..length],
                    &query,
                    0,
                    LocalData::Addresses(&address),
                    300,
                    1232,
                );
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
        let directory = std::env::temp_dir().join(format!("tipitid-e2e-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let list = directory.join("list.txt");
        fs::write(&list, "||ads.example^\n||tracker.example^$third-party\n").unwrap();
        let (dns, panel) = (free_port(), free_port());
        fs::write(
            directory.join("tipiti.toml"),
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
        // A file cannot fill up and block the daemon as an unread pipe would.
        let output = fs::File::create(directory.join("output.txt")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_tipitid"))
            .args(["--config".into(), directory.join("tipiti.toml"), "--data".into(), directory.join("data")])
            .stderr(output)
            .spawn()
            .unwrap();
        let mut daemon = Self { child, directory, dns, panel, token: String::new() };
        daemon.wait("the local access file", |d| d.directory.join("data/local.json").is_file());
        let access: Value =
            serde_json::from_slice(&fs::read(daemon.directory.join("data/local.json")).unwrap()).unwrap();
        daemon.token = access["token"].as_str().unwrap().into();
        daemon.wait("the list to compile", |d| d.api("GET", "/status", None).json()["blocked_domains"] == 1);
        daemon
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
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            // Only the daemon may answer. The port may have been its own a moment
            // ago, and a late reply of an upstream would arrive here.
            socket.connect(("127.0.0.1", port)).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            // Windows loses some local datagrams, even without Tipiti. There,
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
        fs::read_to_string(self.directory.join("tipiti.toml")).unwrap()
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
        // Longer than the interval of the status.
        while started.elapsed() < Duration::from_millis(2500) {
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
    assert_eq!(kinds(""), [true, true]);
    assert_eq!(kinds("?only=query"), [true, false]);
    assert_eq!(kinds("?only=status"), [false, true]);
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
    let _ = daemon.child.kill();
    let _ = daemon.child.wait();
    let data = daemon.directory.join("data");
    let _ = fs::remove_file(data.join("local.json"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_tipitid"))
        .args(["--data".into(), data.clone(), "set-password".into()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    command.stdin.take().unwrap().write_all(b"correct horse\n").unwrap();
    assert!(command.wait().unwrap().success());
    daemon.child = Command::new(env!("CARGO_BIN_EXE_tipitid"))
        .args(["--config".into(), daemon.directory.join("tipiti.toml"), "--data".into(), data])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    daemon.wait("the restart", |d| d.directory.join("data/local.json").is_file());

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
    assert_eq!(change(&[("cookie", cookie), ("x-tipiti-csrf", "0")]), 403);
    assert_eq!(change(&[("cookie", cookie), ("x-tipiti-csrf", &csrf)]), 200);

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

    // The raw editor follows the same rules.
    let mut raw = daemon.api("GET", "/config/raw", None).json();
    raw["toml"] = json!("[dns]\nbogus = 1");
    let error = daemon.api("PUT", "/config/raw", Some(&raw));
    assert_eq!(error.status, 422);
    assert!(error.body.contains("bogus"), "{}", error.body);
    assert_eq!(daemon.config_text().lines().next(), Some("# keep this comment"));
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
    let _ = daemon.child.kill();
    let _ = daemon.child.wait();
    let data = daemon.directory.join("data");
    let _ = fs::remove_file(data.join("local.json"));
    let config = daemon.config_text().replace("[panel]\n", "[panel]\ncert = 'gone.pem'\nkey = 'gone.key'\n");
    fs::write(daemon.directory.join("tipiti.toml"), config).unwrap();
    daemon.child = Command::new(env!("CARGO_BIN_EXE_tipitid"))
        .args(["--config".into(), daemon.directory.join("tipiti.toml"), "--data".into(), data])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    daemon.wait("the restart", |d| d.directory.join("data/local.json").is_file());
    let access = fs::read(daemon.directory.join("data/local.json")).unwrap();
    daemon.token = serde_json::from_slice::<Value>(&access).unwrap()["token"].as_str().unwrap().into();
    assert_eq!(daemon.resolve("example.com"), "192.0.2.1");
    let warnings = daemon.api("GET", "/status", None).json()["warnings"].to_string();
    assert!(warnings.contains("gone.pem"), "{warnings}");
}

#[test]
fn starting_without_a_usable_dns_address_fails() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let address: SocketAddr = taken.local_addr().unwrap();
    let directory = std::env::temp_dir().join(format!("tipitid-e2e-taken-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let config = directory.join("tipiti.toml");
    fs::write(
        &config,
        format!("[dns]\nbind = [\"127.0.0.1\"]\nport = {}\n[panel]\nenabled = false\n", address.port()),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tipitid"))
        .args(["--config".into(), config, "--data".into(), directory.join("data")])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&directory);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && error.contains(&address.to_string()), "{error}");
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
            Command::new(env!("CARGO_BIN_EXE_tipitid")).arg(name).arg("--data").arg(data).output().unwrap()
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
