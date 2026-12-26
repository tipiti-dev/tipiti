//! Client connections: explicit proxy requests, tunnels and redirected traffic.

use crate::{
    exchange::{self, Route, empty, message},
    hello::{self, ClientHello, Rewind},
    ipc::{Action, Decision, Selection, ToCore},
    origin::{self, Body, Origin, Target},
    relay::{Direct, relay},
    state::{Held, Shared, Slot},
};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::Incoming,
    header::{self, HeaderValue},
    server::conn,
    service::service_fn,
    upgrade::OnUpgrade,
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::{ServerConfig, server::ResolvesServerCert, sign::CertifiedKey};
use std::{
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    pin::pin,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tipiti_platform::activity::Watched;
use tipiti_protocol::net::{canonical, is_private};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Mutex,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long an idle keep-alive connection may stay open.
const IDLE: Duration = Duration::from_secs(120);

/// A fatal TLS alert, `access_denied`, so that a blocked client fails at once.
const ACCESS_DENIED: [u8; 7] = [21, 3, 3, 0, 2, 2, 49];

/// The client and what applies to its whole connection.
#[derive(Clone)]
struct Context {
    shared: Arc<Shared>,
    client: IpAddr,
    held: Held,
}

impl Context {
    /// Prepares a new connection. The stream has to be used instead of the
    /// original one, because it records activity.
    fn new(
        shared: Arc<Shared>,
        stream: TcpStream,
        peer: SocketAddr,
        slot: Slot,
    ) -> (Self, Watched<TcpStream>) {
        let (stream, activity) = Watched::new(stream);
        let held = Held { slot: Arc::new(slot), activity };
        (Self { shared, client: canonical(peer.ip()), held }, stream)
    }

    fn unfiltered(&self) -> bool {
        self.held.slot.unfiltered
    }

    async fn ask(&self, host: &str, resolve: bool, secure: bool) -> Decision {
        self.shared.link.ask(self.client, host, resolve, !self.unfiltered(), secure).await
    }

    fn count(&self, action: Action) {
        let totals = &self.shared.totals;
        let counter = match action {
            Action::Block => &totals.blocked,
            Action::Pass => &totals.passed,
            Action::Inspect => &totals.inspected,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

fn split_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let uri: Uri = format!("http://{authority}/").parse().ok()?;
    let host = uri.host()?.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then(|| (host, uri.port_u16().unwrap_or(default_port)))
}

/// Serves a client that knows about the proxy.
pub async fn explicit(shared: Arc<Shared>, stream: TcpStream, peer: SocketAddr, slot: Slot) {
    let (context, stream) = Context::new(shared, stream, peer, slot);
    let held = context.held.clone();
    // Consecutive plain requests to one host share a connection.
    let plain: Arc<Mutex<Option<PlainHost>>> = Arc::default();
    let service = service_fn(move |request: Request<Incoming>| {
        let (context, plain) = (context.clone(), plain.clone());
        async move {
            let response = if request.method() == Method::CONNECT {
                connect(context, request).await
            } else if request.uri().authority().is_some() {
                let authority = request.uri().authority().map(ToString::to_string).unwrap_or_default();
                plain_request(&context, &plain, request, &authority, None).await
            } else {
                direct_visit(&context.shared, &request)
            };
            Ok::<_, Infallible>(response)
        }
    });
    let serve = conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(IDLE)
        .preserve_header_case(true)
        .max_buf_size(128 << 10)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    held.run(pin!(async { drop(serve.await) })).await;
}

/// Someone opened the proxy's address in a browser.
fn direct_visit(shared: &Shared, request: &Request<Incoming>) -> Response<Body> {
    let host = request.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    if request.uri().path().ends_with(".pac") {
        return crate::enroll::pac(shared, host);
    }
    message(
        StatusCode::NOT_FOUND,
        "This is a proxy. Enter its address in the network settings of your device.",
    )
}

async fn connect(context: Context, request: Request<Incoming>) -> Response<Body> {
    let Some((host, port)) = request.uri().authority().and_then(|a| split_authority(a.as_str(), 443)) else {
        return message(StatusCode::BAD_REQUEST, "The address of the tunnel is not valid");
    };
    let decision = context.ask(&host, true, true).await;
    if decision.action == Action::Block {
        context.count(Action::Block);
        return message(StatusCode::FORBIDDEN, &format!("{host} is blocked"));
    }
    if decision.addresses.is_empty() {
        return message(StatusCode::BAD_GATEWAY, &format!("{host} has no address that this proxy may use"));
    }
    // Only the request's promise of a connection moves along.
    tokio::spawn(upgrade(context, hyper::upgrade::on(request), host, port, decision));
    Response::new(empty())
}

/// Serves a tunnel to `host` as soon as the client was told that it exists.
async fn upgrade(context: Context, client: OnUpgrade, host: String, port: u16, decision: Decision) {
    let work = pin!(async {
        let Ok(upgraded) = client.await else { return };
        // Without `hyper` in between, the relay can use the connection itself.
        // This is the type that `explicit` serves.
        let Ok(parts) = upgraded.downcast::<TokioIo<Watched<TcpStream>>>() else { return };
        let stream = Rewind::with_head(parts.read_buf, parts.io.into_inner());
        let _ = tunnel(&context, stream, &host, port, Some(decision), Vec::new()).await;
    });
    context.held.clone().run(work).await;
}

/// Serves a connection that the firewall redirected here.
pub async fn transparent(shared: Arc<Shared>, stream: TcpStream, peer: SocketAddr, slot: Slot) {
    let Some(target) = tipiti_platform::redirect::original_destination(&stream) else { return };
    // The firewall rules leave local networks alone. Connecting to them from
    // here would bypass what the router forbids between its networks.
    if is_private(target.ip()) {
        return;
    }
    let (context, stream) = Context::new(shared, stream, peer, slot);
    let held = context.held.clone();
    let work = pin!(async {
        let addresses = vec![target.ip()];
        if target.port() != 80 {
            let _ = tunnel(&context, stream, &target.ip().to_string(), target.port(), None, addresses).await;
            return;
        }
        let Ok((stream, hello)) = hello::peek(stream).await else { return };
        if hello.is_none() && !context.unfiltered() {
            // Boxed for the same reason as `inspect`.
            return Box::pin(serve_plain(context, stream, target.ip())).await;
        }
        let _ = pass(&context, stream, &addresses, target.port()).await;
    });
    held.run(work).await;
}

/// Handles a tunnel to `host`. `decided` is the decision for that host, when
/// it was already made. `fixed` are addresses that override name resolution.
async fn tunnel(
    context: &Context,
    stream: impl AsyncRead + AsyncWrite + Direct + Send + Unpin + 'static,
    host: &str,
    port: u16,
    decided: Option<Decision>,
    fixed: Vec<IpAddr>,
) -> io::Result<()> {
    let (mut stream, hello) = hello::peek(stream).await?;
    let addresses = match &decided {
        Some(decision) if fixed.is_empty() => decision.addresses.clone(),
        _ => fixed,
    };
    let Some(hello) = hello else {
        return pass(context, stream, &addresses, port).await;
    };
    // The name inside TLS is what the client really wants. It may differ from
    // the tunnel's host, so it is checked as well.
    let name = hello.server_name.clone().unwrap_or_else(|| host.to_owned());
    let (action, lists) = match decided {
        Some(decision) if name == host => (decision.action, decision.lists),
        _ => {
            let decision = context.ask(&name, false, true).await;
            (decision.action, decision.lists)
        }
    };
    match action {
        Action::Block => {
            context.count(Action::Block);
            stream.write_all(&ACCESS_DENIED).await?;
            stream.shutdown().await
        }
        Action::Pass => pass(context, stream, &addresses, port).await,
        // Boxed, because every tunnel would have room for its state otherwise,
        // which is many times what the others need.
        Action::Inspect => Box::pin(inspect(context, stream, &hello, name, (addresses, port), lists)).await,
    }
}

/// Copies bytes without looking at them.
async fn pass(
    context: &Context,
    mut stream: Rewind<impl AsyncRead + AsyncWrite + Direct + Unpin>,
    addresses: &[IpAddr],
    port: u16,
) -> io::Result<()> {
    context.count(Action::Pass);
    let mut origin = origin::connect(addresses, port).await?;
    relay(&mut stream, &mut origin).await
}

/// Presents one fixed certificate, whatever name the client sends.
#[derive(Debug)]
struct OneCertificate(Arc<CertifiedKey>);

impl ResolvesServerCert for OneCertificate {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

pub fn server_config(
    certificate: Arc<CertifiedKey>,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(OneCertificate(certificate)));
    config.alpn_protocols = alpn;
    // The configuration serves a single connection, so nothing could resume.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// How an inspected connection goes on after both handshakes.
#[allow(clippy::large_enum_variant, reason = "it exists once, only between two calls")]
enum Prepared<S> {
    Requests {
        client: TlsStream<Rewind<S>>,
        http2: bool,
        route: Arc<Route>,
        origin: Arc<Origin>,
    },
    /// It cannot be inspected.
    Pass(Rewind<S>, Vec<IpAddr>),
    /// The client did not accept the certificate.
    Refused,
}

async fn prepare<S: AsyncRead + AsyncWrite + Direct + Send + Unpin + 'static>(
    context: &Context,
    stream: Rewind<S>,
    hello: &ClientHello,
    name: String,
    (addresses, port): (Vec<IpAddr>, u16),
    lists: Selection,
) -> io::Result<Prepared<S>> {
    let shared = &context.shared;
    // Offer the origin only what both the client and this proxy understand.
    let mut alpn: Vec<Vec<u8>> =
        hello.alpn.iter().filter(|p| matches!(p.as_slice(), b"h2" | b"http/1.1")).cloned().collect();
    if alpn.is_empty() {
        if !hello.alpn.is_empty() {
            // Something other than HTTP, such as a mail or push protocol.
            return Ok(Prepared::Pass(stream, addresses));
        }
        alpn.push(b"http/1.1".to_vec());
    }
    // The origin comes first. If its certificate is not valid, the client
    // connects to it directly and sees the problem with its own eyes.
    let origin = match origin::connect_tls(shared, &addresses, port, &name, &alpn).await {
        Ok(origin) => origin,
        Err(error) if error.kind() == io::ErrorKind::TimedOut => return Err(error),
        Err(_) => return Ok(Prepared::Pass(stream, addresses)),
    };
    let negotiated = origin.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let http2 = negotiated.as_deref() == Some(b"h2");
    let certificate = shared.authority.load().leaf(&name).map_err(io::Error::other)?;
    let config =
        server_config(certificate, negotiated.iter().cloned().collect()).map_err(io::Error::other)?;
    let accepted = timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(config).accept(stream)).await;
    let Ok(Ok(client)) = accepted else {
        shared.link.tell(ToCore::HandshakeFailed { client: context.client, host: name });
        return Ok(Prepared::Refused);
    };
    context.count(Action::Inspect);

    let authority = authority(&name, port, 443);
    let route = Arc::new(Route {
        client: context.client,
        scheme: "https",
        authority,
        page_path: shared.page_path(context.client, &name),
        host: name.clone(),
        inspect: true,
        lists,
        held: context.held.clone(),
    });
    // A later connection must speak the protocol that the client already uses.
    let target = Target { addresses, port, name, alpn: Some(negotiated.into_iter().collect()) };
    let origin = Arc::new(Origin::with_stream(target, origin).await.map_err(io::Error::other)?);
    Ok(Prepared::Requests { client, http2, route, origin })
}

async fn inspect(
    context: &Context,
    stream: Rewind<impl AsyncRead + AsyncWrite + Direct + Send + Unpin + 'static>,
    hello: &ClientHello,
    name: String,
    (addresses, port): (Vec<IpAddr>, u16),
    lists: Selection,
) -> io::Result<()> {
    // Boxed on its own, because handshakes need most of the room, and the
    // connection may stay idle for long after them.
    let prepared = Box::pin(prepare(context, stream, hello, name, (addresses, port), lists)).await?;
    let (client, http2, route, origin) = match prepared {
        Prepared::Requests { client, http2, route, origin } => (client, http2, route, origin),
        Prepared::Pass(stream, addresses) => return pass(context, stream, &addresses, port).await,
        Prepared::Refused => return Ok(()),
    };
    let shared = context.shared.clone();
    let service = service_fn(move |request| {
        let (shared, route, origin) = (shared.clone(), route.clone(), origin.clone());
        async move { Ok::<_, Infallible>(exchange::handle(&shared, &route, &origin, request).await) }
    });
    if http2 {
        conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .initial_stream_window_size(256 << 10)
            .initial_connection_window_size(1 << 20)
            .max_concurrent_streams(128)
            .max_header_list_size(origin::MAX_HEADERS)
            .keep_alive_interval(IDLE)
            .serve_connection(TokioIo::new(client), service)
            .await
    } else {
        conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(IDLE)
            .preserve_header_case(true)
            .max_buf_size(128 << 10)
            .serve_connection(TokioIo::new(client), service)
            .with_upgrades()
            .await
    }
    .map_err(io::Error::other)
}

fn authority(host: &str, port: u16, default_port: u16) -> String {
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_owned() };
    if port == default_port { host } else { format!("{host}:{port}") }
}

/// The host of the latest plain HTTP request on a connection.
struct PlainHost {
    authority: String,
    route: Route,
    origin: Origin,
}

async fn serve_plain(context: Context, stream: Rewind<Watched<TcpStream>>, destination: IpAddr) {
    let plain: Arc<Mutex<Option<PlainHost>>> = Arc::default();
    let service = service_fn(move |request: Request<Incoming>| {
        let (context, plain) = (context.clone(), plain.clone());
        async move {
            let host = request.headers().get(header::HOST).and_then(|h| h.to_str().ok());
            let host = host.map_or_else(|| authority(&destination.to_string(), 80, 80), str::to_owned);
            Ok::<_, Infallible>(plain_request(&context, &plain, request, &host, Some(destination)).await)
        }
    });
    let _ = conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(IDLE)
        .preserve_header_case(true)
        .max_buf_size(128 << 10)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

/// Forwards one unencrypted request. `destination` is where a redirected
/// connection was going; the Host header cannot send it elsewhere.
async fn plain_request(
    context: &Context,
    plain: &Mutex<Option<PlainHost>>,
    mut request: Request<Incoming>,
    requested: &str,
    destination: Option<IpAddr>,
) -> Response<Body> {
    if request.uri().scheme_str().is_some_and(|s| s != "http") {
        return message(StatusCode::BAD_REQUEST, "Only http:// addresses work without a tunnel");
    }
    let mut current = plain.lock().await;
    if current.as_ref().is_none_or(|c| c.authority != requested) {
        let Some((host, port)) = split_authority(requested, 80) else {
            return message(StatusCode::BAD_REQUEST, "The host of the request is not valid");
        };
        let decision = context.ask(&host, destination.is_none(), false).await;
        context.count(decision.action);
        if decision.action == Action::Block {
            return message(StatusCode::FORBIDDEN, &format!("{host} is blocked"));
        }
        let addresses = destination.map_or(decision.addresses, |ip| vec![ip]);
        if addresses.is_empty() {
            return message(
                StatusCode::BAD_GATEWAY,
                &format!("{host} has no address that this proxy may use"),
            );
        }
        *current = Some(PlainHost {
            authority: requested.to_owned(),
            route: Route {
                client: context.client,
                scheme: "http",
                authority: authority(&host, port, 80),
                page_path: context.shared.page_path(context.client, &host),
                held: context.held.clone(),
                host: host.clone(),
                inspect: decision.action == Action::Inspect,
                lists: decision.lists,
            },
            origin: Origin::new(Target { addresses, port, name: host, alpn: None }),
        });
    }
    // Origins expect a path, not the absolute URL that proxies get.
    let path = request.uri().path_and_query().map_or("/", |p| p.as_str()).to_owned();
    if let Ok(uri) = path.parse() {
        *request.uri_mut() = uri;
    }
    let Some(host) = current.as_ref() else {
        return message(StatusCode::BAD_GATEWAY, "The connection is gone");
    };
    let mut response = exchange::handle(&context.shared, &host.route, &host.origin, request).await;
    if response.status() == StatusCode::FORBIDDEN {
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The size of the future that `start` returns, without calling it.
    fn future_size<A, F>(_: impl FnOnce(A) -> F) -> usize {
        size_of::<F>()
    }

    /// Inspection alone needs 14 KB, and a tunnel that is stored in every
    /// function on the way to it 5 KB.
    #[test]
    fn connections_hold_the_state_of_their_work_once() {
        let tunnel =
            future_size(|(context, client, host, decision)| upgrade(context, client, host, 443, decision));
        let redirected = future_size(|(shared, stream, peer, slot)| transparent(shared, stream, peer, slot));
        let requests = future_size(|(shared, stream, peer, slot)| explicit(shared, stream, peer, slot));
        for (kind, size) in [
            ("a tunnel", tunnel),
            ("a redirected connection", redirected),
            ("a connection with requests", requests),
        ] {
            assert!(size < 2560, "the future of {kind} has {size} bytes | expected: less than 2560");
        }
    }

    #[test]
    fn idle_connections_keep_no_room_for_handshakes() {
        type Arguments = (&'static Context, Rewind<Watched<TcpStream>>, &'static ClientHello);
        let connection = future_size(|(context, stream, hello): Arguments| {
            inspect(context, stream, hello, String::new(), (vec![], 0), None)
        });
        let request = future_size(|(origin, shared, request): (&'static Origin, &'static Shared, _)| {
            origin.send(shared, request)
        });
        for (what, size, limit) in [("connection", connection, 6144), ("request", request, 1024)] {
            assert!(size < limit, "the future of a {what} has {size} bytes | expected: less than {limit}");
        }
    }

    #[test]
    fn authorities() {
        assert_eq!(split_authority("Example.com.:8443", 443), Some(("example.com".into(), 8443)));
        assert_eq!(split_authority("example.com", 443), Some(("example.com".into(), 443)));
        assert_eq!(split_authority("[::1]:80", 443), Some(("::1".into(), 80)));
        assert_eq!(split_authority("", 443), None);
        assert_eq!(split_authority("a b", 443), None);
        assert_eq!(authority("::1", 443, 443), "[::1]");
        assert_eq!(authority("a.com", 8443, 443), "a.com:8443");
    }
}
