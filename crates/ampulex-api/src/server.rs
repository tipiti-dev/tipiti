//! Connections, security checks and dispatch of API routes.

use crate::{
    assets::Assets,
    auth::{Auth, AuthError, NewSession},
    backend::{ApiFailure, ApiResult, Backend, QueryFilter},
    pace,
};
use ampulex_platform::{listen::ReadyListener, shares::Shares};
use ampulex_protocol::{
    API_PREFIX,
    api::*,
    config::TlsMode,
    net::{Cidr, Network, canonical},
    routes::{self, Match, RouteId},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, StreamBody, combinators::BoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::{Body as _, Frame, Incoming},
    header::{self, HeaderValue},
};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{Semaphore, broadcast, mpsc},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const MAX_CONNECTIONS: usize = 64;
/// One client must not keep the others out. This machine may, because a
/// reverse proxy brings everyone from there.
const MAX_PER_CLIENT: u32 = 32;
const MAX_BODY: usize = 1 << 20;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const STATUS_INTERVAL: Duration = Duration::from_secs(2);
/// A stream without events sends a comment after this many status intervals, so
/// that the connection does not look idle.
const QUIET_INTERVALS: u32 = 10;
const COOKIE: &str = "ampulex_session";
/// The session cookie over TLS. A browser does not let a plain page replace a
/// `Secure` cookie, so a login over HTTP needs a name of its own.
const SECURE_COOKIE: &str = "__Host-ampulex_session";
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
connect-src 'self'; manifest-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";

type Body = BoxBody<Bytes, Infallible>;

/// Who may open the panel, and how. Replaced when the configuration changes.
pub struct Access {
    pub allow: Vec<Network>,
    pub on_link: Vec<Cidr>,
    pub tls: TlsMode,
    pub acceptor: Option<TlsAcceptor>,
    /// Lowercase host names accepted besides IP addresses and `localhost`.
    pub hosts: Vec<String>,
    pub session: Duration,
}

pub struct Panel<B> {
    pub backend: Arc<B>,
    pub auth: Arc<Auth>,
    pub assets: Assets,
    access: RwLock<Arc<Access>>,
    connections: Arc<Semaphore>,
    /// Password checks are expensive on purpose, so only one runs at a time.
    hashing: Arc<Semaphore>,
    per_client: Arc<Shares<IpAddr>>,
}

/// What the rules say about a request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Verdict {
    Serve,
    /// Plain HTTP where TLS is needed.
    Redirect,
    /// The client may not open the panel.
    Refuse,
}

/// Facts about the connection a request arrived on.
#[derive(Clone, Copy)]
struct Connection {
    client: IpAddr,
    secure: bool,
    /// The client is on this machine.
    here: bool,
}

impl<B: Backend> Panel<B> {
    pub fn new(backend: Arc<B>, auth: Arc<Auth>, assets: Assets, access: Access) -> Arc<Self> {
        Arc::new(Self {
            backend,
            auth,
            assets,
            access: RwLock::new(Arc::new(access)),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            hashing: Arc::new(Semaphore::new(1)),
            per_client: Arc::default(),
        })
    }

    pub fn set_access(&self, access: Access) {
        *self.access.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(access);
    }

    fn access(&self) -> Arc<Access> {
        self.access.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

impl Access {
    /// Whether `client` may connect to the panel on `local`, and if so whether
    /// it is this machine, which connects from a loopback address or from the
    /// very address that it connects to.
    fn admits(&self, client: IpAddr, local: Option<IpAddr>) -> Option<bool> {
        let here = client.is_loopback() || local.is_some_and(|local| canonical(local) == client);
        (here || self.allows(client)).then_some(here)
    }

    /// What the rules say now about a request on an admitted connection. Asked
    /// again for every request and while events flow, because the rules change
    /// while connections stay open. `command` marks a request of the local
    /// `ampulex` command.
    fn judge(&self, connection: Connection, command: bool) -> Verdict {
        if !connection.here && !self.allows(connection.client) {
            return Verdict::Refuse;
        }
        let plain_will_do = match self.tls {
            TlsMode::Off => true,
            TlsMode::Auto => connection.here,
            TlsMode::Required => false,
        };
        if connection.secure || plain_will_do || command { Verdict::Serve } else { Verdict::Redirect }
    }

    fn allows(&self, ip: IpAddr) -> bool {
        // This machine can always reach its own panel.
        ip.is_loopback()
            || self.allow.iter().any(|network| network.contains(ip, self.on_link.iter().copied()))
    }

    /// Rejects names an attacker controls. DNS rebinding needs such a name,
    /// so plain IP addresses are safe.
    fn accepts_host(&self, host: &str) -> bool {
        let name = host_without_port(host).to_ascii_lowercase();
        let name = name.strip_suffix('.').unwrap_or(&name);
        name.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
            || name == "localhost"
            || self.hosts.iter().any(|h| h == name)
    }
}

fn host_without_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        // An IPv6 address without a port ends in `]`.
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

/// The address in a `Host` header, if it has one and not a name.
fn socket_address(host: &str, secure: bool) -> Option<SocketAddr> {
    let usual_port = if secure { 443 } else { 80 };
    let only_ip = || host.trim_matches(['[', ']']).parse().ok().map(|ip| SocketAddr::new(ip, usual_port));
    host.parse().ok().or_else(only_ip)
}

/// Serves the panel on one address until the task is aborted.
pub fn serve<B: Backend>(panel: Arc<Panel<B>>, address: SocketAddr) -> io::Result<JoinHandle<()>> {
    let listener = ReadyListener::open(address)?;
    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let client = canonical(peer.ip());
            let access = panel.access();
            let local = stream.local_addr().ok().map(|local| local.ip());
            let Some(here) = access.admits(client, local) else { continue };
            let Ok(slot) = panel.connections.clone().try_acquire_owned() else { continue };
            let share = panel.per_client.take(client);
            if share.count > MAX_PER_CLIENT && !client.is_loopback() {
                continue;
            }
            let panel = panel.clone();
            tokio::spawn(async move {
                let _ = serve_connection(panel, access, stream, client, here).await;
                drop((slot, share));
            });
        }
    }))
}

async fn serve_connection<B: Backend>(
    panel: Arc<Panel<B>>,
    access: Arc<Access>,
    stream: TcpStream,
    client: IpAddr,
    here: bool,
) -> io::Result<()> {
    // One port serves both: a TLS connection always starts with byte 0x16.
    let mut first = [0];
    timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first)).await??;
    if first[0] == 0x16 {
        let Some(acceptor) = access.acceptor.clone() else { return Ok(()) };
        let stream = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await??;
        return serve_http(panel, stream, Connection { client, secure: true, here }).await;
    }
    serve_http(panel, stream, Connection { client, secure: false, here }).await
}

async fn serve_http<B: Backend>(
    panel: Arc<Panel<B>>,
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    connection: Connection,
) -> io::Result<()> {
    pace::serve(stream, move |request| {
        let panel = panel.clone();
        async move {
            let access = panel.access();
            let command = is_local_command(&panel.auth, connection, request.headers());
            match access.judge(connection, command) {
                Verdict::Serve => handle(&panel, &access, connection, request).await,
                Verdict::Redirect => redirect_to_https(&access, &request),
                Verdict::Refuse => refuse(),
            }
        }
    })
    .await
}

fn body(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).boxed()
}

fn plain(status: StatusCode, text: &'static str) -> Response<Body> {
    let mut response = Response::new(body(text));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    response
}

fn json<T: Serialize>(status: StatusCode, value: &T) -> Response<Body> {
    let Ok(bytes) = serde_json::to_vec(value) else {
        return plain(StatusCode::INTERNAL_SERVER_ERROR, "cannot encode the response");
    };
    let mut response = Response::new(body(bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

fn failure(error: &ApiFailure) -> Response<Body> {
    json(StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &error.body)
}

fn text_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    text_header(headers, "authorization")?.strip_prefix("Bearer ")
}

/// The `ampulex` command does not speak TLS. Its token never leaves this
/// machine, so it may use plain HTTP where browsers are redirected.
fn is_local_command(auth: &Auth, connection: Connection, headers: &HeaderMap) -> bool {
    connection.here && bearer_token(headers).is_some_and(|token| auth.is_local_token(token))
}

fn redirect_to_https(access: &Access, request: &Request<Incoming>) -> Response<Body> {
    let host = text_header(request.headers(), "host").unwrap_or_default();
    if !access.accepts_host(host) {
        return plain(StatusCode::MISDIRECTED_REQUEST, "unknown host name; add it to panel.hosts");
    }
    let path = request.uri().path_and_query().map_or("/", |p| p.as_str());
    let mut response = plain(StatusCode::PERMANENT_REDIRECT, "use https");
    if let Ok(location) = HeaderValue::from_str(&format!("https://{host}{path}")) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    // A cached redirect would outlive a change of the TLS mode.
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// For a connection that was admitted under rules that no longer hold. A new
/// one would not be answered at all.
fn refuse() -> Response<Body> {
    let mut response = failure(&ApiFailure::new(403, "this address may not open the panel; see panel.allow"));
    response.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
    response
}

async fn handle<B: Backend>(
    panel: &Arc<Panel<B>>,
    access: &Access,
    connection: Connection,
    request: Request<Incoming>,
) -> Response<Body> {
    let mut response = if !access.accepts_host(text_header(request.headers(), "host").unwrap_or_default()) {
        plain(StatusCode::MISDIRECTED_REQUEST, "unknown host name; add it to panel.hosts")
    } else if let Some(path) = request.uri().path().strip_prefix(API_PREFIX).map(str::to_owned) {
        let (parts, mut body) = request.into_parts();
        let request = Request::from_parts(parts, ());
        let mut response = match api(panel, access, connection, &path, &request, &mut body).await {
            Ok(response) => response,
            Err(error) => failure(&error),
        };
        drain(body).await;
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    } else {
        asset(&panel.assets, &request)
    };
    let headers = response.headers_mut();
    for (name, value) in [
        ("content-security-policy", CONTENT_SECURITY_POLICY),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn asset(assets: &Assets, request: &Request<Incoming>) -> Response<Body> {
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        return plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let gzip = text_header(request.headers(), "accept-encoding").is_some_and(|v| v.contains("gzip"));
    let Some(asset) = assets.get(request.uri().path(), gzip) else {
        return plain(StatusCode::NOT_FOUND, "not found");
    };
    let mut response =
        Response::new(body(if request.method() == Method::HEAD { Bytes::new() } else { asset.body }));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
    headers.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    if asset.gzip {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    let cache = if asset.immutable { "public, max-age=31536000, immutable" } else { "no-cache" };
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    response
}

/// How a request proved who it is.
enum Identity {
    Nobody,
    Cookie { value: String, csrf: String },
    Token { value: String, scope: TokenScope },
}

impl Identity {
    fn is_valid(&self, auth: &Auth) -> bool {
        match self {
            Self::Nobody => false,
            Self::Cookie { value, .. } => auth.session(value).is_some(),
            Self::Token { value, .. } => auth.token_scope(value).is_some(),
        }
    }
}

fn identify(auth: &Auth, headers: &HeaderMap) -> Identity {
    if let Some(token) = bearer_token(headers) {
        return match auth.token_scope(token) {
            Some(scope) => Identity::Token { value: token.into(), scope },
            None => Identity::Nobody,
        };
    }
    for value in session_cookies(headers) {
        if let Some(csrf) = auth.session(value) {
            return Identity::Cookie { value: value.into(), csrf };
        }
    }
    Identity::Nobody
}

/// The values of the session cookies, those set over TLS first.
fn session_cookies(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    [SECURE_COOKIE, COOKIE].into_iter().flat_map(move |wanted| {
        let headers = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok());
        let pairs = headers.flat_map(|v| v.split(';')).filter_map(|cookie| cookie.trim().split_once('='));
        pairs.filter_map(move |(name, value)| (name == wanted).then_some(value))
    })
}

/// Whether a browser says that the request comes from another site.
fn is_cross_site(headers: &HeaderMap) -> bool {
    if text_header(headers, "sec-fetch-site").is_some_and(|site| !matches!(site, "same-origin" | "none")) {
        return true;
    }
    match (text_header(headers, "origin"), text_header(headers, "host")) {
        (Some(origin), Some(host)) => {
            origin.split_once("://").is_none_or(|(_, origin)| !origin.eq_ignore_ascii_case(host))
        }
        (Some(_), None) => true,
        (None, _) => false,
    }
}

fn query_parameter(request: &Request<()>, name: &str) -> Option<String> {
    let query = request.uri().query()?;
    let value = query.split('&').filter_map(|pair| pair.split_once('=')).find(|(key, _)| *key == name)?.1;
    // Forms and `URLSearchParams` write a space as `+`.
    String::from_utf8(percent_decoded(&value.replace('+', " "))).ok()
}

/// `%40` and the like as the bytes that they stand for.
pub fn percent_decoded(text: &str) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        let digit = |at: usize| after.get(at).and_then(|d| char::from(*d).to_digit(16));
        match (byte, digit(0), digit(1)) {
            (b'%', Some(high), Some(low)) => {
                decoded.push((high * 16 + low) as u8);
                rest = &after[2..];
            }
            _ => {
                decoded.push(byte);
                rest = after;
            }
        }
    }
    decoded
}

/// Reads what is left of a refused request. Closing a connection with unread
/// data resets it, and the client might never see the answer.
async fn drain(body: Incoming) {
    if !body.is_end_stream() {
        let _ = timeout(DRAIN_TIMEOUT, Limited::new(body, MAX_BODY).collect()).await;
    }
}

async fn read<T: DeserializeOwned>(request: &Request<()>, body: &mut Incoming) -> ApiResult<T> {
    // Forms cannot send this type, so another site cannot post it unnoticed.
    if !text_header(request.headers(), "content-type").is_some_and(|t| t.starts_with("application/json")) {
        return Err(ApiFailure::new(415, "invalid content type | expected: application/json"));
    }
    let collected = timeout(HANDSHAKE_TIMEOUT, Limited::new(body, MAX_BODY).collect())
        .await
        .map_err(|_| ApiFailure::new(408, "request body arrived too slowly"))?
        .map_err(|_| ApiFailure::new(413, "invalid body | expected: at most 1 MiB"))?;
    serde_json::from_slice(&collected.to_bytes())
        .map_err(|e| ApiFailure::new(400, format!("invalid JSON: {e}")))
}

fn auth_failure(error: AuthError) -> ApiFailure {
    let status = match error {
        AuthError::Wrong => 401,
        AuthError::Locked(_) => 429,
        AuthError::AlreadySetUp => 409,
        AuthError::Weak => 422,
        AuthError::Storage(_) => 500,
    };
    ApiFailure::new(status, error.to_string())
}

fn session_response(
    session: NewSession,
    connection: Connection,
    lifetime: Duration,
    warning: Option<String>,
) -> Response<Body> {
    let mut response = json(StatusCode::OK, &Session { csrf: session.csrf, warning });
    let (name, secure) = if connection.secure { (SECURE_COOKIE, "; Secure") } else { (COOKIE, "") };
    let cookie = format!(
        "{name}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure}",
        session.cookie,
        lifetime.as_secs()
    );
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    response
}

/// Runs a slow password operation outside the async threads.
async fn hashing<B: Backend, T: Send + 'static>(
    panel: &Arc<Panel<B>>,
    work: impl FnOnce(&Auth) -> Result<T, AuthError> + Send + 'static,
) -> ApiResult<T> {
    let permit =
        panel.hashing.clone().acquire_owned().await.map_err(|_| ApiFailure::new(503, "shutting down"))?;
    // The permit moves along, because the work goes on when the client leaves.
    off_thread(&panel.auth, move |auth| {
        let _permit = permit;
        work(auth)
    })
    .await
}

/// Runs work on the credentials that hashes or waits for the disk outside the
/// async threads, which DNS may share.
async fn off_thread<T: Send + 'static>(
    auth: &Arc<Auth>,
    work: impl FnOnce(&Auth) -> Result<T, AuthError> + Send + 'static,
) -> ApiResult<T> {
    let auth = auth.clone();
    tokio::task::spawn_blocking(move || work(&auth))
        .await
        .map_err(|_| ApiFailure::new(500, "cannot finish the change of credentials"))?
        .map_err(auth_failure)
}

async fn api<B: Backend>(
    panel: &Arc<Panel<B>>,
    access: &Access,
    connection: Connection,
    path: &str,
    request: &Request<()>,
    body: &mut Incoming,
) -> ApiResult<Response<Body>> {
    let (route, id) = match routes::find(request.method().as_str(), path) {
        Match::Route(route, id) => (route, id),
        Match::MethodNotAllowed => return Err(ApiFailure::new(405, "method not allowed")),
        Match::NotFound => return Err(ApiFailure::new(404, format!("no such route: {path}"))),
    };
    let changes = request.method() != Method::GET;
    if changes && is_cross_site(request.headers()) {
        // Most often this is a reverse proxy that puts its own name in `Host`.
        let message = "requests from other sites are not accepted; a reverse proxy has to pass on the \
                       original Host header";
        return Err(ApiFailure::new(403, message));
    }
    let identity = identify(&panel.auth, request.headers());
    if !route.public {
        match &identity {
            Identity::Nobody => return Err(ApiFailure::new(401, "login required")),
            // Browsers attach cookies by themselves, so a change needs proof
            // that our own page sent it.
            Identity::Cookie { csrf, .. }
                if changes && text_header(request.headers(), "x-ampulex-csrf") != Some(csrf) =>
            {
                return Err(ApiFailure::new(403, "missing or wrong X-Ampulex-CSRF header"));
            }
            Identity::Token { scope, .. } if !route.admits(*scope) => {
                let message = format!("invalid token scope: {scope} | expected: full");
                return Err(ApiFailure::new(403, message));
            }
            _ => {}
        }
    }
    let (backend, auth) = (&panel.backend, &panel.auth);
    let empty = || json(StatusCode::OK, &Empty {});
    fn ok<T: Serialize>(value: T) -> Response<Body> {
        json(StatusCode::OK, &value)
    }
    Ok(match route.id {
        RouteId::Info => ok(Info {
            name: backend.name(),
            version: env!("CARGO_PKG_VERSION").into(),
            setup_required: auth.setup_token().is_some(),
            authenticated: !matches!(identity, Identity::Nobody),
            capabilities: backend.capabilities(),
        }),
        RouteId::Setup => {
            let setup: SetupRequest = read(request, body).await?;
            let (client, lifetime) = (connection.client, access.session);
            let session =
                hashing(panel, move |auth| auth.setup(client, &setup.token, &setup.password, lifetime))
                    .await?;
            // The password is set and the setup token is gone, so a failure
            // here must not keep the user out.
            let warning = match setup.profile {
                Some(profile) => backend.apply_profile(profile).await.err(),
                None => None,
            };
            let warning = warning.map(|e| format!("the memory profile was not saved: {}", e.body.error));
            session_response(session, connection, lifetime, warning)
        }
        RouteId::Login => {
            let login: LoginRequest = read(request, body).await?;
            let (client, lifetime) = (connection.client, access.session);
            let session = hashing(panel, move |auth| auth.login(client, &login.password, lifetime)).await?;
            session_response(session, connection, lifetime, None)
        }
        RouteId::Session => match identity {
            Identity::Cookie { csrf, .. } => ok(Session { csrf, warning: None }),
            _ => ok(Session { csrf: String::new(), warning: None }),
        },
        RouteId::Logout => {
            if matches!(identity, Identity::Cookie { .. }) {
                // Both cookies can be valid, and either would keep the panel open.
                session_cookies(request.headers()).for_each(|value| auth.logout(value));
            }
            empty()
        }
        RouteId::Password => {
            let change: PasswordRequest = read(request, body).await?;
            let (client, lifetime) = (connection.client, access.session);
            let session = hashing(panel, move |auth| {
                auth.change_password(client, &change.current, &change.new, lifetime)
            })
            .await?;
            session_response(session, connection, lifetime, None)
        }
        RouteId::Status => ok(backend.status()),
        RouteId::Metrics => {
            let mut response = Response::new(self::body(backend.metrics()));
            let format = HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8");
            response.headers_mut().insert(header::CONTENT_TYPE, format);
            response
        }
        RouteId::Stats => {
            let minutes = query_parameter(request, "minutes").and_then(|m| m.parse().ok()).unwrap_or(60);
            ok(backend.stats(minutes).await)
        }
        RouteId::Events => {
            let wanted = Wanted::parse(query_parameter(request, "only").as_deref())?;
            if wanted.status && matches!(identity, Identity::Token { scope: TokenScope::Log, .. }) {
                let message = "invalid only for a token with the scope log | expected: only=query";
                return Err(ApiFailure::new(403, message));
            }
            let command = is_local_command(auth, connection, request.headers());
            events(panel.clone(), identity, (connection, command), wanted)
        }
        RouteId::Queries => {
            let parameter = |name| query_parameter(request, name).filter(|v| !v.is_empty());
            let outcome = match parameter("outcome") {
                None => None,
                Some(text) => {
                    Some(serde_json::from_value(serde_json::Value::String(text.clone())).map_err(|_| {
                        ApiFailure::new(
                            400,
                            format!("invalid outcome: {text:?} | expected: blocked, cached, ..."),
                        )
                    })?)
                }
            };
            ok(backend
                .queries(QueryFilter {
                    limit: parameter("limit").and_then(|l| l.parse().ok()).unwrap_or(100).clamp(1, 500),
                    before: parameter("before").and_then(|b| b.parse().ok()),
                    search: parameter("search").unwrap_or_default().to_ascii_lowercase(),
                    client: parameter("client").unwrap_or_default(),
                    outcome,
                })
                .await)
        }
        RouteId::ClearQueries => {
            backend.clear_queries().await?;
            empty()
        }
        RouteId::GetConfig => ok(backend.config()),
        RouteId::PutConfig => ok(backend.put_config(read(request, body).await?).await?),
        RouteId::GetRawConfig => ok(backend.raw_config()),
        RouteId::PutRawConfig => ok(backend.put_raw_config(read(request, body).await?).await?),
        RouteId::CheckConfig => ok(backend.check_config(read(request, body).await?).await?),
        RouteId::ReloadConfig => ok(backend.reload_config().await?),
        RouteId::Upstreams => ok(backend.upstreams()),
        RouteId::LogExport => ok(backend.log_export()),
        RouteId::TestLogExport => ok(backend.test_log_export(read(request, body).await?).await?),
        RouteId::TestUpstream => ok(backend.test_upstream(read(request, body).await?).await),
        RouteId::Lists => ok(backend.lists()),
        RouteId::UpdateLists => {
            let update: UpdateLists = read(request, body).await?;
            backend.update_lists(update.id)?;
            empty()
        }
        RouteId::Services => ok(backend.services()),
        RouteId::Check => ok(backend.check(read(request, body).await?)?),
        RouteId::Devices => ok(backend.devices()),
        RouteId::Interfaces => ok(backend.interfaces()?),
        RouteId::Schedules => ok(backend.schedules()),
        RouteId::Pauses => ok(backend.pauses()),
        RouteId::Pause => {
            backend.pause(read(request, body).await?)?;
            empty()
        }
        RouteId::FlushCache => {
            backend.flush_cache();
            empty()
        }
        RouteId::Pair => ok(backend.pair_status()),
        RouteId::PairCode => {
            let host = text_header(request.headers(), "host").unwrap_or_default();
            ok(backend.pair_code(socket_address(host, connection.secure)).await?)
        }
        RouteId::JoinPair => ok(backend.join_pair(read(request, body).await?).await?),
        RouteId::LeavePair => {
            backend.leave_pair().await?;
            empty()
        }
        RouteId::AcceptPair => ok(backend.accept_pair(read(request, body).await?).await?),
        RouteId::SyncPair => ok(backend.sync_pair(read(request, body).await?)),
        RouteId::CertifyPair => ok(backend.certify_pair(read(request, body).await?).await?),
        RouteId::SharePairCa => {
            backend.share_pair_ca().await?;
            empty()
        }
        RouteId::Proxy => ok(backend.proxy()),
        RouteId::ProxyCa => {
            let mut response = Response::new(self::body(backend.proxy_ca()?));
            let headers = response.headers_mut();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-pem-file"));
            headers.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"ampulex-ca.pem\""),
            );
            response
        }
        RouteId::RotateCa => {
            backend.rotate_ca().await?;
            empty()
        }
        RouteId::ClearPassthrough => {
            backend.clear_passthrough();
            empty()
        }
        RouteId::Tokens => ok(auth.tokens()),
        RouteId::CreateToken => {
            let new: NewToken = read(request, body).await?;
            // The daemon takes each such token for a second instance.
            if new.scope == TokenScope::Pair {
                return Err(ApiFailure::new(
                    422,
                    "invalid scope: pair | expected: another one, as pairing makes its own token",
                ));
            }
            let created = off_thread(auth, move |auth| auth.create_token(&new.name, new.scope)).await?;
            ok(created.ok_or_else(|| ApiFailure::new(409, "too many API tokens; delete one first"))?)
        }
        RouteId::DeleteToken => {
            let id = id.unwrap_or_default().to_owned();
            if !off_thread(auth, move |auth| auth.delete_token(&id)).await? {
                return Err(ApiFailure::new(404, "no such token"));
            }
            empty()
        }
    })
}

/// The kinds of events that a client wants.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Wanted {
    queries: bool,
    status: bool,
}

impl Wanted {
    /// Reads the parameter `only`. Without it, a client gets everything.
    fn parse(only: Option<&str>) -> ApiResult<Self> {
        match only {
            None => Ok(Self { queries: true, status: true }),
            Some("query") => Ok(Self { queries: true, status: false }),
            Some("status") => Ok(Self { queries: false, status: true }),
            Some(other) => {
                Err(ApiFailure::new(400, format!("invalid only: {other:?} | expected: query or status")))
            }
        }
    }
}

/// Streams log entries as they happen and a status every few seconds. Costs
/// nothing while no panel is open. Ends with the session or token, and when the
/// rules no longer serve its connection.
fn events<B: Backend>(
    panel: Arc<Panel<B>>,
    identity: Identity,
    (connection, command): (Connection, bool),
    wanted: Wanted,
) -> Response<Body> {
    let (sender, receiver) = mpsc::channel(64);
    tokio::spawn(async move {
        // The journal prepares every query for as long as someone subscribes,
        // which costs more than answering it.
        let queries = wanted.queries.then(|| panel.backend.subscribe());
        let status = || wanted.status.then(|| encode_event("status", &panel.backend.status()));
        let is_valid =
            || identity.is_valid(&panel.auth) && panel.access().judge(connection, command) == Verdict::Serve;
        send_events(&sender, queries, status, is_valid).await;
    });
    let mut response = Response::new(StreamBody::new(Receiver(receiver)).boxed());
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    // A proxy such as nginx would hold the events back to fill its buffer.
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

/// Sends events until the client leaves or loses its access.
async fn send_events(
    sender: &mpsc::Sender<Result<Frame<Bytes>, Infallible>>,
    mut queries: Option<broadcast::Receiver<Arc<QueryEntry>>>,
    status: impl Fn() -> Option<Bytes>,
    is_valid: impl Fn() -> bool,
) {
    let mut ticks = tokio::time::interval(STATUS_INTERVAL);
    let mut quiet_intervals = 0;
    loop {
        let next_query = async {
            match &mut queries {
                Some(queries) => queries.recv().await,
                None => std::future::pending().await,
            }
        };
        let message = tokio::select! {
            _ = ticks.tick() => {
                if !is_valid() {
                    return;
                }
                quiet_intervals += 1;
                match status() {
                    Some(status) => status,
                    None if quiet_intervals >= QUIET_INTERVALS => Bytes::from_static(b":\n\n"),
                    None => continue,
                }
            }
            entry = next_query => match entry {
                Ok(entry) => encode_event("query", &*entry),
                // A slow browser misses some entries instead of filling memory.
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            },
        };
        quiet_intervals = 0;
        if sender.send(Ok(Frame::data(message))).await.is_err() {
            return;
        }
    }
}

fn encode_event<T: Serialize>(name: &str, data: &T) -> Bytes {
    format!("event: {name}\ndata: {}\n\n", serde_json::to_string(data).unwrap_or_default()).into()
}

/// The receiving half as the stream type that [`StreamBody`] expects.
struct Receiver<T>(mpsc::Receiver<T>);

impl<T> futures_core::Stream for Receiver<T> {
    type Item = T;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<T>> {
        self.0.poll_recv(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampulex_protocol::config::Profile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// What the daemon would provide. The routes under test use only this.
    #[derive(Default)]
    struct FakeBackend {
        profile_fails: bool,
        /// Kept, so that a stream of queries stays open.
        journal: std::sync::OnceLock<broadcast::Sender<Arc<QueryEntry>>>,
    }

    impl Backend for FakeBackend {
        fn name(&self) -> String {
            "test".into()
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }
        async fn apply_profile(&self, _: Profile) -> ApiResult<()> {
            if self.profile_fails { Err(ApiFailure::new(500, "the disk is full")) } else { Ok(()) }
        }
        fn status(&self) -> Status {
            unimplemented!()
        }
        fn metrics(&self) -> String {
            "ampulex_blocking 1\n".into()
        }
        async fn stats(&self, _: u32) -> Stats {
            unimplemented!()
        }
        fn subscribe(&self) -> broadcast::Receiver<Arc<QueryEntry>> {
            self.journal.get_or_init(|| broadcast::channel(1).0).subscribe()
        }
        async fn queries(&self, _: QueryFilter) -> QueryPage {
            QueryPage { entries: Vec::new(), next: None }
        }
        async fn clear_queries(&self) -> ApiResult<()> {
            unimplemented!()
        }
        fn log_export(&self) -> LogExportStatus {
            unimplemented!()
        }
        async fn test_log_export(&self, _: LogExportTest) -> ApiResult<LogExportTestResult> {
            unimplemented!()
        }
        fn config(&self) -> ConfigDocument {
            unimplemented!()
        }
        fn raw_config(&self) -> RawConfig {
            unimplemented!()
        }
        async fn put_config(&self, _: ConfigDocument) -> ApiResult<Applied> {
            unimplemented!()
        }
        async fn put_raw_config(&self, _: RawConfig) -> ApiResult<Applied> {
            unimplemented!()
        }
        async fn check_config(&self, _: ConfigText) -> ApiResult<CheckedConfig> {
            unimplemented!()
        }
        async fn reload_config(&self) -> ApiResult<Applied> {
            unimplemented!()
        }
        fn upstreams(&self) -> Vec<UpstreamStatus> {
            unimplemented!()
        }
        async fn test_upstream(&self, _: UpstreamTest) -> UpstreamTestResult {
            unimplemented!()
        }
        fn lists(&self) -> Vec<ListStatus> {
            unimplemented!()
        }
        fn update_lists(&self, _: Option<String>) -> ApiResult<()> {
            unimplemented!()
        }
        fn services(&self) -> Vec<Service> {
            unimplemented!()
        }
        fn check(&self, _: CheckRequest) -> ApiResult<CheckResult> {
            unimplemented!()
        }
        fn devices(&self) -> Vec<SeenDevice> {
            unimplemented!()
        }
        fn interfaces(&self) -> ApiResult<Vec<Interface>> {
            unimplemented!()
        }
        fn schedules(&self) -> Vec<PolicyInEffect> {
            Vec::new()
        }
        fn pauses(&self) -> Pauses {
            unimplemented!()
        }
        fn pause(&self, _: PauseRequest) -> ApiResult<()> {
            Ok(())
        }
        fn flush_cache(&self) {}
        fn pair_status(&self) -> PairStatus {
            unimplemented!()
        }
        async fn pair_code(&self, _: Option<SocketAddr>) -> ApiResult<PairCode> {
            unimplemented!()
        }
        async fn join_pair(&self, _: PairRequest) -> ApiResult<PairStatus> {
            unimplemented!()
        }
        async fn leave_pair(&self) -> ApiResult<()> {
            unimplemented!()
        }
        async fn accept_pair(&self, _: PairJoin) -> ApiResult<PairJoined> {
            unimplemented!()
        }
        fn sync_pair(&self, _: PairSync) -> PairUpdate {
            unimplemented!()
        }
        async fn certify_pair(&self, _: PairKey) -> ApiResult<PairCertified> {
            unimplemented!()
        }
        async fn share_pair_ca(&self) -> ApiResult<()> {
            unimplemented!()
        }
        fn proxy(&self) -> ProxyStatus {
            unimplemented!()
        }
        fn proxy_ca(&self) -> ApiResult<String> {
            unimplemented!()
        }
        async fn rotate_ca(&self) -> ApiResult<()> {
            unimplemented!()
        }
        fn clear_passthrough(&self) {
            unimplemented!()
        }
    }

    const PASSWORD: &str = "correct horse";

    struct TestPanel {
        panel: Arc<Panel<FakeBackend>>,
        path: std::path::PathBuf,
    }

    impl TestPanel {
        /// A panel that requires TLS, with credentials of its own.
        fn new(name: &str, backend: FakeBackend, prepare: impl FnOnce(&mut Auth)) -> Self {
            let file = format!("ampulex-server-{name}-{}.json", std::process::id());
            let path = std::env::temp_dir().join(file);
            let _ = std::fs::remove_file(&path);
            let mut auth = Auth::open(path.clone()).unwrap();
            prepare(&mut auth);
            let access = Access {
                allow: Vec::new(),
                on_link: Vec::new(),
                tls: TlsMode::Required,
                acceptor: None,
                hosts: Vec::new(),
                session: Duration::from_secs(3600),
            };
            let panel = Panel::new(Arc::new(backend), Arc::new(auth), Assets::default(), access);
            Self { panel, path }
        }

        fn ready(name: &str) -> Self {
            Self::new(name, FakeBackend::default(), |auth| auth.set_password(PASSWORD).unwrap())
        }

        /// Sends one request over a connection of its own and returns the
        /// answer. An event stream is read only up to the end of its head.
        async fn send(&self, secure: bool, here: bool, head: &str, body: &str) -> String {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let connection = Connection { client: IpAddr::from([127, 0, 0, 1]), secure, here };
            let serving = tokio::spawn(serve_http(self.panel.clone(), server, connection));
            let request = format!(
                "{head}\r\nhost: localhost\r\nconnection: close\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\n\r\n{body}",
                body.len()
            );
            client.write_all(request.as_bytes()).await.unwrap();
            let mut answer = Vec::new();
            let mut chunk = [0; 4096];
            loop {
                let read = client.read(&mut chunk).await.unwrap();
                answer.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&answer);
                if read == 0 || text.contains("text/event-stream") && text.contains("\r\n\r\n") {
                    break;
                }
            }
            drop(client);
            serving.abort();
            String::from_utf8(answer).unwrap()
        }

        async fn post(&self, secure: bool, path: &str, headers: &str, body: &str) -> String {
            self.send(secure, true, &format!("POST {API_PREFIX}{path} HTTP/1.1{headers}"), body).await
        }

        async fn get(&self, secure: bool, path: &str, headers: &str) -> String {
            self.send(secure, true, &format!("GET {API_PREFIX}{path} HTTP/1.1{headers}"), "").await
        }

        /// Replaces the rules, as a saved configuration does.
        fn rules(&self, tls: TlsMode, allow: &[&str]) {
            let allow = allow.iter().map(|n| n.parse().unwrap()).collect();
            let old = self.panel.access();
            self.panel.set_access(Access {
                allow,
                on_link: Vec::new(),
                tls,
                acceptor: None,
                hosts: Vec::new(),
                session: old.session,
            });
        }

        /// A connection that stays open for several requests.
        fn open(&self, client: &str, secure: bool, here: bool) -> DuplexStream {
            let (near, far) = tokio::io::duplex(1 << 16);
            let connection = Connection { client: client.parse().unwrap(), secure, here };
            tokio::spawn(serve_http(self.panel.clone(), far, connection));
            near
        }

        /// The `name=value` of the cookie that a login sets.
        async fn log_in(&self, secure: bool) -> (String, String) {
            let body = format!("{{\"password\":\"{PASSWORD}\"}}");
            let answer = self.post(secure, "/login", "", &body).await;
            let cookie = answer.lines().find_map(|line| line.strip_prefix("set-cookie: "));
            let cookie = cookie.unwrap_or_else(|| panic!("no cookie: {answer}"));
            let pair = cookie.split(';').next().unwrap().to_owned();
            (pair, cookie.to_owned())
        }
    }

    impl Drop for TestPanel {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn this_machine_may_connect_from_an_address_that_is_not_allowed() {
        let access = Access {
            allow: Vec::new(),
            on_link: Vec::new(),
            tls: TlsMode::Off,
            acceptor: None,
            hosts: Vec::new(),
            session: Duration::ZERO,
        };
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        let own = ip("192.168.1.2");
        assert_eq!(access.admits(own, Some(own)), Some(true), "the command on this machine");
        assert_eq!(access.admits(own, Some(ip("::ffff:192.168.1.2"))), Some(true), "on a socket for both");
        assert_eq!(access.admits(ip("127.0.0.1"), None), Some(true), "loopback");
        assert_eq!(access.admits(ip("192.168.1.3"), Some(own)), None, "another machine");
    }

    #[tokio::test]
    async fn only_the_local_command_may_use_plain_http_where_tls_is_required() {
        let test = TestPanel::ready("local-command");
        let local = format!("\r\nauthorization: Bearer {}", test.panel.auth.local_token());
        let api = test.panel.auth.create_token("script", TokenScope::Full).unwrap().unwrap().token;
        let path = format!("GET {API_PREFIX}/session HTTP/1.1");
        for (who, here, headers, status) in [
            ("the command", true, local.clone(), "200"),
            ("a browser", true, String::new(), "308"),
            ("a script with an API token", true, format!("\r\nauthorization: Bearer {api}"), "308"),
            ("the local token from elsewhere", false, local, "308"),
        ] {
            let answer = test.send(false, here, &format!("{path}{headers}"), "").await;
            assert!(answer.starts_with(&format!("HTTP/1.1 {status}")), "{who}: {answer}");
        }
    }

    #[tokio::test]
    async fn a_metrics_token_reads_the_metrics_and_nothing_else() {
        let test = TestPanel::ready("metrics-scope");
        let create = async |scope: &str| {
            let bearer = format!("\r\nauthorization: Bearer {}", test.panel.auth.local_token());
            let answer = test.post(true, "/tokens", &bearer, &format!("{{\"name\":\"x\"{scope}}}")).await;
            let token = answer.split("\"token\":\"").nth(1).and_then(|rest| rest.split('"').next());
            let token = token.unwrap_or_else(|| panic!("no token: {answer}"));
            format!("\r\nauthorization: Bearer {token}")
        };
        let (limited, full) = (create(",\"scope\":\"metrics\"").await, create("").await);
        for token in [&limited, &full] {
            let answer = test.get(true, "/metrics", token).await;
            assert!(
                answer.starts_with("HTTP/1.1 200") && answer.ends_with("ampulex_blocking 1\n"),
                "{answer}"
            );
            assert!(
                answer.contains("content-type: text/plain; version=0.0.4; charset=utf-8\r\n"),
                "{answer}"
            );
        }
        assert!(test.get(true, "/tokens", &full).await.starts_with("HTTP/1.1 200"), "a full token");
        for route in routes::ROUTES.iter().filter(|r| !r.public && r.id != RouteId::Metrics) {
            let path = route.path.replace("{id}", "ab12");
            let head = format!("{} {API_PREFIX}{path} HTTP/1.1{limited}", route.method.as_str());
            let answer = test.send(true, true, &head, "{}").await;
            assert!(
                answer.starts_with("HTTP/1.1 403") && answer.contains("invalid token scope: metrics"),
                "{} {path} | expected: 403 that names the scope | received: {answer}",
                route.method.as_str()
            );
        }
        assert!(test.get(true, "/metrics", "").await.starts_with("HTTP/1.1 401"), "without a token");
        let bearer = format!("\r\nauthorization: Bearer {}", test.panel.auth.local_token());
        let answer = test.post(true, "/tokens", &bearer, "{\"name\":\"x\",\"scope\":\"metric\"}").await;
        assert!(answer.starts_with("HTTP/1.1 400"), "an unknown scope must not become full: {answer}");
    }

    #[tokio::test]
    async fn a_log_token_reads_queries_and_their_events_and_nothing_else() {
        let test = TestPanel::ready("log-scope");
        let token = test.panel.auth.create_token("x", TokenScope::Log).unwrap().unwrap().token;
        let bearer = format!("\r\nauthorization: Bearer {token}");
        for path in ["/queries", "/queries?client=tv", "/events?only=query"] {
            let answer = test.get(true, path, &bearer).await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{path} | received: {answer}");
        }
        for path in ["/events", "/events?only=status"] {
            let answer = test.get(true, path, &bearer).await;
            assert!(
                answer.starts_with("HTTP/1.1 403") && answer.contains("only=query"),
                "{path} | expected: 403 that names only=query | received: {answer}"
            );
        }
        let allowed = [RouteId::Queries, RouteId::Events];
        for route in routes::ROUTES.iter().filter(|r| !r.public && !allowed.contains(&r.id)) {
            let path = route.path.replace("{id}", "ab12");
            let head = format!("{} {API_PREFIX}{path} HTTP/1.1{bearer}", route.method.as_str());
            let answer = test.send(true, true, &head, "{}").await;
            assert!(
                answer.starts_with("HTTP/1.1 403") && answer.contains("invalid token scope: log"),
                "{} {path} | expected: 403 that names the scope | received: {answer}",
                route.method.as_str()
            );
        }
    }

    /// Reads until `done` or until the connection closes.
    async fn read_until(client: &mut DuplexStream, done: impl Fn(&str) -> bool) -> String {
        let mut answer = Vec::new();
        while !done(&String::from_utf8_lossy(&answer)) {
            if client.read_buf(&mut answer).await.unwrap() == 0 {
                break;
            }
        }
        String::from_utf8(answer).unwrap()
    }

    /// Sends a GET request on an open connection and reads the whole answer.
    async fn ask(client: &mut DuplexStream, path: &str, headers: &str) -> String {
        let request = format!("GET {API_PREFIX}{path} HTTP/1.1\r\nhost: localhost{headers}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let is_whole = |answer: &str| {
            let Some((head, body)) = answer.split_once("\r\n\r\n") else { return false };
            let length = head.lines().find_map(|line| line.strip_prefix("content-length: "));
            length.is_some_and(|length| body.len() >= length.parse().unwrap())
        };
        read_until(client, is_whole).await
    }

    #[tokio::test]
    async fn a_client_that_is_not_allowed_any_more_is_refused_on_its_open_connection() {
        let test = TestPanel::ready("removed-client");
        for (client, network) in [("192.168.1.3", "192.168.1.0/24"), ("2001:db8::3", "2001:db8::/64")] {
            test.rules(TlsMode::Off, &[network]);
            let mut open = test.open(client, false, false);
            let answer = ask(&mut open, "/info", "").await;
            assert!(answer.starts_with("HTTP/1.1 200"), "{client} while allowed: {answer}");
            test.rules(TlsMode::Off, &[]);
            let answer = ask(&mut open, "/info", "").await;
            assert!(
                answer.starts_with("HTTP/1.1 403") && answer.contains("panel.allow"),
                "{client} after its removal | expected: 403 that names panel.allow | received: {answer}"
            );
            assert_eq!(read_until(&mut open, |_| false).await, "", "{client}: expected the end");
        }
    }

    #[tokio::test]
    async fn a_plain_connection_is_redirected_once_tls_is_required() {
        let test = TestPanel::ready("tls-required");
        test.rules(TlsMode::Off, &["any"]);
        let mut plain = test.open("192.168.1.3", false, false);
        let mut secure = test.open("192.168.1.3", true, false);
        let mut here = test.open("127.0.0.1", false, true);
        let mut command = test.open("127.0.0.1", false, true);
        for open in [&mut plain, &mut secure, &mut here, &mut command] {
            let answer = ask(open, "/info", "").await;
            assert!(answer.starts_with("HTTP/1.1 200"), "before: {answer}");
        }
        test.rules(TlsMode::Required, &["any"]);
        let local = format!("\r\nauthorization: Bearer {}", test.panel.auth.local_token());
        for (who, open, headers, status) in [
            ("a plain connection", &mut plain, "", "308"),
            ("a TLS connection", &mut secure, "", "200"),
            ("a browser on this machine", &mut here, "", "308"),
            ("the command", &mut command, local.as_str(), "200"),
        ] {
            let answer = ask(open, "/info", headers).await;
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status}")),
                "{who} | expected: {status} | received: {answer}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_event_stream_ends_when_its_connection_loses_access() {
        let test = TestPanel::ready("stream-access");
        let lifetime = Duration::from_secs(3600);
        let session = test.panel.auth.login(IpAddr::from([127, 0, 0, 1]), PASSWORD, lifetime).unwrap();
        let cookie = format!("\r\ncookie: ampulex_session={}", session.cookie);
        let local = format!("\r\nauthorization: Bearer {}", test.panel.auth.local_token());
        type Who<'a> = (&'a str, bool, &'a str);
        let browser: Who = ("192.168.1.3", false, &cookie);
        let command: Who = ("127.0.0.1", true, &local);
        for (what, (client, here, headers), tls, allow, ends) in [
            ("nothing changes", browser, TlsMode::Off, &["any"][..], false),
            ("the address is removed", browser, TlsMode::Off, &[], true),
            ("TLS is required", browser, TlsMode::Required, &["any"], true),
            ("TLS is required from the command", command, TlsMode::Required, &[], false),
        ] {
            test.rules(TlsMode::Off, &["any"]);
            let mut open = test.open(client, false, here);
            let request =
                format!("GET {API_PREFIX}/events?only=query HTTP/1.1\r\nhost: localhost{headers}\r\n\r\n");
            open.write_all(request.as_bytes()).await.unwrap();
            let head = read_until(&mut open, |answer| answer.contains("\r\n\r\n")).await;
            assert!(head.contains("text/event-stream"), "{what}: {head}");
            test.rules(tls, allow);
            // The last chunk of a body has no bytes.
            let rest = read_until(&mut open, |answer| answer.ends_with("0\r\n\r\n"));
            let ended = timeout(Duration::from_secs(60), rest).await.is_ok();
            assert_eq!(ended, ends, "{what}: expected the stream to end: {ends}");
        }
    }

    #[tokio::test]
    async fn a_wrong_csrf_token_is_refused_by_name() {
        let test = TestPanel::ready("csrf-name");
        let (cookie, _) = test.log_in(true).await;
        let headers = format!("\r\ncookie: {cookie}\r\nx-ampulex-csrf: of-an-older-login");
        let answer = test.post(true, "/logout", &headers, "{}").await;
        // The panel looks for the name, to fetch the token again.
        assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("X-Ampulex-CSRF"), "{answer}");
    }

    #[tokio::test]
    async fn each_scheme_has_its_cookie() {
        let test = TestPanel::ready("cookies");
        let (secure, attributes) = test.log_in(true).await;
        assert!(secure.starts_with("__Host-ampulex_session="), "{secure}");
        for attribute in ["HttpOnly", "SameSite=Strict", "Path=/", "Secure"] {
            assert!(attributes.split("; ").any(|a| a == attribute), "{attribute}: {attributes}");
        }
        // `tls = "off"` behind a proxy, and this machine, use plain HTTP.
        let session = NewSession { cookie: "value".into(), csrf: String::new() };
        let connection = Connection { client: IpAddr::from([127, 0, 0, 1]), secure: false, here: true };
        let response = session_response(session, connection, Duration::from_secs(60), None);
        let plain = response.headers()[header::SET_COOKIE].to_str().unwrap();
        assert_eq!(plain, "ampulex_session=value; HttpOnly; SameSite=Strict; Path=/; Max-Age=60");
    }

    #[tokio::test]
    async fn the_tls_cookie_wins_and_logout_ends_both_sessions() {
        let test = TestPanel::ready("both-cookies");
        let (secure, _) = test.log_in(true).await;
        let lifetime = Duration::from_secs(60);
        let older = test.panel.auth.login(IpAddr::from([127, 0, 0, 1]), PASSWORD, lifetime).unwrap();
        // The browser sends the older cookie first.
        let cookies = format!("\r\ncookie: ampulex_session={}; {secure}", older.cookie);
        let csrf_of = |answer: &str| answer.split("\"csrf\":\"").nth(1).unwrap()[..32].to_owned();
        let session = test.get(true, "/session", &cookies).await;
        assert_ne!(csrf_of(&session), older.csrf, "expected the session of the TLS cookie");
        let headers = format!("{cookies}\r\nx-ampulex-csrf: {}", csrf_of(&session));
        assert!(test.post(true, "/logout", &headers, "{}").await.starts_with("HTTP/1.1 200"));
        assert!(test.get(true, "/session", &cookies).await.starts_with("HTTP/1.1 401"));
    }

    #[tokio::test]
    async fn a_login_through_a_proxy_that_changes_the_host_is_told_why() {
        let test = TestPanel::ready("proxy-host");
        let body = format!("{{\"password\":\"{PASSWORD}\"}}");
        let answer = test.post(true, "/login", "\r\norigin: https://ampulex.example", &body).await;
        assert!(answer.starts_with("HTTP/1.1 403") && answer.contains("original Host header"), "{answer}");
    }

    #[tokio::test]
    async fn event_streams_ask_proxies_not_to_buffer_them() {
        let test = TestPanel::ready("events");
        let (cookie, _) = test.log_in(true).await;
        let answer = test.get(true, "/events?only=query", &format!("\r\ncookie: {cookie}")).await;
        assert!(answer.contains("x-accel-buffering: no\r\n"), "{answer}");
    }

    #[tokio::test]
    async fn a_profile_that_cannot_be_saved_does_not_lock_out_the_first_user() {
        let test = TestPanel::new(
            "setup-profile",
            FakeBackend { profile_fails: true, ..FakeBackend::default() },
            |_| {},
        );
        let token = test.panel.auth.setup_token().unwrap();
        let body = format!("{{\"token\":\"{token}\",\"password\":\"{PASSWORD}\",\"profile\":\"full\"}}");
        let answer = test.post(true, "/setup", "", &body).await;
        assert!(answer.starts_with("HTTP/1.1 200") && answer.contains("set-cookie: "), "{answer}");
        assert!(answer.contains("the memory profile was not saved: the disk is full"), "{answer}");
    }

    #[tokio::test]
    async fn changes_of_tokens_are_written_outside_the_async_thread() {
        let (written, writers) = std::sync::mpsc::channel();
        let test = TestPanel::new("token-thread", FakeBackend::default(), |auth| {
            auth.set_writer(move |_, _| written.send(std::thread::current().id()).map_err(io::Error::other));
        });
        let bearer = format!("\r\nauthorization: Bearer {}", test.panel.auth.local_token());
        let created = test.post(true, "/tokens", &bearer, "{\"name\":\"script\"}").await;
        assert!(created.starts_with("HTTP/1.1 200"), "{created}");
        let id = test.panel.auth.tokens()[0].id.clone();
        let head = format!("DELETE {API_PREFIX}/tokens/{id} HTTP/1.1{bearer}");
        let deleted = test.send(true, true, &head, "").await;
        assert!(deleted.starts_with("HTTP/1.1 200"), "{deleted}");
        let writers: Vec<_> = writers.try_iter().collect();
        assert_eq!(writers.len(), 2);
        assert!(!writers.contains(&std::thread::current().id()), "written on the async thread");
    }

    #[test]
    fn only_names_one_kind_of_event() {
        let parse = |only| Wanted::parse(only).map(|w| (w.queries, w.status));
        assert_eq!(parse(None), Ok((true, true)));
        assert_eq!(parse(Some("query")), Ok((true, false)));
        assert_eq!(parse(Some("status")), Ok((false, true)));
        let error = parse(Some("queries")).unwrap_err();
        assert_eq!(error.status, 400);
        assert_eq!(error.body.error, "invalid only: \"queries\" | expected: query or status");
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_stream_of_queries_sends_comments_until_the_session_ends() {
        let started = tokio::time::Instant::now();
        let (sender, mut received) = mpsc::channel(4);
        let (_journal, queries) = broadcast::channel(4);
        let streaming = tokio::spawn(async move {
            let is_valid = || started.elapsed() < Duration::from_secs(50);
            send_events(&sender, Some(queries), || None, is_valid).await;
        });
        let mut comments = Vec::new();
        while let Some(Ok(frame)) = received.recv().await {
            assert_eq!(frame.into_data().unwrap(), ":\n\n");
            comments.push(started.elapsed().as_secs());
        }
        // Well within the idle limit of a connection.
        assert_eq!(comments, [18, 38]);
        streaming.await.unwrap();
        assert_eq!(started.elapsed().as_secs(), 50, "the session ended");
    }
}
