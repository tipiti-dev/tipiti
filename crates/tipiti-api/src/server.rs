//! Connections, security checks and dispatch of API routes.

use crate::{
    assets::Assets,
    auth::{Auth, AuthError, NewSession},
    backend::{ApiFailure, ApiResult, Backend, QueryFilter},
    pace,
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
    collections::HashMap,
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::Duration,
};
use tipiti_platform::activity::keep_alive;
use tipiti_protocol::{
    API_PREFIX,
    api::*,
    config::TlsMode,
    net::{Cidr, Network, canonical, is_private},
    routes::{self, Match, RouteId},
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
const MAX_PER_CLIENT: usize = 32;
const MAX_BODY: usize = 1 << 20;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const STATUS_INTERVAL: Duration = Duration::from_secs(2);
/// A stream without events sends a comment after this many status intervals, so
/// that the connection does not look idle.
const QUIET_INTERVALS: u32 = 10;
const COOKIE: &str = "tipiti_session";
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
    per_client: Mutex<HashMap<IpAddr, usize>>,
}

/// Facts about the connection a request arrived on.
#[derive(Clone, Copy)]
struct Connection {
    client: IpAddr,
    secure: bool,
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
            per_client: Mutex::default(),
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
    fn allows(&self, ip: IpAddr) -> bool {
        // This machine can always reach its own panel.
        ip.is_loopback()
            || self.allow.iter().any(|network| match network {
                Network::Private => is_private(ip),
                Network::OnLink => self.on_link.iter().any(|net| net.contains(ip)),
                Network::Any => true,
                Network::Cidr(net) => net.contains(ip),
            })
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

/// One connection of a client; dropping it makes room for another.
struct ClientShare<B> {
    panel: Arc<Panel<B>>,
    client: IpAddr,
}

impl<B> ClientShare<B> {
    fn take(panel: &Arc<Panel<B>>, client: IpAddr) -> Option<Self> {
        let mut clients = panel.per_client.lock().unwrap_or_else(PoisonError::into_inner);
        let count = clients.entry(client).or_default();
        if *count >= MAX_PER_CLIENT && !client.is_loopback() {
            return None;
        }
        *count += 1;
        Some(Self { panel: panel.clone(), client })
    }
}

impl<B> Drop for ClientShare<B> {
    fn drop(&mut self) {
        let mut clients = self.panel.per_client.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = clients.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.client);
            }
        }
    }
}

/// Serves the panel on one address until the task is aborted.
pub fn serve<B: Backend>(panel: Arc<Panel<B>>, address: SocketAddr) -> io::Result<JoinHandle<()>> {
    let listener = tipiti_platform::listen::tcp(address)?;
    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let client = canonical(peer.ip());
            let access = panel.access();
            if !access.allows(client) {
                continue;
            }
            let Ok(slot) = panel.connections.clone().try_acquire_owned() else { continue };
            let Some(share) = ClientShare::take(&panel, client) else { continue };
            let panel = panel.clone();
            tokio::spawn(async move {
                let _ = serve_connection(panel, access, stream, client).await;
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
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    keep_alive(&stream);
    let from_here =
        client.is_loopback() || stream.local_addr().is_ok_and(|local| canonical(local.ip()) == client);
    // One port serves both: a TLS connection always starts with byte 0x16.
    let mut first = [0];
    timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first)).await??;
    if first[0] == 0x16 {
        let Some(acceptor) = access.acceptor.clone() else { return Ok(()) };
        let stream = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await??;
        return serve_http(panel, stream, Connection { client, secure: true }, false).await;
    }
    let plain = match access.tls {
        TlsMode::Off => true,
        TlsMode::Auto => from_here,
        TlsMode::Required => false,
    };
    serve_http(panel, stream, Connection { client, secure: false }, !plain).await
}

async fn serve_http<B: Backend>(
    panel: Arc<Panel<B>>,
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    connection: Connection,
    redirect: bool,
) -> io::Result<()> {
    pace::serve(stream, move |request| {
        let panel = panel.clone();
        async move {
            if redirect {
                redirect_to_https(&panel.access(), &request)
            } else {
                handle(&panel, connection, request).await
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

async fn handle<B: Backend>(
    panel: &Arc<Panel<B>>,
    connection: Connection,
    request: Request<Incoming>,
) -> Response<Body> {
    let access = panel.access();
    let mut response = if !access.accepts_host(text_header(request.headers(), "host").unwrap_or_default()) {
        plain(StatusCode::MISDIRECTED_REQUEST, "unknown host name; add it to panel.hosts")
    } else if let Some(path) = request.uri().path().strip_prefix(API_PREFIX).map(str::to_owned) {
        let (parts, mut body) = request.into_parts();
        let request = Request::from_parts(parts, ());
        let mut response = match api(panel, &access, connection, &path, &request, &mut body).await {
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
    Token(String),
}

impl Identity {
    fn is_valid(&self, auth: &Auth) -> bool {
        match self {
            Self::Nobody => false,
            Self::Cookie { value, .. } => auth.session(value).is_some(),
            Self::Token(token) => auth.is_token(token),
        }
    }
}

fn identify(auth: &Auth, headers: &HeaderMap) -> Identity {
    if let Some(token) = text_header(headers, "authorization").and_then(|v| v.strip_prefix("Bearer ")) {
        return if auth.is_token(token) { Identity::Token(token.into()) } else { Identity::Nobody };
    }
    let cookies =
        headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';'));
    for cookie in cookies {
        if let Some((COOKIE, value)) = cookie.trim().split_once('=')
            && let Some(csrf) = auth.session(value)
        {
            return Identity::Cookie { value: value.into(), csrf };
        }
    }
    Identity::Nobody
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
    let mut bytes = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        let decoded = match (first, tail) {
            (b'%', [high, low, ..]) => {
                std::str::from_utf8(&[*high, *low]).ok().and_then(|h| u8::from_str_radix(h, 16).ok())
            }
            _ => None,
        };
        bytes.push(decoded.unwrap_or(if first == b'+' { b' ' } else { first }));
        rest = if decoded.is_some() { &tail[2..] } else { tail };
    }
    String::from_utf8(bytes).ok()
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
    match error {
        AuthError::Wrong => ApiFailure::new(401, "wrong password or token"),
        AuthError::Locked(seconds) => {
            ApiFailure::new(429, format!("too many attempts; try again in {seconds} seconds"))
        }
        AuthError::AlreadySetUp => ApiFailure::new(409, "a password is already set"),
        AuthError::Weak => ApiFailure::new(
            422,
            format!("invalid password | expected: {} to 1024 characters", crate::auth::MIN_PASSWORD),
        ),
        AuthError::Storage(error) => ApiFailure::new(500, format!("cannot save credentials: {error}")),
    }
}

fn session_response(session: NewSession, connection: Connection, lifetime: Duration) -> Response<Body> {
    let mut response = json(StatusCode::OK, &Session { csrf: session.csrf });
    let secure = if connection.secure { "; Secure" } else { "" };
    let cookie = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure}",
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
    let auth = panel.auth.clone();
    // The permit moves along, because the work goes on when the client leaves.
    let work = move || {
        let _permit = permit;
        work(&auth)
    };
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| ApiFailure::new(500, "password check failed"))?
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
        return Err(ApiFailure::new(403, "requests from other sites are not accepted"));
    }
    let identity = identify(&panel.auth, request.headers());
    if !route.public {
        match &identity {
            Identity::Nobody => return Err(ApiFailure::new(401, "login required")),
            // Browsers attach cookies by themselves, so a change needs proof
            // that our own page sent it.
            Identity::Cookie { csrf, .. }
                if changes && text_header(request.headers(), "x-tipiti-csrf") != Some(csrf) =>
            {
                return Err(ApiFailure::new(403, "missing or wrong X-Tipiti-CSRF header"));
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
            if let Some(profile) = setup.profile {
                backend.apply_profile(profile).await?;
            }
            session_response(session, connection, lifetime)
        }
        RouteId::Login => {
            let login: LoginRequest = read(request, body).await?;
            let (client, lifetime) = (connection.client, access.session);
            let session = hashing(panel, move |auth| auth.login(client, &login.password, lifetime)).await?;
            session_response(session, connection, lifetime)
        }
        RouteId::Session => match identity {
            Identity::Cookie { csrf, .. } => ok(Session { csrf }),
            _ => ok(Session { csrf: String::new() }),
        },
        RouteId::Logout => {
            if let Identity::Cookie { value, .. } = identity {
                auth.logout(&value);
            }
            empty()
        }
        RouteId::Password => {
            let change: PasswordRequest = read(request, body).await?;
            let (client, lifetime) = (connection.client, access.session);
            let session = hashing(panel, move |auth| {
                auth.login(client, &change.current, lifetime)?;
                auth.set_password(&change.new)?;
                auth.login(client, &change.new, lifetime)
            })
            .await?;
            session_response(session, connection, lifetime)
        }
        RouteId::Status => ok(backend.status()),
        RouteId::Stats => {
            let minutes = query_parameter(request, "minutes").and_then(|m| m.parse().ok()).unwrap_or(60);
            ok(backend.stats(minutes).await)
        }
        RouteId::Events => {
            events(panel.clone(), identity, Wanted::parse(query_parameter(request, "only").as_deref())?)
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
        RouteId::ReloadConfig => ok(backend.reload_config().await?),
        RouteId::Upstreams => ok(backend.upstreams()),
        RouteId::TestUpstream => ok(backend.test_upstream(read(request, body).await?).await),
        RouteId::Lists => ok(backend.lists()),
        RouteId::UpdateLists => {
            let update: UpdateLists = read(request, body).await?;
            backend.update_lists(update.id)?;
            empty()
        }
        RouteId::Check => ok(backend.check(read(request, body).await?)?),
        RouteId::Devices => ok(backend.devices()),
        RouteId::Interfaces => ok(backend.interfaces()?),
        RouteId::Pause => {
            let pause: PauseRequest = read(request, body).await?;
            backend.pause(pause.seconds);
            empty()
        }
        RouteId::FlushCache => {
            backend.flush_cache();
            empty()
        }
        RouteId::Proxy => ok(backend.proxy().await),
        RouteId::ProxyCa => {
            let mut response = Response::new(self::body(backend.proxy_ca()?));
            let headers = response.headers_mut();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-pem-file"));
            headers.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"tipiti-ca.pem\""),
            );
            response
        }
        RouteId::RotateCa => {
            backend.rotate_ca().await?;
            empty()
        }
        RouteId::ClearPassthrough => {
            backend.clear_passthrough().await?;
            empty()
        }
        RouteId::Tokens => ok(auth.tokens()),
        RouteId::CreateToken => {
            let new: NewToken = read(request, body).await?;
            let created = auth.create_token(&new.name).map_err(auth_failure)?;
            ok(created.ok_or_else(|| ApiFailure::new(409, "too many API tokens; delete one first"))?)
        }
        RouteId::DeleteToken => {
            if !auth.delete_token(id.unwrap_or_default()).map_err(auth_failure)? {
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
/// nothing while no panel is open. Ends with the session or token.
fn events<B: Backend>(panel: Arc<Panel<B>>, identity: Identity, wanted: Wanted) -> Response<Body> {
    let (sender, receiver) = mpsc::channel(64);
    tokio::spawn(async move {
        // The journal prepares every query for as long as someone subscribes,
        // which costs more than answering it.
        let queries = wanted.queries.then(|| panel.backend.subscribe());
        let status = || wanted.status.then(|| encode_event("status", &panel.backend.status()));
        send_events(&sender, queries, status, || identity.is_valid(&panel.auth)).await;
    });
    let mut response = Response::new(StreamBody::new(Receiver(receiver)).boxed());
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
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
