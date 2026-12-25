//! The page where devices install the certificate. Plain HTML over plain HTTP:
//! a device cannot trust our HTTPS before it is enrolled, and the page has to
//! work without JavaScript.

use crate::{
    connection::server_config,
    exchange::{escape, full, message},
    origin::Body,
    state::{Shared, random_token},
};
use hyper::{
    Request, Response, StatusCode,
    body::Incoming,
    header::{self, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, fmt::Write as _, io, sync::Arc, time::Duration};
use tipiti_platform::activity::Watched;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const TIMEOUT: Duration = Duration::from_secs(20);
const TRUSTED: &str = "<svg xmlns='http://www.w3.org/2000/svg' width='260' height='40'><rect width='260' height='40' rx='8' fill='#0a7a2f'/><text x='130' y='26' fill='#fff' font-family='system-ui' font-size='16' text-anchor='middle'>This browser trusts Tipiti</text></svg>";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Platform {
    Android,
    Ios,
    MacOs,
    Windows,
    Linux,
}

/// Order matters: Android names Linux, and iPhones name Mac OS.
fn platform(user_agent: &str) -> Option<Platform> {
    [
        ("Android", Platform::Android),
        ("iPhone", Platform::Ios),
        ("iPad", Platform::Ios),
        ("Macintosh", Platform::MacOs),
        ("Windows", Platform::Windows),
        ("Linux", Platform::Linux),
        ("X11", Platform::Linux),
    ]
    .into_iter()
    .find(|(needle, _)| user_agent.contains(needle))
    .map(|(_, platform)| platform)
}

/// Host names come from the request and go into the page, so only plain ones pass.
fn safe_host(host: &str) -> Option<&str> {
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let valid = |b: u8| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b);
    (!name.is_empty() && name.len() <= 253 && name.bytes().all(valid)).then_some(name)
}

fn respond(content_type: &'static str, body: impl Into<bytes::Bytes>) -> Response<Body> {
    let mut response = Response::new(full(body));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

/// Proxy settings for automatic configuration. `DIRECT` keeps devices online
/// when the proxy is down.
pub fn pac(shared: &Shared, host: &str) -> Response<Body> {
    let Some(host) = safe_host(host) else { return message(StatusCode::BAD_REQUEST, "Unknown host") };
    let port = shared.settings.load().proxy_port;
    let script = format!(
        "function FindProxyForURL(url, host) {{\n\
         \x20 if (isPlainHostName(host) || shExpMatch(host, \"*.local\") || shExpMatch(host, \"*.lan\") ||\n\
         \x20     /^(127|10|192\\.168|172\\.(1[6-9]|2\\d|3[01]))\\./.test(host) || host.indexOf(\":\") >= 0) return \"DIRECT\";\n\
         \x20 return \"PROXY {host}:{port}; DIRECT\";\n}}\n"
    );
    respond("application/x-ns-proxy-autoconfig", script)
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let number = chunk.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for position in 0..4 {
            let digit = DIGITS[(number >> (18 - 6 * position) & 63) as usize];
            text.push(if position <= chunk.len() { digit.into() } else { '=' });
        }
    }
    text
}

/// A profile that installs the root on iPhones, iPads and Macs.
fn mobileconfig(name: &str, der: &[u8]) -> String {
    let uuid = || {
        let token = random_token().to_ascii_uppercase();
        format!("{}-{}-{}-{}-{}", &token[..8], &token[8..12], &token[12..16], &token[16..20], &token[20..])
    };
    let name = escape(name);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
<key>PayloadContent</key><array><dict>\n\
<key>PayloadType</key><string>com.apple.security.root</string>\n\
<key>PayloadVersion</key><integer>1</integer>\n\
<key>PayloadIdentifier</key><string>tipiti.ca.root</string>\n\
<key>PayloadUUID</key><string>{}</string>\n\
<key>PayloadDisplayName</key><string>{name} CA</string>\n\
<key>PayloadContent</key><data>{}</data>\n\
</dict></array>\n\
<key>PayloadType</key><string>Configuration</string>\n\
<key>PayloadVersion</key><integer>1</integer>\n\
<key>PayloadIdentifier</key><string>tipiti.ca</string>\n\
<key>PayloadUUID</key><string>{}</string>\n\
<key>PayloadDisplayName</key><string>{name} certificate</string>\n\
<key>PayloadDescription</key><string>Lets {name} inspect the HTTPS traffic of this device.</string>\n\
</dict></plist>\n",
        uuid(),
        base64(der),
        uuid()
    )
}

/// A QR code as SVG, for opening this page on another device.
fn qr_code(text: &str) -> String {
    let Ok(code) = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium) else {
        return String::new();
    };
    let mut path = String::new();
    for y in 0..code.size() {
        for x in (0..code.size()).filter(|&x| code.get_module(x, y)) {
            let _ = write!(path, "M{},{}h1v1h-1z", x + 2, y + 2);
        }
    }
    let size = code.size() + 4;
    format!(
        "<svg role=img aria-label=\"QR code of this page\" width=180 height=180 viewBox=\"0 0 {size} {size}\">\
         <rect width=100% height=100% fill=\"#fff\"/><path d=\"{path}\"/></svg>"
    )
}

/// `(platform, title, file, install steps, removal steps)`.
type Guide = (Platform, &'static str, &'static str, &'static [&'static str], &'static str);

const GUIDES: [Guide; 5] = [
    (
        Platform::Android,
        "Android",
        "tipiti-ca.crt",
        &[
            "Download the certificate.",
            "Open Settings and search for <b>CA certificate</b>, under Security → Encryption &amp; credentials → Install a certificate.",
            "Choose <b>Install anyway</b> and select the downloaded file.",
            "Most apps other than browsers ignore certificates that users install. They keep working without inspection.",
        ],
        "Settings → Security → Encryption &amp; credentials → Trusted credentials → User. Select the certificate and remove it.",
    ),
    (
        Platform::Ios,
        "iPhone and iPad",
        "tipiti-ca.mobileconfig",
        &[
            "Open this page in Safari and download the profile.",
            "Open Settings → General → VPN &amp; Device Management and install the profile.",
            "Open Settings → General → About → <b>Certificate Trust Settings</b> and turn on full trust for the certificate.",
        ],
        "Settings → General → VPN &amp; Device Management. Select the profile and remove it.",
    ),
    (
        Platform::MacOs,
        "macOS",
        "tipiti-ca.crt",
        &[
            "Download the certificate and open it. Keychain Access adds it to your login keychain.",
            "Double-click the certificate there, open <b>Trust</b> and choose <b>Always Trust</b>.",
        ],
        "In Keychain Access, search for Tipiti and delete the certificate.",
    ),
    (
        Platform::Windows,
        "Windows",
        "tipiti-ca.crt",
        &[
            "Download the certificate and open it.",
            "Choose <b>Install Certificate</b>, then <b>Current User</b>.",
            "Choose <b>Place all certificates in the following store</b> and select <b>Trusted Root Certification Authorities</b>.",
        ],
        "Run <code>certmgr.msc</code>, open Trusted Root Certification Authorities → Certificates and delete the certificate.",
    ),
    (
        Platform::Linux,
        "Linux",
        "tipiti-ca.pem",
        &[
            "Debian and Ubuntu: save the certificate as <code>/usr/local/share/ca-certificates/tipiti-ca.crt</code> and run <code>sudo update-ca-certificates</code>.",
            "Fedora: save it in <code>/etc/pki/ca-trust/source/anchors/</code> and run <code>sudo update-ca-trust</code>.",
            "Chrome and Firefox have their own lists: import it under Settings → Certificates → Authorities.",
        ],
        "Delete the file, run the same command again, and remove the certificate from your browsers.",
    ),
];

fn page(shared: &Shared, host: &str, user_agent: &str) -> String {
    let settings = shared.settings.load();
    let fingerprint = shared.authority.load().fingerprint();
    let name = escape(&settings.name);
    let current = platform(user_agent);
    let mut guides = String::new();
    // The visitor's own platform comes first, already open.
    let mut ordered = GUIDES;
    ordered.sort_by_key(|guide| Some(guide.0) != current);
    for (platform, title, file, steps, removal) in ordered {
        let open = if Some(platform) == current { " open" } else { "" };
        let steps = steps.iter().fold(String::new(), |all, step| all + "<li>" + step);
        let _ = write!(
            guides,
            "<details{open}><summary>{title}</summary><p><a class=button href=\"/{file}\">Download for {title}</a>\
             <ol>{steps}</ol><p><b>To remove it:</b> {removal}</details>"
        );
    }
    let port = settings.proxy_port;
    let test = settings.enroll_test_port;
    let qr = qr_code(&format!("http://{host}:{}/", settings.enroll.first().map_or(80, |a| a.port())));
    format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
<title>{name}: set up this device</title><style>\
:root{{color-scheme:light dark}}body{{font:16px/1.55 system-ui,sans-serif;max-width:44rem;margin:2rem auto;padding:0 1rem}}\
details{{border:1px solid #8886;border-radius:10px;padding:.7rem 1rem;margin:.6rem 0}}summary{{font-weight:600;cursor:pointer}}\
code{{overflow-wrap:anywhere}}.button{{display:inline-block;padding:.5rem 1rem;border-radius:8px;background:#1d6b52;color:#fff;text-decoration:none}}\
.notice{{border-left:4px solid #b36b00;padding-left:1rem}}</style>\
<h1>{name}: set up this device</h1>\
<div class=notice><p>With this certificate, <b>{name} can read the HTTPS traffic of this device</b>, including pages with \
personal content, for as long as it is selected for inspection. Banks, health, government and update services are left out \
by default. Install it only if you trust whoever runs this server.</div>\
<h2>1. Compare the fingerprint</h2><p>It must match the one in the control panel, under Proxy:<p><code>{fingerprint}</code>\
<h2>2. Install the certificate</h2>{guides}\
<h2>3. Check this browser</h2><p><img src=\"https://{host}:{test}/trust.svg\" width=260 height=40 \
alt=\"Not trusted yet. Finish step 2, restart the browser and reload this page.\">\
<p>The green sign proves trust for this browser only; other apps may use their own list.\
<h2>4. Use the proxy</h2><p>In the network settings of the device, enter the proxy <code>{host}</code> with port \
<code>{port}</code>, or the automatic configuration address <code>http://{host}:{port}/proxy.pac</code>. The automatic \
address keeps the device online when the server is down.\
<h2>Another device</h2>{qr}</html>"
    )
}

fn handle(shared: &Shared, request: &Request<Incoming>) -> Response<Body> {
    let text =
        |name| request.headers().get(name).and_then(|v: &HeaderValue| v.to_str().ok()).unwrap_or_default();
    let host = text(header::HOST);
    let Some(host) = safe_host(host) else { return message(StatusCode::BAD_REQUEST, "Unknown host") };
    let authority = shared.authority.load();
    match request.uri().path() {
        "/" => {
            let mut response =
                respond("text/html; charset=utf-8", page(shared, host, text(header::USER_AGENT)));
            response.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; img-src https:; form-action 'none'; frame-ancestors 'none'"),
            );
            response
        }
        "/tipiti-ca.crt" => respond("application/x-x509-ca-cert", authority.root_der().to_vec()),
        "/tipiti-ca.pem" => respond("application/x-pem-file", authority.root_pem()),
        "/tipiti-ca.mobileconfig" => respond(
            "application/x-apple-aspen-config",
            mobileconfig(&shared.settings.load().name, authority.root_der()),
        ),
        "/proxy.pac" => pac(shared, host),
        "/trust.svg" => respond("image/svg+xml", TRUSTED),
        _ => message(StatusCode::NOT_FOUND, "There is nothing here"),
    }
}

async fn serve_http(shared: Arc<Shared>, stream: impl AsyncRead + AsyncWrite + Unpin) {
    let service = service_fn(move |request| {
        let shared = shared.clone();
        async move { Ok::<_, Infallible>(handle(&shared, &request)) }
    });
    let (stream, activity) = Watched::new(stream);
    let serve = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(TIMEOUT)
        .serve_connection(TokioIo::new(stream), service);
    activity.until_idle(2 * TIMEOUT, std::pin::pin!(serve)).await;
}

pub async fn serve(shared: Arc<Shared>, stream: TcpStream) {
    serve_http(shared, stream).await;
}

/// The HTTPS side of the trust test, with a certificate for the address the
/// browser used.
pub async fn serve_test(shared: Arc<Shared>, stream: TcpStream) -> io::Result<()> {
    let local = stream.local_addr()?.ip().to_canonical().to_string();
    let (stream, hello) = crate::hello::peek(stream).await?;
    let Some(hello) = hello else { return Ok(()) };
    let host = hello.server_name.unwrap_or(local);
    let certificate = shared.authority.load().leaf(&host).map_err(io::Error::other)?;
    let config = server_config(certificate, vec![b"http/1.1".to_vec()]).map_err(io::Error::other)?;
    let stream = timeout(TIMEOUT, TlsAcceptor::from(config).accept(stream)).await??;
    serve_http(shared, stream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platforms() {
        for (agent, expected) in [
            ("Mozilla/5.0 (Linux; Android 15; Pixel 9)", Some(Platform::Android)),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)", Some(Platform::Ios)),
            ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", Some(Platform::MacOs)),
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", Some(Platform::Windows)),
            ("Mozilla/5.0 (X11; Linux x86_64)", Some(Platform::Linux)),
            ("curl/8", None),
        ] {
            assert_eq!(platform(agent), expected, "{agent}");
        }
    }

    #[test]
    fn hosts_cannot_inject_markup() {
        assert_eq!(safe_host("192.168.1.2:8081"), Some("192.168.1.2"));
        assert_eq!(safe_host("[fd00::2]:8081"), Some("[fd00::2]"));
        assert_eq!(safe_host("tipiti.lan"), Some("tipiti.lan"));
        for bad in ["", "a\"b", "<script>", "a b", ":80"] {
            assert_eq!(safe_host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn base64_padding() {
        assert_eq!(
            ["", "f", "fo", "foo", "foob"].map(|t| base64(t.as_bytes())),
            ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYg=="]
        );
    }

    #[test]
    fn profile_and_qr_code() {
        let profile = mobileconfig("A & B", b"der");
        assert!(profile.contains("A &amp; B CA") && profile.contains("ZGVy"));
        assert!(qr_code("http://192.168.1.2:8081/").contains("<path d=\"M2,2h1v1h-1z"));
    }
}
