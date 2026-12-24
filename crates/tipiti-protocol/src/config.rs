//! The configuration file. TOML on disk is the source of truth; the same types
//! travel through the API as JSON.

use crate::{
    ByteSize,
    net::{BindTarget, Cidr, Network, parse_mac},
};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr};

/// Applies the derives every configuration type shares.
macro_rules! config_types {
    ($($item:item)*) => {$(
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
        #[serde(deny_unknown_fields)]
        $item
    )*};
}
macro_rules! config_enums {
    ($($item:item)*) => {$(
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
        #[serde(rename_all = "kebab-case")]
        $item
    )*};
}

/// Route fallback that keeps a query inside its pool.
pub const NO_FALLBACK: &str = "none";
pub const DEFAULT_POLICY: &str = "default";
/// Attribution stores the lists of a domain as bits of a 64-bit mask.
pub const MAX_LISTS: usize = 64;

pub const MIN_DNS_CACHE: ByteSize = ByteSize::kib(256);
pub const MIN_LISTS: ByteSize = ByteSize::mib(1);
pub const MIN_LIST_DOWNLOAD: ByteSize = ByteSize::kib(256);
pub const MIN_LOG_MEMORY: ByteSize = ByteSize::kib(64);
pub const MIN_LOG_DISK: ByteSize = ByteSize::mib(1);
pub const MIN_BODY_BUFFER: ByteSize = ByteSize::kib(64);
pub const MIN_TCP_CONNECTIONS: u32 = 16;
pub const MIN_INFLIGHT: u32 = 64;
pub const MIN_PROXY_CONNECTIONS: u32 = 16;

config_types! {
    #[derive(Default)]
    #[serde(default)]
    pub struct Config {
        pub server: ServerConfig,
        pub dns: DnsConfig,
        pub filter: FilterConfig,
        pub limits: LimitsConfig,
        pub log: LogConfig,
        pub panel: PanelConfig,
        pub proxy: ProxyConfig,
        pub enroll: EnrollConfig,
        pub transparent: TransparentConfig,
        pub policy: Vec<PolicyConfig>,
        pub device: Vec<DeviceConfig>,
    }

    #[serde(default)]
    pub struct ServerConfig {
        /// Name shown in the panel and on the enrollment page.
        pub name: String,
        /// Worker threads; 0 picks up to two, which is enough for a home network.
        pub workers: u8,
    }

    #[serde(default)]
    pub struct DnsConfig {
        /// `localhost`, `loopback`, `lan`, `all`, `if:<name>` or an IP address.
        pub bind: Vec<String>,
        pub port: u16,
        /// Client networks that get answers: `private`, `onlink`, `any` or a CIDR.
        pub allow: Vec<String>,
        /// Queries per second for each client; 0 disables the limit.
        pub rate_limit: u32,
        /// Plain DNS servers used only to find encrypted upstreams by name.
        pub bootstrap: Vec<String>,
        /// How long a query may wait for all upstreams together.
        pub timeout_ms: u32,
        /// Names that stay local unless a route or record covers them.
        pub local_names: Vec<String>,
        /// Answer IPv6 address queries with an empty result.
        pub block_ipv6: bool,
        /// Tell Firefox and iCloud Private Relay to keep using this resolver.
        pub keep_browsers_local: bool,
        pub cache: CacheConfig,
        pub block: BlockConfig,
        pub pool: Vec<PoolConfig>,
        pub route: Vec<RouteConfig>,
        pub record: Vec<RecordConfig>,
    }

    #[serde(default)]
    pub struct CacheConfig {
        pub min_ttl: u32,
        pub max_ttl: u32,
        /// Upper bound for "does not exist" answers.
        pub negative_ttl: u32,
        /// How long an expired answer may be used while upstreams are slow or down; 0 disables it.
        pub stale: u32,
        /// Refresh popular names shortly before they expire.
        pub prefetch: bool,
    }

    #[serde(default)]
    pub struct BlockConfig {
        pub mode: BlockMode,
        /// Addresses returned by the `address` mode.
        pub addresses: Vec<String>,
        pub ttl: u32,
    }

    pub struct PoolConfig {
        pub name: String,
        #[serde(default)]
        pub strategy: Strategy,
        pub upstreams: Vec<UpstreamConfig>,
        /// Pool to use when every upstream of this one fails.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fallback: Option<String>,
    }

    pub struct UpstreamDetail {
        pub url: String,
        /// Pinned addresses; skips the bootstrap lookup.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub addresses: Vec<String>,
        /// Share of queries under the `weighted` strategy.
        #[serde(default = "default_weight")]
        pub weight: u16,
    }

    pub struct RouteConfig {
        pub domains: Vec<String>,
        pub pool: String,
        /// `none` keeps these names from ever leaving the pool.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fallback: Option<String>,
    }

    pub struct RecordConfig {
        pub name: String,
        /// IP address, or a host name for an alias.
        pub value: String,
        #[serde(default = "default_record_ttl")]
        pub ttl: u32,
    }

    #[serde(default)]
    pub struct FilterConfig {
        pub enabled: bool,
        /// Hours between list updates; 0 updates only on request.
        pub update_hours: u32,
        /// Custom rules, in the same syntax as the lists.
        pub rules: Vec<String>,
        pub list: Vec<ListConfig>,
    }

    pub struct ListConfig {
        pub id: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub name: String,
        /// `https://`, `http://` or an absolute file path.
        pub url: String,
        #[serde(default = "enabled")]
        pub enabled: bool,
        #[serde(default)]
        pub kind: ListKind,
    }

    #[serde(default)]
    pub struct LimitsConfig {
        pub dns_cache: ByteSize,
        /// Size of the compiled domain set.
        pub lists: ByteSize,
        /// Largest accepted download of a single list.
        pub list_download: ByteSize,
        pub log_memory: ByteSize,
        /// 0 keeps the query log in memory only.
        pub log_disk: ByteSize,
        pub tcp_connections: u32,
        /// Queries waiting for an upstream at the same time.
        pub inflight: u32,
    }

    #[serde(default)]
    pub struct LogConfig {
        pub queries: LogMode,
        /// Store clients as their network instead of their address.
        pub anonymize: bool,
        /// Record full URLs of inspected requests. Off unless chosen explicitly.
        pub full_urls: bool,
    }

    #[serde(default)]
    pub struct PanelConfig {
        pub enabled: bool,
        pub bind: Vec<String>,
        pub port: u16,
        pub allow: Vec<String>,
        pub tls: TlsMode,
        /// PEM files; a self-signed certificate is generated when both are empty.
        pub cert: String,
        pub key: String,
        /// Extra host names the panel may be opened with.
        pub hosts: Vec<String>,
        pub session_hours: u32,
    }

    #[serde(default)]
    pub struct ProxyConfig {
        pub enabled: bool,
        pub bind: Vec<String>,
        pub port: u16,
        pub max_connections: u32,
        /// Largest HTML response that is rewritten.
        pub body_buffer: ByteSize,
        pub over_limit: OverLimit,
        /// Level of devices without their own setting. Never `inspect`.
        pub default_level: Level,
        /// Hosts that are never inspected.
        pub exclude: Vec<String>,
        /// Also exclude banking, health, government and update hosts.
        pub default_exclusions: bool,
        pub cosmetics: bool,
        pub scriptlets: bool,
    }

    #[serde(default)]
    pub struct EnrollConfig {
        pub enabled: bool,
        pub bind: Vec<String>,
        pub port: u16,
        /// HTTPS port that proves the browser trusts the CA.
        pub test_port: u16,
    }

    #[serde(default)]
    pub struct TransparentConfig {
        pub enabled: bool,
        /// LAN interfaces whose forwarded traffic is redirected.
        pub interfaces: Vec<String>,
        pub port: u16,
    }

    #[serde(default)]
    pub struct PolicyConfig {
        pub name: String,
        pub blocking: bool,
        /// List ids; empty means every enabled list.
        pub lists: Vec<String>,
        /// Domains always blocked, with their subdomains.
        pub block: Vec<String>,
        /// Domains always allowed, with their subdomains.
        pub allow: Vec<String>,
    }

    #[serde(default)]
    pub struct DeviceConfig {
        pub id: String,
        pub name: String,
        /// IP addresses, CIDRs or MAC addresses.
        #[serde(rename = "match")]
        pub matches: Vec<String>,
        pub policy: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub level: Option<Level>,
    }
}

/// A plain URL, or a table when addresses or a weight are needed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(untagged)]
pub enum UpstreamConfig {
    Url(String),
    Detail(UpstreamDetail),
}

impl UpstreamConfig {
    pub fn detail(&self) -> UpstreamDetail {
        match self {
            Self::Url(url) => {
                UpstreamDetail { url: url.clone(), addresses: Vec::new(), weight: default_weight() }
            }
            Self::Detail(detail) => detail.clone(),
        }
    }
}

config_enums! {
    pub enum Strategy {
        /// Best upstream first; a second one only when the first is unusually slow.
        #[default]
        Hedged,
        /// In the listed order.
        Strict,
        /// Random, in proportion to the weights.
        Weighted,
        /// All at once; first answer wins.
        Parallel,
        /// Each client keeps its upstream.
        Sticky,
    }

    pub enum BlockMode {
        /// `0.0.0.0` and `::`.
        #[default]
        Null,
        Nxdomain,
        Nodata,
        Refused,
        Address,
    }

    pub enum ListKind {
        #[default]
        Block,
        Allow,
    }

    pub enum LogMode {
        #[default]
        All,
        Blocked,
        Off,
    }

    pub enum TlsMode {
        /// HTTPS, plus plain HTTP from this machine only.
        #[default]
        Auto,
        /// HTTPS for everyone.
        Required,
        /// Plain HTTP; use only behind a reverse proxy that adds HTTPS.
        Off,
    }

    pub enum OverLimit {
        #[default]
        Passthrough,
        Refuse,
    }

    #[derive(PartialOrd, Ord)]
    pub enum Level {
        /// Filter by domain in DNS answers.
        #[default]
        Dns,
        /// Also filter proxied connections by server name.
        Connection,
        /// Also decrypt HTTPS; needs the CA on the device.
        Inspect,
    }
}

fn default_weight() -> u16 {
    1
}
fn default_record_ttl() -> u32 {
    300
}
fn enabled() -> bool {
    true
}
fn strings<const N: usize>(items: [&str; N]) -> Vec<String> {
    items.map(str::to_owned).to_vec()
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self { name: "Tipiti".into(), workers: 0 }
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        let url = |u: &str| UpstreamConfig::Url(u.into());
        Self {
            bind: strings(["loopback", "lan"]),
            port: 53,
            allow: strings(["private"]),
            rate_limit: 200,
            bootstrap: strings(["9.9.9.9", "1.1.1.1", "2620:fe::fe"]),
            timeout_ms: 5000,
            local_names: strings([
                "lan",
                "local",
                "internal",
                "home.arpa",
                "localhost",
                "onion",
                "invalid",
                "test",
            ]),
            block_ipv6: false,
            keep_browsers_local: true,
            cache: CacheConfig::default(),
            block: BlockConfig::default(),
            pool: vec![
                PoolConfig {
                    name: "main".into(),
                    strategy: Strategy::Hedged,
                    upstreams: vec![
                        url("https://dns.quad9.net/dns-query"),
                        url("https://cloudflare-dns.com/dns-query"),
                    ],
                    fallback: Some("reserve".into()),
                },
                PoolConfig {
                    name: "reserve".into(),
                    strategy: Strategy::Strict,
                    upstreams: vec![url("tls://9.9.9.9"), url("tls://1.1.1.1")],
                    fallback: None,
                },
            ],
            route: Vec::new(),
            record: Vec::new(),
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self { min_ttl: 0, max_ttl: 86_400, negative_ttl: 900, stale: 86_400, prefetch: true }
    }
}

impl Default for BlockConfig {
    fn default() -> Self {
        Self { mode: BlockMode::Null, addresses: Vec::new(), ttl: 60 }
    }
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            update_hours: 24,
            rules: Vec::new(),
            list: vec![ListConfig {
                id: "adguard-dns".into(),
                name: "AdGuard DNS filter".into(),
                url: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt".into(),
                enabled: true,
                kind: ListKind::Block,
            }],
        }
    }
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            dns_cache: ByteSize::mib(8),
            lists: ByteSize::mib(16),
            list_download: ByteSize::mib(48),
            log_memory: ByteSize::mib(4),
            log_disk: ByteSize(0),
            tcp_connections: 256,
            inflight: 2048,
        }
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        Self { queries: LogMode::All, anonymize: false, full_urls: false }
    }
}

impl Default for PanelConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: strings(["loopback", "lan"]),
            port: 8053,
            allow: strings(["private"]),
            tls: TlsMode::Auto,
            cert: String::new(),
            key: String::new(),
            hosts: Vec::new(),
            session_hours: 168,
        }
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: strings(["loopback", "lan"]),
            port: 8080,
            max_connections: 512,
            body_buffer: ByteSize::mib(1),
            over_limit: OverLimit::Passthrough,
            default_level: Level::Connection,
            exclude: Vec::new(),
            default_exclusions: true,
            cosmetics: true,
            scriptlets: true,
        }
    }
}

impl Default for EnrollConfig {
    fn default() -> Self {
        Self { enabled: true, bind: strings(["loopback", "lan"]), port: 8081, test_port: 8082 }
    }
}

impl Default for TransparentConfig {
    fn default() -> Self {
        Self { enabled: false, interfaces: Vec::new(), port: 8443 }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self { name: String::new(), blocking: true, lists: Vec::new(), block: Vec::new(), allow: Vec::new() }
    }
}

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            matches: Vec::new(),
            policy: DEFAULT_POLICY.into(),
            level: None,
        }
    }
}

/// Starting points offered at first setup. They only choose initial values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    Minimal,
    #[default]
    Standard,
    Full,
}

impl Config {
    pub fn for_profile(profile: Profile) -> Self {
        let mut config = Self::default();
        match profile {
            Profile::Minimal => {
                config.limits.dns_cache = ByteSize::mib(2);
                config.limits.lists = ByteSize::mib(8);
                config.limits.log_memory = ByteSize::kib(512);
                config.limits.tcp_connections = 64;
                config.limits.inflight = 512;
            }
            Profile::Standard => {}
            Profile::Full => {
                config.limits.dns_cache = ByteSize::mib(32);
                config.limits.lists = ByteSize::mib(48);
                config.limits.log_memory = ByteSize::mib(16);
                config.limits.log_disk = ByteSize::mib(256);
            }
        }
        config
    }
}

/// One problem found by [`Config::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ConfigIssue {
    /// Dotted path of the setting, such as `dns.pool[0].name`.
    pub path: String,
    pub message: String,
}

#[derive(Default)]
struct Issues(Vec<ConfigIssue>);

impl Issues {
    fn add(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.0.push(ConfigIssue { path: path.into(), message: message.into() });
    }
    fn check<T>(&mut self, path: impl Into<String>, result: Result<T, String>) {
        if let Err(message) = result {
            self.add(path, message);
        }
    }
    fn at_least<T: PartialOrd + std::fmt::Display>(&mut self, path: &str, value: T, minimum: T) {
        if value < minimum {
            self.add(path, format!("invalid value: {value} | expected: at least {minimum}"));
        }
    }
}

/// A host name: letters, digits, `-` and `_` in labels of 1 to 63 bytes.
pub fn is_host_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Identifiers end up in file names and URLs, so they stay simple.
fn is_identifier(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn identifier(id: &str) -> Result<(), String> {
    is_identifier(id)
        .then_some(())
        .ok_or_else(|| format!("invalid name: {id:?} | expected: 1 to 64 letters, digits, '-' or '_'"))
}

fn host_name(name: &str) -> Result<(), String> {
    is_host_name(name)
        .then_some(())
        .ok_or_else(|| format!("invalid domain: {name:?} | expected: a name such as example.com"))
}

fn ip(text: &str) -> Result<IpAddr, String> {
    text.parse().map_err(|_| format!("invalid address: {text:?} | expected: an IPv4 or IPv6 address"))
}

pub const UPSTREAM_SCHEMES: [(&str, u16); 5] =
    [("udp", 53), ("tcp", 53), ("tls", 853), ("https", 443), ("quic", 853)];

/// The pieces of an upstream URL.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UpstreamUrl {
    pub scheme: &'static str,
    pub host: String,
    pub port: u16,
    /// Path of DNS over HTTPS; empty otherwise.
    pub path: String,
}

impl std::str::FromStr for UpstreamUrl {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid = || {
            format!(
                "invalid upstream: {text:?} | expected: an IP address or udp://, tcp://, tls://, https:// or quic:// with a host"
            )
        };
        let (scheme, rest) = match text.split_once("://") {
            Some(parts) => parts,
            // A bare IPv6 address needs brackets to be told apart from a port.
            None if text.parse::<std::net::Ipv6Addr>().is_ok() => return format!("udp://[{text}]").parse(),
            None => ("udp", text),
        };
        let &(scheme, default_port) =
            UPSTREAM_SCHEMES.iter().find(|(s, _)| *s == scheme).ok_or_else(invalid)?;
        let (authority, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, ""),
        };
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (host, port) = rest.split_once(']').ok_or_else(invalid)?;
            host.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
            (host, port.strip_prefix(':').or(port.is_empty().then_some("")).ok_or_else(invalid)?)
        } else {
            authority.split_once(':').unwrap_or((authority, ""))
        };
        let port = if port.is_empty() { default_port } else { port.parse().map_err(|_| invalid())? };
        let is_ip = host.parse::<IpAddr>().is_ok();
        if port == 0 || !(is_ip || is_host_name(host)) {
            return Err(invalid());
        }
        let path = match (scheme, path) {
            ("https", "" | "/") => "/dns-query",
            ("https", path) if path.bytes().all(|b| b.is_ascii_graphic()) => path,
            (_, "" | "/") => "",
            _ => return Err(invalid()),
        };
        Ok(Self { scheme, host: host.to_ascii_lowercase(), port, path: path.into() })
    }
}

impl Config {
    /// Every problem that would keep this configuration from working. An empty
    /// result means it is safe to apply.
    pub fn validate(&self) -> Vec<ConfigIssue> {
        let mut issues = Issues::default();
        let i = &mut issues;
        self.validate_dns(i);
        self.validate_filter(i);
        self.validate_limits(i);
        self.validate_devices(i);

        for (path, section, enabled) in [
            ("dns", &self.dns.bind, true),
            ("panel", &self.panel.bind, self.panel.enabled),
            ("proxy", &self.proxy.bind, self.proxy.enabled),
            ("enroll", &self.enroll.bind, self.proxy.enabled && self.enroll.enabled),
        ] {
            for (n, target) in section.iter().enumerate() {
                i.check(format!("{path}.bind[{n}]"), target.parse::<BindTarget>());
            }
            if enabled && section.is_empty() {
                i.add(format!("{path}.bind"), "invalid value: empty | expected: at least one bind target");
            }
        }
        for (path, networks) in [("dns.allow", &self.dns.allow), ("panel.allow", &self.panel.allow)] {
            for (n, network) in networks.iter().enumerate() {
                i.check(format!("{path}[{n}]"), network.parse::<Network>());
            }
            if networks.is_empty() {
                i.add(path, "invalid value: empty | expected: at least one network");
            }
        }

        // Two TCP listeners on one port cannot both bind where their targets overlap.
        let mut ports: Vec<(&str, u16)> = vec![("dns.port", self.dns.port)];
        if self.panel.enabled {
            ports.push(("panel.port", self.panel.port));
        }
        if self.proxy.enabled {
            ports.push(("proxy.port", self.proxy.port));
            if self.enroll.enabled {
                ports
                    .extend([("enroll.port", self.enroll.port), ("enroll.test_port", self.enroll.test_port)]);
            }
            if self.transparent.enabled {
                ports.push(("transparent.port", self.transparent.port));
            }
        }
        for (n, (path, port)) in ports.iter().enumerate() {
            if *port == 0 {
                i.add(*path, "invalid port: 0 | expected: 1 to 65535");
            } else if let Some((other, _)) = ports[..n].iter().find(|(_, p)| p == port) {
                i.add(*path, format!("invalid port: {port} | expected: a port not used by {other}"));
            }
        }

        if self.panel.cert.is_empty() != self.panel.key.is_empty() {
            i.add("panel.cert", "invalid value: only one of cert and key is set | expected: both or neither");
        }
        for (n, host) in self.panel.hosts.iter().enumerate() {
            i.check(format!("panel.hosts[{n}]"), host_name(host));
        }
        i.at_least("panel.session_hours", self.panel.session_hours, 1);
        if self.proxy.default_level == Level::Inspect {
            i.add(
                "proxy.default_level",
                "invalid level: inspect | expected: dns or connection; inspection is chosen per device",
            );
        }
        for (n, host) in self.proxy.exclude.iter().enumerate() {
            i.check(format!("proxy.exclude[{n}]"), host_name(host));
        }
        if self.transparent.enabled {
            if !self.proxy.enabled {
                i.add(
                    "transparent.enabled",
                    "invalid value: true | expected: proxy.enabled to be true as well",
                );
            }
            if self.transparent.interfaces.is_empty() {
                i.add(
                    "transparent.interfaces",
                    "invalid value: empty | expected: at least one LAN interface",
                );
            }
        }
        for (n, name) in self.transparent.interfaces.iter().enumerate() {
            // The name is written into a firewall script.
            if name.is_empty()
                || name.len() > 15
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
            {
                i.add(
                    format!("transparent.interfaces[{n}]"),
                    format!("invalid interface: {name:?} | expected: a name such as br-lan"),
                );
            }
        }
        issues.0
    }

    fn validate_dns(&self, i: &mut Issues) {
        let dns = &self.dns;
        for (n, address) in dns.bootstrap.iter().enumerate() {
            i.check(format!("dns.bootstrap[{n}]"), ip(address));
        }
        if !(250..=60_000).contains(&dns.timeout_ms) {
            i.add("dns.timeout_ms", format!("invalid value: {} | expected: 250 to 60000", dns.timeout_ms));
        }
        for (n, name) in dns.local_names.iter().enumerate() {
            i.check(format!("dns.local_names[{n}]"), host_name(name));
        }
        if dns.cache.min_ttl > dns.cache.max_ttl {
            i.add(
                "dns.cache.min_ttl",
                format!(
                    "invalid value: {} | expected: at most max_ttl ({})",
                    dns.cache.min_ttl, dns.cache.max_ttl
                ),
            );
        }
        for (n, address) in dns.block.addresses.iter().enumerate() {
            i.check(format!("dns.block.addresses[{n}]"), ip(address));
        }
        if dns.block.mode == BlockMode::Address && dns.block.addresses.is_empty() {
            i.add(
                "dns.block.addresses",
                "invalid value: empty | expected: an address for block mode \"address\"",
            );
        }

        if dns.pool.is_empty() {
            i.add("dns.pool", "invalid value: empty | expected: at least one pool");
        }
        let mut names = HashSet::new();
        for (n, pool) in dns.pool.iter().enumerate() {
            let path = format!("dns.pool[{n}]");
            i.check(format!("{path}.name"), identifier(&pool.name));
            if pool.name == NO_FALLBACK {
                i.add(
                    format!("{path}.name"),
                    "invalid name: \"none\" | expected: a name that is not reserved",
                );
            }
            if !names.insert(pool.name.as_str()) {
                i.add(
                    format!("{path}.name"),
                    format!("invalid name: {:?} | expected: a unique name", pool.name),
                );
            }
            if pool.upstreams.is_empty() || pool.upstreams.len() > 32 {
                i.add(
                    format!("{path}.upstreams"),
                    format!("invalid count: {} | expected: 1 to 32 upstreams", pool.upstreams.len()),
                );
            }
            for (u, upstream) in pool.upstreams.iter().enumerate() {
                let upstream = upstream.detail();
                let path = format!("{path}.upstreams[{u}]");
                match upstream.url.parse::<UpstreamUrl>() {
                    Err(message) => i.add(&path, message),
                    Ok(url) => {
                        let named = url.host.parse::<IpAddr>().is_err();
                        if named && upstream.addresses.is_empty() && dns.bootstrap.is_empty() {
                            i.add(&path, format!("invalid upstream: {:?} has no address | expected: pinned addresses or dns.bootstrap", upstream.url));
                        }
                    }
                }
                for address in &upstream.addresses {
                    i.check(&path, ip(address));
                }
                if upstream.weight == 0 {
                    i.add(&path, "invalid weight: 0 | expected: 1 to 65535");
                }
            }
        }
        for (n, pool) in dns.pool.iter().enumerate() {
            if let Some(fallback) = pool.fallback.as_deref().filter(|f| *f != NO_FALLBACK)
                && !names.contains(fallback)
            {
                i.add(
                    format!("dns.pool[{n}].fallback"),
                    format!("invalid pool: {fallback:?} | expected: \"none\" or an existing pool"),
                );
            }
        }
        for (n, route) in dns.route.iter().enumerate() {
            let path = format!("dns.route[{n}]");
            if route.domains.is_empty() {
                i.add(format!("{path}.domains"), "invalid value: empty | expected: at least one domain");
            }
            for domain in &route.domains {
                i.check(format!("{path}.domains"), host_name(domain));
            }
            for (key, pool) in [("pool", Some(route.pool.as_str())), ("fallback", route.fallback.as_deref())]
            {
                if let Some(pool) = pool
                    && !names.contains(pool)
                    && !(key == "fallback" && pool == NO_FALLBACK)
                {
                    i.add(
                        format!("{path}.{key}"),
                        format!("invalid pool: {pool:?} | expected: an existing pool"),
                    );
                }
            }
        }
        for (n, record) in dns.record.iter().enumerate() {
            let path = format!("dns.record[{n}]");
            i.check(
                format!("{path}.name"),
                host_name(record.name.strip_prefix("*.").unwrap_or(&record.name)),
            );
            if record.value.parse::<IpAddr>().is_err() && !is_host_name(&record.value) {
                i.add(
                    format!("{path}.value"),
                    format!("invalid value: {:?} | expected: an IP address or a host name", record.value),
                );
            }
        }
    }

    fn validate_filter(&self, i: &mut Issues) {
        let lists = &self.filter.list;
        // One bit is reserved for the custom rules.
        if lists.len() >= MAX_LISTS {
            i.add(
                "filter.list",
                format!("invalid count: {} | expected: at most {}", lists.len(), MAX_LISTS - 1),
            );
        }
        let mut ids = HashSet::new();
        for (n, list) in lists.iter().enumerate() {
            let path = format!("filter.list[{n}]");
            i.check(format!("{path}.id"), identifier(&list.id));
            if list.id == "custom" || !ids.insert(list.id.as_str()) {
                i.add(
                    format!("{path}.id"),
                    format!("invalid id: {:?} | expected: a unique id other than \"custom\"", list.id),
                );
            }
            let is_url = ["https://", "http://"].iter().any(|s| list.url.starts_with(s));
            if !is_url && !std::path::Path::new(&list.url).is_absolute() {
                i.add(
                    format!("{path}.url"),
                    format!(
                        "invalid location: {:?} | expected: https://, http:// or an absolute path",
                        list.url
                    ),
                );
            }
        }
        for (n, policy) in self.policy.iter().enumerate() {
            for list in &policy.lists {
                if !ids.contains(list.as_str()) {
                    i.add(
                        format!("policy[{n}].lists"),
                        format!("invalid list: {list:?} | expected: an existing list id"),
                    );
                }
            }
        }
    }

    fn validate_limits(&self, i: &mut Issues) {
        let limits = &self.limits;
        i.at_least("limits.dns_cache", limits.dns_cache, MIN_DNS_CACHE);
        i.at_least("limits.lists", limits.lists, MIN_LISTS);
        i.at_least("limits.list_download", limits.list_download, MIN_LIST_DOWNLOAD);
        i.at_least("limits.log_memory", limits.log_memory, MIN_LOG_MEMORY);
        if limits.log_disk.bytes() != 0 {
            i.at_least("limits.log_disk", limits.log_disk, MIN_LOG_DISK);
        }
        i.at_least("limits.tcp_connections", limits.tcp_connections, MIN_TCP_CONNECTIONS);
        i.at_least("limits.inflight", limits.inflight, MIN_INFLIGHT);
        i.at_least("proxy.max_connections", self.proxy.max_connections, MIN_PROXY_CONNECTIONS);
        i.at_least("proxy.body_buffer", self.proxy.body_buffer, MIN_BODY_BUFFER);
    }

    fn validate_devices(&self, i: &mut Issues) {
        let mut policies = HashSet::from([DEFAULT_POLICY]);
        let mut seen = HashSet::new();
        for (n, policy) in self.policy.iter().enumerate() {
            let path = format!("policy[{n}]");
            i.check(format!("{path}.name"), identifier(&policy.name));
            if !seen.insert(policy.name.as_str()) {
                i.add(
                    format!("{path}.name"),
                    format!("invalid name: {:?} | expected: a unique name", policy.name),
                );
            }
            policies.insert(&policy.name);
            for (key, domains) in [("block", &policy.block), ("allow", &policy.allow)] {
                for domain in domains {
                    i.check(format!("{path}.{key}"), host_name(domain));
                }
            }
        }
        let mut ids = HashSet::new();
        for (n, device) in self.device.iter().enumerate() {
            let path = format!("device[{n}]");
            i.check(format!("{path}.id"), identifier(&device.id));
            if !ids.insert(device.id.as_str()) {
                i.add(format!("{path}.id"), format!("invalid id: {:?} | expected: a unique id", device.id));
            }
            if !policies.contains(device.policy.as_str()) {
                i.add(
                    format!("{path}.policy"),
                    format!("invalid policy: {:?} | expected: an existing policy", device.policy),
                );
            }
            if device.matches.is_empty() {
                i.add(
                    format!("{path}.match"),
                    "invalid value: empty | expected: an IP address, CIDR or MAC address",
                );
            }
            for text in &device.matches {
                match text.parse::<Cidr>() {
                    // Inspection is a per-device decision, so a whole network cannot opt in.
                    Ok(net) if device.level == Some(Level::Inspect) && net != Cidr::host(net.address) => i.add(
                        format!("{path}.match"),
                        format!("invalid match: {text:?} | expected: a single address or MAC for level inspect"),
                    ),
                    Err(_) if parse_mac(text).is_none() => i.add(
                        format!("{path}.match"),
                        format!("invalid match: {text:?} | expected: an IP address, CIDR or MAC address"),
                    ),
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue_paths(config: &Config) -> Vec<String> {
        config.validate().into_iter().map(|i| i.path).collect()
    }

    #[test]
    fn every_profile_is_valid_and_round_trips() {
        for profile in [Profile::Minimal, Profile::Standard, Profile::Full] {
            let config = Config::for_profile(profile);
            assert_eq!(config.validate(), [], "{profile:?}");
            let text = toml::to_string(&config).unwrap();
            assert_eq!(toml::from_str::<Config>(&text).unwrap(), config);
        }
    }

    #[test]
    fn documented_configuration_is_true() {
        let document = include_str!("../../../docs/configuration.md").replace("\r\n", "\n");
        let blocks: Vec<_> =
            document.split("```toml\n").skip(1).map(|b| b.split("```").next().unwrap()).collect();
        assert!(blocks.len() > 3);
        let parsed =
            blocks.iter().map(|b| toml::from_str::<Config>(b).unwrap_or_else(|e| panic!("{e}\n{b}")));
        assert_eq!(parsed.collect::<Vec<_>>()[0], Config::default(), "the first block lists the defaults");
    }

    #[test]
    fn plan_example_parses() {
        let config: Config = toml::from_str(
            r#"
            [limits]
            dns_cache = "8MiB"
            log_disk = "0"
            [[dns.pool]]
            name = "main"
            strategy = "hedged"
            upstreams = ["quic://dns.adguard-dns.com", { url = "https://dns.quad9.net/dns-query", addresses = ["9.9.9.9"], weight = 3 }]
            fallback = "router"
            [[dns.pool]]
            name = "router"
            strategy = "strict"
            upstreams = ["udp://192.168.1.1"]
            [[dns.route]]
            domains = ["lan"]
            pool = "router"
            fallback = "none"
            "#,
        )
        .unwrap();
        assert_eq!(config.validate(), []);
        assert_eq!(config.dns.pool[0].upstreams[1].detail().weight, 3);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let error = toml::from_str::<Config>("[dns]\nprot = 53").unwrap_err().to_string();
        assert!(error.contains("prot"), "{error}");
    }

    #[test]
    fn minimums_are_enforced_at_the_boundary() {
        let mut config = Config::default();
        config.limits.dns_cache = MIN_DNS_CACHE;
        config.limits.log_disk = MIN_LOG_DISK;
        config.proxy.body_buffer = MIN_BODY_BUFFER;
        assert_eq!(config.validate(), []);
        config.limits.dns_cache = ByteSize(MIN_DNS_CACHE.0 - 1);
        config.limits.log_disk = ByteSize(MIN_LOG_DISK.0 - 1);
        config.proxy.body_buffer = ByteSize(MIN_BODY_BUFFER.0 - 1);
        assert_eq!(issue_paths(&config), ["limits.dns_cache", "limits.log_disk", "proxy.body_buffer"]);
    }

    #[test]
    fn inspection_is_never_network_wide() {
        let mut config = Config::default();
        config.proxy.default_level = Level::Inspect;
        config.device.push(DeviceConfig {
            id: "all".into(),
            matches: vec!["192.168.1.0/24".into()],
            level: Some(Level::Inspect),
            ..Default::default()
        });
        assert_eq!(issue_paths(&config), ["device[0].match", "proxy.default_level"]);
    }

    #[test]
    fn references_and_ports_are_checked() {
        let mut config = Config::default();
        config.panel.port = 53;
        config.dns.pool[0].fallback = Some("missing".into());
        config.device.push(DeviceConfig {
            id: "tv".into(),
            matches: vec!["not-an-ip".into()],
            policy: "kids".into(),
            ..Default::default()
        });
        assert_eq!(
            issue_paths(&config),
            ["dns.pool[0].fallback", "device[0].policy", "device[0].match", "panel.port"]
        );
    }

    #[test]
    fn upstream_urls() {
        let parse = |t: &str| t.parse::<UpstreamUrl>();
        let url = parse("https://dns.example/custom?a=1").unwrap();
        assert_eq!(
            (url.scheme, url.host.as_str(), url.port, url.path.as_str()),
            ("https", "dns.example", 443, "/custom?a=1")
        );
        assert_eq!(parse("1.1.1.1").unwrap().port, 53);
        assert_eq!(parse("2620:fe::fe").unwrap().host, "2620:fe::fe");
        assert_eq!(parse("tls://[2620:fe::fe]:8853").unwrap().port, 8853);
        assert_eq!(parse("https://dns.quad9.net").unwrap().path, "/dns-query");
        for bad in [
            "",
            "ftp://x",
            "tls://",
            "udp://1.1.1.1/path",
            "tls://host:0",
            "tls://[::1",
            "udp://a b",
            "tls://[::1]x",
        ] {
            let error = parse(bad).unwrap_err();
            assert!(error.contains(&format!("{bad:?}")), "{bad}: {error}");
        }
    }
}
