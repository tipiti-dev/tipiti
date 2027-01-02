//! The configuration file. TOML on disk is the source of truth; the same types
//! travel through the API as JSON.

use crate::{
    ByteSize,
    log_server::LogServer,
    net::{BindTarget, Cidr, Network, is_interface_name, is_web_address, parse_mac, without_login},
    time_zone::TimeZone,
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

/// Files in `server.extra_authorities`.
pub const MAX_AUTHORITY_FILES: usize = 16;
/// Enough for one of IPv4 and one of IPv6 in each of several networks.
pub const MAX_SHARED_ADDRESSES: usize = 8;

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
        pub pair: PairConfig,
        pub policy: Vec<PolicyConfig>,
        pub device: Vec<DeviceConfig>,
    }

    /// How two paired instances divide their work.
    #[serde(default)]
    pub struct PairConfig {
        /// Which proxy devices use while both work.
        pub prefer: Preferred,
        /// Percent of the sites that go through the other proxy all the same.
        pub other_share: u8,
        /// On OpenWrt, the DHCP server of the router names both DNS servers.
        pub dhcp: bool,
        /// IP addresses for DNS that whichever instance works holds, so that
        /// devices need no second server. Only on Linux.
        pub addresses: Vec<String>,
    }

    #[serde(default)]
    pub struct ServerConfig {
        /// Name shown in the panel and on the enrollment page.
        pub name: String,
        /// Worker threads; 0 means one, which is enough for a home network.
        pub workers: u8,
        /// PEM files with certificate authorities that encrypted upstreams and
        /// list downloads accept in addition to the public ones.
        pub extra_authorities: Vec<String>,
        /// For the schedules of policies: a name such as `Europe/Paris`, or a
        /// POSIX rule such as `<-03>3`.
        pub time_zone: String,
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
        /// Addresses or networks without this limit, such as a server that
        /// forwards the queries of many devices.
        pub rate_limit_exempt: Vec<String>,
        /// Plain DNS servers used only to find encrypted upstreams by name.
        pub bootstrap: Vec<String>,
        /// How long a query may wait for all upstreams together.
        pub timeout_ms: u32,
        /// Names that stay local unless a route or record covers them.
        pub local_names: Vec<String>,
        /// Answer IPv6 address queries with an empty result.
        pub block_ipv6: bool,
        /// Tell Firefox to keep using this resolver.
        pub keep_browsers_local: bool,
        /// Tell Apple devices that iCloud Private Relay is not available here,
        /// because it takes their queries past this resolver.
        pub block_private_relay: bool,
        /// Refuse public names that lead to addresses of the local network.
        pub rebind_protection: bool,
        /// Domains, with their subdomains, that `rebind_protection` leaves
        /// alone. Names with a route or record need no entry.
        pub rebind_exceptions: Vec<String>,
        pub cache: CacheConfig,
        pub block: BlockConfig,
        pub encrypted: EncryptedConfig,
        pub pool: Vec<PoolConfig>,
        pub route: Vec<RouteConfig>,
        pub record: Vec<RecordConfig>,
    }

    /// DNS over TLS and DNS over HTTPS for clients, on the addresses of
    /// `dns.bind`.
    #[serde(default)]
    pub struct EncryptedConfig {
        /// DNS over TLS (RFC 7858).
        pub tls: bool,
        pub tls_port: u16,
        /// DNS over HTTPS (RFC 8484) at `/dns-query`.
        pub https: bool,
        pub https_port: u16,
        /// PEM files; the certificate of the panel is used when both are empty.
        pub cert: String,
        pub key: String,
    }

    #[serde(default)]
    pub struct CacheConfig {
        pub min_ttl: u32,
        pub max_ttl: u32,
        /// Upper bound for "does not exist" answers.
        pub negative_ttl: u32,
        /// How long an expired answer may be used at all; 0 disables it.
        pub stale: u32,
        /// Answer with an address that expired a short time ago and refresh it afterwards.
        pub stale_first: bool,
        /// The longest time since it expired for that, in seconds.
        pub stale_first_for: u32,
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
        /// Days after which entries leave; 0 keeps them until a limit is reached.
        pub keep_days: u32,
        /// Domains, with their subdomains, and addresses that never get an entry.
        pub exclude: Vec<String>,
        /// Store clients as their network instead of their address.
        pub anonymize: bool,
        /// Record full URLs of inspected requests. Off unless chosen explicitly.
        pub full_urls: bool,
        /// Sends each new entry to a log server too. Without this table, nothing is sent.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub export: Option<LogExportConfig>,
    }

    pub struct LogExportConfig {
        /// A syslog server: `tls://`, `tcp://` or `udp://` with a host and perhaps a port.
        pub url: String,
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
        /// How much of a download waits here for a slow device.
        pub download_buffer: DownloadBuffer,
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
        /// Answer what their devices ask other DNS servers, and refuse DNS over
        /// TLS and QUIC to those.
        pub redirect_dns: bool,
        /// Addresses, networks or MAC addresses that may ask other servers, such
        /// as a resolver of your own.
        pub dns_exempt: Vec<String>,
    }

    #[serde(default)]
    pub struct PolicyConfig {
        pub name: String,
        pub blocking: bool,
        /// Blocks every name except those in `allow` and those of this network.
        pub block_all: bool,
        /// List ids. Without this setting, every enabled list; if it is empty, none.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub lists: Option<Vec<String>>,
        /// Domains always blocked, with their subdomains.
        pub block: Vec<String>,
        /// Ids of well-known services that are blocked, such as `youtube`.
        pub services: Vec<String>,
        /// Domains always allowed, with their subdomains.
        pub allow: Vec<String>,
        /// What happens to a host once an inspected device refuses the certificate for it.
        pub refused_certificate: RefusedCertificate,
        /// Search engines answer with filtered results, if they offer a host name for that.
        pub safe_search: bool,
        /// The restricted mode of YouTube. Without this setting, YouTube is unchanged.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub youtube: Option<YoutubeMode>,
        /// The pool that resolves names without a route. Without this setting, the first one.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub pool: Option<String>,
        /// Instead of `dns.block_ipv6`.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub block_ipv6: Option<bool>,
        /// Instead of `dns.block.mode`.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub block_mode: Option<BlockMode>,
        /// Instead of `dns.block_private_relay`.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub block_private_relay: Option<bool>,
        /// Instead of `log.queries`.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub log_queries: Option<LogMode>,
        /// When other policies take the place of this one. Where two of them
        /// overlap, the first one counts.
        pub schedule: Vec<ScheduleConfig>,
    }

    /// A time of the week at which another policy counts.
    pub struct ScheduleConfig {
        /// The days on which it begins. Without this setting, every day.
        #[serde(default = "every_day")]
        pub days: Vec<Weekday>,
        /// Local time, such as `21:00`.
        pub from: String,
        /// On the next day if it is not later than `from`.
        pub to: String,
        /// The policy that counts. Its own schedule does not.
        pub policy: String,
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

    pub enum Preferred {
        /// The one on the machine with more memory.
        #[default]
        Auto,
        /// The one where settings are made.
        First,
        Second,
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

    pub enum DownloadBuffer {
        /// Small while less than 256 MiB of memory are free, otherwise large.
        #[default]
        Auto,
        /// Less memory, but slower downloads from distant servers.
        Small,
        Large,
    }

    pub enum OverLimit {
        #[default]
        Passthrough,
        Refuse,
    }

    pub enum RefusedCertificate {
        /// Its connections are no longer inspected, so that the app works.
        #[default]
        Pass,
        /// Inspection goes on, so the app connects only if it accepts the certificate.
        Block,
    }

    pub enum YoutubeMode {
        #[default]
        Strict,
        /// Shows more videos than `strict`.
        Moderate,
    }

    pub enum Weekday {
        #[default]
        Mon,
        Tue,
        Wed,
        Thu,
        Fri,
        Sat,
        Sun,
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
fn every_day() -> Vec<Weekday> {
    use Weekday::*;
    vec![Mon, Tue, Wed, Thu, Fri, Sat, Sun]
}
fn strings<const N: usize>(items: [&str; N]) -> Vec<String> {
    items.map(str::to_owned).to_vec()
}

impl Default for PairConfig {
    fn default() -> Self {
        Self { prefer: Preferred::Auto, other_share: 0, dhcp: true, addresses: Vec::new() }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self { name: "Ampulex".into(), workers: 0, extra_authorities: Vec::new(), time_zone: String::new() }
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        let url = |u: &str| UpstreamConfig::Url(u.into());
        // Pinned, so that the reserve needs no lookup. A network without IPv4
        // gets the second address at once; others never try it while the
        // first connects quickly.
        let pinned = |u: &str, addresses: [&str; 2]| {
            UpstreamConfig::Detail(UpstreamDetail {
                url: u.into(),
                addresses: strings(addresses),
                weight: default_weight(),
            })
        };
        Self {
            bind: strings(["loopback", "lan"]),
            port: 53,
            allow: strings(["private"]),
            rate_limit: 200,
            rate_limit_exempt: Vec::new(),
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
            block_private_relay: true,
            rebind_protection: false,
            rebind_exceptions: Vec::new(),
            cache: CacheConfig::default(),
            encrypted: EncryptedConfig::default(),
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
                    upstreams: vec![
                        pinned("tls://dns.quad9.net", ["9.9.9.9", "2620:fe::fe"]),
                        pinned("tls://one.one.one.one", ["1.1.1.1", "2606:4700:4700::1111"]),
                    ],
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
        Self {
            min_ttl: 0,
            max_ttl: 86_400,
            negative_ttl: 900,
            stale: 86_400,
            stale_first: true,
            stale_first_for: 3_600,
            prefetch: true,
        }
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
            dns_cache: ByteSize::mib(5),
            lists: ByteSize::mib(16),
            list_download: ByteSize::mib(48),
            log_memory: ByteSize::mib(1),
            log_disk: ByteSize(0),
            tcp_connections: 256,
            inflight: 2048,
        }
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            queries: LogMode::All,
            keep_days: 0,
            exclude: Vec::new(),
            anonymize: false,
            full_urls: false,
            export: None,
        }
    }
}

impl Default for EncryptedConfig {
    fn default() -> Self {
        Self {
            tls: false,
            tls_port: 853,
            https: false,
            https_port: 443,
            cert: String::new(),
            key: String::new(),
        }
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
            download_buffer: DownloadBuffer::Auto,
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
        Self {
            enabled: false,
            interfaces: Vec::new(),
            port: 8443,
            redirect_dns: false,
            dns_exempt: Vec::new(),
        }
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            blocking: true,
            block_all: false,
            lists: None,
            block: Vec::new(),
            services: Vec::new(),
            allow: Vec::new(),
            refused_certificate: RefusedCertificate::Pass,
            safe_search: false,
            youtube: None,
            pool: None,
            block_ipv6: None,
            block_mode: None,
            block_private_relay: None,
            log_queries: None,
            schedule: Vec::new(),
        }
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

impl Config {
    /// These settings with everything that belongs to one machine taken from
    /// `local`: where it listens and for whom, what its memory and disk allow,
    /// its panel and its files. The rest is the same for two paired instances.
    pub fn with_local_part(self, local: &Self) -> Self {
        let Self { server, dns, limits, panel, proxy, enroll, transparent, .. } = local.clone();
        Self {
            // Schedules need it, and both machines are in the same place.
            server: ServerConfig { time_zone: self.server.time_zone, ..server },
            dns: DnsConfig {
                bind: dns.bind,
                port: dns.port,
                allow: dns.allow,
                rate_limit: dns.rate_limit,
                rate_limit_exempt: dns.rate_limit_exempt,
                encrypted: dns.encrypted,
                ..self.dns
            },
            limits,
            panel,
            proxy: ProxyConfig {
                default_level: self.proxy.default_level,
                exclude: self.proxy.exclude,
                default_exclusions: self.proxy.default_exclusions,
                cosmetics: self.proxy.cosmetics,
                scriptlets: self.proxy.scriptlets,
                ..proxy
            },
            enroll,
            transparent,
            ..self
        }
    }

    /// What paired instances share; the rest has its default values.
    pub fn shared_part(&self) -> Self {
        self.clone().with_local_part(&Self::default())
    }
}

/// One problem found by [`Config::validate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ConfigIssue {
    /// Dotted path of the setting, such as `dns.pool.0.name`.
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
    /// Checks each entry of a list.
    fn check_each<T>(&mut self, path: &str, entries: &[String], check: impl Fn(&str) -> Result<T, String>) {
        for (n, entry) in entries.iter().enumerate() {
            self.check(format!("{path}.{n}"), check(entry));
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

/// An IP address, or the name of a host. No top-level domain is a number, so
/// what ends in one, such as `192.168.1.300`, is an address with a mistake.
fn is_address_or_name(text: &str) -> bool {
    let last = text.strip_suffix('.').unwrap_or(text).rsplit('.').next().unwrap_or_default();
    text.parse::<IpAddr>().is_ok() || is_host_name(text) && !last.bytes().all(|b| b.is_ascii_digit())
}

fn address_or_name(text: &str) -> Result<(), String> {
    is_address_or_name(text)
        .then_some(())
        .ok_or_else(|| format!("invalid value: {text:?} | expected: an IP address or a host name"))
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

/// Says what is wrong with a name that is not one of a host.
pub fn host_name(name: &str) -> Result<(), String> {
    is_host_name(name)
        .then_some(())
        .ok_or_else(|| format!("invalid domain: {name:?} | expected: a name such as example.com"))
}

fn ip(text: &str) -> Result<IpAddr, String> {
    text.parse().map_err(|_| format!("invalid address: {text:?} | expected: an IPv4 or IPv6 address"))
}

/// Minutes from midnight to a time of day such as `21:00`.
pub fn time_of_day(text: &str) -> Result<u16, String> {
    let digits = |text: &str, limit: u16| {
        let is_number = text.len() == 2 && text.bytes().all(|b| b.is_ascii_digit());
        text.parse::<u16>().ok().filter(|number| is_number && *number < limit)
    };
    text.split_once(':')
        .and_then(|(hours, minutes)| Some(digits(hours, 24)? * 60 + digits(minutes, 60)?))
        .ok_or_else(|| format!("invalid time: {text:?} | expected: 00:00 to 23:59, such as 21:00"))
}

/// The host in lowercase and the port of `host`, `host:port` or `[IPv6]:port`.
pub(crate) fn host_and_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        (host, port.strip_prefix(':').or(port.is_empty().then_some(""))?)
    } else {
        authority.split_once(':').unwrap_or((authority, ""))
    };
    let port = if port.is_empty() { default_port } else { port.parse().ok()? };
    (port != 0 && is_address_or_name(host)).then(|| (host.to_ascii_lowercase(), port))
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

impl std::fmt::Display for UpstreamUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { scheme, host, port, path } = self;
        if host.contains(':') {
            write!(f, "{scheme}://[{host}]:{port}{path}")
        } else {
            write!(f, "{scheme}://{host}:{port}{path}")
        }
    }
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
        let (host, port) = host_and_port(authority, default_port).ok_or_else(invalid)?;
        let path = match (scheme, path) {
            ("https", "" | "/") => "/dns-query",
            ("https", path) if path.bytes().all(|b| b.is_ascii_graphic()) => path,
            (_, "" | "/") => "",
            _ => return Err(invalid()),
        };
        Ok(Self { scheme, host, port, path: path.into() })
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
        self.validate_schedules(i);

        let share = self.pair.other_share;
        if share > 50 {
            i.add("pair.other_share", format!("invalid value: {share} | expected: 0 to 50"));
        }
        let addresses = &self.pair.addresses;
        if addresses.len() > MAX_SHARED_ADDRESSES {
            i.add(
                "pair.addresses",
                format!("invalid count: {} | expected: at most {MAX_SHARED_ADDRESSES}", addresses.len()),
            );
        }
        i.check_each("pair.addresses", addresses, |address| match address.parse::<IpAddr>() {
            Ok(ip) if crate::net::is_private(ip) && !ip.is_loopback() && ip.to_canonical() == ip => Ok(()),
            _ => Err(format!("invalid address: {address:?} | expected: a free IP address of your network")),
        });

        let authorities = &self.server.extra_authorities;
        if authorities.len() > MAX_AUTHORITY_FILES {
            i.add(
                "server.extra_authorities",
                format!("invalid count: {} | expected: at most {MAX_AUTHORITY_FILES}", authorities.len()),
            );
        }
        i.check_each("server.extra_authorities", authorities, |path| {
            let is_absolute = std::path::Path::new(path).is_absolute();
            is_absolute
                .then_some(())
                .ok_or_else(|| format!("invalid location: {path:?} | expected: an absolute path"))
        });

        for (path, section, enabled) in [
            ("dns", &self.dns.bind, true),
            ("panel", &self.panel.bind, self.panel.enabled),
            ("proxy", &self.proxy.bind, self.proxy.enabled),
            ("enroll", &self.enroll.bind, self.proxy.enabled && self.enroll.enabled),
        ] {
            i.check_each(&format!("{path}.bind"), section, str::parse::<BindTarget>);
            if enabled && section.is_empty() {
                i.add(format!("{path}.bind"), "invalid value: empty | expected: at least one bind target");
            }
        }
        for (path, networks) in [("dns.allow", &self.dns.allow), ("panel.allow", &self.panel.allow)] {
            i.check_each(path, networks, str::parse::<Network>);
            if networks.is_empty() {
                i.add(path, "invalid value: empty | expected: at least one network");
            }
        }

        // Two TCP listeners on one port cannot both bind where their targets overlap.
        let mut ports: Vec<(&str, u16)> = vec![("dns.port", self.dns.port)];
        let encrypted = &self.dns.encrypted;
        if encrypted.tls {
            ports.push(("dns.encrypted.tls_port", encrypted.tls_port));
        }
        if encrypted.https {
            ports.push(("dns.encrypted.https_port", encrypted.https_port));
        }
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

        for (path, cert, key) in [
            ("panel.cert", &self.panel.cert, &self.panel.key),
            ("dns.encrypted.cert", &encrypted.cert, &encrypted.key),
        ] {
            if cert.is_empty() != key.is_empty() {
                i.add(path, "invalid value: only one of cert and key is set | expected: both or neither");
            }
        }
        i.check_each("panel.hosts", &self.panel.hosts, host_name);
        for (n, name) in self.log.exclude.iter().enumerate() {
            // Connections of the proxy without a name have the address instead.
            i.check(format!("log.exclude.{n}"), address_or_name(name));
        }
        if let Some(export) = &self.log.export {
            i.check("log.export.url", export.url.parse::<LogServer>());
        }
        i.at_least("panel.session_hours", self.panel.session_hours, 1);
        if self.proxy.default_level == Level::Inspect {
            i.add(
                "proxy.default_level",
                "invalid level: inspect | expected: dns or connection; inspection is chosen per device",
            );
        }
        i.check_each("proxy.exclude", &self.proxy.exclude, host_name);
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
        for (n, text) in self.transparent.dns_exempt.iter().enumerate() {
            if text.parse::<Cidr>().is_err() && parse_mac(text).is_none() {
                i.add(
                    format!("transparent.dns_exempt.{n}"),
                    format!("invalid device: {text:?} | expected: an IP address, CIDR or MAC address"),
                );
            }
        }
        for (n, name) in self.transparent.interfaces.iter().enumerate() {
            if !is_interface_name(name) {
                i.add(
                    format!("transparent.interfaces.{n}"),
                    format!("invalid interface: {name:?} | expected: a name such as br-lan"),
                );
            }
        }
        issues.0
    }

    fn validate_dns(&self, i: &mut Issues) {
        let dns = &self.dns;
        i.check_each("dns.rate_limit_exempt", &dns.rate_limit_exempt, str::parse::<Cidr>);
        i.check_each("dns.bootstrap", &dns.bootstrap, ip);
        if !(250..=60_000).contains(&dns.timeout_ms) {
            i.add("dns.timeout_ms", format!("invalid value: {} | expected: 250 to 60000", dns.timeout_ms));
        }
        i.check_each("dns.local_names", &dns.local_names, host_name);
        i.check_each("dns.rebind_exceptions", &dns.rebind_exceptions, host_name);
        if dns.cache.min_ttl > dns.cache.max_ttl {
            i.add(
                "dns.cache.min_ttl",
                format!(
                    "invalid value: {} | expected: at most max_ttl ({})",
                    dns.cache.min_ttl, dns.cache.max_ttl
                ),
            );
        }
        i.check_each("dns.block.addresses", &dns.block.addresses, ip);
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
            let path = format!("dns.pool.{n}");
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
                let path = format!("{path}.upstreams.{u}");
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
                    format!("dns.pool.{n}.fallback"),
                    format!("invalid pool: {fallback:?} | expected: \"none\" or an existing pool"),
                );
            }
        }
        for (n, route) in dns.route.iter().enumerate() {
            let path = format!("dns.route.{n}");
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
        for (n, policy) in self.policy.iter().enumerate() {
            if let Some(pool) = policy.pool.as_deref().filter(|pool| !names.contains(pool)) {
                i.add(
                    format!("policy.{n}.pool"),
                    format!("invalid pool: {pool:?} | expected: an existing pool"),
                );
            }
        }
        for (n, record) in dns.record.iter().enumerate() {
            let path = format!("dns.record.{n}");
            i.check(
                format!("{path}.name"),
                host_name(record.name.strip_prefix("*.").unwrap_or(&record.name)),
            );
            i.check(format!("{path}.value"), address_or_name(&record.value));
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
        // Each list has a file with its id as name, and Windows ignores case there.
        let (mut ids, mut file_names) = (HashSet::new(), HashSet::from(["custom".to_owned()]));
        for (n, list) in lists.iter().enumerate() {
            let path = format!("filter.list.{n}");
            i.check(format!("{path}.id"), identifier(&list.id));
            ids.insert(list.id.as_str());
            if !file_names.insert(list.id.to_ascii_lowercase()) {
                i.add(
                    format!("{path}.id"),
                    format!(
                        "invalid id: {:?} | expected: an id other than \"custom\" that no other list has, \
                         whatever its case",
                        list.id
                    ),
                );
            }
            if !is_web_address(&list.url) && !std::path::Path::new(&list.url).is_absolute() {
                i.add(
                    format!("{path}.url"),
                    format!(
                        "invalid location: {:?} | expected: https://, http:// or an absolute path",
                        without_login(&list.url)
                    ),
                );
            }
        }
        for (n, policy) in self.policy.iter().enumerate() {
            for list in policy.lists.iter().flatten() {
                if !ids.contains(list.as_str()) {
                    i.add(
                        format!("policy.{n}.lists"),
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

    fn validate_schedules(&self, i: &mut Issues) {
        let zone = &self.server.time_zone;
        if !zone.is_empty() {
            i.check("server.time_zone", zone.parse::<TimeZone>());
        } else if let Some(policy) = self.policy.iter().find(|policy| !policy.schedule.is_empty()) {
            i.add(
                "server.time_zone",
                format!(
                    "invalid value: empty | expected: a time zone such as Europe/Paris, for the schedule of policy {:?}",
                    policy.name
                ),
            );
        }
        for (n, policy) in self.policy.iter().enumerate() {
            for (m, schedule) in policy.schedule.iter().enumerate() {
                let path = format!("policy.{n}.schedule.{m}");
                if schedule.days.is_empty() {
                    i.add(format!("{path}.days"), "invalid value: empty | expected: at least one day");
                }
                i.check(format!("{path}.from"), time_of_day(&schedule.from));
                i.check(format!("{path}.to"), time_of_day(&schedule.to));
                let name = &schedule.policy;
                if name != DEFAULT_POLICY && !self.policy.iter().any(|policy| policy.name == *name) {
                    i.add(
                        format!("{path}.policy"),
                        format!("invalid policy: {name:?} | expected: an existing policy"),
                    );
                }
            }
        }
    }

    fn validate_devices(&self, i: &mut Issues) {
        let mut policies = HashSet::from([DEFAULT_POLICY]);
        let mut seen = HashSet::new();
        for (n, policy) in self.policy.iter().enumerate() {
            let path = format!("policy.{n}");
            i.check(format!("{path}.name"), identifier(&policy.name));
            if !seen.insert(policy.name.as_str()) {
                i.add(
                    format!("{path}.name"),
                    format!("invalid name: {:?} | expected: a unique name", policy.name),
                );
            }
            policies.insert(&policy.name);
            if policy.block_mode == Some(BlockMode::Address) && self.dns.block.addresses.is_empty() {
                i.add(
                    format!("{path}.block_mode"),
                    "invalid value: \"address\" | expected: another mode, or an address in dns.block.addresses",
                );
            }
            // Whether there is such a service is up to the daemon. One that left
            // its catalog must not stop an update.
            for service in &policy.services {
                i.check(format!("{path}.services"), identifier(service));
            }
            for (key, domains) in [("block", &policy.block), ("allow", &policy.allow)] {
                for domain in domains {
                    i.check(format!("{path}.{key}"), host_name(domain));
                }
            }
        }
        let mut ids = HashSet::new();
        for (n, device) in self.device.iter().enumerate() {
            let path = format!("device.{n}");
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
    fn the_other_proxy_gets_at_most_half_of_the_sites() {
        for (other_share, expected) in [(0, 0), (50, 0), (51, 1)] {
            let pair = PairConfig { other_share, ..PairConfig::default() };
            let config = Config { pair, ..Config::default() };
            assert_eq!(issue_paths(&config), vec!["pair.other_share"; expected], "{other_share} %");
        }
    }

    #[test]
    fn shared_addresses_are_private_and_few() {
        let issues = |addresses: &[&str]| {
            let addresses = addresses.iter().map(ToString::to_string).collect();
            let pair = PairConfig { addresses, ..PairConfig::default() };
            issue_paths(&Config { pair, ..Config::default() })
        };
        assert_eq!(issues(&["192.168.1.53", "fd00::53"]), [""; 0]);
        for bad in ["8.8.8.8", "127.0.0.1", "0.0.0.0", "192.168.1.0/24", "::ffff:10.0.0.1", "router"] {
            assert_eq!(issues(&["192.168.1.53", bad]), ["pair.addresses.1"], "{bad}");
        }
        let many: Vec<_> = (0..=MAX_SHARED_ADDRESSES).map(|n| format!("10.0.0.{}", n + 1)).collect();
        let many: Vec<_> = many.iter().map(String::as_str).collect();
        assert_eq!(issues(&many), ["pair.addresses"]);
        assert_eq!(issues(&many[1..]), [""; 0]);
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
    fn list_locations_may_have_capitals_and_errors_leave_the_login_out() {
        let mut config = Config::default();
        config.filter.list[0].url = "HTTPS://ana:secret@lists.example/x".into();
        assert_eq!(config.validate(), []);
        config.filter.list[0].url = "htps://ana:secret@lists.example/x".into();
        let message = config.validate().remove(0).message;
        assert!(
            message.contains("\"htps://lists.example/x\"") && !message.contains("secret"),
            "{message} | expected: the address without its login"
        );
    }

    /// Each list has a file with its id as name, and Windows ignores case there.
    #[test]
    fn list_ids_differ_in_more_than_case() {
        let mut config = Config::default();
        let mut other = config.filter.list[0].clone();
        other.id = other.id.to_ascii_uppercase();
        config.filter.list.push(other);
        let second = format!("filter.list.{}.id", config.filter.list.len() - 1);
        assert_eq!(issue_paths(&config), [second.as_str()], "ids that differ only in case were accepted");
        config.filter.list.pop();
        config.filter.list[0].id = "Custom".into();
        assert_eq!(issue_paths(&config), ["filter.list.0.id"], "\"Custom\" was accepted");
        // Policies name a list as it is written.
        config.filter.list[0].id = "Ads".into();
        assert_eq!(config.validate(), []);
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
    fn names_left_out_of_the_log_are_checked() {
        let mut config = Config::default();
        config.log.exclude =
            ["bank.example", "https://bank.example/", "192.0.2.1", "2001:db8::1", "192.0.2.300"]
                .map(String::from)
                .into();
        assert_eq!(issue_paths(&config), ["log.exclude.1", "log.exclude.4"]);
    }

    /// As a name, a mistyped address would be an alias that leads nowhere.
    #[test]
    fn a_log_server_is_optional_and_checked() {
        let parse = |text: &str| toml::from_str::<Config>(text).map_err(|error| error.to_string());
        let config = Config::default();
        assert!(config.log.export.is_none() && !toml::to_string(&config).unwrap().contains("export"));
        let config = parse("[log.export]\nurl = \"tls://logs.example.com\"").unwrap();
        assert_eq!(config.validate(), []);
        assert_eq!(config.shared_part().log, config.log, "a pair shares it");
        let issues = parse("[log.export]\nurl = \"logs.example.com\"").unwrap().validate();
        assert!(
            issues.len() == 1 && issues[0].path == "log.export.url" && issues[0].message.contains("tls://"),
            "{issues:?} | expected: one for log.export.url"
        );
        assert!(parse("[log.export]").unwrap_err().contains("url"), "a table without an address");
    }

    #[test]
    fn records_lead_to_addresses_or_names() {
        let invalid = |value: &str| {
            let mut config = Config::default();
            config.dns.record =
                vec![RecordConfig { name: "nas.lan".into(), value: value.into(), ttl: default_record_ttl() }];
            issue_paths(&config) == ["dns.record.0.value"]
        };
        for value in
            ["192.168.1.10", "fd00::10", "nas.home", "nas", "3.168.192.in-addr.arpa", "host.1a", "nas.lan."]
        {
            assert!(!invalid(value), "{value} was refused | expected: accepted");
        }
        for value in ["192.168.1.300", "192.168.1", "192.168.1.10.", "300", "192.168.1.10/24", "fd00::g", ""]
        {
            assert!(invalid(value), "{value:?} | expected: an error of dns.record.0.value");
        }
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
        assert_eq!(issue_paths(&config), ["device.0.match", "proxy.default_level"]);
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
            ["dns.pool.0.fallback", "device.0.policy", "device.0.match", "panel.port"]
        );
    }

    #[test]
    fn encrypted_dns_is_off_and_its_ports_and_files_are_checked() {
        let mut config = Config::default();
        assert!(!config.dns.encrypted.tls && !config.dns.encrypted.https);
        // Ports of services that are off are free for others.
        config.panel.port = 443;
        assert_eq!(config.validate(), []);
        config.dns.encrypted.tls = true;
        config.dns.encrypted.https = true;
        config.dns.encrypted.tls_port = 53;
        config.dns.encrypted.cert = "dns.pem".into();
        assert_eq!(issue_paths(&config), ["dns.encrypted.tls_port", "panel.port", "dns.encrypted.cert"]);
        config.dns.encrypted.tls_port = 0;
        config.dns.encrypted.https_port = 8443;
        config.dns.encrypted.key = "dns.key".into();
        assert_eq!(issue_paths(&config), ["dns.encrypted.tls_port"]);
    }

    #[test]
    fn rebind_protection_is_off_and_its_exceptions_are_names() {
        let mut config = Config::default();
        assert!(!config.dns.rebind_protection);
        config.dns.rebind_exceptions = vec!["plex.direct".into(), "192.168.1.0/24".into()];
        assert_eq!(issue_paths(&config), ["dns.rebind_exceptions.1"]);
    }

    #[test]
    fn the_reserve_pool_reaches_its_servers_over_ipv4_and_ipv6() {
        let config = Config::default();
        let reserve = config.dns.pool.iter().find(|pool| pool.name == "reserve").unwrap();
        for upstream in &reserve.upstreams {
            let upstream = upstream.detail();
            let addresses: Vec<IpAddr> = upstream.addresses.iter().map(|a| a.parse().unwrap()).collect();
            // IPv4 first: a network without IPv6 then never waits for the other.
            assert!(
                matches!(addresses[..], [IpAddr::V4(_), IpAddr::V6(_)]),
                "{}: {addresses:?} | expected: an IPv4 address, then an IPv6 address",
                upstream.url
            );
        }
    }

    #[test]
    fn only_addresses_and_networks_are_exempt_from_the_rate_limit() {
        let mut config = Config::default();
        config.dns.rate_limit_exempt =
            ["10.0.0.2", "fd00::/64", "any", "router.lan"].map(String::from).into();
        assert_eq!(issue_paths(&config), ["dns.rate_limit_exempt.2", "dns.rate_limit_exempt.3"]);
    }

    #[test]
    fn authority_files_have_a_limit_and_absolute_paths() {
        let file = if cfg!(windows) { r"C:\ca.pem" } else { "/ca.pem" }.to_owned();
        for (paths, expected) in [
            (vec![file.clone(); MAX_AUTHORITY_FILES], &[][..]),
            (vec![file.clone(); MAX_AUTHORITY_FILES + 1], &["server.extra_authorities"]),
            (
                vec![file, "ca.pem".into(), String::new()],
                &["server.extra_authorities.1", "server.extra_authorities.2"],
            ),
        ] {
            let mut config = Config::default();
            config.server.extra_authorities = paths;
            assert_eq!(issue_paths(&config), expected, "{:?}", config.server.extra_authorities);
        }
    }

    #[test]
    fn a_policy_needs_addresses_to_block_with_them() {
        let mut config = Config::default();
        let own = |mode| PolicyConfig { name: "kids".into(), block_mode: Some(mode), ..Default::default() };
        config.policy = vec![own(BlockMode::Nxdomain)];
        assert_eq!(issue_paths(&config), [""; 0]);
        config.policy = vec![own(BlockMode::Address)];
        assert_eq!(issue_paths(&config), ["policy.0.block_mode"]);
        config.dns.block.addresses = vec!["192.168.1.2".into()];
        assert_eq!(issue_paths(&config), [""; 0]);
    }

    #[test]
    fn times_of_day_have_two_digits_each() {
        for (text, minutes) in [("00:00", 0), ("07:05", 425), ("23:59", 1439)] {
            assert_eq!(time_of_day(text), Ok(minutes), "{text}");
        }
        for text in ["", "7:00", "07:0", "24:00", "21:60", "21", "21:00:00", "+1:00", "21.00", "é:00"] {
            let error = time_of_day(text).expect_err(text);
            assert!(error.contains(&format!("{text:?}")), "{error}");
        }
    }

    #[test]
    fn the_pool_of_a_policy_exists() {
        let mut config = Config::default();
        for (pool, expected) in [
            (None, &[][..]),
            (Some("reserve"), &[]),
            (Some("family"), &["policy.0.pool"]),
            (Some("none"), &["policy.0.pool"]),
            (Some(""), &["policy.0.pool"]),
        ] {
            let pool = pool.map(str::to_owned);
            config.policy = vec![PolicyConfig { name: "kids".into(), pool, ..Default::default() }];
            assert_eq!(issue_paths(&config), expected, "{:?}", config.policy[0].pool);
        }
    }

    #[test]
    fn schedules_need_a_time_zone_and_policies_that_exist() {
        let mut config: Config = toml::from_str(
            r#"
            [[policy]]
            name = "kids"
            [[policy.schedule]]
            days = ["sun", "mon"]
            from = "21:00"
            to = "07:00"
            policy = "night"
            [[policy.schedule]]
            from = "14:00"
            to = "15:00"
            policy = "default"
            [[policy]]
            name = "night"
            block_all = true
            "#,
        )
        .unwrap();
        assert_eq!(config.policy[0].schedule[1].days.len(), 7, "without days, it is for every day");
        assert_eq!(issue_paths(&config), ["server.time_zone"], "schedules without a time zone");
        assert!(config.validate()[0].message.contains("\"kids\""), "{:?}", config.validate());
        for zone in ["America/Sao_Paulo", "<-03>3"] {
            config.server.time_zone = zone.into();
            assert_eq!(config.validate(), [], "{zone}");
        }
        let schedule = &mut config.policy[0].schedule;
        (schedule[0].policy, schedule[1].from) = ("gone".into(), "2 pm".into());
        schedule[1].days.clear();
        assert_eq!(
            issue_paths(&config),
            ["policy.0.schedule.0.policy", "policy.0.schedule.1.days", "policy.0.schedule.1.from"]
        );
        config.policy.clear();
        config.server.time_zone = "Mars/Base".into();
        assert_eq!(issue_paths(&config), ["server.time_zone"], "a wrong name, also without a schedule");
        config.server.time_zone = String::new();
        assert_eq!(config.validate(), [], "nothing needs a time zone");
    }

    #[test]
    fn services_of_a_policy_have_the_form_of_ids() {
        let mut config = Config::default();
        let services = |ids: &[&str]| PolicyConfig {
            name: "kids".into(),
            services: ids.iter().map(|id| (*id).to_owned()).collect(),
            ..Default::default()
        };
        config.policy = vec![services(&["youtube", "9gag", "no_longer_known"])];
        assert_eq!(config.validate(), []);
        for invalid in ["", "You Tube", "youtube.com", "service:x"] {
            config.policy = vec![services(&["youtube", invalid])];
            assert_eq!(issue_paths(&config), ["policy.0.services"], "{invalid:?}");
        }
    }

    #[test]
    fn what_belongs_to_one_machine_stays_there() {
        let mut first = Config::default();
        first.server.name = "router".into();
        first.dns.port = 5354;
        first.dns.rate_limit_exempt = vec!["10.0.0.2".into()];
        first.dns.allow = vec!["10.0.0.0/8".into()];
        first.dns.encrypted.tls = true;
        first.limits.dns_cache = ByteSize::mib(2);
        first.panel.port = 8443;
        first.proxy.enabled = true;
        first.transparent.interfaces = vec!["br-lan".into()];
        first.enroll.port = 1;
        assert_eq!(first.shared_part(), Config::default(), "expected: nothing of this is shared");
        let mut local = Config::default();
        local.server.name = "mini".into();
        assert_eq!(first.clone().with_local_part(&local), local);

        first.server.time_zone = "Europe/Lisbon".into();
        first.dns.block_ipv6 = true;
        first.dns.cache.stale = 1;
        first.dns.record = vec![RecordConfig { name: "nas.lan".into(), value: "10.0.0.2".into(), ttl: 1 }];
        first.filter.rules = vec!["||ads.example^".into()];
        first.log.anonymize = true;
        first.proxy.exclude = vec!["bank.example".into()];
        first.policy = vec![PolicyConfig { name: "kids".into(), ..Default::default() }];
        first.device = vec![DeviceConfig { id: "tablet".into(), ..Default::default() }];
        let second = first.clone().with_local_part(&local);
        assert_eq!(second.shared_part(), first.shared_part());
        assert_eq!((second.server.name.as_str(), second.dns.port), ("mini", 53));
        let mut expected = local.clone();
        expected.server.time_zone = "Europe/Lisbon".into();
        expected.dns.block_ipv6 = true;
        expected.dns.cache.stale = 1;
        expected.dns.record = first.dns.record.clone();
        expected.filter = first.filter.clone();
        expected.log = first.log.clone();
        expected.proxy.exclude = first.proxy.exclude.clone();
        (expected.policy, expected.device) = (first.policy.clone(), first.device.clone());
        assert_eq!(second, expected);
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
        for text in ["tls://[2620:fe::fe]:8853", "https://dns.example/id", "9.9.9.9"] {
            let url = parse(text).unwrap();
            assert_eq!(parse(&url.to_string()), Ok(url), "{text}");
        }
        for bad in [
            "",
            "ftp://x",
            "tls://",
            "udp://1.1.1.1/path",
            "tls://host:0",
            "tls://[::1",
            "udp://a b",
            "tls://[::1]x",
            "192.168.1.300",
            "https://9.9.9/dns-query",
        ] {
            let error = parse(bad).unwrap_err();
            assert!(error.contains(&format!("{bad:?}")), "{bad}: {error}");
        }
    }
}
