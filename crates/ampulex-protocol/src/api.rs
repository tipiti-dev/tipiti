//! Request and response bodies of the HTTP API.

use crate::config::{Config, ConfigIssue, Level, ListKind, PanelConfig, Profile};
use serde::{Deserialize, Serialize};

macro_rules! api_types {
    ($($item:item)*) => {$(
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
        $item
    )*};
}
macro_rules! api_enums {
    ($($item:item)*) => {$(
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
        #[serde(rename_all = "kebab-case")]
        $item
    )*};
}

api_types! {
    pub struct ApiError {
        pub error: String,
        /// Settings that failed validation.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub issues: Vec<ConfigIssue>,
    }

    /// Public facts the panel needs before login.
    pub struct Info {
        pub name: String,
        pub version: String,
        pub setup_required: bool,
        pub authenticated: bool,
        pub capabilities: Capabilities,
    }

    /// What the installed build and platform can do.
    #[derive(Default)]
    pub struct Capabilities {
        pub proxy: bool,
        /// Transparent mode needs Linux, nftables and a daemon started as root.
        pub transparent: bool,
        /// The CA key is out of reach of the DNS process.
        pub isolated_ca: bool,
        pub mac_matching: bool,
    }

    pub struct SetupRequest {
        /// One-time token printed by the daemon.
        pub token: String,
        pub password: String,
        #[serde(default)]
        pub profile: Option<Profile>,
    }

    pub struct LoginRequest {
        pub password: String,
    }

    pub struct PasswordRequest {
        pub current: String,
        pub new: String,
    }

    pub struct Session {
        /// Send as `X-Ampulex-CSRF` with every request that changes something.
        pub csrf: String,
        /// What the request that started the session could not do as asked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub warning: Option<String>,
    }

    pub struct Status {
        pub uptime_seconds: u64,
        pub blocking: bool,
        /// Seconds until blocking resumes; 0 when not paused.
        pub paused_seconds: u64,
        pub counters: Counters,
        pub memory: MemoryUse,
        pub listeners: Vec<ListenerStatus>,
        pub warnings: Vec<String>,
        pub blocked_domains: u64,
    }

    #[derive(Copy, Default)]
    pub struct Counters {
        pub queries: u64,
        pub blocked: u64,
        pub cached: u64,
        pub forwarded: u64,
        pub failed: u64,
        /// Dropped by rate limits, access rules or full queues.
        pub refused: u64,
        /// Mean time to answer a forwarded query, in microseconds.
        pub upstream_us: u64,
    }

    pub struct MemoryUse {
        /// Resident memory of the core process; 0 when unknown.
        pub resident: u64,
        /// Memory that Ampulex can still use; 0 when unknown.
        pub available: u64,
        pub limits: Vec<LimitUse>,
    }

    /// Current use beside a configurable limit.
    pub struct LimitUse {
        /// Dotted setting path, such as `limits.dns_cache`.
        pub path: String,
        pub used: u64,
        pub limit: u64,
    }

    pub struct ListenerStatus {
        pub service: String,
        pub address: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<String>,
    }

    pub struct Stats {
        /// Seconds covered by each bucket.
        pub bucket_seconds: u32,
        /// Oldest first.
        pub buckets: Vec<Bucket>,
        /// Computed from the queries still in the log.
        pub top_blocked: Vec<Count>,
        pub top_domains: Vec<Count>,
        pub top_clients: Vec<Count>,
        pub top_lists: Vec<Count>,
    }

    pub struct Bucket {
        /// Unix time in seconds.
        pub start: u64,
        pub queries: u32,
        pub blocked: u32,
        pub cached: u32,
    }

    pub struct Count {
        pub name: String,
        pub count: u32,
    }

    pub struct QueryPage {
        pub entries: Vec<QueryEntry>,
        /// Pass as `before` to get older entries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub next: Option<u64>,
    }

    pub struct QueryEntry {
        pub id: u64,
        /// Unix time in milliseconds.
        pub time: u64,
        pub client: String,
        /// Device name when the client is known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device: Option<String>,
        pub domain: String,
        /// Record type for DNS, or `HTTP` and `TLS` for proxy events.
        pub kind: String,
        pub outcome: Outcome,
        /// Response code such as `NOERROR`.
        pub code: String,
        pub duration_us: u32,
        /// Upstream that answered.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub upstream: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<Reason>,
        /// Present only when full URL logging is on.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
    }

    /// Why a domain was blocked or allowed, or a connection not inspected.
    pub struct Reason {
        /// List ids; `custom` for the user's own rules, `policy:<name>` for policy domains,
        /// followed by `service:<name>` for each service that has the rule,
        /// `dns.rebind_protection` for that setting, whose `rule` is the address,
        /// `pause:device` while blocking is paused for the device,
        /// `policy.safe_search` for an answer with the addresses of the name in `rule`,
        /// `proxy.url_rules` for a rule about URLs, `proxy.refused_certificate` for a connection
        /// that the device ended, perhaps because of our certificate, and
        /// `proxy.client_certificate` for one passed through because the site asks for one. No list id has a dot or a colon.
        pub lists: Vec<String>,
        pub rule: String,
    }

    /// How sending the query log to the server in `log.export` goes.
    #[derive(Default)]
    pub struct LogExportStatus {
        pub state: LogExportState,
        /// Why the last connection failed or ended.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<String>,
        /// Entries handed to the connection since `log.export` was set or the
        /// daemon started. Syslog has no answer that says whether they arrived.
        pub sent: u64,
        /// Entries given up since then, because too many waited or they could not be sent.
        pub dropped: u64,
        /// Entries that wait now.
        pub waiting: u64,
    }

    pub struct LogExportTest {
        /// As in `log.export.url`. It does not have to be saved.
        pub url: String,
    }

    pub struct LogExportTestResult {
        /// Whether the entry was sent. Over UDP, nothing tells if anyone listens.
        pub ok: bool,
        /// The message as it was sent, with the made-up entry.
        pub message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<String>,
    }

    pub struct ConfigDocument {
        /// Changes with every edit; send it back to avoid overwriting someone else's.
        pub revision: String,
        pub config: Config,
        /// Built-in defaults, for reset controls.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<Config>,
        /// Name of the paired instance that the shared settings come from. Only
        /// there can they be changed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub first: Option<String>,
    }

    pub struct RawConfig {
        pub revision: String,
        pub toml: String,
    }

    pub struct ConfigText {
        pub toml: String,
    }

    /// What a configuration file means before it is used.
    pub struct CheckedConfig {
        pub config: Config,
        /// Files that it names and that the daemon cannot read.
        pub missing: Vec<NamedFile>,
    }

    /// A file that a setting names.
    pub struct NamedFile {
        /// The setting, such as `panel.cert`.
        pub path: String,
        pub file: String,
    }

    pub struct Applied {
        pub revision: String,
        /// Settings that were saved but could not take full effect.
        pub warnings: Vec<String>,
        /// The panel settings in effect now. A change of the whole file may
        /// move the panel to where the old page cannot ask for them.
        pub panel: PanelConfig,
    }

    pub struct UpstreamStatus {
        pub pool: String,
        pub url: String,
        pub state: HealthState,
        /// Smoothed answer time in microseconds; 0 before the first answer.
        pub latency_us: u32,
        pub queries: u64,
        pub failures: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub last_error: Option<String>,
    }

    pub struct UpstreamTest {
        pub url: String,
        #[serde(default)]
        pub addresses: Vec<String>,
    }

    pub struct UpstreamTestResult {
        pub ok: bool,
        pub latency_us: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<String>,
    }

    pub struct ListStatus {
        pub id: String,
        pub name: String,
        pub url: String,
        pub enabled: bool,
        pub kind: ListKind,
        /// Domains taken from the list.
        pub domains: u64,
        /// Rules that DNS filtering cannot express.
        pub skipped: u64,
        /// Unix time in seconds; 0 when never downloaded.
        pub updated: u64,
        pub bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<String>,
    }

    /// A well-known service that a policy can block.
    pub struct Service {
        /// For `services` of a policy.
        pub id: String,
        pub name: String,
        /// Its kind, such as `gaming` or `social_network`.
        pub group: String,
    }

    pub struct CheckRequest {
        pub domain: String,
        /// Client address, to apply that device's policy.
        #[serde(default)]
        pub client: Option<String>,
    }

    pub struct CheckResult {
        pub blocked: bool,
        pub policy: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<Reason>,
        /// The name whose addresses the client gets instead, because of safe search.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub safe_name: Option<String>,
    }

    /// A client seen recently, configured or not.
    pub struct SeenDevice {
        pub address: String,
        /// What the network or a `[[dns.record]]` calls the address. A device
        /// can claim any name, so this only helps people to recognize it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mac: Option<String>,
        /// Id of the matching configured device.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device: Option<String>,
        pub level: Level,
        /// Unix time in seconds.
        pub last_seen: u64,
        pub queries: u64,
        pub blocked: u64,
        /// Seconds until blocking resumes for the configured device alone; 0
        /// when it is not paused.
        #[serde(default)]
        pub paused_seconds: u64,
    }

    pub struct Interface {
        pub name: String,
        pub addresses: Vec<String>,
        pub loopback: bool,
        pub up: bool,
    }

    /// What the schedule of a policy says now.
    pub struct PolicyInEffect {
        pub policy: String,
        /// The policy that its devices have now: itself, or that of an open window.
        pub in_effect: String,
        /// Unix time in seconds at which that changes. Missing if it never does, or
        /// while the clock of the server is wrong.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub until: Option<u64>,
    }

    pub struct PauseRequest {
        /// 0 resumes blocking now.
        pub seconds: u64,
        /// Id of a configured device. Without it, this is for the whole network.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device: Option<String>,
    }

    /// Where blocking is paused now.
    pub struct Pauses {
        /// Seconds until blocking resumes for the network; 0 when not paused.
        pub seconds: u64,
        /// Devices with a pause of their own, seen or not.
        pub devices: Vec<DevicePause>,
    }

    pub struct DevicePause {
        /// Id of the configured device.
        pub device: String,
        /// Seconds until blocking resumes for it.
        pub seconds: u64,
    }

    #[derive(Default)]
    pub struct ProxyStatus {
        pub running: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<String>,
        pub pid: u32,
        pub resident: u64,
        pub connections: u32,
        pub inspected: u64,
        pub passed: u64,
        pub blocked: u64,
        pub rules: u64,
        /// Scriptlets available to `##+js()` rules.
        pub scriptlets: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ca: Option<CaStatus>,
        /// Pairs that are not inspected, and why.
        pub passthrough: Vec<PassthroughPair>,
        /// Pairs that refuse the certificate and are inspected all the same, as the policy
        /// of the device says. The app gets no connection.
        pub refused: Vec<PassthroughPair>,
        pub transparent: bool,
    }

    pub struct CaStatus {
        /// SHA-256 of the root certificate.
        pub fingerprint: String,
        /// Unix time in seconds.
        pub expires: u64,
        /// The root key was exported and removed from this machine.
        pub root_offline: bool,
        /// The CA is that of the paired instance, which holds the root key.
        #[serde(default)]
        pub joined: bool,
    }

    pub struct PassthroughPair {
        /// Device id, or the address of an unknown client.
        pub device: String,
        pub host: String,
        pub since: u64,
        pub reason: PassthroughReason,
    }

    pub struct ApiToken {
        pub id: String,
        pub name: String,
        pub created: u64,
        /// Absent when this version does not know the scope. Such a token is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<TokenScope>,
    }

    pub struct NewToken {
        pub name: String,
        #[serde(default)]
        pub scope: TokenScope,
    }

    pub struct CreatedToken {
        pub id: String,
        /// Shown once. Send as `Authorization: Bearer <token>`.
        pub token: String,
    }

    pub struct UpdateLists {
        /// Update only this list.
        #[serde(default)]
        pub id: Option<String>,
    }

    pub struct Empty {}
}

api_types! {
    /// What the first instance shows and the second one gets.
    pub struct PairCode {
        pub code: String,
        /// How long it can be used.
        pub seconds: u64,
    }

    pub struct PairRequest {
        /// The code that the first instance shows.
        pub code: String,
    }

    /// What paired instances tell each other about themselves.
    #[derive(Default)]
    pub struct PairHello {
        pub name: String,
        pub version: String,
        /// Where its panel listens, as address and port.
        pub panel: Vec<String>,
        /// The same for DNS.
        pub dns: Vec<String>,
        /// The same for the proxy, while it runs.
        #[serde(default)]
        pub proxy: Vec<String>,
        /// Fingerprint of the root certificate that its proxy uses.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ca: Option<String>,
        /// Bytes of memory in the machine; 0 if unknown.
        #[serde(default)]
        pub memory: u64,
        /// The addresses in `pair.addresses` that it could hold.
        #[serde(default)]
        pub can_hold: Vec<String>,
        /// Those that it holds, or tries to.
        #[serde(default)]
        pub holds: Vec<String>,
        /// Whether it has the addresses while both could hold them. Only the first
        /// instance says so, as the second may have older settings.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub is_preferred: Option<bool>,
    }

    pub struct PairKey {
        /// In PEM format.
        pub public_key: String,
    }

    /// Lets the second instance inspect for devices that trust the root
    /// certificate of the first. Both in PEM format.
    #[derive(Eq)]
    pub struct PairCertified {
        pub root: String,
        pub intermediate: String,
    }

    pub struct PairJoin {
        /// From the code, in base64.
        pub secret: String,
        pub hello: PairHello,
    }

    pub struct PairJoined {
        /// An API token with the scope `pair`.
        pub token: String,
    }

    pub struct PairSync {
        pub hello: PairHello,
        /// That of the shared settings in use, if they came from the first instance.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revision: Option<String>,
    }

    pub struct PairUpdate {
        pub hello: PairHello,
        /// Of the shared settings.
        pub revision: String,
        /// The configuration in TOML, if it has another revision. What belongs
        /// to the first instance alone is left at its defaults.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<String>,
        pub pauses: Pauses,
    }

    /// Whether this instance works together with another one.
    #[derive(Default)]
    pub struct PairStatus {
        pub role: PairRole,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub peer: Option<PairPeer>,
        /// The shared addresses at which this instance answers.
        #[serde(default)]
        pub holds: Vec<String>,
    }

    /// The other instance.
    pub struct PairPeer {
        pub hello: PairHello,
        /// Whether it was there a moment ago.
        pub reachable: bool,
        /// Seconds since then. Absent if not since the start.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub seen_seconds: Option<u64>,
        /// Why the second instance does not have the settings of the first.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub problem: Option<String>,
    }
}

api_enums! {
    /// Settings are changed on the first instance, and the second one takes them.
    pub enum PairRole {
        #[default]
        Alone,
        First,
        Second,
    }

    /// What an API token may do.
    pub enum TokenScope {
        /// Everything that the panel can.
        #[default]
        Full,
        /// Only read `/metrics`.
        Metrics,
        /// Only read the query log and its new entries.
        Log,
        /// Only what a paired instance needs. Pairing creates it.
        Pair,
    }

    pub enum LogExportState {
        /// There is no `log.export`.
        #[default]
        Off,
        /// The first attempt is under way.
        Connecting,
        /// Over UDP, this only means that entries are sent.
        Connected,
        /// It is tried again after a pause.
        Failed,
    }

    /// Why a pair is not inspected.
    pub enum PassthroughReason {
        /// The client refused our certificate. Kept until inspection is tried again.
        #[default]
        CertificateRefused,
        /// The site asks for a certificate that only the client has. Each connection asks
        /// again, so this is only remembered until the daemon restarts.
        ClientCertificate,
    }

    pub enum Outcome {
        #[default]
        Forwarded,
        Cached,
        /// Expired answer used because upstreams were slow or down.
        Stale,
        /// Answered from a record or a built-in name.
        Local,
        Blocked,
        Failed,
        Refused,
        /// Proxied without decryption.
        Passed,
        Inspected,
    }

    pub enum HealthState {
        #[default]
        Healthy,
        Degraded,
        Open,
        HalfOpen,
    }
}

impl TokenScope {
    /// Every scope but `full`.
    pub const LIMITED: [Self; 3] = [Self::Metrics, Self::Log, Self::Pair];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Metrics => "metrics",
            Self::Log => "log",
            Self::Pair => "pair",
        }
    }
}

impl std::fmt::Display for TokenScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_has_the_same_name_in_the_api_and_in_the_file() {
        for scope in [TokenScope::Full].into_iter().chain(TokenScope::LIMITED) {
            assert_eq!(serde_json::to_value(scope).unwrap(), scope.to_string());
        }
    }
}
