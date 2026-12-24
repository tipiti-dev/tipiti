//! Request and response bodies of the HTTP API.

use crate::config::{Config, ConfigIssue, Level, ListKind, Profile};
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
        pub quic: bool,
        /// Transparent mode needs Linux, nftables and a daemon started as root.
        pub transparent: bool,
        /// The CA key is out of reach of the DNS process.
        pub isolated_ca: bool,
        pub mac_matching: bool,
        pub platform: String,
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
        /// Send as `X-Tipiti-CSRF` with every request that changes something.
        pub csrf: String,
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
        /// Memory available on this machine; 0 when unknown.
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

    /// Why a domain was blocked or allowed.
    pub struct Reason {
        /// List ids; `custom` for the user's own rules and `policy:<name>` for policy domains.
        pub lists: Vec<String>,
        pub rule: String,
    }

    pub struct ConfigDocument {
        /// Changes with every edit; send it back to avoid overwriting someone else's.
        pub revision: String,
        pub config: Config,
        /// Built-in defaults, for reset controls.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<Config>,
    }

    pub struct RawConfig {
        pub revision: String,
        pub toml: String,
    }

    pub struct Applied {
        pub revision: String,
        /// Settings that were saved but could not take full effect.
        pub warnings: Vec<String>,
    }

    pub struct UpstreamStatus {
        pub pool: String,
        pub url: String,
        pub state: HealthState,
        /// Smoothed answer time in microseconds; 0 before the first answer.
        pub latency_us: u32,
        /// Time that 95% of recent answers beat.
        pub p95_us: u32,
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
    }

    /// A client seen recently, configured or not.
    pub struct SeenDevice {
        pub address: String,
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
    }

    pub struct Interface {
        pub name: String,
        pub addresses: Vec<String>,
        pub loopback: bool,
        pub up: bool,
    }

    pub struct PauseRequest {
        /// 0 resumes blocking now.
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
        /// Pairs that stopped being inspected after repeated handshake failures.
        pub passthrough: Vec<PassthroughPair>,
        pub transparent: bool,
    }

    pub struct CaStatus {
        /// SHA-256 of the root certificate.
        pub fingerprint: String,
        /// Unix time in seconds.
        pub expires: u64,
        pub intermediate_expires: u64,
        /// The root key was exported and removed from this machine.
        pub root_offline: bool,
    }

    pub struct PassthroughPair {
        /// Device id, or the address of an unknown client.
        pub device: String,
        pub host: String,
        pub since: u64,
    }

    pub struct ApiToken {
        pub id: String,
        pub name: String,
        pub created: u64,
    }

    pub struct NewToken {
        pub name: String,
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

api_enums! {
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
