//! The text format of Prometheus. Clients, devices and names never become
//! labels: they would make many series and take the browsing history elsewhere.

use crate::journal::{DURATION_STEPS, DnsTotals, Durations};
use ampulex_protocol::api::{
    HealthState, LimitUse, ListStatus, LogExportState, LogExportStatus, ProxyStatus, UpstreamStatus,
};
use std::fmt::{Display, Write as _};

/// What the daemon knows at the moment when somebody asks.
pub struct Snapshot {
    pub dns: DnsTotals,
    pub upstreams: Vec<UpstreamStatus>,
    pub lists: Vec<ListStatus>,
    pub limits: Vec<LimitUse>,
    /// `None` while the proxy is off.
    pub proxy: Option<ProxyStatus>,
    /// Its state is `Off` without a log server.
    pub log_export: LogExportStatus,
    pub blocking: bool,
    /// Resident memory in bytes; 0 when unknown.
    pub resident: u64,
    /// Unix time in seconds.
    pub started: u64,
}

#[derive(Default)]
struct Text(String);

impl Text {
    /// Begins a metric. Its samples follow, before the next metric begins.
    fn metric(&mut self, name: &str, kind: &str, help: &str) {
        let _ = write!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}\n");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: &dyn Display) {
        self.0.push_str(name);
        for (n, (label, text)) in labels.iter().enumerate() {
            let text = text.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
            let _ = write!(self.0, "{}{label}=\"{text}\"", if n == 0 { '{' } else { ',' });
        }
        let end = if labels.is_empty() { "" } else { "}" };
        let _ = writeln!(self.0, "{end} {value}");
    }

    /// A metric with one sample and no labels.
    fn single(&mut self, name: &str, kind: &str, help: &str, value: &dyn Display) {
        self.metric(name, kind, help);
        self.sample(name, &[], value);
    }
}

fn seconds(micros: u64) -> f64 {
    micros as f64 / 1e6
}

/// Without the path, where some providers put an account id.
fn without_path(url: &str) -> &str {
    let host = url.find("://").map_or(0, |at| at + 3);
    url[host..].find('/').map_or(url, |end| &url[..host + end])
}

/// The labels of upstreams. Those of a pool that look the same without their
/// paths get a number. A hash of the path would let others guess a short id.
fn upstream_names(upstreams: &[UpstreamStatus]) -> Vec<String> {
    let is_same = |a: &UpstreamStatus, b: &UpstreamStatus| {
        a.pool == b.pool && without_path(&a.url) == without_path(&b.url)
    };
    let name = |(n, upstream): (usize, &UpstreamStatus)| {
        let name = without_path(&upstream.url);
        match upstreams[..n].iter().filter(|earlier| is_same(earlier, upstream)).count() {
            0 => name.to_owned(),
            earlier => format!("{name} #{}", earlier + 1),
        }
    };
    upstreams.iter().enumerate().map(name).collect()
}

fn write_dns(text: &mut Text, dns: &DnsTotals) {
    let outcomes: [(&str, &Durations); 5] = [
        ("blocked", &dns.blocked),
        ("cached", &dns.cached),
        ("forwarded", &dns.forwarded),
        ("local", &dns.local),
        ("failed", &dns.failed),
    ];
    text.metric("ampulex_dns_queries_total", "counter", "DNS queries by how they were answered.");
    for (outcome, durations) in outcomes {
        text.sample("ampulex_dns_queries_total", &[("outcome", outcome)], &durations.count());
    }
    let help = "DNS queries refused by rate limits, access rules or a full queue.";
    text.single("ampulex_dns_refused_total", "counter", help, &dns.refused);
    text.metric("ampulex_dns_duration_seconds", "histogram", "Time to answer a DNS query.");
    for (outcome, durations) in outcomes {
        let mut count = 0;
        for (step, answers) in durations.steps.iter().enumerate() {
            count += answers;
            let longest = DURATION_STEPS.get(step);
            let longest = longest.map_or("+Inf".into(), |&us| seconds(us.into()).to_string());
            let labels = [("outcome", outcome), ("le", longest.as_str())];
            text.sample("ampulex_dns_duration_seconds_bucket", &labels, &count);
        }
        let labels = [("outcome", outcome)];
        text.sample("ampulex_dns_duration_seconds_sum", &labels, &seconds(durations.sum_us));
        text.sample("ampulex_dns_duration_seconds_count", &labels, &count);
    }
}

fn write_upstreams(text: &mut Text, upstreams: &[UpstreamStatus]) {
    let names = upstream_names(upstreams);
    type Value = fn(&UpstreamStatus) -> u64;
    let metrics: [(&str, &str, &str, Value); 3] = [
        ("ampulex_upstream_queries_total", "counter", "Queries sent to an upstream.", |u| u.queries),
        (
            "ampulex_upstream_failures_total",
            "counter",
            "Queries and health checks that an upstream did not answer usefully.",
            |u| u.failures,
        ),
        (
            "ampulex_upstream_healthy",
            "gauge",
            "Whether an upstream is in use; 0 after repeated failures, until a check succeeds.",
            |u| matches!(u.state, HealthState::Healthy | HealthState::Degraded).into(),
        ),
    ];
    for (metric, kind, help, value) in metrics {
        text.metric(metric, kind, help);
        for (upstream, name) in upstreams.iter().zip(&names) {
            text.sample(metric, &[("pool", &upstream.pool), ("upstream", name)], &value(upstream));
        }
    }
}

fn write_lists(text: &mut Text, lists: &[ListStatus]) {
    type Value = fn(&ListStatus) -> u64;
    let metrics: [(&str, &str, Value); 3] = [
        ("ampulex_list_domains", "Domains taken from an enabled list.", |list| list.domains),
        (
            "ampulex_list_updated_timestamp_seconds",
            "Unix time of the last download of a list; 0 before the first.",
            |list| list.updated,
        ),
        ("ampulex_list_failed", "Whether the last update of a list failed.", |list| {
            list.error.is_some().into()
        }),
    ];
    for (metric, help, value) in metrics {
        text.metric(metric, "gauge", help);
        for list in lists.iter().filter(|list| list.enabled) {
            text.sample(metric, &[("list", &list.id)], &value(list));
        }
    }
}

fn write_limits(text: &mut Text, limits: &[LimitUse]) {
    text.metric("ampulex_limit_used", "gauge", "What is in use of a limit, in bytes or as a number.");
    for limit in limits {
        text.sample("ampulex_limit_used", &[("setting", &limit.path)], &limit.used);
    }
    text.metric("ampulex_limit", "gauge", "The limit in the configuration, in bytes or as a number.");
    for limit in limits {
        text.sample("ampulex_limit", &[("setting", &limit.path)], &limit.limit);
    }
}

fn write_proxy(text: &mut Text, proxy: &ProxyStatus) {
    let help = "Connections that are open in the proxy.";
    text.single("ampulex_proxy_connections", "gauge", help, &proxy.connections);
    for (name, help, total) in [
        ("ampulex_proxy_inspected_total", "Connections that the proxy inspected.", proxy.inspected),
        ("ampulex_proxy_passed_total", "Connections that the proxy passed on unchanged.", proxy.passed),
        ("ampulex_proxy_blocked_total", "Connections and requests that the proxy blocked.", proxy.blocked),
    ] {
        text.single(name, "counter", help, &total);
    }
}

fn write_log_export(text: &mut Text, export: &LogExportStatus) {
    let help = "Whether the log server can be reached. Over UDP, whether entries are sent.";
    let is_connected = export.state == LogExportState::Connected;
    text.single("ampulex_log_export_connected", "gauge", help, &u8::from(is_connected));
    let help = "Entries sent to the log server.";
    text.single("ampulex_log_export_sent_total", "counter", help, &export.sent);
    let help = "Entries that the log server did not get, because too many waited or sending them failed.";
    text.single("ampulex_log_export_dropped_total", "counter", help, &export.dropped);
}

pub fn render(snapshot: &Snapshot) -> String {
    let mut text = Text::default();
    write_dns(&mut text, &snapshot.dns);
    write_upstreams(&mut text, &snapshot.upstreams);
    write_lists(&mut text, &snapshot.lists);
    write_limits(&mut text, &snapshot.limits);
    if let Some(proxy) = &snapshot.proxy {
        write_proxy(&mut text, proxy);
    }
    if snapshot.log_export.state != LogExportState::Off {
        write_log_export(&mut text, &snapshot.log_export);
    }
    if snapshot.resident > 0 {
        let help = "Resident memory of the DNS process.";
        text.single("ampulex_resident_memory_bytes", "gauge", help, &snapshot.resident);
    }
    let help = "Whether blocking is on and not paused.";
    text.single("ampulex_blocking", "gauge", help, &u8::from(snapshot.blocking));
    let help = "Unix time of the start of the daemon.";
    text.single("ampulex_start_time_seconds", "gauge", help, &snapshot.started);
    text.metric("ampulex_build_info", "gauge", "Always 1, with the version as a label.");
    text.sample("ampulex_build_info", &[("version", env!("CARGO_PKG_VERSION"))], &1);
    text.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampulex_protocol::config::ListKind;
    use std::collections::{BTreeMap, BTreeSet, HashSet};

    fn upstream(pool: &str, url: &str, state: HealthState) -> UpstreamStatus {
        UpstreamStatus {
            pool: pool.into(),
            url: url.into(),
            state,
            latency_us: 1,
            queries: 7,
            failures: 2,
            last_error: Some("secret-error".into()),
        }
    }

    fn list(id: &str, enabled: bool, error: Option<&str>) -> ListStatus {
        ListStatus {
            id: id.into(),
            name: "secret-name".into(),
            url: "https://lists.example/secret-list".into(),
            enabled,
            kind: ListKind::default(),
            domains: 10,
            skipped: 0,
            updated: 1_700_000_000,
            bytes: 1,
            error: error.map(Into::into),
        }
    }

    fn snapshot() -> Snapshot {
        let mut forwarded = Durations { sum_us: 3_250_000, ..Durations::default() };
        (forwarded.steps[0], forwarded.steps[3], forwarded.steps[12]) = (1, 2, 1);
        Snapshot {
            dns: DnsTotals { forwarded, refused: 4, ..DnsTotals::default() },
            upstreams: vec![
                upstream("main", "https://dns.example/secret-a", HealthState::Healthy),
                upstream("main", "https://dns.example/secret-b", HealthState::Open),
                upstream("other", "https://dns.example/secret-a", HealthState::Degraded),
                upstream("other", "[2001:db8::1]:5353", HealthState::HalfOpen),
                upstream("a\"b\\c\nd", "192.0.2.1", HealthState::Healthy),
            ],
            lists: vec![list("ads", true, None), list("old", true, Some("404")), list("off", false, None)],
            limits: vec![LimitUse { path: "limits.inflight".into(), used: 3, limit: 1024 }],
            proxy: Some(ProxyStatus { connections: 2, inspected: 5, ..ProxyStatus::default() }),
            log_export: LogExportStatus {
                state: LogExportState::Connected,
                sent: 8,
                dropped: 3,
                ..LogExportStatus::default()
            },
            blocking: true,
            resident: 1 << 20,
            started: 1_700_000_000,
        }
    }

    /// Checks the structure as a scraper does and returns the value of each series.
    fn parse(text: &str) -> BTreeMap<&str, f64> {
        let (mut series, mut names) = (BTreeMap::new(), HashSet::new());
        let (mut name, mut kind) = ("", "");
        assert!(text.ends_with('\n'), "expected: a line feed at the end");
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if let Some(help) = line.strip_prefix("# HELP ") {
                name = help.split(' ').next().unwrap();
                assert!(names.insert(name), "{name} begins twice");
                let prefix = format!("# TYPE {name} ");
                let next = lines.next().unwrap_or_default();
                kind = next.strip_prefix(&prefix).unwrap_or_else(|| panic!("{next:?} | expected: {prefix}"));
                assert_eq!(kind == "counter", name.ends_with("_total"), "the suffix of {name}, a {kind}");
                continue;
            }
            let (key, value) = line.rsplit_once(' ').unwrap();
            let metric = key.split('{').next().unwrap();
            let suffix = metric.strip_prefix(name).unwrap_or_else(|| panic!("{line:?} is not of {name}"));
            let suffixes: &[_] = if kind == "histogram" { &["_bucket", "_sum", "_count"] } else { &[""] };
            assert!(suffixes.contains(&suffix), "{line:?} in a {kind}");
            assert!(series.insert(key, value.parse().unwrap()).is_none(), "{key} appears twice");
        }
        series
    }

    #[test]
    fn every_series_is_well_formed_and_appears_once() {
        let text = render(&snapshot());
        let series = parse(&text);
        for (key, expected) in [
            ("ampulex_dns_queries_total{outcome=\"forwarded\"}", 4.0),
            ("ampulex_dns_queries_total{outcome=\"blocked\"}", 0.0),
            ("ampulex_dns_refused_total", 4.0),
            ("ampulex_dns_duration_seconds_bucket{outcome=\"forwarded\",le=\"0.0001\"}", 1.0),
            ("ampulex_dns_duration_seconds_bucket{outcome=\"forwarded\",le=\"0.001\"}", 1.0),
            ("ampulex_dns_duration_seconds_bucket{outcome=\"forwarded\",le=\"0.005\"}", 3.0),
            ("ampulex_dns_duration_seconds_bucket{outcome=\"forwarded\",le=\"2.5\"}", 3.0),
            ("ampulex_dns_duration_seconds_bucket{outcome=\"forwarded\",le=\"+Inf\"}", 4.0),
            ("ampulex_dns_duration_seconds_sum{outcome=\"forwarded\"}", 3.25),
            ("ampulex_dns_duration_seconds_count{outcome=\"forwarded\"}", 4.0),
            ("ampulex_list_failed{list=\"ads\"}", 0.0),
            ("ampulex_list_failed{list=\"old\"}", 1.0),
            ("ampulex_limit_used{setting=\"limits.inflight\"}", 3.0),
            ("ampulex_limit{setting=\"limits.inflight\"}", 1024.0),
            ("ampulex_proxy_inspected_total", 5.0),
            ("ampulex_log_export_connected", 1.0),
            ("ampulex_log_export_sent_total", 8.0),
            ("ampulex_log_export_dropped_total", 3.0),
            ("ampulex_resident_memory_bytes", 1_048_576.0),
            ("ampulex_blocking", 1.0),
            (concat!("ampulex_build_info{version=\"", env!("CARGO_PKG_VERSION"), "\"}"), 1.0),
        ] {
            assert_eq!(series.get(key), Some(&expected), "{key} in:\n{text}");
        }
        assert!(!text.contains("list=\"off\""), "a list that is off");
    }

    #[test]
    fn upstreams_are_told_apart_without_their_paths() {
        let text = render(&snapshot());
        let healthy: Vec<_> = text.lines().filter(|l| l.starts_with("ampulex_upstream_healthy{")).collect();
        assert_eq!(
            healthy,
            [
                r#"ampulex_upstream_healthy{pool="main",upstream="https://dns.example"} 1"#,
                r#"ampulex_upstream_healthy{pool="main",upstream="https://dns.example #2"} 0"#,
                r#"ampulex_upstream_healthy{pool="other",upstream="https://dns.example"} 1"#,
                r#"ampulex_upstream_healthy{pool="other",upstream="[2001:db8::1]:5353"} 0"#,
                r#"ampulex_upstream_healthy{pool="a\"b\\c\nd",upstream="192.0.2.1"} 1"#,
            ]
        );
        assert!(!text.contains("secret"), "{text}");
    }

    #[test]
    fn the_dashboard_uses_only_metrics_that_exist() {
        let text = render(&snapshot());
        let series = parse(&text);
        let metrics: HashSet<_> = series.into_keys().filter_map(|key| key.split('{').next()).collect();
        let dashboard: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/grafana-dashboard.json")).unwrap();
        let mut used = 0;
        for panel in dashboard["panels"].as_array().unwrap() {
            for target in panel["targets"].as_array().unwrap() {
                let words =
                    target["expr"].as_str().unwrap().split(|c: char| !c.is_alphanumeric() && c != '_');
                for name in words.filter(|word| word.starts_with("ampulex_")) {
                    assert!(metrics.contains(name), "unknown metric: {name} | in panel {}", panel["title"]);
                    used += 1;
                }
            }
        }
        assert!(used >= 10, "found {used} metrics in the dashboard");
    }

    /// A new label has to be added here, and must not name a client, a device or a domain.
    #[test]
    fn labels_name_nobody() {
        let text = render(&snapshot());
        let labels: BTreeSet<_> = parse(&text)
            .into_keys()
            .filter_map(|key| key.split_once('{'))
            .flat_map(|(_, labels)| labels.split("\",").filter_map(|label| label.split("=\"").next()))
            .collect();
        let expected = ["le", "list", "outcome", "pool", "setting", "upstream", "version"];
        assert_eq!(labels.into_iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn what_is_off_or_unknown_is_left_out() {
        let log_export = LogExportStatus::default();
        let text = render(&Snapshot { proxy: None, resident: 0, log_export, ..snapshot() });
        for name in ["ampulex_proxy_", "ampulex_resident", "ampulex_log_export"] {
            assert!(!text.contains(name), "expected: nothing about {name} | received: {text}");
        }
    }
}
