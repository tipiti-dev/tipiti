//! `ampulex`: talks to the daemon on this machine.

mod client;

use client::Client;
use serde_json::{Value, json};
use std::{io::Write, process::ExitCode};

const USAGE: &str = "\
ampulex - control the Ampulex daemon on this machine

Usage: ampulex [--data <directory>] [--json] <command>

Commands:
  status                    Counters, listeners and warnings
  queries [count]           Latest queries
  blocked [count]           Latest blocked queries
  check <domain> [client]   Explain what happens to a domain
  pause <minutes> [device]  Pause blocking, for the network or the device with this id
  resume [device]           Resume blocking
  lists                     Lists and their state
  update [list]             Download all lists, or one
  upstreams                 Health of the upstream servers
  flush                     Empty the DNS cache
  get [setting]             Show the configuration or one setting, such as dns.port
  set <setting> <value>     Change a setting; lists use JSON, such as '[\"lan\"]'
  unset <setting>           Clear an optional setting, such as device.0.level
  reload                    Read the configuration file again
  pair                      The instance that works together with this one
  pair code                 Show a code, to let another instance follow this one
  pair <code>               Take filters, policies and devices from the instance with that code
  unpair                    End the pairing; both keep their settings
";

fn main() -> ExitCode {
    let result = run(std::env::args().skip(1).collect());
    match result.and_then(|text| write_output(&mut std::io::stdout().lock(), &text)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ampulex: {error}");
            ExitCode::FAILURE
        }
    }
}

/// A reader that stops early, as in `| head`, is no failure.
fn write_output(out: &mut impl Write, text: &str) -> Result<(), String> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => {
            Err(format!("cannot write the output: {error}"))
        }
        _ => Ok(()),
    }
}

fn run(mut arguments: Vec<String>) -> Result<String, String> {
    let mut data = ampulex_protocol::paths::default_data();
    let mut raw = false;
    while let Some(first) = arguments.first().filter(|a| a.starts_with("--")).cloned() {
        arguments.remove(0);
        match first.as_str() {
            "--data" if !arguments.is_empty() => data = arguments.remove(0).into(),
            "--json" => raw = true,
            "--help" => return Ok(USAGE.into()),
            "--version" => return Ok(concat!("ampulex ", env!("CARGO_PKG_VERSION"), "\n").into()),
            other => return Err(format!("unexpected option: {other:?}; see ampulex --help")),
        }
    }
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    if matches!(words[..], [] | ["help"]) {
        return Ok(USAGE.into());
    }
    let client = Client::open(&data)?;
    let value = match words[..] {
        ["status"] => client.call("GET", "/status", None)?,
        ["queries"] => client.call("GET", "/queries?limit=20", None)?,
        ["queries", count] => client.call("GET", &format!("/queries?limit={}", number(count)?), None)?,
        ["blocked"] => client.call("GET", "/queries?limit=20&outcome=blocked", None)?,
        ["blocked", count] => {
            client.call("GET", &format!("/queries?limit={}&outcome=blocked", number(count)?), None)?
        }
        ["check", domain] => client.call("POST", "/check", Some(&json!({ "domain": domain })))?,
        ["check", domain, from] => {
            client.call("POST", "/check", Some(&json!({ "domain": domain, "client": from })))?
        }
        ["pause", minutes] => {
            client.call("POST", "/pause", Some(&json!({ "seconds": number(minutes)?.saturating_mul(60) })))?
        }
        ["pause", minutes, device] => {
            let pause = json!({ "seconds": number(minutes)?.saturating_mul(60), "device": device });
            client.call("POST", "/pause", Some(&pause))?
        }
        ["resume", device] => {
            client.call("POST", "/pause", Some(&json!({ "seconds": 0, "device": device })))?
        }
        ["resume"] => client.call("POST", "/pause", Some(&json!({ "seconds": 0 })))?,
        ["lists"] => client.call("GET", "/lists", None)?,
        ["update"] => client.call("POST", "/lists/update", Some(&json!({})))?,
        ["update", id] => client.call("POST", "/lists/update", Some(&json!({ "id": id })))?,
        ["upstreams"] => client.call("GET", "/upstreams", None)?,
        ["flush"] => client.call("POST", "/cache/flush", None)?,
        ["reload"] => client.call("POST", "/config/reload", None)?,
        ["pair"] => client.call("GET", "/pair", None)?,
        ["pair", "code"] => client.call("POST", "/pair/code", None)?,
        ["pair", code] => client.call("POST", "/pair", Some(&json!({ "code": code })))?,
        ["unpair"] => client.call("DELETE", "/pair", None)?,
        ["get"] => client.call("GET", "/config", None)?["config"].take(),
        ["get", path] => {
            let mut document = client.call("GET", "/config", None)?;
            setting(&mut document["config"], path)?.take()
        }
        ["set", path, text] => {
            let mut document = client.call("GET", "/config", None)?;
            assign(&mut document["config"], path, text)?;
            client.call("PUT", "/config", Some(&document)).map_err(|e| explain_set(path, text, &e))?
        }
        ["unset", path] => {
            let mut document = client.call("GET", "/config", None)?;
            unset(&mut document["config"], path)?;
            client.call("PUT", "/config", Some(&document))?
        }
        _ => return Err(format!("unknown command: {:?}; see ampulex --help", words.join(" "))),
    };
    let pretty = |v: &Value| serde_json::to_string_pretty(v).unwrap_or_default() + "\n";
    if raw {
        return Ok(pretty(&value));
    }
    Ok(match words[0] {
        "status" => show_status(&value),
        "queries" | "blocked" => show_queries(&value),
        "check" => show_check(&value),
        "lists" => show_lists(&value),
        "upstreams" => show_upstreams(&value),
        "pair" => show_pair(&value),
        "get" => value.as_str().map_or_else(|| pretty(&value), |text| format!("{text}\n")),
        _ => value["warnings"].as_array().map_or_else(
            || "ok\n".into(),
            |w| {
                w.iter()
                    .fold("ok\n".into(), |text, w| text + "warning: " + w.as_str().unwrap_or_default() + "\n")
            },
        ),
    })
}

fn show_pair(value: &Value) -> String {
    if let Some(code) = value["code"].as_str() {
        let minutes = value["seconds"].as_u64().unwrap_or_default() / 60;
        return format!(
            "{code}\n\nWithin {minutes} minutes, run this on the other machine: ampulex pair <code>\n"
        );
    }
    let (peer, text) = (&value["peer"], |v: &Value| v.as_str().unwrap_or_default().to_owned());
    let meaning = match value["role"].as_str() {
        Some("first") => "takes its settings from this instance",
        Some("second") => "has the settings for both",
        _ => return "not paired\n".into(),
    };
    let state = if peer["reachable"] == true { "connected" } else { "no answer" };
    let mut shown = format!("{} {meaning} ({state})\n", text(&peer["hello"]["name"]));
    for (label, key) in [("panel", "panel"), ("dns", "dns")] {
        let addresses: Vec<_> = peer["hello"][key].as_array().into_iter().flatten().map(text).collect();
        if !addresses.is_empty() {
            shown += &format!("{label:<6} {}\n", addresses.join(", "));
        }
    }
    if let Some(problem) = peer["problem"].as_str() {
        shown += &format!("warning: {problem}\n");
    }
    shown
}

fn number(text: &str) -> Result<u64, String> {
    text.parse().map_err(|_| format!("invalid number: {text:?}"))
}

/// Finds `dns.port` or `dns.pool.0.name` in the configuration.
fn setting<'a>(config: &'a mut Value, path: &str) -> Result<&'a mut Value, String> {
    let mut value = config;
    for part in path.split('.') {
        value = match value {
            Value::Array(items) => part.parse::<usize>().ok().and_then(|n| items.get_mut(n)),
            Value::Object(map) => map.get_mut(part),
            _ => None,
        }
        .ok_or_else(|| format!("no such setting: {path:?}"))?;
    }
    Ok(value)
}

/// Changes one setting to what the argument says.
fn assign(config: &mut Value, path: &str, text: &str) -> Result<(), String> {
    add_unset(config, path);
    let target = setting(config, path)?;
    *target = parse_value(target, text);
    Ok(())
}

/// An empty value of the type of an optional setting, or nothing when `path`
/// is not one.
fn empty_optional(path: &str) -> Option<Value> {
    match path.split('.').collect::<Vec<_>>()[..] {
        ["dns", "pool" | "route", _, "fallback"] | ["device", _, "level"] | ["filter", "list", _, "name"] => {
            Some(json!(""))
        }
        ["policy", _, "block_mode" | "log_queries" | "youtube" | "pool"] => Some(json!("")),
        ["policy", _, "block_ipv6" | "block_private_relay"] => Some(json!(false)),
        ["log", "export"] => Some(json!({ "url": "" })),
        ["dns", "pool", _, "upstreams", _, "addresses"] | ["policy", _, "lists"] => Some(json!([])),
        _ => None,
    }
}

/// Clears an optional setting. One that is unset already stays so.
fn unset(config: &mut Value, path: &str) -> Result<(), String> {
    if empty_optional(path).is_none() {
        setting(config, path)?;
        return Err(format!("cannot unset {path}: it always has a value"));
    }
    let (table, name) = path.rsplit_once('.').unwrap_or_default();
    if let Value::Object(table) = setting(config, table).map_err(|_| format!("no such setting: {path:?}"))? {
        table.remove(name);
    }
    Ok(())
}

/// The daemon leaves out an optional setting while it is unset. This puts it
/// there, empty, so that it can be set. So can what is in an optional table.
fn add_unset(config: &mut Value, path: &str) {
    if let Some((table, _)) = path.rsplit_once('.') {
        add_unset(config, table);
    }
    let Some(empty) = empty_optional(path) else { return };
    let Some((table, name)) = path.rsplit_once('.') else { return };
    if let Ok(Value::Object(table)) = setting(config, table) {
        table.entry(name).or_insert(empty);
    }
}

/// Text settings take the argument as it is; everything else is JSON.
fn parse_value(current: &Value, text: &str) -> Value {
    if current.is_string() {
        return text.into();
    }
    serde_json::from_str(text).unwrap_or_else(|_| text.into())
}

/// The daemon reads the whole configuration as JSON, so it reports a value of
/// the wrong type by its place in a text that the user never saw.
fn explain_set(path: &str, text: &str, error: &str) -> String {
    let Some(reason) = error.strip_prefix("invalid JSON: ") else { return error.into() };
    let reason = reason.split_once(" at line ").map_or(reason, |(reason, _)| reason);
    format!("cannot set {path} to {text:?}: {reason}")
}

fn text(value: &Value) -> String {
    value.as_str().map_or_else(|| value.to_string(), str::to_owned)
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn show_status(status: &Value) -> String {
    let counters = &status["counters"];
    let queries = counters["queries"].as_u64().unwrap_or(0);
    let blocked = counters["blocked"].as_u64().unwrap_or(0);
    let blocking = match (status["blocking"] == true, status["paused_seconds"].as_u64().unwrap_or(0)) {
        (true, _) => "on".into(),
        (false, 0) => "off".into(),
        (false, seconds) => format!("paused for {seconds} more seconds"),
    };
    let mut out = format!(
        "Blocking:  {blocking}\nDomains:   {}\nQueries:   {queries} ({blocked} blocked, {:.1}%)\nMemory:    {:.1} MiB\n",
        status["blocked_domains"],
        blocked as f64 * 100.0 / queries.max(1) as f64,
        status["memory"]["resident"].as_f64().unwrap_or(0.0) / 1_048_576.0,
    );
    for listener in items(&status["listeners"]) {
        let error = listener["error"].as_str().map(|e| format!("  FAILED: {e}")).unwrap_or_default();
        out += &format!("{:<11}{}{error}\n", text(&listener["service"]), text(&listener["address"]));
    }
    items(&status["warnings"]).fold(out, |out, warning| out + "warning: " + &text(warning) + "\n")
}

fn show_queries(page: &Value) -> String {
    // Oldest first reads naturally in a terminal.
    let entries: Vec<_> = items(&page["entries"]).collect();
    entries.iter().rev().fold(String::new(), |out, entry| {
        let client = entry["device"].as_str().or(entry["client"].as_str()).unwrap_or_default();
        let rule = entry["reason"]["rule"].as_str().unwrap_or_default();
        let service = service_source(&entry["reason"]).map(|s| format!(" ({s})")).unwrap_or_default();
        out + &format!(
            "{}  {:<10} {:<6} {:<24} {} {rule}{service}\n",
            utc(entry["time"].as_u64().unwrap_or(0)),
            text(&entry["outcome"]),
            text(&entry["kind"]),
            client,
            text(&entry["domain"])
        )
    })
}

/// "YouTube, for policy kids", if a policy blocks a service with the rule.
fn service_source(reason: &Value) -> Option<String> {
    let lists: Vec<_> = items(&reason["lists"]).filter_map(Value::as_str).collect();
    let services: Vec<_> = lists.iter().filter_map(|id| id.strip_prefix("service:")).collect();
    let policy = lists.iter().find_map(|id| id.strip_prefix("policy:"))?;
    (!services.is_empty()).then(|| format!("{}, for policy {policy}", services.join(", ")))
}

/// Date and time of a moment in milliseconds since 1970. The command has no
/// time zone database, so it says UTC.
fn utc(unix_ms: u64) -> String {
    let seconds = unix_ms / 1000;
    let (days, second) = (seconds / 86_400, seconds % 86_400);
    // Howard Hinnant's algorithm, for years from 1970. It counts from 1 March
    // of the year 0, so that the leap day ends a year.
    let days = days + 719_468;
    let (era, of_era) = (days / 146_097, days % 146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year}-{month:02}-{day:02} {:02}:{:02}:{:02}Z", second / 3600, second / 60 % 60, second % 60)
}

fn show_check(check: &Value) -> String {
    let verdict = if check["blocked"] == true { "blocked" } else { "allowed" };
    let reason = match &check["reason"] {
        Value::Null => "no rule matches".into(),
        reason => {
            let lists: Vec<_> = items(&reason["lists"]).map(text).collect();
            let source = service_source(reason).unwrap_or_else(|| lists.join(", "));
            format!("{} from {source}", text(&reason["rule"]))
        }
    };
    format!("{verdict}: {reason} (policy {})\n", text(&check["policy"]))
}

fn show_lists(lists: &Value) -> String {
    items(lists).fold(String::new(), |out, list| {
        let state = match (list["error"].as_str(), list["enabled"] == true) {
            (_, false) => "disabled".into(),
            (Some(error), _) if list["updated"] == 0 => format!("ERROR: {error}"),
            (error, _) => {
                let warning = error.map(|e| format!("; last update FAILED: {e}")).unwrap_or_default();
                format!("{} domains, {} rules skipped{warning}", list["domains"], list["skipped"])
            }
        };
        out + &format!("{:<24} {state}\n", text(&list["id"]))
    })
}

fn show_upstreams(upstreams: &Value) -> String {
    items(upstreams).fold(String::new(), |out, upstream| {
        let latency = upstream["latency_us"].as_f64().unwrap_or(0.0) / 1000.0;
        let error = upstream["last_error"].as_str().map(|e| format!("  last error: {e}")).unwrap_or_default();
        out + &format!(
            "{:<10} {:<44} {:<10} {latency:>7.1} ms  {} queries{error}\n",
            text(&upstream["pool"]),
            text(&upstream["url"]),
            text(&upstream["state"]),
            upstream["queries"],
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_found_by_path_and_keep_their_type() {
        let mut config = json!({ "dns": { "port": 53, "bind": ["lan"], "pool": [{ "name": "main" }] } });
        assert_eq!(*setting(&mut config, "dns.pool.0.name").unwrap(), "main");
        assert!(setting(&mut config, "dns.prot").unwrap_err().contains("\"dns.prot\""));
        assert_eq!(parse_value(&json!(53), "5353"), json!(5353));
        assert_eq!(parse_value(&json!("8MiB"), "4"), json!("4"));
        assert_eq!(parse_value(&json!(["lan"]), "[\"all\"]"), json!(["all"]));
    }

    #[test]
    fn a_pairing_is_shown_with_what_to_do_next() {
        let code = show_pair(&json!({ "code": "abc", "seconds": 600 }));
        assert!(code.starts_with("abc\n") && code.contains("Within 10 minutes"), "{code}");
        assert_eq!(show_pair(&json!({ "role": "alone" })), "not paired\n");
        let hello = json!({ "name": "router", "panel": [], "dns": ["10.0.0.1:53", "[fd00::1]:53"] });
        let peer = json!({ "hello": hello, "reachable": true, "problem": "too old" });
        assert_eq!(
            show_pair(&json!({ "role": "second", "peer": peer })),
            "router has the settings for both (connected)\n\
             dns    10.0.0.1:53, [fd00::1]:53\n\
             warning: too old\n"
        );
        let peer = json!({ "hello": { "name": "mini", "panel": ["10.0.0.2:8053"] }, "reachable": false });
        assert_eq!(
            show_pair(&json!({ "role": "first", "peer": peer })),
            "mini takes its settings from this instance (no answer)\npanel  10.0.0.2:8053\n"
        );
    }

    #[test]
    fn unset_optional_settings_can_be_set() {
        use ampulex_protocol::Config;
        let unset_config: Config = serde_json::from_value(json!({
            "dns": {
                "pool": [{ "name": "main", "upstreams": [{ "url": "tls://dns.example" }] }],
                "route": [{ "domains": ["lan"], "pool": "main" }],
            },
            "filter": { "list": [{ "id": "ads", "url": "https://lists.example/ads" }] },
            "policy": [{ "name": "kids" }],
            "device": [{ "id": "tv", "name": "TV", "match": ["10.0.0.9"], "policy": "default" }],
        }))
        .unwrap();
        for (path, text, expected) in [
            ("device.0.level", "inspect", json!("inspect")),
            ("dns.pool.0.fallback", "other", json!("other")),
            ("dns.route.0.fallback", "none", json!("none")),
            ("filter.list.0.name", "2024", json!("2024")),
            ("policy.0.block_ipv6", "true", json!(true)),
            ("policy.0.block_mode", "nxdomain", json!("nxdomain")),
            ("policy.0.block_private_relay", "false", json!(false)),
            ("policy.0.log_queries", "off", json!("off")),
            ("policy.0.lists", "[\"ads\"]", json!(["ads"])),
            ("policy.0.youtube", "moderate", json!("moderate")),
            ("policy.0.pool", "family", json!("family")),
            ("dns.pool.0.upstreams.0.addresses", "[\"10.0.0.1\"]", json!(["10.0.0.1"])),
            ("log.export", "{\"url\":\"tcp://10.0.0.1\"}", json!({ "url": "tcp://10.0.0.1" })),
        ] {
            let mut config = serde_json::to_value(&unset_config).unwrap();
            assert!(setting(&mut config, path).is_err(), "{path} is left out while unset");
            assign(&mut config, path, text).unwrap();
            assert_eq!(*setting(&mut config, path).unwrap(), expected, "{path}");
            // The name is one that the daemon knows.
            serde_json::from_value::<Config>(config.clone()).unwrap_or_else(|e| panic!("{path}: {e}"));
            unset(&mut config, path).unwrap();
            assert_eq!(config, serde_json::to_value(&unset_config).unwrap(), "{path} is unset again");
        }
        let mut config = serde_json::to_value(&unset_config).unwrap();
        assign(&mut config, "log.export.url", "tcp://10.0.0.1").unwrap();
        assert_eq!(
            config["log"]["export"],
            json!({ "url": "tcp://10.0.0.1" }),
            "a setting in an unset table"
        );
        let mut config = serde_json::to_value(&unset_config).unwrap();
        for typo in
            ["device.0.levle", "device.1.level", "dns.pool.0.fallbak", "devices.0.level", "log.exprt.url"]
        {
            let error = assign(&mut config, typo, "inspect").unwrap_err();
            assert_eq!(error, format!("no such setting: {typo:?}"));
            assert_eq!(unset(&mut config, typo).unwrap_err(), format!("no such setting: {typo:?}"));
        }
        assert_eq!(
            unset(&mut config, "dns.port").unwrap_err(),
            "cannot unset dns.port: it always has a value"
        );
        assert_eq!(config, serde_json::to_value(&unset_config).unwrap(), "a typo changes nothing");
    }

    /// An output that refuses every byte.
    struct FakeFailingOutput(std::io::ErrorKind);

    impl Write for FakeFailingOutput {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(self.0.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_a_closed_pipe_is_no_failure() {
        use std::io::ErrorKind;
        assert_eq!(write_output(&mut FakeFailingOutput(ErrorKind::BrokenPipe), "text"), Ok(()));
        let error = write_output(&mut FakeFailingOutput(ErrorKind::StorageFull), "text").unwrap_err();
        assert!(error.contains("cannot write the output"), "{error}");
    }

    #[test]
    fn output_is_readable() {
        let check = json!({ "blocked": true, "policy": "default", "reason": { "lists": ["ads"], "rule": "||x.com^" } });
        assert_eq!(show_check(&check), "blocked: ||x.com^ from ads (policy default)\n");
        let reason = json!({ "lists": ["policy:kids", "service:YouTube"], "rule": "||youtube.com^" });
        let check = json!({ "blocked": true, "policy": "kids", "reason": reason });
        let expected = "blocked: ||youtube.com^ from YouTube, for policy kids (policy kids)\n";
        assert_eq!(show_check(&check), expected);
        let page = json!({ "entries": [{ "time": 0, "domain": "youtube.com", "reason": reason }] });
        let shown = show_queries(&page);
        assert!(shown.ends_with("youtube.com ||youtube.com^ (YouTube, for policy kids)\n"), "{shown}");
        for other in [json!(["policy:kids"]), json!(["ads"]), json!(null)] {
            assert_eq!(service_source(&json!({ "lists": other })), None, "{other}");
        }
        let status = json!({ "blocking": false, "paused_seconds": 30, "counters": { "queries": 4, "blocked": 1 },
            "memory": { "resident": 1048576 }, "blocked_domains": 5, "warnings": ["careful"], "listeners": [] });
        let shown = show_status(&status);
        assert!(
            shown.contains("paused for 30") && shown.contains("25.0%") && shown.contains("warning: careful"),
            "{shown}"
        );
    }

    #[test]
    fn queries_show_when_they_came() {
        let page = json!({ "entries": [{ "time": 1_830_000_000_123_u64, "outcome": "blocked", "kind": "A",
            "client": "10.0.0.2", "domain": "x.com" }] });
        assert!(show_queries(&page).starts_with("2027-12-28 13:20:00Z  blocked "), "{}", show_queries(&page));
        for (unix_ms, expected) in [
            (0, "1970-01-01 00:00:00Z"),
            (951_827_696_000, "2000-02-29 12:34:56Z"),
            (4_107_542_399_999, "2100-02-28 23:59:59Z"),
            (4_107_542_400_000, "2100-03-01 00:00:00Z"),
        ] {
            assert_eq!(utc(unix_ms), expected, "{unix_ms}");
        }
    }

    #[test]
    fn a_list_that_was_not_updated_still_counts() {
        let list = |updated: u64| {
            json!([{ "id": "ads", "enabled": true, "domains": 7, "skipped": 2, "updated": updated,
                "error": "HTTP status 404 Not Found" }])
        };
        let old = show_lists(&list(1_798_000_000));
        assert!(old.contains("7 domains") && old.contains("last update FAILED: HTTP status 404"), "{old}");
        let never = show_lists(&list(0));
        assert!(never.contains("ERROR: HTTP status 404") && !never.contains("domains"), "{never}");
    }

    #[test]
    fn a_refused_value_is_reported_with_its_setting() {
        let error = "invalid JSON: invalid value: integer `99999`, expected u16 at line 1 column 634";
        assert_eq!(
            explain_set("dns.port", "99999", error),
            "cannot set dns.port to \"99999\": invalid value: integer `99999`, expected u16"
        );
        let other = "dns.bind: cannot listen on 10.0.0.9:53";
        assert_eq!(explain_set("dns.bind", "[]", other), other, "messages that name the setting");
    }

    #[test]
    fn a_missing_daemon_is_explained() {
        let error = run(vec!["--data".into(), "no-such-directory".into(), "status".into()]).unwrap_err();
        assert!(error.contains("local.json") && error.contains("ampulexd"), "{error}");
        assert!(run(vec!["--nope".into()]).unwrap_err().contains("\"--nope\""));
    }
}
