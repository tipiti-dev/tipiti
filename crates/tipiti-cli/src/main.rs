//! `tipiti`: talks to the daemon on this machine.

mod client;

use client::Client;
use serde_json::{Value, json};
use std::{path::PathBuf, process::ExitCode};

const USAGE: &str = "\
tipiti - control the Tipiti daemon on this machine

Usage: tipiti [--data <directory>] [--json] <command>

Commands:
  status                    Counters, listeners and warnings
  queries [count]           Latest queries
  blocked [count]           Latest blocked queries
  check <domain> [client]   Explain what happens to a domain
  pause <minutes>           Pause blocking
  resume                    Resume blocking
  lists                     Lists and their state
  update [list]             Download all lists, or one
  upstreams                 Health of the upstream servers
  flush                     Empty the DNS cache
  get [setting]             Show the configuration or one setting, such as dns.port
  set <setting> <value>     Change a setting; lists use JSON, such as '[\"lan\"]'
  reload                    Read the configuration file again
";

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("tipiti: {error}");
            ExitCode::FAILURE
        }
    }
}

fn default_data() -> PathBuf {
    if let Some(data) = std::env::var_os("TIPITI_DATA") {
        return data.into();
    }
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").map_or_else(|| "C:\\ProgramData".into(), PathBuf::from);
        return base.join("Tipiti").join("data");
    }
    "/var/lib/tipiti".into()
}

fn run(mut arguments: Vec<String>) -> Result<String, String> {
    let mut data = default_data();
    let mut raw = false;
    while let Some(first) = arguments.first().filter(|a| a.starts_with("--")).cloned() {
        arguments.remove(0);
        match first.as_str() {
            "--data" if !arguments.is_empty() => data = arguments.remove(0).into(),
            "--json" => raw = true,
            "--help" => return Ok(USAGE.into()),
            "--version" => return Ok(concat!("tipiti ", env!("CARGO_PKG_VERSION"), "\n").into()),
            other => return Err(format!("unexpected option: {other:?}; see tipiti --help")),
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
        ["resume"] => client.call("POST", "/pause", Some(&json!({ "seconds": 0 })))?,
        ["lists"] => client.call("GET", "/lists", None)?,
        ["update"] => client.call("POST", "/lists/update", Some(&json!({})))?,
        ["update", id] => client.call("POST", "/lists/update", Some(&json!({ "id": id })))?,
        ["upstreams"] => client.call("GET", "/upstreams", None)?,
        ["flush"] => client.call("POST", "/cache/flush", None)?,
        ["reload"] => client.call("POST", "/config/reload", None)?,
        ["get"] => client.call("GET", "/config", None)?["config"].take(),
        ["get", path] => {
            let mut document = client.call("GET", "/config", None)?;
            setting(&mut document["config"], path)?.take()
        }
        ["set", path, text] => {
            let mut document = client.call("GET", "/config", None)?;
            let target = setting(&mut document["config"], path)?;
            *target = parse_value(target, text);
            client.call("PUT", "/config", Some(&document))?
        }
        _ => return Err(format!("unknown command: {:?}; see tipiti --help", words.join(" "))),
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

/// Text settings take the argument as it is; everything else is JSON.
fn parse_value(current: &Value, text: &str) -> Value {
    if current.is_string() {
        return text.into();
    }
    serde_json::from_str(text).unwrap_or_else(|_| text.into())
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
        out + &format!(
            "{:<10} {:<6} {:<24} {} {rule}\n",
            text(&entry["outcome"]),
            text(&entry["kind"]),
            client,
            text(&entry["domain"])
        )
    })
}

fn show_check(check: &Value) -> String {
    let verdict = if check["blocked"] == true { "blocked" } else { "allowed" };
    let reason = match &check["reason"] {
        Value::Null => "no rule matches".into(),
        reason => {
            let lists: Vec<_> = items(&reason["lists"]).map(text).collect();
            format!("{} from {}", text(&reason["rule"]), lists.join(", "))
        }
    };
    format!("{verdict}: {reason} (policy {})\n", text(&check["policy"]))
}

fn show_lists(lists: &Value) -> String {
    items(lists).fold(String::new(), |out, list| {
        let state = match (list["error"].as_str(), list["enabled"] == true) {
            (_, false) => "disabled".into(),
            (Some(error), _) => format!("ERROR: {error}"),
            (None, _) => format!("{} domains, {} rules skipped", list["domains"], list["skipped"]),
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
    fn output_is_readable() {
        let check = json!({ "blocked": true, "policy": "default", "reason": { "lists": ["ads"], "rule": "||x.com^" } });
        assert_eq!(show_check(&check), "blocked: ||x.com^ from ads (policy default)\n");
        let status = json!({ "blocking": false, "paused_seconds": 30, "counters": { "queries": 4, "blocked": 1 },
            "memory": { "resident": 1048576 }, "blocked_domains": 5, "warnings": ["careful"], "listeners": [] });
        let shown = show_status(&status);
        assert!(
            shown.contains("paused for 30") && shown.contains("25.0%") && shown.contains("warning: careful"),
            "{shown}"
        );
    }

    #[test]
    fn a_missing_daemon_is_explained() {
        let error = run(vec!["--data".into(), "no-such-directory".into(), "status".into()]).unwrap_err();
        assert!(error.contains("local.json") && error.contains("tipitid"), "{error}");
        assert!(run(vec!["--nope".into()]).unwrap_err().contains("\"--nope\""));
    }
}
