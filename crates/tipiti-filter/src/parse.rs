//! Parsing of hosts files, plain domain lists, dnsmasq and Adblock syntax.

/// Which names a domain rule covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The domain and its subdomains.
    Suffix,
    Exact,
    /// Subdomains, but not the domain itself.
    Subdomains,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule<'a> {
    /// As written; compare case-insensitively.
    pub domain: &'a str,
    pub scope: Scope,
    pub allow: bool,
    pub important: bool,
}

impl Rule<'_> {
    /// Canonical text of the rule, shown as the reason for a decision.
    pub fn describe(domain: &str, scope: Scope, allow: bool, important: bool) -> String {
        let body = match scope {
            Scope::Suffix => format!("||{domain}^"),
            Scope::Exact => format!("|{domain}^"),
            Scope::Subdomains => format!("||*.{domain}^"),
        };
        format!("{}{body}{}", if allow { "@@" } else { "" }, if important { "$important" } else { "" })
    }
}

/// Names every hosts file maps for the machine itself.
const HOSTS_BOILERPLATE: [&str; 13] = [
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
    "loopback",
];

fn is_domain(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 253
        // An address is not a name, even though its characters are valid.
        && !text.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Has to grow when [`parse_line`] reads any line in another way, because sets
/// compiled earlier then no longer have the rules of their lists.
pub const PARSER_REVISION: u32 = 1;

/// Reports the domain rules of one line. Returns `false` when the line is a
/// rule that domain filtering cannot express, so callers can count it.
pub fn parse_line<'a>(line: &'a str, mut emit: impl FnMut(Rule<'a>)) -> bool {
    let line = line.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\u{feff}');
    let Some(&first) = line.as_bytes().first() else { return true };
    if first == b'!' || first == b'[' {
        return true;
    }
    // `##`, `#@#`, `#?#` and `#$#` start cosmetic rules; any other `#` is a comment.
    if first == b'#' {
        return !matches!(line.as_bytes().get(1), Some(b'#' | b'@' | b'?' | b'$'));
    }
    if line.starts_with("@@") || first == b'|' {
        return parse_adblock(line, emit);
    }
    for prefix in ["address=/", "local=/", "server=/"] {
        if let Some(rest) = line.strip_prefix(prefix) {
            let Some((domain, target)) = rest.split_once('/') else { return false };
            // A real target means "forward" or "resolve to", not "block".
            if !is_domain(domain) || !matches!(target, "" | "#" | "0.0.0.0" | "::" | "127.0.0.1") {
                return false;
            }
            emit(Rule { domain, scope: Scope::Suffix, allow: false, important: false });
            return true;
        }
    }

    let content = match line.find('#') {
        // `example.com##.ad` hides elements; it is not a comment.
        Some(at) if at > 0 && !line.as_bytes()[at - 1].is_ascii_whitespace() => return false,
        Some(at) => &line[..at],
        None => line,
    };
    let mut words = content.split_ascii_whitespace();
    let Some(word) = words.next() else { return true };
    if word.parse::<std::net::IpAddr>().is_ok() {
        let mut valid = true;
        for domain in words {
            if HOSTS_BOILERPLATE.contains(&domain) {
                continue;
            }
            if is_domain(domain) {
                emit(Rule { domain, scope: Scope::Exact, allow: false, important: false });
            } else {
                valid = false;
            }
        }
        return valid;
    }
    if words.next().is_some() {
        return false;
    }
    // Wildcard domain lists use `*.example.com` for the domain and everything below it.
    let (domain, scope) = match word.strip_prefix("*.") {
        Some(domain) => (domain, Scope::Suffix),
        None => (word, Scope::Exact),
    };
    if !domain.contains('.') || !is_domain(domain) {
        return false;
    }
    emit(Rule { domain, scope, allow: false, important: false });
    true
}

/// `||example.com^`, `example.com` or `0.0.0.0 example.com`, without options.
/// The core applies these to whole connections, so the URL engine leaves them
/// out. Both use this function, so they agree on which rules those are.
///
/// `-ad-banner.` and `-housead-` are URL patterns that only look like names.
/// A word such as `localhost` counts as a name, although the core ignores it:
/// as a pattern it would match in the middle of any URL.
pub fn is_domain_rule(line: &str) -> bool {
    let line = line.trim();
    let is_address = |text: &str| text.parse::<std::net::IpAddr>().is_ok();
    if let Some((address, _)) = line.split_once(char::is_whitespace) {
        return is_address(address);
    }
    if let Some(domain) = line.strip_prefix("||").and_then(|rest| rest.strip_suffix('^')) {
        return is_domain(domain);
    }
    let is_part_of_name = line.starts_with(['-', '_']) || line.ends_with(['-', '_']);
    is_address(line) || is_domain(line) && (line.contains('.') || !is_part_of_name)
}

fn parse_adblock<'a>(line: &'a str, mut emit: impl FnMut(Rule<'a>)) -> bool {
    let (allow, body) = match line.strip_prefix("@@") {
        Some(body) => (true, body),
        None => (false, line),
    };
    let (pattern, options) = body.split_once('$').unwrap_or((body, ""));
    let mut important = false;
    for option in options.split(',').filter(|o| !o.is_empty()) {
        match option {
            "important" => important = true,
            "all" | "document" | "doc" => {}
            // Options such as `third-party` depend on the request, which DNS cannot see.
            _ => return false,
        }
    }
    let (mut scope, domain) = match pattern.strip_prefix("||") {
        Some(rest) => (Scope::Suffix, rest),
        None => match pattern.strip_prefix('|') {
            Some(rest) => (Scope::Exact, rest),
            None => (Scope::Exact, pattern),
        },
    };
    let domain = domain.strip_suffix('|').unwrap_or(domain);
    // Without the separator, `||example.co` also matches `example.com`.
    let Some(domain) = domain.strip_suffix('^') else { return false };
    let domain = match domain.strip_prefix("*.") {
        Some(rest) => {
            scope = Scope::Subdomains;
            rest
        }
        None => domain,
    };
    if !is_domain(domain) {
        return false;
    }
    emit(Rule { domain, scope, allow, important });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> (bool, Vec<String>) {
        let mut rules = Vec::new();
        let understood =
            parse_line(line, |r| rules.push(Rule::describe(r.domain, r.scope, r.allow, r.important)));
        (understood, rules)
    }

    #[test]
    fn supported_syntaxes() {
        for (line, expected) in [
            ("||ads.example.com^", vec!["||ads.example.com^"]),
            ("  ||ads.example.com^$important \r", vec!["||ads.example.com^$important"]),
            ("@@||good.example.com^", vec!["@@||good.example.com^"]),
            ("@@|exact.example.com^|", vec!["@@|exact.example.com^"]),
            ("||*.sub.example.com^", vec!["||*.sub.example.com^"]),
            ("||zip^", vec!["||zip^"]),
            ("0.0.0.0 a.com b.com # note", vec!["|a.com^", "|b.com^"]),
            ("127.0.0.1\tlocalhost", vec![]),
            ("::1 ip6-localhost ip6-loopback", vec![]),
            ("tracker.example.net", vec!["|tracker.example.net^"]),
            ("*.wild.example.net", vec!["||wild.example.net^"]),
            ("address=/ads.example/0.0.0.0", vec!["||ads.example^"]),
            ("local=/ads.example/", vec!["||ads.example^"]),
            ("! comment", vec![]),
            ("# comment", vec![]),
            ("[Adblock Plus 2.0]", vec![]),
            ("", vec![]),
            ("\u{feff}! byte order mark", vec![]),
        ] {
            assert_eq!(parse(line), (true, expected.iter().map(|s| s.to_string()).collect()), "{line:?}");
        }
    }

    #[test]
    fn rules_dns_cannot_express_are_reported_and_never_guessed() {
        for line in [
            "||example.com^$third-party",
            "||example.com/ads/*",
            "||example.com",
            "||ad*.example.com^",
            "/banner[0-9]+/",
            "example.com##.ad",
            "##.ad",
            "#@#.ad",
            "-ad-banner.",
            "two words",
            "||exämple.com^",
            "server=/lan/192.168.1.1",
            "||1.2.3.4^",
            "nodot",
            "||^",
            "@@",
            "|",
        ] {
            assert_eq!(parse(line), (false, vec![]), "{line:?}");
        }
    }

    #[test]
    fn only_rules_for_whole_domains_are_domain_rules() {
        for (line, expected) in [
            ("||ads.example^", true),
            (" ||ads.example^\r\n", true),
            ("bare.example\n", true),
            ("0.0.0.0 hosts.example", true),
            ("::1\tlocalhost", true),
            ("||ads.example^$third-party", false),
            ("||ads.example", false),
            ("||ads.example/banner^", false),
            ("@@||good.example^", false),
            ("/banner.js", false),
            ("site.example##.ad", false),
            ("! comment", false),
            ("two words", false),
            ("\n", false),
            ("localhost", true),
            ("_dmarc.example.com", true),
            ("192.0.2.1", true),
            ("||192.0.2.1^", false),
            ("-ad-banner.", false),
            ("_ad_leaderboard.", false),
            ("-housead-", false),
        ] {
            let received = is_domain_rule(line);
            assert_eq!(received, expected, "{line:?} is a domain rule: {received} | expected: {expected}");
        }
    }
}
