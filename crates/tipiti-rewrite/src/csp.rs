//! Edits a Content-Security-Policy just enough for one injected style, one
//! injected script and one request path.

/// What the injected elements need.
#[derive(Clone, Copy, Debug)]
pub struct Allowance<'a> {
    pub nonce: &'a str,
    /// Absolute URL that the page script calls.
    pub connect: &'a str,
}

/// Rewrites a header or `<meta>` value, which may hold several policies.
pub fn adjust(policies: &str, allow: Allowance<'_>) -> String {
    policies.split(',').map(|policy| adjust_one(policy, allow)).collect::<Vec<_>>().join(",")
}

fn adjust_one(policy: &str, allow: Allowance<'_>) -> String {
    let mut directives: Vec<(String, Vec<String>)> = Vec::new();
    for directive in policy.split(';') {
        let mut words = directive.split_ascii_whitespace();
        let Some(name) = words.next() else { continue };
        let name = name.to_ascii_lowercase();
        // Browsers ignore repeated directives, so the first one counts.
        if !directives.iter().any(|(known, _)| *known == name) {
            directives.push((name, words.map(str::to_owned).collect()));
        }
    }
    let nonce = format!("'nonce-{}'", allow.nonce);
    extend(&mut directives, &["script-src-elem", "script-src"], &nonce, true);
    extend(&mut directives, &["style-src-elem", "style-src"], &nonce, true);
    extend(&mut directives, &["connect-src"], allow.connect, false);
    let render = |(name, values): &(String, Vec<String>)| {
        if values.is_empty() { name.clone() } else { format!("{name} {}", values.join(" ")) }
    };
    directives.iter().map(render).collect::<Vec<_>>().join("; ")
}

/// Adds `source` to the directive that governs a resource. `names` go from
/// most to least specific; `default-src` comes after them.
fn extend(directives: &mut Vec<(String, Vec<String>)>, names: &[&str], source: &str, inline: bool) {
    let position = names.iter().find_map(|name| directives.iter().position(|(known, _)| known == name));
    let index = match position {
        Some(index) => index,
        None => {
            // Copying `default-src` keeps the exception out of other resource types.
            let Some((_, defaults)) = directives.iter().find(|(name, _)| name == "default-src") else {
                return;
            };
            let copy = (names[names.len() - 1].to_owned(), defaults.clone());
            directives.push(copy);
            directives.len() - 1
        }
    };
    let sources = &mut directives[index].1;
    let has = |wanted: &str| sources.iter().any(|s| s.eq_ignore_ascii_case(wanted));
    let is_strict = sources.iter().any(|s| {
        let s = s.to_ascii_lowercase();
        ["'nonce-", "'sha256-", "'sha384-", "'sha512-"].iter().any(|p| s.starts_with(p))
            || s == "'strict-dynamic'"
    });
    // Inline code is already allowed, and adding a nonce would forbid the page's own.
    if inline && has("'unsafe-inline'") && !is_strict {
        return;
    }
    sources.retain(|s| !s.eq_ignore_ascii_case("'none'"));
    sources.push(source.to_owned());
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALLOW: Allowance<'_> = Allowance { nonce: "N", connect: "https://a.example/x" };

    #[test]
    fn exceptions_are_narrow() {
        for (policy, expected) in [
            // Nothing restricts scripts, styles or requests.
            ("frame-ancestors 'self'", "frame-ancestors 'self'"),
            (
                "script-src 'self'; style-src 'none'; img-src *",
                "script-src 'self' 'nonce-N'; style-src 'nonce-N'; img-src *",
            ),
            (
                "default-src 'self'",
                "default-src 'self'; script-src 'self' 'nonce-N'; style-src 'self' 'nonce-N'; connect-src 'self' https://a.example/x",
            ),
            ("script-src-elem a.com; script-src b.com", "script-src-elem a.com 'nonce-N'; script-src b.com"),
            ("script-src 'unsafe-inline' *", "script-src 'unsafe-inline' *"),
            ("script-src 'unsafe-inline' 'nonce-Z'", "script-src 'unsafe-inline' 'nonce-Z' 'nonce-N'"),
            ("connect-src 'none'", "connect-src https://a.example/x"),
            ("upgrade-insecure-requests;;", "upgrade-insecure-requests"),
            ("", ""),
        ] {
            assert_eq!(adjust(policy, ALLOW), expected, "{policy:?}");
        }
    }

    #[test]
    fn each_policy_of_a_combined_header_is_adjusted() {
        assert_eq!(
            adjust("script-src 'self', script-src a.com", ALLOW),
            "script-src 'self' 'nonce-N',script-src a.com 'nonce-N'"
        );
    }
}
