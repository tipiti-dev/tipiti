//! URL and cosmetic rules, backed by Brave's `adblock` engine. It needs tens
//! of megabytes with common lists, so only the proxy process loads it.

use crate::is_domain_rule;
use adblock::{
    Engine,
    engine::RegexDiscardPolicy,
    lists::{FilterSet, ParseOptions},
    request::Request,
    resources::{MimeType, PermissionMask, Resource, ResourceType},
};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use memmap2::Mmap;
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use xxhash_rust::xxh3::xxh3_64;

/// Decision for one HTTP request.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Check {
    /// The rule that blocks the request.
    pub blocked_by: Option<String>,
    /// A `data:` URL that replaces the blocked response.
    pub replacement: Option<String>,
    /// The same URL without tracking parameters.
    pub cleaned_url: Option<String>,
}

/// What a page needs before it is shown.
#[derive(Debug, Default)]
pub struct PageRules {
    pub hide: Vec<String>,
    pub script: String,
    /// Selectors that generic rules must leave alone.
    pub exceptions: HashSet<String>,
    /// Whether to look for generic rules by the classes and ids on the page.
    pub generic: bool,
}

/// A script that `##+js()` rules can call: one function, whose parameters are
/// the arguments of the rule.
#[derive(Clone, Copy, Debug)]
pub struct Scriptlet {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub source: &'static str,
}

pub struct UrlEngine {
    engine: Engine,
    /// Set by every question that can compile a pattern.
    is_used: AtomicBool,
    /// Rules in use.
    pub rules: u64,
    /// Scriptlets and redirect bodies available to rules.
    pub scriptlets: usize,
}

/// A rule with `*` or `^` is compiled when a URL needs it, and then takes 13 to
/// 18 KiB. The engine keeps it until nothing has used it for `UNUSED`, and
/// looks for such patterns once per `CLEANUP`. With a shorter time, browsing
/// compiles the same patterns again and again.
const UNUSED: Duration = Duration::from_secs(180);
const CLEANUP: Duration = Duration::from_secs(30);
/// Longest time a pattern stays after its last use, if
/// [`UrlEngine::discard_unused_patterns`] is called every second.
pub const PATTERNS_KEPT: Duration = Duration::from_secs(UNUSED.as_secs() + CLEANUP.as_secs() + 2);

/// Identifies what compiled rules were made from.
pub type RulesKey = [u8; 32];

/// The end of a file with compiled rules: the key, the number of rules and a
/// checksum of both. The engine has its own checksum.
const TRAILER: usize = size_of::<RulesKey>() + 8 + 8;

/// The engine's part of a mapped file.
struct MappedRules(Mmap);

impl AsRef<[u8]> for MappedRules {
    fn as_ref(&self) -> &[u8] {
        &self.0[..self.0.len().saturating_sub(TRAILER)]
    }
}

fn is_rule(line: &str) -> bool {
    let line = line.trim();
    !line.is_empty() && !line.starts_with(['!', '[']) && (!line.starts_with('#') || line.starts_with("##"))
}

impl UrlEngine {
    /// `lists` are list texts. `extra` is a JSON array of more scriptlets and
    /// redirect bodies in the format of the `adblock` crate; its entries
    /// replace built-in ones with the same name.
    ///
    /// Rules that only name a domain are left out. The core applies them to
    /// whole connections, and they are most of the memory of a DNS list.
    pub fn new(
        lists: impl IntoIterator<Item = String>,
        scriptlets: impl IntoIterator<Item = Scriptlet>,
        extra: Option<&str>,
    ) -> Self {
        // Debug information is what lets the panel name the rule.
        let mut set = FilterSet::new(true);
        let mut rules = 0;
        for list in lists {
            let mut kept = String::with_capacity(list.len() / 4);
            for line in list.lines().filter(|line| !is_domain_rule(line)) {
                kept.push_str(line);
                kept.push('\n');
                rules += u64::from(is_rule(line));
            }
            drop(list);
            set.add_filter_list(kept, ParseOptions::default());
        }
        Self::with_resources(Engine::new_with_filter_set(set), rules, scriptlets, extra)
    }

    /// The compiled rules as the content of a file for [`open`](Self::open).
    /// `key` stands for everything they were made from.
    pub fn to_file(&self, key: &RulesKey) -> Vec<u8> {
        let mut bytes = self.engine.serialize();
        bytes.reserve_exact(TRAILER);
        let trailer = bytes.len();
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(&self.rules.to_le_bytes());
        let checksum = xxh3_64(&bytes[trailer..]);
        bytes.extend_from_slice(&checksum.to_le_bytes());
        bytes
    }

    /// Maps a file made by [`to_file`](Self::to_file), so that the rules are
    /// not on the heap. `None` means that the file is not for `key`, and an
    /// error that it is damaged. Scriptlets are not part of the file.
    ///
    /// # Safety
    ///
    /// The file must come from `to_file`, and nobody may change it while the
    /// engine exists. The engine follows offsets in the file without checking
    /// them. Checksums find damage, but whoever can write the file can also
    /// write a matching checksum.
    pub unsafe fn open(
        path: &Path,
        key: &RulesKey,
        scriptlets: impl IntoIterator<Item = Scriptlet>,
        extra: Option<&str>,
    ) -> io::Result<Option<Self>> {
        let mut file = File::open(path)?;
        let mut trailer = [0; TRAILER];
        file.seek(SeekFrom::End(-(TRAILER as i64)))?;
        file.read_exact(&mut trailer)?;
        let (content, checksum) = trailer.split_at(TRAILER - 8);
        if checksum != xxh3_64(content).to_le_bytes() {
            return Err(io::Error::other("bad checksum of the trailer"));
        }
        let (found, rules) = content.split_at(key.len());
        if found != key {
            return Ok(None);
        }
        let rules = u64::from_le_bytes(rules.as_chunks().0[0]);
        // A disk that fails while mapped memory is read ends the process, and
        // would do so again after every restart. Here it is only an error.
        file.rewind()?;
        io::copy(&mut file, &mut io::sink())?;
        // SAFETY: the caller promises that the file does not change.
        let map = unsafe { Mmap::map(&file) }?;
        let mut engine = Engine::default();
        // SAFETY: as above, and the caller promises that the content is ours.
        unsafe { engine.deserialize_from_owner(MappedRules(map)) }.map_err(io::Error::other)?;
        Ok(Some(Self::with_resources(engine, rules, scriptlets, extra)))
    }

    fn with_resources(
        mut engine: Engine,
        rules: u64,
        scriptlets: impl IntoIterator<Item = Scriptlet>,
        extra: Option<&str>,
    ) -> Self {
        let mut resources: Vec<Resource> =
            extra.and_then(|json| serde_json::from_str(json).ok()).unwrap_or_default();
        for scriptlet in scriptlets {
            if resources.iter().any(|r| r.name == scriptlet.name) {
                continue;
            }
            resources.push(Resource {
                name: scriptlet.name.into(),
                aliases: scriptlet.aliases.iter().map(ToString::to_string).collect(),
                kind: ResourceType::Mime(MimeType::ApplicationJavascript),
                content: BASE64_STANDARD.encode(scriptlet.source),
                dependencies: Vec::new(),
                permission: PermissionMask::default(),
            });
        }
        let scriptlets = resources.len();
        engine.use_resources(resources);
        let engine = Self { engine, is_used: AtomicBool::new(false), rules, scriptlets };
        engine.discard_patterns(UNUSED, CLEANUP);
        engine
    }

    /// Whether anybody asked something since the last call.
    pub fn take_used(&self) -> bool {
        self.is_used.load(Ordering::Relaxed) && self.is_used.swap(false, Ordering::Relaxed)
    }

    /// Frees compiled patterns that were not used for a while. The engine does
    /// this only when it is asked something, so after the last request it would
    /// keep them.
    pub fn discard_unused_patterns(&self) {
        self.discard_patterns(UNUSED, CLEANUP);
    }

    /// Setting the policy also applies the one before. Unlike a request, it
    /// looks at no rule, so it cannot keep a pattern in use.
    fn discard_patterns(&self, discard_unused_time: Duration, cleanup_interval: Duration) {
        self.engine.set_regex_discard_policy(RegexDiscardPolicy { cleanup_interval, discard_unused_time });
    }

    /// `kind` is a request type such as `script` or `document`.
    pub fn check(&self, url: &str, source: &str, kind: &str, method: &str) -> Check {
        self.is_used.store(true, Ordering::Relaxed);
        let Ok(request) = Request::new(url, source, kind, method) else { return Check::default() };
        let result = self.engine.check_network_request(&request);
        if !result.should_block() {
            return Check { cleaned_url: result.rewritten_url, ..Check::default() };
        }
        let rule = result.filter.and_then(|f| f.raw_line).unwrap_or_else(|| "URL rule".into());
        Check { blocked_by: Some(rule), replacement: result.redirect, cleaned_url: None }
    }

    /// Extra Content-Security-Policy directives that rules ask for.
    pub fn content_security_policy(&self, url: &str) -> Option<String> {
        self.is_used.store(true, Ordering::Relaxed);
        let request = Request::new(url, url, "document", "get").ok()?;
        self.engine.get_csp_directives(&request)
    }

    pub fn page(&self, url: &str) -> PageRules {
        self.is_used.store(true, Ordering::Relaxed);
        let rules = self.engine.url_cosmetic_resources(url);
        let mut hide: Vec<_> = rules.hide_selectors.into_iter().collect();
        hide.sort_unstable();
        PageRules {
            hide,
            script: rules.injected_script,
            exceptions: rules.exceptions,
            generic: !rules.generichide,
        }
    }

    pub fn generic_selectors(
        &self,
        classes: impl IntoIterator<Item = impl AsRef<str>>,
        ids: impl IntoIterator<Item = impl AsRef<str>>,
        exceptions: &HashSet<String>,
    ) -> Vec<String> {
        self.engine.hidden_class_id_selectors(classes, ids, exceptions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "||ads.example^$script\n/banner/*$image\n@@||ads.example/allowed^\nshop.example##.promo\n##.generic-ad\n\
                        shop.example##+js(mark, x)\n@@||quiet.example^$generichide\n*$removeparam=utm_source";
    const MARK: Scriptlet =
        Scriptlet { name: "mark.js", aliases: &["m.js"], source: "function mark(a) { window.mark = a; }" };

    fn engine() -> UrlEngine {
        let engine = UrlEngine::new([LIST.to_owned()], [MARK], Some("not json"));
        assert_eq!(engine.scriptlets, 1);
        engine
    }

    /// EasyList has many of these, and the core cannot express them.
    #[test]
    fn patterns_that_look_like_names_reach_the_engine() {
        for (rule, url) in [
            ("-ad-banner.", "https://cdn.example/top-ad-banner.js"),
            ("_ad_leaderboard.", "https://cdn.example/x_ad_leaderboard.js"),
            ("-housead-", "https://cdn.example/a-housead-b.js"),
            ("||192.0.2.1^", "https://192.0.2.1/x.js"),
        ] {
            let engine = UrlEngine::new([rule.to_owned()], [], None);
            let blocked_by = engine.check(url, "https://site.example/", "script", "get").blocked_by;
            assert_eq!(
                blocked_by.as_deref(),
                Some(rule),
                "{url} is blocked by {blocked_by:?} | expected: {rule}"
            );
        }
    }

    #[test]
    fn rules_for_whole_domains_are_left_to_the_core() {
        let list = "! comment\n||ads.example^\nbare.example\n0.0.0.0 hosts.example\n::1 localhost\n\
                    ||ads.example^$third-party\n@@||good.example^\n/banner.js\nsite.example##.ad\n";
        let engine = UrlEngine::new([list.to_owned()], [], None);
        assert_eq!(engine.rules, 4);
        let is_blocked =
            |url| engine.check(url, "https://site.example/", "script", "get").blocked_by.is_some();
        assert!(is_blocked("https://ads.example/x.js"), "the rule with an option");
        assert!(is_blocked("https://cdn.example/banner.js"));
        assert!(!is_blocked("https://good.example/banner.js"));
        // As a URL pattern, a bare name would match in the middle of any URL.
        assert!(!is_blocked("https://cdn.example/?from=bare.example"));
    }

    /// Opens `bytes` as a file of rules for `key`.
    fn open(name: &str, bytes: &[u8], key: &RulesKey) -> io::Result<Option<UrlEngine>> {
        let path = std::env::temp_dir().join(format!("tipiti-rules-{name}-{}", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        // SAFETY: this test alone uses the file, and damage does not get past
        // the checksums.
        let engine = unsafe { UrlEngine::open(&path, key, [MARK], None) };
        // Windows refuses while the file is mapped.
        let _ = std::fs::remove_file(path);
        engine
    }

    #[test]
    fn mapped_rules_answer_like_built_ones() {
        let built = engine();
        let mapped = open("same", &built.to_file(&[7; 32]), &[7; 32]).unwrap().expect("rules for the key");
        assert_eq!((mapped.rules, mapped.scriptlets), (built.rules, built.scriptlets));
        for (url, kind) in [
            ("https://ads.example/a.js", "script"),
            ("https://ads.example/allowed", "script"),
            ("https://cdn.example/banner/1.png", "image"),
            ("https://cdn.example/?a=1&utm_source=x", "document"),
            ("https://cdn.example/fine", "image"),
        ] {
            let check = |engine: &UrlEngine| engine.check(url, "https://shop.example/", kind, "GET");
            assert_eq!(check(&mapped), check(&built), "{url}");
        }
        let page = |engine: &UrlEngine, url| {
            let page = engine.page(url);
            let generic = engine.generic_selectors(["generic-ad", "other"], ["id"], &page.exceptions);
            (page.hide, page.script, page.generic, generic)
        };
        for url in ["https://shop.example/", "https://quiet.example/"] {
            assert_eq!(page(&mapped, url), page(&built, url), "{url}");
        }
    }

    #[test]
    fn rules_for_other_inputs_and_damaged_files_are_not_used() {
        let good = engine().to_file(&[7; 32]);
        assert!(open("other", &good, &[8; 32]).unwrap().is_none(), "rules for another key were used");
        let last = good.len() - 1;
        for at in [0, 40, good.len() / 2, last - TRAILER, last - 40, last - 10, last] {
            let mut damaged = good.clone();
            damaged[at] ^= 1;
            let result = open("damaged", &damaged, &[7; 32]);
            assert!(result.is_err(), "byte {at} of {} is damaged | expected: an error", good.len());
        }
        for length in [0, 10, TRAILER, good.len() / 2, last] {
            let result = open("short", &good[..length], &[7; 32]);
            assert!(result.is_err(), "{length} of {} bytes | expected: an error", good.len());
        }
    }

    #[test]
    fn network_rules() {
        let engine = engine();
        let check = |url, kind| engine.check(url, "https://shop.example/", kind, "GET");
        assert_eq!(
            check("https://ads.example/a.js", "script").blocked_by.as_deref(),
            Some("||ads.example^$script")
        );
        assert_eq!(check("https://ads.example/allowed", "script"), Check::default());
        assert!(check("https://cdn.example/banner/1.png", "image").blocked_by.is_some());
        assert_eq!(check("https://cdn.example/banner/1.js", "script"), Check::default());
        let cleaned = check("https://cdn.example/?a=1&utm_source=x", "document").cleaned_url;
        assert_eq!(cleaned.as_deref(), Some("https://cdn.example/?a=1"));
        assert_eq!(engine.check("not a url", "", "script", "GET"), Check::default());
    }

    #[test]
    fn unused_patterns_are_freed_without_a_request() {
        // Rules without a word apply to every URL, so any request would use them.
        let list = "/ad*x^\n*a*b^$csp=sandbox\n@@*a*b^$generichide\n";
        let engine = UrlEngine::new([list.to_owned()], [], None);
        assert!(!engine.take_used(), "nobody has asked anything");
        let ask = || {
            assert!(engine.check("https://a.example/adxx/b/", "", "script", "get").blocked_by.is_some());
            assert!(engine.content_security_policy("https://a.example/b/").is_some());
            assert!(!engine.page("https://a.example/b/").generic);
        };
        let compiled = || {
            let patterns = engine.engine.get_debug_info().regex_debug_info.regex_data;
            patterns.iter().filter(|pattern| pattern.regex.is_some()).count()
        };
        ask();
        assert!(engine.take_used() && !engine.take_used(), "the use is reported once");
        assert_eq!(compiled(), 3, "each rule needs a pattern");
        engine.discard_unused_patterns();
        assert_eq!(compiled(), 3, "patterns in use were freed");

        // The next call applies this policy.
        engine.discard_patterns(Duration::from_millis(1), Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        engine.discard_unused_patterns();
        assert_eq!(compiled(), 0, "unused patterns stay compiled");
        assert!(!engine.take_used(), "freeing patterns counts as use");
        ask();
        assert_eq!(compiled(), 3, "patterns are compiled again when needed");
    }

    #[test]
    fn page_rules() {
        let engine = engine();
        let page = engine.page("https://shop.example/");
        assert_eq!(page.hide, [".promo"]);
        assert!(page.script.contains("mark(\"x\")"), "{}", page.script);
        assert_eq!(
            engine.generic_selectors(["generic-ad", "other"], ["id"], &page.exceptions),
            [".generic-ad"]
        );
        assert!(page.generic && !engine.page("https://quiet.example/").generic);
    }
}
