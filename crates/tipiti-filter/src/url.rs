//! URL and cosmetic rules, backed by Brave's `adblock` engine. It needs tens
//! of megabytes with common lists, so only the proxy process loads it.

use crate::is_domain_rule;
use adblock::{
    Engine,
    engine::RegexDiscardPolicy,
    lists::{FilterSet, ParseOptions},
    request::Request,
    resources::{
        InMemoryResourceStorage, MimeType, PermissionMask, Resource, ResourceImpl, ResourceStorageBackend,
        ResourceType,
    },
};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use memmap2::Mmap;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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

/// Rules for requests and rules for page elements are in engines of their own.
/// So a build needs memory for only one kind at a time.
pub struct UrlEngine {
    /// Also has the rules that make exceptions for page elements.
    network: Engine,
    cosmetic: Engine,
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

/// The end of a file with compiled rules: the key, the number of rules, the
/// length of the first engine and a checksum of all that. The engines have
/// checksums of their own.
const TRAILER: usize = size_of::<RulesKey>() + 3 * size_of::<u64>();

/// The engine copies rules to the heap that start anywhere else.
const ALIGNMENT: usize = 8;

/// The part of a file or of memory that belongs to one engine.
struct Part<T>(Arc<T>, Range<usize>);

impl<T: AsRef<[u8]>> AsRef<[u8]> for Part<T> {
    fn as_ref(&self) -> &[u8] {
        (*self.0).as_ref().get(self.1.clone()).unwrap_or_default()
    }
}

/// Scriptlets and redirect bodies for both engines.
struct Resources(Arc<InMemoryResourceStorage>);

impl ResourceStorageBackend for Resources {
    fn get_resource(&self, name: &str) -> Option<ResourceImpl> {
        self.0.get_resource(name)
    }
}

/// Where the first `#` of a cosmetic rule is; `None` for every other line. The
/// `adblock` crate decides in the same way, but does not offer it.
fn cosmetic_separator(line: &str) -> Option<usize> {
    if line.starts_with('|') || line.starts_with("@@|") {
        return None;
    }
    let at = line.find('#')?;
    line.as_bytes()[at + 1..].iter().take(4).any(|byte| *byte == b'#').then_some(at)
}

/// The rules of all lists, sorted by the engine that needs them. Lists arrive
/// in parts, so that they are never in memory as a whole.
///
/// Rules that only name a domain are left out. The core applies them to whole
/// connections, and they are most of the memory of a DNS list.
#[derive(Default)]
pub struct RuleTexts {
    network: String,
    cosmetic: String,
    rules: u64,
    /// The start of a line whose end is in the next part.
    line: String,
    /// The lengths of both texts and the number of rules before this list.
    before: (usize, usize, u64),
}

impl RuleTexts {
    /// Adds the next part of a list. It may end within a line.
    pub fn add(&mut self, text: &str) {
        for part in text.split_inclusive('\n') {
            if self.line.is_empty() && part.ends_with('\n') {
                self.add_line(part);
                continue;
            }
            self.line.push_str(part);
            if part.ends_with('\n') {
                self.add_partial();
            }
        }
    }

    fn add_partial(&mut self) {
        let line = std::mem::take(&mut self.line);
        self.add_line(&line);
    }

    fn add_line(&mut self, line: &str) {
        let line = line.trim();
        if line.is_empty() || is_domain_rule(line) {
            return;
        }
        self.rules += u64::from(is_rule(line));
        let (for_network, for_cosmetic) = match cosmetic_separator(line) {
            // `a.example#@#.ad` and `~a.example##.ad` both make an exception.
            Some(at) => (line[at + 1..].starts_with('@') || line[..at].contains('~'), true),
            // `$generichide` decides about both kinds.
            None => (true, line.contains("generichide") || line.contains("ghide")),
        };
        for (text, is_wanted) in [(&mut self.network, for_network), (&mut self.cosmetic, for_cosmetic)] {
            if is_wanted {
                text.push_str(line);
                text.push('\n');
            }
        }
    }

    pub fn end_list(&mut self) {
        self.add_partial();
        self.before = (self.network.len(), self.cosmetic.len(), self.rules);
    }

    /// Forgets the parts of the current list.
    pub fn drop_list(&mut self) {
        self.line.clear();
        self.network.truncate(self.before.0);
        self.cosmetic.truncate(self.before.1);
        self.rules = self.before.2;
    }

    /// Builds one engine after the other.
    pub fn compile(mut self, key: &RulesKey) -> CompiledRules {
        self.end_list();
        let build = |text, is_named| {
            let mut set = FilterSet::new(is_named);
            set.add_filter_list(text, ParseOptions::default());
            Engine::new_with_filter_set(set).serialize()
        };
        // Debug information is what lets the panel name the rule.
        let mut bytes = build(self.network, true);
        let network = bytes.len();
        let cosmetic = build(self.cosmetic, false);
        bytes.reserve_exact(ALIGNMENT + cosmetic.len() + TRAILER);
        bytes.resize(network.next_multiple_of(ALIGNMENT), 0);
        bytes.extend_from_slice(&cosmetic);
        drop(cosmetic);
        let trailer = bytes.len();
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(&self.rules.to_le_bytes());
        bytes.extend_from_slice(&(network as u64).to_le_bytes());
        let checksum = xxh3_64(&bytes[trailer..]);
        bytes.extend_from_slice(&checksum.to_le_bytes());
        CompiledRules { bytes, network, rules: self.rules }
    }
}

/// Compiled rules as the content of a file for [`UrlEngine::open`].
pub struct CompiledRules {
    bytes: Vec<u8>,
    /// Length of the network engine.
    network: usize,
    /// Rules in use.
    pub rules: u64,
}

impl CompiledRules {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// An engine that works from the heap, without a file.
    pub fn into_engine(
        self,
        scriptlets: impl IntoIterator<Item = Scriptlet>,
        extra: Option<&str>,
    ) -> io::Result<UrlEngine> {
        // SAFETY: `compile` made the bytes, and nobody else can change them.
        unsafe { UrlEngine::from_parts(self.bytes, self.network, self.rules, scriptlets, extra) }
    }
}

fn is_rule(line: &str) -> bool {
    let line = line.trim();
    !line.is_empty() && !line.starts_with(['!', '[']) && (!line.starts_with('#') || line.starts_with("##"))
}

impl UrlEngine {
    /// An engine for whole lists, without a file. For tests and tools.
    pub fn new(
        lists: impl IntoIterator<Item = String>,
        scriptlets: impl IntoIterator<Item = Scriptlet>,
        extra: Option<&str>,
    ) -> io::Result<Self> {
        let mut texts = RuleTexts::default();
        for list in lists {
            texts.add(&list);
            texts.end_list();
        }
        texts.compile(&RulesKey::default()).into_engine(scriptlets, extra)
    }

    /// `extra` is a JSON array of more scriptlets and redirect bodies in the
    /// format of the `adblock` crate; its entries replace built-in ones with
    /// the same name.
    ///
    /// # Safety
    ///
    /// `bytes` must come from [`RuleTexts::compile`] and never change.
    unsafe fn from_parts<T: AsRef<[u8]> + Send + Sync + 'static>(
        bytes: T,
        network: usize,
        rules: u64,
        scriptlets: impl IntoIterator<Item = Scriptlet>,
        extra: Option<&str>,
    ) -> io::Result<Self> {
        let end = bytes.as_ref().len().saturating_sub(TRAILER);
        let bytes = Arc::new(bytes);
        let open = |range| {
            let mut engine = Engine::default();
            // SAFETY: the caller promises that the content is ours and stays.
            unsafe { engine.deserialize_from_owner(Part(bytes.clone(), range)) }.map_err(io::Error::other)?;
            io::Result::Ok(engine)
        };
        let cosmetic = network.checked_next_multiple_of(ALIGNMENT).unwrap_or(end);
        Ok(Self::with_resources(open(0..network)?, open(cosmetic..end)?, rules, scriptlets, extra))
    }

    /// Maps a file with [`CompiledRules`], so that the rules are not on the heap. `None` means that the file is not for `key`, and an
    /// error that it is damaged. Scriptlets are not part of the file.
    ///
    /// # Safety
    ///
    /// The file must hold [`CompiledRules::as_bytes`], and nobody may change it while the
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
        let (found, numbers) = content.split_at(key.len());
        if found != key {
            return Ok(None);
        }
        let numbers = numbers.as_chunks().0;
        let (rules, network) = (u64::from_le_bytes(numbers[0]), u64::from_le_bytes(numbers[1]));
        let network = usize::try_from(network).map_err(io::Error::other)?;
        // A disk that fails while mapped memory is read ends the process, and
        // would do so again after every restart. Here it is only an error.
        file.rewind()?;
        io::copy(&mut file, &mut io::sink())?;
        // SAFETY: the caller promises that the file does not change.
        let map = unsafe { Mmap::map(&file) }?;
        // SAFETY: as above, and the caller promises that the content is ours.
        unsafe { Self::from_parts(map, network, rules, scriptlets, extra) }.map(Some)
    }

    fn with_resources(
        mut network: Engine,
        mut cosmetic: Engine,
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
        let resources = Arc::new(InMemoryResourceStorage::from_resources(resources));
        for engine in [&mut network, &mut cosmetic] {
            engine.use_resource_storage(Resources(resources.clone()));
        }
        let engine = Self { network, cosmetic, is_used: AtomicBool::new(false), rules, scriptlets };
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
        for engine in [&self.network, &self.cosmetic] {
            engine.set_regex_discard_policy(RegexDiscardPolicy { cleanup_interval, discard_unused_time });
        }
    }

    /// `kind` is a request type such as `script` or `document`.
    pub fn check(&self, url: &str, source: &str, kind: &str, method: &str) -> Check {
        self.is_used.store(true, Ordering::Relaxed);
        let Ok(request) = Request::new(url, source, kind, method) else { return Check::default() };
        let result = self.network.check_network_request(&request);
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
        self.network.get_csp_directives(&request)
    }

    pub fn page(&self, url: &str) -> PageRules {
        self.is_used.store(true, Ordering::Relaxed);
        let rules = self.cosmetic.url_cosmetic_resources(url);
        let mut hide: Vec<_> = rules.hide_selectors.into_iter().collect();
        hide.sort_unstable();
        PageRules { hide, script: rules.injected_script, generic: !rules.generichide }
    }

    /// Selectors of generic rules for the classes and ids on a page, without
    /// the exceptions of that page.
    ///
    /// The network engine knows the exceptions, because the other one would
    /// collect all rules of the page to find them. Remembering them instead
    /// would let a page measure which sites were visited before.
    pub fn generic_selectors(
        &self,
        url: &str,
        classes: impl IntoIterator<Item = impl AsRef<str>>,
        ids: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Vec<String> {
        self.is_used.store(true, Ordering::Relaxed);
        let page = self.network.url_cosmetic_resources(url);
        if page.generichide {
            return Vec::new();
        }
        self.cosmetic.hidden_class_id_selectors(classes, ids, &page.exceptions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "||ads.example^$script\n/banner/*$image\n@@||ads.example/allowed^\nshop.example##.promo\n##.generic-ad\n\
                        shop.example##+js(mark, x)\n@@||quiet.example^$generichide\n*$removeparam=utm_source";
    const MARK: Scriptlet =
        Scriptlet { name: "mark.js", aliases: &["m.js"], source: "function mark(a) { window.mark = a; }" };

    fn compiled() -> CompiledRules {
        let mut texts = RuleTexts::default();
        texts.add(LIST);
        texts.end_list();
        texts.compile(&[7; 32])
    }

    fn engine() -> UrlEngine {
        let engine = UrlEngine::new([LIST.to_owned()], [MARK], Some("not json")).unwrap();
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
            let engine = UrlEngine::new([rule.to_owned()], [], None).unwrap();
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
        let engine = UrlEngine::new([list.to_owned()], [], None).unwrap();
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
    fn cosmetic_rules_are_those_of_the_engine() {
        use adblock::lists::{FilterParseError, ParsedLine, parse_filter};
        let mut lines: Vec<String> = [
            "a.example##.ad",
            "##.ad",
            "###ad",
            "a.example#@#.ad",
            "~a.example##.ad",
            "a.*##.ad",
            "a.example#?#div:has-text(x)",
            "a.example#@?#div:has-text(x)",
            "a.example#$#body { color: red }",
            "a.example#%#//x",
            "a.example##+js(mark, x)",
            "a.example#@#+js()",
            "||a.example/#a#^",
            "|a##b",
            "@@||a.example/##x",
            "@@/x##y",
            "/x#y",
            "/x#y##z",
            "/x#yyyy#z",
            "/x#yyy#z",
            "-ad-#",
            "#",
            "##",
            "a##",
            "é#é#é",
            "x#éé#",
            "x#ééé#",
            "@@||a.example^$ghide",
            "a$$script[x]",
            "! a##b",
            "[Adblock##]",
            "# a##b",
        ]
        .map(String::from)
        .into();
        // Every short mix of the characters that decide.
        for n in 0..6usize.pow(6) {
            let character = |place: u32| ["#", "@", "|", "a", "?", "é"][n / 6usize.pow(place) % 6];
            lines.push((0..6).map(character).collect());
        }
        let mut cosmetic = 0;
        for line in &lines {
            let expected = match parse_filter(line, true, ParseOptions::default()) {
                Ok(ParsedLine::Cosmetic(_)) | Err(FilterParseError::Cosmetic(_)) => true,
                Ok(ParsedLine::Network(_)) | Err(FilterParseError::Network(_)) => false,
                // Neither engine uses it.
                _ => continue,
            };
            cosmetic += u32::from(expected);
            assert_eq!(cosmetic_separator(line).is_some(), expected, "{line} is cosmetic");
        }
        assert!(cosmetic > 1000, "only {cosmetic} of {} lines were cosmetic", lines.len());
    }

    /// The answers must not depend on how the rules are spread over engines.
    #[test]
    fn two_engines_answer_like_one_with_all_rules() {
        let list = "||ads.example^$script\n/banner/*$image\n@@||ads.example/allowed^\n*$removeparam=utm_source\n\
                    ||framed.example^$csp=script-src 'none'\n/x.js$redirect=mark.js\n/y.js$badfilter\n/y.js\n\
                    ##.generic-ad\n##.other-ad\n###ad-id\n##.generic-ad > a\n##div[ad]\n~plain.example##.not-plain\n\
                    shop.example##.promo\nshop.example#@#.generic-ad\nshop.*#@##ad-id\nsub.shop.example#@#.promo\n\
                    shop.example##+js(mark, x)\nsub.shop.example#@#+js(mark, x)\n\
                    @@||quiet.example^$generichide\n@@||shop.example/quiet^$ghide\n\
                    @@||loud.example^$generichide\n@@||loud.example^$generichide,badfilter\n";
        let mut set = FilterSet::new(true);
        set.add_filter_list(list.into(), ParseOptions::default());
        let mut one = Engine::new_with_filter_set(set);
        let resource = |scriptlet: Scriptlet| Resource {
            name: scriptlet.name.into(),
            aliases: Vec::new(),
            kind: ResourceType::Mime(MimeType::ApplicationJavascript),
            content: BASE64_STANDARD.encode(scriptlet.source),
            dependencies: Vec::new(),
            permission: PermissionMask::default(),
        };
        one.use_resources([resource(MARK)]);
        let two = UrlEngine::new([list.to_owned()], [MARK], None).unwrap();

        let hosts =
            ["ads", "framed", "plain", "shop", "sub.shop", "quiet", "loud"].map(|h| format!("{h}.example"));
        let mut with_exceptions = 0;
        for url in hosts.iter().flat_map(|host| {
            ["", "quiet", "allowed", "x.js", "y.js", "banner/1.png", "?a=1&utm_source=b"]
                .map(|path| format!("https://{host}/{path}"))
        }) {
            for kind in ["script", "image", "document"] {
                let request = Request::new(&url, "https://shop.example/", kind, "GET").unwrap();
                let expected = one.check_network_request(&request);
                let check = two.check(&url, "https://shop.example/", kind, "GET");
                assert_eq!(check.blocked_by.is_some(), expected.should_block(), "{url} as {kind}");
                if let Some(rule) = check.blocked_by {
                    assert_eq!(Some(rule), expected.filter.and_then(|f| f.raw_line), "{url} as {kind}");
                    assert_eq!(check.replacement, expected.redirect, "{url} as {kind}");
                } else {
                    assert_eq!(check.cleaned_url, expected.rewritten_url, "{url} as {kind}");
                }
            }
            let request = Request::new(&url, &url, "document", "get").unwrap();
            assert_eq!(two.content_security_policy(&url), one.get_csp_directives(&request), "{url}");

            let (expected, page) = (one.url_cosmetic_resources(&url), two.page(&url));
            let mut hide: Vec<_> = expected.hide_selectors.into_iter().collect();
            hide.sort_unstable();
            assert_eq!(
                (page.hide, page.script, page.generic),
                (hide, expected.injected_script, !expected.generichide),
                "{url}"
            );
            let (classes, ids) = (["generic-ad", "other-ad", "not-plain"], ["ad-id"]);
            let selectors = match expected.generichide {
                true => Vec::new(),
                false => one.hidden_class_id_selectors(classes, ids, &expected.exceptions),
            };
            assert_eq!(two.generic_selectors(&url, classes, ids), selectors, "{url}");
            with_exceptions += u32::from((1..5).contains(&selectors.len()));
        }
        assert!(with_exceptions > 0, "no page had an exception for a generic rule");
    }

    #[test]
    fn lists_can_be_split_anywhere_and_dropped() {
        let list = "/one.js\nsite.example##.é\r\n||core.example^\n\n@@||a.example^$generichide\n/two.js";
        let texts = |parts: &[&str]| {
            let mut texts = RuleTexts::default();
            parts.iter().for_each(|part| texts.add(part));
            texts.end_list();
            (texts.network, texts.cosmetic, texts.rules)
        };
        let whole = texts(&[list]);
        assert_eq!(whole.0, "/one.js\n@@||a.example^$generichide\n/two.js\n");
        assert_eq!(whole.1, "site.example##.é\n@@||a.example^$generichide\n");
        assert_eq!(whole.2, 4);
        for at in (0..=list.len()).filter(|at| list.is_char_boundary(*at)) {
            assert_eq!(texts(&[&list[..at], "", &list[at..]]), whole, "split at byte {at}");
        }

        let mut texts = RuleTexts::default();
        texts.add(list);
        texts.end_list();
        texts.add("/lost.js\nlost.example##.lost\n/half");
        texts.drop_list();
        texts.add("");
        texts.end_list();
        assert_eq!((texts.network, texts.cosmetic, texts.rules), whole, "a dropped list left rules behind");
    }

    #[test]
    fn both_engines_start_at_a_multiple_of_eight() {
        // One more character each time, so that the first engine has any length.
        for length in 1..=16 {
            let mut texts = RuleTexts::default();
            texts.add(&format!("/{}.js\nshop.example##.promo\n", "a".repeat(length)));
            let compiled = texts.compile(&[7; 32]);
            let mapped = open("aligned", compiled.as_bytes(), &[7; 32]).unwrap().expect("rules for the key");
            assert_eq!(mapped.page("https://shop.example/").hide, [".promo"], "a name of {length}");
            let start = compiled.network.next_multiple_of(ALIGNMENT);
            // The format of the engine begins with these bytes.
            assert_eq!(compiled.bytes[start..][..4], compiled.bytes[..4], "the second engine at {start}");
        }
    }

    #[test]
    fn mapped_rules_answer_like_built_ones() {
        let built = engine();
        let mapped = open("same", compiled().as_bytes(), &[7; 32]).unwrap().expect("rules for the key");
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
            let generic = engine.generic_selectors(url, ["generic-ad", "other"], ["id"]);
            (page.hide, page.script, page.generic, generic)
        };
        for url in ["https://shop.example/", "https://quiet.example/"] {
            assert_eq!(page(&mapped, url), page(&built, url), "{url}");
        }
    }

    #[test]
    fn rules_for_other_inputs_and_damaged_files_are_not_used() {
        let good = compiled().bytes;
        assert!(open("other", &good, &[8; 32]).unwrap().is_none(), "rules for another key were used");
        let last = good.len() - 1;
        for at in [0, 40, good.len() / 2, last - TRAILER - 8, last - TRAILER, last - 40, last - 10, last] {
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
        let engine = UrlEngine::new([list.to_owned()], [], None).unwrap();
        assert!(!engine.take_used(), "nobody has asked anything");
        let ask = || {
            assert!(engine.check("https://a.example/adxx/b/", "", "script", "get").blocked_by.is_some());
            assert!(engine.content_security_policy("https://a.example/b/").is_some());
            assert!(!engine.page("https://a.example/b/").generic);
        };
        let compiled = || {
            [&engine.network, &engine.cosmetic].map(|engine| {
                let patterns = engine.get_debug_info().regex_debug_info.regex_data;
                patterns.iter().filter(|pattern| pattern.regex.is_some()).count()
            })
        };
        ask();
        assert!(engine.take_used() && !engine.take_used(), "the use is reported once");
        assert_eq!(compiled(), [2, 1], "each rule needs a pattern");
        engine.discard_unused_patterns();
        assert_eq!(compiled(), [2, 1], "patterns in use were freed");

        // The next call applies this policy.
        engine.discard_patterns(Duration::from_millis(1), Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        engine.discard_unused_patterns();
        assert_eq!(compiled(), [0, 0], "unused patterns stay compiled");
        assert!(!engine.take_used(), "freeing patterns counts as use");
        ask();
        assert_eq!(compiled(), [2, 1], "patterns are compiled again when needed");
    }

    #[test]
    fn page_rules() {
        let engine = engine();
        let page = engine.page("https://shop.example/");
        assert_eq!(page.hide, [".promo"]);
        assert!(page.script.contains("mark(\"x\")"), "{}", page.script);
        assert_eq!(
            engine.generic_selectors("https://shop.example/", ["generic-ad", "other"], ["id"]),
            [".generic-ad"]
        );
        assert!(page.generic && !engine.page("https://quiet.example/").generic);
    }
}
