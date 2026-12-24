//! URL and cosmetic rules, backed by Brave's `adblock` engine. It needs tens
//! of megabytes with common lists, so only the proxy process loads it.

use adblock::{
    Engine,
    lists::{FilterSet, ParseOptions},
    request::Request,
    resources::{MimeType, PermissionMask, Resource, ResourceType},
};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use std::collections::HashSet;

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
}

impl UrlEngine {
    /// `lists` are list texts. `extra` is a JSON array of more scriptlets and
    /// redirect bodies in the format of the `adblock` crate; its entries
    /// replace built-in ones with the same name. Also returns how many
    /// resources are available.
    pub fn new(
        lists: impl IntoIterator<Item = String>,
        scriptlets: impl IntoIterator<Item = Scriptlet>,
        extra: Option<&str>,
    ) -> (Self, usize) {
        // Debug information is what lets the panel name the rule.
        let mut set = FilterSet::new(true);
        for list in lists {
            set.add_filter_list(list, ParseOptions::default());
        }
        let mut engine = Engine::new_with_filter_set(set);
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
        let count = resources.len();
        engine.use_resources(resources);
        (Self { engine }, count)
    }

    /// `kind` is a request type such as `script` or `document`.
    pub fn check(&self, url: &str, source: &str, kind: &str, method: &str) -> Check {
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
        let request = Request::new(url, url, "document", "get").ok()?;
        self.engine.get_csp_directives(&request)
    }

    pub fn page(&self, url: &str) -> PageRules {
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

    const LIST: &str = "||ads.example^\n/banner/*$image\n@@||ads.example/allowed^\nshop.example##.promo\n##.generic-ad\n\
                        shop.example##+js(mark, x)\n@@||quiet.example^$generichide\n*$removeparam=utm_source";
    const MARK: Scriptlet =
        Scriptlet { name: "mark.js", aliases: &["m.js"], source: "function mark(a) { window.mark = a; }" };

    fn engine() -> UrlEngine {
        let (engine, resources) = UrlEngine::new([LIST.to_owned()], [MARK], Some("not json"));
        assert_eq!(resources, 1);
        engine
    }

    #[test]
    fn network_rules() {
        let engine = engine();
        let check = |url, kind| engine.check(url, "https://shop.example/", kind, "GET");
        assert_eq!(check("https://ads.example/a.js", "script").blocked_by.as_deref(), Some("||ads.example^"));
        assert_eq!(check("https://ads.example/allowed", "script"), Check::default());
        assert!(check("https://cdn.example/banner/1.png", "image").blocked_by.is_some());
        assert_eq!(check("https://cdn.example/banner/1.js", "script"), Check::default());
        let cleaned = check("https://cdn.example/?a=1&utm_source=x", "document").cleaned_url;
        assert_eq!(cleaned.as_deref(), Some("https://cdn.example/?a=1"));
        assert_eq!(engine.check("not a url", "", "script", "GET"), Check::default());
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
