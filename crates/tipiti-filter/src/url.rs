//! URL and cosmetic rules, backed by Brave's `adblock` engine. It needs tens
//! of megabytes with common lists, so only the proxy process loads it.

use adblock::{
    Engine,
    lists::{FilterSet, ParseOptions},
    request::Request,
    resources::Resource,
};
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

pub struct UrlEngine {
    engine: Engine,
}

impl UrlEngine {
    /// `lists` are list texts; `resources` are JSON arrays of scriptlets and
    /// redirect bodies in the format of the `adblock` crate.
    pub fn new(lists: impl IntoIterator<Item = String>, resources: &[&str]) -> (Self, usize) {
        // Debug information is what lets the panel name the rule.
        let mut set = FilterSet::new(true);
        for list in lists {
            set.add_filter_list(list, ParseOptions::default());
        }
        let mut engine = Engine::new_with_filter_set(set);
        let parsed: Vec<Resource> = resources
            .iter()
            .filter_map(|json| serde_json::from_str::<Vec<Resource>>(json).ok())
            .flatten()
            .collect();
        let count = parsed.len();
        engine.use_resources(parsed);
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
    const RESOURCES: &str = r#"[{"name":"mark.js","aliases":[],"kind":{"mime":"application/javascript"},
        "content":"ZnVuY3Rpb24gbWFyayhhKSB7IHdpbmRvdy5tYXJrID0gYTsgfQ=="}]"#;

    fn engine() -> UrlEngine {
        let (engine, resources) = UrlEngine::new([LIST.to_owned()], &[RESOURCES, "not json"]);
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
