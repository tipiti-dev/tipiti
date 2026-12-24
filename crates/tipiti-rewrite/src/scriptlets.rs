//! A few scriptlets written for Tipiti. They follow the names and arguments
//! that filter lists use. uBlock Origin's own set is GPL code from a third
//! party and comes as an optional file, see `docs/scriptlets.md`.

pub struct Scriptlet {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    /// A single JavaScript function; its parameters are the rule's arguments.
    pub source: &'static str,
}

macro_rules! scriptlets {
    ($($name:literal [$($alias:literal),*];)*) => {
        &[$(Scriptlet {
            name: concat!($name, ".js"),
            aliases: &[$($alias),*],
            source: include_str!(concat!("scriptlets/", $name, ".js")),
        }),*]
    };
}

pub const BUILT_IN: &[Scriptlet] = scriptlets! {
    "set-constant" ["set.js"];
    "abort-on-property-read" ["aopr.js"];
    "abort-on-property-write" ["aopw.js"];
    "abort-current-script" ["acs.js", "abort-current-inline-script.js", "acis.js"];
    "no-setTimeout-if" ["nostif.js", "prevent-setTimeout.js", "setTimeout-defuser.js"];
    "no-setInterval-if" ["nosiif.js", "prevent-setInterval.js", "setInterval-defuser.js"];
    "no-fetch-if" ["prevent-fetch.js"];
    "no-window-open-if" ["nowoif.js", "prevent-window-open.js", "window.open-defuser.js"];
    "addEventListener-defuser" ["aeld.js", "prevent-addEventListener.js"];
    "remove-attr" ["ra.js"];
    "remove-class" ["rc.js"];
    "set-cookie" [];
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn sources_are_single_functions_with_unique_names() {
        let mut names = HashSet::new();
        for scriptlet in BUILT_IN {
            assert!(scriptlet.source.starts_with("function "), "{}", scriptlet.name);
            assert!(!scriptlet.source.contains("</"), "{}", scriptlet.name);
            for name in scriptlet.aliases.iter().chain([&scriptlet.name]) {
                assert!(names.insert(*name), "{name} is used twice");
            }
        }
    }
}
