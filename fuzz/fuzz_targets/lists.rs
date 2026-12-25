//! Filter lists in any syntax: every accepted rule has to be found again, and
//! the quick path of the parser has to agree with the general one.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tipiti_filter::{Compiler, Scope, parse_line};

fn parse(line: &str) -> (bool, Vec<String>) {
    let mut rules = Vec::new();
    let understood = parse_line(line, |rule| rules.push(format!("{rule:?}")));
    (understood, rules)
}

fuzz_target!(|list: &[u8]| {
    let mut compiler = Compiler::new(1, vec!["list".into()]);
    compiler.add_list(0, false, list).expect("memory can be read");
    let set = compiler.build().expect("there is no limit");
    for line in list.split(|b| *b == b'\n').filter_map(|line| std::str::from_utf8(line).ok()) {
        if line.len() > 1000 {
            continue;
        }
        // White space before a line keeps it from the quick path.
        assert_eq!(parse(line), parse(&format!(" {line}")), "{line:?} depends on a space before it");
        parse_line(line, |rule| {
            let mut name = rule.domain.to_ascii_lowercase();
            if rule.scope == Scope::Subdomains {
                name.insert_str(0, "a.");
            }
            if name.len() <= 253 {
                assert!(set.lookup(name.as_bytes(), u64::MAX).is_some(), "{rule:?} is not found");
            }
        });
    }
});
