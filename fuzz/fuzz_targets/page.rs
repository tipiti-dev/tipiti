//! Hostile pages: exactly the bytes of the page must come out, whatever the
//! parser makes of it and wherever it stops.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tipiti_rewrite::{Encoding, Injection, PageRewriter, charset, csp};

const INJECTED: &[u8] = b"<style nonce=\"abc\">.ad{display:none!important}\n</style>";

fuzz_target!(|input: (&str, &str, u8, bool, &[u8])| {
    let (policy, content_type, step, compressed, page) = input;
    let allow = csp::Allowance { nonce: "abc", connect: "https://site.example/x" };
    let adjusted = csp::adjust(policy, allow);
    assert_eq!(adjusted.matches(',').count(), policy.matches(',').count(), "no policy is lost or added");

    let Some(charset) = charset(content_type) else { return };
    let encoding = if compressed { Encoding::Gzip } else { Encoding::Identity };
    let injection = Injection { nonce: "abc".into(), hide: vec![".ad".into()], ..Injection::default() };
    let mut rewriter = PageRewriter::new(injection, encoding, charset, 16 << 10);
    let mut out = Vec::new();
    for chunk in page.chunks(usize::from(step) + 1) {
        match rewriter.write(chunk) {
            Ok(part) => out.extend(part),
            Err(_) => return,
        }
    }
    if let Ok(rest) = rewriter.finish()
        && !compressed
        && !page.to_ascii_lowercase().windows(10).any(|w| w == b"http-equiv")
        && !page.windows(INJECTED.len()).any(|w| w == INJECTED)
    {
        out.extend(rest);
        if let Some(at) = out.windows(INJECTED.len()).position(|w| w == INJECTED) {
            out.drain(at..at + INJECTED.len());
        }
        assert!(out == page, "page without our style: {:?} | expected: {:?}", out, page);
    }
});
