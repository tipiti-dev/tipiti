use crate::csp::{self, Allowance};
use flate2::write::MultiGzDecoder;
use lol_html::{
    AsciiCompatibleEncoding, MemorySettings, element,
    html_content::ContentType,
    send::{HtmlRewriter, Settings},
};
use std::{
    io::Write as _,
    sync::{Arc, Mutex, PoisonError},
};

/// Compressed input handled at once. It bounds how much one step can expand.
const STEP: usize = 4096;

/// What goes into a page.
#[derive(Clone, Debug, Default)]
pub struct Injection {
    pub nonce: String,
    /// Selectors to hide.
    pub hide: Vec<String>,
    /// Scriptlets that must run before the page's own code.
    pub script: String,
    /// Absolute URL for generic rules; empty when the page needs none.
    pub generic_url: String,
}

/// The page script that asks for generic rules by class and id.
const GENERIC: &str = include_str!("generic.js");

impl Injection {
    pub fn is_empty(&self) -> bool {
        self.hide.is_empty() && self.script.is_empty() && self.generic_url.is_empty()
    }

    fn html(&self) -> String {
        let mut html = String::new();
        if !self.hide.is_empty() {
            html += &format!("<style nonce=\"{}\">", self.nonce);
            // One bad selector would void a whole group, so each gets its own rule.
            for selector in &self.hide {
                // `<` never occurs in a valid selector, but could close the element.
                if !selector.contains(['<', '{', '}']) {
                    html += &format!("{selector}{{display:none!important}}\n");
                }
            }
            html += "</style>";
        }
        if !self.script.is_empty() || !self.generic_url.is_empty() {
            let mut script = String::new();
            if !self.script.is_empty() {
                script += &format!("(()=>{{\n{}\n}})();\n", self.script);
            }
            if !self.generic_url.is_empty() {
                script += &format!("({GENERIC})({:?});\n", self.generic_url);
            }
            // `</script` and `<!--` inside strings would end or confuse the element.
            let script = script.replace("</", "<\\/").replace("<!--", "<\\!--");
            html += &format!(
                "<script nonce=\"{}\">{script}document.currentScript?.remove();</script>",
                self.nonce
            );
        }
        html
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Identity,
    Gzip,
}

/// The page's character set, if text can be inserted safely into it.
/// `None` means that the page must stay as it is.
pub fn charset(content_type: &str) -> Option<AsciiCompatibleEncoding> {
    let label = content_type
        .split(';')
        .filter_map(|p| p.split_once('='))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case("charset"))
        .map(|(_, value)| value.trim().trim_matches('"'));
    match label {
        None => Some(AsciiCompatibleEncoding::utf_8()),
        Some(label) => AsciiCompatibleEncoding::new(encoding_rs::Encoding::for_label(label.as_bytes())?),
    }
}

/// Elements that can be in a head. Any other one starts the body, whether or
/// not the page has a tag for it. The parser reads `<noscript>` as browsers
/// that run scripts do. In others the head can last longer, but there our
/// script does nothing, and no policy after our style affects it.
const HEAD: [&str; 13] = [
    "html", "head", "title", "meta", "link", "base", "style", "script", "noscript", "template", "noframes",
    "basefont", "bgsound",
];

type Output = Arc<Mutex<Vec<u8>>>;
type Sink = Box<dyn FnMut(&[u8]) + Send>;

/// Rewrites one HTML response as it arrives.
pub struct PageRewriter {
    decoder: Option<MultiGzDecoder<Vec<u8>>>,
    /// Something was decoded, so undecodable data after it is padding, which
    /// browsers ignore too.
    decoded: bool,
    /// Only padding follows.
    ended: bool,
    rewriter: Option<HtmlRewriter<'static, Sink>>,
    output: Output,
}

fn take(output: &Output) -> Vec<u8> {
    std::mem::take(&mut output.lock().unwrap_or_else(PoisonError::into_inner))
}

impl PageRewriter {
    /// `memory` limits what the parser may buffer. A page that needs more goes
    /// through unchanged from that point on.
    pub fn new(
        injection: Injection,
        encoding: Encoding,
        charset: AsciiCompatibleEncoding,
        memory: usize,
    ) -> Self {
        let output: Output = Arc::default();
        let sink_output = output.clone();
        let sink: Sink = Box::new(move |chunk: &[u8]| {
            sink_output.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(chunk);
        });
        let html = injection.html();
        let mut pending = Some(html);
        let mut has_template = false;
        let settings = Settings::new_send()
            .with_encoding(charset)
            .with_strict(false)
            .with_graceful_bail_out_on_content_handler_error(true)
            .with_memory_settings(
                MemorySettings::new()
                    .with_preallocated_parsing_buffer_size(1024.min(memory))
                    .with_max_allowed_memory_usage(memory)
                    .with_graceful_bail_out_on_memory_limit_exceeded(true),
            )
            .append_element_content_handler(element!("*", move |element| {
                let name = element.tag_name();
                // A template can hold any element without starting the body.
                // Where it ends is hard to tell, so such a page is parsed as a whole.
                has_template |= name == "template";
                if pending.is_none() {
                    if has_template || HEAD.contains(&name.as_str()) {
                        return Ok(());
                    }
                    // Browsers obey a `<meta>` policy only in the head, so
                    // nothing else needs a change. An error is the way to stop
                    // the parser, which costs more than all other work on a page.
                    return Err("the body starts".into());
                }
                // The first place where a script runs before any other.
                match name.as_str() {
                    "html" => {}
                    "head" => element.prepend(&pending.take().unwrap_or_default(), ContentType::Html),
                    _ => element.before(&pending.take().unwrap_or_default(), ContentType::Html),
                }
                Ok(())
            }))
            .append_element_content_handler(element!("meta[http-equiv][content]", move |element| {
                let is_policy = element
                    .get_attribute("http-equiv")
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case("content-security-policy"));
                if is_policy && let Some(policy) = element.get_attribute("content") {
                    let allow = Allowance { nonce: &injection.nonce, connect: &injection.generic_url };
                    element.set_attribute("content", &csp::adjust(&policy, allow))?;
                }
                Ok(())
            }));
        Self {
            decoder: (encoding == Encoding::Gzip).then(|| MultiGzDecoder::new(Vec::new())),
            decoded: false,
            ended: false,
            rewriter: Some(HtmlRewriter::new(settings, sink)),
            output,
        }
    }

    /// How many bytes the next call to [`write`](Self::write) should get at most.
    pub const fn step(&self) -> usize {
        STEP
    }

    /// Whether the rest of the response is sent on as it arrives, so that it
    /// needs no [`write`](Self::write).
    pub const fn is_done(&self) -> bool {
        self.decoder.is_none() && self.rewriter.is_none()
    }

    /// Takes a piece of the response body and returns what can be sent on.
    pub fn write(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        match &mut self.decoder {
            None => self.rewrite(chunk),
            Some(_) if self.ended => {}
            Some(decoder) => {
                let result = decoder.write_all(chunk);
                let plain = std::mem::take(decoder.get_mut());
                self.decoded |= !plain.is_empty();
                match result {
                    Ok(()) => {}
                    // Damaged content fails with other messages.
                    Err(error) if self.decoded && error.to_string().contains("header") => self.ended = true,
                    Err(error) => return Err(format!("damaged gzip data: {error}")),
                }
                if self.rewriter.is_none() {
                    return Ok(plain);
                }
                self.rewrite(&plain);
            }
        }
        Ok(take(&self.output))
    }

    fn rewrite(&mut self, plain: &[u8]) {
        match &mut self.rewriter {
            Some(rewriter) => {
                if rewriter.write(plain).is_err() {
                    // The body starts, or the page needs too much memory. The
                    // parser has already passed on everything it held, so the
                    // rest of the page can follow as it is.
                    self.rewriter = None;
                }
            }
            None => self.output.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(plain),
        }
    }

    /// Ends the page and returns the rest of it.
    pub fn finish(&mut self) -> Result<Vec<u8>, String> {
        if let Some(decoder) = self.decoder.take().filter(|_| !self.ended) {
            let rest = decoder.finish().map_err(|e| format!("damaged gzip data: {e}"))?;
            self.rewrite(&rest);
        }
        if let Some(rewriter) = self.rewriter.take() {
            let _ = rewriter.end();
        }
        Ok(take(&self.output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn injection() -> Injection {
        Injection {
            nonce: "N".into(),
            hide: vec![".ad".into(), "a</style>".into()],
            script: "run('</script>')".into(),
            generic_url: "https://a.example/g".into(),
        }
    }

    fn rewrite(page: &[u8], encoding: Encoding, memory: usize) -> Result<Vec<u8>, String> {
        let mut rewriter = PageRewriter::new(injection(), encoding, charset("text/html").unwrap(), memory);
        let mut out = Vec::new();
        for chunk in page.chunks(7) {
            out.extend(rewriter.write(chunk)?);
        }
        out.extend(rewriter.finish()?);
        Ok(out)
    }

    fn text(page: &str) -> String {
        String::from_utf8(rewrite(page.as_bytes(), Encoding::Identity, 1 << 20).unwrap()).unwrap()
    }

    #[test]
    fn injects_once_before_page_code() {
        for (page, before) in [
            (
                "<!doctype html><html><head><script>x</script></head><body><p>a</p></body></html>",
                "<!doctype html><html><head>",
            ),
            ("<p>no head", ""),
            ("<html><body>x", "<html>"),
        ] {
            let out = text(page);
            assert!(
                out.starts_with(&format!(
                    "{before}<style nonce=\"N\">.ad{{display:none!important}}\n</style><script nonce=\"N\">"
                )),
                "{out}"
            );
            assert_eq!(out.matches("<script nonce").count(), 1);
            assert_eq!(out.replace(&injection().html(), ""), page, "the rest of the page is untouched");
        }
    }

    #[test]
    fn injected_strings_cannot_close_their_element() {
        let html = injection().html();
        assert_eq!(html.matches("</style>").count(), 1);
        assert_eq!(html.matches("</script>").count(), 1);
    }

    #[test]
    fn gzip_pages_are_decoded() {
        let packed = gzip(b"<html><head></head>hello");
        let out = rewrite(&packed, Encoding::Gzip, 1 << 20).unwrap();
        assert!(String::from_utf8(out).unwrap().ends_with("</head>hello"));
        assert!(
            rewrite(&packed[..packed.len() - 10], Encoding::Gzip, 1 << 20).is_err(),
            "cut data is an error"
        );
        assert!(rewrite(b"not gzip at all", Encoding::Gzip, 1 << 20).is_err());
        // Several parts make one page, and some servers add padding.
        let parts = [&packed[..], &packed, &[0; 32]].concat();
        let out = String::from_utf8(rewrite(&parts, Encoding::Gzip, 1 << 20).unwrap()).unwrap();
        assert_eq!(out.matches("hello").count(), 2);
        let mut damaged = packed.clone();
        let last = damaged.len() - 6;
        damaged[last] ^= 1;
        assert!(rewrite(&damaged, Encoding::Gzip, 1 << 20).is_err(), "the checksum is verified");
    }

    #[test]
    fn a_page_above_the_memory_limit_passes_unchanged() {
        // One enormous attribute has to be buffered as a whole.
        let page =
            format!("<html><head></head><body><a title=\"{}\">x</a></body></html>", "y".repeat(200_000));
        let out = String::from_utf8(rewrite(page.as_bytes(), Encoding::Identity, 64 << 10).unwrap()).unwrap();
        assert_eq!(out.replace(&injection().html(), ""), page);
    }

    #[test]
    fn meta_policies_are_adjusted() {
        let out = text(
            "<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self'\"></head>",
        );
        assert!(out.contains("content=\"script-src 'self' 'nonce-N'\""), "{out}");
    }

    const POLICY: &str = "<meta http-equiv=Content-Security-Policy content=\"connect-src 'none'\">";

    fn gzip(page: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(page).unwrap();
        encoder.finish().unwrap()
    }

    /// `bench/meta-policies.mjs` checks the same table in real browsers.
    #[test]
    fn every_policy_that_browsers_obey_is_adjusted() {
        let cases: Vec<(String, bool)> =
            serde_json::from_str(include_str!("../tests/meta-policies.json")).unwrap();
        for (page, is_obeyed) in cases {
            let page = page.replace("POLICY", POLICY);
            for (encoding, bytes) in
                [(Encoding::Identity, page.clone().into_bytes()), (Encoding::Gzip, gzip(page.as_bytes()))]
            {
                let out = String::from_utf8(rewrite(&bytes, encoding, 1 << 20).unwrap()).unwrap();
                let is_adjusted = out.contains("connect-src https://a.example/g");
                assert!(is_adjusted || !is_obeyed, "{encoding:?}, missed policy in {page} | received: {out}");
                if !is_adjusted {
                    assert_eq!(out.replace(&injection().html(), ""), page, "{encoding:?}");
                }
            }
        }
    }

    #[test]
    fn parsing_stops_where_the_body_starts() {
        let head = "<!doctype html><html><head><title><p></title><noscript><img></noscript><!--<p>-->";
        for (start, stops) in [
            ("", false),
            ("</head>\n", false),
            ("<template><p></template>", false),
            ("<body>", true),
            ("</head><body>", true),
            ("<p>", true),
            ("<svg>", true),
            ("<x-app>", true),
        ] {
            let page = format!("{head}{start}{POLICY}{}", "<b>rest</b>".repeat(1000));
            // The elements at the end of the last page start the body as well.
            let page = if stops { page } else { page.replace("<b>rest</b>", "<link>") };
            let mut rewriter =
                PageRewriter::new(injection(), Encoding::Identity, charset("text/html").unwrap(), 1 << 20);
            let mut out = rewriter.write(page.as_bytes()).unwrap();
            assert_eq!(rewriter.is_done(), stops, "whether parsing stopped at {start:?}");
            out.extend(rewriter.write(b"<i>").unwrap());
            out.extend(rewriter.finish().unwrap());
            let out = String::from_utf8(out).unwrap();
            assert_eq!(out.contains(POLICY), stops, "whether the policy after {start:?} is as it was");
            if stops {
                assert_eq!(out.replace(&injection().html(), ""), page + "<i>");
            }
        }
    }

    #[test]
    fn gzip_is_read_to_its_end_after_parsing_stops() {
        let page = format!("<body><p>{}", "text <b>x</b>".repeat(20_000));
        let packed = gzip(page.as_bytes());
        let out = String::from_utf8(rewrite(&packed, Encoding::Gzip, 1 << 20).unwrap()).unwrap();
        assert_eq!(out.replace(&injection().html(), ""), page);
        let mut damaged = packed.clone();
        let checksum = damaged.len() - 8;
        damaged[checksum] ^= 1;
        assert!(rewrite(&damaged, Encoding::Gzip, 1 << 20).is_err(), "the checksum is verified");
        assert!(
            rewrite(&packed[..packed.len() - 4], Encoding::Gzip, 1 << 20).is_err(),
            "cut data is an error"
        );
    }

    #[test]
    fn unsafe_charsets_are_refused() {
        assert!(charset("text/html; charset=utf-16").is_none());
        assert!(charset("text/html; charset=nonsense").is_none());
        assert!(charset("text/html; charset=\"Windows-1252\"").is_some());
    }

    #[test]
    fn random_markup_never_panics() {
        let mut state = 0x9e37_79b9u64;
        let pieces = [
            "<", ">", "head", "</", "html", "\"", "=", "<!--", "script", " ", "a", "é", "\0", "<svg>", "]]>",
        ];
        for _ in 0..3_000 {
            let mut page = String::new();
            for _ in 0..40 {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                page += pieces[(state >> 33) as usize % pieces.len()];
            }
            let _ = rewrite(page.as_bytes(), Encoding::Identity, 4096);
        }
    }
}
