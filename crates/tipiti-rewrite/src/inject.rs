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
                if pending.is_none() {
                    return Ok(());
                }
                // The first place where a script runs before any other.
                match element.tag_name().as_str() {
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
                self.rewrite(&plain);
            }
        }
        Ok(take(&self.output))
    }

    fn rewrite(&mut self, plain: &[u8]) {
        match &mut self.rewriter {
            Some(rewriter) => {
                if rewriter.write(plain).is_err() {
                    // The parser has already passed on everything it held, so
                    // the rest of the page can follow as it is.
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
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(b"<html><head></head>hello").unwrap();
        let packed = encoder.finish().unwrap();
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
