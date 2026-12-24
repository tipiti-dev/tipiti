//! The panel's files: embedded in the binary, or read from a directory when
//! the panel ships as a separate package.

use bytes::Bytes;
use std::{
    io::Read,
    path::{Component, Path, PathBuf},
};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/assets.rs"));
}

const PLACEHOLDER: &str = "<!doctype html><meta charset=utf-8><title>Tipiti</title>\
<p>This build has no panel. The API is available under <code>/api/v1</code>.";

#[derive(Clone, Default)]
pub struct Assets {
    directory: Option<PathBuf>,
}

pub struct Asset {
    pub body: Bytes,
    pub content_type: &'static str,
    pub gzip: bool,
    /// The name contains a content hash, so the file never changes.
    pub immutable: bool,
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "json" | "webmanifest" => "application/json",
        _ => "application/octet-stream",
    }
}

impl Assets {
    /// `directory` is used only when the build embeds no panel.
    pub fn new(directory: Option<PathBuf>) -> Self {
        Self { directory }
    }

    /// `None` means the file does not exist.
    pub fn get(&self, path: &str, accepts_gzip: bool) -> Option<Asset> {
        let name = match path.trim_start_matches('/') {
            "" => "index.html",
            name => name,
        };
        let asset = |body, gzip| Asset {
            body,
            content_type: content_type(name),
            gzip,
            immutable: name.starts_with("assets/"),
        };
        if let Some((_, compressed)) = embedded::ASSETS.iter().find(|(n, _)| *n == name) {
            if accepts_gzip {
                return Some(asset(Bytes::from_static(compressed), true));
            }
            let mut plain = Vec::new();
            flate2::read::GzDecoder::new(*compressed).read_to_end(&mut plain).ok()?;
            return Some(asset(plain.into(), false));
        }
        if embedded::ASSETS.is_empty() {
            let relative = Path::new(name);
            // Only plain names: no `..`, drive letters or absolute paths.
            if relative.components().all(|c| matches!(c, Component::Normal(_)))
                && let Some(directory) = &self.directory
                && let Ok(body) = std::fs::read(directory.join(relative))
            {
                return Some(asset(body.into(), false));
            }
            if name == "index.html" {
                return Some(asset(Bytes::from_static(PLACEHOLDER.as_bytes()), false));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_always_exists_and_traversal_never_works() {
        let assets = Assets::new(Some(env!("CARGO_MANIFEST_DIR").into()));
        assert!(assets.get("/", true).unwrap().content_type.starts_with("text/html"));
        for path in
            ["/../Cargo.toml", "/src/../../Cargo.toml", "//etc/passwd", "/C:/Windows/win.ini", "/missing.js"]
        {
            assert!(assets.get(path, true).is_none(), "{path}");
        }
    }
}
