//! Compiled URL rules in a file. The engine reads them from there instead of
//! the heap, and the next start with the same lists needs no build.
//!
//! The engine trusts the file, and a checksum does not stop someone who writes
//! a wrong file on purpose. What protects it is its place: a directory that
//! only the proxy's user can enter, inside the one that holds the CA key.
//! Whoever can write there can already replace the key.

use crate::state::random_token;
use aws_lc_rs::digest;
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};
use tipiti_filter::url::{CompiledRules, RulesKey, Scriptlet, UrlEngine};
use tipiti_platform::files;

/// Raise this when the format changes or the same lists give other rules than
/// before, so that files from the same program version are not used any more.
const REVISION: &str = "3";

pub struct SavedRules {
    directory: PathBuf,
    in_use: Mutex<()>,
    has_failed: AtomicBool,
}

/// Everything that rules are made from. `inputs` is the core's description of
/// the lists and the user's own rules.
pub fn key(inputs: &str, resources: Option<&str>) -> RulesKey {
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut add = |part: &str| {
        // With the length, no two different sequences give the same bytes.
        hash.update(&(part.len() as u64).to_le_bytes());
        hash.update(part.as_bytes());
    };
    add(env!("CARGO_PKG_VERSION"));
    add(REVISION);
    add(inputs);
    add(if resources.is_some() { "resources" } else { "" });
    add(resources.unwrap_or_default());
    for scriptlet in tipiti_rewrite::scriptlets::BUILT_IN {
        add(scriptlet.name);
        add(&scriptlet.aliases.join(" "));
        add(scriptlet.source);
    }
    let mut key = RulesKey::default();
    key.copy_from_slice(hash.finish().as_ref());
    key
}

pub fn scriptlets() -> impl Iterator<Item = Scriptlet> {
    tipiti_rewrite::scriptlets::BUILT_IN.iter().map(|s| Scriptlet {
        name: s.name,
        aliases: s.aliases,
        source: s.source,
    })
}

impl SavedRules {
    pub fn new(directory: PathBuf) -> Self {
        Self { directory, in_use: Mutex::default(), has_failed: AtomicBool::new(false) }
    }

    /// Two builds can run at once. Hold this from saving or opening a file
    /// until the others are removed, so that no one removes a file that is new.
    pub fn lock(&self) -> MutexGuard<'_, ()> {
        self.in_use.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes rules to a new file and uses them from there. Without a file, for
    /// example because the disk is full, they stay on the heap.
    pub fn save(
        &self,
        compiled: CompiledRules,
        key: &RulesKey,
        resources: Option<&str>,
    ) -> io::Result<(UrlEngine, Option<PathBuf>)> {
        // Never the name of a file that is still mapped: its content must not
        // change, and Windows does not replace it.
        let path = self.directory.join(format!("{}.rules", random_token()));
        let saved = files::create_private_directory(&self.directory)
            .and_then(|()| files::write_private(&path, compiled.as_bytes()))
            .map_err(|e| e.to_string())
            .and_then(|()| self.open_file(&path, key, resources))
            .and_then(|mapped| mapped.ok_or_else(|| "the new file has another key".into()));
        match saved {
            Ok(mapped) => {
                self.has_failed.store(false, Ordering::Relaxed);
                Ok((mapped, Some(path)))
            }
            Err(error) => {
                let _ = fs::remove_file(&path);
                // Every update of the lists would repeat it.
                if !self.has_failed.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "tipitid: the URL rules stay in memory, because {} cannot be used: {error}",
                        self.directory.display()
                    );
                }
                Ok((compiled.into_engine(scriptlets(), resources)?, None))
            }
        }
    }

    /// The rules for `key` from an earlier build, if there are any.
    pub fn open(&self, key: &RulesKey, resources: Option<&str>) -> Option<(UrlEngine, PathBuf)> {
        let is_complete = |path: &PathBuf| path.extension().is_some_and(|e| e == "rules");
        self.files().filter(is_complete).find_map(|path| match self.open_file(&path, key, resources) {
            Ok(engine) => engine.map(|engine| (engine, path)),
            Err(error) => {
                eprintln!("tipitid: {} is not used: {error}", path.display());
                None
            }
        })
    }

    fn open_file(
        &self,
        path: &Path,
        key: &RulesKey,
        resources: Option<&str>,
    ) -> Result<Option<UrlEngine>, String> {
        // SAFETY: `save` writes each file once, under a name of its own, and
        // renames it into place when it is complete. Only the proxy's user can
        // enter the directory; the module's description says why that is enough.
        unsafe { UrlEngine::open(path, key, scriptlets(), resources) }.map_err(|e| e.to_string())
    }

    /// Removes everything but `current` files, such as older rules and what a crash
    /// left behind. Windows cannot delete a mapped file; the next call tries
    /// again.
    pub fn remove_others(&self, current: &[PathBuf]) {
        for path in self.files().filter(|path| !current.contains(path)) {
            let _ = fs::remove_file(path);
        }
    }

    fn files(&self) -> impl Iterator<Item = PathBuf> {
        fs::read_dir(&self.directory).into_iter().flatten().flatten().map(|entry| entry.path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tipiti_filter::url::RuleTexts;

    const RESOURCES: &str = r#"[{"name":"mine.js","aliases":[],"kind":{"mime":"application/javascript"},"content":"ZnVuY3Rpb24gbWluZSgpIHt9"}]"#;

    struct Fixture {
        saved: SavedRules,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let directory = std::env::temp_dir().join(format!("tipiti-saved-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            Self { saved: SavedRules::new(directory) }
        }

        fn save(&self, rule: &str, key: &RulesKey) -> (UrlEngine, Option<PathBuf>) {
            self.saved.save(compiled(rule, key), key, None).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.saved.directory);
            let _ = fs::remove_file(&self.saved.directory);
        }
    }

    fn compiled(rules: &str, key: &RulesKey) -> CompiledRules {
        let mut texts = RuleTexts::default();
        texts.add(rules);
        texts.end_list();
        texts.compile(key)
    }

    fn blocks(engine: &UrlEngine, path: &str) -> bool {
        let url = format!("https://cdn.example{path}");
        engine.check(&url, "https://site.example/", "script", "get").blocked_by.is_some()
    }

    #[test]
    fn the_key_covers_every_input() {
        let keys = [
            key("a", None),
            key("b", None),
            key("a", Some("")),
            key("a", Some("x")),
            key("ax", None),
            key("", Some("a")),
        ];
        for (n, one) in keys.iter().enumerate() {
            assert!(!keys[..n].contains(one), "inputs {n} have the key of other inputs");
        }
        assert_eq!(key("a", Some("x")), keys[3]);
    }

    #[test]
    fn saved_rules_are_found_again_with_the_right_numbers() {
        let fixture = Fixture::new("again");
        let key = key("lists", Some(RESOURCES));
        let numbers = (2, tipiti_rewrite::scriptlets::BUILT_IN.len() + 1);
        let built = compiled("/one.js\n/two.js", &key);
        let (mapped, file) = fixture.saved.save(built, &key, Some(RESOURCES)).unwrap();
        assert_eq!((mapped.rules, mapped.scriptlets), numbers);
        assert!(file.is_some() && blocks(&mapped, "/one.js"));
        drop(mapped);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            let modes = (mode(&fixture.saved.directory), mode(file.as_ref().unwrap()));
            assert_eq!(modes, (0o700, 0o600), "modes of the directory and the file");
        }

        let restarted = SavedRules::new(fixture.saved.directory.clone());
        let (engine, path) = restarted.open(&key, Some(RESOURCES)).expect("the saved rules");
        assert_eq!((engine.rules, engine.scriptlets), numbers);
        assert_eq!(Some(path), file);
        assert!(blocks(&engine, "/two.js") && !blocks(&engine, "/three.js"));
        assert!(restarted.open(&[0; 32], None).is_none(), "rules for another key were used");
    }

    #[test]
    fn a_new_file_replaces_the_mapped_one() {
        let fixture = Fixture::new("replace");
        let (old, _) = fixture.save("/old.js", &[1; 32]);
        fs::write(fixture.saved.directory.join("crashed.rules.tmp"), "half").unwrap();
        let (new, file) = fixture.save("/new.js", &[2; 32]);
        let files = [file.unwrap()];
        fixture.saved.remove_others(&files);
        assert!(blocks(&old, "/old.js") && blocks(&new, "/new.js"), "both work while both are in use");
        drop(old);
        fixture.saved.remove_others(&files);
        assert_eq!(fixture.saved.files().collect::<Vec<_>>(), files);
    }

    #[test]
    fn a_damaged_file_is_not_used() {
        let fixture = Fixture::new("damaged");
        let (engine, file) = fixture.save("/a.js", &[1; 32]);
        drop(engine);
        let file = file.unwrap();
        let mut bytes = fs::read(&file).unwrap();
        bytes[100] ^= 1;
        fs::write(&file, bytes).unwrap();
        assert!(fixture.saved.open(&[1; 32], None).is_none(), "damaged rules were used");
    }

    #[test]
    fn without_a_file_the_engine_stays_in_memory() {
        let fixture = Fixture::new("blocked");
        // A file where the directory should be.
        fs::write(&fixture.saved.directory, "").unwrap();
        for attempt in 1..=2 {
            let (engine, file) = fixture.save("/a.js", &[1; 32]);
            assert_eq!(file, None, "attempt {attempt}");
            assert!(blocks(&engine, "/a.js"), "attempt {attempt}: the engine lost its rules");
            assert!(fixture.saved.has_failed.load(Ordering::Relaxed), "attempt {attempt}: not recorded");
        }
        fs::remove_file(&fixture.saved.directory).unwrap();
        assert!(fixture.save("/a.js", &[1; 32]).1.is_some(), "it works again");
        assert!(!fixture.saved.has_failed.load(Ordering::Relaxed), "the next failure has to be logged");
        assert_eq!(fixture.saved.files().count(), 1);
    }
}
