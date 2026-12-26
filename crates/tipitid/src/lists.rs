//! Keeps list files current and compiles them into one domain set. A failed or
//! oversized update never replaces a working one.

use crate::{
    fetch::{self, Fetched, Lookup, Validators},
    journal::unix_seconds,
    store::{self, Stored},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tipiti_filter::{Compiler, DomainSet, PARSER_REVISION};
use tipiti_protocol::{
    api::ListStatus,
    config::{Config, ListConfig, ListKind},
};
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;

const FIRST_RETRY: u64 = 60;
const MAX_RETRY: u64 = 6 * 3600;

/// What is known about a downloaded list.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Meta {
    url: String,
    /// Unix seconds of the last successful check.
    checked: u64,
    /// Unix seconds of the last new text, even if only comments changed.
    updated: u64,
    /// Hash of the domain rules. Earlier versions counted downloads instead.
    #[serde(default)]
    version: u64,
    /// Hash of the rules for the URL engine; 0 if an earlier version saved the
    /// list.
    #[serde(default)]
    url_version: u64,
    /// Size of the text.
    bytes: u64,
    /// Size of the file. Earlier versions saved the text as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file_bytes: Option<u64>,
    domains: u64,
    skipped: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    modified: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip)]
    failures: u32,
    #[serde(skip)]
    retry_at: u64,
    /// The file could not be read to its end.
    #[serde(skip)]
    is_unreadable: bool,
}

/// `(id, allow list, version)` of a list in a compiled set.
type Input = (String, bool, u64);

/// Identifies the inputs of the compiled set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Compiled {
    file: String,
    /// [`PARSER_REVISION`] of the program that compiled it.
    #[serde(default)]
    parser: u32,
    inputs: Vec<Input>,
}

#[derive(Default, Serialize, Deserialize)]
struct Index {
    #[serde(default)]
    lists: BTreeMap<String, Meta>,
    #[serde(default)]
    compiled: Compiled,
}

#[derive(Default)]
struct State {
    index: Index,
    /// Why the last compilation did not take effect.
    compile_error: Option<String>,
    /// Lists the user asked to update now; `None` in the list means all.
    requested: Vec<Option<String>>,
}

pub struct Lists {
    directory: PathBuf,
    state: Mutex<State>,
    wake: Notify,
}

impl Lists {
    pub fn open(directory: PathBuf) -> std::io::Result<Self> {
        tipiti_platform::files::create_private_directory(&directory)?;
        // A damaged index only costs another download.
        let index = fs::read(directory.join("index.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Ok(Self { directory, state: Mutex::new(State { index, ..State::default() }), wake: Notify::new() })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn compressed_file(&self, id: &str) -> PathBuf {
        self.directory.join(format!("{id}.txt.gz"))
    }

    /// Where earlier versions saved the text of a list.
    fn plain_file(&self, id: &str) -> PathBuf {
        self.directory.join(format!("{id}.txt"))
    }

    /// The saved file of a list, if it has one.
    fn file(&self, id: &str) -> PathBuf {
        let (compressed, plain) = (self.compressed_file(id), self.plain_file(id));
        if compressed.is_file() || !plain.is_file() { compressed } else { plain }
    }

    /// Waits for the disk, so call it off the async threads.
    fn save_index(&self) {
        self.index_writer()();
    }

    /// Writes the index as it is now, whenever it is called.
    fn index_writer(&self) -> impl FnOnce() + Send + 'static {
        let bytes = serde_json::to_vec(&self.state().index).unwrap_or_default();
        let path = self.directory.join("index.json");
        move || drop(tipiti_platform::files::write_atomic(&path, &bytes))
    }

    /// Whether the file of a downloaded list is missing, could not be read or has
    /// another size than when it was saved. A power loss can cut off the end of
    /// a file.
    fn is_damaged(&self, id: &str, meta: &Meta) -> bool {
        let (is_downloaded, size) = (meta.updated > 0, meta.file_bytes.unwrap_or(meta.bytes));
        let is_whole = || fs::metadata(self.file(id)).is_ok_and(|file| file.len() == size);
        is_downloaded && (meta.is_unreadable || !is_whole())
    }

    /// Remembers that a file could not be read, so that the list is downloaded
    /// again: at once, unless that has just happened.
    pub fn report_unreadable(&self, id: &str) {
        if let Some(meta) = self.state().index.lists.get_mut(id) {
            meta.is_unreadable = true;
            meta.failures = meta.failures.max(1);
            meta.retry_at = meta.retry_at.max(meta.checked + FIRST_RETRY);
        }
        self.wake.notify_one();
    }

    /// Ids, versions and paths of downloaded lists that are enabled, for the
    /// URL engine. The version stands for the rules of that engine only. It is 0
    /// if they are not known, as in a file left from another address.
    ///
    /// The engine often has the rules of a damaged file already. If not, it
    /// notices the damage, except in the plain text of an earlier version.
    #[cfg(feature = "proxy")]
    pub fn files(&self, config: &Config) -> Vec<(String, u64, PathBuf)> {
        let state = self.state();
        let lists = config.filter.list.iter().filter(|l| l.enabled && l.kind == ListKind::Block);
        lists
            .map(|l| (l, state.index.lists.get(&l.id).filter(|m| m.url == l.url)))
            .filter(|(l, meta)| {
                !meta.is_some_and(|m| m.is_unreadable || m.url_version == 0 && self.is_damaged(&l.id, m))
            })
            .map(|(l, meta)| (l.id.clone(), meta.map_or(0, |m| m.url_version), self.file(&l.id)))
            .filter(|(_, version, path)| *version != 0 || path.is_file())
            .collect()
    }

    /// Asks the update task to download one list, or all of them.
    pub fn request_update(&self, id: Option<String>) {
        self.state().requested.push(id);
        self.wake.notify_one();
    }

    /// Tells the update task that the configuration changed.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    pub fn status(&self, config: &Config) -> Vec<ListStatus> {
        let state = self.state();
        let status = |list: &ListConfig| {
            let meta =
                state.index.lists.get(&list.id).filter(|m| m.url == list.url).cloned().unwrap_or_default();
            ListStatus {
                id: list.id.clone(),
                name: if list.name.is_empty() { list.id.clone() } else { list.name.clone() },
                url: list.url.clone(),
                enabled: list.enabled,
                kind: list.kind,
                domains: meta.domains,
                skipped: meta.skipped,
                updated: meta.updated,
                bytes: meta.bytes,
                error: meta.error,
            }
        };
        config.filter.list.iter().map(status).collect()
    }

    pub fn warnings(&self, config: &Config) -> Vec<String> {
        let mut warnings: Vec<_> = self.state().compile_error.iter().cloned().collect();
        for list in self.status(config).into_iter().filter(|l| l.enabled) {
            if let Some(error) = list.error {
                warnings.push(format!("List \"{}\" was not updated: {error}", list.name));
            }
        }
        warnings
    }

    /// The enabled lists that have rules, in their files or among the `compiled`
    /// lists, whose rules can be taken from the previous set.
    fn inputs(&self, config: &Config, compiled: &[Input]) -> Vec<Input> {
        let state = self.state();
        let enabled = config.filter.list.iter().filter(|l| l.enabled);
        enabled
            .filter_map(|l| {
                // Before the first download, the file can be from an earlier address.
                let meta = state.index.lists.get(&l.id).filter(|m| m.url == l.url && m.updated > 0)?;
                let input = (l.id.clone(), l.kind == ListKind::Allow, meta.version);
                let is_readable = || self.file(&l.id).is_file() && !self.is_damaged(&l.id, meta);
                (compiled.contains(&input) || is_readable()).then_some(input)
            })
            .collect()
    }

    /// Ids of enabled lists that have to be downloaded again.
    fn damaged(&self, config: &Config) -> Vec<String> {
        let state = self.state();
        let is_damaged = |l: &&ListConfig| {
            let meta = state.index.lists.get(&l.id).filter(|m| l.enabled && m.url == l.url);
            meta.is_some_and(|m| self.is_damaged(&l.id, m))
        };
        config.filter.list.iter().filter(is_damaged).map(|l| l.id.clone()).collect()
    }

    /// The last compiled set, whatever its age. Lists removed since then are
    /// ignored through the policy masks until the next compilation.
    pub fn open_compiled(&self) -> Arc<DomainSet> {
        let file = self.state().index.compiled.file.clone();
        if file.is_empty() {
            return Arc::default();
        }
        DomainSet::open(&self.directory.join(file)).map(Arc::new).unwrap_or_else(|_| {
            // Damaged, or written by another version of Tipiti. Forget it, or
            // `compile` would find the same inputs and leave the set empty.
            self.state().index.compiled = Compiled::default();
            Arc::default()
        })
    }

    /// Deletes what is left of lists that are no longer in the configuration.
    /// Downloads and this run one after the other in the same task, so a list
    /// removed during its download is deleted right after it.
    fn forget_removed(&self, config: &Config) {
        let is_configured = |id: &str| config.filter.list.iter().any(|list| list.id == id);
        for entry in fs::read_dir(&self.directory).into_iter().flatten().flatten() {
            let name = entry.file_name();
            // Ids have no dots.
            let Some((id, end)) = name.to_str().and_then(|name| name.split_once('.')) else { continue };
            if ["txt.gz", "txt", "tmp"].contains(&end) && !is_configured(id) {
                let _ = fs::remove_file(entry.path());
            }
        }
        let mut state = self.state();
        let known = state.index.lists.len();
        state.index.lists.retain(|id, _| is_configured(id));
        if state.index.lists.len() < known {
            drop(state);
            self.save_index();
        }
    }

    /// Compiles the enabled lists if their content changed. `None` means that
    /// the set in use is still right, or that the new one was rejected.
    /// Reads and sorts whole lists, so call it off the async threads. `seed`
    /// names the file, and hashes are made with it unless the set takes over
    /// lists of the previous one.
    pub fn compile(&self, config: &Config, seed: u64) -> Option<Arc<DomainSet>> {
        self.forget_removed(config);
        let previous = self.state().index.compiled.clone();
        // Another version can find other rules in the same lists, so it reads all.
        let has_same_parser = previous.parser == PARSER_REVISION;
        let reusable = if has_same_parser { &previous.inputs[..] } else { &[] };
        let inputs = self.inputs(config, reusable);
        let damaged = self.damaged(config);
        let is_in = |inputs: &[Input], id: &String| inputs.iter().any(|(input, ..)| input == id);
        let left_out = || damaged.iter().filter(|id| !is_in(&inputs, id));
        let warning = (!damaged.is_empty()).then(|| {
            let effect = if left_out().any(|id| is_in(&previous.inputs, id)) {
                "The previous lists stay active"
            } else if left_out().next().is_some() {
                "Some rules are missing"
            } else {
                "DNS still has all rules"
            };
            let ids = damaged.join(", ");
            format!("{effect} until the next download: the files of these lists are damaged: {ids}")
        });
        let is_current =
            has_same_parser && previous.inputs == inputs && self.directory.join(&previous.file).is_file();
        // The set in use still has the rules that a damaged file has lost.
        if is_current || left_out().any(|id| is_in(&previous.inputs, id)) {
            self.state().compile_error = warning;
            return None;
        }
        let mut earlier = None;
        if has_same_parser && inputs.iter().any(|input| previous.inputs.contains(input)) {
            let Ok(set) = DomainSet::open(&self.directory.join(&previous.file)) else {
                self.state().index.compiled = Compiled::default();
                return self.compile(config, seed);
            };
            earlier = Some((set, &previous.inputs[..]));
        }
        // The old file may still be mapped, so each set gets its own name.
        let file = format!("domains-{seed:016x}.bin");
        let limit = config.limits.lists.bytes();
        let result = self.compile_to(&self.directory.join(&file), &inputs, earlier, limit, seed);
        tipiti_platform::memory::trim();
        let mut state = self.state();
        match result {
            Ok(set) => {
                state.compile_error = warning;
                state.index.compiled = Compiled { file: file.clone(), parser: PARSER_REVISION, inputs };
                drop(state);
                self.save_index();
                self.remove_old_sets(&file);
                Some(Arc::new(set))
            }
            Err(error) => {
                // An earlier set can be unreadable, or compiled before any list was there.
                let effect = if previous.inputs.is_empty() {
                    "No list is active"
                } else {
                    "The previous lists stay active"
                };
                state.compile_error = Some(format!("{effect}: {error}"));
                None
            }
        }
    }

    /// Takes the rules of lists that did not change from the earlier set.
    fn compile_to(
        &self,
        path: &Path,
        inputs: &[Input],
        earlier: Option<(DomainSet, &[Input])>,
        limit: u64,
        seed: u64,
    ) -> Result<DomainSet, String> {
        let ids = inputs.iter().map(|(id, ..)| id.clone()).collect();
        let mut compiler = Compiler::new(seed, ids).limit(limit);
        let mut kept = Vec::new();
        if let Some((set, compiled)) = earlier {
            let place = |input| inputs.iter().position(|i| i == input).map(|index| index as u8);
            let places: Vec<_> = compiled.iter().map(place).collect();
            if compiler.keep(set, &places) {
                kept = places;
            }
        }
        for (index, (id, allow, _)) in inputs.iter().enumerate() {
            let index = index as u8;
            if kept.contains(&Some(index)) {
                continue;
            }
            let added = store::open(&self.file(id)).and_then(|list| compiler.add_list(index, *allow, list));
            added.map_err(|error| {
                self.report_unreadable(id);
                format!("cannot read list {id:?}: {error}")
            })?;
        }
        compiler.write(path).map_err(|e| e.to_string())
    }

    /// Windows cannot delete a mapped file; the next compilation tries again.
    fn remove_old_sets(&self, current: &str) {
        for entry in fs::read_dir(&self.directory).into_iter().flatten().flatten() {
            let name = entry.file_name();
            // The id of a list can start with `domains-` too.
            let is_set = |n: &str| n.starts_with("domains-") && (n.ends_with(".bin") || n.ends_with(".tmp"));
            if name.to_str().is_some_and(|n| is_set(n) && n != current) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Lists to download now.
    fn due(&self, config: &Config, now: u64) -> Vec<ListConfig> {
        let mut state = self.state();
        let requested = std::mem::take(&mut state.requested);
        let interval = u64::from(config.filter.update_hours) * 3600;
        let is_due = |list: &&ListConfig| {
            if !list.enabled {
                return false;
            }
            if requested.iter().any(|r| r.as_deref().is_none_or(|id| id == list.id)) {
                return true;
            }
            match state.index.lists.get(&list.id).filter(|m| m.url == list.url) {
                None => true,
                Some(meta) if meta.failures > 0 => now >= meta.retry_at,
                Some(meta) if self.is_damaged(&list.id, meta) => true,
                Some(meta) => meta.checked == 0 || interval > 0 && now >= meta.checked + interval,
            }
        };
        config.filter.list.iter().filter(is_due).cloned().collect()
    }

    /// Seconds until some list needs attention.
    fn next_due(&self, config: &Config, now: u64) -> u64 {
        let state = self.state();
        let interval = u64::from(config.filter.update_hours) * 3600;
        let enabled = config.filter.list.iter().filter(|l| l.enabled);
        let next = enabled.filter_map(|list| match state.index.lists.get(&list.id) {
            Some(meta) if meta.failures > 0 => Some(meta.retry_at),
            Some(meta) if interval > 0 => Some(meta.checked + interval),
            _ => None,
        });
        next.min().unwrap_or(now + 24 * 3600).saturating_sub(now).max(1)
    }

    /// Downloads everything that is due. Returns after one pass.
    pub async fn update_due(&self, config: &Config, lookup: &impl Lookup, tls: &TlsConnector) {
        let due = self.due(config, unix_seconds());
        if due.is_empty() {
            return;
        }
        for list in due {
            let result = self.update_one(&list, config.limits.list_download.bytes(), lookup, tls).await;
            let now = unix_seconds();
            let mut state = self.state();
            let meta = state.index.lists.entry(list.id.clone()).or_default();
            match result {
                Ok(Some(new)) => *meta = new,
                Ok(None) => (meta.checked, meta.error, meta.failures) = (now, None, 0),
                Err(error) => {
                    // The previous file stays, and so do its numbers.
                    if meta.url != list.url {
                        *meta = Meta { url: list.url.clone(), ..Meta::default() };
                    }
                    meta.failures = meta.failures.saturating_add(1);
                    meta.retry_at = now + (FIRST_RETRY << (meta.failures - 1).min(10)).min(MAX_RETRY);
                    meta.error = Some(error);
                }
            }
        }
        let write = self.index_writer();
        let _ = off_thread(move || {
            write();
            Ok(())
        })
        .await;
    }

    /// `None` means that the list did not change. A damaged list is downloaded
    /// even then.
    async fn update_one(
        &self,
        list: &ListConfig,
        limit: u64,
        lookup: &impl Lookup,
        tls: &TlsConnector,
    ) -> Result<Option<Meta>, String> {
        let previous = self.state().index.lists.get(&list.id).cloned();
        let previous = previous
            .filter(|m| m.url == list.url && self.file(&list.id).is_file() && !self.is_damaged(&list.id, m));
        let validators = previous
            .as_ref()
            .map(|m| Validators { etag: m.etag.clone(), modified: m.modified.clone() })
            .unwrap_or_default();
        let temporary = self.directory.join(format!("{}.tmp", list.id));
        let result = self.download(list, limit, lookup, tls, &validators, &temporary).await;
        let outcome = match result {
            Ok(Some((validators, Stored { bytes, file_bytes, found }))) => {
                let has_same_rules =
                    |m: &Meta| (m.version, m.url_version) == (found.domain_hash, found.url_hash);
                let same = previous.filter(has_same_rules);
                // Someone could not read the file during the download. It stays
                // marked, so the next pass replaces it.
                let is_unreadable =
                    |lists: &Index| lists.lists.get(&list.id).is_some_and(|m| m.is_unreadable);
                if same.is_some() && is_unreadable(&self.state().index) {
                    let _ = fs::remove_file(&temporary);
                    return Ok(None);
                }
                // The file in place has the same rules, so another write and
                // sync would only wear out the disk.
                let file_bytes = same.as_ref().map_or(Some(file_bytes), |m| m.file_bytes);
                let (new, current) = (temporary.clone(), self.compressed_file(&list.id));
                let plain = self.plain_file(&list.id);
                let replaced = if same.is_some() {
                    // Waiting here could miss a report about the file that stays.
                    Ok(())
                } else {
                    off_thread(move || {
                        replace(&new, &current).map_err(|e| format!("cannot save the list: {e}"))?;
                        let _ = fs::remove_file(plain);
                        Ok(())
                    })
                    .await
                };
                replaced.map(|()| {
                    let now = unix_seconds();
                    Some(Meta {
                        url: list.url.clone(),
                        checked: now,
                        updated: now,
                        version: found.domain_hash,
                        url_version: found.url_hash,
                        bytes,
                        file_bytes,
                        domains: found.count.domains,
                        skipped: found.count.skipped,
                        etag: validators.etag,
                        modified: validators.modified,
                        ..Meta::default()
                    })
                })
            }
            Ok(None) => Ok(None),
            Err(error) => Err(error),
        };
        let _ = fs::remove_file(&temporary);
        outcome
    }

    async fn download(
        &self,
        list: &ListConfig,
        limit: u64,
        lookup: &impl Lookup,
        tls: &TlsConnector,
        validators: &Validators,
        temporary: &Path,
    ) -> Result<Option<(Validators, Stored)>, String> {
        if list.url.starts_with("http://") || list.url.starts_with("https://") {
            return Ok(match fetch::fetch(lookup, tls, &list.url, validators, limit, temporary).await? {
                Fetched::NotModified => None,
                Fetched::Saved(validators, stored) => Some((validators, stored)),
            });
        }
        let read = |error| format!("cannot read {}: {error}", list.url);
        let metadata = fs::metadata(&list.url).map_err(read)?;
        if metadata.len() > limit {
            return Err(format!(
                "the list has {} bytes | expected: at most {limit} (limits.list_download)",
                metadata.len()
            ));
        }
        // The modification time works like an ETag.
        let stamp = metadata.modified().ok().map(|t| format!("{t:?}"));
        if stamp.is_some() && stamp == validators.modified {
            return Ok(None);
        }
        let (source, copy) = (list.url.clone(), temporary.to_owned());
        let stored = off_thread(move || {
            let file = File::open(&source).map_err(|error| format!("cannot read {source}: {error}"))?;
            store::store(file, false, limit, &copy)
        });
        Ok(Some((Validators { etag: None, modified: stamp }, stored.await?)))
    }

    /// Waits until a list is due, an update is requested or `wake` is called.
    pub async fn wait(&self, config: &Config) {
        let seconds = self.next_due(config, unix_seconds());
        let _ = tokio::time::timeout(Duration::from_secs(seconds), self.wake.notified()).await;
    }
}

/// Runs work on a whole list where it cannot delay DNS answers. A small machine
/// has only one async thread, and the listeners share it.
async fn off_thread<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work).await.map_err(|e| format!("the update failed: {e}"))?
}

/// Puts a stored list in place of the previous one.
fn replace(temporary: &Path, path: &Path) -> std::io::Result<()> {
    // The index is synced too. Without this, it could survive a power loss that
    // the end of the list does not.
    File::options().write(true).open(temporary)?.sync_all()?;
    fs::rename(temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use tipiti_protocol::ByteSize;

    struct NoLookup;
    impl Lookup for NoLookup {
        async fn addresses(&self, _: &str) -> Vec<IpAddr> {
            Vec::new()
        }
    }

    struct Fixture {
        directory: PathBuf,
        lists: Lists,
        config: Config,
        tls: TlsConnector,
    }

    impl Fixture {
        /// Lists are local files, which take the same path as downloads.
        fn new(name: &str, contents: &[&str]) -> Self {
            let directory = std::env::temp_dir().join(format!("tipiti-lists-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).unwrap();
            let mut config = Config::default();
            config.filter.list.clear();
            for (n, content) in contents.iter().enumerate() {
                let source = directory.join(format!("source{n}.txt"));
                fs::write(&source, content).unwrap();
                config.filter.list.push(ListConfig {
                    id: format!("list{n}"),
                    name: String::new(),
                    url: source.display().to_string(),
                    enabled: true,
                    kind: ListKind::Block,
                });
            }
            Self {
                lists: Lists::open(directory.join("data")).unwrap(),
                directory,
                config,
                tls: fetch::tls_connector(),
            }
        }

        async fn update(&self, seed: u64) -> Option<Arc<DomainSet>> {
            self.lists.request_update(None);
            self.lists.update_due(&self.config, &NoLookup, &self.tls).await;
            self.lists.compile(&self.config, seed)
        }

        fn rewrite(&self, n: usize, content: &str) {
            // Some file systems have coarse timestamps.
            std::thread::sleep(Duration::from_millis(20));
            fs::write(&self.config.filter.list[n].url, content).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn blocks(set: &DomainSet, name: &str) -> bool {
        set.lookup(name.as_bytes(), u64::MAX).is_some()
    }

    #[tokio::test]
    async fn updates_compile_once_and_survive_a_restart() {
        let fixture = Fixture::new("restart", &["||a.com^\n", "||b.com^\nx.com##.ad\n"]);
        let set = fixture.update(1).await.unwrap();
        assert!(blocks(&set, "a.com") && blocks(&set, "b.com"));
        assert!(fixture.update(2).await.is_none(), "nothing changed");
        let status = fixture.lists.status(&fixture.config);
        assert_eq!((status[1].domains, status[1].skipped), (1, 1));
        let reopened = Lists::open(fixture.directory.join("data")).unwrap();
        assert!(blocks(&reopened.open_compiled(), "a.com"));
        assert!(reopened.compile(&fixture.config, 3).is_none());
    }

    /// After an upgrade the lists are the same, but the compiled file is not.
    #[tokio::test]
    async fn unreadable_sets_are_compiled_again_from_the_same_lists() {
        const VERSION_AT: usize = 8;
        let fixture = Fixture::new("version", &["||a.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        let data = fixture.directory.join("data");
        for (seed, at) in [(2, VERSION_AT), (3, 40)] {
            let compiled = fixture.lists.state().index.compiled.file.clone();
            let mut bytes = fs::read(data.join(&compiled)).unwrap();
            bytes[at] ^= 1;
            fs::write(data.join(&compiled), bytes).unwrap();

            let restarted = Lists::open(data.clone()).unwrap();
            assert!(restarted.open_compiled().is_empty(), "a file with a different byte {at} was used");
            let set = restarted.compile(&fixture.config, seed);
            let set = set.unwrap_or_else(|| panic!("byte {at} changed: not compiled | expected: a new set"));
            assert!(blocks(&set, "a.com"), "byte {at} changed: a.com is not blocked");
            assert!(restarted.compile(&fixture.config, 9).is_none(), "compiled again without a reason");
            fixture.lists.state().index.compiled = restarted.state().index.compiled.clone();
        }
    }

    /// Nothing blocks then, so the panel must not claim that older lists do.
    #[tokio::test]
    async fn a_failed_compilation_without_an_earlier_set_says_that_no_list_is_active() {
        let mut fixture = Fixture::new("no-set", &["||a.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        let big: String = (0..200_000).map(|n| format!("||host{n}.example^\n")).collect();
        fixture.rewrite(0, &big);
        fixture.config.limits.lists = ByteSize::mib(1);
        assert!(fixture.update(2).await.is_none());

        let data = fixture.directory.join("data");
        let compiled = data.join(&fixture.lists.state().index.compiled.file);
        fs::write(compiled, "from another version").unwrap();
        let restarted = Lists::open(data).unwrap();
        assert!(restarted.open_compiled().is_empty(), "an unreadable set was used");
        assert!(restarted.compile(&fixture.config, 3).is_none(), "the set has to exceed the limit");
        let warnings = restarted.warnings(&fixture.config);
        assert!(
            warnings.len() == 1 && warnings[0].starts_with("No list is active: "),
            "warnings: {warnings:?} | expected: one that starts with \"No list is active: \""
        );
    }

    /// The daemon compiles before it downloads, which leaves an empty set.
    #[tokio::test]
    async fn a_first_list_that_cannot_be_compiled_does_not_name_earlier_lists() {
        let big: String = (0..200_000).map(|n| format!("||host{n}.example^\n")).collect();
        let mut fixture = Fixture::new("first-big", &[&big]);
        fixture.config.limits.lists = ByteSize::mib(1);
        let empty = fixture.lists.compile(&fixture.config, 1);
        assert!(empty.is_some_and(|set| set.is_empty()), "expected an empty set before the download");
        assert!(fixture.update(2).await.is_none(), "the set has to exceed the limit");
        let warnings = fixture.lists.warnings(&fixture.config);
        assert!(
            warnings.len() == 1 && warnings[0].starts_with("No list is active: "),
            "warnings: {warnings:?} | expected: one that starts with \"No list is active: \""
        );
    }

    /// One turn of the daemon's loop, in which lists are only downloaded when due.
    async fn turn(lists: &Lists, fixture: &Fixture, seed: u64) -> Option<Arc<DomainSet>> {
        let before = lists.compile(&fixture.config, seed);
        lists.update_due(&fixture.config, &NoLookup, &fixture.tls).await;
        lists.compile(&fixture.config, seed + 1).or(before)
    }

    /// The source did not change, so its validators must not prevent the download.
    #[tokio::test]
    async fn a_damaged_list_is_downloaded_again() {
        let fixture = Fixture::new("damaged", &["||a.com^\n||b.com^\n", "||c.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        let file = fixture.lists.file("list0");
        for (seed, damage) in [(10, "shortened"), (20, "missing")] {
            match damage {
                "missing" => fs::remove_file(&file).unwrap(),
                _ => fs::write(&file, "||a.com^\n").unwrap(),
            }
            fixture.rewrite(1, &format!("||c{seed}.com^\n"));
            fixture.lists.request_update(Some("list1".into()));
            let lists = &fixture.lists;
            let set = turn(lists, &fixture, seed).await.unwrap_or_else(|| panic!("{damage}: not compiled"));
            for name in ["a.com", "b.com", &format!("c{seed}.com")] {
                assert!(blocks(&set, name), "{damage}: {name} is not blocked | expected: blocked");
            }
            assert_eq!(lists.warnings(&fixture.config), [""; 0], "{damage}: warnings after the download");
        }
    }

    #[tokio::test]
    async fn a_damaged_list_that_cannot_be_downloaded_keeps_the_previous_set_and_warns() {
        let mut fixture = Fixture::new("damaged-gone", &["||a.com^\n||b.com^\n", "||c.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        fs::write(fixture.lists.file("list0"), "||a.com^\n").unwrap();
        fs::remove_file(&fixture.config.filter.list[0].url).unwrap();
        fixture.rewrite(1, "||d.com^\n");
        let warns = |fixture: &Fixture, start: &str| {
            let warnings = fixture.lists.warnings(&fixture.config);
            assert!(
                warnings[0].starts_with(start) && warnings[0].contains("list0"),
                "warnings: {warnings:?} | expected: one about list0 that starts with {start:?}"
            );
        };
        // The set in use still has its rules, so other lists can change.
        let set = fixture.update(2).await.expect("a set with the other list");
        assert!(["a.com", "b.com", "d.com"].iter().all(|name| blocks(&set, name)) && !blocks(&set, "c.com"));
        warns(&fixture, "DNS still has all rules");
        fixture.config.filter.list[0].kind = ListKind::Allow;
        assert!(fixture.lists.compile(&fixture.config, 3).is_none(), "half a list replaced a whole one");
        warns(&fixture, "The previous lists stay active");
        fixture.config.filter.list[0].kind = ListKind::Block;
        let now = unix_seconds();
        assert_eq!(fixture.lists.due(&fixture.config, now + 5).len(), 0, "downloads without a pause");
        assert_eq!(fixture.lists.due(&fixture.config, now + FIRST_RETRY + 5).len(), 1);

        // Without an earlier set, the intact lists are better than none.
        fixture.lists.state().index.compiled = Compiled::default();
        let set = fixture.lists.compile(&fixture.config, 4).expect("a set of the intact lists");
        assert!(blocks(&set, "d.com") && !blocks(&set, "a.com"));
        assert!(fixture.lists.compile(&fixture.config, 5).is_none(), "compiled again without a reason");
        warns(&fixture, "Some rules are missing");
        // Nothing would tell the proxy that half of a plain text is missing.
        fixture.lists.state().index.lists.get_mut("list0").unwrap().url_version = 0;
        #[cfg(feature = "proxy")]
        assert_eq!(fixture.lists.files(&fixture.config).iter().map(|f| &f.0).collect::<Vec<_>>(), ["list1"]);

        // Lists that are not in use need no file.
        fixture.config.filter.list[0].enabled = false;
        fixture.lists.compile(&fixture.config, 6);
        assert!(!fixture.lists.warnings(&fixture.config).iter().any(|w| w.contains("list0")));
    }

    /// A changed bit leaves the size as it was, so only reading finds it.
    #[tokio::test]
    async fn a_file_with_a_wrong_checksum_is_downloaded_again() {
        let mut fixture = Fixture::new("checksum", &["||a.com^\n", "||b.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        let file = fixture.lists.file("list0");
        let mut bytes = fs::read(&file).unwrap();
        let checksum_at = bytes.len() - 8;
        bytes[checksum_at] ^= 1;
        fs::write(&file, bytes).unwrap();
        // Allowing instead of blocking compiles the list again.
        fixture.config.filter.list[0].kind = ListKind::Allow;

        assert!(fixture.lists.compile(&fixture.config, 2).is_none(), "a damaged list was used");
        let warnings = fixture.lists.warnings(&fixture.config);
        assert!(
            warnings[0].starts_with("The previous lists stay active: cannot read list \"list0\""),
            "warnings: {warnings:?} | expected: one that list0 cannot be read"
        );
        let now = unix_seconds();
        assert_eq!(fixture.lists.due(&fixture.config, now).len(), 0, "a download right after the last one");
        assert_eq!(fixture.lists.due(&fixture.config, now + FIRST_RETRY).len(), 1);

        fixture.lists.state().index.lists.get_mut("list0").unwrap().retry_at = now;
        let set = turn(&fixture.lists, &fixture, 3).await.expect("the list to be downloaded and compiled");
        assert!(set.lookup(b"a.com", u64::MAX).unwrap().allow && blocks(&set, "b.com"));
        assert_eq!(fixture.lists.warnings(&fixture.config), [""; 0]);
    }

    #[tokio::test]
    async fn plain_files_of_earlier_versions_stay_in_use_until_the_list_changes() {
        let fixture = Fixture::new("plain", &["||a.com^\n||b.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        let (compressed, plain) = (fixture.lists.file("list0"), fixture.lists.plain_file("list0"));
        fs::remove_file(&compressed).unwrap();
        fs::write(&plain, "||a.com^\n||b.com^\n").unwrap();
        fixture.lists.state().index.lists.get_mut("list0").unwrap().file_bytes = None;
        fixture.lists.state().index.compiled = Compiled::default();
        fixture.lists.save_index();

        let data = fixture.directory.join("data");
        let upgraded = Lists::open(data).unwrap();
        let set = turn(&upgraded, &fixture, 2).await.expect("a set of the plain file");
        assert!(blocks(&set, "a.com") && blocks(&set, "b.com"));
        assert!(plain.exists() && !compressed.exists(), "an unchanged list was downloaded again");

        fixture.rewrite(0, "||c.com^\n");
        upgraded.request_update(None);
        assert!(blocks(&turn(&upgraded, &fixture, 3).await.unwrap(), "c.com"));
        assert!(!plain.exists() && compressed.exists(), "expected only the compressed file of the new list");
    }

    /// Nothing but its size shows that a plain text lost its end.
    #[tokio::test]
    async fn a_shortened_plain_file_replaces_no_set_of_an_earlier_version() {
        let fixture = Fixture::new("upgrade", &["||a.com^\n||b.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        fs::remove_file(fixture.lists.compressed_file("list0")).unwrap();
        fs::write(fixture.lists.plain_file("list0"), "||a.com^\n").unwrap();
        {
            let mut state = fixture.lists.state();
            state.index.lists.get_mut("list0").unwrap().file_bytes = None;
            state.index.compiled.parser = 0;
        }
        assert!(fixture.lists.compile(&fixture.config, 2).is_none(), "half a list replaced a whole one");
        assert!(blocks(&fixture.lists.open_compiled(), "b.com"), "the previous set is gone");
        let warnings = fixture.lists.warnings(&fixture.config);
        assert!(
            warnings[0].starts_with("The previous lists stay active"),
            "warnings: {warnings:?} | expected: one that the previous lists stay active"
        );
        let set = turn(&fixture.lists, &fixture, 3).await.expect("a set after the download");
        assert!(blocks(&set, "a.com") && blocks(&set, "b.com"));
    }

    /// The report comes before, between and after the steps of the update.
    #[tokio::test]
    async fn a_file_found_damaged_during_its_download_is_replaced() {
        for steps in 1..=3 {
            let fixture = Fixture::new(&format!("report-{steps}"), &["||a.com^\n"]);
            drop(fixture.update(1).await.unwrap());
            let file = fixture.lists.file("list0");
            let whole = fs::read(&file).unwrap();
            let mut damaged = whole.clone();
            damaged[whole.len() - 8] ^= 1;
            fs::write(&file, &damaged).unwrap();

            fixture.rewrite(0, "! same rules\n||a.com^\n");
            fixture.lists.request_update(None);
            let lists = &fixture.lists;
            {
                let mut update = std::pin::pin!(lists.update_due(&fixture.config, &NoLookup, &fixture.tls));
                let mut is_done = false;
                for _ in 0..steps {
                    is_done = is_done || poll_once(update.as_mut()).await;
                    // Long enough for the work on the other thread.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                lists.report_unreadable("list0");
                if !is_done {
                    update.await;
                }
            }
            let is_damaged = || {
                let meta = lists.state().index.lists["list0"].clone();
                lists.is_damaged("list0", &meta)
            };
            assert!(is_damaged(), "step {steps}: the report was forgotten, but the file is still damaged");
            lists.request_update(None);
            lists.update_due(&fixture.config, &NoLookup, &fixture.tls).await;
            let is_replaced = fs::read(&file).unwrap() != damaged;
            assert!(!is_damaged() && is_replaced, "step {steps}: the file was not replaced");
        }
    }

    /// Polls once. Returns whether the future is done.
    async fn poll_once(mut future: std::pin::Pin<&mut impl Future<Output = ()>>) -> bool {
        std::future::poll_fn(|context| std::task::Poll::Ready(future.as_mut().poll(context).is_ready())).await
    }

    #[tokio::test]
    async fn rules_of_an_earlier_address_do_not_return_when_the_new_one_fails() {
        let mut fixture = Fixture::new("moved", &["||a.com^\n", "||b.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        fixture.config.filter.list[0].url = fixture.directory.join("missing.txt").display().to_string();
        let set = fixture.lists.compile(&fixture.config, 2).expect("a set without the old address");
        assert!(!blocks(&set, "a.com") && blocks(&set, "b.com"));
        fixture.lists.update_due(&fixture.config, &NoLookup, &fixture.tls).await;
        assert!(fixture.lists.warnings(&fixture.config)[0].contains("list0"), "the download did not fail");
        assert!(fixture.lists.compile(&fixture.config, 3).is_none(), "the rules of the old address are back");
    }

    /// Compiled sets have names that start the same way.
    #[tokio::test]
    async fn a_list_id_may_start_like_the_name_of_a_compiled_set() {
        let mut fixture = Fixture::new("id", &["||a.com^\n"]);
        fixture.config.filter.list[0].id = "domains-mine".into();
        for seed in [1, 2] {
            fixture.rewrite(0, &format!("||a{seed}.com^\n"));
            fixture.update(seed).await.unwrap();
            let (file, directory) = (fixture.lists.file("domains-mine"), fixture.directory.join("data"));
            assert!(file.is_file(), "the file of the list was deleted with the old sets");
            let sets = fs::read_dir(directory).unwrap().flatten();
            let sets = sets.filter(|e| e.path().extension().is_some_and(|e| e == "bin")).count();
            // Windows keeps a set as long as it is mapped, which it is not here.
            assert_eq!(sets, 1, "compiled sets after update {seed}");
        }
    }

    /// Neither file is written, and the panel still shows the new edition.
    #[tokio::test]
    async fn a_new_edition_with_the_same_rules_changes_no_file() {
        let fixture = Fixture::new("edition", &["! v1\n||a.com^\n/ads/*$script\n", "||b.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        let state = |lists: &Lists| {
            let state = lists.state();
            let meta = state.index.lists["list0"].clone();
            (state.index.compiled.file.clone(), meta)
        };
        let (set, before) = state(&fixture.lists);
        let file = fs::read(fixture.lists.file("list0")).unwrap();
        fixture.lists.state().index.lists.get_mut("list0").unwrap().updated = 1;

        fixture.rewrite(0, "! version 2\n||a.com^\n/ads/*$script\n");
        assert!(fixture.update(2).await.is_none(), "compiled because of a comment");
        let (same_set, after) = state(&fixture.lists);
        assert_eq!(same_set, set);
        assert!(fs::read(fixture.lists.file("list0")).unwrap() == file, "expected the file to stay");
        assert!(after.updated > 1 && after.modified != before.modified && after.bytes == before.bytes + 7);
        assert!(!fixture.lists.is_damaged("list0", &after), "the size of the kept file was forgotten");
        assert_eq!(fixture.lists.warnings(&fixture.config), [""; 0]);

        // The set needs no change for a URL rule, but the proxy and the file do.
        fixture.rewrite(0, "! version 2\n||a.com^\n/ads/*\n");
        assert!(fixture.update(3).await.is_none(), "compiled because of a URL rule");
        assert_ne!(state(&fixture.lists).1.url_version, after.url_version);
        assert!(fs::read(fixture.lists.file("list0")).unwrap() != file, "the new rule was not saved");

        fixture.rewrite(0, "! version 2\n||c.com^\n/ads/*\n");
        let set = fixture.update(4).await.expect("a new domain to be compiled");
        assert!(blocks(&set, "c.com") && blocks(&set, "b.com") && !blocks(&set, "a.com"));
    }

    #[cfg(feature = "proxy")]
    #[tokio::test]
    async fn the_proxy_sees_a_new_version_only_with_new_url_rules() {
        let mut fixture = Fixture::new("proxy", &["||a.com^\n/ads/*\n"]);
        let version = |fixture: &Fixture| fixture.lists.files(&fixture.config).first().map(|file| file.1);
        fixture.update(1).await.unwrap();
        let first = version(&fixture);
        fixture.rewrite(0, "||b.com^\n/ads/*\n");
        fixture.update(2).await.unwrap();
        assert_eq!(version(&fixture), first, "version after another domain");
        fixture.rewrite(0, "||b.com^\n/ads/*\n##.ad\n");
        fixture.update(3).await;
        assert_ne!(version(&fixture), first, "version after another URL rule");

        // It may have the rules already. If not, it reports that it cannot read them.
        fs::remove_file(fixture.lists.file("list0")).unwrap();
        assert!(version(&fixture).is_some(), "a list with a damaged file left the proxy");
        fixture.lists.report_unreadable("list0");
        assert_eq!(version(&fixture), None, "version of an unreadable list");
        fixture.config.filter.list[0].kind = ListKind::Allow;
        assert_eq!(version(&fixture), None, "version of an allow list");
    }

    #[tokio::test]
    async fn quick_successive_updates_all_take_effect() {
        let fixture = Fixture::new("quick", &["||a0.com^\n"]);
        fixture.update(1).await.unwrap();
        for n in 1..6 {
            fixture.rewrite(0, &format!("||a{n}.com^\n"));
            let set = fixture.update(n + 1).await.expect("a new version to compile");
            assert!(blocks(&set, &format!("a{n}.com")), "version {n}");
        }
    }

    #[tokio::test]
    async fn bad_updates_keep_the_previous_version() {
        let fixture = Fixture::new("bad", &["||a.com^\n"]);
        fixture.update(1).await.unwrap();
        for bad in ["<!doctype html><p>Service unavailable ||x^", ""] {
            fixture.rewrite(0, bad);
            assert!(fixture.update(2).await.is_none());
            let status = &fixture.lists.status(&fixture.config)[0];
            assert!(status.error.as_ref().unwrap().contains("no usable rules"), "{:?}", status.error);
            assert_eq!(status.domains, 1);
        }
        assert!(blocks(&fixture.lists.open_compiled(), "a.com"));
        assert_eq!(fixture.lists.warnings(&fixture.config).len(), 1);
        fixture.rewrite(0, "||c.com^\n");
        let set = fixture.update(3).await.unwrap();
        assert!(blocks(&set, "c.com") && !blocks(&set, "a.com"));
        assert_eq!(fixture.lists.warnings(&fixture.config), [""; 0]);
    }

    #[tokio::test]
    async fn oversized_sets_and_downloads_are_rejected_with_a_warning() {
        let mut fixture = Fixture::new("size", &["||a.com^\n"]);
        fixture.update(1).await.unwrap();
        let big: String = (0..200_000).map(|n| format!("||host{n}.example^\n")).collect();
        fixture.rewrite(0, &big);
        fixture.config.limits.lists = ByteSize::mib(1);
        assert!(fixture.update(2).await.is_none());
        let warnings = fixture.lists.warnings(&fixture.config);
        assert!(
            warnings[0].contains("previous lists stay active") && warnings[0].contains("limits.lists"),
            "{warnings:?}"
        );
        assert!(blocks(&fixture.lists.open_compiled(), "a.com"));
        fixture.config.limits.lists = ByteSize::mib(4);
        assert_eq!(fixture.lists.compile(&fixture.config, 3).unwrap().len(), 200_000);

        fixture.rewrite(0, &(big + "||more.example^\n"));
        fixture.config.limits.list_download = ByteSize::mib(1);
        assert!(fixture.update(4).await.is_none());
        assert!(fixture.lists.warnings(&fixture.config)[0].contains("limits.list_download"));
    }

    /// The test runtime has one thread, like the daemon on a small router.
    #[tokio::test]
    async fn other_tasks_run_while_a_list_is_copied_and_checked() {
        let fixture = Fixture::new("busy", &["||a.com^\n"]);
        let mut turns = 0;
        let others = async {
            loop {
                turns += 1;
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            biased;
            () = fixture.lists.update_due(&fixture.config, &NoLookup, &fixture.tls) => {}
            () = others => {}
        }
        assert_eq!(fixture.lists.status(&fixture.config)[0].domains, 1);
        assert!(turns >= 2, "turns of other tasks during the update: {turns} | expected: at least 2");
    }

    #[tokio::test]
    async fn disabling_a_list_recompiles_without_it() {
        let mut fixture = Fixture::new("disable", &["||a.com^\n", "||b.com^\n"]);
        fixture.update(1).await.unwrap();
        fixture.config.filter.list[0].enabled = false;
        let set = fixture.lists.compile(&fixture.config, 2).unwrap();
        assert!(!blocks(&set, "a.com") && blocks(&set, "b.com"));
    }

    /// Every kind of change gives the set that a full compilation gives.
    #[tokio::test]
    async fn unchanged_lists_come_from_the_previous_set() {
        const SEED: u64 = 1;
        let texts = ["||a.com^\n||x.com^\n", "||b.com^\n||x.com^\n", "||c.com^\n@@||x.com^\n"];
        let mut fixture = Fixture::new("reuse", &texts);
        drop(fixture.update(SEED).await.unwrap());
        let read_set = |fixture: &Fixture| {
            let file = fixture.lists.state().index.compiled.file.clone();
            fs::read(fixture.directory.join("data").join(file)).unwrap()
        };
        type Change = fn(&mut Fixture);
        let changes: [(&str, Change); 6] = [
            ("another text", |f| f.rewrite(1, "||new.com^\n||x.com^\n")),
            ("an allow list", |f| f.config.filter.list[0].kind = ListKind::Allow),
            ("a disabled list", |f| f.config.filter.list[2].enabled = false),
            ("an enabled list", |f| f.config.filter.list[2].enabled = true),
            ("another order", |f| f.config.filter.list.reverse()),
            ("a removed list", |f| drop(f.config.filter.list.remove(0))),
        ];
        for (seed, (what, change)) in (2..).zip(changes) {
            change(&mut fixture);
            fixture.update(seed).await.unwrap_or_else(|| panic!("{what}: not compiled"));
            let quick = read_set(&fixture);
            fixture.lists.state().index.compiled = Compiled::default();
            fixture.lists.compile(&fixture.config, SEED).unwrap();
            // Both hash with the seed of the first set.
            assert!(read_set(&fixture) == quick, "{what}: another set than from a full compilation");
        }
    }

    #[tokio::test]
    async fn a_set_of_another_parser_is_compiled_from_the_files() {
        let fixture = Fixture::new("parser", &["||a.com^\n", "||b.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        // Stands for rules that only this version finds in the unchanged file.
        let file = fixture.lists.file("list0");
        let text = &b"||a.com^\n||found.com^\n"[..];
        let stored = store::store(text, false, 1 << 20, &file).unwrap();
        {
            let mut state = fixture.lists.state();
            state.index.lists.get_mut("list0").unwrap().file_bytes = Some(stored.file_bytes);
            state.index.compiled.parser = PARSER_REVISION - 1;
        }
        let set = fixture.lists.compile(&fixture.config, 2).expect("a set although no list changed");
        assert!(blocks(&set, "found.com") && blocks(&set, "b.com"));
        assert!(fixture.lists.compile(&fixture.config, 3).is_none(), "compiled again without a reason");
    }

    #[tokio::test]
    async fn an_unreadable_previous_set_leads_to_a_full_compilation() {
        let fixture = Fixture::new("reuse-bad", &["||a.com^\n", "||b.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        let file = fixture.lists.state().index.compiled.file.clone();
        fs::write(fixture.directory.join("data").join(file), "from another version").unwrap();
        fixture.rewrite(1, "||c.com^\n");
        let set = fixture.update(2).await.expect("a set from the files of the lists");
        assert!(blocks(&set, "a.com") && blocks(&set, "c.com") && !blocks(&set, "b.com"));
    }

    #[tokio::test]
    async fn files_of_removed_lists_are_deleted() {
        let mut fixture = Fixture::new("removed", &["||a.com^\n", "||b.com^\n", "||c.com^\n"]);
        drop(fixture.update(1).await.unwrap());
        // A crash can leave part of a download.
        let partial = fixture.directory.join("data").join("list0.tmp");
        fs::write(&partial, "||a").unwrap();
        fs::write(fixture.lists.plain_file("list0"), "||a.com^\n").unwrap();
        let removed = fixture.config.filter.list.remove(0);
        fixture.config.filter.list[0].enabled = false;

        let set = fixture.lists.compile(&fixture.config, 2).unwrap();
        assert!(!blocks(&set, "a.com") && !blocks(&set, "b.com") && blocks(&set, "c.com"));
        let left = ["list0", "list1", "list2"].map(|id| fixture.lists.file(id).exists());
        assert_eq!(left, [false, true, true], "files of a removed, a disabled and an active list");
        assert!(!fixture.lists.plain_file("list0").exists(), "the file of an earlier version is still there");
        assert!(!partial.exists(), "a partial download of a removed list is still there");
        let reopened = Lists::open(fixture.directory.join("data")).unwrap();
        let known: Vec<_> = reopened.state().index.lists.keys().cloned().collect();
        assert_eq!(known, ["list1", "list2"], "lists in the saved index");
        assert!(blocks(&reopened.open_compiled(), "c.com"));

        // The same address and time as before must not count as unchanged.
        fixture.config.filter.list.push(removed);
        fixture.config.filter.list[0].enabled = true;
        fixture.lists.update_due(&fixture.config, &NoLookup, &fixture.tls).await;
        let set = fixture.lists.compile(&fixture.config, 3).unwrap();
        assert!(["a.com", "b.com", "c.com"].iter().all(|name| blocks(&set, name)), "a list is missing");
    }

    /// The daemon goes on with the configuration that it started the update with.
    #[tokio::test]
    async fn a_list_removed_during_its_download_is_deleted_afterwards() {
        let fixture = Fixture::new("removed-late", &["||a.com^\n", "||b.com^\n"]);
        let mut changed = fixture.config.clone();
        changed.filter.list.remove(0);
        fixture.update(1).await.unwrap();
        assert!(fixture.lists.file("list0").exists(), "expected the update to save the list");
        let set = fixture.lists.compile(&changed, 2).unwrap();
        assert!(!blocks(&set, "a.com") && blocks(&set, "b.com"));
        assert!(!fixture.lists.file("list0").exists(), "the removed list came back");
    }

    #[tokio::test]
    async fn failures_back_off() {
        let mut fixture = Fixture::new("backoff", &[]);
        fixture.config.filter.list.push(ListConfig {
            id: "net".into(),
            name: String::new(),
            url: "https://lists.example/x".into(),
            enabled: true,
            kind: ListKind::Block,
        });
        let now = unix_seconds();
        assert_eq!(fixture.lists.due(&fixture.config, now).len(), 1);
        fixture.lists.update_due(&fixture.config, &NoLookup, &fixture.tls).await;
        assert_eq!(fixture.lists.due(&fixture.config, now + 5).len(), 0);
        assert_eq!(fixture.lists.due(&fixture.config, now + FIRST_RETRY + 5).len(), 1);
        assert!((1..=FIRST_RETRY + 5).contains(&fixture.lists.next_due(&fixture.config, now)));
    }
}
