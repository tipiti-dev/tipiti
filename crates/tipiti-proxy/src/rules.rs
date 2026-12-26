//! The URL rules in use, and how a new set takes their place.
//!
//! Policies can choose lists, so there may be several sets of rules. The core
//! describes all of them at once, and the proxy asks for the lists of one after
//! the other: a build needs much more memory than its result.

use crate::{
    ipc::{RuleSet, Selection, ToCore},
    saved::{self, SavedRules},
    state::Shared,
};
use std::{
    io,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};
use tipiti_filter::url::{CompiledRules, RuleTexts, RulesKey, UrlEngine};
use tokio::{sync::oneshot, task::spawn_blocking};

#[derive(Clone)]
struct Entry {
    generation: u64,
    used_by: Vec<Selection>,
    engine: Arc<UrlEngine>,
}

/// One engine for each set of rules.
#[derive(Clone, Default)]
pub struct Engines(Vec<Entry>);

impl Engines {
    /// The rules of a selection of lists. The first set stands in for one that
    /// is not there yet, or not any more.
    pub fn for_lists(&self, lists: &Selection) -> Option<&Arc<UrlEngine>> {
        let entry = self.0.iter().find(|entry| entry.used_by.contains(lists)).or(self.0.first())?;
        Some(&entry.engine)
    }

    pub fn iter(&self) -> impl Iterator<Item = &UrlEngine> {
        self.0.iter().map(|entry| &*entry.engine)
    }

    /// Adds a set. Earlier generations keep the selections that this one does
    /// not have yet.
    fn with(&self, new: Entry) -> Self {
        let is_current = |entry: &&Entry| entry.generation == new.generation;
        let mut entries: Vec<_> = self.0.iter().filter(is_current).cloned().collect();
        let generation = new.generation;
        entries.push(new);
        for old in self.0.iter().filter(|entry| entry.generation != generation) {
            let is_covered = |lists: &Selection| entries.iter().any(|entry| entry.used_by.contains(lists));
            if !old.used_by.iter().all(is_covered) {
                entries.push(old.clone());
            }
        }
        Self(entries)
    }

    fn only(&self, generation: u64) -> Self {
        Self(self.0.iter().filter(|entry| entry.generation == generation).cloned().collect())
    }
}

/// The generation of the latest rules. Builds compare with it before they take
/// effect, because an earlier one may finish later.
#[derive(Clone, Default)]
struct Latest(Arc<Mutex<u64>>);

impl Latest {
    fn lock(&self) -> MutexGuard<'_, u64> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is(&self, generation: u64) -> bool {
        *self.lock() == generation
    }
}

/// The lists of one set, which arrive in parts.
#[derive(Default)]
struct Collected {
    texts: RuleTexts,
    /// A list could not be read, so the result is not for later use.
    lacks_list: bool,
}

#[derive(Default)]
struct Collector {
    generation: u64,
    /// Lists that are still to come.
    expected: usize,
    collected: Collected,
    done: Option<oneshot::Sender<Collected>>,
}

/// Receives sets of rules from the core.
#[derive(Default)]
pub struct RuleLoader {
    latest: Latest,
    collector: Arc<Mutex<Collector>>,
}

fn lock(collector: &Mutex<Collector>) -> MutexGuard<'_, Collector> {
    collector.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Waits for `lists` lists, which replace whatever was expected before.
fn expect(collector: &Mutex<Collector>, generation: u64, lists: usize) -> oneshot::Receiver<Collected> {
    let (done, receiver) = oneshot::channel();
    *lock(collector) =
        Collector { generation, expected: lists, collected: Collected::default(), done: Some(done) };
    receiver
}

impl RuleLoader {
    /// Begins new rules, unless their generation is older than the current one:
    /// the core may have queued it before it was cancelled.
    pub fn begin(
        &self,
        shared: &Arc<Shared>,
        generation: u64,
        sets: Vec<RuleSet>,
        resources: Option<String>,
    ) {
        {
            let mut latest = self.latest.lock();
            if generation < *latest {
                return;
            }
            *latest = generation;
        }
        let first = expect(&self.collector, generation, sets.first().map_or(0, |set| set.lists));
        let load = Load {
            shared: shared.clone(),
            latest: self.latest.clone(),
            generation,
            resources: resources.map(Arc::from),
        };
        tokio::spawn(load.run(self.collector.clone(), sets, first));
    }

    pub fn add_part(&self, generation: u64, text: &str) {
        let mut collector = lock(&self.collector);
        if collector.generation == generation && collector.expected > 0 {
            collector.collected.texts.add(text);
        }
    }

    /// Ends a list with its last part, or drops it if there is none.
    pub fn finish_list(&self, generation: u64, last: Option<&str>) {
        let mut collector = lock(&self.collector);
        if collector.generation != generation || collector.expected == 0 {
            return;
        }
        let collected = &mut collector.collected;
        match last {
            Some(last) => {
                collected.texts.add(last);
                collected.texts.end_list();
            }
            None => {
                collected.texts.drop_list();
                collected.lacks_list = true;
            }
        }
        collector.expected -= 1;
        if collector.expected == 0
            && let Some(done) = collector.done.take()
        {
            let _ = done.send(std::mem::take(&mut collector.collected));
        }
    }
}

/// Puts the sets of one generation to use.
#[derive(Clone)]
struct Load {
    shared: Arc<Shared>,
    latest: Latest,
    generation: u64,
    /// The text of `resources.json`.
    resources: Option<Arc<str>>,
}

impl Load {
    async fn run(
        self,
        collector: Arc<Mutex<Collector>>,
        sets: Vec<RuleSet>,
        first: oneshot::Receiver<Collected>,
    ) {
        let mut first = Some(first);
        // Files with the rules of these sets.
        let mut files = Vec::new();
        let mut has_rules = false;
        for (index, RuleSet { lists, inputs, used_by }) in sets.into_iter().enumerate() {
            let key = saved::key(&inputs, self.resources.as_deref());
            let expected = first.take();
            let (load, users) = (self.clone(), used_by.clone());
            if let Ok(Some(file)) = spawn_blocking(move || load.reuse(&key, users)).await {
                files.push(file);
                has_rules = true;
                continue;
            }
            let expected = expected.unwrap_or_else(|| expect(&collector, self.generation, lists));
            if !self.latest.is(self.generation) {
                return;
            }
            let _ =
                self.shared.link.send(ToCore::SendRules { generation: self.generation, set: index }).await;
            // Newer rules replace the collector, which ends this wait.
            let Ok(Collected { texts, lacks_list }) = expected.await else { return };
            let load = self.clone();
            // Takes seconds with large lists; the previous engine works meanwhile.
            let build = spawn_blocking(move || {
                let compiled = texts.compile(&key);
                let has_rules = compiled.rules > 0;
                let is_kept = has_rules && !lacks_list;
                let result = load.install(compiled, &key, is_kept, used_by).map(|file| (file, has_rules));
                tipiti_platform::memory::trim();
                result
            });
            match build.await.unwrap_or_else(|error| Err(error.into())) {
                Ok((file, is_new)) => {
                    files.extend(file);
                    has_rules |= is_new && !lacks_list;
                }
                Err(error) => {
                    eprintln!("tipitid: the new URL rules cannot be used: {error}");
                    return;
                }
            }
        }
        let _ = spawn_blocking(move || self.finish(&files, has_rules)).await;
    }

    /// Puts an engine to use unless newer rules have begun.
    fn put_to_use(&self, engine: UrlEngine, used_by: Vec<Selection>) -> bool {
        let latest = self.latest.lock();
        let is_latest = *latest == self.generation;
        if is_latest {
            let new = Entry { generation: self.generation, used_by, engine: Arc::new(engine) };
            self.shared.engines.store(Arc::new(self.shared.engines.load().with(new)));
        }
        is_latest
    }

    /// Uses the file of an earlier build if it has the same rules.
    fn reuse(&self, key: &RulesKey, used_by: Vec<Selection>) -> Option<PathBuf> {
        let saved = &self.shared.saved_rules;
        let _in_use = saved.lock();
        let (engine, file) = saved.open(key, self.resources.as_deref())?;
        self.put_to_use(engine, used_by);
        Some(file)
    }

    /// Puts new rules to use, from a file if they are worth keeping for the next
    /// start and it can be written. Returns that file.
    fn install(
        &self,
        compiled: CompiledRules,
        key: &RulesKey,
        is_kept: bool,
        used_by: Vec<Selection>,
    ) -> io::Result<Option<PathBuf>> {
        let resources = self.resources.as_deref();
        if !is_kept {
            self.put_to_use(compiled.into_engine(saved::scriptlets(), resources)?, used_by);
            return Ok(None);
        }
        let saved = &self.shared.saved_rules;
        let _in_use = saved.lock();
        if !self.latest.is(self.generation) {
            return Ok(None);
        }
        let (engine, file) = saved.save(compiled, key, resources)?;
        if self.put_to_use(engine, used_by) {
            return Ok(file);
        }
        if let Some(file) = file {
            let _ = std::fs::remove_file(file);
        }
        Ok(None)
    }

    /// Removes the engines and files of earlier rules. Without any rules the
    /// files stay, because the user may turn inspection on again.
    fn finish(&self, files: &[PathBuf], has_rules: bool) {
        let saved: &SavedRules = &self.shared.saved_rules;
        let _in_use = saved.lock();
        {
            let latest = self.latest.lock();
            if *latest != self.generation {
                return;
            }
            self.shared.engines.store(Arc::new(self.shared.engines.load().only(self.generation)));
        }
        if has_rules {
            // Without a new file the old one is out of date as well, and
            // removing it may make the room that was missing.
            saved.remove_others(files);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(generation: u64, used_by: &[Option<&str>]) -> Entry {
        let selection = |id: &Option<&str>| id.map(|id| vec![id.to_owned()]);
        let engine = RuleTexts::default().compile(&RulesKey::default());
        let engine = Arc::new(engine.into_engine(saved::scriptlets(), None).unwrap());
        Entry { generation, used_by: used_by.iter().map(selection).collect(), engine }
    }

    /// Which entry serves a selection, as a position in `known`.
    fn serves(engines: &Engines, known: &[&Entry], id: Option<&str>) -> Option<usize> {
        let engine = engines.for_lists(&id.map(|id| vec![id.to_owned()]))?;
        known.iter().position(|entry| Arc::ptr_eq(&entry.engine, engine))
    }

    #[test]
    fn each_selection_gets_its_rules_and_earlier_ones_leave_step_by_step() {
        let known = [&entry(1, &[None]), &entry(1, &[Some("a"), Some("b")]), &entry(2, &[None, Some("b")])];
        let all = |engines: &Engines| {
            [None, Some("a"), Some("b"), Some("new")].map(|id| serves(engines, &known, id))
        };
        let engines = Engines::default();
        assert_eq!(all(&engines), [None; 4]);
        let engines = engines.with(known[0].clone());
        assert_eq!(all(&engines), [Some(0); 4], "the first set stands in for the others");
        let engines = engines.with(known[1].clone());
        assert_eq!(all(&engines), [Some(0), Some(1), Some(1), Some(0)]);
        let engines = engines.with(known[2].clone());
        assert_eq!(all(&engines), [Some(2), Some(1), Some(2), Some(2)], "\"a\" keeps its rules for now");
        assert_eq!(engines.iter().count(), 2, "engines: nothing uses the first one any more");
        assert_eq!(all(&engines.only(2)), [Some(2); 4]);
    }

    #[test]
    fn lists_of_other_rules_do_not_count() {
        let collector = Arc::new(Mutex::default());
        let loader = RuleLoader { collector: collector.clone(), ..RuleLoader::default() };
        let mut done = expect(&collector, 2, 2);
        loader.finish_list(1, Some("/old.js\n"));
        loader.add_part(2, "/new.js\n");
        loader.finish_list(2, Some("/end.js\n"));
        assert!(done.try_recv().is_err(), "complete after one of two lists");
        loader.add_part(2, "/half.js\n");
        loader.finish_list(2, None);
        let Collected { texts, lacks_list } = done.try_recv().expect("both lists arrived");
        assert_eq!((texts.compile(&RulesKey::default()).rules, lacks_list), (2, true));
        loader.finish_list(2, Some("/late.js\n"));
        assert_eq!(lock(&collector).expected, 0, "a list more than expected");
    }
}
