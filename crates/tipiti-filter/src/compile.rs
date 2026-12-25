use crate::{
    parse::{Rule, parse_line},
    set::{
        CHECKSUM_AT, DomainSet, FormatError, HEADER_LEN, MAGIC, NameHashes, PRECEDENCE, SECTIONS, VERSION,
        scope_key,
    },
};
use std::{
    collections::HashMap,
    fmt, fs,
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::Path,
};
use xxhash_rust::xxh3::Xxh3;

/// Longer lines are never domain rules.
const MAX_LINE: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListCount {
    pub domains: u64,
    /// Rules that domain filtering cannot express.
    pub skipped: u64,
}

#[derive(Debug)]
pub enum CompileError {
    /// The set would exceed the configured limit; nothing was written.
    TooLarge {
        needed: u64,
        limit: u64,
    },
    Io(io::Error),
    Format(FormatError),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { needed, limit } => {
                write!(f, "compiled lists need {needed} bytes | expected: at most {limit} (limits.lists)")
            }
            Self::Io(error) => write!(f, "cannot write compiled lists: {error}"),
            Self::Format(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for CompileError {}
impl From<io::Error> for CompileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Collects rules from any number of lists and writes one [`DomainSet`].
pub struct Compiler {
    seed: u64,
    limit: u64,
    lists: Vec<String>,
    /// For each section, the keys of every list that has any.
    runs: [Vec<Run>; SECTIONS],
}

/// Keys of one list in one section. Storing the list with each key would
/// double the memory.
struct Run {
    list: u8,
    keys: Vec<u64>,
}

impl Run {
    /// Sorts the keys and frees the memory of duplicates.
    fn settle(&mut self) {
        self.keys.sort_unstable();
        self.keys.dedup();
        self.keys.shrink_to_fit();
    }
}

impl Compiler {
    /// `lists` are the ids behind each bit; at most 64.
    pub fn new(seed: u64, lists: Vec<String>) -> Self {
        assert!(lists.len() <= 64, "invalid list count: {} | expected: at most 64", lists.len());
        Self { seed, limit: u64::MAX, lists, runs: Default::default() }
    }

    pub fn limit(mut self, bytes: u64) -> Self {
        self.limit = bytes;
        self
    }

    pub fn add_rule(&mut self, list: u8, rule: Rule<'_>) {
        let mut name = [0u8; 253];
        let Some(name) = name.get_mut(..rule.domain.len()) else { return };
        name.copy_from_slice(rule.domain.as_bytes());
        name.make_ascii_lowercase();
        let Some(hash) = NameHashes::new(name, self.seed).full() else { return };
        let section = PRECEDENCE.iter().position(|p| *p == (rule.allow, rule.important));
        let runs = &mut self.runs[section.unwrap_or(SECTIONS - 1)];
        let key = scope_key(hash, rule.scope);
        // Lists usually come one after the other, so try the last run first.
        match runs.iter_mut().rev().find(|run| run.list == list) {
            Some(run) => run.keys.push(key),
            None => runs.push(Run { list, keys: vec![key] }),
        }
    }

    /// Reads a list line by line. With `allow`, every rule becomes an exception.
    pub fn add_list(&mut self, list: u8, allow: bool, reader: impl BufRead) -> io::Result<ListCount> {
        let count = read_rules(reader, |mut rule| {
            rule.allow |= allow;
            self.add_rule(list, rule);
        })?;
        // Free the duplicates before the next list needs memory.
        self.runs.iter_mut().flatten().filter(|run| run.list == list).for_each(Run::settle);
        Ok(count)
    }

    /// Works out what the file will hold, or reports the size it would have
    /// needed. Writes nothing.
    fn finish(mut self) -> Result<Plan, CompileError> {
        // `add_rule` leaves runs unsorted, and merging those would lose rules.
        self.runs.iter_mut().flatten().for_each(Run::settle);
        let mut combos = Combos::default();
        let mut counts = [0; SECTIONS];
        for (runs, count) in self.runs.iter().zip(&mut counts) {
            for (_, mask) in Merge::new(runs) {
                *count += 1;
                combos.add(mask);
            }
        }
        let names = self.lists.iter().fold(String::new(), |all, id| all + id + "\n");
        let rules: usize = counts.iter().sum();
        let size = HEADER_LEN + rules * 10 + combos.masks.len() * 8 + names.len();
        if size as u64 > self.limit {
            return Err(CompileError::TooLarge { needed: size as u64, limit: self.limit });
        }
        Ok(Plan { seed: self.seed, lists: self.lists.len(), names, runs: self.runs, counts, combos, size })
    }

    /// Builds the set in memory; meant for short custom rule sets.
    pub fn build(self) -> Result<DomainSet, CompileError> {
        DomainSet::from_bytes(self.finish()?.into_bytes()?.into()).map_err(CompileError::Format)
    }

    /// Writes the set next to `path`, then renames it into place. Readers of
    /// the previous file keep working.
    pub fn write(self, path: &Path) -> Result<DomainSet, CompileError> {
        let plan = self.finish()?;
        let temporary = path.with_extension("tmp");
        if let Err(error) = plan.replace_file(&temporary, path) {
            // On a full disk, a partial file would take what little is left.
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
        DomainSet::open(path).map_err(CompileError::Format)
    }
}

/// What the header needs, and the runs to write after it.
struct Plan {
    seed: u64,
    lists: usize,
    names: String,
    runs: [Vec<Run>; SECTIONS],
    /// Distinct keys in each section.
    counts: [usize; SECTIONS],
    combos: Combos,
    size: usize,
}

impl Plan {
    fn into_bytes(self) -> io::Result<Vec<u8>> {
        let mut out = io::Cursor::new(Vec::with_capacity(self.size));
        self.write_to(&mut out)?;
        Ok(out.into_inner())
    }

    fn replace_file(self, temporary: &Path, path: &Path) -> io::Result<()> {
        let mut options = fs::OpenOptions::new();
        let mut file = options.read(true).write(true).create(true).truncate(true).open(temporary)?;
        self.write_to(&mut file)?;
        file.sync_all()?;
        drop(file);
        fs::rename(temporary, path)
    }

    fn write_to(self, out: &mut (impl Read + Write + Seek)) -> io::Result<()> {
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(&MAGIC);
        header.extend_from_slice(&VERSION.to_le_bytes());
        header.extend_from_slice(&(self.lists as u32).to_le_bytes());
        header.extend_from_slice(&self.seed.to_le_bytes());
        header.extend_from_slice(&[0; 8]);
        let mut push = |value: usize| header.extend_from_slice(&(value as u64).to_le_bytes());
        // Hashes come first so that they stay 8-byte aligned.
        let rules: usize = self.counts.iter().sum();
        let masks_at = HEADER_LEN + rules * 8;
        let combos_at = masks_at + self.combos.masks.len() * 8;
        let mut before = 0;
        for count in self.counts {
            push(count);
            push(HEADER_LEN + before * 8);
            push(combos_at + before * 2);
            before += count;
        }
        push(self.combos.masks.len());
        push(masks_at);
        push(combos_at + rules * 2);
        push(self.names.len());
        out.write_all(&header)?;

        // Hashes and combos are far apart in the file. Two small buffers fill
        // both parts in one pass, so neither has to fit in memory.
        let mut hashes = Part { at: HEADER_LEN as u64, buffer: Vec::new() };
        let mut combos = Part { at: combos_at as u64, buffer: Vec::new() };
        for (key, mask) in self.runs.iter().flat_map(|runs| Merge::new(runs)) {
            hashes.push(out, &key.to_le_bytes())?;
            combos.push(out, &self.combos.index(mask).to_le_bytes())?;
        }
        for mask in &self.combos.masks {
            hashes.push(out, &mask.to_le_bytes())?;
        }
        combos.push(out, self.names.as_bytes())?;
        hashes.flush(out)?;
        combos.flush(out)?;

        // The parts were not written in order, but the checksum needs them so.
        out.seek(SeekFrom::Start(CHECKSUM_AT as u64 + 8))?;
        let mut checksum = Xxh3::with_seed(0);
        let mut body = BufReader::with_capacity(PART_BUFFER, &mut *out);
        loop {
            let bytes = body.fill_buf()?;
            if bytes.is_empty() {
                break;
            }
            checksum.update(bytes);
            let length = bytes.len();
            body.consume(length);
        }
        out.seek(SeekFrom::Start(CHECKSUM_AT as u64))?;
        out.write_all(&checksum.digest().to_le_bytes())
    }
}

const PART_BUFFER: usize = 16 << 10;

/// A part of the file that is written through its own buffer.
struct Part {
    at: u64,
    buffer: Vec<u8>,
}

impl Part {
    fn push(&mut self, out: &mut (impl Write + Seek), bytes: &[u8]) -> io::Result<()> {
        self.buffer.extend_from_slice(bytes);
        if self.buffer.len() < PART_BUFFER { Ok(()) } else { self.flush(out) }
    }

    fn flush(&mut self, out: &mut (impl Write + Seek)) -> io::Result<()> {
        out.seek(SeekFrom::Start(self.at))?;
        out.write_all(&self.buffer)?;
        self.at += self.buffer.len() as u64;
        self.buffer.clear();
        Ok(())
    }
}

/// Every distinct key of sorted runs, in order, with the lists that have it.
struct Merge<'a> {
    /// Each list and its keys after `last`.
    rest: Vec<(u8, &'a [u64])>,
    /// `(key, list)` for a short range of keys. Sorting such a range costs less
    /// than to compare up to 64 lists for every key.
    window: Vec<(u64, u8)>,
    /// How much of the window was returned.
    done: usize,
    /// The last key that the window can hold.
    last: u64,
    /// Keys are uniform, so equal ranges hold about [`Merge::WINDOW`] of them.
    step: u64,
}

impl<'a> Merge<'a> {
    const WINDOW: usize = 512;

    fn new(runs: &'a [Run]) -> Self {
        let rest: Vec<_> = runs.iter().map(|run| (run.list, &run.keys[..])).collect();
        let total: usize = rest.iter().map(|(_, keys)| keys.len()).sum();
        let step = u64::MAX / (total / Self::WINDOW).max(1) as u64;
        Self { rest, window: Vec::new(), done: 0, last: 0, step }
    }

    /// Moves on to the next range that has keys. The window stays empty when
    /// there is none.
    fn refill(&mut self) {
        self.window.clear();
        self.done = 0;
        while self.window.is_empty() && self.rest.iter().any(|(_, keys)| !keys.is_empty()) {
            self.last = self.last.saturating_add(self.step);
            for (list, keys) in &mut self.rest {
                let (now, later) = keys.split_at(keys.iter().take_while(|key| **key <= self.last).count());
                self.window.extend(now.iter().map(|key| (*key, *list)));
                *keys = later;
            }
        }
        self.window.sort_unstable_by_key(|(key, _)| *key);
    }
}

impl Iterator for Merge<'_> {
    /// `(key, mask of its lists)`
    type Item = (u64, u64);

    fn next(&mut self) -> Option<(u64, u64)> {
        if self.done == self.window.len() {
            self.refill();
        }
        let (key, _) = *self.window.get(self.done)?;
        let mut mask = 0;
        while let Some((_, list)) = self.window.get(self.done).filter(|(next, _)| *next == key) {
            mask |= 1 << list;
            self.done += 1;
        }
        Some((key, mask))
    }
}

/// Combo indexes have 16 bits.
const MAX_COMBOS: usize = 1 << 16;

/// Distinct groups of lists, numbered in the order in which they first appear.
#[derive(Default)]
struct Combos {
    masks: Vec<u64>,
    indexes: HashMap<u64, u16>,
    is_full: bool,
}

impl Combos {
    fn add(&mut self, mask: u64) {
        if self.is_full || self.indexes.contains_key(&mask) {
            return;
        }
        if self.masks.len() < MAX_COMBOS {
            self.push(mask);
            return;
        }
        // `index` now has to fall back to single lists, so each needs a place.
        self.is_full = true;
        for dropped in self.masks.split_off(MAX_COMBOS - 64) {
            self.indexes.remove(&dropped);
        }
        for single in (0..64).map(|list| 1 << list) {
            if !self.indexes.contains_key(&single) {
                self.push(single);
            }
        }
    }

    fn push(&mut self, mask: u64) {
        self.indexes.insert(mask, self.masks.len() as u16);
        self.masks.push(mask);
    }

    /// The place of an added mask. Out of places, the first of its lists stands
    /// for all of them, so that the domain still counts.
    fn index(&self, mask: u64) -> u16 {
        let first_list = mask & mask.wrapping_neg();
        self.indexes.get(&mask).copied().unwrap_or_else(|| self.indexes[&first_list])
    }
}

/// Counts the rules of a list as [`Compiler::add_list`] does, without keeping them.
pub fn count_rules(reader: impl BufRead) -> io::Result<ListCount> {
    read_rules(reader, |_| {})
}

/// Passes on every domain rule of a list, line by line.
fn read_rules(mut reader: impl BufRead, mut emit: impl FnMut(Rule<'_>)) -> io::Result<ListCount> {
    let mut count = ListCount::default();
    let mut line = Vec::new();
    loop {
        line.clear();
        if read_line(&mut reader, &mut line)? == 0 {
            return Ok(count);
        }
        let Ok(text) = std::str::from_utf8(&line) else {
            count.skipped += 1;
            continue;
        };
        let understood = line.len() < MAX_LINE
            && parse_line(text, |rule| {
                emit(rule);
                count.domains += 1;
            });
        count.skipped += u64::from(!understood);
    }
}

/// Like `read_until(b'\n')`, but keeps at most [`MAX_LINE`] bytes of a line.
/// Returns how many bytes were consumed.
fn read_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<usize> {
    let mut consumed = 0;
    loop {
        let buffer = match reader.fill_buf() {
            Ok(buffer) => buffer,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if buffer.is_empty() {
            return Ok(consumed);
        }
        let newline = buffer.iter().position(|&b| b == b'\n');
        let part = newline.unwrap_or(buffer.len());
        line.extend_from_slice(&buffer[..part.min(MAX_LINE - line.len())]);
        let used = newline.map_or(part, |at| at + 1);
        reader.consume(used);
        consumed += used;
        if newline.is_some() {
            return Ok(consumed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Scope;
    use std::collections::BTreeMap;

    const ALL: u64 = u64::MAX;

    fn compile(lists: &[&str]) -> DomainSet {
        let ids = (0..lists.len()).map(|n| format!("list{n}")).collect();
        let mut compiler = Compiler::new(42, ids);
        for (n, text) in lists.iter().enumerate() {
            compiler.add_list(n as u8, false, text.as_bytes()).unwrap();
        }
        compiler.build().unwrap()
    }

    fn rule(set: &DomainSet, name: &str, enabled: u64) -> Option<String> {
        set.lookup(name.as_bytes(), enabled).map(|hit| hit.rule(name))
    }

    #[test]
    fn scopes() {
        let set = compile(&["||suffix.com^\n0.0.0.0 exact.com\n||*.below.com^"]);
        for (name, expected) in [
            ("suffix.com", Some("||suffix.com^")),
            ("a.b.suffix.com", Some("||suffix.com^")),
            ("notsuffix.com", None),
            ("exact.com", Some("|exact.com^")),
            ("a.exact.com", None),
            ("below.com", None),
            ("x.below.com", Some("||*.below.com^")),
            ("com", None),
            ("", None),
        ] {
            assert_eq!(rule(&set, name, ALL).as_deref(), expected, "{name:?}");
        }
    }

    #[test]
    fn precedence() {
        let set = compile(&[
            "||a.com^\n@@||ok.a.com^\n||forced.ok.a.com^$important\n@@||always.forced.ok.a.com^$important",
        ]);
        let allowed = |name: &str| set.lookup(name.as_bytes(), ALL).map(|hit| hit.allow);
        assert_eq!(allowed("a.com"), Some(false));
        assert_eq!(allowed("ok.a.com"), Some(true));
        assert_eq!(allowed("forced.ok.a.com"), Some(false));
        assert_eq!(allowed("always.forced.ok.a.com"), Some(true));
    }

    #[test]
    fn attribution_covers_every_list_and_respects_the_mask() {
        let set = compile(&["||x.com^", "||x.com^\n||y.com^", "@@||x.com^"]);
        assert_eq!(set.lookup(b"x.com", 0b011).unwrap().lists, 0b011);
        assert_eq!(set.lookup(b"x.com", 0b010).unwrap().lists, 0b010);
        assert!(set.lookup(b"x.com", ALL).unwrap().allow);
        assert_eq!(set.lookup(b"y.com", 0b001), None);
        assert_eq!(set.mask(|id| id != "list1"), 0b101);
    }

    #[test]
    fn allow_lists_invert_rules_and_case_is_ignored() {
        let mut compiler = Compiler::new(1, vec!["good".into()]);
        let count = compiler.add_list(0, true, &b"||Example.COM^\n||bad.com^$third-party\n"[..]).unwrap();
        assert_eq!(count, ListCount { domains: 1, skipped: 1 });
        assert!(compiler.build().unwrap().lookup(b"www.example.com", ALL).unwrap().allow);
    }

    #[test]
    fn large_sets_find_everything_and_nothing_else() {
        let text: String = (0..50_000).map(|n| format!("||host{n}.example^\n")).collect();
        let set = compile(&[&text]);
        assert_eq!(set.len(), 50_000);
        for n in 0..50_000 {
            assert!(set.lookup(format!("host{n}.example").as_bytes(), ALL).is_some(), "host{n}.example");
            assert!(set.lookup(format!("miss{n}.example").as_bytes(), ALL).is_none(), "miss{n}.example");
        }
        // 8 bytes of hash and 2 of attribution for each domain.
        assert!(set.size_bytes() < 50_000 * 10 + 1024, "{}", set.size_bytes());
    }

    #[test]
    fn limit_is_exact_and_keeps_the_previous_file() {
        let directory = std::env::temp_dir().join(format!("tipiti-filter-limit-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("domains.bin");
        let compiler = |rules: &str, limit| {
            let mut compiler = Compiler::new(7, vec!["a".into()]).limit(limit);
            compiler.add_list(0, false, rules.as_bytes()).unwrap();
            compiler
        };
        let size = compiler("||one.com^", u64::MAX).build().unwrap().size_bytes() as u64;
        compiler("||one.com^", size).write(&path).unwrap();
        let error = compiler("||one.com^\n||two.com^", size).write(&path).unwrap_err();
        assert!(matches!(error, CompileError::TooLarge { needed, limit } if needed > limit), "{error}");
        assert!(DomainSet::open(&path).unwrap().lookup(b"one.com", ALL).is_some());
        let names = || fs::read_dir(&directory).unwrap().map(|e| e.unwrap().file_name()).collect::<Vec<_>>();
        assert_eq!(names(), ["domains.bin"], "files after a set that is too large");
        // A directory cannot be replaced, which fails after the file is written.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        let error = compiler("||one.com^", size).write(&path).unwrap_err();
        assert!(matches!(error, CompileError::Io(_)), "{error}");
        assert_eq!(names(), ["domains.bin"], "files after a failed rename");
        fs::remove_dir_all(directory).unwrap();
    }

    /// The file as described in `set.rs`, built the simple way.
    fn reference_file(seed: u64, lists: &[String], rules: &[(u8, Rule<'_>)]) -> Vec<u8> {
        let mut sections: [BTreeMap<u64, u64>; SECTIONS] = Default::default();
        for (list, rule) in rules {
            let section = PRECEDENCE.iter().position(|p| *p == (rule.allow, rule.important)).unwrap();
            let hash = NameHashes::new(rule.domain.as_bytes(), seed).full().unwrap();
            *sections[section].entry(scope_key(hash, rule.scope)).or_default() |= 1 << list;
        }
        let mut masks: Vec<u64> = Vec::new();
        let (mut hashes, mut indexes) = (Vec::new(), Vec::new());
        for (key, mask) in sections.iter().flatten() {
            let index = masks.iter().position(|m| m == mask).unwrap_or_else(|| {
                masks.push(*mask);
                masks.len() - 1
            });
            hashes.extend(key.to_le_bytes());
            indexes.extend((index as u16).to_le_bytes());
        }
        let names: String = lists.iter().map(|id| format!("{id}\n")).collect();
        let masks_at = HEADER_LEN + hashes.len();
        let indexes_at = masks_at + masks.len() * 8;
        let mut words = Vec::new();
        let mut before = 0;
        for section in &sections {
            words.extend([section.len(), HEADER_LEN + before * 8, indexes_at + before * 2]);
            before += section.len();
        }
        words.extend([masks.len(), masks_at, indexes_at + indexes.len(), names.len()]);
        let words: Vec<u8> = words.iter().flat_map(|word| (*word as u64).to_le_bytes()).collect();
        let masks: Vec<u8> = masks.iter().flat_map(|mask| mask.to_le_bytes()).collect();
        let body = [words, hashes, masks, indexes, names.into_bytes()].concat();
        let checksum = xxhash_rust::xxh3::xxh3_64_with_seed(&body, 0);
        let (version, count) = (VERSION.to_le_bytes(), (lists.len() as u32).to_le_bytes());
        [&MAGIC[..], &version, &count, &seed.to_le_bytes(), &checksum.to_le_bytes(), &body].concat()
    }

    #[test]
    fn files_match_a_simple_reference() {
        const SCOPES: [Scope; 3] = [Scope::Suffix, Scope::Exact, Scope::Subdomains];
        let lists: Vec<String> = (0..5).map(|n| format!("list{n}")).collect();
        let names: Vec<String> = (0..300).map(|n| format!("host{n}.example")).collect();
        // Each number decides one rule. There are more numbers than rules, so many repeat.
        let mut state = 1u64;
        let mut random = |below: usize| {
            state = xxhash_rust::xxh3::xxh3_64_with_seed(b"next", state);
            (state % below as u64) as usize
        };
        let rules: Vec<(u8, Rule<'_>)> = (0..30_000)
            .map(|_| {
                let (allow, important) = PRECEDENCE[random(SECTIONS)];
                let (domain, scope) = (&names[random(names.len())], SCOPES[random(3)]);
                (random(lists.len()) as u8, Rule { domain, scope, allow, important })
            })
            .collect();
        let expected = reference_file(42, &lists, &rules);
        let differs_at = |compiler: Compiler| {
            let bytes = compiler.finish().unwrap().into_bytes().unwrap();
            let same = bytes.iter().zip(&expected).take_while(|(a, b)| a == b).count();
            (same < bytes.len().max(expected.len())).then_some(same)
        };

        let mut one_by_one = Compiler::new(42, lists.clone());
        rules.iter().for_each(|(list, rule)| one_by_one.add_rule(*list, *rule));
        assert_eq!(differs_at(one_by_one), None, "first different byte with add_rule");

        let mut whole_lists = Compiler::new(42, lists.clone());
        for list in 0..lists.len() as u8 {
            let own = rules.iter().filter(|(owner, _)| *owner == list).map(|(_, rule)| rule);
            let text: String =
                own.map(|r| Rule::describe(r.domain, r.scope, r.allow, r.important) + "\n").collect();
            let count = whole_lists.add_list(list, false, text.as_bytes()).unwrap();
            assert_eq!(count.skipped, 0, "rules of list {list} that were not understood");
        }
        assert_eq!(differs_at(whole_lists), None, "first different byte with add_list");
    }

    #[test]
    fn merge_joins_the_lists_of_each_key() {
        let run = |list, keys: &[u64]| Run { list, keys: keys.to_vec() };
        let runs = [run(5, &[1, 3, 9]), run(0, &[]), run(63, &[3]), run(2, &[0, 3, u64::MAX])];
        let merged: Vec<_> = Merge::new(&runs).collect();
        let all_three = 1 << 5 | 1 << 63 | 1 << 2;
        assert_eq!(merged, [(0, 1 << 2), (1, 1 << 5), (3, all_three), (9, 1 << 5), (u64::MAX, 1 << 2)]);
        assert_eq!(Merge::new(&[]).next(), None);

        // Several windows, with keys at both ends and a long gap between them.
        let count = Merge::WINDOW as u64 * 3;
        let keys: Vec<u64> = (0..count).chain(u64::MAX - count..=u64::MAX).collect();
        let runs = [run(0, &keys), run(1, &keys)];
        let expected: Vec<_> = keys.iter().map(|key| (*key, 0b11)).collect();
        assert!(Merge::new(&runs).eq(expected), "merging a run with itself changed its keys");
    }

    #[test]
    fn settled_runs_are_sorted_without_duplicates() {
        let mut run = Run { list: 0, keys: vec![3, 1, 3, 2, 1] };
        run.settle();
        assert_eq!(run.keys, [1, 2, 3]);
    }

    /// Without room for a new group, its domain keeps the first of its lists.
    #[test]
    fn groups_of_lists_beyond_the_limit_keep_one_list() {
        // No domain is in a single list, so no such group exists beforehand.
        let groups = || (3u64..).filter(|mask| !mask.is_power_of_two()).take(MAX_COMBOS + 100);
        let mut compiler = Compiler::new(1, (0..64).map(|n| format!("list{n}")).collect());
        for mask in groups() {
            let domain = format!("host{mask}.example");
            for list in (0..64).filter(|list| mask >> list & 1 == 1) {
                let rule = Rule { domain: &domain, scope: Scope::Suffix, allow: false, important: false };
                compiler.add_rule(list, rule);
            }
        }
        let set = compiler.build().unwrap();
        let mut shortened = 0;
        for mask in groups() {
            let lists = set.lookup(format!("host{mask}.example").as_bytes(), ALL).map_or(0, |hit| hit.lists);
            let first = mask & mask.wrapping_neg();
            assert!(lists == mask || lists == first, "lists: {lists:b} | expected: {mask:b} or {first:b}");
            shortened += usize::from(lists != mask);
        }
        // The single lists take 64 of the places.
        assert_eq!(shortened, 164, "domains with one list left");
    }

    #[test]
    fn exactly_as_many_groups_as_fit_are_all_kept() {
        let mut combos = Combos::default();
        (1..=MAX_COMBOS as u64).for_each(|mask| combos.add(mask));
        for mask in 1..=MAX_COMBOS as u64 {
            assert_eq!(combos.masks[usize::from(combos.index(mask))], mask);
        }
    }

    #[test]
    fn parts_are_written_side_by_side() {
        let mut out = io::Cursor::new(Vec::new());
        let length = PART_BUFFER + 100;
        let mut parts = [0, length].map(|at| Part { at: at as u64, buffer: Vec::new() });
        for n in 0..length {
            for (part, byte) in parts.iter_mut().zip([n as u8, 255]) {
                part.push(&mut out, &[byte]).unwrap();
                assert!(part.buffer.len() < PART_BUFFER, "{} bytes in memory", part.buffer.len());
            }
        }
        parts.iter_mut().for_each(|part| part.flush(&mut out).unwrap());
        let expected: Vec<u8> = (0..length).map(|n| n as u8).chain(vec![255; length]).collect();
        assert!(out.into_inner() == expected, "the parts are not where they belong");
    }

    #[test]
    fn counting_agrees_with_adding() {
        let list = b"||a.com^\n||a.com^\n# comment\n0.0.0.0 b.com c.com\nx.com##.ad\n\xff\xfe\n@@||d.com^";
        let expected = ListCount { domains: 5, skipped: 2 };
        assert_eq!(count_rules(&list[..]).unwrap(), expected);
        assert_eq!(Compiler::new(0, vec!["a".into()]).add_list(0, false, &list[..]).unwrap(), expected);
    }

    #[test]
    fn damaged_files_are_rejected_without_panicking() {
        let mut compiler = Compiler::new(3, vec!["a".into(), "b".into()]);
        compiler.add_rule(0, Rule { domain: "x.com", scope: Scope::Suffix, allow: false, important: false });
        let bytes = compiler.finish().unwrap().into_bytes().unwrap();
        assert!(DomainSet::from_bytes(bytes.clone().into()).is_ok());
        for at in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[at] ^= 0x41;
            // The list count is informative and the seed only changes hashes.
            if !(12..24).contains(&at) {
                assert!(DomainSet::from_bytes(damaged.into()).is_err(), "byte {at}");
            }
            assert!(DomainSet::from_bytes(bytes[..at].into()).is_err(), "length {at}");
        }
    }

    #[test]
    fn overlong_lines_are_skipped() {
        let mut compiler = Compiler::new(3, vec!["a".into()]);
        let text = format!("{}\n||ok.com^\n", "a".repeat(MAX_LINE * 3));
        let count = compiler.add_list(0, false, io::BufReader::with_capacity(16, text.as_bytes())).unwrap();
        assert_eq!(count, ListCount { domains: 1, skipped: 1 });
    }
}
