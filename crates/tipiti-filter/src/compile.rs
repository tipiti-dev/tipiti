use crate::{
    parse::{Rule, is_domain_rule, parse_line},
    set::{
        CHECKSUM_AT, DomainSet, FormatError, HEADER_LEN, KEY_BITS, Keys, LAST_KEY, MAGIC, PRECEDENCE,
        SECTIONS, VERSION, bucket, combo_size, directory_size, name_hash, rest_size, scope_key,
    },
};
use std::{
    borrow::Cow,
    collections::HashMap,
    fmt, fs,
    io::{self, BufRead, Seek, SeekFrom, Write},
    iter::Peekable,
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
    /// Whether this is a list at all, and not a web page or other text. Lists
    /// of only cosmetic or URL rules have no domains but are fine.
    pub is_list: bool,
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
    kept: Option<Kept>,
}

/// Rules of an earlier set.
struct Kept {
    set: DomainSet,
    /// For each combo of that set, its lists in the new one.
    masks: Vec<u64>,
}

/// Keys of one list in one section. Storing the list with each key would
/// double the memory.
struct Run {
    list: u8,
    /// Once settled, from the largest to the smallest.
    keys: Vec<u64>,
}

impl Run {
    /// Sorts the keys and frees the memory of duplicates. The first ones to be
    /// written come last, where a vector can give back memory.
    fn settle(&mut self) {
        self.keys.sort_unstable_by(|a, b| b.cmp(a));
        self.keys.dedup();
        self.keys.shrink_to_fit();
    }
}

impl Compiler {
    /// `lists` are the ids behind each bit; at most 64.
    pub fn new(seed: u64, lists: Vec<String>) -> Self {
        assert!(lists.len() <= 64, "invalid list count: {} | expected: at most 64", lists.len());
        Self { seed, limit: u64::MAX, lists, runs: Default::default(), kept: None }
    }

    pub fn limit(mut self, bytes: u64) -> Self {
        self.limit = bytes;
        self
    }

    /// Takes the rules of unchanged lists from an earlier set, which costs
    /// neither the reading of those lists nor memory for their keys. `places`
    /// has the new index of each list of that set, or `None` to leave it out.
    /// The new set hashes with the seed of the earlier one, so this has to come
    /// before the first rule.
    ///
    /// Returns `false` if the set may not know every list of each rule.
    pub fn keep(&mut self, set: DomainSet, places: &[Option<u8>]) -> bool {
        assert!(self.runs.iter().all(Vec::is_empty), "rules were added before those of the earlier set");
        if !set.can_be_kept() {
            return false;
        }
        let moved = |mask: u64| {
            let old_bits = places.iter().enumerate().filter(|(old, _)| mask >> old & 1 == 1);
            old_bits.filter_map(|(_, new)| *new).fold(0, |lists, new| lists | 1 << new)
        };
        self.seed = set.seed();
        self.kept = Some(Kept { masks: set.combos().map(moved).collect(), set });
        true
    }

    /// Whether the set will be within the limit and [`Plan::can_be_kept`], even
    /// if `lists` more lists with `rules` rules in all have nothing in common
    /// with the others.
    pub fn surely_fits(&self, lists: u32, rules: u64) -> bool {
        const MAX_ENTRY: u64 = 7 + 2;
        const TABLES: u64 = 64 << 10;
        let known = self.runs.iter().flatten().map(|run| run.keys.len()).sum::<usize>()
            + self.kept.as_ref().map_or(0, |kept| kept.set.len());
        let combos = self.kept.as_ref().map_or(0, |kept| kept.masks.len());
        let rules = rules.saturating_add(known as u64);
        // Every new list can at most double the groups of lists.
        let has_few_combos = (MAX_COMBOS / 4).checked_shr(lists).is_some_and(|most| combos < most);
        // A directory takes at most a byte for each key, and usually a quarter.
        let size = rules.saturating_mul(MAX_ENTRY + 1).saturating_add(TABLES);
        has_few_combos && size <= self.limit.min(u32::MAX.into())
    }

    pub fn add_rule(&mut self, list: u8, rule: Rule<'_>) {
        let mut name = [0u8; 253];
        let Some(name) = name.get_mut(..rule.domain.len()) else { return };
        name.copy_from_slice(rule.domain.as_bytes());
        name.make_ascii_lowercase();
        let Some(hash) = name_hash(name, self.seed) else { return };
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
        let add = |mut rule: Rule<'_>| {
            rule.allow |= allow;
            self.add_rule(list, rule);
        };
        let count = read_rules(reader, add, |_| {})?;
        // Free the duplicates before the next list needs memory.
        self.runs.iter_mut().flatten().filter(|run| run.list == list).for_each(Run::settle);
        Ok(count)
    }

    /// Works out what the file will hold, or reports the size it would have
    /// needed. Writes nothing.
    pub fn plan(mut self) -> Result<Plan, CompileError> {
        // `add_rule` leaves runs unsorted, and merging those would lose rules.
        self.runs.iter_mut().flatten().for_each(Run::settle);
        let mut combos = Combos::default();
        let mut counts = [0; SECTIONS];
        for (section, count) in counts.iter_mut().enumerate() {
            for (_, mask) in Merge::new(borrowed(&self.runs[section]), self.kept.as_ref(), section) {
                *count += 1;
                combos.add(mask);
            }
        }
        let names = self.lists.iter().fold(String::new(), |all, id| all + id + "\n");
        let combo_size = combo_size(combos.masks.len());
        let sections = counts.map(|count| SectionPlan::new(count, combo_size));
        let sections_size: u64 = sections.iter().map(|section| section.size).sum();
        let needed = (HEADER_LEN + combos.masks.len() * 8 + names.len()) as u64 + sections_size;
        // A directory counts entries with 32 bits, and a smaller file has fewer.
        let limit = self.limit.min(u32::MAX.into());
        if needed > limit {
            return Err(CompileError::TooLarge { needed, limit });
        }
        let (runs, kept) = (self.runs, self.kept);
        Ok(Plan { seed: self.seed, lists: self.lists.len(), names, runs, kept, sections, combos })
    }

    /// Builds the set in memory; meant for short custom rule sets.
    pub fn build(self) -> Result<DomainSet, CompileError> {
        DomainSet::from_bytes(self.plan()?.into_bytes()?.into()).map_err(CompileError::Format)
    }

    /// See [`Plan::write`].
    pub fn write(self, path: &Path) -> Result<DomainSet, CompileError> {
        self.plan()?.write(path)
    }
}

/// A set that is ready to be written: what the header needs, and the runs to
/// write after it. The lists are not needed any more.
pub struct Plan {
    seed: u64,
    lists: usize,
    names: String,
    runs: [Vec<Run>; SECTIONS],
    kept: Option<Kept>,
    sections: [SectionPlan; SECTIONS],
    combos: Combos,
}

struct SectionPlan {
    /// Distinct keys.
    count: usize,
    /// There are `1 << bits` buckets.
    bits: u32,
    /// Bytes of the entries and the directory.
    size: u64,
}

impl SectionPlan {
    /// Aims for 16 to 32 keys in a bucket: a lookup then reads one or two cache
    /// lines, and the directory adds at most a quarter of a byte per key. If
    /// more buckets save a byte of every key and that pays for them, they win.
    fn new(count: usize, combo_size: usize) -> Self {
        if count == 0 {
            return Self { count, bits: 0, size: 0 };
        }
        let with_bits = |bits| {
            let size = count as u64 * (rest_size(bits) + combo_size) as u64 + directory_size(bits);
            Self { count, bits, size }
        };
        let bits = (count / 16).max(1).ilog2();
        let (few, many) = (with_bits(bits), with_bits(bits + (KEY_BITS - bits) % 8));
        if many.size <= few.size { many } else { few }
    }
}

impl Plan {
    /// Whether [`Compiler::keep`] will accept the set.
    pub fn can_be_kept(&self) -> bool {
        self.combos.masks.len() < MAX_COMBOS
    }

    /// Bytes that the file takes beyond the memory that its keys give back while
    /// it is written.
    pub fn extra_bytes(&self) -> u64 {
        let entries: u64 = self.sections.iter().map(|section| section.size).sum();
        let tables = HEADER_LEN + self.combos.masks.len() * 8 + self.names.len();
        let keys: usize = self.runs.iter().flatten().map(|run| run.keys.len() * size_of::<u64>()).sum();
        (entries + tables as u64).saturating_sub(keys as u64)
    }

    /// Writes the set next to `path`, then renames it into place. Readers of
    /// the previous file keep working.
    pub fn write(self, path: &Path) -> Result<DomainSet, CompileError> {
        let temporary = path.with_extension("tmp");
        if let Err(error) = self.replace_file(&temporary, path) {
            // On a full disk, a partial file would take what little is left.
            let _ = fs::remove_file(&temporary);
            return Err(error.into());
        }
        DomainSet::open(path).map_err(CompileError::Format)
    }

    fn into_bytes(self) -> io::Result<Vec<u8>> {
        let mut out = io::Cursor::new(Vec::new());
        self.write_to(&mut out)?;
        Ok(out.into_inner())
    }

    fn replace_file(self, temporary: &Path, path: &Path) -> io::Result<()> {
        let mut file = fs::File::create(temporary)?;
        self.write_to(&mut file)?;
        file.sync_all()?;
        drop(file);
        fs::rename(temporary, path)
    }

    /// Writes from start to end through a small buffer, except for the checksum.
    /// Keys leave memory soon after they are written, because on a RAM disk the
    /// set takes its place.
    fn write_to(mut self, out: &mut (impl Write + Seek)) -> io::Result<()> {
        out.write_all(&MAGIC)?;
        out.write_all(&VERSION.to_le_bytes())?;
        out.write_all(&(self.lists as u32).to_le_bytes())?;
        out.write_all(&self.seed.to_le_bytes())?;
        out.write_all(&[0; 8])?;

        let mut body = io::BufWriter::new(Checksummed { out: &mut *out, checksum: Xxh3::with_seed(0) });
        let mut push = |value: u64| body.write_all(&value.to_le_bytes());
        let mut at = HEADER_LEN as u64;
        for section in &self.sections {
            push(section.count as u64)?;
            push(section.bits.into())?;
            push(at)?;
            at += section.size;
        }
        let combo_count = self.combos.masks.len() as u64;
        push(combo_count)?;
        push(at)?;
        push(at + combo_count * 8)?;
        push(self.names.len() as u64)?;
        for number in 0..SECTIONS {
            if self.sections[number].count > 0 {
                self.write_section(number, &mut body)?;
            }
        }
        for mask in &self.combos.masks {
            body.write_all(&mask.to_le_bytes())?;
        }
        body.write_all(self.names.as_bytes())?;
        let checksum = body.into_inner().map_err(io::IntoInnerError::into_error)?.checksum.digest();
        out.seek(SeekFrom::Start(CHECKSUM_AT as u64))?;
        out.write_all(&checksum.to_le_bytes())
    }

    fn write_section(&mut self, number: usize, out: &mut impl Write) -> io::Result<()> {
        let runs = std::mem::take(&mut self.runs[number]);
        let runs = runs.into_iter().map(|run| (run.list, run.keys)).collect();
        let section = &self.sections[number];
        let merged = Merge::new(runs, self.kept.as_ref(), number);
        let (rest, combo_size) = (rest_size(section.bits), combo_size(self.combos.masks.len()));
        let buckets = 1 << section.bits;
        // Where each bucket starts; empty ones start where the next one does.
        let mut directory: Vec<u32> = Vec::with_capacity(buckets + 1);
        for (n, (key, mask)) in merged.enumerate() {
            let reached = bucket(key, section.bits) + 1;
            if directory.len() < reached {
                directory.resize(reached, n as u32);
            }
            let mut entry = [0; 10];
            entry[..8].copy_from_slice(&key.to_le_bytes());
            entry[rest..rest + 2].copy_from_slice(&self.combos.index(mask).to_le_bytes());
            out.write_all(&entry[..rest + combo_size])?;
        }
        directory.resize(buckets + 1, section.count as u32);
        directory.iter().try_for_each(|offset| out.write_all(&offset.to_le_bytes()))
    }
}

/// Computes the checksum of everything written through it.
struct Checksummed<W> {
    out: W,
    checksum: Xxh3,
}

impl<W: Write> Write for Checksummed<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.out.write(bytes)?;
        self.checksum.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Keys from the largest to the smallest, taken from the end.
trait Descending: AsRef<[u64]> {
    fn shorten(&mut self, count: usize);
}

impl Descending for &[u64] {
    fn shorten(&mut self, count: usize) {
        *self = &self[..self.len() - count];
    }
}

/// Frees the memory of keys that were taken.
impl Descending for Vec<u64> {
    fn shorten(&mut self, count: usize) {
        const STEP: usize = (64 << 10) / size_of::<u64>();
        self.truncate(self.len() - count);
        if self.capacity() - self.len() >= STEP {
            self.shrink_to_fit();
        }
    }
}

fn borrowed(runs: &[Run]) -> Vec<(u8, &[u64])> {
    runs.iter().map(|run| (run.list, &run.keys[..])).collect()
}

/// Every distinct key of settled runs, in order, with the lists that have it.
struct Merge<'a, K> {
    /// Each list, as a bit, and its keys after `last`.
    rest: Vec<(u64, K)>,
    /// Keys of the earlier set after `last`.
    kept: Option<Peekable<Keys<'a>>>,
    /// `(key, lists)` for a short range of keys. Sorting such a range costs less
    /// than to compare up to 64 lists for every key.
    window: Vec<(u64, u64)>,
    /// How much of the window was returned.
    done: usize,
    /// The last key that the window can hold.
    last: u64,
    /// Keys are uniform, so equal ranges hold about `WINDOW` of them.
    step: u64,
}

impl<'a, K: Descending> Merge<'a, K> {
    const WINDOW: usize = 512;

    fn new(runs: Vec<(u8, K)>, kept: Option<&'a Kept>, section: usize) -> Self {
        let rest: Vec<_> = runs.into_iter().map(|(list, keys)| (1 << list, keys)).collect();
        let kept_count = kept.map_or(0, |kept| kept.set.section_len(section));
        let total = kept_count + rest.iter().map(|(_, keys)| keys.as_ref().len()).sum::<usize>();
        let kept = kept.map(|kept| kept.set.keys(section, &kept.masks).peekable());
        let step = LAST_KEY / (total / Self::WINDOW).max(1) as u64;
        Self { rest, kept, window: Vec::new(), done: 0, last: 0, step }
    }

    fn has_more(&mut self) -> bool {
        self.rest.iter().any(|(_, keys)| !keys.as_ref().is_empty())
            || self.kept.as_mut().is_some_and(|kept| kept.peek().is_some())
    }

    /// Moves on to the next range that has keys. The window stays empty when
    /// there is none.
    fn refill(&mut self) {
        self.window.clear();
        self.done = 0;
        while self.window.is_empty() && self.has_more() {
            self.last = self.last.saturating_add(self.step);
            while let Some(entry) = self.kept.as_mut().and_then(|k| k.next_if(|(key, _)| *key <= self.last)) {
                self.window.push(entry);
            }
            for (list, keys) in &mut self.rest {
                let next = keys.as_ref().iter().rev().take_while(|key| **key <= self.last);
                let before = self.window.len();
                self.window.extend(next.map(|key| (*key, *list)));
                keys.shorten(self.window.len() - before);
            }
        }
        self.window.sort_unstable_by_key(|(key, _)| *key);
    }
}

impl<K: Descending> Iterator for Merge<'_, K> {
    /// `(key, mask of its lists)`
    type Item = (u64, u64);

    fn next(&mut self) -> Option<(u64, u64)> {
        if self.done == self.window.len() {
            self.refill();
        }
        let (key, _) = *self.window.get(self.done)?;
        let mut mask = 0;
        while let Some((_, lists)) = self.window.get(self.done).filter(|(next, _)| *next == key) {
            mask |= lists;
            self.done += 1;
        }
        Some((key, mask))
    }
}

/// Combo indexes have 16 bits.
pub(crate) const MAX_COMBOS: usize = 1 << 16;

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

/// What one pass over a list finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inspection {
    pub count: ListCount,
    /// Hash of the lines with domain rules. With the same hash, a list gives
    /// the same rules to a [`DomainSet`].
    pub domain_hash: u64,
    /// Hash of the lines for the URL engine, without comments.
    pub url_hash: u64,
}

/// The [`Inspection::url_hash`] of a list without rules for the URL engine.
pub fn url_hash_of_nothing() -> u64 {
    Xxh3::new().digest()
}

/// Counts the rules of a list as [`Compiler::add_list`] does and hashes them,
/// without keeping them.
pub fn inspect_list(reader: impl BufRead) -> io::Result<Inspection> {
    let (mut domain_hash, mut url_hash) = (Xxh3::new(), Xxh3::new());
    let count = read_rules(
        reader,
        |_| {},
        |piece| match piece {
            Piece::Line { text, has_domains } => {
                if has_domains {
                    domain_hash.update(text.as_bytes());
                    domain_hash.update(b"\n");
                }
                // Most lines are `||name^`, and their name was checked already.
                let is_name = has_domains && text.starts_with("||") && text.ends_with('^');
                let is_left_out = is_name && !text.starts_with("||*") || is_domain_rule(text);
                if !is_left_out && !is_comment(text) {
                    url_hash.update(text.as_bytes());
                    url_hash.update(b"\n");
                }
            }
            Piece::Excess(bytes) => url_hash.update(bytes),
        },
    )?;
    Ok(Inspection { count, domain_hash: domain_hash.digest(), url_hash: url_hash.digest() })
}

/// Comments with a date change in every edition of a list. The URL engine may
/// take `#text` for a rule, so that is none.
fn is_comment(line: &str) -> bool {
    match line.as_bytes() {
        [b'!', ..] | [b'#'] => true,
        [b'#', next, ..] => next.is_ascii_whitespace(),
        _ => false,
    }
}

enum Piece<'a> {
    /// A line, or its first [`MAX_LINE`] bytes, as the proxy reads it.
    Line { text: &'a str, has_domains: bool },
    /// Some of the bytes after those, which come before their line.
    Excess(&'a [u8]),
}

/// Passes on every domain rule of a list, line by line, and all of its text.
fn read_rules(
    mut reader: impl BufRead,
    mut emit: impl FnMut(Rule<'_>),
    mut see: impl FnMut(Piece<'_>),
) -> io::Result<ListCount> {
    let mut count = ListCount::default();
    let mut line = Vec::new();
    let (mut is_page, mut has_other_rules) = (None, false);
    loop {
        line.clear();
        if read_line(&mut reader, &mut line, |bytes| see(Piece::Excess(bytes)))? == 0 {
            count.is_list = count.domains > 0 || has_other_rules && is_page != Some(true);
            return Ok(count);
        }
        // One rule of either kind is enough, so most lines are not looked at.
        if count.domains == 0 && !has_other_rules {
            is_page = is_page.or_else(|| starts_page(&line));
            has_other_rules = looks_like_rule(&line);
        }
        let domains_before = count.domains;
        let text = std::str::from_utf8(&line).map_or_else(|_| String::from_utf8_lossy(&line), Cow::Borrowed);
        let understood = line.len() < MAX_LINE
            && matches!(text, Cow::Borrowed(_))
            && parse_line(&text, |rule| {
                emit(rule);
                count.domains += 1;
            });
        count.skipped += u64::from(!understood);
        see(Piece::Line { text: &text, has_domains: count.domains > domains_before });
    }
}

/// Whether the first line with any text is one of a web page. Servers like to
/// answer errors with a friendly page and status 200.
fn starts_page(line: &[u8]) -> Option<bool> {
    let line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line).trim_ascii_start();
    line.first().map(|first| *first == b'<')
}

/// Whether a line has the form of a URL rule or a cosmetic rule.
fn looks_like_rule(line: &[u8]) -> bool {
    line.starts_with(b"||") || line.starts_with(b"@@") || line.windows(2).any(|pair| pair == b"##")
}

/// Like `read_until(b'\n')`, but keeps at most [`MAX_LINE`] bytes of a line and
/// passes on the others. Returns how many bytes were consumed.
fn read_line(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
    mut excess: impl FnMut(&[u8]),
) -> io::Result<usize> {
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
        let newline = memchr::memchr(b'\n', buffer);
        let part = newline.unwrap_or(buffer.len());
        let (kept, rest) = buffer[..part].split_at(part.min(MAX_LINE - line.len()));
        line.extend_from_slice(kept);
        if !rest.is_empty() {
            excess(rest);
        }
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
    use xxhash_rust::xxh3::xxh3_64_with_seed;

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
        assert_eq!(count, ListCount { domains: 1, skipped: 1, is_list: true });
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
        // 6 bytes for each domain and up to a quarter for the directory.
        assert!(set.size_bytes() < 50_000 * 25 / 4 + 1024, "{}", set.size_bytes());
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

    /// Keys and lists of each section, collected the simple way.
    fn reference(seed: u64, rules: &[(u8, Rule<'_>)]) -> [Vec<(u64, u64)>; SECTIONS] {
        let mut sections: [BTreeMap<u64, u64>; SECTIONS] = Default::default();
        for (list, rule) in rules {
            let section = PRECEDENCE.iter().position(|p| *p == (rule.allow, rule.important)).unwrap();
            let hash = name_hash(rule.domain.as_bytes(), seed).unwrap();
            *sections[section].entry(scope_key(hash, rule.scope)).or_default() |= 1 << list;
        }
        sections.map(|keys| keys.into_iter().collect())
    }

    /// Repeatable random numbers.
    fn random_numbers() -> impl FnMut() -> u64 {
        let mut state = 1;
        move || {
            state = xxh3_64_with_seed(b"next", state);
            state
        }
    }

    #[test]
    fn sets_match_a_simple_reference() {
        const SCOPES: [Scope; 3] = [Scope::Suffix, Scope::Exact, Scope::Subdomains];
        let lists: Vec<String> = (0..5).map(|n| format!("list{n}")).collect();
        let names: Vec<String> = (0..300).map(|n| format!("host{n}.example")).collect();
        // There are fewer different rules than this makes, so many repeat.
        let mut number = random_numbers();
        let mut random = |below: usize| (number() % below as u64) as usize;
        let rules: Vec<(u8, Rule<'_>)> = (0..30_000)
            .map(|_| {
                let (allow, important) = PRECEDENCE[random(SECTIONS)];
                let (domain, scope) = (&names[random(names.len())], SCOPES[random(3)]);
                (random(lists.len()) as u8, Rule { domain, scope, allow, important })
            })
            .collect();
        let expected = reference(42, &rules);

        let mut one_by_one = Compiler::new(42, lists.clone());
        rules.iter().for_each(|(list, rule)| one_by_one.add_rule(*list, *rule));
        let one_by_one = one_by_one.build().unwrap();
        assert!(one_by_one.rules() == expected, "add_rule changed the {} rules", one_by_one.len());
        assert_eq!(one_by_one.lists(), lists);

        let mut whole_lists = Compiler::new(42, lists.clone());
        for list in 0..lists.len() as u8 {
            let own = rules.iter().filter(|(owner, _)| *owner == list).map(|(_, rule)| rule);
            let text: String =
                own.map(|r| Rule::describe(r.domain, r.scope, r.allow, r.important) + "\n").collect();
            let count = whole_lists.add_list(list, false, text.as_bytes()).unwrap();
            assert_eq!(count.skipped, 0, "rules of list {list} that were not understood");
        }
        let whole_lists = whole_lists.build().unwrap();
        assert!(whole_lists.rules() == expected, "add_list changed the {} rules", whole_lists.len());
    }

    /// Nothing is lost: every size of entry gives back the whole key.
    #[test]
    fn keys_survive_every_number_of_buckets_and_combos() {
        for (count, combos, stride) in [
            (1, 1, 7),
            (100, 2, 8),
            (400, 300, 8),
            (3_000, 1, 6),
            (3_000, 256, 7),
            (3_000, 257, 8),
            (250_000, 1, 5),
            (250_000, 3, 6),
            (250_000, 300, 7),
        ] {
            let mut keys: Vec<u64> =
                std::iter::repeat_with(random_numbers()).map(|key| key & LAST_KEY).take(count).collect();
            // Both ends of the range, and two keys that differ only in the last bit.
            keys.extend([0, 1, LAST_KEY]);
            keys.sort_unstable();
            let expected: Vec<(u64, u64)> =
                keys.iter().enumerate().map(|(n, key)| (*key, (n % combos) as u64 + 1)).collect();
            let mut compiler = Compiler::new(1, (0..9).map(|n| format!("list{n}")).collect());
            for list in 0..9 {
                let own = expected.iter().filter(|(_, mask)| mask >> list & 1 == 1);
                compiler.runs[3].push(Run { list, keys: own.map(|(key, _)| *key).collect() });
            }
            let set = compiler.build().unwrap();
            let case = format!("{count} keys in {combos} groups");
            assert!(set.rules()[3] == expected, "{case} are different after compiling");
            assert_eq!(set.stride(3), stride, "bytes for each of {case}");
            for (key, mask) in &expected {
                assert_eq!(set.lists_with(3, *key), *mask, "lists with {key:x} of {case}");
                let missing = key ^ 2;
                if keys.binary_search(&missing).is_err() {
                    assert_eq!(set.lists_with(3, missing), 0, "lists with {missing:x}, not in {case}");
                }
            }
        }
    }

    #[test]
    fn bucket_counts_keep_sets_small() {
        for (count, bits) in [
            (0, 0),
            (1, 0),
            (100, 2),
            (1_000, 6),
            (5_000, 8),
            (50_000, 11),
            (200_000, 14),
            (400_000, 14),
            (2_000_000, 16),
            (5_000_000, 18),
        ] {
            let plan = SectionPlan::new(count, 0);
            assert_eq!(plan.bits, bits, "bits for {count} keys");
            // A whole key and a quarter of a byte, even for the smallest sets.
            let most = count as u64 * 29 / 4 + 8;
            assert!(plan.size <= most, "{} bytes for {count} keys | expected: at most {most}", plan.size);
        }
    }

    /// Few labels take a shorter path than many.
    #[test]
    fn names_of_any_depth_find_their_parents() {
        let set = compile(&["||x.example^"]);
        for labels in [1, 13, 14, 15, 16, 100, 121] {
            let name = "a.".repeat(labels) + "x.example";
            assert_eq!(rule(&set, &name, ALL).as_deref(), Some("||x.example^"), "{labels} labels below");
            let name = "a.".repeat(labels) + "y.example";
            assert_eq!(rule(&set, &name, ALL), None, "{labels} labels below another name");
        }
    }

    #[test]
    fn merge_joins_the_lists_of_each_key() {
        let run = |list, keys: &[u64]| {
            let mut run = Run { list, keys: keys.to_vec() };
            run.settle();
            run
        };
        let runs = [run(5, &[1, 3, 9]), run(0, &[]), run(63, &[3]), run(2, &[0, 3, LAST_KEY])];
        let merged: Vec<_> = Merge::new(borrowed(&runs), None, 0).collect();
        let all_three = 1 << 5 | 1 << 63 | 1 << 2;
        assert_eq!(merged, [(0, 1 << 2), (1, 1 << 5), (3, all_three), (9, 1 << 5), (LAST_KEY, 1 << 2)]);
        assert_eq!(Merge::new(borrowed(&[]), None, 0).next(), None);

        // Several windows, with keys at both ends and a long gap between them.
        let count = Merge::<&[u64]>::WINDOW as u64 * 3;
        let keys: Vec<u64> = (0..count).chain(LAST_KEY - count..=LAST_KEY).collect();
        let runs = [run(0, &keys), run(1, &keys)];
        let expected: Vec<_> = keys.iter().map(|key| (*key, 0b11)).collect();
        assert!(
            Merge::new(borrowed(&runs), None, 0).eq(expected),
            "merging a run with itself changed its keys"
        );
    }

    /// The window is memory on top of the keys, so it must not grow with them.
    #[test]
    fn a_merge_holds_few_keys_at_once() {
        let text: String = (0..100_000).map(|n| format!("||host{n}.example^\n")).collect();
        let mut compiler = Compiler::new(1, vec!["a".into()]);
        compiler.add_list(0, false, text.as_bytes()).unwrap();
        let plan = compiler.plan().unwrap();
        let mut merge = Merge::new(borrowed(&plan.runs[3]), None, 3);
        let (mut largest, limit) = (0, 2 * Merge::<&[u64]>::WINDOW);
        while merge.next().is_some() {
            largest = largest.max(merge.window.len());
        }
        assert!((1..=limit).contains(&largest), "{largest} keys in a window | expected: at most {limit}");
    }

    #[test]
    fn a_plan_knows_what_it_needs_beyond_its_keys() {
        let text: String = (0..50_000).map(|n| format!("||host{n}.example^\n")).collect();
        let compiler = |kept: Option<DomainSet>, text: &str| {
            let mut compiler = Compiler::new(1, vec!["a".into(), "b".into()]);
            assert!(kept.is_none_or(|set| compiler.keep(set, &[Some(0), None])));
            compiler.add_list(1, false, text.as_bytes()).unwrap();
            compiler
        };
        // Eight bytes of a key become six or so in the file.
        assert_eq!(compiler(None, &text).plan().unwrap().extra_bytes(), 0);
        let set = compiler(None, "").build().unwrap();
        assert_eq!(compiler(None, "").plan().unwrap().extra_bytes(), set.size_bytes() as u64);
        let mut first = Compiler::new(1, vec!["a".into(), "b".into()]);
        first.add_list(0, false, text.as_bytes()).unwrap();
        let first = first.build().unwrap();
        let plan = compiler(Some(first), "||new.example^\n").plan().unwrap();
        let (extra, size) = (plan.extra_bytes(), plan.into_bytes().unwrap().len() as u64);
        assert_eq!(extra, size - 8, "the file takes all but one key more");
    }

    #[test]
    fn written_keys_leave_memory() {
        let mut keys: Vec<u64> = (0..100_000).rev().collect();
        for taken in [1, 9_000, 40_000, 0, 50_999] {
            let expected = keys[..keys.len() - taken].to_vec();
            keys.shorten(taken);
            assert!(keys == expected, "other keys than the last {taken} are gone");
            assert!(keys.capacity() < keys.len() + 10_000, "{} for {} keys", keys.capacity(), keys.len());
        }
    }

    #[test]
    fn a_set_that_surely_fits_does_fit() {
        for (count, limit) in [(0, 80 << 10), (1, 80 << 10), (5_000, 200 << 10), (60_000, 2 << 20)] {
            let text: String = (0..count).map(|n| format!("||host{n}.example^\n")).collect();
            let mut compiler = Compiler::new(1, vec!["a".into(), "b".into()]).limit(limit);
            assert!(compiler.surely_fits(2, 2 * count), "{count} rules twice in {limit} bytes");
            for list in 0..2 {
                compiler.add_list(list, list == 1, text.as_bytes()).unwrap();
            }
            assert!(compiler.surely_fits(0, 0), "{count} known rules in {limit} bytes");
            assert!(compiler.plan().is_ok_and(|plan| plan.can_be_kept()));
        }
        let compiler = Compiler::new(1, Vec::new()).limit(1 << 20);
        assert!(!compiler.surely_fits(1, 200_000), "200,000 rules do not fit into 1 MiB");
        assert!(!compiler.surely_fits(1, u64::MAX));
        assert!(!Compiler::new(1, Vec::new()).surely_fits(16, 100), "16 lists can form 65,536 groups");
        assert!(!Compiler::new(1, Vec::new()).surely_fits(64, 100));
        let mut one = Compiler::new(1, vec!["a".into()]);
        one.add_list(0, false, &b"||a.com^\n"[..]).unwrap();
        let mut compiler = Compiler::new(1, vec!["a".into()]);
        assert!(compiler.keep(one.build().unwrap(), &[Some(0)]));
        assert!(!compiler.surely_fits(63, 100), "63 lists double the one known group 63 times");
    }

    /// `count` random rules of every kind for up to `hosts` names.
    fn random_list(number: &mut impl FnMut() -> u64, count: usize, hosts: u64) -> String {
        const FORMS: [(&str, &str); 6] = [
            ("||", "^"),
            ("|", "^"),
            ("||*.", "^"),
            ("@@||", "^"),
            ("||", "^$important"),
            ("@@|", "^$important"),
        ];
        let line = |_| {
            let (before, after) = FORMS[number() as usize % FORMS.len()];
            format!("{before}host{}.example{after}\n", number() % hosts)
        };
        (0..count).map(line).collect()
    }

    #[test]
    fn kept_lists_give_the_same_file_as_lists_that_are_read() {
        let mut number = random_numbers();
        // Many, some and hardly any names that lists share.
        for hosts in [50, 5_000, 1_000_000] {
            let old: Vec<String> = (0..4).map(|_| random_list(&mut number, 3_000, hosts)).collect();
            let mut first = Compiler::new(5, (0..4).map(|n| format!("list{n}")).collect());
            for (n, list) in old.iter().enumerate() {
                first.add_list(n as u8, n == 3, list.as_bytes()).unwrap();
            }
            let first = first.plan().unwrap().into_bytes().unwrap();
            let first = || DomainSet::from_bytes(first.clone().into()).unwrap();
            // List 0 leaves, 1 and 3 get other places, 2 changes, and one is new.
            let (changed, new) =
                (random_list(&mut number, 3_000, hosts), random_list(&mut number, 3_000, hosts));
            let ids = || ["list3", "list2", "new", "list1"].map(str::to_owned).to_vec();
            let (mut full, mut quick) = (Compiler::new(5, ids()), Compiler::new(6, ids()));
            assert!(quick.keep(first(), &[None, Some(3), None, Some(0)]));
            for (n, list) in [(1, &changed), (2, &new)] {
                full.add_list(n, false, list.as_bytes()).unwrap();
                quick.add_list(n, false, list.as_bytes()).unwrap();
            }
            full.add_list(0, true, old[3].as_bytes()).unwrap();
            full.add_list(3, false, old[1].as_bytes()).unwrap();
            let bytes = |compiler: Compiler| compiler.plan().unwrap().into_bytes().unwrap();
            assert!(bytes(quick) == bytes(full), "{hosts} hosts: the files differ");

            let mut nothing = Compiler::new(6, Vec::new());
            assert!(nothing.keep(first(), &[None; 4]));
            assert!(nothing.build().unwrap().is_empty(), "lists without a place are still there");
        }
    }

    #[test]
    fn settled_runs_are_sorted_without_duplicates() {
        let mut run = Run { list: 0, keys: vec![3, 1, 3, 2, 1] };
        run.settle();
        assert_eq!(run.keys, [3, 2, 1]);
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
        let mut next = Compiler::new(1, Vec::new());
        assert!(!next.keep(set, &[None; 64]), "kept a set that has forgotten lists");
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
    fn the_checksum_covers_only_what_was_written() {
        let mut room = [0; 4];
        let mut out = Checksummed { out: &mut room[..], checksum: Xxh3::with_seed(0) };
        assert_eq!(out.write(b"abcdef").unwrap(), 4);
        assert_eq!(out.checksum.digest(), xxh3_64_with_seed(b"abcd", 0));
    }

    #[test]
    fn counting_agrees_with_adding() {
        let list = b"||a.com^\n||a.com^\n# comment\n0.0.0.0 b.com c.com\nx.com##.ad\n\xff\xfe\n@@||d.com^";
        let expected = ListCount { domains: 5, skipped: 2, is_list: true };
        assert_eq!(inspect_list(&list[..]).unwrap().count, expected);
        assert_eq!(Compiler::new(0, vec!["a".into()]).add_list(0, false, &list[..]).unwrap(), expected);
    }

    #[test]
    fn damaged_files_are_rejected_without_panicking() {
        let mut compiler = Compiler::new(3, vec!["a".into(), "b".into()]);
        compiler.add_rule(0, Rule { domain: "x.com", scope: Scope::Suffix, allow: false, important: false });
        let bytes = compiler.plan().unwrap().into_bytes().unwrap();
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

    /// Writes `values` over the file and makes the checksum fit again.
    fn forge(bytes: &[u8], values: &[(usize, &[u8])]) -> Result<DomainSet, FormatError> {
        let mut bytes = bytes.to_vec();
        for (at, value) in values {
            bytes[*at..at + value.len()].copy_from_slice(value);
        }
        let checksum = xxh3_64_with_seed(&bytes[CHECKSUM_AT + 8..], 0);
        bytes[CHECKSUM_AT..CHECKSUM_AT + 8].copy_from_slice(&checksum.to_le_bytes());
        DomainSet::from_bytes(bytes.into())
    }

    /// 100 blocked names in three groups of lists, in four buckets.
    fn intact_file() -> Vec<u8> {
        let mut compiler = Compiler::new(3, vec!["a".into(), "b".into()]);
        for n in 0..100 {
            let domain = format!("host{n}.example");
            let rule = Rule { domain: &domain, scope: Scope::Suffix, allow: false, important: false };
            (0..2).filter(|list| (n % 3 + 1) >> list & 1 == 1).for_each(|list| compiler.add_rule(list, rule));
        }
        compiler.plan().unwrap().into_bytes().unwrap()
    }

    #[test]
    fn hostile_files_are_rejected_for_the_right_reason() {
        const SECTION: usize = 32 + 3 * 24;
        const TAIL: usize = SECTION + 24;
        const DIRECTORY: usize = HEADER_LEN + 100 * 8;
        let bytes = intact_file();
        assert_eq!(forge(&bytes, &[]).unwrap().len(), 100);
        let max = &u64::MAX.to_le_bytes()[..];
        for (at, value, expected) in [
            (SECTION, max, "out of range"),
            (SECTION, &101u64.to_le_bytes(), "directory out of order"),
            (SECTION + 8, &33u64.to_le_bytes(), "too many buckets"),
            (SECTION + 8, max, "out of range|too many buckets"),
            (SECTION + 8, &32u64.to_le_bytes(), "directory out of range"),
            (SECTION + 16, max, "out of range"),
            (SECTION + 16, &(bytes.len() as u64 - 8).to_le_bytes(), "section out of range"),
            (TAIL, max, "out of range"),
            (TAIL, &2u64.to_le_bytes(), "combo out of range"),
            (TAIL + 8, max, "out of range"),
            (TAIL + 16, max, "out of range"),
            (TAIL + 24, max, "out of range"),
            (HEADER_LEN + 7, &[3], "combo out of range"),
            (DIRECTORY, &[1], "directory out of order"),
            (DIRECTORY + 4, &[101], "directory out of order"),
            (DIRECTORY + 8, &[0; 4], "directory out of order"),
            (DIRECTORY + 16, &[99], "directory out of order"),
            (DIRECTORY + 16, &[101], "directory out of order"),
        ] {
            let error = forge(&bytes, &[(at, value)]).map_err(|error| error.to_string());
            let error = error.expect_err(&format!("{value:?} at byte {at} was accepted"));
            assert!(
                expected.split('|').any(|part| error.contains(part)),
                "{value:?} at byte {at}: {error} | expected: {expected}"
            );
        }
    }

    /// Like the fuzz target `domain_set`, but part of every test run.
    #[test]
    fn forged_files_never_panic() {
        let bytes = intact_file();
        let mut number = random_numbers();
        let mut accepted = 0;
        for _ in 0..20_000 {
            let at = number() as usize % (bytes.len() - 8);
            // Small numbers get further than large ones.
            let value = (number() >> (number() % 64)).to_le_bytes();
            let length = [1, 4, 8][number() as usize % 3];
            let Ok(set) = forge(&bytes, &[(at, &value[..length])]) else { continue };
            accepted += 1;
            for n in 0..100 {
                let name = format!("host{n}.example");
                if let Some(hit) = set.lookup(name.as_bytes(), ALL) {
                    hit.rule(&name);
                }
            }
        }
        assert!(accepted > 1_000, "accepted files: {accepted} | expected: more than 1000");
    }

    #[test]
    fn overlong_lines_are_skipped() {
        let mut compiler = Compiler::new(3, vec!["a".into()]);
        let text = format!("{}\n||ok.com^\n", "a".repeat(MAX_LINE * 3));
        let count = compiler.add_list(0, false, io::BufReader::with_capacity(16, text.as_bytes())).unwrap();
        assert_eq!(count, ListCount { domains: 1, skipped: 1, is_list: true });
    }

    fn inspect(text: &str, buffer: usize) -> Inspection {
        inspect_list(io::BufReader::with_capacity(buffer, text.as_bytes())).unwrap()
    }

    #[test]
    fn hashes_change_only_with_the_rules_they_stand_for() {
        let list = "! v1\n# v1\n||a.com^\nb.com##.ad\n/banner/*$script\n0.0.0.0 c.com\n#\nd.com\n";
        let before = inspect(list, 100);
        // Lines split at every place must give the same hashes.
        for size in 1..60 {
            assert_eq!(inspect(list, size), before, "read in parts of {size} bytes");
        }
        for (what, from, to, domains, urls) in [
            ("a comment", "! v1", "! version 2", false, false),
            ("a comment of a hosts file", "# v1", "# version 2\n#\t3", false, false),
            ("a domain rule", "||a.com^", "||z.com^", true, false),
            ("a domain in a hosts file", "c.com", "c.com e.com", true, false),
            ("one domain less", "d.com\n", "", true, false),
            ("a cosmetic rule", ".ad", ".ae", false, true),
            ("a URL rule", "$script", "", false, true),
            ("a commented rule", "#\n", "#/x/\n", false, true),
            // DNS cannot decide by the kind of request, so another part applies it.
            ("only subdomains", "||a.com^", "||*.a.com^", true, true),
            ("an option", "||a.com^", "||a.com^$third-party", true, true),
            ("an exception", "||a.com^", "@@||a.com^", true, true),
        ] {
            let after = inspect(&list.replacen(from, to, 1), 100);
            let changed = (after.domain_hash != before.domain_hash, after.url_hash != before.url_hash);
            assert_eq!(changed, (domains, urls), "(domain hash, URL hash) changed with {what}");
        }
    }

    /// The hash covers the lines that the proxy gets, and it uses `is_domain_rule`.
    #[test]
    fn the_url_hash_leaves_out_exactly_the_rules_of_the_core() {
        let empty = inspect("", 10).url_hash;
        assert_eq!(empty, url_hash_of_nothing());
        for line in [
            "||a.com^",
            "  ||a.com^\r",
            "||a.com^|",
            "||*.a.com^",
            "||*^",
            "||1.2.3.4^",
            "||a.com^$important",
            "|a.com^",
            "@@||a.com^",
            "a.com",
            "*.a.com",
            "a.com # note",
            "0.0.0.0 a.com",
            "0.0.0.0 a.com *",
            "address=/a.com/",
            "localhost",
            "-ad-banner.",
            "\u{feff}||a.com^",
        ] {
            let (is_left_out, expected) = (inspect(line, 10).url_hash == empty, is_domain_rule(line));
            assert_eq!(is_left_out, expected, "{line:?} is left out: {is_left_out} | expected: {expected}");
        }
    }

    #[test]
    fn hashes_cover_the_end_of_overlong_lines() {
        let list = |end: &str| format!("/{}{end}\n||a.com^\n", "x".repeat(MAX_LINE * 2));
        let before = inspect(&list("a"), 100);
        assert_eq!(inspect(&list("a"), 9000), before);
        assert_ne!(inspect(&list("b"), 100).url_hash, before.url_hash);
    }

    #[test]
    fn web_pages_and_other_texts_are_not_lists() {
        let long_page = format!("<html>{}\n||x^$script\n", "a".repeat(MAX_LINE * 3));
        let spaces = " ".repeat(MAX_LINE * 3);
        for (text, expected) in [
            ("||ads.example^", true),
            ("x.example##.ad", true),
            ("! note\n\n||x.example/ads/*", true),
            ("@@||x.example^$script\r\n", true),
            ("\u{feff}! note\n##.ad\n", true),
            ("-ad-banner.\n<x>\n##.ad", true),
            ("", false),
            ("Service unavailable\n", false),
            ("<!doctype html><p>||x^", false),
            ("<!doctype html>\n||x^$script\n#a##b", false),
            ("\n \r\n\t <html>\n##.ad", false),
            ("\u{feff}<html>\n##.ad", false),
            (&long_page, false),
            (&format!("{spaces}\n<html>\n##.ad"), false),
        ] {
            for size in [1, 7, 8192] {
                let count = inspect(text, size).count;
                let start: String = text.chars().take(40).collect();
                assert_eq!(count.is_list, expected, "{start:?} is a list, read in parts of {size} bytes");
            }
        }
    }
}
