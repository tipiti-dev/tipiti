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
    io::{self, BufRead, Write},
    path::Path,
};
use xxhash_rust::xxh3::xxh3_64_with_seed;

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
    /// `(key, list)` for each section.
    entries: [Vec<(u64, u8)>; SECTIONS],
}

impl Compiler {
    /// `lists` are the ids behind each bit; at most 64.
    pub fn new(seed: u64, lists: Vec<String>) -> Self {
        assert!(lists.len() <= 64, "invalid list count: {} | expected: at most 64", lists.len());
        Self { seed, limit: u64::MAX, lists, entries: Default::default() }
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
        self.entries[section.unwrap_or(SECTIONS - 1)].push((scope_key(hash, rule.scope), list));
    }

    /// Reads a list line by line. With `allow`, every rule becomes an exception.
    pub fn add_list(&mut self, list: u8, allow: bool, mut reader: impl BufRead) -> io::Result<ListCount> {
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
                && parse_line(text, |mut rule| {
                    rule.allow |= allow;
                    self.add_rule(list, rule);
                    count.domains += 1;
                });
            count.skipped += u64::from(!understood);
        }
    }

    /// Serializes the set, or reports the size it would have needed.
    fn finish(mut self) -> Result<Vec<u8>, CompileError> {
        let mut sections: Vec<(Vec<u64>, Vec<u16>)> = Vec::with_capacity(SECTIONS);
        let mut combos: HashMap<u64, u16> = HashMap::new();
        let mut masks: Vec<u64> = Vec::new();
        for entries in &mut self.entries {
            let mut entries = std::mem::take(entries);
            entries.sort_unstable();
            let distinct = entries.chunk_by(|a, b| a.0 == b.0).count();
            let (mut hashes, mut indexes) = (Vec::with_capacity(distinct), Vec::with_capacity(distinct));
            for group in entries.chunk_by(|a, b| a.0 == b.0) {
                let mut mask = group.iter().fold(0u64, |mask, (_, list)| mask | 1 << list);
                if masks.len() > usize::from(u16::MAX) && !combos.contains_key(&mask) {
                    // Out of combos: keep one list so that the domain still counts.
                    mask = 1 << mask.trailing_zeros();
                }
                let index = *combos.entry(mask).or_insert_with(|| {
                    masks.push(mask);
                    (masks.len() - 1) as u16
                });
                hashes.push(group[0].0);
                indexes.push(index);
            }
            sections.push((hashes, indexes));
        }
        let names = self.lists.iter().fold(String::new(), |all, id| all + id + "\n");
        let rules: usize = sections.iter().map(|(hashes, _)| hashes.len()).sum();
        let total = HEADER_LEN + rules * 10 + masks.len() * 8 + names.len();
        if total as u64 > self.limit {
            return Err(CompileError::TooLarge { needed: total as u64, limit: self.limit });
        }

        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&(self.lists.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        let mut push = |value: usize| out.extend_from_slice(&(value as u64).to_le_bytes());
        // Hashes come first so that they stay 8-byte aligned.
        let mut hashes_at = HEADER_LEN;
        let masks_at = HEADER_LEN + rules * 8;
        let mut combos_at = masks_at + masks.len() * 8;
        for (hashes, _) in &sections {
            push(hashes.len());
            push(hashes_at);
            push(combos_at);
            hashes_at += hashes.len() * 8;
            combos_at += hashes.len() * 2;
        }
        push(masks.len());
        push(masks_at);
        push(combos_at);
        push(names.len());
        for (hashes, _) in &sections {
            out.extend(hashes.iter().flat_map(|h| h.to_le_bytes()));
        }
        out.extend(masks.iter().flat_map(|m| m.to_le_bytes()));
        for (_, indexes) in &sections {
            out.extend(indexes.iter().flat_map(|i| i.to_le_bytes()));
        }
        out.extend_from_slice(names.as_bytes());
        let checksum = xxh3_64_with_seed(&out[CHECKSUM_AT + 8..], 0);
        out[CHECKSUM_AT..CHECKSUM_AT + 8].copy_from_slice(&checksum.to_le_bytes());
        Ok(out)
    }

    /// Builds the set in memory; meant for short custom rule sets.
    pub fn build(self) -> Result<DomainSet, CompileError> {
        DomainSet::from_bytes(self.finish()?.into_boxed_slice()).map_err(CompileError::Format)
    }

    /// Writes the set next to `path`, then renames it into place. Readers of
    /// the previous file keep working.
    pub fn write(self, path: &Path) -> Result<DomainSet, CompileError> {
        let bytes = self.finish()?;
        let temporary = path.with_extension("tmp");
        let mut file = fs::File::create(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop((file, bytes));
        fs::rename(&temporary, path)?;
        DomainSet::open(path).map_err(CompileError::Format)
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
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn damaged_files_are_rejected_without_panicking() {
        let mut compiler = Compiler::new(3, vec!["a".into(), "b".into()]);
        compiler.add_rule(0, Rule { domain: "x.com", scope: Scope::Suffix, allow: false, important: false });
        let bytes = compiler.finish().unwrap();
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
