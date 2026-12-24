//! The compiled domain set: sorted 64-bit hashes plus, for each one, which
//! lists it came from. The whole set is one byte buffer, usually a mapped file.
//!
//! Layout, little-endian:
//!
//! ```text
//! magic[8] version:u32 list_count:u32 seed:u64 checksum:u64
//! section[4]: { count:u64 hashes_at:u64 combos_at:u64 }
//! combo_count:u64 combos_at:u64 names_at:u64 names_len:u64
//! ...hashes: u64 | combo indexes: u16 | combo masks: u64 | list ids, one per line
//! ```
//!
//! A combo is a distinct group of lists. Real lists overlap in few
//! ways, so two bytes per domain keep full attribution.

use crate::parse::{Rule, Scope};
use memmap2::Mmap;
use std::{fmt, fs::File, io, path::Path};
use xxhash_rust::xxh3::xxh3_64_with_seed;

pub(crate) const MAGIC: [u8; 8] = *b"TIPITISD";
pub(crate) const VERSION: u32 = 1;
pub(crate) const SECTIONS: usize = 4;
pub(crate) const HEADER_LEN: usize = 32 + SECTIONS * 24 + 32;
/// The checksum covers everything after itself.
pub(crate) const CHECKSUM_AT: usize = 24;

/// Sections in order of precedence: `(allow, important)`.
pub(crate) const PRECEDENCE: [(bool, bool); SECTIONS] =
    [(true, true), (false, true), (true, false), (false, false)];

/// DNS names have at most 127 labels.
const MAX_LABELS: usize = 128;

// Rules with different scopes share the hash of their domain; these constants
// keep their keys apart.
const EXACT: u64 = 0x9e37_79b9_7f4a_7c15;
const SUBDOMAINS: u64 = 0xc2b2_ae3d_27d4_eb4f;

pub(crate) fn scope_key(hash: u64, scope: Scope) -> u64 {
    match scope {
        Scope::Suffix => hash,
        Scope::Exact => hash ^ EXACT,
        Scope::Subdomains => hash ^ SUBDOMAINS,
    }
}

/// Hashes of a name and all its parents, computed in one pass from the right.
/// The seed makes collisions impossible to prepare in advance.
pub struct NameHashes {
    /// `(hash, offset of the suffix)`, top-level domain first.
    suffixes: [(u64, u8); MAX_LABELS],
    len: usize,
}

impl NameHashes {
    /// `name` must be lowercase, without a trailing dot.
    pub fn new(name: &[u8], seed: u64) -> Self {
        let mut hashes = Self { suffixes: [(0, 0); MAX_LABELS], len: 0 };
        let (mut hash, mut end) = (seed, name.len().min(255));
        while end > 0 && hashes.len < MAX_LABELS {
            let start = name[..end].iter().rposition(|&b| b == b'.').map_or(0, |dot| dot + 1);
            hash = xxh3_64_with_seed(&name[start..end], hash);
            hashes.suffixes[hashes.len] = (hash, start as u8);
            hashes.len += 1;
            end = start.saturating_sub(1);
        }
        hashes
    }

    pub(crate) fn full(&self) -> Option<u64> {
        self.suffixes[..self.len].last().map(|s| s.0)
    }
}

/// A rule that matched a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub allow: bool,
    pub important: bool,
    pub scope: Scope,
    /// Lists that contain the rule, as bits.
    pub lists: u64,
    /// Where the rule's domain starts inside the looked-up name.
    pub offset: u8,
}

impl Hit {
    pub fn rule(&self, name: &str) -> String {
        Rule::describe(name.get(self.offset.into()..).unwrap_or(name), self.scope, self.allow, self.important)
    }
}

#[derive(Debug)]
pub enum FormatError {
    Io(io::Error),
    Invalid(&'static str),
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "cannot read compiled lists: {error}"),
            Self::Invalid(what) => write!(f, "invalid compiled lists: {what}"),
        }
    }
}
impl std::error::Error for FormatError {}
impl From<io::Error> for FormatError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

enum Bytes {
    Mapped(Mmap),
    Owned(Box<[u8]>),
}

impl std::ops::Deref for Bytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Mapped(map) => map,
            Self::Owned(bytes) => bytes,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Section {
    count: usize,
    hashes_at: usize,
    combos_at: usize,
}

pub struct DomainSet {
    bytes: Bytes,
    seed: u64,
    sections: [Section; SECTIONS],
    combo_masks_at: usize,
    lists: Vec<String>,
}

impl fmt::Debug for DomainSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainSet").field("rules", &self.len()).field("lists", &self.lists).finish()
    }
}

impl Default for DomainSet {
    fn default() -> Self {
        crate::Compiler::new(0, Vec::new())
            .build()
            .unwrap_or_else(|_| unreachable!("an empty set has no limit to exceed"))
    }
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(word)
}

impl DomainSet {
    /// Maps a compiled file. The file must be replaced by renaming, never
    /// rewritten in place, because the set keeps reading from it.
    pub fn open(path: &Path) -> Result<Self, FormatError> {
        let file = File::open(path)?;
        if file.metadata()?.len() < HEADER_LEN as u64 {
            return Err(FormatError::Invalid("file is shorter than its header"));
        }
        // SAFETY: compiled files live in the daemon's private data directory
        // and are only ever replaced by rename, so the mapped inode is stable.
        let map = unsafe { Mmap::map(&file)? };
        Self::parse(Bytes::Mapped(map))
    }

    pub fn from_bytes(bytes: Box<[u8]>) -> Result<Self, FormatError> {
        Self::parse(Bytes::Owned(bytes))
    }

    fn parse(bytes: Bytes) -> Result<Self, FormatError> {
        let invalid = FormatError::Invalid;
        if bytes.len() < HEADER_LEN || bytes[..8] != MAGIC {
            return Err(invalid("not a compiled list file"));
        }
        if bytes[8..12] != VERSION.to_le_bytes() {
            return Err(invalid("different format version"));
        }
        if xxh3_64_with_seed(&bytes[CHECKSUM_AT + 8..], 0) != read_u64(&bytes, CHECKSUM_AT) {
            return Err(invalid("checksum mismatch"));
        }
        let word =
            |at: usize| usize::try_from(read_u64(&bytes, at)).map_err(|_| invalid("offset out of range"));
        // Offsets are checked once here, so lookups can index without failing.
        let fits = |at: usize, count: usize, size: usize| {
            count.checked_mul(size).and_then(|len| at.checked_add(len)).is_some_and(|end| end <= bytes.len())
        };
        let mut sections = [Section::default(); SECTIONS];
        for (n, section) in sections.iter_mut().enumerate() {
            let at = 32 + n * 24;
            *section = Section { count: word(at)?, hashes_at: word(at + 8)?, combos_at: word(at + 16)? };
            if !fits(section.hashes_at, section.count, 8) || !fits(section.combos_at, section.count, 2) {
                return Err(invalid("section out of range"));
            }
        }
        let tail = 32 + SECTIONS * 24;
        let (combo_count, combo_masks_at) = (word(tail)?, word(tail + 8)?);
        let (names_at, names_len) = (word(tail + 16)?, word(tail + 24)?);
        if !fits(combo_masks_at, combo_count, 8) || !fits(names_at, names_len, 1) {
            return Err(invalid("tables out of range"));
        }
        for section in &sections {
            let combos = &bytes[section.combos_at..section.combos_at + section.count * 2];
            if combos.as_chunks().0.iter().any(|c| usize::from(u16::from_le_bytes(*c)) >= combo_count) {
                return Err(invalid("combo out of range"));
            }
        }
        let names =
            std::str::from_utf8(&bytes[names_at..names_at + names_len]).map_err(|_| invalid("list names"))?;
        let lists = names.lines().map(str::to_owned).collect();
        Ok(Self { seed: read_u64(&bytes, 16), sections, combo_masks_at, lists, bytes })
    }

    /// Ids of the lists, in bit order.
    pub fn lists(&self) -> &[String] {
        &self.lists
    }

    pub fn len(&self) -> usize {
        self.sections.iter().map(|s| s.count).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn size_bytes(&self) -> usize {
        self.bytes.len()
    }

    /// Bits of the lists whose id satisfies `keep`.
    pub fn mask(&self, keep: impl Fn(&str) -> bool) -> u64 {
        self.lists.iter().enumerate().filter(|(_, id)| keep(id)).fold(0, |mask, (bit, _)| mask | 1 << bit)
    }

    /// The deciding rule for a lowercase name, looking only at `enabled` lists.
    /// Important rules win over exceptions, and exceptions over blocks.
    pub fn lookup(&self, name: &[u8], enabled: u64) -> Option<Hit> {
        if self.is_empty() || enabled == 0 {
            return None;
        }
        let hashes = NameHashes::new(name, self.seed);
        for (section, (allow, important)) in self.sections.iter().zip(PRECEDENCE) {
            if section.count == 0 {
                continue;
            }
            for (depth, &(hash, offset)) in hashes.suffixes[..hashes.len].iter().enumerate().rev() {
                let own = if depth + 1 == hashes.len { Scope::Exact } else { Scope::Subdomains };
                for scope in [own, Scope::Suffix] {
                    let lists = self.find(section, scope_key(hash, scope)) & enabled;
                    if lists != 0 {
                        return Some(Hit { allow, important, scope, lists, offset });
                    }
                }
            }
        }
        None
    }

    /// Lists containing the key; 0 when absent.
    ///
    /// Hashes are uniform, so interpolation lands within a few entries of the
    /// target and touches far fewer pages than a binary search.
    fn find(&self, section: &Section, key: u64) -> u64 {
        let hash_at = |index: usize| read_u64(&self.bytes, section.hashes_at + index * 8);
        let (mut low, mut high) = (0, section.count);
        let (mut low_value, mut high_value) = (0u64, u64::MAX);
        let mut steps = 0;
        while low < high {
            // Bounded steps keep a badly distributed file at binary search cost.
            let middle = if steps < 6 && high - low > 8 {
                let span = u128::from(high_value - low_value).max(1);
                let guess = u128::from(key - low_value) * (high - low - 1) as u128 / span;
                low + guess as usize
            } else {
                low + (high - low) / 2
            };
            steps += 1;
            let value = hash_at(middle);
            match value.cmp(&key) {
                std::cmp::Ordering::Equal => {
                    let at = section.combos_at + middle * 2;
                    let combo = u16::from_le_bytes([self.bytes[at], self.bytes[at + 1]]);
                    return read_u64(&self.bytes, self.combo_masks_at + usize::from(combo) * 8);
                }
                std::cmp::Ordering::Less => (low, low_value) = (middle + 1, value),
                std::cmp::Ordering::Greater => (high, high_value) = (middle, value),
            }
        }
        0
    }
}
