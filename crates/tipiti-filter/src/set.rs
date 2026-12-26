//! The compiled domain set: sorted 54-bit hashes plus, for each one, which
//! lists it came from. The whole set is one byte buffer, usually a mapped file.
//!
//! Layout, little-endian and without padding:
//!
//! ```text
//! magic[8] version:u32 list_count:u32 seed:u64 checksum:u64
//! section[4]: { count:u64 bits:u64 at:u64 }
//! combo_count:u64 masks_at:u64 names_at:u64 names_len:u64
//! for each section that is not empty, at `at`:
//!     count entries: { rest of the hash: 3 to 7 bytes, combo index: 0 to 2 bytes }
//!     directory: u32 for each bucket, and one more for the end
//! combo masks: u64 | list ids, one per line
//! ```
//!
//! The first `bits` bits of a hash choose its bucket, and the directory tells
//! which entries the bucket has. An entry keeps only the whole bytes that hold
//! the other bits, so bucket and entry together give back the full hash.
//!
//! A combo is a distinct group of lists. Real lists overlap in few ways, so one
//! byte is usually enough for full attribution, and a single list needs none.

use crate::{
    compile::MAX_COMBOS,
    parse::{Rule, Scope},
};
use memmap2::Mmap;
use std::{fmt, fs::File, io, path::Path};
use xxhash_rust::xxh3::xxh3_64_with_seed;

pub(crate) const MAGIC: [u8; 8] = *b"TIPITISD";
pub(crate) const VERSION: u32 = 3;
pub(crate) const SECTIONS: usize = 4;
pub(crate) const HEADER_LEN: usize = 32 + SECTIONS * 24 + 32;
/// The checksum covers everything after itself.
pub(crate) const CHECKSUM_AT: usize = 24;

/// Sections in order of precedence: `(allow, important)`.
pub(crate) const PRECEDENCE: [(bool, bool); SECTIONS] =
    [(true, true), (false, true), (true, false), (false, false)];

/// Bits of a hash that a set keeps. A name matches a set of a million rules by
/// mistake once in about 2 billion names. The usual sets of 200,000 to 500,000
/// rules need 5 bytes for a hash; more bits would make that 6.
pub(crate) const KEY_BITS: u32 = 54;
pub(crate) const LAST_KEY: u64 = u64::MAX >> (64 - KEY_BITS);

/// Buckets are numbered with at most this many bits.
const MAX_BITS: u32 = 32;

/// DNS names have at most 127 labels.
const MAX_LABELS: usize = 128;
/// Nearly all names have fewer labels than this.
const USUAL_LABELS: usize = 16;

/// The bucket of a key when there are `1 << bits` of them.
pub(crate) fn bucket(key: u64, bits: u32) -> usize {
    (key >> (KEY_BITS - bits)) as usize
}

/// Bytes that hold the bits of a key that its bucket does not give.
pub(crate) fn rest_size(bits: u32) -> usize {
    (KEY_BITS - bits).div_ceil(8) as usize
}

/// Bytes of the directory: one offset for each bucket, and the end.
pub(crate) fn directory_size(bits: u32) -> u64 {
    ((1 << bits) + 1) * 4
}

/// Bytes of a combo index.
pub(crate) fn combo_size(combos: usize) -> usize {
    match combos {
        0 | 1 => 0,
        2..=256 => 1,
        _ => 2,
    }
}

// Rules with different scopes share the hash of their domain; these constants
// keep their keys apart.
const EXACT: u64 = 0x9e37_79b9_7f4a_7c15;
const SUBDOMAINS: u64 = 0xc2b2_ae3d_27d4_eb4f;

pub(crate) fn scope_key(hash: u64, scope: Scope) -> u64 {
    let own = match scope {
        Scope::Suffix => hash,
        Scope::Exact => hash ^ EXACT,
        Scope::Subdomains => hash ^ SUBDOMAINS,
    };
    own >> (64 - KEY_BITS)
}

/// `(hash, offset)` of a name and all its parents, top-level domain first, in
/// one pass from the right. The seed makes collisions impossible to prepare in
/// advance. `name` must be lowercase, without a trailing dot.
fn suffix_hashes(name: &[u8], seed: u64) -> impl Iterator<Item = (u64, u8)> {
    let (mut hash, mut end) = (seed, name.len().min(255));
    let next = move || {
        if end == 0 {
            return None;
        }
        let start = name[..end].iter().rposition(|&b| b == b'.').map_or(0, |dot| dot + 1);
        hash = xxh3_64_with_seed(&name[start..end], hash);
        end = start.saturating_sub(1);
        Some((hash, start as u8))
    };
    std::iter::from_fn(next).take(MAX_LABELS)
}

pub(crate) fn name_hash(name: &[u8], seed: u64) -> Option<u64> {
    suffix_hashes(name, seed).last().map(|(hash, _)| hash)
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
    bits: u32,
    entries_at: usize,
    directory_at: usize,
}

pub struct DomainSet {
    bytes: Bytes,
    seed: u64,
    sections: [Section; SECTIONS],
    combo_size: usize,
    combo_count: usize,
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

/// A combo index of 0 to 2 bytes.
fn read_combo(bytes: &[u8]) -> usize {
    bytes.iter().rev().fold(0, |index, byte| index << 8 | usize::from(*byte))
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
        let part = |at: usize, count: usize, size: usize| {
            count.checked_mul(size).and_then(|len| bytes.get(at..at.checked_add(len)?))
        };
        let tail = 32 + SECTIONS * 24;
        let (combo_count, combo_masks_at) = (word(tail)?, word(tail + 8)?);
        let (names_at, names_len) = (word(tail + 16)?, word(tail + 24)?);
        let (Some(_), Some(names)) = (part(combo_masks_at, combo_count, 8), part(names_at, names_len, 1))
        else {
            return Err(invalid("tables out of range"));
        };
        let combo_size = combo_size(combo_count);
        let mut sections = [Section::default(); SECTIONS];
        for (n, section) in sections.iter_mut().enumerate() {
            let at = 32 + n * 24;
            let (count, bits, entries_at) = (word(at)?, word(at + 8)?, word(at + 16)?);
            if count == 0 {
                continue;
            }
            let bits = u32::try_from(bits).ok().filter(|bits| *bits <= MAX_BITS);
            let bits = bits.ok_or(invalid("too many buckets"))?;
            let (rest, directory_size) = (rest_size(bits), usize::try_from(directory_size(bits)));
            let stride = rest + combo_size;
            let entries = part(entries_at, count, stride).ok_or(invalid("section out of range"))?;
            let directory_at = entries_at + entries.len();
            let directory = directory_size.ok().and_then(|size| part(directory_at, size, 1));
            let directory = directory.ok_or(invalid("directory out of range"))?.as_chunks().0;
            let offsets = || directory.iter().map(|offset| u32::from_le_bytes(*offset) as usize);
            // From 0 to `count` without a step back: no bucket leaves the entries.
            let ends = (offsets().next(), offsets().next_back());
            if ends != (Some(0), Some(count)) || !offsets().is_sorted() {
                return Err(invalid("directory out of order"));
            }
            if entries.chunks_exact(stride).any(|entry| read_combo(&entry[rest..]) >= combo_count) {
                return Err(invalid("combo out of range"));
            }
            *section = Section { count, bits, entries_at, directory_at };
        }
        let names = std::str::from_utf8(names).map_err(|_| invalid("list names"))?;
        let lists = names.lines().map(str::to_owned).collect();
        Ok(Self {
            seed: read_u64(&bytes, 16),
            sections,
            combo_size,
            combo_count,
            combo_masks_at,
            lists,
            bytes,
        })
    }

    /// What the hashes depend on.
    pub(crate) fn seed(&self) -> u64 {
        self.seed
    }

    /// The lists of each combo.
    pub(crate) fn combos(&self) -> impl ExactSizeIterator<Item = u64> {
        let masks = &self.bytes[self.combo_masks_at..][..self.combo_count * 8];
        masks.as_chunks().0.iter().map(|mask| u64::from_le_bytes(*mask))
    }

    /// Whether the set knows every list of each rule, so that a later one can
    /// take rules from it. Out of combos, `Combos::index` dropped lists.
    pub fn can_be_kept(&self) -> bool {
        self.combo_count < MAX_COMBOS
    }

    /// Every key of a section in order. `masks` has the wanted lists for each
    /// combo; keys without any are left out.
    pub(crate) fn keys<'a>(&'a self, section: usize, masks: &'a [u64]) -> Keys<'a> {
        Keys { set: self, section: self.sections[section], masks, next: 0, bucket: 0 }
    }

    /// Entries before a bucket.
    fn bucket_start(&self, section: &Section, bucket: usize) -> usize {
        let at = section.directory_at + bucket * 4;
        self.bytes[at..at + 4].iter().rev().fold(0, |offset, byte| offset << 8 | usize::from(*byte))
    }

    /// Ids of the lists, in bit order.
    pub fn lists(&self) -> &[String] {
        &self.lists
    }

    pub(crate) fn section_len(&self, section: usize) -> usize {
        self.sections[section].count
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
        // Room for the longest names is 2 KB, too much to clear for each lookup.
        let (mut usual, mut long);
        let hashes: &mut [(u64, u8)] = if name.iter().filter(|b| **b == b'.').count() < USUAL_LABELS {
            usual = [(0, 0); USUAL_LABELS];
            &mut usual
        } else {
            long = [(0, 0); MAX_LABELS];
            &mut long
        };
        let mut labels = 0;
        for (slot, suffix) in hashes.iter_mut().zip(suffix_hashes(name, self.seed)) {
            *slot = suffix;
            labels += 1;
        }
        for (section, (allow, important)) in self.sections.iter().zip(PRECEDENCE) {
            if section.count == 0 {
                continue;
            }
            for (depth, &(hash, offset)) in hashes[..labels].iter().enumerate().rev() {
                let own = if depth + 1 == labels { Scope::Exact } else { Scope::Subdomains };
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

    /// Lists containing the key; 0 when absent. Hashes are uniform, so a bucket
    /// has few entries and they are next to each other.
    fn find(&self, section: &Section, key: u64) -> u64 {
        let rest = rest_size(section.bits);
        let kept = u64::MAX >> (64 - rest * 8);
        // The start of the bucket and, right after it, the start of the next one.
        let range = read_u64(&self.bytes, section.directory_at + bucket(key, section.bits) * 4);
        let (mut low, mut high) = (range as u32 as usize, (range >> 32) as usize);
        while low < high {
            let middle = low + (high - low) / 2;
            let at = section.entries_at + middle * (rest + self.combo_size);
            // Reads more than the rest, but never past the file: the directory
            // comes after the last entry and has at least 8 bytes.
            match (read_u64(&self.bytes, at) & kept).cmp(&(key & kept)) {
                std::cmp::Ordering::Equal => {
                    let combo = read_combo(&self.bytes[at + rest..][..self.combo_size]);
                    return read_u64(&self.bytes, self.combo_masks_at + combo * 8);
                }
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
            }
        }
        0
    }
}

/// Keys of one section of a set, with their lists. See [`DomainSet::keys`].
pub(crate) struct Keys<'a> {
    set: &'a DomainSet,
    section: Section,
    masks: &'a [u64],
    /// The next entry, and a bucket that is not after it.
    next: usize,
    bucket: usize,
}

impl Iterator for Keys<'_> {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<(u64, u64)> {
        let (section, rest) = (&self.section, rest_size(self.section.bits));
        while self.next < section.count {
            let entry = section.entries_at + self.next * (rest + self.set.combo_size);
            while self.set.bucket_start(section, self.bucket + 1) <= self.next {
                self.bucket += 1;
            }
            self.next += 1;
            let mask = self.masks[read_combo(&self.set.bytes[entry + rest..][..self.set.combo_size])];
            if mask != 0 {
                // As in `find`, this reads no further than the directory.
                let low = read_u64(&self.set.bytes, entry) & (u64::MAX >> (64 - rest * 8));
                return Some(((self.bucket as u64) << (KEY_BITS - section.bits) | low, mask));
            }
        }
        None
    }
}

/// What tests of the compiler look at.
#[cfg(test)]
impl DomainSet {
    /// Every key of each section with its lists, in the order of the file.
    pub(crate) fn rules(&self) -> [Vec<(u64, u64)>; SECTIONS] {
        let masks: Vec<u64> = self.combos().collect();
        std::array::from_fn(|section| self.keys(section, &masks).collect())
    }

    pub(crate) fn lists_with(&self, section: usize, key: u64) -> u64 {
        self.find(&self.sections[section], key)
    }

    /// Bytes of an entry.
    pub(crate) fn stride(&self, section: usize) -> usize {
        rest_size(self.sections[section].bits) + self.combo_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_split_at_every_number_of_bits() {
        let key = 0x89ab_cdef_0123_4567 >> (64 - KEY_BITS);
        assert_eq!(scope_key(u64::MAX, Scope::Suffix), LAST_KEY);
        for (bits, expected_bucket, expected_rest) in
            [(0, 0, 7), (1, 1, 7), (6, 0x22, 6), (8, 0x89, 6), (14, 0x226a, 5), (32, 0x89ab_cdef, 3)]
        {
            assert_eq!(bucket(key, bits), expected_bucket, "bucket with {bits} bits");
            assert_eq!(rest_size(bits), expected_rest, "bytes left with {bits} bits");
        }
        assert_eq!([0, 8, 32].map(directory_size), [8, 1028, 17_179_869_188]);
    }

    #[test]
    fn combo_indexes_take_the_bytes_they_need() {
        for (combos, size) in [(0, 0), (1, 0), (2, 1), (256, 1), (257, 2), (65_536, 2)] {
            assert_eq!(combo_size(combos), size, "bytes for {combos} combos");
        }
        assert_eq!([&[][..], &[7], &[7, 1]].map(read_combo), [0, 7, 263]);
    }

    #[test]
    fn a_parent_has_the_same_hash_as_a_name_and_as_a_suffix() {
        let suffixes: Vec<_> = suffix_hashes(b"a.b.example", 5).collect();
        assert_eq!(suffixes.iter().map(|s| s.1).collect::<Vec<_>>(), [4, 2, 0]);
        assert_eq!(name_hash(b"b.example", 5), Some(suffixes[1].0));
        assert_ne!(name_hash(b"b.example", 6), Some(suffixes[1].0));
        assert_eq!(name_hash(b"", 5), None);
    }
}
