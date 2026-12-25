//! Log entries in compact form. A block needs nothing from outside, so it can
//! leave as a whole or be read while new entries go to another one.
//!
//! An entry is a few numbers and its domain. What many entries have in common,
//! such as client, type and outcome, is a [`Shape`], and entries have only its
//! number. A text that the block has already is written as its place.

use std::{io::BufRead, net::IpAddr, num::NonZeroU16};
use tipiti_api::QueryFilter;
use tipiti_dns::wire;
use tipiti_protocol::api::{Outcome, QueryEntry, Reason};

/// Usual size of a full block. The places of its texts fit into 14 bits, and it
/// is a little below 16 KiB to fit into a size class of musl's allocator.
pub(super) const MAX_BLOCK: usize = (16 << 10) - 64;
/// What an entry needs at most besides its texts, with a new shape.
const MAX_FIXED: usize = 64;
/// Longer names of devices and upstreams are cut, so that places in a [`Shape`]
/// fit into 16 bits. Only the configuration can have such names.
const MAX_NAME: usize = 1 << 10;
/// The same for all list names of an entry. Valid ones need half of it.
const MAX_LISTS: usize = 8 << 10;
/// What the allocator adds to each allocation, about.
pub(super) const ALLOCATION: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Dns(u16),
    Proxy(ProxyKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    Tls,
    Http,
}

/// An entry on its way into the log.
#[derive(Clone, Copy)]
pub(super) struct Entry<'a> {
    pub client: IpAddr,
    pub device: Option<&'a str>,
    pub domain: &'a str,
    pub kind: Kind,
    pub outcome: Outcome,
    pub code: u8,
    pub duration_us: u32,
    pub upstream: Option<&'a str>,
    pub reason: Option<&'a Reason>,
    pub url: Option<&'a str>,
}

impl Entry<'_> {
    pub fn to_api(self, id: u64) -> QueryEntry {
        QueryEntry {
            id,
            time: id / 1000,
            client: self.client.to_string(),
            device: self.device.map(str::to_owned),
            domain: self.domain.to_owned(),
            kind: self.kind.name(),
            outcome: self.outcome,
            code: self.kind.code_name(self.code),
            duration_us: self.duration_us,
            upstream: self.upstream.map(str::to_owned),
            reason: self.reason.cloned(),
            url: self.url.map(str::to_owned),
        }
    }

    /// At least the bytes that the entry adds to a block.
    pub fn max_size(&self) -> usize {
        let texts = [self.device, self.upstream, Some(self.domain), self.url];
        let reason = self.reason.map_or(0, |reason| {
            reason.rule.len() + reason.lists.iter().map(|list| list.len() + 3).sum::<usize>()
        });
        MAX_FIXED + 16 + texts.into_iter().flatten().map(str::len).sum::<usize>() + reason
    }
}

impl Kind {
    fn name(self) -> String {
        match self {
            Self::Dns(qtype) => wire::type_name(qtype),
            Self::Proxy(ProxyKind::Tls) => "TLS".into(),
            Self::Proxy(ProxyKind::Http) => "HTTP".into(),
        }
    }

    fn code_name(self, code: u8) -> String {
        match self {
            Self::Dns(_) => wire::code_name(code).into(),
            Self::Proxy(_) => String::new(),
        }
    }

    /// Files have this number, so it stays the same forever.
    fn number(self) -> u32 {
        match self {
            Self::Dns(qtype) => qtype.into(),
            Self::Proxy(ProxyKind::Tls) => 1 << 16,
            Self::Proxy(ProxyKind::Http) => (1 << 16) + 1,
        }
    }

    fn from_number(number: u64) -> Option<Self> {
        match number {
            0x1_0000 => Some(Self::Proxy(ProxyKind::Tls)),
            0x1_0001 => Some(Self::Proxy(ProxyKind::Http)),
            _ => u16::try_from(number).ok().map(Self::Dns),
        }
    }
}

/// Files have the place in this list, so new ones go to the end.
const OUTCOMES: [Outcome; 9] = [
    Outcome::Forwarded,
    Outcome::Cached,
    Outcome::Stale,
    Outcome::Local,
    Outcome::Blocked,
    Outcome::Failed,
    Outcome::Refused,
    Outcome::Passed,
    Outcome::Inspected,
];

/// The compiler asks for a number here when there is a new outcome.
fn outcome_number(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Forwarded => 0,
        Outcome::Cached => 1,
        Outcome::Stale => 2,
        Outcome::Local => 3,
        Outcome::Blocked => 4,
        Outcome::Failed => 5,
        Outcome::Refused => 6,
        Outcome::Passed => 7,
        Outcome::Inspected => 8,
    }
}

/// Stands next to the number of the outcome in a file.
const HAS_URL: u8 = 0x80;

/// Where a text begins in a block. The first byte never belongs to a text.
type Place = NonZeroU16;

/// What many entries of a block have in common.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Shape {
    /// 4 or 16 bytes.
    pub client: Option<Place>,
    pub device: Option<Place>,
    upstream: Option<Place>,
    /// See [`list_names`]. Entries with lists have a rule too.
    pub lists: Option<Place>,
    kind: Kind,
    pub outcome: Outcome,
    code: u8,
    has_url: bool,
}

impl Shape {
    fn hash(&self) -> u32 {
        let places = [self.client, self.device, self.upstream, self.lists];
        let places = places.map(|place| place.map_or(0, |place| u32::from(place.get())));
        let others = [self.kind.number(), u32::from(self.code) << 8 | self.outcome as u32];
        places.into_iter().chain(others).fold(self.has_url.into(), |hash: u32, number| {
            (hash ^ number).wrapping_mul(0x9e37_79b1).rotate_left(15)
        })
    }
}

/// Room for shapes grows by this many. Doubling could leave half of it unused.
const NEW_SHAPES: usize = 16;

/// Finds texts and shapes of a block again.
struct Finder {
    /// Places of texts.
    texts: Known,
    /// Numbers of shapes.
    shapes: Known,
}

const KNOWN_SETS: usize = 128;

/// Numbers above 0 by a hash of what they stand for. Each set has the last ones
/// used, latest first. Missing one costs some bytes and never makes an entry wrong.
struct Known([[u16; 4]; KNOWN_SETS]);

impl Known {
    fn new() -> Self {
        Self([[0; 4]; KNOWN_SETS])
    }

    fn find(&mut self, hash: u32, is_it: impl Fn(u16) -> bool) -> Option<u16> {
        let set = &mut self.0[hash as usize % KNOWN_SETS];
        let index = set.iter().take_while(|number| **number != 0).position(|number| is_it(*number))?;
        set[..=index].rotate_right(1);
        Some(set[0])
    }

    fn add(&mut self, hash: u32, number: u16) {
        let set = &mut self.0[hash as usize % KNOWN_SETS];
        set.rotate_right(1);
        set[0] = number;
    }
}

fn hash_of(text: &[u8]) -> u32 {
    // Clients choose the names. All they gain from a collision is a larger entry.
    let hash =
        text.iter().fold(0x811c_9dc5, |hash: u32, byte| (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193));
    // Without this, all addresses of a network would get into the same set.
    (hash ^ hash >> 15).wrapping_mul(0x9e37_79b1) >> 16
}

/// Entries from the oldest to the newest. In `bytes`, each one has
///
/// 1. the number of its shape, from 1 on
/// 2. how much its id is above the one before
/// 3. its duration
/// 4. its domain
/// 5. the rule, see [`short_rule`], if the shape has lists
/// 6. the URL, if the shape has one
///
/// A 0 instead of an entry stands before a text that only shapes refer to.
#[derive(Clone)]
pub(super) struct Block {
    bytes: Vec<u8>,
    shapes: Vec<Shape>,
    pub first_id: u64,
    pub last_id: u64,
}

/// A block that still takes entries.
pub(super) struct OpenBlock {
    block: Block,
    finder: Box<Finder>,
}

/// Numbers have 7 bits per byte, lowest first. The highest bit says that more follow.
fn put_number(bytes: &mut Vec<u8>, mut number: u64) {
    while number >= 0x80 {
        bytes.push(number as u8 | 0x80);
        number >>= 7;
    }
    bytes.push(number as u8);
}

/// A text begins with its length, or with this byte and its length as a number.
/// Two bytes that begin with two bits set are the place of an equal text.
const IS_LONG: u8 = 0xbf;
const IS_PLACE: u8 = 0xc0;
/// Places below this fit into the 14 bits that are left.
const REFERABLE: usize = 1 << 14;

const RULE_BEGINNINGS: [&str; 3] = ["||*.", "||", "|"];

/// Rules of domain lists consist of the end of the name they match. The number
/// says where that begins and what is before it. It is never 0, which stands for
/// a rule in full.
fn short_rule(domain: &str, rule: &str) -> Option<u64> {
    let rule = rule.strip_suffix('^')?;
    RULE_BEGINNINGS.iter().enumerate().find_map(|(index, beginning)| {
        let start = domain.strip_suffix(rule.strip_prefix(beginning)?)?.len();
        Some((start * RULE_BEGINNINGS.len() + index + 1) as u64)
    })
}

/// The lists of an entry as one text: each name with its length before it.
fn list_text(lists: &[String]) -> Vec<u8> {
    let mut text = Vec::new();
    for list in lists {
        if text.len() + list.len() + 3 > MAX_LISTS {
            break;
        }
        put_number(&mut text, list.len() as u64);
        text.extend_from_slice(list.as_bytes());
    }
    text
}

/// The names in a text of [`Shape::lists`].
pub(super) fn list_names(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut reader = Reader { bytes: text, at: 0 };
    std::iter::from_fn(move || {
        let length = reader.number()?;
        reader.take(length)
    })
}

impl OpenBlock {
    pub fn new(size: usize) -> Self {
        let mut bytes = Vec::new();
        bytes.reserve_exact(size);
        let block = Block { bytes, shapes: Vec::new(), first_id: 0, last_id: 0 };
        let finder = Finder { texts: Known::new(), shapes: Known::new() };
        Self { block, finder: Box::new(finder) }
    }

    pub fn has_room(&self, entry: &Entry<'_>) -> bool {
        let bytes = &self.block.bytes;
        bytes.len() < MAX_BLOCK && bytes.capacity() - bytes.len() >= entry.max_size()
    }

    /// Allocated bytes, without `Self`.
    pub fn size(&self) -> usize {
        self.block.size() + size_of::<Finder>() + ALLOCATION
    }

    /// [`Self::size`] of a new block with its first shape.
    pub fn size_of_new(size: usize) -> usize {
        size + NEW_SHAPES * size_of::<Shape>() + size_of::<Finder>() + 3 * ALLOCATION
    }

    pub fn block(&self) -> &Block {
        &self.block
    }

    pub fn close(self) -> Block {
        let mut block = self.block;
        block.shapes.shrink_to_fit();
        // A large entry that needed another block can leave much unused.
        if block.bytes.capacity() - block.bytes.len() > block.bytes.len() / 16 {
            block.bytes.shrink_to_fit();
        }
        block
    }

    /// Ids have to grow.
    pub fn push(&mut self, id: u64, entry: &Entry<'_>) {
        let shape = self.shape(entry);
        let block = &mut self.block;
        if block.last_id == 0 {
            (block.first_id, block.last_id) = (id, id);
        }
        put_number(&mut block.bytes, shape.into());
        put_number(&mut block.bytes, id.saturating_sub(block.last_id));
        put_number(&mut block.bytes, entry.duration_us.into());
        block.last_id = id;
        self.put_text(entry.domain.as_bytes());
        if let Some(reason) = entry.reason {
            let short = short_rule(entry.domain, &reason.rule);
            put_number(&mut self.block.bytes, short.unwrap_or(0));
            if short.is_none() {
                self.put_text(reason.rule.as_bytes());
            }
        }
        if let Some(url) = entry.url {
            self.put_text(url.as_bytes());
        }
    }

    /// The number of the shape of an entry.
    fn shape(&mut self, entry: &Entry<'_>) -> u16 {
        let cut = |name: &str| name.floor_char_boundary(MAX_NAME);
        let client = match entry.client {
            IpAddr::V4(v4) => self.share(&v4.octets()),
            IpAddr::V6(v6) => self.share(&v6.octets()),
        };
        let shape = Shape {
            client,
            device: entry.device.and_then(|name| self.share(&name.as_bytes()[..cut(name)])),
            upstream: entry.upstream.and_then(|url| self.share(&url.as_bytes()[..cut(url)])),
            lists: entry.reason.and_then(|reason| self.share(&list_text(&reason.lists))),
            kind: entry.kind,
            outcome: entry.outcome,
            code: entry.code,
            has_url: entry.url.is_some(),
        };
        let hash = shape.hash();
        let shapes = &mut self.block.shapes;
        let is_it = |number: u16| shapes[usize::from(number) - 1] == shape;
        if let Some(number) = self.finder.shapes.find(hash, is_it) {
            return number;
        }
        if shapes.len() == shapes.capacity() {
            shapes.reserve_exact(NEW_SHAPES);
        }
        shapes.push(shape);
        let number = shapes.len() as u16;
        self.finder.shapes.add(hash, number);
        number
    }

    /// The place of a text for a shape.
    fn share(&mut self, text: &[u8]) -> Option<Place> {
        let hash = hash_of(text);
        let known = self.finder.texts.find(hash, |place| self.block.text(place.into()) == Some(text));
        let place = known.map_or_else(
            || {
                self.block.bytes.push(0);
                self.put_new_text(text, hash)
            },
            usize::from,
        );
        Place::new(place as u16)
    }

    fn put_text(&mut self, text: &[u8]) {
        let hash = hash_of(text);
        let known = self.finder.texts.find(hash, |place| self.block.text(place.into()) == Some(text));
        if let Some(place) = known {
            self.block.bytes.extend_from_slice(&[(place >> 8) as u8 | IS_PLACE, place as u8]);
        } else {
            self.put_new_text(text, hash);
        }
    }

    fn put_new_text(&mut self, text: &[u8], hash: u32) -> usize {
        let bytes = &mut self.block.bytes;
        let place = bytes.len();
        if text.len() < usize::from(IS_LONG) {
            bytes.push(text.len() as u8);
        } else {
            bytes.push(IS_LONG);
            put_number(bytes, text.len() as u64);
        }
        bytes.extend_from_slice(text);
        if place < REFERABLE {
            self.finder.texts.add(hash, place as u16);
        }
        place
    }
}

/// Reads what [`OpenBlock`] wrote. Damaged bytes give `None` or a wrong text.
#[derive(Clone, Copy)]
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    #[inline]
    fn byte(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.at)?;
        self.at += 1;
        Some(byte)
    }

    #[inline]
    fn number(&mut self) -> Option<u64> {
        let first = self.byte()?;
        if first < 0x80 {
            return Some(first.into());
        }
        let mut number = u64::from(first & 0x7f);
        for shift in (7..u64::BITS).step_by(7) {
            let byte = self.byte()?;
            number |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Some(number);
            }
        }
        None
    }

    #[inline]
    fn take(&mut self, length: u64) -> Option<&'a [u8]> {
        let end = self.at.checked_add(usize::try_from(length).ok()?)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    /// Goes past a text and returns its place.
    #[inline]
    fn skip_text(&mut self) -> Option<usize> {
        let place = self.at;
        let first = self.byte()?;
        if first >= IS_PLACE {
            return Some(usize::from(first & !IS_PLACE) << 8 | usize::from(self.byte()?));
        }
        let length = if first == IS_LONG { self.number()? } else { first.into() };
        self.take(length)?;
        Some(place)
    }
}

/// An entry in a block.
#[derive(Clone, Copy)]
pub(super) struct Found<'a> {
    pub id: u64,
    /// Index of the shape.
    pub shape: usize,
    duration_us: u32,
    /// Place of the domain.
    pub domain: usize,
    /// Stands at the rule.
    rest: Reader<'a>,
}

impl Block {
    /// Allocated bytes, without `Self`.
    pub fn size(&self) -> usize {
        self.bytes.capacity() + self.shapes.capacity() * size_of::<Shape>() + 2 * ALLOCATION
    }

    /// Writes the block as files have it: how much the last id is above the
    /// first, the number of shapes, the shapes, and the entries.
    pub fn write_to(&self, file: &mut Vec<u8>) {
        put_number(file, self.last_id - self.first_id);
        put_number(file, self.shapes.len() as u64);
        for shape in &self.shapes {
            file.push(outcome_number(shape.outcome) | if shape.has_url { HAS_URL } else { 0 });
            file.push(shape.code);
            put_number(file, shape.kind.number().into());
            for place in [shape.client, shape.device, shape.upstream, shape.lists] {
                put_number(file, place.map_or(0, |place| place.get().into()));
            }
        }
        file.extend_from_slice(&self.bytes);
    }

    /// Reads what [`Self::write_to`] wrote.
    pub fn read(first_id: u64, file: &[u8]) -> Option<Self> {
        let mut reader = Reader { bytes: file, at: 0 };
        let last_id = first_id.checked_add(reader.number()?)?;
        let count = usize::try_from(reader.number()?).ok()?;
        // A shape has seven bytes or more.
        let mut shapes = Vec::with_capacity(count.min(file.len() / 7));
        for _ in 0..count {
            let first = reader.byte()?;
            let (code, kind) = (reader.byte()?, Kind::from_number(reader.number()?)?);
            let mut place = || Some(Place::new(u16::try_from(reader.number()?).ok()?));
            shapes.push(Shape {
                client: place()?,
                device: place()?,
                upstream: place()?,
                lists: place()?,
                kind,
                outcome: *OUTCOMES.get(usize::from(first & !HAS_URL))?,
                code,
                has_url: first & HAS_URL != 0,
            });
        }
        Some(Self { bytes: file.get(reader.at..)?.to_vec(), shapes, first_id, last_id })
    }

    /// Length of the entries. All places are below it.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn shapes(&self) -> &[Shape] {
        &self.shapes
    }

    /// From the oldest to the newest.
    pub fn entries(&self) -> impl Iterator<Item = Found<'_>> {
        let mut reader = Reader { bytes: &self.bytes, at: 0 };
        let mut id = self.first_id;
        std::iter::from_fn(move || {
            let shape = loop {
                match reader.number()? {
                    0 => reader.skip_text()?,
                    number => break usize::try_from(number - 1).ok()?,
                };
            };
            let Shape { lists, has_url, .. } = self.shapes.get(shape)?;
            id = id.wrapping_add(reader.number()?);
            let duration_us = reader.number()? as u32;
            let domain = reader.skip_text()?;
            let rest = reader;
            if lists.is_some() && reader.number()? == 0 {
                reader.skip_text()?;
            }
            if *has_url {
                reader.skip_text()?;
            }
            Some(Found { id, shape, duration_us, domain, rest })
        })
    }

    /// The text at a place.
    pub fn text(&self, place: usize) -> Option<&[u8]> {
        let mut reader = Reader { bytes: &self.bytes, at: place };
        let length = match reader.byte()? {
            IS_PLACE.. => return None,
            IS_LONG => reader.number()?,
            length => length.into(),
        };
        reader.take(length)
    }

    /// The text at a place in a [`Shape`].
    pub fn shared(&self, place: Option<Place>) -> Option<&[u8]> {
        self.text(place?.get().into())
    }

    fn to_api(&self, found: &Found<'_>) -> Option<QueryEntry> {
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let shape = self.shapes.get(found.shape)?;
        let domain = self.text(found.domain)?;
        let mut rest = found.rest;
        let mut reason = None;
        if let Some(lists) = self.shared(shape.lists) {
            let rule = match rest.number()? as usize {
                0 => text(self.text(rest.skip_text()?)?),
                number => {
                    let end = domain.get((number - 1) / RULE_BEGINNINGS.len()..)?;
                    format!("{}{}^", RULE_BEGINNINGS[(number - 1) % RULE_BEGINNINGS.len()], text(end))
                }
            };
            reason = Some(Reason { lists: list_names(lists).map(text).collect(), rule });
        }
        let url = if shape.has_url { Some(text(self.text(rest.skip_text()?)?)) } else { None };
        Some(QueryEntry {
            id: found.id,
            time: found.id / 1000,
            client: ip_from_octets(self.shared(shape.client)?)?.to_string(),
            device: self.shared(shape.device).map(text),
            domain: text(domain),
            kind: shape.kind.name(),
            outcome: shape.outcome,
            code: shape.kind.code_name(shape.code),
            duration_us: found.duration_us,
            upstream: self.shared(shape.upstream).map(text),
            reason,
            url,
        })
    }

    /// Adds matching entries older than `before`, newest first, until there are
    /// as many as the filter wants.
    pub fn search(&self, wanted: &Wanted<'_>, before: u64, entries: &mut Vec<QueryEntry>) {
        let is_wanted: Vec<bool> = self.shapes.iter().map(|shape| wanted.has_shape(self, shape)).collect();
        // Most blocks end here without reading a single entry.
        if !is_wanted.contains(&true) || !contains(&self.bytes, wanted.search) {
            return;
        }
        let mut found: Vec<_> = self
            .entries()
            .take_while(|entry| entry.id < before)
            .filter(|entry| is_wanted[entry.shape])
            .filter(|entry| {
                wanted.search.is_empty()
                    || self.text(entry.domain).is_some_and(|domain| contains(domain, wanted.search))
            })
            .collect();
        while entries.len() < wanted.limit
            && let Some(newest) = found.pop()
        {
            entries.extend(self.to_api(&newest));
        }
    }
}

/// A [`QueryFilter`] for many blocks.
pub(super) struct Wanted<'a> {
    pub limit: usize,
    search: &'a [u8],
    outcome: Option<Outcome>,
    /// An address as the log would show it, or the name of a device.
    client: &'a str,
    address: Option<IpAddr>,
}

impl<'a> Wanted<'a> {
    pub fn new(filter: &'a QueryFilter) -> Self {
        let address = filter.client.parse().ok();
        Self {
            limit: filter.limit,
            search: filter.search.as_bytes(),
            outcome: filter.outcome,
            client: &filter.client,
            // Only the usual form of an address matches, in memory and on disk.
            address: address.filter(|address: &IpAddr| address.to_string() == filter.client),
        }
    }

    fn has_shape(&self, block: &Block, shape: &Shape) -> bool {
        let has_client = || {
            block.shared(shape.device) == Some(self.client.as_bytes())
                || self.address.is_some()
                    && block.shared(shape.client).and_then(ip_from_octets) == self.address
        };
        self.outcome.is_none_or(|outcome| outcome == shape.outcome)
            && (self.client.is_empty() || has_client())
    }
}

/// The address in a text of [`Shape::client`].
pub(super) fn ip_from_octets(octets: &[u8]) -> Option<IpAddr> {
    let v4 = <[u8; 4]>::try_from(octets).map(IpAddr::from);
    v4.or_else(|_| <[u8; 16]>::try_from(octets).map(IpAddr::from)).ok()
}

/// Whether the text is anywhere in the bytes.
fn contains(mut bytes: &[u8], text: &[u8]) -> bool {
    let Some((first, rest)) = text.split_first() else { return true };
    loop {
        // The standard library has `memchr` only behind this. Slices give no errors.
        let before = bytes;
        let skipped = bytes.skip_until(*first).unwrap_or(0);
        if before[..skipped].last() != Some(first) {
            return false;
        }
        if bytes.starts_with(rest) {
            return true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::tests::{Dice, Sample},
        *,
    };

    fn filled(samples: &[Sample]) -> OpenBlock {
        let mut open = OpenBlock::new(MAX_BLOCK);
        for (n, sample) in samples.iter().enumerate() {
            open.push(n as u64 + 1, &sample.entry());
        }
        open
    }

    fn all(block: &Block) -> Vec<QueryEntry> {
        block.entries().map(|found| block.to_api(&found).expect("a whole entry")).collect()
    }

    #[test]
    fn blocks_return_any_entry_as_it_came() {
        let mut dice = Dice(0xb10c);
        for round in 0..200 {
            let distinct = dice.pick(&[2, 40, 100_000]);
            let mut open = OpenBlock::new(dice.pick(&[1_000, MAX_BLOCK]));
            let mut expected = Vec::new();
            let mut id = 1 + dice.below(1 << 50);
            loop {
                let sample = Sample::random(&mut dice, distinct);
                let entry = sample.entry();
                if !open.has_room(&entry) {
                    break;
                }
                let (before, capacity) = (open.block.len(), open.block.bytes.capacity());
                open.push(id, &entry);
                let added = open.block.len() - before;
                assert!(
                    added <= entry.max_size(),
                    "{added} bytes for {sample:?} | expected: {}",
                    entry.max_size()
                );
                assert_eq!(open.block.bytes.capacity(), capacity, "a block must not grow");
                expected.push(entry.to_api(id));
                id += dice.pick(&[1, 127, 128, 1_000_000, 1 << 40]);
            }
            let copy = all(open.block());
            let block = open.close();
            for received in [copy, all(&block)] {
                assert_eq!(received.len(), expected.len(), "entries in round {round}");
                for (received, expected) in received.iter().zip(&expected) {
                    assert_eq!(received, expected, "round {round}");
                }
            }
            let ends = (expected.first().map_or(0, |e| e.id), expected.last().map_or(0, |e| e.id));
            assert_eq!((block.first_id, block.last_id), ends, "ids at the ends of round {round}");
            assert!(
                block.bytes.capacity() <= block.len() + block.len() / 16,
                "unused bytes in a closed block"
            );
        }
    }

    /// Damage cannot happen, because blocks never leave the process. If it does,
    /// the log may be wrong, but nothing may panic or run forever.
    #[test]
    fn damaged_blocks_do_no_harm() {
        let mut dice = Dice(0xdead);
        let samples: Vec<_> = (0..60).map(|_| Sample::random(&mut dice, 20)).collect();
        let whole = filled(&samples).close();
        for round in 0..20_000 {
            let mut block = whole.clone();
            if dice.below(3) == 0 {
                block.bytes.truncate(dice.below(block.bytes.len() as u64 + 1) as usize);
            }
            for _ in 0..dice.below(6) {
                if let Some(byte) = block.bytes.get_mut(dice.below(whole.bytes.len() as u64) as usize) {
                    *byte = dice.pick(&[0, 1, 0x7f, 0x80, IS_LONG, IS_PLACE, 0xff, round as u8]);
                }
            }
            if dice.below(4) == 0 {
                block.shapes.truncate(dice.below(block.shapes.len() as u64 + 1) as usize);
            }
            assert!(block.entries().count() <= whole.bytes.len(), "entries without end in round {round}");
            for (search, client) in [("", ""), ("host", "10.0.0.1")] {
                let filter = QueryFilter {
                    limit: 1_000,
                    search: search.into(),
                    client: client.into(),
                    ..Default::default()
                };
                block.search(&Wanted::new(&filter), u64::MAX, &mut Vec::new());
            }
            super::super::stats::tops(&[std::sync::Arc::new(block)], 0);
        }
    }

    #[test]
    fn rules_of_domain_lists_become_a_number() {
        for (domain, rule, expected) in [
            ("a.ads.example", "||*.ads.example^", Some(7)),
            ("a.ads.example", "||ads.example^", Some(8)),
            ("ads.example", "|ads.example^", Some(3)),
            ("ads.example", "||ads.example^", Some(2)),
            ("ads.example", "||other.example^", None),
            ("ads.example", "||ads.example^$script", None),
            ("ads.example", "ads.example^", None),
            ("ads.example", "", None),
        ] {
            assert_eq!(short_rule(domain, rule), expected, "{rule:?} for {domain:?}");
        }
    }

    #[test]
    fn a_repeated_text_takes_two_bytes() {
        let sample = Sample { domain: "a.long.name.example".into(), ..Default::default() };
        let sizes = [1, 2, 3].map(|count| filled(&vec![sample.clone(); count]).block.len());
        // Shape, id, duration and the place of the name.
        assert_eq!((sizes[1] - sizes[0], sizes[2] - sizes[1]), (5, 5), "bytes of the second and third entry");
        let block = filled(&vec![sample; 3]).close();
        assert_eq!(block.shapes().len(), 1, "shapes of equal entries");
        let places: Vec<_> = block.entries().map(|entry| entry.domain).collect();
        assert!(places[0] == places[1] && places[1] == places[2], "places of the same name: {places:?}");
    }

    #[test]
    fn texts_beyond_fourteen_bits_are_written_again() {
        let long = Sample { url: Some("u".repeat(20_000)), ..Default::default() };
        let mut open = OpenBlock::new(60_000);
        for (id, domain) in [(1, "a.example"), (2, "b.example"), (3, "b.example")] {
            open.push(id, &Sample { domain: domain.into(), ..long.clone() }.entry());
        }
        let received = all(&open.close());
        let domains: Vec<_> = received.iter().map(|entry| &*entry.domain).collect();
        assert_eq!(domains, ["a.example", "b.example", "b.example"]);
        assert!(received.iter().all(|entry| entry.url == long.url), "URLs after one that is too far away");
    }

    #[test]
    fn long_names_from_the_configuration_are_cut() {
        let lists: Vec<String> = (0..64).map(|n| format!("{n:064}")).collect();
        let sample = Sample {
            device: Some("ü".repeat(40_000)),
            upstream: Some(format!("https://{}", "x".repeat(40_000))),
            reason: Some(Reason { lists: lists.clone(), rule: "||example^".into() }),
            ..Default::default()
        };
        let mut open = OpenBlock::new(sample.entry().max_size());
        open.push(1, &sample.entry());
        // There is room left, but places beyond 16 bits must not come up.
        let next = Sample { device: Some("d".repeat(MAX_NAME)), ..Default::default() };
        for id in 2.. {
            let next = Sample { client: IpAddr::from([10, 0, (id / 250) as u8, id as u8]), ..next.clone() };
            if !open.has_room(&next.entry()) {
                break;
            }
            open.push(id, &next.entry());
        }
        assert!(
            open.block.bytes.capacity() - open.block.len() > 60_000,
            "the first entry had to reserve more"
        );
        let mut received = all(&open.close());
        let clients: Vec<_> = received.iter().skip(1).map(|entry| entry.client.clone()).collect();
        assert_eq!(clients[..2], ["10.0.0.2", "10.0.0.3"]);
        assert!(
            received.iter().skip(1).all(|entry| entry.device == next.device),
            "devices of the other entries"
        );
        let received = received.remove(0);
        assert_eq!(received.device, Some("ü".repeat(MAX_NAME / 2)));
        assert_eq!(received.upstream.map(|url| url.len()), Some(MAX_NAME));
        assert_eq!(received.reason.unwrap().lists, lists, "the most lists that a configuration can have");
    }

    #[test]
    fn bytes_are_searched_like_text() {
        let texts = ["", "a", "ab", "aab", "abab", "bücher", "ü", "aaab", "b"];
        for text in texts {
            for wanted in texts {
                let received = contains(text.as_bytes(), wanted.as_bytes());
                assert_eq!(received, text.contains(wanted), "{wanted:?} in {text:?}");
            }
        }
    }
}
