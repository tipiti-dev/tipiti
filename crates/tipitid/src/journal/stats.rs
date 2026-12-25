//! Statistics over blocks of the log.

use super::block::{Block, ip_from_octets, list_names};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, HashMap},
    hash::{BuildHasher, BuildHasherDefault, Hasher, RandomState},
    sync::Arc,
};
use tipiti_protocol::api::{Count, Outcome};

const TOP: usize = 10;

#[derive(Debug, Default, PartialEq)]
pub(super) struct Tops {
    pub blocked: Vec<Count>,
    /// All domains that were not blocked.
    pub domains: Vec<Count>,
    pub lists: Vec<Count>,
    pub clients: Vec<Count>,
}

/// Domains by a hash of them, with a seed of this request, because clients choose
/// the names. That two of 30,000 names share one has a chance of 1 in 40 billion
/// (n² / 2⁶⁵), so names are not compared.
type NameCounts = HashMap<u64, NameCount, BuildHasherDefault<AlreadyHashed>>;

struct NameCount {
    count: u32,
    /// A place of the name as if all blocks were one, see [`Starts`].
    place: u32,
}

/// Uses keys that are hashes as they are.
#[derive(Default)]
struct AlreadyHashed(u64);

impl Hasher for AlreadyHashed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 keys are hashes already");
    }

    fn write_u64(&mut self, hash: u64) {
        self.0 = hash;
    }
}

/// Blocks one after another, so that 32 bits say where a name is.
struct Starts<'a> {
    blocks: &'a [Arc<Block>],
    starts: Vec<usize>,
}

impl<'a> Starts<'a> {
    fn new(blocks: &'a [Arc<Block>]) -> Self {
        let mut starts = Vec::with_capacity(blocks.len());
        let mut next = 0;
        for block in blocks {
            starts.push(next);
            next += block.len();
        }
        Self { blocks, starts }
    }

    fn name(&self, place: u32) -> Option<&'a [u8]> {
        let index = self.starts.partition_point(|start| *start <= place as usize).checked_sub(1)?;
        self.blocks.get(index)?.text(place as usize - self.starts[index])
    }
}

/// Counts the entries from the id `since` on.
pub(super) fn tops(blocks: &[Arc<Block>], since: u64) -> Tops {
    let starts = Starts::new(blocks);
    let seed = RandomState::new();
    let (mut blocked, mut domains) = (NameCounts::default(), NameCounts::default());
    let mut lists = HashMap::<&[u8], u32>::new();
    let mut clients = HashMap::<(&[u8], Option<&[u8]>), u32>::new();

    // Most entries only add to counters of their block. Names, clients and lists
    // are looked up once for all entries of a block that share them.
    let mut shape_uses = Vec::<u32>::new();
    // Entries that were not blocked and those that were, for every place.
    let mut name_uses = Vec::<[u32; 2]>::new();
    let mut names = Vec::<usize>::new();
    for (block, start) in blocks.iter().zip(&starts.starts) {
        let shapes = block.shapes();
        shape_uses.clear();
        shape_uses.resize(shapes.len(), 0);
        if name_uses.len() < block.len() {
            name_uses.resize(block.len(), [0; 2]);
        }
        for entry in block.entries().skip_while(|entry| entry.id < since) {
            shape_uses[entry.shape] += 1;
            let Some(uses) = name_uses.get_mut(entry.domain) else { continue };
            if *uses == [0; 2] {
                names.push(entry.domain);
            }
            uses[usize::from(shapes[entry.shape].outcome == Outcome::Blocked)] += 1;
        }

        for place in names.drain(..) {
            let [others, denied] = std::mem::take(&mut name_uses[place]);
            // Names beyond 4 GiB are not counted.
            let (Some(name), Ok(place)) = (block.text(place), u32::try_from(start + place)) else { continue };
            let hash = seed.hash_one(name);
            for (counts, uses) in [(&mut domains, others), (&mut blocked, denied)] {
                if uses > 0 {
                    counts.entry(hash).or_insert(NameCount { count: 0, place }).count += uses;
                }
            }
        }

        let used = || shapes.iter().zip(&shape_uses).filter(|(_, uses)| **uses > 0);
        let by_client = used().map(|(shape, uses)| ((shape.client, shape.device), *uses));
        for ((client, device), uses) in sums(by_client) {
            if let Some(client) = block.shared(client) {
                *clients.entry((client, block.shared(device))).or_default() += uses;
            }
        }
        let denied = used().filter(|(shape, _)| shape.outcome == Outcome::Blocked);
        for (names, uses) in sums(denied.map(|(shape, uses)| (shape.lists, *uses))) {
            if let Some(names) = block.shared(names) {
                *lists.entry(names).or_default() += uses;
            }
        }
    }

    let mut by_list = HashMap::<&[u8], u32>::new();
    for (names, count) in lists {
        for list in list_names(names) {
            *by_list.entry(list).or_default() += count;
        }
    }
    Tops {
        blocked: top_names(blocked, &starts),
        domains: top_names(domains, &starts),
        lists: top(by_list.into_iter().map(|(name, count)| (text(name), count))),
        clients: top(clients.into_iter().map(|((client, device), count)| {
            let address = || ip_from_octets(client).map_or_else(String::new, |ip| ip.to_string());
            (device.map_or_else(address, text), count)
        })),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Adds up the counts of equal keys.
fn sums<K: Copy + Ord>(counts: impl Iterator<Item = (K, u32)>) -> Vec<(K, u32)> {
    let mut sums: Vec<_> = counts.collect();
    sums.sort_unstable_by_key(|(key, _)| *key);
    sums.dedup_by(|next, sum| {
        let is_equal = next.0 == sum.0;
        sum.1 += if is_equal { next.1 } else { 0 };
        is_equal
    });
    sums
}

/// Equal counts are ordered by name. On a quiet network most names have a count
/// of one, so all of those have to be compared.
fn top_names(counts: NameCounts, starts: &Starts<'_>) -> Vec<Count> {
    let mut top = BTreeSet::new();
    for NameCount { count, place } in counts.into_values() {
        let last = if top.len() < TOP { None } else { top.last() };
        if last.is_some_and(|(Reverse(least), _)| count < *least) {
            continue;
        }
        let Some(name) = starts.name(place) else { continue };
        let candidate = (Reverse(count), name);
        if last.is_none_or(|last| candidate < *last) {
            top.insert(candidate);
            if top.len() > TOP {
                top.pop_last();
            }
        }
    }
    top.into_iter().map(|(Reverse(count), name)| Count { name: text(name), count }).collect()
}

fn top(counts: impl Iterator<Item = (String, u32)>) -> Vec<Count> {
    let mut counts: Vec<_> = counts.map(|(name, count)| Count { name, count }).collect();
    counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    counts.truncate(TOP);
    counts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_used_as_they_are() {
        for hash in [0, 1, u64::MAX] {
            assert_eq!(BuildHasherDefault::<AlreadyHashed>::default().hash_one(hash), hash);
        }
    }

    #[test]
    fn counts_of_equal_keys_are_added_up() {
        let counts = [("b", 1), ("a", 2), ("b", 3), ("c", 4), ("b", 5)];
        assert_eq!(sums(counts.into_iter()), [("a", 2), ("b", 9), ("c", 4)]);
        assert_eq!(sums::<u8>(std::iter::empty()), []);
    }

    #[test]
    fn nothing_was_counted_in_an_empty_log() {
        assert_eq!(tops(&[], 0), Tops::default());
    }
}
