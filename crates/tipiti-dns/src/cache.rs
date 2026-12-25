//! Answer cache bounded in bytes, with SIEVE eviction: a hit only sets a flag,
//! so reads stay cheap, and one-time names leave before popular ones.

use crate::wire::{Answer, Query};
use hashbrown::HashTable;
use std::{
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;
use xxhash_rust::xxh3::xxh3_64_with_seed;

/// Small enough for a router, large enough that threads rarely meet.
const SHARDS: usize = 8;
const NONE: u32 = u32::MAX;
/// Fixed cost of an entry: slot, index slot at 7/8 load, and two allocations.
const OVERHEAD: usize = size_of::<Option<Entry>>() + 8 + 48;
/// Hits after which a name is worth refreshing before it expires.
const POPULAR: u8 = 3;

/// Everything that makes two queries interchangeable.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Key(Box<[u8]>);

impl Key {
    pub fn new(query: &Query) -> Self {
        let name = query.name.as_bytes();
        let mut key = Vec::with_capacity(name.len() + 5);
        key.extend_from_slice(name);
        key.extend_from_slice(&query.qtype.to_be_bytes());
        key.extend_from_slice(&query.qclass.to_be_bytes());
        key.push(u8::from(query.dnssec_ok()) | u8::from(query.checking_disabled) << 1);
        Self(key.into())
    }
}

struct Entry {
    hash: u64,
    key: Key,
    message: Arc<[u8]>,
    stored: Instant,
    ttl: u32,
    code: u8,
    has_cname: bool,
    visited: bool,
    hits: u8,
    refreshing: bool,
    /// Neighbours in insertion order.
    newer: u32,
    older: u32,
}

impl Entry {
    fn cost(&self) -> usize {
        self.key.0.len() + self.message.len() + OVERHEAD
    }
}

/// A cached answer.
#[derive(Clone, Debug)]
pub struct Cached {
    pub message: Arc<[u8]>,
    pub code: u8,
    pub has_cname: bool,
    /// Seconds since it was stored.
    pub age: u32,
    pub expired: bool,
    /// The caller should refresh this popular entry now. Reported once.
    pub refresh: bool,
}

struct Shard {
    index: HashTable<u32>,
    slots: Vec<Option<Entry>>,
    free: Vec<u32>,
    newest: u32,
    oldest: u32,
    hand: u32,
    used: usize,
    limit: usize,
}

impl Shard {
    fn new(limit: usize) -> Self {
        Self {
            index: HashTable::new(),
            slots: Vec::new(),
            free: Vec::new(),
            newest: NONE,
            oldest: NONE,
            hand: NONE,
            used: 0,
            limit,
        }
    }

    fn entry(&self, slot: u32) -> Option<&Entry> {
        self.slots.get(slot as usize)?.as_ref()
    }

    fn entry_mut(&mut self, slot: u32) -> Option<&mut Entry> {
        self.slots.get_mut(slot as usize)?.as_mut()
    }

    fn find(&self, hash: u64, key: &Key) -> Option<u32> {
        self.index.find(hash, |&slot| self.entry(slot).is_some_and(|e| e.key == *key)).copied()
    }

    fn remove(&mut self, slot: u32) {
        let Some(entry) = self.slots.get_mut(slot as usize).and_then(Option::take) else { return };
        if let Ok(occupied) = self.index.find_entry(entry.hash, |&s| s == slot) {
            occupied.remove();
        }
        match self.entry_mut(entry.newer) {
            Some(newer) => newer.older = entry.older,
            None => self.newest = entry.older,
        }
        match self.entry_mut(entry.older) {
            Some(older) => older.newer = entry.newer,
            None => self.oldest = entry.newer,
        }
        if self.hand == slot {
            self.hand = entry.newer;
        }
        self.used -= entry.cost();
        self.free.push(slot);
    }

    /// Moves the hand from old to new, sparing entries hit since its last pass.
    fn evict_one(&mut self) {
        loop {
            let slot = if self.hand == NONE { self.oldest } else { self.hand };
            let Some(entry) = self.entry_mut(slot) else { return };
            if !entry.visited {
                return self.remove(slot);
            }
            entry.visited = false;
            self.hand = entry.newer;
        }
    }

    fn insert(&mut self, mut entry: Entry) {
        if let Some(slot) = self.find(entry.hash, &entry.key) {
            entry.hits = self.entry(slot).map_or(0, |old| old.hits / 2);
            self.remove(slot);
        }
        let cost = entry.cost();
        if cost > self.limit {
            return;
        }
        while self.used + cost > self.limit {
            self.evict_one();
        }
        (entry.newer, entry.older) = (NONE, self.newest);
        let hash = entry.hash;
        let slot = self.free.pop().unwrap_or(self.slots.len() as u32);
        if slot as usize == self.slots.len() {
            self.slots.push(Some(entry));
        } else {
            self.slots[slot as usize] = Some(entry);
        }
        let slots = &self.slots;
        self.index.insert_unique(hash, slot, |&s| slots[s as usize].as_ref().map_or(0, |e| e.hash));
        match self.entry_mut(self.newest) {
            Some(previous) => previous.newer = slot,
            None => self.oldest = slot,
        }
        self.newest = slot;
        self.used += cost;
    }
}

/// How often the cache had been cleared when a resolution began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Generation(u64);

pub struct Cache {
    shards: [Mutex<Shard>; SHARDS],
    cleared: AtomicU64,
    seed: u64,
}

impl Cache {
    pub fn new(limit: usize, seed: u64) -> Self {
        let shards = std::array::from_fn(|_| Mutex::new(Shard::new(limit / SHARDS)));
        Self { shards, cleared: AtomicU64::new(0), seed }
    }

    fn shard(&self, hash: u64) -> MutexGuard<'_, Shard> {
        self.shards[(hash >> 56) as usize % SHARDS].lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take this before a resolution and pass it to [`Self::insert`].
    pub fn generation(&self) -> Generation {
        Generation(self.cleared.load(Ordering::Acquire))
    }

    /// `stale` is how long after expiry an answer may still be returned.
    pub fn get(&self, key: &Key, stale: u32) -> Option<Cached> {
        let hash = xxh3_64_with_seed(&key.0, self.seed);
        let mut shard = self.shard(hash);
        let slot = shard.find(hash, key)?;
        let entry = shard.entry_mut(slot)?;
        let age = entry.stored.elapsed().as_secs().min(u32::MAX.into()) as u32;
        let expired = age >= entry.ttl;
        if expired && age - entry.ttl >= stale {
            shard.remove(slot);
            return None;
        }
        entry.visited = true;
        entry.hits = entry.hits.saturating_add(1);
        let nearly_expired = entry.ttl >= 10 && entry.ttl - age.min(entry.ttl) <= entry.ttl / 10;
        let refresh = !expired && nearly_expired && entry.hits >= POPULAR && !entry.refreshing;
        entry.refreshing |= refresh;
        Some(Cached {
            message: entry.message.clone(),
            code: entry.code,
            has_cname: entry.has_cname,
            age,
            expired,
            refresh,
        })
    }

    /// Stores an answer, unless the cache was cleared since `generation`.
    pub fn insert(&self, key: Key, answer: &Answer, generation: Generation) {
        if answer.ttl == 0 || answer.truncated {
            return;
        }
        let hash = xxh3_64_with_seed(&key.0, self.seed);
        let entry = Entry {
            hash,
            key,
            message: answer.message.as_ref().into(),
            stored: Instant::now(),
            ttl: answer.ttl,
            code: answer.code,
            has_cname: answer.has_cname,
            visited: false,
            hits: 0,
            refreshing: false,
            newer: NONE,
            older: NONE,
        };
        let mut shard = self.shard(hash);
        // Checked under the lock: `clear` counts first and empties each shard
        // later, so it also removes what is stored before the count is seen.
        if self.generation() == generation {
            shard.insert(entry);
        }
    }

    /// Changes the size, evicting entries when it shrinks.
    pub fn resize(&self, limit: usize) {
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            shard.limit = limit / SHARDS;
            while shard.used > shard.limit {
                shard.evict_one();
            }
        }
    }

    /// Forgets everything, including the answers of resolutions still running.
    pub fn clear(&self) {
        self.cleared.fetch_add(1, Ordering::AcqRel);
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            *shard = Shard::new(shard.limit);
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.shards.iter().map(|s| s.lock().unwrap_or_else(PoisonError::into_inner).used).sum()
    }
}

/// How long a refresh may keep a client waiting before it gets the stale answer.
pub const STALE_AFTER: Duration = Duration::from_millis(400);
/// TTL of stale answers, as RFC 8767 recommends.
pub const STALE_TTL: u32 = 30;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::qtype;

    fn key(name: &str) -> Key {
        Key::new(&Query::new(name.parse().unwrap(), qtype::A))
    }

    fn answer(ttl: u32, size: usize) -> Answer {
        Answer {
            message: vec![0; size].into(),
            code: 0,
            ttl,
            has_cname: false,
            truncated: false,
            bogus: false,
        }
    }

    fn store(cache: &Cache, key: Key, answer: &Answer) {
        cache.insert(key, answer, cache.generation());
    }

    #[test]
    fn an_answer_from_before_a_clear_is_not_stored() {
        let cache = Cache::new(1 << 20, 1);
        let before = cache.generation();
        cache.clear();
        cache.insert(key("a.com"), &answer(60, 50), before);
        assert!(cache.get(&key("a.com"), 0).is_none());
        cache.insert(key("a.com"), &answer(60, 50), cache.generation());
        assert!(cache.get(&key("a.com"), 0).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_staleness_and_age() {
        let cache = Cache::new(1 << 20, 1);
        store(&cache, key("a.com"), &answer(60, 50));
        tokio::time::advance(Duration::from_secs(30)).await;
        let hit = cache.get(&key("a.com"), 100).unwrap();
        assert_eq!((hit.age, hit.expired), (30, false));
        tokio::time::advance(Duration::from_secs(40)).await;
        assert!(cache.get(&key("a.com"), 100).unwrap().expired);
        tokio::time::advance(Duration::from_secs(90)).await;
        assert!(cache.get(&key("a.com"), 100).is_none());
        assert_eq!(cache.used_bytes(), 0);
    }

    #[test]
    fn uncacheable_answers_are_ignored() {
        let cache = Cache::new(1 << 20, 1);
        store(&cache, key("zero.com"), &answer(0, 50));
        store(&cache, key("cut.com"), &Answer { truncated: true, ..answer(60, 50) });
        assert!(cache.get(&key("zero.com"), 100).is_none() && cache.get(&key("cut.com"), 100).is_none());
    }

    #[test]
    fn size_never_exceeds_the_limit() {
        let limit = 256 << 10;
        let cache = Cache::new(limit, 1);
        for n in 0..20_000 {
            store(&cache, key(&format!("host{n}.example")), &answer(60, 100 + n % 300));
            assert!(cache.used_bytes() <= limit);
        }
        assert!(cache.used_bytes() > limit * 9 / 10, "{}", cache.used_bytes());
        cache.resize(limit / 4);
        assert!(cache.used_bytes() <= limit / 4);
        store(&cache, key("huge.example"), &answer(60, limit));
        assert!(cache.get(&key("huge.example"), 0).is_none(), "an entry above the limit is not stored");
        cache.clear();
        assert_eq!(cache.used_bytes(), 0);
    }

    #[test]
    fn popular_names_survive_a_scan() {
        let cache = Cache::new(256 << 10, 1);
        for n in 0..50 {
            store(&cache, key(&format!("popular{n}.example")), &answer(60, 100));
        }
        for n in 0..5_000 {
            store(&cache, key(&format!("scan{n}.example")), &answer(60, 100));
            cache.get(&key(&format!("popular{}.example", n % 50)), 0);
        }
        let kept = (0..50).filter(|n| cache.get(&key(&format!("popular{n}.example")), 0).is_some()).count();
        assert_eq!(kept, 50);
    }

    #[tokio::test(start_paused = true)]
    async fn popular_entries_ask_for_one_refresh() {
        let cache = Cache::new(1 << 20, 1);
        store(&cache, key("a.com"), &answer(100, 50));
        for _ in 0..3 {
            assert!(!cache.get(&key("a.com"), 0).unwrap().refresh);
        }
        tokio::time::advance(Duration::from_secs(95)).await;
        assert!(cache.get(&key("a.com"), 0).unwrap().refresh);
        assert!(!cache.get(&key("a.com"), 0).unwrap().refresh);
    }

    #[test]
    fn replacing_an_entry_does_not_leak() {
        let cache = Cache::new(1 << 20, 1);
        store(&cache, key("a.com"), &answer(60, 50));
        let used = cache.used_bytes();
        for _ in 0..1_000 {
            store(&cache, key("a.com"), &answer(60, 50));
        }
        assert_eq!(cache.used_bytes(), used);
    }
}
