//! The log in memory: blocks of entries, of which the oldest leaves when the
//! limit is reached.

use super::{
    BUCKETS,
    block::{ALLOCATION, Block, Entry, MAX_BLOCK, OpenBlock},
};
use std::{collections::VecDeque, sync::Arc};

/// Blocks that a reader gets for each lock. It takes a few microseconds.
pub(super) const STEP: u64 = 64;

#[derive(Clone, Copy, Default)]
pub(super) struct Minute {
    /// Minutes since the epoch, to recognize slots of an earlier day.
    pub minute: u64,
    pub queries: u32,
    pub blocked: u32,
    pub cached: u32,
}

pub(super) struct Recent {
    /// Full blocks, oldest first. They never change again, so readers share them
    /// and need no lock while they read.
    closed: VecDeque<Arc<Block>>,
    /// The sum of [`closed_size`].
    closed_size: usize,
    /// The newest entries.
    open: Option<OpenBlock>,
    /// How many blocks left, which is also the number of the oldest one here.
    /// Numbers are never used again.
    dropped: u64,
    limit: usize,
    /// The id of the last entry that came, even if it did not fit.
    pub last_id: u64,
    pub minutes: Box<[Minute]>,
}

/// A closed block with the two counters of its `Arc`.
fn closed_size(block: &Block) -> usize {
    size_of::<Block>() + 2 * size_of::<usize>() + ALLOCATION + block.size()
}

impl Recent {
    pub fn new(limit: usize, last_id: u64) -> Self {
        Self {
            closed: VecDeque::new(),
            closed_size: 0,
            open: None,
            dropped: 0,
            limit,
            last_id,
            minutes: vec![Minute::default(); BUCKETS].into(),
        }
    }

    /// All memory that entries take, with the unused part of the blocks.
    pub fn used(&self) -> usize {
        self.closed_size
            + self.closed.capacity() * size_of::<Arc<Block>>()
            + self.open.as_ref().map_or(0, OpenBlock::size)
    }

    /// One block leaves at a time, so a small log has small ones.
    fn block_size(&self) -> usize {
        (self.limit / 32).clamp(1 << 10, MAX_BLOCK)
    }

    pub fn push(&mut self, id: u64, entry: &Entry<'_>) {
        if !self.open.as_ref().is_some_and(|open| open.has_room(entry)) {
            self.open_block(entry.max_size());
        }
        if let Some(open) = &mut self.open {
            open.push(id, entry);
        }
        // The block can need more memory for another shape.
        self.enforce_limit(0);
    }

    /// Makes room first. An entry larger than the whole limit gets no block, but
    /// the older ones leave for it too: the log in memory has to continue the
    /// disk log without a gap.
    fn open_block(&mut self, entry_size: usize) {
        if let Some(full) = self.open.take() {
            let full = full.close();
            self.closed_size += closed_size(&full);
            if self.closed.len() == self.closed.capacity() {
                self.closed.reserve_exact(16);
            }
            self.closed.push_back(Arc::new(full));
        }
        let size = entry_size.max(self.block_size());
        let needed = OpenBlock::size_of_new(size);
        self.enforce_limit(needed);
        if self.used() + needed <= self.limit {
            self.open = Some(OpenBlock::new(size));
        }
    }

    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
        self.enforce_limit(0);
    }

    /// Drops the oldest blocks until so much more fits into the limit.
    fn enforce_limit(&mut self, more: usize) {
        while self.used() + more > self.limit && self.drop_oldest() {}
    }

    /// Returns `false` when there is none.
    pub fn drop_oldest(&mut self) -> bool {
        if let Some(oldest) = self.closed.pop_front() {
            self.closed_size -= closed_size(&oldest);
            if self.closed.is_empty() {
                self.closed = VecDeque::new();
            }
        } else if self.open.take().is_none() {
            return false;
        }
        self.dropped += 1;
        true
    }

    pub fn clear(&mut self) {
        while self.drop_oldest() {}
    }

    /// Adds the newest blocks before a number, newest first, as many as one step
    /// may read. Of the open block it is a copy. Returns the number to go on
    /// from, or `None` at the end of the log.
    pub fn read(&self, before: u64, blocks: &mut Vec<Arc<Block>>) -> Option<u64> {
        let count = self.closed.len() as u64 + u64::from(self.open.is_some());
        let end = before.min(self.dropped + count);
        let start = end.saturating_sub(STEP).max(self.dropped);
        for number in (start..end).rev() {
            let closed = self.closed.get((number - self.dropped) as usize).cloned();
            blocks.extend(closed.or_else(|| Some(Arc::new(self.open.as_ref()?.block().clone()))));
        }
        (start > self.dropped).then_some(start)
    }
}

#[cfg(test)]
mod tests {
    use super::{super::tests::Sample, *};

    impl Recent {
        /// Compares what the log counts with what its blocks really hold.
        #[track_caller]
        pub fn check(&self, when: &str) {
            let used = self.used();
            assert!(used <= self.limit, "{when}: {used} bytes used | expected: at most {}", self.limit);
            let closed: usize = self.closed.iter().map(|block| closed_size(block)).sum();
            assert_eq!(self.closed_size, closed, "{when}: bytes of {} blocks", self.closed.len());
            let mut ids = Vec::new();
            for block in
                self.closed.iter().map(|block| &**block).chain(self.open.as_ref().map(OpenBlock::block))
            {
                ids.extend([block.first_id, block.last_id]);
            }
            assert!(ids.is_sorted(), "{when}: ids at the ends of the blocks: {ids:?}");
        }
    }

    fn push(recent: &mut Recent, sample: &Sample) {
        recent.last_id += 1;
        recent.push(recent.last_id, &sample.entry());
    }

    fn ids(recent: &Recent) -> Vec<u64> {
        let (mut blocks, mut next) = (Vec::new(), Some(u64::MAX));
        while let Some(number) = next {
            next = recent.read(number, &mut blocks);
        }
        blocks
            .iter()
            .rev()
            .flat_map(|block| block.entries().map(|entry| entry.id).collect::<Vec<_>>())
            .collect()
    }

    /// The limit where a second block fits exactly, and one byte less.
    #[test]
    fn a_block_leaves_only_when_the_limit_needs_it() {
        let sample = Sample { url: Some("u".repeat(1_500)), ..Default::default() };
        let mut unlimited = Recent::new(40 << 10, 0);
        push(&mut unlimited, &sample);
        push(&mut unlimited, &sample);
        let needed = unlimited.used();
        for (limit, expected) in [(needed, vec![1, 2]), (needed - 1, vec![2])] {
            let mut recent = Recent::new(limit, 0);
            push(&mut recent, &sample);
            push(&mut recent, &sample);
            assert_eq!(ids(&recent), expected, "entries kept in {limit} bytes, {needed} needed for both");
            recent.check("at the limit");
        }
        let alone = {
            let mut recent = Recent::new(40 << 10, 0);
            push(&mut recent, &sample);
            recent.used()
        };
        for (limit, expected) in [(alone, vec![1]), (alone - 1, vec![])] {
            let mut recent = Recent::new(limit, 0);
            push(&mut recent, &sample);
            assert_eq!(ids(&recent), expected, "entries kept in {limit} bytes, {alone} needed for one");
        }
    }

    #[test]
    fn a_smaller_limit_applies_at_once() {
        let mut recent = Recent::new(1 << 20, 0);
        for n in 0..50_000 {
            push(&mut recent, &Sample { domain: format!("{n}.example"), ..Default::default() });
        }
        recent.set_limit(200 << 10);
        recent.check("after a smaller limit");
        assert!(recent.used() > 180 << 10, "{} bytes used | expected: close to 200 KiB", recent.used());
        assert_eq!(ids(&recent).last(), Some(&50_000), "the newest entry");
    }

    #[test]
    fn numbers_of_blocks_are_never_used_again() {
        let mut recent = Recent::new(2 << 20, 0);
        let name = "x".repeat(200);
        while recent.closed.len() < 80 {
            let domain = format!("{}.{name}", recent.last_id);
            push(&mut recent, &Sample { domain, ..Default::default() });
        }
        let mut blocks = Vec::new();
        let next = recent.read(u64::MAX, &mut blocks);
        assert_eq!((blocks.len() as u64, next), (STEP, Some(81 - STEP)), "blocks of the first step");
        recent.drop_oldest();
        let before = blocks.len();
        assert_eq!(recent.read(81 - STEP, &mut blocks), None, "the end, after one more left");
        assert_eq!(blocks.len() - before, 80 - STEP as usize, "blocks of the second step");
        let newest_first = blocks.windows(2).all(|pair| pair[0].first_id == pair[1].last_id + 1);
        assert!(newest_first, "blocks have to follow each other without a gap");

        recent.clear();
        push(&mut recent, &Sample::default());
        blocks.clear();
        assert_eq!(recent.read(81, &mut blocks), None);
        assert_eq!(blocks.len(), 0, "blocks for a reader from before the log was cleared");
        recent.read(u64::MAX, &mut blocks);
        assert_eq!(blocks.len(), 1, "blocks for a new reader");
    }

    #[test]
    fn readers_keep_what_they_took() {
        let mut recent = Recent::new(1 << 20, 0);
        push(&mut recent, &Sample::default());
        let mut blocks = Vec::new();
        recent.read(u64::MAX, &mut blocks);
        push(&mut recent, &Sample::default());
        recent.clear();
        assert_eq!(blocks[0].entries().count(), 1, "entries in the copy of the open block");
    }
}
