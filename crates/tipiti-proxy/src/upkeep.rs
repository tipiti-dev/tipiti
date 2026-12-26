//! Gives memory back after traffic stops. Without this, the proxy would keep
//! what its busiest minute needed.

use crate::state::Shared;
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use tipiti_filter::url::{PATTERNS_KEPT, UrlEngine};
use tipiti_platform::memory;
use tokio::task::JoinHandle;

/// Closed connections that make it worth returning their memory. Each one
/// leaves 70 KiB or more, and returning it stops other threads for a moment.
const CLOSED_BEFORE_TRIM: u32 = 32;
/// Shortest time between two trims, for clients that open and close many
/// connections all the time.
const BETWEEN_TRIMS: Duration = Duration::from_secs(10);

/// What to do in one step.
#[derive(Debug, Default, PartialEq, Eq)]
struct Work {
    discard_patterns: bool,
    trim: bool,
}

#[derive(Default)]
pub struct Upkeep {
    /// Most connections at once since the last trim.
    peak: u32,
    /// Connections at the last step.
    before: u32,
    trimmed: Option<Instant>,
    /// When the URL rules were last seen in use, until their memory is free.
    rules_used: Option<Instant>,
    trimming: Option<JoinHandle<()>>,
}

impl Upkeep {
    /// Call this about once a second. It does nothing in an idle process.
    pub fn step(&mut self, shared: &Shared) {
        let engines = shared.engines.load();
        // Asks every engine, because each remembers it on its own.
        let is_used = engines.iter().filter(|engine| engine.take_used()).count() > 0;
        let work = self.plan(Instant::now(), shared.connections.load(Ordering::Relaxed), is_used);
        if work.discard_patterns {
            engines.iter().for_each(UrlEngine::discard_unused_patterns);
        }
        if work.trim && memory::KEEPS_FREED {
            // It takes milliseconds, which would delay every connection of
            // this thread.
            self.trimming = Some(tokio::task::spawn_blocking(memory::trim));
        }
    }

    fn plan(&mut self, now: Instant, connections: u32, rules_are_used: bool) -> Work {
        let mut work = Work::default();
        if rules_are_used {
            self.rules_used = Some(now);
        }
        if let Some(used) = self.rules_used {
            work.discard_patterns = true;
            if now - used > PATTERNS_KEPT {
                // Nothing is left to discard after this time.
                self.rules_used = None;
                work.trim = true;
            }
        }
        self.peak = self.peak.max(connections);
        // While they still close, a trim would delay the rest and miss their
        // memory.
        let has_settled = connections >= std::mem::replace(&mut self.before, connections);
        let has_waited = self.trimmed.is_none_or(|at| now - at >= BETWEEN_TRIMS);
        work.trim |= has_settled && has_waited && self.peak - connections >= CLOSED_BEFORE_TRIM;
        work.trim &= self.trimming.as_ref().is_none_or(JoinHandle::is_finished);
        if work.trim {
            (self.peak, self.trimmed) = (connections, Some(now));
        }
        work
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn memory_goes_back_after_many_connections_end_but_not_after_each() {
        let (mut upkeep, start) = (Upkeep::default(), Instant::now());
        let mut trims =
            |second: u32, connections| upkeep.plan(start + SECOND * second, connections, false).trim;
        assert!(!trims(0, 100), "connections were only opened");
        assert!(!trims(1, 69) && !trims(2, 69), "31 have ended | expected: a trim at {CLOSED_BEFORE_TRIM}");
        assert!(!trims(3, 50), "connections are still closing");
        assert!(trims(4, 50), "50 have ended, and no more are closing");
        assert!(!trims(5, 50), "none has ended since the last trim");
        assert!(!trims(6, 0), "connections are still closing");
        assert!(!trims(13, 0), "9 seconds after a trim | expected: a pause of {BETWEEN_TRIMS:?}");
        assert!(trims(14, 0), "the connections that ended during the pause are forgotten");
        assert!((15..100).all(|second| !trims(second, 0)), "an idle process has work");
    }

    #[test]
    fn unused_patterns_are_discarded_until_none_can_be_left() {
        let (mut upkeep, start) = (Upkeep::default(), Instant::now());
        let mut plan = |second: u32, is_used| upkeep.plan(start + SECOND * second, 1, is_used);
        assert_eq!(plan(0, false), Work::default(), "rules that nobody has used");
        let kept = PATTERNS_KEPT.as_secs() as u32;
        for second in 1..=kept + 10 {
            let work = plan(second, second <= 10);
            assert_eq!(work, Work { discard_patterns: true, trim: false }, "second {second}");
        }
        assert_eq!(plan(kept + 11, false), Work { discard_patterns: true, trim: true });
        assert_eq!(plan(kept + 12, false), Work::default(), "everything is free already");
    }

    #[tokio::test]
    async fn trims_do_not_overlap() {
        let (mut upkeep, start) = (Upkeep::default(), Instant::now());
        upkeep.trimming = Some(tokio::spawn(std::future::pending()));
        upkeep.plan(start, 100, false);
        upkeep.plan(start + SECOND, 0, false);
        assert!(!upkeep.plan(start + SECOND * 2, 0, false).trim, "a second trim began during the first");
        upkeep.trimming = None;
        assert!(upkeep.plan(start + SECOND * 3, 0, false).trim, "the closed connections are forgotten");
    }
}
