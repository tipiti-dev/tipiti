//! Health of one upstream and the order in which a pool tries its upstreams.
//! Pure state: the caller supplies time and randomness.

use std::time::Duration;
use tipiti_protocol::{api::HealthState, config::Strategy};

/// Milliseconds on the caller's clock.
pub type Millis = u64;

const SAMPLES: usize = 32;
const DEGRADED_AFTER: u8 = 2;
const OPEN_AFTER: u8 = 5;
const SLOW_AFTER: u8 = 3;
const FIRST_BACKOFF: Millis = 1_000;
const MAX_BACKOFF: Millis = 60_000;
const TRIAL_GUARD: Millis = 15_000;
/// SERVFAIL often concerns one domain, so it counts only when it repeats.
const SERVFAIL_PER_FAILURE: u8 = 4;

const DEFAULT_HEDGE: Duration = Duration::from_millis(150);
const MIN_HEDGE: Duration = Duration::from_millis(15);
const MAX_HEDGE: Duration = Duration::from_millis(800);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success {
        latency_us: u32,
    },
    /// Timeout, connection or TLS error, REFUSED.
    Failure,
    Servfail,
    /// Another upstream, asked later, answered first.
    Overtaken,
}

#[derive(Clone, Debug, Default)]
pub struct Health {
    state: HealthState,
    failures: u8,
    servfails: u8,
    overtaken: u8,
    backoff: Millis,
    retry_at: Millis,
    /// Smoothed latency in microseconds; 0 means unknown.
    latency_us: u32,
    samples: [u32; SAMPLES],
    sample_count: usize,
    last_used: Millis,
}

impl Health {
    pub fn state(&self) -> HealthState {
        self.state
    }

    pub fn latency_us(&self) -> u32 {
        self.latency_us
    }

    pub fn last_used(&self) -> Millis {
        self.last_used
    }

    /// 95th percentile of recent answers; 0 before there are enough to judge.
    pub fn p95_us(&self) -> u32 {
        let count = self.sample_count.min(SAMPLES);
        if count < 4 {
            return 0;
        }
        let mut sorted = self.samples;
        let sorted = &mut sorted[..count];
        sorted.sort_unstable();
        sorted[(count * 95).div_ceil(100) - 1]
    }

    /// How long to wait for this upstream before asking a second one.
    pub fn hedge_delay(&self) -> Duration {
        match self.p95_us() {
            0 => DEFAULT_HEDGE,
            p95 => Duration::from_micros(p95.into()).clamp(MIN_HEDGE, MAX_HEDGE),
        }
    }

    /// The same when this upstream has no open connection, so that its answer
    /// has to wait for a handshake, which took `handshake` the last time.
    /// Otherwise every pause would end with connections to two upstreams.
    pub fn cold_hedge_delay(&self, handshake: Duration) -> Duration {
        let answer = self.hedge_delay();
        // One that just failed or stayed silent gets no extra time.
        if self.failures > 0 || self.overtaken > 0 {
            return answer;
        }
        // Half as long again, because no two handshakes take the same time.
        (answer + handshake + handshake / 2).clamp(DEFAULT_HEDGE, MAX_HEDGE)
    }

    /// `jitter` is random; it spreads retries of upstreams that failed together.
    pub fn record(&mut self, outcome: Outcome, now: Millis, jitter: u32) {
        self.last_used = now;
        match outcome {
            Outcome::Success { latency_us } => {
                self.add_sample(latency_us);
                (self.failures, self.servfails, self.overtaken, self.backoff) = (0, 0, 0, 0);
                self.state = HealthState::Healthy;
            }
            Outcome::Servfail => {
                self.servfails += 1;
                if self.servfails >= SERVFAIL_PER_FAILURE {
                    self.servfails = 0;
                    self.fail(now, jitter);
                }
            }
            Outcome::Failure => self.fail(now, jitter),
            Outcome::Overtaken => {
                self.overtaken = self.overtaken.saturating_add(1);
                if self.overtaken >= SLOW_AFTER && self.state == HealthState::Healthy {
                    self.degrade(now);
                }
            }
        }
    }

    fn add_sample(&mut self, latency_us: u32) {
        self.samples[self.sample_count % SAMPLES] = latency_us;
        // Wraps into [SAMPLES, 2 * SAMPLES), which still means "full".
        self.sample_count =
            if self.sample_count + 1 == 2 * SAMPLES { SAMPLES } else { self.sample_count + 1 };
        self.latency_us = match self.latency_us {
            0 => latency_us.max(1),
            old => ((u64::from(old) * 7 + u64::from(latency_us)) / 8).max(1) as u32,
        };
    }

    fn fail(&mut self, now: Millis, jitter: u32) {
        self.failures = self.failures.saturating_add(1);
        if self.state == HealthState::HalfOpen || self.failures >= OPEN_AFTER {
            self.backoff = (self.backoff * 2).clamp(FIRST_BACKOFF, MAX_BACKOFF);
            self.retry_at = now + self.backoff + Millis::from(jitter) % (self.backoff / 4);
            self.state = HealthState::Open;
        } else if self.failures >= DEGRADED_AFTER {
            self.degrade(now);
        }
    }

    fn degrade(&mut self, now: Millis) {
        self.state = HealthState::Degraded;
        self.retry_at = now + FIRST_BACKOFF;
    }

    /// Whether to test this upstream now. Healthy ones take the traffic, so
    /// the others would otherwise neither recover nor be ruled out.
    pub fn trial_due(&self, now: Millis) -> bool {
        matches!(self.state, HealthState::Degraded | HealthState::Open) && now >= self.retry_at
    }

    pub fn begin_trial(&mut self, now: Millis) {
        if self.state == HealthState::Open {
            self.state = HealthState::HalfOpen;
        }
        // One trial at a time: this outlasts the trial, which sets its own time.
        self.retry_at = now + TRIAL_GUARD;
    }

    /// Whether it failed so often that others go first until a trial succeeds.
    pub fn is_down(&self) -> bool {
        matches!(self.state, HealthState::HalfOpen | HealthState::Open)
    }

    fn rank(&self) -> u8 {
        match self.state {
            HealthState::Healthy => 0,
            HealthState::Degraded => 1,
            HealthState::HalfOpen => 2,
            HealthState::Open => 3,
        }
    }
}

/// What ordering needs to know about one upstream.
#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    pub rank: u8,
    pub latency_us: u32,
    pub weight: u16,
}

impl Candidate {
    pub fn new(health: &Health, weight: u16) -> Self {
        Self { rank: health.rank(), latency_us: health.latency_us(), weight }
    }
}

/// Upstream indexes, most preferred first. Failed ones come last but stay in
/// the list: when everything looks broken, trying is better than giving up.
pub fn order(strategy: Strategy, candidates: &[Candidate], client: u64, random: u64) -> Vec<u8> {
    let mut order: Vec<u8> = (0..candidates.len() as u8).collect();
    let at = |index: &u8| &candidates[usize::from(*index)];
    match strategy {
        // An unknown latency sorts first, so new upstreams get measured.
        Strategy::Hedged => order.sort_by_key(|i| (at(i).rank, at(i).latency_us)),
        Strategy::Strict | Strategy::Parallel => order.sort_by_key(|i| at(i).rank),
        Strategy::Weighted => {
            // Weighted sampling without replacement: the smallest -ln(u)/w wins.
            let key = |i: &u8| {
                let uniform = (mix(random ^ u64::from(*i)) >> 11) as f64 / (1u64 << 53) as f64;
                -(uniform.max(f64::MIN_POSITIVE)).ln() / f64::from(at(i).weight.max(1))
            };
            order.sort_by(|a, b| at(a).rank.cmp(&at(b).rank).then(key(a).total_cmp(&key(b))));
        }
        // Rendezvous hashing: losing one upstream moves only its own clients.
        Strategy::Sticky => order.sort_by_key(|i| (at(i).rank, mix(client ^ (u64::from(*i) << 32)))),
    }
    order
}

/// SplitMix64 finalizer.
pub fn mix(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: Outcome = Outcome::Success { latency_us: 10_000 };

    fn after(outcomes: &[Outcome]) -> Health {
        let mut health = Health::default();
        for outcome in outcomes {
            health.record(*outcome, 0, 0);
        }
        health
    }

    #[test]
    fn full_cycle_from_healthy_to_open_and_back() {
        let mut health = after(&[OK, Outcome::Failure]);
        assert_eq!(health.state(), HealthState::Healthy, "one failure is noise");
        health.record(Outcome::Failure, 0, 0);
        assert_eq!(health.state(), HealthState::Degraded);
        assert!(!health.is_down());
        for _ in 0..3 {
            health.record(Outcome::Failure, 0, 0);
        }
        assert_eq!(health.state(), HealthState::Open);
        assert!(!health.trial_due(999) && health.trial_due(1_000));
        health.begin_trial(1_000);
        assert_eq!(health.state(), HealthState::HalfOpen);
        assert!(health.is_down(), "a trial has not succeeded yet");
        health.record(Outcome::Failure, 1_000, 0);
        assert!(!health.trial_due(2_999) && health.trial_due(3_000), "backoff doubles");
        health.begin_trial(3_000);
        health.record(OK, 3_000, 0);
        assert_eq!(health.state(), HealthState::Healthy);
    }

    #[test]
    fn backoff_is_bounded_and_jittered() {
        let mut health = after(&[Outcome::Failure; 5]);
        for _ in 0..20 {
            health.begin_trial(0);
            health.record(Outcome::Failure, 0, u32::MAX);
        }
        assert!(
            health.retry_at > MAX_BACKOFF && health.retry_at < MAX_BACKOFF * 5 / 4,
            "{}",
            health.retry_at
        );
    }

    #[test]
    fn servfail_counts_only_when_recurrent() {
        assert_eq!(after(&[Outcome::Servfail; 7]).state(), HealthState::Healthy);
        assert_eq!(after(&[Outcome::Servfail; 8]).state(), HealthState::Degraded);
        assert_eq!(after(&[Outcome::Servfail, Outcome::Servfail, OK, Outcome::Servfail]).servfails, 1);
    }

    #[test]
    fn a_silent_upstream_is_demoted_without_an_explicit_failure() {
        let slow = Outcome::Overtaken;
        assert_eq!(after(&[OK, slow, slow]).state(), HealthState::Healthy);
        let mut health = after(&[OK, slow, slow, slow]);
        assert_eq!(health.state(), HealthState::Degraded);
        assert!(health.trial_due(1_000));
        health.begin_trial(1_000);
        assert!(!health.trial_due(6_000), "only one trial at a time");
    }

    #[test]
    fn hedge_delay_follows_p95() {
        assert_eq!(after(&[OK; 3]).hedge_delay(), DEFAULT_HEDGE);
        let mut health = after(&[Outcome::Success { latency_us: 20_000 }; 31]);
        assert_eq!(health.hedge_delay(), Duration::from_millis(20));
        health.record(Outcome::Success { latency_us: 500_000 }, 0, 0);
        assert_eq!(health.p95_us(), 20_000, "one outlier in 32 is above the 95th percentile");
        assert_eq!(after(&[Outcome::Success { latency_us: 100 }; 9]).hedge_delay(), MIN_HEDGE);
        assert_eq!(after(&[Outcome::Success { latency_us: 9_000_000 }; 200]).hedge_delay(), MAX_HEDGE);
    }

    #[test]
    fn a_closed_connection_gets_time_for_its_handshake() {
        let ms = Duration::from_millis;
        let answers = |ms: u32| after(&[Outcome::Success { latency_us: ms * 1_000 }; 32]);
        for (health, handshake, expected) in [
            (answers(20), ms(100), ms(170)),
            (answers(20), ms(20), DEFAULT_HEDGE),
            (answers(100), ms(3_000), MAX_HEDGE),
            (Health::default(), ms(100), ms(300)),
        ] {
            let usual = health.hedge_delay();
            assert_eq!(health.cold_hedge_delay(handshake), expected, "usual {usual:?}, {handshake:?}");
        }
        for trouble in [Outcome::Failure, Outcome::Overtaken] {
            let mut health = answers(20);
            health.record(trouble, 0, 0);
            assert_eq!(health.cold_hedge_delay(ms(500)), ms(20), "after {trouble:?}");
            health.record(Outcome::Success { latency_us: 20_000 }, 0, 0);
            assert!(health.cold_hedge_delay(ms(500)) > ms(20), "after {trouble:?} and an answer");
        }
    }

    fn candidates(list: &[(u8, u32, u16)]) -> Vec<Candidate> {
        list.iter().map(|&(rank, latency_us, weight)| Candidate { rank, latency_us, weight }).collect()
    }

    #[test]
    fn strategies_order_upstreams() {
        let pool = candidates(&[(0, 30, 1), (0, 10, 1), (3, 1, 1), (0, 0, 1)]);
        assert_eq!(order(Strategy::Hedged, &pool, 0, 0), [3, 1, 0, 2]);
        assert_eq!(order(Strategy::Strict, &pool, 0, 0), [0, 1, 3, 2]);
        assert_eq!(order(Strategy::Sticky, &pool, 7, 1), order(Strategy::Sticky, &pool, 7, 2));
    }

    #[test]
    fn weights_shape_the_distribution() {
        let pool = candidates(&[(0, 0, 3), (0, 0, 1), (3, 0, 1000)]);
        let first = (0..10_000).filter(|n| order(Strategy::Weighted, &pool, 0, mix(*n))[0] == 0).count();
        assert!((7_200..7_800).contains(&first), "{first} of 10000 | expected: about 7500");
    }

    #[test]
    fn sticky_clients_keep_their_upstream_when_another_fails() {
        let healthy = candidates(&[(0, 0, 1), (0, 0, 1), (0, 0, 1)]);
        let failed = candidates(&[(3, 0, 1), (0, 0, 1), (0, 0, 1)]);
        for client in 0..200 {
            let before = order(Strategy::Sticky, &healthy, client, 0)[0];
            if before != 0 {
                assert_eq!(order(Strategy::Sticky, &failed, client, 0)[0], before);
            }
        }
    }
}
