//! Token bucket for each client network.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Mutex, PoisonError},
};

/// Clients tracked at once. Idle ones are forgotten first.
const MAX_CLIENTS: usize = 2048;

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f32,
    updated_ms: u64,
}

#[derive(Default)]
pub struct Limiter {
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

/// One IPv6 device can use a whole /64, so that is the unit there.
fn key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => IpAddr::from((u128::from(v6) & !u128::from(u64::MAX)).to_be_bytes()),
        v4 => v4,
    }
}

impl Limiter {
    /// Allows `rate` queries per second with bursts of twice as many.
    pub fn allow(&self, ip: IpAddr, rate: u32, now_ms: u64) -> bool {
        if rate == 0 || ip.is_loopback() {
            return true;
        }
        let (rate, burst) = (rate as f32, rate as f32 * 2.0);
        let refill =
            |b: &Bucket| (b.tokens + now_ms.saturating_sub(b.updated_ms) as f32 * rate / 1000.0).min(burst);
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let key = key(ip);
        if buckets.len() >= MAX_CLIENTS && !buckets.contains_key(&key) {
            // A full bucket carries no information.
            buckets.retain(|_, bucket| refill(bucket) < burst);
            if buckets.len() >= MAX_CLIENTS {
                return false;
            }
        }
        let bucket = buckets.entry(key).or_insert(Bucket { tokens: burst, updated_ms: now_ms });
        *bucket = Bucket { tokens: refill(bucket), updated_ms: now_ms };
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u32) -> IpAddr {
        IpAddr::from((0x0a00_0000 + n).to_be_bytes())
    }

    #[test]
    fn burst_then_steady_rate() {
        let limiter = Limiter::default();
        let allowed = |now, tries| (0..tries).filter(|_| limiter.allow(ip(1), 10, now)).count();
        assert_eq!(allowed(0, 100), 20);
        assert_eq!(allowed(500, 100), 5);
        assert!(limiter.allow(ip(2), 10, 500), "clients are independent");
        assert!((0..100).all(|_| limiter.allow("127.0.0.1".parse().unwrap(), 10, 0)));
        assert!((0..100).all(|_| limiter.allow(ip(1), 0, 500)), "0 disables the limit");
    }

    #[test]
    fn privacy_addresses_share_a_bucket() {
        let limiter = Limiter::default();
        let allowed =
            (0..100).filter(|n| limiter.allow(format!("fd00::{n}").parse().unwrap(), 10, 0)).count();
        assert_eq!(allowed, 20);
    }

    #[test]
    fn table_stays_bounded() {
        let limiter = Limiter::default();
        for n in 0..MAX_CLIENTS as u32 * 3 {
            limiter.allow(ip(n), 10, u64::from(n) * 10);
        }
        assert!(limiter.buckets.lock().unwrap().len() <= MAX_CLIENTS);
    }
}
