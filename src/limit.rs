//! Per-client token bucket. IPv6 clients are grouped by /64 so that a
//! single subscriber cannot sidestep the limit by rotating addresses.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct RateLimiter {
    burst: f64,
    refill_every: Duration,
    max_clients: usize,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

struct Bucket {
    tokens: f64,
    updated: Instant,
}

impl RateLimiter {
    pub fn new(burst: u32, refill_every: Duration, max_clients: usize) -> Self {
        Self {
            burst: f64::from(burst),
            refill_every,
            max_clients,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token for `client`; false means the request must be refused.
    pub fn allow(&self, client: IpAddr, now: Instant) -> bool {
        let key = group(client);
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if !buckets.contains_key(&key) && buckets.len() >= self.max_clients {
            // Forget clients whose bucket has refilled completely.
            let full_after = self.refill_every.mul_f64(self.burst);
            buckets.retain(|_, b| now.duration_since(b.updated) < full_after);
            if buckets.len() >= self.max_clients {
                // Table still full: fail closed rather than grow without bound.
                return false;
            }
        }

        let bucket = buckets.entry(key).or_insert(Bucket {
            tokens: self.burst,
            updated: now,
        });
        let elapsed = now.duration_since(bucket.updated).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed / self.refill_every.as_secs_f64()).min(self.burst);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn group(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V4(_) => client,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn burst_then_refuse_then_refill() {
        let limiter = RateLimiter::new(3, Duration::from_secs(10), 100);
        let t0 = Instant::now();
        let client = ip("192.0.2.1");
        assert!((0..3).all(|_| limiter.allow(client, t0)));
        assert!(!limiter.allow(client, t0));
        assert!(!limiter.allow(client, t0 + Duration::from_secs(9)));
        assert!(limiter.allow(client, t0 + Duration::from_secs(20)));
        assert!(
            limiter.allow(ip("192.0.2.2"), t0),
            "other clients are unaffected"
        );
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_64() {
        let limiter = RateLimiter::new(1, Duration::from_secs(10), 100);
        let t0 = Instant::now();
        assert!(limiter.allow(ip("2001:db8:1:2::1"), t0));
        assert!(!limiter.allow(ip("2001:db8:1:2:ffff::9"), t0));
        assert!(limiter.allow(ip("2001:db8:1:3::1"), t0));
    }

    #[test]
    fn full_table_fails_closed_and_recovers() {
        let limiter = RateLimiter::new(1, Duration::from_secs(10), 2);
        let t0 = Instant::now();
        assert!(limiter.allow(ip("192.0.2.1"), t0));
        assert!(limiter.allow(ip("192.0.2.2"), t0));
        assert!(!limiter.allow(ip("192.0.2.3"), t0));
        assert!(limiter.allow(ip("192.0.2.3"), t0 + Duration::from_secs(11)));
    }
}
