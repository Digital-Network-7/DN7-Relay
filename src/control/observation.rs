//! Boot-scoped aggregates for matched, authenticated business revocations.
//! Each event increments one disjoint bucket. Copy a fixed-size snapshot
//! under a short lock so the sum, maximum and buckets cover the same events.
//! No formatting, I/O or async work takes place while holding that lock.
use std::{
    fmt::Write,
    sync::{Arc, Mutex},
};
use tokio::time::Instant;

const LIMITS_US: [u64; 16] = [
    25,
    50,
    100,
    250,
    500,
    1000,
    2000,
    5000,
    10000,
    25000,
    50000,
    100000,
    250000,
    500000,
    1000000,
    u64::MAX,
];
const NAME: &str = "dn7_revoke_stop_microseconds";

#[derive(Clone, Copy, Debug)]
pub(crate) struct Notice<T> {
    pub received: Instant,
    pub event: T,
}

#[derive(Clone, Copy, Default)]
struct Samples {
    bins: [u64; LIMITS_US.len()],
    sum: u64,
    maximum: u64,
}

#[derive(Clone, Default)]
pub(crate) struct Revocations(Arc<Mutex<Samples>>);

impl Revocations {
    /// Called by the matched task owner only once it can no longer admit
    /// another write. No timer, network call, per-user label or allocation.
    pub fn stopped(&self, received: Instant) {
        let us = received
            .elapsed()
            .as_nanos()
            .div_ceil(1000)
            .min(u128::from(u64::MAX)) as u64;
        self.observe(us);
    }

    fn observe(&self, us: u64) {
        let slot = LIMITS_US.partition_point(|&bound| bound < us);
        let mut sample = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        sample.maximum = sample.maximum.max(us);
        sample.sum = sample.sum.saturating_add(us);
        sample.bins[slot] = sample.bins[slot].saturating_add(1);
    }

    pub fn render(&self, text: &mut String) {
        let sample = *self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        let mut count = 0_u64;
        for (bound, bin) in LIMITS_US.into_iter().zip(sample.bins) {
            count = count.saturating_add(bin);
            if bound == u64::MAX {
                let _ = writeln!(text, "{NAME}_bucket{{le=\"+Inf\"}} {count}");
            } else {
                let _ = writeln!(text, "{NAME}_bucket{{le=\"{bound}\"}} {count}");
            }
        }
        let _ = writeln!(text, "{NAME}_count {count}");
        let _ = writeln!(text, "{NAME}_sum {}", sample.sum);
        let _ = writeln!(text, "{NAME}_max {}", sample.maximum);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::advance;

    #[tokio::test(start_paused = true)]
    async fn intervals_round_up_and_expose_the_exact_hundred_millisecond_boundary() {
        let samples = Revocations::default();
        let first = samples.clone();
        for ns in [1, 25_000, 100_000_000, 100_000_001, 1_200_000_000] {
            let now = Instant::now();
            advance(Duration::from_nanos(ns)).await;
            first.stopped(now);
        }
        let mut data = String::new();
        samples.render(&mut data);
        assert_eq!(data.lines().count(), LIMITS_US.len() + 3);
        for row in [
            "bucket{le=\"25\"} 2",
            "bucket{le=\"100000\"} 3",
            "bucket{le=\"+Inf\"} 5",
            "count 5",
            "sum 1400027",
            "max 1200000",
        ] {
            assert!(
                data.lines().any(|line| line == format!("{NAME}_{row}")),
                "{row}"
            );
        }
        let mut other = String::new();
        Revocations::default().render(&mut other);
        assert!(other.lines().all(|l| l.ends_with(" 0")));
    }

    #[test]
    fn concurrent_owners_do_not_lose_observations_or_wrap_counters() {
        let counters = Revocations::default();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..2000 {
                        counters.observe(5);
                    }
                });
            }
            for _ in 0..256 {
                let mut snapshot = String::new();
                counters.render(&mut snapshot);
                let fields: Vec<_> = snapshot
                    .lines()
                    .map(|line| line.split_once(' ').unwrap().1.parse::<u64>().unwrap())
                    .collect();
                let n = fields[LIMITS_US.len()];
                assert!(fields[..LIMITS_US.len()].iter().all(|v| *v == n));
                assert_eq!(fields[LIMITS_US.len() + 1], 5 * n);
                assert_eq!(fields[LIMITS_US.len() + 2], if n == 0 { 0 } else { 5 });
            }
        });
        let mut snapshot = String::new();
        counters.render(&mut snapshot);
        assert!(snapshot.contains("_count 16000\n"));
        counters.observe(u64::MAX);
        counters.observe(1);
        snapshot.clear();
        counters.render(&mut snapshot);
        assert!(snapshot.contains(&format!("_sum {}\n", u64::MAX)));
        assert!(snapshot.contains(&format!("_max {}\n", u64::MAX)));
    }
}
