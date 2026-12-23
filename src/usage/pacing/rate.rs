use super::*;
use std::time::Duration;

// One byte is eight bits. A balance is expressed in bit-nanoseconds,
// retaining sub-byte accrual without rounding a grant up.
const BYTE: u128 = 8_000_000_000;

/// A server-issued, nonzero bit rate with an explicit byte burst. A smaller
/// burst may be distributed to another node; the local ceiling is 250 ms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    bps: u64,
    burst: u64,
}
impl Rate {
    pub fn new(bps: u64, burst_bytes: u64) -> Result<Self> {
        if burst_bytes == 0 || burst_bytes > bps / 32 {
            return Err(Error::Capacity);
        }
        Ok(Self {
            bps,
            burst: burst_bytes,
        })
    }
    pub fn quarter_second(bps: u64) -> Result<Self> {
        Self::new(bps, bps / 32)
    }
    pub fn bps(self) -> u64 {
        self.bps
    }
    pub fn burst_bytes(self) -> u64 {
        self.burst
    }
}

pub(super) struct Bucket {
    rate: Rate,
    last: Instant,
    credit: u128,
}
impl Bucket {
    pub(super) fn full(rate: Rate, now: Instant) -> Self {
        Self {
            rate,
            last: now,
            credit: u128::from(rate.burst) * BYTE,
        }
    }
    pub(super) fn available(&mut self, now: Instant) -> Result<u64> {
        let dt = now
            .checked_duration_since(self.last)
            .ok_or(Error::Unavailable)?;
        self.credit = self
            .credit
            .saturating_add(dt.as_nanos().saturating_mul(u128::from(self.rate.bps)))
            .min(BYTE * u128::from(self.rate.burst));
        self.last = now;
        Ok((self.credit / BYTE) as u64)
    }
    // Coalesce empty-bucket wakeups up to about 10 ms of traffic. Small
    // interactive messages never wait to fill a larger application block.
    pub(super) fn wake(&self, max: u64) -> Instant {
        let bytes = max.min(self.rate.burst).min((self.rate.bps / 800).max(1));
        let needed = (u128::from(bytes) * BYTE).saturating_sub(self.credit);
        let ns = needed.div_ceil(u128::from(self.rate.bps)) as u64;
        self.last + Duration::from_nanos(ns)
    }
    pub(super) fn consume(&mut self, n: u64) -> Result<()> {
        self.credit = self
            .credit
            .checked_sub(BYTE * u128::from(n))
            .ok_or(Error::Capacity)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn fractional_credit_is_conserved_and_a_backwards_clock_cannot_mint_bytes() {
        let start = Instant::now();
        let mut bucket = Bucket::full(Rate::new(40, 1).unwrap(), start);
        bucket.consume(1).unwrap();
        let at = |ms| start + Duration::from_millis(ms);
        for i in 0..200 {
            assert_eq!(bucket.available(at(i)), Ok(0));
            assert_eq!(bucket.wake(1), at(200));
        }
        assert_eq!(bucket.available(start), Err(Error::Unavailable));
        assert_eq!(bucket.available(at(200)), Ok(1));
        bucket.consume(1).unwrap();
        assert_eq!(bucket.available(at(100000)), Ok(1));
        assert_eq!(bucket.consume(2), Err(Error::Capacity));
    }
    #[tokio::test(start_paused = true)]
    async fn the_largest_possible_rate_and_elapsed_time_cannot_overflow() {
        let start = Instant::now();
        let mut bucket = Bucket::full(Rate::quarter_second(u64::MAX).unwrap(), start);
        bucket.consume(u64::MAX / 32).unwrap();
        let far = start + Duration::from_secs(50_000_000_000);
        assert_eq!(bucket.available(far).unwrap(), u64::MAX / 32);
    }
}
