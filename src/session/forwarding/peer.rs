//! One outstanding WebSocket challenge per ready terminal. An input message,
//! a lease renewal or an output receipt cannot establish both directions.
use super::*;

const INTERVAL: Duration = Duration::from_secs(25);
const GRACE: Duration = Duration::from_secs(30);

pub(super) struct Peer {
    send_at: Instant,
    pending: Option<Bytes>,
}

impl Peer {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            send_at: now + INTERVAL,
            pending: None,
        }
    }

    // Do not compete with a binary write for the sink. Contention is
    // included in the same finite grace period, even if input keeps arriving.
    pub(super) fn alarm(&self, writable: bool) -> Instant {
        if writable && self.pending.is_none() {
            self.send_at
        } else {
            self.send_at + GRACE
        }
    }

    pub(super) fn challenge(&mut self, now: Instant) -> Outcome<Bytes> {
        if self.pending.is_some() || now >= self.send_at + GRACE {
            return Err(RelayUnavailable);
        }
        let payload = Bytes::copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        self.pending = Some(payload.clone());
        Ok(payload)
    }

    pub(super) fn pong(&mut self, data: &Bytes, now: Instant) -> Outcome<()> {
        if now >= self.send_at + GRACE {
            return Err(RelayUnavailable);
        }
        if self.pending.as_ref() == Some(data) {
            *self = Self::new(now);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_matching_response_rearms_the_terminal_probe() {
        let start = Instant::now();
        let mut peer = Peer::new(start);
        let first = peer.alarm(true);
        assert_eq!(first, start + INTERVAL);
        assert_eq!(peer.alarm(false), first + GRACE);
        let a = peer.challenge(first).unwrap();
        assert_eq!(peer.alarm(true), first + GRACE);
        peer.pong(&Bytes::new(), first).unwrap();
        assert_eq!(peer.alarm(true), first + GRACE);
        let ok = first + GRACE - Duration::from_millis(1);
        peer.pong(&a, ok).unwrap();
        let next = peer.alarm(true);
        assert_eq!(next, ok + INTERVAL);
        peer.pong(&a, ok + Duration::from_secs(1)).unwrap();
        assert_eq!(peer.alarm(true), next);
        let b = peer.challenge(next).unwrap();
        assert_ne!(a, b);
        peer.pong(&a, next).unwrap();
        assert_eq!(peer.alarm(true), next + GRACE);
        assert!(peer.pong(&b, next + GRACE).is_err());
        assert!(peer.challenge(next + GRACE).is_err());
        assert!(Peer::new(start).challenge(first + GRACE).is_err());
    }
}
