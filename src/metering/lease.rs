//! A stop and the first expiry are permanent. Every transfer owner and
//! write reservation sees the same deadline even if its worker is stalled.
use crate::usage::{Error, Result};
use dn7_protocol::{metering::v1::Allocation, types::UtcTimestamp};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};

pub(super) type Clock = fn() -> Result<UtcTimestamp>;
pub(super) fn wall() -> Result<UtcTimestamp> {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?;
    UtcTimestamp::from_unix_millis(
        since
            .as_millis()
            .try_into()
            .map_err(|_| Error::Unavailable)?,
    )
    .map_err(|_| Error::Unavailable)
}

#[derive(Clone, Copy)]
struct Deadline {
    clock: Clock,
    start: UtcTimestamp,
    end: UtcTimestamp,
    until: Instant,
}

impl Deadline {
    fn read(a: &Allocation, sent: Instant, clock: Clock) -> Result<Self> {
        let now = Instant::now();
        let elapsed = now.checked_duration_since(sent).ok_or(Error::Unavailable)?;
        let remaining = a
            .remaining(elapsed, clock()?)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            clock,
            start: a.issued_at,
            end: a.expires_at,
            until: now + remaining,
        })
    }
    fn live(self) -> bool {
        Instant::now() < self.until && (self.clock)().is_ok_and(|v| v >= self.start && v < self.end)
    }
}

#[derive(Clone)]
pub(crate) struct Lease(watch::Sender<Option<Deadline>>, Clock);

impl Lease {
    pub(super) fn new(a: &Allocation, sent: Instant, clock: Clock) -> Result<Self> {
        Ok(Self(
            watch::channel(Some(Deadline::read(a, sent, clock)?)).0,
            clock,
        ))
    }
    pub(super) fn stop(&self) {
        self.0.send_if_modified(|old| old.take().is_some());
    }
    pub(crate) fn check(&self) -> Result<()> {
        if (*self.0.borrow()).is_some_and(Deadline::live) {
            return Ok(());
        }
        self.stop();
        Err(Error::Capacity)
    }
    pub(super) fn until(&self) -> Option<Instant> {
        self.0.borrow().map(|v| v.until)
    }
    pub(super) fn update(&self, a: &Allocation, sent: Instant, renew: bool) -> Result<()> {
        let mut next = Deadline::read(a, sent, self.1)?;
        let applied = self.0.send_if_modified(|value| {
            let Some(old) = value else { return false };
            if !old.live() || !next.live() || next.start < old.start {
                return false;
            }
            if !renew {
                next.until = next.until.min(old.until);
                next.end = next.end.min(old.end);
            }
            *old = next;
            true
        });
        if !applied {
            self.stop();
            return Err(Error::Capacity);
        }
        Ok(())
    }
    pub(crate) async fn expired(&self) {
        let mut rx = self.0.subscribe();
        loop {
            let Some(value) = *rx.borrow_and_update() else {
                return;
            };
            if self.check().is_err() {
                return;
            }
            // The monotonic timer is exact. Recheck calendar jumps too.
            let at = value.until.min(Instant::now() + Duration::from_secs(1));
            tokio::select! {
                _=sleep_until(at)=>(),
                changed=rx.changed()=>if changed.is_err(){return},
            }
        }
    }
}
pub(crate) async fn revoked(lease: Option<&Lease>) {
    match lease {
        Some(l) => l.expired().await,
        None => std::future::pending().await,
    }
}
