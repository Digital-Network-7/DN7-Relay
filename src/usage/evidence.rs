//! One view per business operation. The owner may stop while the last
//! receipt still exists. A final report waits for all pending writes.
use super::{Counts, Direction, Error, Proof, Result, Totals};
use crate::metering::Lease;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

#[derive(Default)]
struct Status {
    finished: bool,
    sealed: bool,
    counts: Totals,
}

#[derive(Clone)]
pub(crate) struct Evidence {
    status: Arc<Mutex<Status>>,
    signal: Arc<Notify>,
    pub(super) lease: Lease,
}
impl Evidence {
    pub(crate) fn new(lease: Lease, signal: Arc<Notify>) -> Self {
        Self {
            status: Arc::default(),
            signal,
            lease,
        }
    }
    pub(crate) fn read(&self) -> Result<(Totals, bool)> {
        let state = self.status.lock().map_err(|_| Error::Unavailable)?;
        Ok((state.counts, state.finished && state.counts.settled()))
    }
    // The single controller visits each distinct task once (at most
    // MAX_TASKS). Writers lock just their own status after the ledger.
    // Hold all statuses without touching the ledger or awaiting I/O. A
    // racing correction must leave every task open for its next report.
    pub(crate) fn seal_all<'a>(
        tasks: impl Iterator<Item = (&'a Self, Option<Totals>)>,
    ) -> Result<bool> {
        let mut states = Vec::with_capacity(tasks.size_hint().0);
        for (evidence, expected) in tasks {
            let state = evidence.status.lock().map_err(|_| Error::Unavailable)?;
            if !state.finished
                || !state.counts.settled()
                || expected.is_some_and(|n| n != state.counts)
            {
                return Ok(false);
            }
            states.push(state);
        }
        for state in &mut states {
            state.sealed = true;
        }
        Ok(true)
    }
    pub(crate) fn finish(&self) {
        if let Ok(mut state) = self.status.lock() {
            state.finished = true;
        }
        self.signal.notify_one();
    }
    pub(super) fn reserve(&self, direction: Direction, len: u64, high: bool) -> Result<()> {
        self.lease.check()?;
        let mut state = self.status.lock().map_err(|_| Error::Unavailable)?;
        if state.finished {
            return Err(Error::State);
        }
        // The enclosing ledger has already checked its aggregate upper bound.
        state.counts.bytes(direction).pending += len;
        if high {
            state.counts.high_speed.pending += len;
        }
        Ok(())
    }
    pub(super) fn apply(
        &self,
        direction: Direction,
        len: u64,
        high: bool,
        previous: Option<Proof>,
        proof: Proof,
    ) -> Result<()> {
        let mut state = self.status.lock().map_err(|_| Error::Unavailable)?;
        if state.sealed {
            return Err(Error::State);
        }
        state.counts.bytes(direction).apply(len, previous, proof);
        if high {
            state.counts.high_speed.apply(len, previous, proof);
        }
        if state.finished && state.counts.settled() {
            self.signal.notify_one();
        }
        Ok(())
    }
}

impl Totals {
    pub(crate) fn settled(&self) -> bool {
        self.upload.pending == 0 && self.download.pending == 0 && self.high_speed.pending == 0
    }
    pub(crate) fn certain(&self) -> bool {
        self.settled()
            && self.upload.unknown == 0
            && self.download.unknown == 0
            && self.high_speed.unknown == 0
    }
    pub(super) fn plus(self, other: Self) -> Result<Self> {
        fn sum(left: Counts, right: Counts) -> Result<Counts> {
            let add = |a: u64, b: u64| a.checked_add(b).ok_or(Error::Capacity);
            Ok(Counts {
                confirmed: add(left.confirmed, right.confirmed)?,
                pending: add(left.pending, right.pending)?,
                unknown: add(left.unknown, right.unknown)?,
            })
        }
        Ok(Self {
            upload: sum(self.upload, other.upload)?,
            download: sum(self.download, other.download)?,
            high_speed: sum(self.high_speed, other.high_speed)?,
        })
    }
}
