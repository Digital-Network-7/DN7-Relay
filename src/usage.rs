//! Accounting for logical payload writes. The session and lease stop new
//! traffic. Evidence about an already issued write lives independently.
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
};
use uuid::Uuid;

mod evidence;
pub mod pacing;
use crate::metering::{Client, Lease};
pub(crate) use evidence::Evidence;
use pacing::{Access, Traffic};
const MAX_WRITE: usize = 64 * 1024;
pub(crate) const MAX_TASKS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Direction {
    Upload,
    Download,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Scope {
    pub instance: Uuid,
    pub allocation: Uuid,
    pub period: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct WriteId {
    pub scope: Scope,
    pub task: Uuid,
    pub direction: Direction,
    pub sequence: u64,
}

/// All values are raw application bytes. Only confirmed bytes are usage.
/// Unknown bytes still consume their reservation until evidence narrows it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub confirmed: u64,
    pub pending: u64,
    pub unknown: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Totals {
    pub upload: Counts,
    pub download: Counts,
    pub high_speed: Counts,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("invalid or exhausted allocation")]
    Capacity,
    #[error("inactive task or direction already in flight")]
    State,
    #[error("contradictory or oversized completion")]
    Evidence,
    #[error("accounting unavailable")]
    Unavailable,
}
pub(crate) type Result<T> = std::result::Result<T, Error>;

impl Counts {
    fn max_possible(&self) -> u64 {
        // All increments are checked against this upper bound on admission.
        self.confirmed + self.pending + self.unknown
    }

    fn apply(&mut self, len: u64, old: Option<Proof>, next: Proof) {
        if let Some(old) = old {
            self.unknown -= old.unknown;
            self.confirmed -= old.confirmed;
        } else {
            self.pending -= len;
        }
        self.confirmed += next.confirmed;
        self.unknown += next.unknown;
    }
}

impl Totals {
    fn bytes(&mut self, direction: Direction) -> &mut Counts {
        match direction {
            Direction::Upload => &mut self.upload,
            Direction::Download => &mut self.download,
        }
    }
}

struct State {
    scope: Scope,
    high_allowance: u64,
    next: u64,
    totals: Totals,
    active: HashMap<Uuid, Arc<()>>,
    pending: HashSet<(Uuid, Direction)>,
}

/// A single in-memory share. Its allocation ID and period cannot be changed
/// by opening a new terminal. Different accounts use different books.
#[derive(Clone)]
pub struct Ledger(Arc<Mutex<State>>);

impl Ledger {
    pub fn new(scope: Scope, high_allowance: u64) -> Result<Self> {
        if scope.instance.is_nil() || scope.allocation.is_nil() || scope.period == 0 {
            return Err(Error::Capacity);
        }
        Ok(Self(Arc::new(Mutex::new(State {
            scope,
            high_allowance,
            next: 1,
            totals: Totals::default(),
            active: HashMap::new(),
            pending: HashSet::new(),
        }))))
    }
    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.0.lock().map_err(|_| Error::Unavailable)
    }
    pub fn totals(&self) -> Result<Totals> {
        Ok(self.lock()?.totals)
    }
    pub fn available_high_speed(&self) -> Result<u64> {
        let state = self.lock()?;
        Ok(state.high_allowance - state.totals.high_speed.max_possible())
    }
    pub fn open(&self, id: Uuid) -> Result<Task> {
        let mut state = self.lock()?;
        if id.is_nil()
            || state.active.len() >= MAX_TASKS
            || state.pending.iter().any(|(task, _)| *task == id)
            || state.active.contains_key(&id)
        {
            return Err(Error::State);
        }
        let generation = Arc::new(());
        state.active.insert(id, generation.clone());
        Ok(Task {
            writer: Writer {
                ledger: self.clone(),
                id,
                generation,
                access: None,
                evidence: None,
            },
            stopped: false,
        })
    }
}

#[derive(Clone)]
struct Writer {
    ledger: Ledger,
    id: Uuid,
    generation: Arc<()>,
    access: Option<Access>,
    evidence: Option<Evidence>,
}
impl Writer {
    fn live(&self, state: &State) -> bool {
        state
            .active
            .get(&self.id)
            .is_some_and(|active| Arc::ptr_eq(active, &self.generation))
    }
}

pub struct Task {
    writer: Writer,
    stopped: bool,
}

impl Task {
    pub(crate) fn observe(&mut self, evidence: Evidence) {
        self.writer.evidence = Some(evidence);
    }
    pub(crate) fn lease(&self) -> Option<Lease> {
        self.writer.evidence.as_ref().map(|e| e.lease.clone())
    }
    pub fn stop(&mut self) {
        if !self.stopped {
            self.stopped = true;
            if let Ok(mut state) = self.writer.ledger.lock() {
                state.active.remove(&self.writer.id);
            }
            if let Some(access) = &self.writer.access {
                access.cancel(&self.writer)
            }
            if let Some(evidence) = &self.writer.evidence {
                evidence.finish()
            }
        }
    }
    /// Fast refusal before opening a non-empty transfer. This is only a
    /// snapshot. Every actual write still needs a scheduled reservation.
    pub fn check_payload(&self) -> Result<()> {
        if self.stopped {
            return Err(Error::State);
        }
        if let Some(access) = &self.writer.access {
            access.check_payload()?;
        }
        if let Some(evidence) = &self.writer.evidence {
            evidence.lease.check()?;
        }
        Ok(())
    }
    pub fn reserve(
        &mut self,
        direction: Direction,
        bytes: usize,
        high: bool,
    ) -> Result<Reservation> {
        if self.stopped || self.writer.access.is_some() {
            return Err(Error::State);
        }
        self.writer.reserve(direction, bytes, high)
    }

    /// Request a slice of a validated payload. The caller consumes the
    /// returned length and re-enters scheduling for the remainder. Dropping
    /// a pending operation cancels it synchronously without a detached job.
    pub fn schedule(
        &self,
        direction: Direction,
        traffic: Traffic,
        bytes: usize,
    ) -> impl Future<Output = Result<Reservation>> + Send + 'static {
        let writer = self.writer.clone();
        async move {
            if !(1..=MAX_WRITE).contains(&bytes) {
                return Err(Error::Capacity);
            }
            match &writer.access {
                Some(access) => tokio::select! {
                    biased;
                    _=crate::metering::revoked(writer.evidence.as_ref().map(|e|&e.lease))=>Err(Error::Capacity),
                    grant=access.acquire(&writer,direction,traffic,bytes)=>grant,
                },
                None => writer.reserve(direction, bytes, false),
            }
        }
    }
}
impl Writer {
    fn reserve(&self, direction: Direction, bytes: usize, high: bool) -> Result<Reservation> {
        if !(1..=MAX_WRITE).contains(&bytes) {
            return Err(Error::Capacity);
        }
        let len = bytes as u64;
        let mut state = self.ledger.lock()?;
        if !self.live(&state) {
            return Err(Error::State);
        }
        let slot = (self.id, direction);
        if state.pending.len() >= 2 * MAX_TASKS || state.pending.contains(&slot) {
            return Err(Error::State);
        }
        let next = state.next.checked_add(1).ok_or(Error::Capacity)?;
        if (high && len > state.high_allowance - state.totals.high_speed.max_possible())
            || state
                .totals
                .bytes(direction)
                .max_possible()
                .checked_add(len)
                .is_none()
        {
            return Err(Error::Capacity);
        }
        let id = WriteId {
            scope: state.scope,
            task: self.id,
            direction,
            sequence: state.next,
        };
        if let Some(evidence) = &self.evidence {
            evidence.reserve(direction, len, high)?;
        }
        state.next = next;
        state.pending.insert(slot);
        state.totals.bytes(direction).pending += len;
        if high {
            state.totals.high_speed.pending += len;
        }
        Ok(Reservation {
            gate: self.access.as_ref().map(Access::gate),
            receipt: Receipt(Arc::new(Record {
                ledger: self.ledger.clone(),
                id,
                len,
                high,
                progress: Mutex::new(Progress::Reserved),
                evidence: self.evidence.clone(),
            })),
        })
    }
}
impl Drop for Task {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Proof {
    pub confirmed: u64,
    pub unknown: u64,
}

enum Progress {
    Reserved,
    Started,
    Recorded(Proof),
}
struct Record {
    ledger: Ledger,
    id: WriteId,
    len: u64,
    high: bool,
    progress: Mutex<Progress>,
    evidence: Option<Evidence>,
}

/// This capability can only reconcile its original write. It cannot reopen
/// a task, resume transport or change an account, period or completion ID.
#[derive(Clone)]
pub struct Receipt(Arc<Record>);

impl Receipt {
    pub fn id(&self) -> WriteId {
        self.0.id
    }
    pub fn reconcile(&self, proof: Proof) -> Result<bool> {
        let record = &self.0;
        let mut progress = record.progress.lock().map_err(|_| Error::Unavailable)?;
        match *progress {
            Progress::Reserved => Err(Error::State),
            Progress::Recorded(old) if old == proof => Ok(false),
            _ => self.apply(&mut progress, proof),
        }
    }

    // Always lock the receipt before the ledger. No lock spans network I/O.
    fn apply(&self, progress: &mut Progress, proof: Proof) -> Result<bool> {
        let record = &self.0;
        let upper = proof
            .confirmed
            .checked_add(proof.unknown)
            .ok_or(Error::Evidence)?;
        if upper > record.len {
            return Err(Error::Evidence);
        }
        let previous = if let Progress::Recorded(old) = *progress {
            // Evidence may narrow [confirmed, possible], but never retract
            // confirmed bytes or charge any already released bytes.
            if proof.confirmed < old.confirmed || upper > old.confirmed + old.unknown {
                return Err(Error::Evidence);
            }
            Some(old)
        } else {
            None
        };
        let mut state = record.ledger.lock()?;
        let id = record.id;
        if previous.is_none() && !state.pending.contains(&(id.task, id.direction)) {
            return Err(Error::State);
        }
        if let Some(evidence) = &record.evidence {
            evidence.apply(id.direction, record.len, record.high, previous, proof)?;
        }
        if previous.is_none() {
            state.pending.remove(&(id.task, id.direction));
        }
        state
            .totals
            .bytes(id.direction)
            .apply(record.len, previous, proof);
        if record.high {
            state.totals.high_speed.apply(record.len, previous, proof);
        }
        *progress = Progress::Recorded(proof);
        Ok(true)
    }
}

/// A queued operation holds credit. Dropping it before the first transport
/// poll releases all bytes. After start, cancellation freezes unproven bytes.
pub struct Reservation {
    gate: Option<pacing::Gate>,
    receipt: Receipt,
}
impl Reservation {
    /// Size of this non-empty write, potentially smaller than requested.
    pub fn bytes(&self) -> usize {
        self.receipt.0.len as usize
    }
    pub fn high_speed(&self) -> bool {
        self.receipt.0.high
    }
    pub fn start(&mut self) -> Result<Receipt> {
        if let Some(gate) = &self.gate {
            gate.check()?
        }
        let record = &self.receipt.0;
        let mut progress = record.progress.lock().map_err(|_| Error::Unavailable)?;
        if !matches!(*progress, Progress::Reserved)
            || !record.ledger.lock()?.active.contains_key(&record.id.task)
        {
            return Err(Error::State);
        }
        if let Some(evidence) = &record.evidence {
            evidence.lease.check()?;
        }
        *progress = Progress::Started;
        Ok(self.receipt.clone())
    }
    pub fn confirm_all(self) -> Result<()> {
        self.receipt.reconcile(Proof {
            confirmed: self.receipt.0.len,
            unknown: 0,
        })?;
        Ok(())
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        let record = &self.receipt.0;
        if let Ok(mut progress) = record.progress.lock() {
            let unknown = match *progress {
                Progress::Reserved => 0,
                Progress::Started => record.len,
                Progress::Recorded(_) => return,
            };
            let _ = self.receipt.apply(
                &mut progress,
                Proof {
                    confirmed: 0,
                    unknown,
                },
            );
        }
    }
}

/// Local observation mode. Each authorized opaque budget reference is mapped
/// to one allocation for this boot. It has no billing period rollover or
/// commercial allowance. A supervisor must provide those before paid use.
#[derive(Clone)]
pub struct LocalBooks {
    instance: Uuid,
    accounts: Arc<Mutex<Accounts>>,
    pub(crate) online: Option<Client>,
    pacer: Option<pacing::Pacer>,
}
#[derive(Default)]
struct Accounts {
    current: HashMap<String, Ledger>,
    retired: Totals,
}
impl LocalBooks {
    pub fn new(instance: Uuid) -> Result<Self> {
        if instance.is_nil() {
            return Err(Error::Capacity);
        }
        Ok(Self {
            instance,
            accounts: Arc::default(),
            pacer: None,
            online: None,
        })
    }

    pub fn begin(&self, reference: &str, task: Uuid) -> Result<Task> {
        if self.online.is_some() {
            return Err(Error::State);
        }
        let mut registry = self.accounts.lock().map_err(|_| Error::Unavailable)?;
        let accounts = &mut registry.current;
        if !accounts.contains_key(reference) {
            if self.pacer.is_some()
                || accounts.len() >= 1024
                || reference.is_empty()
                || reference.len() > 128
            {
                return Err(Error::Capacity);
            }
            // Local observations never allocate paid high-speed credit.
            let ledger = Ledger::new(
                Scope {
                    instance: self.instance,
                    allocation: Uuid::new_v4(),
                    period: 1,
                },
                0,
            )?;
            accounts.insert(reference.to_owned(), ledger);
        }
        let ledger = accounts.get(reference).ok_or(Error::Unavailable)?;
        let mut task = ledger.open(task)?;
        if let Some(pacer) = &self.pacer {
            let allocation = ledger.lock()?.scope.allocation;
            task.writer.access = Some(pacer.access(allocation)?);
        }
        Ok(task)
    }

    pub fn totals(&self) -> Result<Totals> {
        let accounts = self.accounts.lock().map_err(|_| Error::Unavailable)?;
        let mut total = accounts.retired;
        for ledger in accounts.current.values() {
            total = total.plus(ledger.totals()?)?;
        }
        Ok(total)
    }
}
