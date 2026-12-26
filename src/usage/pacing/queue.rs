//! One bounded demand per task and direction. A ticket carries no payload,
//! owns its place in the queue and releases it on cancellation. There is no
//! timer task per node and no grant can be issued on a forgotten background job.
use super::rate::Bucket;
use super::*;
use dn7_policy::bandwidth::{Class, Pools, TURNS as ORDER};
use std::collections::VecDeque;
use tokio::time::sleep_until;

const SLICE: usize = 16 * 1024;
const SHORT: usize = 1024;
// A partial refill can otherwise cause a stream of tiny writes whose cost
// consumes the next refill. Bound the wait by this bid's original arrival.
// No payload credit is reserved until the actual scheduling turn.
const BATCH: u64 = 4 * 1024;
const MAX_BATCH_WAIT: std::time::Duration = std::time::Duration::from_millis(10);
const LIMIT: usize = 1024;
// Provisional local classifier. Fragmentation into small SSH frames cannot
// multiply interactive bandwidth across directions or simultaneous sessions.
// Sustained excess joins the same bulk queue as file and private network data.
const SHORT_BPS: u64 = 64 * 1024 * 8;
const INTERACTIVE: usize = 0;
const BULK: usize = 1;

struct Account {
    ledger: Ledger,
    rate: Bucket,
    low: Option<Bucket>,
    priority: u8,
    served: [u64; 2],
    short: Bucket,
}
struct Bid {
    id: u64,
    account: Uuid,
    task: Arc<()>,
    direction: Direction,
    short: bool,
    batch_until: Instant,
    bytes: u64,
    signal: Arc<Notify>,
}

struct Plan {
    // Alternate classes when both are eligible. Each has its own weighted
    // priority and account rotation, independent of connection counts.
    order: (Instant, bool, usize, u64, u64),
    class: usize,
    n: u64,
    high: bool,
    index: usize,
}

pub(super) struct Engine {
    node: [Bucket; 2],
    pub(super) remaining: u64,
    accounts: HashMap<Uuid, Account>,
    queue: VecDeque<Bid>,
    next: u64,
    cursor: [usize; 2],
    preferred: usize,
    served: u64,
}

impl Engine {
    pub(super) fn new(node: Node, now: Instant) -> Result<Self> {
        let bps = Pools::split(node.rate.bps());
        let burst = Pools::split(node.rate.burst_bytes());
        let lane = |class| {
            Rate::new(bps.limit(class), burst.limit(class)).map(|rate| Bucket::full(rate, now))
        };
        Ok(Self {
            node: [lane(Class::Interactive)?, lane(Class::Bulk)?],
            remaining: node.forwarding_bytes,
            accounts: HashMap::new(),
            queue: VecDeque::new(),
            next: 1,
            cursor: [0, 0],
            preferred: INTERACTIVE,
            served: 0,
        })
    }
    pub(super) fn add(&mut self, share: Share, ledger: Ledger, now: Instant) -> Result<()> {
        if self.accounts.contains_key(&share.allocation) {
            return Err(Error::Capacity);
        }
        self.accounts.insert(
            share.allocation,
            Account {
                ledger,
                rate: Bucket::full(share.rate, now),
                low: share.overage.map(|rate| Bucket::full(rate, now)),
                priority: share.priority,
                served: [0, 0],
                short: Bucket::full(Rate::quarter_second(SHORT_BPS)?, now),
            },
        );
        Ok(())
    }
    // Wake a surviving owner to take over scheduling. It will either proceed
    // itself or wake the one chosen by the current eligibility calculation.
    fn signal(&self) {
        if let Some(bid) = self.queue.front() {
            bid.signal.notify_one()
        }
    }
    pub(super) fn remove(&mut self, allocation: Uuid) -> Result<()> {
        if self.queue.iter().any(|bid| bid.account == allocation)
            || self.accounts.remove(&allocation).is_none()
        {
            return Err(Error::State);
        }
        Ok(())
    }
    pub(super) fn check_payload(&self, allocation: Uuid) -> Result<()> {
        let account = self.accounts.get(&allocation).ok_or(Error::State)?;
        if self.remaining == 0
            || (account.low.is_none() && account.ledger.available_high_speed()? == 0)
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }
    pub(super) fn cancel(&mut self, writer: &Writer) {
        let before = self.queue.len();
        self.queue.retain(|bid| {
            if Arc::ptr_eq(&bid.task, &writer.generation) {
                bid.signal.notify_one();
                false
            } else {
                true
            }
        });
        if self.queue.len() != before {
            self.signal()
        }
    }
    fn choose(&mut self, now: Instant) -> Result<Plan> {
        if self.remaining == 0 {
            return Err(Error::Capacity);
        }
        let available_by_class = [
            self.node[INTERACTIVE].available(now)?,
            self.node[BULK].available(now)?,
        ];
        let mut best: Option<Plan> = None;
        for (index, bid) in self.queue.iter().enumerate() {
            let account = self.accounts.get_mut(&bid.account).ok_or(Error::State)?;
            let class = if bid.short && account.short.available(now)? >= bid.bytes {
                INTERACTIVE
            } else {
                BULK
            };
            let node_available = available_by_class[class].min(self.remaining);
            let allowance = account.ledger.available_high_speed()?;
            let high = allowance > 0;
            let requested = if high {
                bid.bytes.min(allowance)
            } else {
                bid.bytes
            };
            let requested = requested.min(self.remaining);
            let batch = if class == BULK && now < bid.batch_until {
                requested.min(BATCH)
            } else {
                1
            };
            let ready_at = |bucket: &Bucket, available: u64| {
                if available == 0 {
                    bucket.wake(requested)
                } else if available < batch {
                    bucket.wake(batch).min(bid.batch_until)
                } else {
                    now
                }
            };
            let mut n = requested.min(node_available);
            let mut at = ready_at(&self.node[class], node_available);
            let available = account.rate.available(now)?;
            at = at.max(ready_at(&account.rate, available));
            n = n.min(available);
            if !high {
                if let Some(slow) = &mut account.low {
                    let available = slow.available(now)?;
                    at = at.max(ready_at(slow, available));
                    n = n.min(available);
                } else {
                    // A missing excess allowance is a refusal, never an
                    // unbounded sleep or silent promotion to the high rate.
                    n = 0;
                    at = now;
                }
            }
            let turn = (0..ORDER.len())
                .find(|i| ORDER[(self.cursor[class] + i) % ORDER.len()] == account.priority)
                .ok_or(Error::State)?;
            let order = (
                at,
                class != self.preferred,
                turn,
                account.served[class],
                bid.id,
            );
            if best.as_ref().is_none_or(|current| order < current.order) {
                best = Some(Plan {
                    order,
                    class,
                    n,
                    high,
                    index,
                })
            }
        }
        best.ok_or(Error::State)
    }

    fn step(&mut self, id: u64, writer: &Writer) -> Result<Step> {
        if !self.queue.iter().any(|bid| bid.id == id) {
            return Err(Error::State);
        }
        let now = Instant::now();
        let plan = self.choose(now)?;
        let bid = &self.queue[plan.index];
        if bid.id != id {
            bid.signal.notify_one();
            return Ok(Step::AwaitTurn);
        }
        if plan.order.0 > now {
            return Ok(Step::Sleep(plan.order.0));
        }
        if plan.n == 0 {
            return Err(Error::Capacity);
        }
        let account = self.accounts.get_mut(&bid.account).ok_or(Error::State)?;
        let next = self.served.checked_add(1).ok_or(Error::Capacity)?;
        // No network await or payload copying under either lock. The ledger
        // never calls back into the queue. No bucket is spent on a failed
        // reservation or on a waiting task that was revoked.
        let reservation = writer.reserve(bid.direction, plan.n as usize, plan.high)?;
        self.node[plan.class].consume(plan.n)?;
        if plan.class == INTERACTIVE {
            account.short.consume(plan.n)?;
        }
        self.remaining -= plan.n;
        account.rate.consume(plan.n)?;
        if !plan.high {
            account.low.as_mut().ok_or(Error::State)?.consume(plan.n)?
        }
        self.preferred = if plan.class == INTERACTIVE {
            BULK
        } else {
            INTERACTIVE
        };
        account.served[plan.class] = next;
        self.served = next;
        self.cursor[plan.class] = (self.cursor[plan.class] + plan.order.2 + 1) % ORDER.len();
        self.queue.remove(plan.index);
        self.signal();
        Ok(Step::Grant(reservation, self.remaining == 0))
    }
}
enum Step {
    AwaitTurn,
    Sleep(Instant),
    Grant(Reservation, bool),
}
pub(super) struct Ticket {
    engine: Arc<Mutex<Engine>>,
    signal: Arc<Notify>,
    id: u64,
    done: bool,
}
impl Ticket {
    pub(super) fn join(
        access: &Access,
        writer: &Writer,
        direction: Direction,
        traffic: Traffic,
        bytes: usize,
    ) -> Result<Self> {
        let mut engine = access.pacer.inner.lock().map_err(|_| Error::Unavailable)?;
        if engine.queue.len() >= LIMIT {
            return Err(Error::Capacity);
        }
        if engine
            .queue
            .iter()
            .any(|bid| bid.direction == direction && Arc::ptr_eq(&bid.task, &writer.generation))
        {
            return Err(Error::State);
        }
        {
            let state = writer.ledger.lock()?;
            if !writer.live(&state) || state.pending.contains(&(writer.id, direction)) {
                return Err(Error::State);
            }
        }
        let id = engine.next;
        engine.next = engine.next.checked_add(1).ok_or(Error::Capacity)?;
        let signal = Arc::new(Notify::new());
        engine.queue.push_back(Bid {
            id,
            account: access.allocation,
            task: writer.generation.clone(),
            direction,
            short: traffic == Traffic::Terminal && bytes <= SHORT,
            batch_until: Instant::now() + MAX_BATCH_WAIT,
            bytes: bytes.min(SLICE) as u64,
            signal: signal.clone(),
        });
        Ok(Self {
            engine: access.pacer.inner.clone(),
            signal,
            id,
            done: false,
        })
    }
    pub(super) async fn acquire(&mut self, writer: &Writer) -> Result<(Reservation, bool)> {
        loop {
            let step = self
                .engine
                .lock()
                .map_err(|_| Error::Unavailable)?
                .step(self.id, writer)?;
            match step {
                Step::AwaitTurn => self.signal.notified().await,
                Step::Sleep(at) => {
                    tokio::select! {_=sleep_until(at)=>(),_=self.signal.notified()=>()}
                }
                Step::Grant(reservation, exhausted) => {
                    self.done = true;
                    return Ok((reservation, exhausted));
                }
            }
        }
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        if !self.done
            && let Ok(mut engine) = self.engine.lock()
            && let Some(index) = engine.queue.iter().position(|bid| bid.id == self.id)
        {
            engine.queue.remove(index);
            engine.signal();
        }
    }
}
