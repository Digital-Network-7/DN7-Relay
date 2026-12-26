//! Bounded per-account ordering on a single authenticated connection.
//! RPCs run outside the state machine. Revocation and shutdown continue
//! to be serviced even if a peer has stopped answering a particular call.
use super::{Client, Intent, Meter, account::Account, request, wire};
use crate::{Result, control::Link, usage::LocalBooks};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Notify, broadcast, mpsc},
    time::{Instant, sleep_until, timeout},
};
use wire::{AllocationId, Body, Control, Scope};

const COOLDOWN: Duration = Duration::from_millis(250);
const MAX_CALLS: usize = 128;
const MAX_WORK: usize = 256;

#[derive(Default)]
struct Stops {
    by_id: HashMap<AllocationId, Scope>,
    deadlines: VecDeque<(Instant, AllocationId)>,
}
impl Stops {
    fn prune(&mut self) {
        let now = Instant::now();
        while self.deadlines.front().is_some_and(|&(at, _)| at <= now) {
            if let Some((_, id)) = self.deadlines.pop_front() {
                self.by_id.remove(&id);
            }
        }
    }
    fn contains(&mut self, id: AllocationId) -> bool {
        self.prune();
        self.by_id.contains_key(&id)
    }
    fn remember(&mut self, scope: Scope) -> Result<()> {
        self.prune();
        let id = scope.allocation_id;
        if let Some(old) = self.by_id.get(&id) {
            if *old != scope {
                return Err("contradictory stop scope".into());
            }
            return Ok(());
        }
        if self.by_id.len() >= 65_536 {
            return Err("too many simultaneous revoked grants".into());
        }
        self.by_id.insert(id, scope);
        let window = Duration::from_millis(wire::MAX_LEASE_MS.into()) + super::RPC_TIMEOUT;
        self.deadlines.push_back((Instant::now() + window, id));
        Ok(())
    }
}

struct Entry {
    active: Option<Account>,
    wait: VecDeque<Intent>,
    busy: bool,
    available: Instant,
    unused: Option<Box<wire::Granted>>,
    refused: bool,
}
impl Entry {
    fn empty() -> Self {
        Self {
            active: None,
            wait: VecDeque::new(),
            busy: false,
            available: Instant::now(),
            unused: None,
            refused: false,
        }
    }
    fn active(&mut self) -> Result<&mut Account> {
        self.active
            .as_mut()
            .ok_or_else(|| "missing metering account".into())
    }
    fn select(&mut self, now: Instant, closing: bool, at: &mut Instant) -> Result<Option<Call>> {
        if self.busy {
            return Ok(None);
        }
        if let Some(g) = self.unused.take() {
            return Ok(Some(Call::Unused(g)));
        }
        self.wait.retain(|intent| !intent.send.is_closed());
        if self.refused {
            self.wait.clear();
            if let Some(a) = &self.active
                && a.finished()?
            {
                return Ok(Some(Call::Freeze));
            }
            return Ok(None);
        }
        if let Some(a) = self.active.as_mut() {
            if let Some(body) = a.next(now, at)? {
                return Ok(Some(Call::Send(body)));
            }
            let stopped = a.lease.check().is_err();
            if !stopped {
                // Acquire binds a task on Server. Keep a slot for every
                // unresolved proof and decline excess joins before the RPC.
                // The per-account busy flag serializes admission and reports.
                self.wait.retain(|intent| a.can_attach(intent.id));
            }
            if a.empty() && (stopped || self.wait.is_empty()) {
                if closing || now >= a.idle() || stopped {
                    return Ok(Some(match a.release()? {
                        Some(r) => Call::Send(Body::Return(r)),
                        None => Call::Freeze,
                    }));
                }
                *at = (*at).min(a.idle());
            }
            // Unbound requests retain their original timeout. Never join
            // them to a stopped share or replace it before final evidence.
            if stopped {
                return Ok(None);
            }
        }
        if self.wait.is_empty() {
            return Ok(None);
        }
        if self.available > now {
            *at = (*at).min(self.available);
            return Ok(None);
        }
        Ok(self.wait.pop_front().map(Call::Join))
    }
}
enum Call {
    Join(Intent),
    Unused(Box<wire::Granted>),
    Send(Body),
    Freeze,
}
struct Completion {
    key: String,
    sent: Instant,
    intent: Option<Intent>,
    settlement: bool,
    unused: Option<Scope>,
    body: Body,
}

async fn invoke(
    link: Link<Meter>,
    control: Control,
    key: String,
    call: Call,
) -> Result<Completion> {
    let (intent, body) = match call {
        Call::Unused(g) => {
            let scope = g.allocation.scope;
            let sent = Instant::now();
            let body = super::unused::reconcile(&link, *g).await?;
            return Ok(Completion {
                key,
                sent,
                intent: None,
                settlement: true,
                body,
                unused: Some(scope),
            });
        }
        Call::Join(q) => {
            let body = Body::Acquire(wire::Acquire {
                control,
                task_id: q.id,
                kind: q.kind,
                budget_ref: key.clone(),
            });
            (Some(q), body)
        }
        Call::Send(b) => (None, b),
        Call::Freeze => return Err("cannot release uncertain evidence".into()),
    };
    let settlement = matches!(body, Body::Report(_) | Body::Return(_));
    let sent = Instant::now();
    let body = request(&link, body).await?;
    Ok(Completion {
        key,
        sent,
        intent,
        body,
        settlement,
        unused: None,
    })
}

pub(super) struct Controller {
    pub(super) clock: super::lease::Clock,
    link: Link<Meter>,
    control: Control,
    events: broadcast::Receiver<Scope>,
    jobs: mpsc::Receiver<Intent>,
    signal: Arc<Notify>,
    pool: LocalBooks,
    accounts: HashMap<String, Entry>,
    // A stop can reach the event mailbox before a pending grant is
    // delivered to this worker. Remember revoked IDs beyond the last
    // possible lease and response deadline, with a fixed space bound.
    stopped: Stops,
}
impl Drop for Controller {
    fn drop(&mut self) {
        let _ = self.pool.hard_stop();
    }
}

impl Controller {
    pub(super) fn new(
        link: Link<Meter>,
        control: Control,
        events: broadcast::Receiver<Scope>,
        pool: LocalBooks,
    ) -> (Self, LocalBooks) {
        let (tx, jobs) = mpsc::channel(MAX_WORK);
        let mut client = pool.clone();
        client.online = Some(Client(tx));
        (
            Self {
                clock: super::lease::wall,
                link,
                control,
                events,
                jobs,
                signal: Arc::default(),
                pool,
                accounts: HashMap::new(),
                stopped: Stops::default(),
            },
            client,
        )
    }
    fn queue(&mut self, task: Intent) {
        if task.send.is_closed()
            || self.accounts.len() >= 1024 && !self.accounts.contains_key(&task.reference)
        {
            return;
        }
        let waiting: usize = self.accounts.values().map(|s| s.wait.len()).sum();
        if waiting < MAX_WORK {
            self.accounts
                .entry(task.reference.clone())
                .or_insert_with(Entry::empty)
                .wait
                .push_back(task);
        }
    }
    fn stop(&mut self, scope: Scope) -> Result<()> {
        if scope.control() != self.control {
            return Ok(());
        }
        self.stopped.remember(scope)?;
        for entry in self.accounts.values_mut() {
            if let Some(active) = &entry.active
                && active.grant.scope == scope
            {
                active.lease.stop()
            }
        }
        Ok(())
    }
    fn retire(&mut self, key: &str, settled: bool) -> Result<()> {
        let e = self.accounts.get_mut(key).ok_or("missing return")?;
        let a = e.active.take().ok_or("missing grant")?;
        let scope = a.grant.scope;
        let delay = if settled {
            Instant::now()
        } else {
            // Original credit remains held on Server. Even a late release
            // cannot restore the already issued burst.
            a.reserved_until
        };
        a.lease.stop();
        self.pool
            .retire(key, *scope.allocation_id.value().as_uuid())?;
        e.available = e.available.max(delay + COOLDOWN);
        if !e.wait.is_empty() {
            // A local freeze has no RPC completion to wake the driver.
            self.signal.notify_one();
        }
        self.stop(scope)
    }
    fn complete(&mut self, answer: Completion) -> Result<()> {
        let Completion {
            key,
            body,
            sent,
            intent,
            settlement,
            unused,
        } = answer;
        let entry = self.accounts.get_mut(&key).ok_or("lost accounting reply")?;
        entry.busy = false;
        if let Some(scope) = unused {
            if !matches!(body, Body::Returned(_)) {
                entry.refused = true
            }
            entry.available = entry.available.max(Instant::now() + COOLDOWN);
            return self.stop(scope);
        }
        match body {
            Body::Denied(_) if settlement => {
                // Do not retry a refused snapshot, return unverified credit
                // or interrupt independent budgets on this generation.
                entry.active()?.lease.stop();
                entry.refused = true;
            }
            Body::Denied(_) => {
                if intent.is_none() {
                    // A refusal to renew or settle cannot become fresh credit.
                    entry.active()?.lease.stop();
                }
            }
            Body::Granted(g) => {
                let intent = intent.ok_or("unexpected grant")?;
                let scope = g.allocation.scope;
                let stopped = self.stopped.contains(scope.allocation_id);
                if let Some(a) = entry.active.as_mut() {
                    if a.grant.scope != scope {
                        a.lease.stop();
                        entry.unused = Some(Box::new(g));
                        return Ok(());
                    }
                    a.update(g.allocation, sent, false)?;
                } else {
                    let Ok(lease) = super::Lease::new(&g.allocation, sent, self.clock) else {
                        entry.unused = Some(Box::new(g));
                        return Ok(());
                    };
                    // The node deadline may have passed during the RPC.
                    // This grant still needs an exact zero-byte settlement.
                    let Some(account) = Account::new(&self.pool, &g.allocation, lease)? else {
                        entry.unused = Some(Box::new(g));
                        return Ok(());
                    };
                    entry.active = Some(account);
                }
                let a = entry.active()?;
                if stopped {
                    a.lease.stop()
                }
                a.attach(&self.pool, self.signal.clone(), intent)?;
            }
            Body::Renewed(grant) => entry.active()?.update(grant, sent, true)?,
            Body::Recorded(report) => entry.active()?.recorded(report)?,
            Body::Returned(_) => self.retire(&key, true)?,
            _ => return Err("unexpected accounting direction".into()),
        }
        Ok(())
    }

    pub(super) async fn run(self, work: impl Future<Output = Result<()>>) -> Result<()> {
        let budget = self.pool.clone();
        let meter = self.drive();
        tokio::pin!(meter);
        // Drop the business service on expiry. Only this authenticated
        // meter may continue, with the same bound as an ordinary shutdown.
        let finished = tokio::select! {
            biased;
            _=budget.expired()=>Err("node budget expired".into()),
            result=&mut meter=>{result?;return Err("meter stopped early".into())},
            result=work=>result,
        };
        budget.hard_stop()?;
        timeout(super::RPC_TIMEOUT * 2, meter).await??;
        finished
    }

    async fn drive(mut self) -> Result<()> {
        let mut calls = FuturesUnordered::new();
        let mut closing = false;
        loop {
            if !closing && !self.pool.permits_active() {
                closing = true;
                self.jobs.close();
                for entry in self.accounts.values_mut() {
                    entry.wait.clear();
                    if let Some(account) = &entry.active {
                        account.lease.stop();
                    }
                }
            }
            let now = Instant::now();
            let mut at = now + Duration::from_secs(60);
            self.accounts.retain(|_, e| {
                e.busy
                    || e.active.is_some()
                    || e.unused.is_some()
                    || !e.wait.is_empty()
                    || e.available > now
                    || e.refused
            });
            self.stopped.prune();
            let mut freeze = Vec::new();
            for (key, entry) in &mut self.accounts {
                if calls.len() >= MAX_CALLS {
                    break;
                }
                if let Some(call) = entry.select(now, closing, &mut at)? {
                    if matches!(call, Call::Freeze) {
                        freeze.push(key.clone());
                        continue;
                    }
                    entry.busy = true;
                    calls.push(invoke(self.link.clone(), self.control, key.clone(), call));
                }
            }
            for key in freeze {
                let entry = self.accounts.get(&key).ok_or("missing frozen account")?;
                if entry
                    .active
                    .as_ref()
                    .ok_or("missing frozen share")?
                    .seal(entry.refused)?
                {
                    self.retire(&key, false)?;
                } else {
                    self.signal.notify_one();
                }
            }
            if closing
                && calls.is_empty()
                && self
                    .accounts
                    .values()
                    .all(|e| e.active.is_none() && e.unused.is_none())
            {
                return Ok(());
            }
            tokio::select! {
                biased;
                _=self.link.closed()=>return Err("meter lost".into()),
                _=self.pool.expired(),if !closing=>(),
                event=self.events.recv()=>self.stop(event?)?,
                Some(reply)=calls.next(),if !calls.is_empty()=>self.complete(reply?)?,
                _=self.signal.notified()=>(),
                _=sleep_until(at)=>(),
                received=self.jobs.recv(),if !closing=>{
                    let Some(intent)=received else{self.pool.hard_stop()?;continue};
                    self.queue(intent)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn stops_cover_a_full_lifetime_without_growing_for_the_whole_boot() {
        let mut stops = Stops::default();
        let event = wire::decode(
            wire::Direction::Down,
            include_bytes!(concat!(
                env!("DN7_CORE"),
                "/contracts/metering/v1/fixtures/valid/down.stop.json"
            )),
        )
        .unwrap();
        let Body::Stop(scope) = event.body else {
            panic!()
        };
        stops.remember(scope).unwrap();
        stops.remember(scope).unwrap();
        assert_eq!(stops.deadlines.len(), 1);
        tokio::time::advance(Duration::from_secs(64)).await;
        assert!(stops.contains(scope.allocation_id));
        let mut other = scope;
        other.allocation_id = super::super::fresh().into();
        stops.remember(other).unwrap();
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!stops.contains(scope.allocation_id));
        assert!(stops.contains(other.allocation_id));
        assert_eq!(stops.by_id.len(), 1);
    }
}
