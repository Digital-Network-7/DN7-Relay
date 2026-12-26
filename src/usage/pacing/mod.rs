//! A single node's share of account policy. The authority must split rate,
//! burst and credit before provisioning another instance. All times are
//! monotonic. No plan, price, region or provider billing rule lives here.
use super::{Direction, Error, Ledger, LocalBooks, Reservation, Result, Scope, Writer};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tokio::{
    sync::{Notify, watch},
    time::{Instant, sleep_until},
};
use uuid::Uuid;

mod queue;
mod rate;
use queue::{Engine, Ticket};
pub use rate::Rate;

/// Both terminal input and short interactive responses use the same lane.
/// Sustained output and all file content enter the regular rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Traffic {
    Terminal,
    File,
    /// Opaque traffic carried by an independently authorized network.
    PrivateNetwork,
}

/// A single account can have many tasks. Each direction debits the same
/// allowance and aggregate bucket. The optional lower rate never permits
/// traffic over the full rate. Its absence refuses unapproved excess bytes.
#[derive(Debug, Clone, Copy)]
pub struct Share {
    pub allocation: Uuid,
    pub period: u64,
    pub priority: u8,
    pub rate: Rate,
    pub high_bytes: u64,
    pub overage: Option<Rate>,
}

/// Rate is the assigned gross node share including the 5% host reserve.
/// Forwarding credit in logical bytes. It must already include a conservative
/// conversion from the physical budget and all unrelated reservations.
#[derive(Debug, Clone, Copy)]
pub struct Node {
    pub rate: Rate,
    pub forwarding_bytes: u64,
    pub expires: Instant,
}

#[derive(Debug, Clone, Copy)]
struct Window {
    expires: Instant,
    admit: bool,
}
#[derive(Clone)]
pub(super) struct Gate(watch::Sender<Window>);
impl Gate {
    fn new(expires: Instant) -> Self {
        Self(
            watch::channel(Window {
                expires,
                admit: true,
            })
            .0,
        )
    }
    pub(super) fn check(&self) -> Result<()> {
        if Instant::now() >= self.0.borrow().expires {
            Err(Error::Capacity)
        } else {
            Ok(())
        }
    }
    fn restrict(&self, deadline: Instant) {
        self.0.send_if_modified(|window| {
            if !window.admit && window.expires <= deadline {
                return false;
            }
            window.expires = window.expires.min(deadline);
            window.admit = false;
            true
        });
    }
    async fn closed(&self) {
        let mut gate = self.0.subscribe();
        loop {
            let at = gate.borrow_and_update().expires;
            if Instant::now() >= at {
                return;
            }
            tokio::select! {
                _=sleep_until(at)=>return,
                result=gate.changed()=>if result.is_err(){return},
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct Pacer {
    gate: Gate,
    inner: Arc<Mutex<Engine>>,
}
impl Pacer {
    pub(super) fn access(&self, allocation: Uuid) -> Result<Access> {
        if !self.gate.0.borrow().admit || self.remaining()? == 0 {
            return Err(Error::Capacity);
        }
        self.gate.check()?;
        Ok(Access {
            allocation,
            pacer: self.clone(),
        })
    }
    fn remaining(&self) -> Result<u64> {
        Ok(self.inner.lock().map_err(|_| Error::Unavailable)?.remaining)
    }
}
#[derive(Clone)]
pub(super) struct Access {
    allocation: Uuid,
    pacer: Pacer,
}
impl Access {
    pub(super) fn gate(&self) -> Gate {
        self.pacer.gate.clone()
    }
    pub(super) fn check_payload(&self) -> Result<()> {
        self.pacer.gate.check()?;
        self.pacer
            .inner
            .lock()
            .map_err(|_| Error::Unavailable)?
            .check_payload(self.allocation)
    }
    pub(super) fn cancel(&self, writer: &Writer) {
        if let Ok(mut engine) = self.pacer.inner.lock() {
            engine.cancel(writer)
        }
    }
    pub(super) async fn acquire(
        &self,
        writer: &Writer,
        direction: Direction,
        traffic: Traffic,
        bytes: usize,
    ) -> Result<Reservation> {
        let gate = &self.pacer.gate;
        gate.check()?;
        let mut ticket = Ticket::join(self, writer, direction, traffic, bytes)?;
        tokio::select! {
            biased;
            _=gate.closed()=>Err(Error::Capacity),
            grant=ticket.acquire(writer)=>{
                let (reservation, exhausted) = grant?;
                if exhausted {
                    // The engine lock is released. Wake all control observers
                    // without reducing the deadline on already issued permits.
                    gate.0.send_if_modified(|window| std::mem::replace(&mut window.admit, false));
                }
                Ok(reservation)
            },
        }
    }
}

impl LocalBooks {
    /// Construct a closed allowlist. One reference maps to one unique share.
    /// Never lazily issue credit for an unknown reference in this mode.
    pub fn provisioned(
        instance: Uuid,
        node: Node,
        shares: impl IntoIterator<Item = (String, Share)>,
    ) -> Result<Self> {
        let now = Instant::now();
        if instance.is_nil() || node.expires <= now || node.forwarding_bytes == 0 {
            return Err(Error::Capacity);
        }
        let mut accounts = HashMap::new();
        let mut engine = Engine::new(node, now)?;
        for (key, share) in shares {
            if accounts.len() >= 1024
                || key.is_empty()
                || key.len() > 128
                || !key.bytes().all(|b| b.is_ascii_graphic())
                || accounts.contains_key(&key)
                || !(1..=3).contains(&share.priority)
                || share
                    .overage
                    .is_some_and(|rate| rate.bps() > share.rate.bps())
            {
                return Err(Error::Capacity);
            }
            let scope = Scope {
                instance,
                allocation: share.allocation,
                period: share.period,
            };
            let ledger = Ledger::new(scope, share.high_bytes)?;
            engine.add(share, ledger.clone(), now)?;
            accounts.insert(key, ledger);
        }
        if accounts.is_empty() {
            return Err(Error::Capacity);
        }
        Ok(Self {
            instance,
            accounts: Arc::new(Mutex::new(super::Accounts {
                current: accounts,
                retired: Default::default(),
            })),
            online: None,
            pacer: Some(Pacer {
                gate: Gate::new(node.expires),
                inner: Arc::new(Mutex::new(engine)),
            }),
        })
    }
    /// Remaining logical forwarding permits. An issued permit never returns
    /// to the node pool. Only completed writes count toward account usage.
    pub fn remaining(&self) -> Result<Option<u64>> {
        self.pacer.as_ref().map(Pacer::remaining).transpose()
    }
    pub(crate) fn permits_active(&self) -> bool {
        self.pacer.as_ref().is_none_or(|p| p.gate.check().is_ok())
    }
    pub fn admits(&self) -> bool {
        self.pacer.as_ref().is_none_or(|pacer| {
            let window = *pacer.gate.0.borrow();
            window.admit
                && Instant::now() < window.expires
                && pacer.remaining().is_ok_and(|n| n > 0)
        })
    }
    /// A watch, not a single-consumer event. A new observer sees a prior
    /// drain or last issued permit even if the change raced registration.
    pub(crate) async fn admission_closed(&self) {
        let Some(pacer) = &self.pacer else {
            return std::future::pending().await;
        };
        let mut gate = pacer.gate.0.subscribe();
        let until = gate.borrow().expires;
        tokio::select! {
            _ = gate.wait_for(|window| !window.admit) => (),
            _ = sleep_until(until) => (),
        }
    }
    /// Drain is monotonic. Existing tasks can use only their earlier
    /// allocation until the earliest deadline. A hard stop has no grace.
    pub fn drain_at(&self, deadline: Instant) -> Result<()> {
        let pacer = self.pacer.as_ref().ok_or(Error::State)?;
        pacer.gate.restrict(deadline);
        Ok(())
    }
    pub fn hard_stop(&self) -> Result<()> {
        self.drain_at(Instant::now())
    }
    pub async fn expired(&self) {
        match &self.pacer {
            Some(pacer) => pacer.gate.closed().await,
            None => std::future::pending().await,
        }
    }
}

/// One node bucket survives the replacement and return of individual
/// account grants. Only the metering owner is allowed to bind new shares.
impl LocalBooks {
    pub(crate) fn managed(instance: Uuid, node: Node) -> Result<Self> {
        let now = Instant::now();
        if node.expires <= now || node.forwarding_bytes == 0 {
            return Err(Error::Capacity);
        }
        let mut out = Self::new(instance)?;
        out.pacer = Some(Pacer {
            gate: Gate::new(node.expires),
            inner: Arc::new(Mutex::new(Engine::new(node, now)?)),
        });
        Ok(out)
    }
    // A closed gate can race a valid grant. Signal that case separately
    // so the meter can close the unused grant without creating a ledger.
    pub(crate) fn bind(&self, reference: &str, share: Share) -> Result<Option<Ledger>> {
        let mut registry = self.accounts.lock().map_err(|_| Error::Unavailable)?;
        let pacer = self.pacer.as_ref().ok_or(Error::State)?;
        if pacer.gate.check().is_err() {
            return Ok(None);
        }
        if registry.current.len() >= 1024
            || registry.current.contains_key(reference)
            || self.online.is_some()
            || !(1..=3).contains(&share.priority)
            || share.overage.is_some_and(|r| r.bps() > share.rate.bps())
        {
            return Err(Error::State);
        }
        let scope = Scope {
            instance: self.instance,
            allocation: share.allocation,
            period: share.period,
        };
        let ledger = Ledger::new(scope, share.high_bytes)?;
        pacer.inner.lock().map_err(|_| Error::Unavailable)?.add(
            share,
            ledger.clone(),
            Instant::now(),
        )?;
        registry.current.insert(reference.into(), ledger.clone());
        Ok(Some(ledger))
    }
    pub(crate) fn retire(&self, reference: &str, expected: Uuid) -> Result<()> {
        let mut registry = self.accounts.lock().map_err(|_| Error::Unavailable)?;
        let pacer = self.pacer.as_ref().ok_or(Error::State)?;
        let mut engine = pacer.inner.lock().map_err(|_| Error::Unavailable)?;
        let ledger = registry.current.get(reference).ok_or(Error::State)?.clone();
        let state = ledger.lock()?;
        if self.online.is_some()
            || !state.active.is_empty()
            || !state.pending.is_empty()
            || state.scope.allocation != expected
        {
            return Err(Error::State);
        }
        let total = registry.retired.plus(state.totals)?;
        engine.remove(expected)?;
        registry.current.remove(reference);
        registry.retired = total;
        Ok(())
    }
}
