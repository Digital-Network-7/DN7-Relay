//! Each cumulative report comes from one task. The aggregate ledger is
//! consulted separately before releasing the account's unused allowance.
use super::{Intent, Lease, wire};
use crate::{
    Result,
    usage::{
        Evidence, Ledger, LocalBooks, MAX_TASKS, Totals,
        pacing::{Rate, Share},
    },
};
use dn7_protocol::{
    metering::v1::{Allocation, Body, Kind, Report, Return, TaskId},
    types::{ByteCount, SequenceNumber},
};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{sync::Notify, time::Instant};

const INTERVAL: Duration = Duration::from_secs(15);
const IDLE: Duration = Duration::from_millis(500);

struct Sample {
    evidence: Evidence,
    next: Instant,
    sequence: u64,
    kind: Kind,
    pending_final: Option<Totals>,
    held: Option<Totals>,
}
impl Sample {
    fn report(
        &mut self,
        scope: wire::Scope,
        task_id: TaskId,
        now: Instant,
    ) -> Result<Option<Report>> {
        let (n, complete) = self.evidence.read()?;
        if self.held == Some(n) || !complete && self.next > now {
            return Ok(None);
        }
        self.pending_final = complete.then_some(n);
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or("report sequence exhausted")?;
        let report = Report {
            task: wire::Task {
                scope,
                task_id,
                kind: self.kind,
            },
            sequence: SequenceNumber::new(self.sequence),
            up: ByteCount::new(n.upload.confirmed),
            down: ByteCount::new(n.download.confirmed),
            high: ByteCount::new(n.high_speed.confirmed),
            final_report: complete,
            unknown_up: ByteCount::new(if complete { n.upload.unknown } else { 0 }),
            unknown_down: ByteCount::new(if complete { n.download.unknown } else { 0 }),
            unknown_high: ByteCount::new(if complete { n.high_speed.unknown } else { 0 }),
        };
        Ok(Some(report))
    }
}
pub(super) struct Account {
    pub(super) grant: Allocation,
    pub(super) lease: Lease,
    // Scheduling only. Lease::stop permanently clears write authority.
    pub(super) reserved_until: Instant,
    ledger: Ledger,
    tasks: HashMap<TaskId, Sample>,
    count: u32,
    renew_at: Instant,
    idle: Instant,
}

impl Drop for Account {
    fn drop(&mut self) {
        self.lease.stop()
    }
}
fn renewal(deadline: Instant) -> Instant {
    let now = Instant::now();
    let remaining = deadline.saturating_duration_since(now);
    // Avoid a stream of progressively shorter renewals near plan expiry.
    if remaining <= Duration::from_secs(2) {
        deadline
    } else {
        now + remaining / 2
    }
}
fn reservation(grant: &Allocation) -> Instant {
    // Server issues the grant before we receive it. Use receipt + TTL as
    // a conservative upper bound, independent of clock skew and RPC time.
    Instant::now() + Duration::from_millis(grant.ttl_ms.get().into())
}
impl Account {
    pub(super) fn new(pool: &LocalBooks, grant: &Allocation, lease: Lease) -> Result<Option<Self>> {
        let renew_at = renewal(lease.until().ok_or("inactive lease")?);
        let share = Share {
            allocation: *grant.scope.allocation_id.value().as_uuid(),
            period: grant.scope.period.get(),
            priority: grant.priority,
            high_bytes: grant.high_bytes.get(),
            rate: Rate::new(grant.bps.into(), grant.burst_bytes.get())?,
            overage: grant
                .overage
                .map(|v| Rate::new(v.bps.into(), v.burst_bytes.get()))
                .transpose()?,
        };
        let Some(ledger) = pool.bind(&grant.budget_ref, share)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            grant: grant.clone(),
            ledger,
            lease,
            reserved_until: reservation(grant),
            tasks: HashMap::new(),
            count: 0,
            renew_at,
            idle: Instant::now(),
        }))
    }
    pub(super) fn update(&mut self, grant: Allocation, sent: Instant, renew: bool) -> Result<()> {
        if !self.grant.same_share(&grant) {
            return Err("changed metering authorization".into());
        }
        let old = self.grant.expires_at;
        if renew && grant.expires_at > old {
            // Even a renewal too late to restore this lease can extend
            // Server's reservation. A shorter one cannot release it.
            self.reserved_until = self.reserved_until.max(reservation(&grant));
        }
        if self.lease.update(&grant, sent, renew).is_err() {
            self.lease.stop();
            return Ok(());
        }
        let Some(until) = self.lease.until() else {
            return Ok(());
        };
        if renew {
            self.renew_at = if grant.expires_at > old {
                renewal(until)
            } else {
                until
            };
        } else {
            self.renew_at = self.renew_at.min(until);
        }
        self.grant = grant;
        Ok(())
    }
    pub(super) fn can_attach(&self, id: TaskId) -> bool {
        self.tasks.len() < MAX_TASKS && self.count < u32::MAX && !self.tasks.contains_key(&id)
    }
    pub(super) fn attach(
        &mut self,
        pool: &LocalBooks,
        signal: Arc<Notify>,
        intent: Intent,
    ) -> Result<()> {
        let Intent {
            id,
            kind,
            reference,
            send,
        } = intent;
        if !self.can_attach(id) || self.grant.budget_ref != reference {
            return Err("inconsistent metering task".into());
        }
        let evidence = Evidence::new(self.lease.clone(), signal);
        self.tasks.insert(
            id,
            Sample {
                evidence: evidence.clone(),
                next: Instant::now() + INTERVAL,
                sequence: 0,
                kind,
                pending_final: None,
                held: None,
            },
        );
        self.count = self.count.checked_add(1).ok_or("task count overflow")?;
        // Cancellation can race with acquisition. The Server has already
        // bound the task, so an empty final report is still mandatory.
        if self.lease.check().is_err() || send.is_closed() {
            evidence.finish();
            return Ok(());
        }
        let Ok(mut task) = pool.begin(&reference, *id.value().as_uuid()) else {
            evidence.finish();
            return Ok(());
        };
        task.observe(evidence);
        let _ = send.send(task);
        Ok(())
    }

    pub(super) fn next(&mut self, now: Instant, deadline: &mut Instant) -> Result<Option<Body>> {
        if !self.empty() && self.lease.check().is_ok() {
            if now >= self.renew_at {
                return Ok(Some(Body::Renew(self.grant.scope)));
            }
            *deadline = (*deadline).min(self.renew_at);
        }
        for (&id, sample) in &mut self.tasks {
            if let Some(report) = sample.report(self.grant.scope, id, now)? {
                return Ok(Some(Body::Report(report)));
            }
            if sample.held.is_none() {
                *deadline = (*deadline).min(sample.next);
            }
        }
        Ok(None)
    }
    pub(super) fn recorded(&mut self, report: Report) -> Result<()> {
        let id = report.task.task_id;
        let sample = self
            .tasks
            .get_mut(&id)
            .ok_or("unbound accounting response")?;
        if report.final_report {
            let sent = sample.pending_final.take().ok_or("no final snapshot")?;
            if sent.certain() {
                self.tasks.remove(&id);
            } else {
                // A delayed receipt may only narrow the unknown portion.
                // Keep the exact last acknowledged evidence until retirement.
                sample.held = Some(sent);
            }
            if self.empty() {
                self.idle = Instant::now() + IDLE
            }
        } else {
            sample.next = Instant::now() + INTERVAL;
        }
        Ok(())
    }
    pub(super) fn seal(&self, refused: bool) -> Result<bool> {
        if !refused && !self.empty() {
            return Err("unconfirmed task".into());
        }
        let tasks = self
            .tasks
            .values()
            .map(|sample| (&sample.evidence, if refused { None } else { sample.held }));
        Ok(Evidence::seal_all(tasks)?)
    }
    pub(super) fn finished(&self) -> Result<bool> {
        for task in self.tasks.values() {
            if !task.evidence.read()?.1 {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub(super) fn empty(&self) -> bool {
        self.tasks.values().all(|task| task.held.is_some())
    }
    pub(super) fn idle(&self) -> Instant {
        self.idle
    }
    pub(super) fn release(&self) -> Result<Option<Return>> {
        let n = self.ledger.totals()?;
        if !self.tasks.is_empty() || !n.certain() {
            return Ok(None);
        }
        let high = n.high_speed.confirmed;
        let unused = self
            .grant
            .high_bytes
            .get()
            .checked_sub(high)
            .ok_or("accounting overflow")?;
        Ok(Some(Return {
            scope: self.grant.scope,
            task_count: self.count,
            up: ByteCount::new(n.upload.confirmed),
            down: ByteCount::new(n.download.confirmed),
            high: ByteCount::new(high),
            unused_high: ByteCount::new(unused),
        }))
    }
}
