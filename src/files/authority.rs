//! A file task lives on exactly one control generation. Every permit has
//! independent monotonic deadlines, renewals and an ordered durable log.
use super::{Fault, Outcome};
use crate::{
    control::{Link, Notice, Role, Waiters},
    runtime::Drain,
};
use dn7_protocol::{
    transfer::v1::{
        self as wire, Body, Direction, Grant, Lease, Machine, Message, Phase, Redeem, RelayLease,
        Report, Status,
    },
    types::{ByteCount, RequestId, SequenceNumber},
};
use futures_util::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use std::time::Duration;
use tokio::{
    sync::broadcast,
    time::{Instant, sleep_until},
};
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct Files;
impl Role for Files {
    type Response = Message;
    type Event = Notice<Lease>;
    const PATH: &'static str = wire::CONTROL_PATH;
    const SLOT_METRIC: &'static str = "dn7_file_slots_used";
    fn receive(
        data: &[u8],
        pending: &mut Waiters<Message>,
        events: &broadcast::Sender<Notice<Lease>>,
    ) -> crate::Result<()> {
        let received = Instant::now();
        let message = wire::decode_control(Direction::Down, data)?;
        if let Body::Revoked(ids) = message.body {
            let _ = events.send(Notice {
                received,
                event: ids,
            });
        } else if let Some(reply) = message.request_id.and_then(|id| pending.remove(&id)) {
            let _ = reply.send(message);
        }
        Ok(())
    }
}

fn fresh() -> RequestId {
    RequestId::try_from(Uuid::new_v4()).expect("generated UUIDv4")
}

async fn rpc(link: &Link<Files>, id: RequestId, body: Body) -> Outcome<Body> {
    let request = Message {
        request_id: Some(id),
        body,
    };
    let encoded = wire::encode_control(Direction::Up, &request).map_err(|_| Fault::Unavailable)?;
    let reply = link
        .rpc(id, encoded)
        .await
        .map_err(|_| Fault::Unavailable)?;
    if !reply.is_reply_to(&request) {
        return Err(Fault::Unavailable);
    }
    match reply.body {
        Body::Denied(_) => Err(Fault::Denied),
        body => Ok(body),
    }
}

pub(super) struct Authority {
    control: Link<Files>,
    events: broadcast::Receiver<Notice<Lease>>,
    epoch: Instant,
    lease: RelayLease,
}

impl Authority {
    pub(super) async fn redeem(link: &Link<Files>, request: Redeem) -> Outcome<(Self, Progress)> {
        let events = link.subscribe();
        let epoch = Instant::now();
        let Body::Granted(grant) = rpc(link, fresh(), Body::Redeem(request)).await? else {
            return Err(Fault::Unavailable);
        };
        let lease =
            RelayLease::new(&grant, Duration::ZERO, epoch.elapsed()).map_err(|_| Fault::Denied)?;
        let machine = Machine::new(grant.clone()).map_err(|_| Fault::Denied)?;
        Ok((
            Self {
                control: link.clone(),
                events,
                epoch,
                lease,
            },
            Progress {
                link: link.clone(),
                machine,
                grant,
                confirmed: 0,
                cleanup: false,
                in_flight: false,
                upload_reply: None,
            },
        ))
    }
    /// Drop the work future (including the TCP lifetime guard) on a lost
    /// generation, a missed event, a revocation or a lease deadline. Do
    /// not wait for a stalled SFTP request to finish first.
    pub(super) async fn guard<T>(
        mut self,
        drain: &Drain,
        work: impl Future<Output = Outcome<T>>,
    ) -> Outcome<T> {
        let mut renewals = FuturesUnordered::new();
        let mut renew_at = self.epoch + self.lease.expires() / 3;
        let end = drain.deadline();
        tokio::pin!(work, end);
        loop {
            self.lease
                .check(self.epoch.elapsed())
                .map_err(|_| Fault::Denied)?;
            if drain.expired() || !self.control.alive() {
                return Err(Fault::Unavailable);
            }
            let expires = self.epoch + self.lease.expires();
            tokio::select! {
                biased;
                _=&mut end=>return Err(Fault::Unavailable),
                _=self.control.closed()=>return Err(Fault::Unavailable),
                event=self.events.recv()=>{
                    let notice=event.map_err(|_|Fault::Unavailable)?;
                    if self.lease.revoke(notice.event){
                        self.control.revocations.stopped(notice.received);
                        return Err(Fault::Denied)
                    }
                }
                _=sleep_until(expires)=>return Err(Fault::Denied),
                Some((id,answer))=renewals.next(),if !renewals.is_empty()=>{
                    if matches!(answer, Err(Fault::Denied)) {
                        return Err(Fault::RenewalDenied);
                    }
                    let Body::Renewed(renewed)=answer? else {return Err(Fault::Unavailable)};
                    self.lease.accept(id,renewed,self.epoch.elapsed()).map_err(|_|Fault::Denied)?;
                    renew_at=crate::control::next_renewal(expires, Instant::now(), self.epoch+self.lease.expires());
                }
                _=sleep_until(renew_at),if renewals.is_empty()=>{
                    let id=fresh();
                    let request=self.lease.begin(id,self.epoch.elapsed()).map_err(|_|Fault::Denied)?;
                    let control=self.control.clone();
                    renewals.push(async move{(id,rpc(&control,id,Body::Renew(request)).await)});
                }
                done=std::future::poll_fn(|cx|{
                    if Instant::now()>=expires || drain.expired() || !self.control.alive(){
                        return std::task::Poll::Ready(Err(Fault::Unavailable));
                    }
                    work.as_mut().poll(cx)
                })=>return done,
            }
        }
    }
}

/// Persist each transition on Server before advancing the local mirror.
/// An ambiguous acknowledgment terminates this report stream. Never reuse
/// its sequence with different data, including for an attempted failure.
pub(super) struct Progress {
    link: Link<Files>,
    machine: Machine,
    pub(super) grant: Grant,
    pub(super) confirmed: u64,
    pub(super) cleanup: bool,
    in_flight: bool,
    // Only the reply to an already published upload can outlive the work
    // future. Never retain a read, write, commit authorization or cleanup.
    upload_reply: Option<BoxFuture<'static, Outcome<Body>>>,
}

impl Progress {
    pub(super) fn status(&self) -> Status {
        self.machine.status()
    }
    pub(super) async fn record(&mut self, phase: Phase) -> Outcome<Report> {
        if self.in_flight {
            return Err(Fault::Unavailable);
        }
        let n = self
            .status()
            .sequence
            .get()
            .checked_add(1)
            .ok_or(Fault::Unavailable)?;
        let report = Report {
            transfer_id: self.grant.transfer_id,
            lease_id: self.grant.lease_id,
            sequence: SequenceNumber::new(n),
            phase,
            confirmed_bytes: ByteCount::new(self.confirmed),
            cleanup_pending: self.cleanup,
        };
        let mut pending = self.machine.clone();
        pending.record(report).map_err(|_| Fault::Unavailable)?;
        self.in_flight = true;
        let reply = if phase == Phase::Succeeded && self.grant.operation == wire::Operation::Upload
        {
            let link = self.link.clone();
            let request = async move { rpc(&link, fresh(), Body::Report(report)).await };
            let result = self.upload_reply.insert(request.boxed()).await;
            self.upload_reply = None;
            result
        } else {
            rpc(&self.link, fresh(), Body::Report(report)).await
        };
        let Body::Recorded(ack) = reply? else {
            return Err(Fault::Unavailable);
        };
        self.machine = pending;
        self.in_flight = false;
        Ok(ack)
    }
    // Server removes the active lease when it records success. A renewal
    // can then be denied in the same poll as that final receipt. Once
    // guard has dropped all file work, check only the original RPC, once,
    // without waiting, replaying it or relaxing its correlation checks.
    pub(super) fn resolve(&mut self, result: Outcome<()>) -> Outcome<()> {
        if result != Err(Fault::RenewalDenied) {
            return result;
        }
        let Some(reply) = self.upload_reply.take() else {
            return Err(Fault::Denied);
        };
        let Some(Ok(Body::Recorded(report))) = reply.now_or_never() else {
            return Err(Fault::Unavailable);
        };
        self.machine
            .record(report)
            .map_err(|_| Fault::Unavailable)?;
        self.in_flight = false;
        Ok(())
    }
    pub(super) async fn checkpoint(&mut self) -> Outcome<()> {
        if self
            .confirmed
            .saturating_sub(self.status().confirmed_bytes.get())
            >= 256 * 1024
        {
            self.record(Phase::Streaming).await?;
        }
        Ok(())
    }
    /// A failed or unanswered checkpoint fences all future SFTP traffic,
    /// even if the underlying connection still appears live. Constructing
    /// the cleanup future does not poll it or issue any request.
    pub(super) async fn cleanup_if_authorized<E>(
        &mut self,
        cleanup: impl Future<Output = Result<(), E>>,
    ) {
        tokio::task::yield_now().await;
        if self.cleanup
            && !self.in_flight
            && self.link.alive()
            && matches!(self.status().phase, Phase::Streaming | Phase::Committing)
        {
            self.cleanup = cleanup.await.is_err();
        }
    }

    pub(super) async fn stop(&mut self) {
        if !self.link.alive() || self.in_flight || self.status().phase.stopped() {
            return;
        }
        let phase = if self.status().phase == Phase::Committing {
            Phase::Uncertain
        } else {
            Phase::Failed
        };
        let _ = self.record(phase).await;
    }
}

#[cfg(test)]
mod tests;
