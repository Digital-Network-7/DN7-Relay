//! Single-account, single-node test authority. The transport authenticates the
//! lab client and the provisioned relay instance before entering this owner.
//! Each method is one synchronous transaction, including its deadline checks.

use std::{
    collections::HashMap,
    num::{NonZeroU16, NonZeroU32},
    time::{Duration, Instant},
};

use chrono::Utc;
use dn7_protocol::{
    ErrorCode, ErrorPayload,
    types::{RelayId, SequenceNumber, SessionId, SessionLeaseId, TerminalSize, UtcTimestamp},
    v1::{
        Correlated, Failure, Reason,
        control::{
            Accepted, HostKeyPolicy, Progress, Redeem, RelayMessage, Renewed, Revoked,
            ServerMessage, Target,
        },
        exchange::Issuance,
        http::{self, CreateSession, Issued},
        session::{SessionState, SessionTimeout},
    },
};
use ring::{digest, hmac, rand::SystemRandom};
use thiserror::Error;
use uuid::Uuid;

pub(crate) const PROFILE: &[u8] = include_bytes!(
    "../../../.deps/DN7-Core-transfer-v1/contracts/v1/fixtures/valid/request/create.json"
);
const TICKET_TTL: Duration = Duration::from_secs(30);
const SETUP_LIMIT: Duration = Duration::from_secs(20);
const CLEANUP_LIMIT: Duration = Duration::from_secs(5);
// Keep the retry window bounded even if a client continually starts new sessions.
const HISTORY_TTL: Duration = Duration::from_secs(120);
const MAX_RECORDS: usize = 1024;

/// Lab HTTP outcomes. None contain the operation key or ticket.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum IssueError {
    #[error("invalid idempotency key")]
    InvalidKey,
    #[error("session not permitted")]
    Denied,
    #[error("conflicting session intent")]
    Conflict,
    #[error("operation already exists")]
    Duplicate,
    #[error("unknown operation")]
    NotFound,
    #[error("grant unavailable")]
    Unavailable,
}

/// One lifetime of the isolated test service. There is no durable state.
pub struct Issuer {
    relay_url: String,
    relay: RelayId,
    profile: CreateSession,
    pub(crate) openssh: Option<crate::openssh::Fixture>,
    ttl_ms: Option<NonZeroU32>,
    ticket_key: hmac::Key,
    epoch: u64,
    instance: Option<Uuid>,
    records: HashMap<SessionId, Record>,
}

struct Record {
    operation: digest::Digest,
    instance: Uuid,
    terminal: TerminalSize,
    intent: Issuance,
    access: Access,
}

enum Access {
    Ticket {
        tag: hmac::Tag,
        generation: SequenceNumber,
        until: Instant,
    },
    Lease(Lease),
    // An exact retry of a lost final acknowledgment can never re-grant access.
    Finished {
        at: Instant,
        receipt: Option<(u64, Progress)>,
    },
}

struct Lease {
    id: SessionLeaseId,
    epoch: u64,
    until: Instant,
    renew_seq: SequenceNumber,
    phase_end: Instant,
    revoked: bool,
}

impl Issuer {
    /// The lease duration must fit a positive V1 millisecond field.
    pub fn new(relay_url: String, ttl: Duration) -> Self {
        Self {
            relay_url,
            relay: crate::setup::RELAY_ID.parse().expect("pinned lab relay ID"),
            openssh: None,
            profile: http::decode_request(PROFILE).expect("pinned Core request fixture"),
            ttl_ms: u32::try_from(ttl.as_millis())
                .ok()
                .and_then(NonZeroU32::new),
            ticket_key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                .expect("lab ticket key generation"),
            epoch: 0,
            instance: None,
            records: HashMap::new(),
        }
    }

    /// Called only after the lab has verified both the certificate and instance.
    /// Fresh channels may consume pending tickets for the same instance only.
    pub fn bind(&mut self, instance: Uuid) -> u64 {
        let now = Instant::now();
        for record in self.records.values_mut() {
            if record.instance != instance || matches!(record.access, Access::Lease(_)) {
                let _ = record.cancel(now);
            }
        }
        self.epoch = self.epoch.checked_add(1).expect("control epochs exhausted");
        self.instance = Some(instance);
        self.epoch
    }

    pub fn current_epoch(&self) -> Option<u64> {
        self.instance.map(|_| self.epoch)
    }

    /// A delayed socket exit must not disconnect the replacement channel.
    pub fn disconnect(&mut self, epoch: u64) {
        if self.current_epoch() != Some(epoch) {
            return;
        }
        self.instance = None;
        let now = Instant::now();
        for record in self.records.values_mut() {
            if matches!(record.access, Access::Lease(_)) {
                let _ = record.cancel(now);
            }
        }
    }

    fn authorize(&self, request: &CreateSession) -> Result<Uuid, IssueError> {
        if request.device_id != self.profile.device_id
            || request.identity_id != self.profile.identity_id
            || request.purpose != self.profile.purpose
        {
            return Err(IssueError::Denied);
        }
        self.ttl_ms.ok_or(IssueError::Unavailable)?;
        self.instance.ok_or(IssueError::Unavailable)
    }

    // The lab has one authenticated account and one login context. Store only
    // digests of operation keys, with a bounded scan on HTTP requests.
    fn lookup(&self, op: &digest::Digest) -> Option<&Record> {
        self.records
            .values()
            .find(|record| record.operation.as_ref() == op.as_ref())
    }

    fn ticket(
        &self,
        id: SessionId,
        now: Instant,
    ) -> Result<(Issued, hmac::Tag, Instant), IssueError> {
        let until = now.checked_add(TICKET_TTL).ok_or(IssueError::Unavailable)?;
        let expires_at =
            UtcTimestamp::from_unix_millis((Utc::now() + TICKET_TTL).timestamp_millis())
                .map_err(|_| IssueError::Unavailable)?;
        // Independent random values, never derived from the session or operation key.
        let secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let tag = hmac::sign(&self.ticket_key, secret.as_bytes());
        let issued = Issued {
            session_id: id,
            relay_url: self.relay_url.clone(),
            ticket: secret.parse().map_err(|_| IssueError::Unavailable)?,
            expires_at,
        };
        // Validate the configured URL before committing the intent or rotating a ticket.
        http::encode_issued(&issued).map_err(|_| IssueError::Unavailable)?;
        Ok((issued, tag, until))
    }

    /// Duplicate submissions never mint a second session or disclose a secret.
    pub fn issue(
        &mut self,
        key: &str,
        request: CreateSession,
        now: Instant,
    ) -> Result<Issued, IssueError> {
        self.sweep(now);
        let operation = operation(key)?;
        if let Some(record) = self.lookup(&operation) {
            record
                .intent
                .status(&request)
                .map_err(|_| IssueError::Conflict)?;
            return Err(IssueError::Duplicate);
        }
        let instance = self.authorize(&request)?;
        let id = SessionId::try_from(Uuid::new_v4()).map_err(|_| IssueError::Unavailable)?;
        if self.records.len() >= MAX_RECORDS || self.records.contains_key(&id) {
            return Err(IssueError::Unavailable);
        }
        let (issued, tag, until) = self.ticket(id, now)?;
        self.records.insert(
            id,
            Record {
                operation,
                instance,
                terminal: request.terminal,
                intent: Issuance::new(request, id, self.relay),
                access: Access::Ticket {
                    tag,
                    generation: SequenceNumber::new(1),
                    until,
                },
            },
        );
        Ok(issued)
    }

    /// Recover a lost HTTP result without exposing the original ticket.
    pub fn status(
        &mut self,
        key: &str,
        request: &CreateSession,
        now: Instant,
    ) -> Result<(SessionId, SessionState, SequenceNumber), IssueError> {
        self.sweep(now);
        self.lookup(&operation(key)?)
            .ok_or(IssueError::NotFound)?
            .intent
            .status(request)
            .map_err(|_| IssueError::Conflict)
    }

    /// Compare and replace a pending grant after rechecking its assignment.
    pub fn replace_ticket(
        &mut self,
        key: &str,
        request: &CreateSession,
        expected: SequenceNumber,
        now: Instant,
    ) -> Result<Issued, IssueError> {
        let (id, state, generation) = self.status(key, request, now)?;
        let instance = self.authorize(request)?;
        if state != SessionState::Issued
            || generation != expected
            || self.records[&id].instance != instance
        {
            return Err(IssueError::Unavailable);
        }
        let (issued, tag, until) = self.ticket(id, now)?;
        let record = self.records.get_mut(&id).ok_or(IssueError::NotFound)?;
        let generation = record
            .intent
            .replace_ticket(request, expected)
            .map_err(|_| IssueError::Unavailable)?;
        record.access = Access::Ticket {
            tag,
            generation,
            until,
        };
        Ok(issued)
    }

    /// Always correlate denials on this control channel. A bad ticket or stale
    /// request has no effect on the other sessions using the channel.
    pub fn handle(&mut self, epoch: u64, msg: RelayMessage, now: Instant) -> ServerMessage {
        let (request_id, id) = match &msg {
            RelayMessage::Redeem(m) => (m.request_id, m.payload.session_id),
            RelayMessage::Progress(m) => (m.request_id, m.payload.session_id),
            RelayMessage::Renew(m) => (m.request_id, m.payload.session_id),
        };
        let reject = |code| {
            ServerMessage::Error(Failure {
                request_id: Some(request_id),
                payload: ErrorPayload::new(code, false, false),
            })
        };
        let denied = || reject(ErrorCode::AuthInvalidGrant);
        if self.current_epoch() != Some(epoch) {
            return denied();
        }
        let Some(record) = self.records.get_mut(&id) else {
            return denied();
        };
        if Some(record.instance) != self.instance {
            return denied();
        }
        record.expire(now);
        let Some(ttl) = self.ttl_ms else {
            return denied();
        };
        match msg {
            RelayMessage::Redeem(m) => {
                let Some(lease_id) =
                    record.redeem(&m.payload, self.relay, epoch, &self.ticket_key, ttl, now)
                else {
                    return denied();
                };
                ServerMessage::Accepted(Box::new(Correlated {
                    request_id,
                    payload: Accepted {
                        session_id: id,
                        device_id: self.profile.device_id,
                        identity_id: self.profile.identity_id,
                        purpose: self.profile.purpose,
                        terminal: record.terminal,
                        target: self.openssh.as_ref().map_or_else(
                            || Target::PublicSsh {
                                host: "host.example.invalid".into(),
                                port: NonZeroU16::new(22).expect("nonzero test port"),
                            },
                            crate::openssh::Fixture::target,
                        ),
                        config_version: SequenceNumber::new(1),
                        host_key_policy: self.openssh.as_ref().map_or_else(
                            || HostKeyPolicy::Pinned {
                                algorithm: "ssh-ed25519".into(),
                                fingerprint: "SHA256:EXAMPLE_ONLY".into(),
                            },
                            crate::openssh::Fixture::pin,
                        ),
                        budget_ref: "lab-budget".into(),
                        session_lease_id: lease_id,
                        lease_ttl_ms: ttl,
                    },
                }))
            }
            RelayMessage::Progress(m) => {
                let report = m.payload;
                match &record.access {
                    Access::Finished {
                        receipt: Some(last),
                        ..
                    } if *last == (epoch, report) => {
                        return ServerMessage::Progressed(m);
                    }
                    Access::Lease(lease)
                        if (epoch, report.session_lease_id) == (lease.epoch, lease.id) => {}
                    _ => return denied(),
                }
                let previous = record.intent.session().state();
                if record.intent.report(self.relay, &report).is_err() {
                    return reject(ErrorCode::ProtocolInvalidState);
                }
                record.commit(previous, now, Some((epoch, report)));
                ServerMessage::Progressed(m)
            }
            RelayMessage::Renew(m) => {
                let req = m.payload;
                let Access::Lease(lease) = &mut record.access else {
                    return denied();
                };
                if (epoch, req.session_lease_id) != (lease.epoch, lease.id)
                    || !record.intent.session().can_renew()
                {
                    return denied();
                }
                let Some(lease_ttl_ms) = lease.renew(req.renew_seq, ttl, now) else {
                    return denied();
                };
                ServerMessage::Renewed(Correlated {
                    request_id,
                    payload: Renewed {
                        session_id: id,
                        session_lease_id: lease.id,
                        renew_seq: req.renew_seq,
                        lease_ttl_ms,
                    },
                })
            }
        }
    }

    /// Cancel both unredeemed and active sessions. Only a live grant needs a push.
    pub fn cancel(&mut self, id: SessionId) -> Option<ServerMessage> {
        let (epoch, session_lease_id) = self.records.get_mut(&id)?.cancel(Instant::now())?;
        (self.current_epoch() == Some(epoch)).then_some(ServerMessage::Revoked(Revoked {
            session_id: id,
            session_lease_id,
            reason: Reason::Revoked,
        }))
    }

    /// Remove only terminal history older than the lab's retry window.
    pub fn sweep(&mut self, now: Instant) {
        self.records.retain(|_, record| {
            record.expire(now);
            !matches!(record.access, Access::Finished { at, .. } if now.saturating_duration_since(at) >= HISTORY_TTL)
        });
    }
}

fn operation(key: &str) -> Result<digest::Digest, IssueError> {
    if key.is_empty() || key.len() > 128 || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(IssueError::InvalidKey);
    }
    Ok(digest::digest(&digest::SHA256, key.as_bytes()))
}

fn duration(ttl: NonZeroU32) -> Duration {
    Duration::from_millis(ttl.get().into())
}

impl Lease {
    fn renew(&mut self, seq: SequenceNumber, ttl: NonZeroU32, now: Instant) -> Option<NonZeroU32> {
        if seq.get() == 0 || seq < self.renew_seq {
            return None;
        }
        if seq == self.renew_seq {
            // Floor the remainder. A sub-millisecond remainder grants nothing.
            let left = self.until.checked_duration_since(now)?.as_millis();
            return NonZeroU32::new(u32::try_from(left).ok()?).filter(|left| *left <= ttl);
        }
        self.until = now.checked_add(duration(ttl))?;
        self.renew_seq = seq;
        Some(ttl)
    }
}

impl Record {
    fn redeem(
        &mut self,
        request: &Redeem,
        relay: RelayId,
        epoch: u64,
        key: &hmac::Key,
        ttl: NonZeroU32,
        now: Instant,
    ) -> Option<SessionLeaseId> {
        let Access::Ticket {
            tag, generation, ..
        } = self.access
        else {
            return None;
        };
        hmac::verify(key, request.ticket.expose_secret().as_bytes(), tag.as_ref()).ok()?;
        let id = SessionLeaseId::try_from(Uuid::new_v4()).ok()?;
        let lease = Lease {
            id,
            epoch,
            until: now.checked_add(duration(ttl))?,
            renew_seq: SequenceNumber::new(0),
            phase_end: now.checked_add(SETUP_LIMIT)?,
            revoked: false,
        };
        self.intent.redeem(request, generation, relay, id).ok()?;
        self.access = Access::Lease(lease);
        Some(id)
    }

    fn cancel(&mut self, now: Instant) -> Option<(u64, SessionLeaseId)> {
        self.expire(now);
        // A cancelled ready session remains Closing until the final report or
        // cleanup deadline. Do not enqueue the same revocation on each DELETE.
        let notify = match &mut self.access {
            Access::Lease(lease) if !lease.revoked => {
                lease.revoked = true;
                Some((lease.epoch, lease.id))
            }
            _ => None,
        };
        let previous = self.intent.session().state();
        self.intent.cancel();
        self.commit(previous, now, None);
        notify
    }

    fn commit(&mut self, previous: SessionState, now: Instant, receipt: Option<(u64, Progress)>) {
        if self.intent.take_cleanup() {
            self.access = Access::Finished { at: now, receipt };
        } else if previous != SessionState::Closing
            && self.intent.session().state() == SessionState::Closing
            && let Access::Lease(lease) = &mut self.access
        {
            lease.phase_end = now.checked_add(CLEANUP_LIMIT).unwrap_or(now);
        }
    }

    fn expire(&mut self, now: Instant) {
        use SessionState::{Attaching, Closing, Connecting};
        let state = self.intent.session().state();
        let (deadline, reason) = match &self.access {
            Access::Finished { .. } => return,
            Access::Ticket { until, .. } => (*until, SessionTimeout::Ticket),
            Access::Lease(lease) => match state {
                Attaching | Connecting if lease.phase_end < lease.until => {
                    (lease.phase_end, SessionTimeout::Establishment)
                }
                Closing if lease.phase_end < lease.until => {
                    (lease.phase_end, SessionTimeout::Cleanup)
                }
                _ => (lease.until, SessionTimeout::Lease),
            },
        };
        if now >= deadline {
            self.intent.timeout(reason);
            self.commit(state, deadline, None);
        }
    }
}

#[cfg(test)]
mod tests;
