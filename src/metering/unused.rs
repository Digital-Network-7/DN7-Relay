//! A grant received after its deadline or in conflict with a draining
//! share remains in Server's journal. Close only the exact new task. Never
//! let a late grant replace the previous ledger or authorize a write.
use super::{Meter, request, wire};
use crate::{Result, control::Link};
use dn7_protocol::types::{ByteCount, SequenceNumber};
use wire::{Body, Granted, Report, Return, Task};

pub(super) async fn reconcile(link: &Link<Meter>, g: Granted) -> Result<Body> {
    let zero = ByteCount::new(0);
    let scope = g.allocation.scope;
    let report = Report {
        task: Task {
            scope,
            kind: g.kind,
            task_id: g.task_id,
        },
        sequence: SequenceNumber::new(1),
        up: zero,
        down: zero,
        high: zero,
        final_report: true,
        unknown_up: zero,
        unknown_down: zero,
        unknown_high: zero,
    };
    let reply = request(link, Body::Report(report)).await?;
    if !matches!(reply, Body::Recorded(_)) {
        return Ok(reply);
    }
    // Server validates the task count and reserved balance itself.
    request(
        link,
        Body::Return(Return {
            scope,
            task_count: 1,
            up: zero,
            down: zero,
            high: zero,
            unused_high: g.allocation.high_bytes,
        }),
    )
    .await
}
