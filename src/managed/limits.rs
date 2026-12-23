//! A single, explicit lab allocation in a private admission file. Never
//! derive an allowance from client input or an account's display plan.
use super::{Deserialize, DeviceId, Entry, HashMap, Result};
use crate::usage::{
    LocalBooks,
    pacing::{Node, Rate, Share},
};
use std::{collections::HashSet, num::NonZeroU32, time::Duration};
use tokio::time::Instant;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Simulation {
    lifetime_ms: NonZeroU32,
    period: u64,
    node_bps: u64,
    node_burst_bytes: u64,
    forwarding_bytes: u64,
    #[serde(deserialize_with = "crate::config::objects")]
    shares: Vec<Allocation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Allocation {
    budget_ref: String,
    allocation_id: String,
    priority: u8,
    bps: u64,
    burst_bytes: u64,
    high_bytes: u64,
    #[serde(default, deserialize_with = "crate::config::optional")]
    overage: Option<Reduced>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reduced {
    bps: u64,
    burst_bytes: u64,
}
impl Simulation {
    pub(super) fn books(
        self,
        instance: Uuid,
        entries: &HashMap<DeviceId, Entry>,
    ) -> Result<LocalBooks> {
        let mut needed: HashSet<_> = entries
            .values()
            .map(|entry| entry.binding.budget_ref.as_str())
            .collect();
        if needed.len() != self.shares.len() {
            return Err("expected one share per authorized budget".into());
        }
        let node = Node {
            rate: Rate::new(self.node_bps, self.node_burst_bytes)?,
            forwarding_bytes: self.forwarding_bytes,
            expires: Instant::now() + Duration::from_millis(self.lifetime_ms.get().into()),
        };
        let mut shares = Vec::with_capacity(self.shares.len());
        for a in self.shares {
            let id = Uuid::parse_str(&a.allocation_id)?;
            if id.get_version_num() != 4
                || id.get_variant() != uuid::Variant::RFC4122
                || id.to_string() != a.allocation_id
                || !needed.remove(a.budget_ref.as_str())
            {
                return Err("invalid or unbound share".into());
            }
            let share = Share {
                allocation: id,
                period: self.period,
                priority: a.priority,
                rate: Rate::new(a.bps, a.burst_bytes)?,
                high_bytes: a.high_bytes,
                overage: a
                    .overage
                    .map(|v| Rate::new(v.bps, v.burst_bytes))
                    .transpose()?,
            };
            shares.push((a.budget_ref, share))
        }
        Ok(LocalBooks::provisioned(instance, node, shares)?)
    }
}
