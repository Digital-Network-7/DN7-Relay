//! A dedicated, single-generation accounting owner. Business admission
//! starts only after registration. Losing the meter closes that generation.
mod account;
mod driver;
mod lease;
#[cfg(unix)]
mod policy;
#[cfg(unix)]
mod transport;
mod unused;

use crate::{
    Result,
    control::{Link, RPC_TIMEOUT, Role, Waiters},
    usage::{self, LocalBooks, Task},
};
use dn7_protocol::{
    metering::v1::{self as wire, Body, Direction, Kind, Message, Scope, TaskId},
    types::RequestId,
};
pub(crate) use lease::{Lease, revoked};
#[cfg(unix)]
pub(crate) use policy::Config;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::timeout;
use uuid::Uuid;

#[derive(Clone)]
struct Meter;
impl Role for Meter {
    type Response = Message;
    type Event = Scope;
    const PATH: &'static str = wire::CONTROL_PATH;
    const SLOT_METRIC: &'static str = "dn7_meter_slots_used";
    fn receive(
        data: &[u8],
        pending: &mut Waiters<Message>,
        events: &broadcast::Sender<Scope>,
    ) -> Result<()> {
        let message = wire::decode(Direction::Down, data)?;
        if let Body::Stop(scope) = message.body {
            events.send(scope).map_err(|_| "lost stop receiver")?;
            return Ok(());
        }
        let sender = message
            .request_id
            .and_then(|id| pending.remove(&id))
            .ok_or("unexpected accounting reply")?;
        sender
            .send(message)
            .map_err(|_| "accounting reply no longer owned")?;
        Ok(())
    }
}
fn fresh() -> RequestId {
    RequestId::try_from(Uuid::new_v4()).expect("generated UUIDv4")
}
async fn request(link: &Link<Meter>, body: Body) -> Result<Body> {
    let id = fresh();
    let query = Message {
        request_id: Some(id),
        body,
    };
    let raw = wire::encode(Direction::Up, &query)?;
    let response = link.rpc(id, raw).await.map_err(|_| "meter unavailable")?;
    if !response.is_reply_to(&query) {
        return Err("unmatched accounting reply".into());
    }
    Ok(response.body)
}

struct Intent {
    reference: String,
    id: TaskId,
    kind: Kind,
    send: oneshot::Sender<Task>,
}
#[derive(Clone)]
pub(crate) struct Client(mpsc::Sender<Intent>);

impl LocalBooks {
    /// Browser-supplied IDs and account strings never reach this method.
    /// The caller has a matching, acknowledged business grant.
    pub(crate) async fn authorize(
        &self,
        reference: &str,
        id: Uuid,
        kind: Kind,
    ) -> usage::Result<Task> {
        let Some(client) = &self.online else {
            return self.begin(reference, id);
        };
        if !self.admits() {
            return Err(usage::Error::Capacity);
        }
        let (send, receive) = oneshot::channel();
        client
            .0
            .try_send(Intent {
                reference: reference.into(),
                id: RequestId::try_from(id)
                    .map_err(|_| usage::Error::State)?
                    .into(),
                kind,
                send,
            })
            .map_err(|_| usage::Error::Unavailable)?;
        // Keep ownership of any issued grant on the controller even if
        // the SSH operation or browser disappears while waiting for it.
        let task = timeout(RPC_TIMEOUT * 2, receive)
            .await
            .map_err(|_| usage::Error::Unavailable)?
            .map_err(|_| usage::Error::Unavailable)?;
        task.lease().ok_or(usage::Error::State)?.check()?;
        Ok(task)
    }
}
#[cfg(test)]
mod tests;
