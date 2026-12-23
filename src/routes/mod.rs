//! Relay leg of the private Agent standby protocol. No payload channel,
//! destination, shell, or command is available on this role.
mod policy;
#[cfg(test)]
mod tests;
use self::policy::{Admission, Peer};
use crate::{
    Result,
    control::{Link, RPC_TIMEOUT, Role, Waiters},
    managed,
    runtime::{self, Context, Service, Transport},
    ws,
};
use dn7_protocol::{
    route::v1::{self as wire, Body, Direction, Lease, Message, Proof, Route},
    types::RequestId,
};
use futures_util::{SinkExt, StreamExt, stream::FuturesUnordered};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::broadcast,
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::Message as Frame;
use uuid::Uuid;

#[derive(Clone)]
struct Routes;
impl Role for Routes {
    type Response = Message;
    type Event = Route;
    const PATH: &'static str = wire::CONTROL_PATH;
    const SLOT_METRIC: &'static str = "dn7_standby_slots_used";
    fn receive(
        data: &[u8],
        pending: &mut Waiters<Message>,
        events: &broadcast::Sender<Route>,
    ) -> Result<()> {
        let msg = wire::decode(Direction::RelayDown, data)?;
        if let Body::Stop(route) = msg.body {
            let _ = events.send(route);
        } else if let Some(reply) = msg.request_id.and_then(|id| pending.remove(&id)) {
            let _ = reply.send(msg);
        }
        Ok(())
    }
}

fn fresh() -> RequestId {
    RequestId::try_from(Uuid::new_v4()).expect("generated UUIDv4")
}

async fn exchange(link: &Link<Routes>, id: RequestId, body: Body) -> Option<Body> {
    let sent = Message {
        request_id: Some(id),
        body,
    };
    let raw = wire::encode(Direction::RelayUp, &sent).ok()?;
    let answer = link.rpc(id, raw).await.ok()?;
    answer.is_reply_to(&sent).then_some(answer.body)
}

impl Service for Admission {
    type Control = Routes;
    type Policy = ();
    async fn serve(self, io: Transport, ctx: Context<Routes, ()>) {
        let Some(peer) = io
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| self.peer(chain))
        else {
            return;
        };
        let handshake = async {
            let mut socket = ws::standby(io, &ctx.expected).await.ok()?;
            let Frame::Text(bytes) = socket.next().await?.ok()? else {
                return None;
            };
            let msg = wire::decode(Direction::StandbyUp, bytes.as_bytes()).ok()?;
            let Body::Open(open) = msg.body else {
                return None;
            };
            Some((socket, msg.request_id?, open))
        };
        let Ok(Some((socket, id, open))) = (tokio::select! {
            biased;
            _=ctx.drain.started()=>return,
            _=ctx.link.closed()=>return,
            _=peer.valid.expired()=>return,
            v=timeout(RPC_TIMEOUT,handshake)=>v,
        }) else {
            return;
        };
        if !self.permits(peer, open.route) {
            return;
        }
        serve_standby(socket, ctx, peer, id, open).await;
    }
}

type Socket<S> = tokio_tungstenite::WebSocketStream<S>;

async fn serve_standby<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: Socket<S>,
    ctx: Context<Routes, ()>,
    peer: Peer,
    id: RequestId,
    open: wire::Open,
) {
    let route = open.route;
    let mut events = ctx.link.subscribe();
    let epoch = Instant::now();
    if ctx.drain.is_draining() || !peer.valid.live() || !ctx.link.alive() {
        return;
    }
    // The pending request is tied to this generation, and will never be
    // replayed on a replacement transport. A denied duplicate must not emit
    // Lost for a legitimate, already-established route of the same ID.
    let grant = {
        let exchange = exchange(&ctx.link, fresh(), Body::Redeem(open));
        let drain = ctx.drain.started();
        let expiry = peer.valid.expired();
        tokio::pin!(exchange, drain, expiry);
        loop {
            tokio::select! {
                biased;
                _=&mut drain=>return,
                _=&mut expiry=>return,
                _=ctx.link.closed()=>return,
                _=sleep_until(epoch+RPC_TIMEOUT)=>return,
                event=events.recv()=>match event{
                    Ok(other) if other!=route=>(),
                    _=>return,
                },
                // Standby is strictly request / reply before the proof.
                // An early frame or peer close cannot hold a pending slot.
                _=socket.next()=>return,
                answer=&mut exchange=>match answer {
                    Some(Body::Granted(grant))=>break grant,
                    _=>return,
                },
            }
        }
    };
    if let Ok(lease) = Lease::new(route, grant.ttl_ms, Duration::ZERO, epoch.elapsed()) {
        let proof = Proof {
            route,
            challenge: grant.challenge,
        };
        let session = Session {
            ctx: &ctx,
            peer,
            events,
            epoch,
            lease,
        };
        session.guard(heartbeat(socket, id, proof)).await;
    }
    if ctx.link.alive() {
        let lost = Message {
            request_id: None,
            body: Body::Lost(route),
        };
        if let Ok(data) = wire::encode(Direction::RelayUp, &lost) {
            ctx.link.notify(data).await;
        }
    }
}

struct Session<'a> {
    ctx: &'a Context<Routes, ()>,
    peer: Peer,
    events: broadcast::Receiver<Route>,
    epoch: Instant,
    lease: Lease,
}
impl Session<'_> {
    /// The reader, renewals and mandatory termination signals are polled
    /// independently of a blocked handshake reply or heartbeat write.
    async fn guard(mut self, work: impl Future<Output = Option<()>>) {
        let mut renewals = FuturesUnordered::new();
        let drain = self.ctx.drain.started();
        let expired = self.peer.valid.expired();
        tokio::pin!(work, drain, expired);
        loop {
            if !self.peer.valid.live()
                || self.ctx.drain.is_draining()
                || !self.ctx.link.alive()
                || self.lease.check(self.epoch.elapsed()).is_err()
            {
                return;
            }
            let expires = self.epoch + self.lease.expires();
            let renew = self.epoch + self.lease.renew_at();
            tokio::select! {
                biased;
                _=&mut drain=>return,
                _=&mut expired=>return,
                _=self.ctx.link.closed()=>return,
                event=self.events.recv()=>match event{
                    Ok(stopped) if stopped!=self.lease.route()=>(),
                    _=>return,
                },
                _=sleep_until(expires)=>return,
                Some((id,reply))=renewals.next(),if !renewals.is_empty()=>{
                    let Some(Body::Renewed(reply))=reply else{return};
                    if self.lease.accept(id,reply,self.epoch.elapsed()).is_err(){return}
                }
                _=sleep_until(renew),if renewals.is_empty()=>{
                    let id=fresh();
                    let Ok(request)=self.lease.begin(id,self.epoch.elapsed()) else{return};
                    let link=self.ctx.link.clone();
                    renewals.push(async move{(id,exchange(&link,id,Body::Renew(request)).await)});
                }
                _=std::future::poll_fn(|cx|{
                    if Instant::now()>=expires || !self.peer.valid.live() || !self.ctx.link.alive() || self.ctx.drain.is_draining(){
                        return std::task::Poll::Ready(None)
                    }
                    work.as_mut().poll(cx)
                })=>return,
            }
        }
    }
}

const PING: Duration = Duration::from_secs(10);
async fn heartbeat<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: Socket<S>,
    id: RequestId,
    proof: Proof,
) -> Option<()> {
    let answer = Message {
        request_id: Some(id),
        body: Body::Accepted(proof),
    };
    let raw = wire::encode(Direction::StandbyDown, &answer).ok()?;
    let frame = Frame::Text(String::from_utf8(raw).ok()?.into());
    timeout(RPC_TIMEOUT, socket.send(frame)).await.ok()?.ok()?;
    // Accept only control frames after the single proof. A peer's own
    // ping traffic is not evidence it is receiving this connection's pings.
    let mut next = Instant::now() + PING;
    let mut outstanding = None;
    loop {
        tokio::select! {
            biased;
            _=sleep_until(next)=>{
                if outstanding.is_some(){return None}
                let nonce=bytes::Bytes::copy_from_slice(Uuid::new_v4().as_bytes());
                timeout(RPC_TIMEOUT,socket.send(Frame::Ping(nonce.clone()))).await.ok()?.ok()?;
                outstanding=Some(nonce);
                next=Instant::now()+PING;
            }
            frame=socket.next()=>match frame?.ok()?{
                Frame::Pong(data) if outstanding.as_ref()==Some(&data)=>outstanding=None,
                Frame::Pong(_)=>(),
                Frame::Ping(_)=>timeout(RPC_TIMEOUT,socket.flush()).await.ok()?.ok()?,
                Frame::Close(_)=>{
                    let _=timeout(RPC_TIMEOUT,socket.flush()).await;
                    return Some(());
                }
                _=>return None,
            }
        }
    }
}

pub async fn run(directory: &Path) -> Result<()> {
    let (listeners, identity, admission) = policy::load(directory)?;
    managed::claim(directory)?;
    let valid = admission.valid;
    tokio::select! {
        biased;
        _=valid.expired()=>Err("standby identity expired".into()),
        r=runtime::run_listeners(listeners,identity,admission)=>r,
    }
}
