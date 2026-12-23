use super::*;
use crate::{control, ws};
use tokio::{net::TcpStream, sync::watch};
use tokio_rustls::client::TlsStream;

impl Config {
    async fn connect(&self) -> Result<ws::Socket<TlsStream<TcpStream>>> {
        let addr = self.address;
        let tcp = TcpStream::connect(addr).await?;
        let stream = self.tls.connect(addr.ip().into(), tcp).await?;
        let peer = stream.get_ref().1;
        if peer.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            || peer.peer_certificates() != Some(std::slice::from_ref(&self.pin))
        {
            return Err("unapproved metering controller".into());
        }
        Ok(ws::control(stream, &format!("wss://{addr}{}", Meter::PATH), Meter::PATH).await?)
    }
    /// Single boot, single authenticated owner. Never migrate old work to
    /// another link, or restart admission without application authorization.
    pub(crate) async fn run<F, W>(self, work: F) -> Result<()>
    where
        F: FnOnce(LocalBooks) -> W,
        W: Future<Output = Result<()>>,
    {
        let socket = timeout(RPC_TIMEOUT, self.connect()).await??;
        let (tx, mut rx) = watch::channel(None::<Link<Meter>>);
        let service = async {
            rx.changed().await?;
            let link = rx.borrow().clone().ok_or("meter unavailable")?;
            let events = link.subscribe();
            let Body::Ready(control) = request(&link, Body::Open(self.request)).await? else {
                return Err("meter registration failed".into());
            };
            let pool = LocalBooks::managed(*control.instance_id.value().as_uuid(), self.node)?;
            let (controller, books) = driver::Controller::new(link, control, events, pool);
            let (end, shutdown) = oneshot::channel();
            let run = controller.run(shutdown);
            tokio::pin!(run);
            let finished = tokio::select! {
                biased;
                result=&mut run=>{result?;return Err("meter stopped early".into())},
                result=work(books)=>result
            };
            // Business owners have stopped. Bound only the last reports and
            // releases here. A timeout cannot silently refund unused credit.
            let _ = end.send(());
            timeout(RPC_TIMEOUT * 2, run).await??;
            finished
        };
        tokio::select! {
            biased;
            _=self.valid.expired()=>Err("meter identity expired".into()),
            _=control::drive(socket,&tx)=>Err("meter transport lost".into()),
            done=service=>done,
        }
    }
}
