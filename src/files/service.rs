//! A single transfer owner binds a control generation, an HTTPS exchange,
//! an independent SSH connection and an accounting task.
use super::{
    Fault, Outcome,
    authority::{Authority, Files, Progress},
    http::{Action, Exchange},
    sftp::{FileSession, Publication, Upload},
};
use crate::{
    control::RPC_TIMEOUT,
    managed::FileNode,
    runtime::{self, Context, Service, Transport},
    tls::Identity,
    usage::{Direction, Task, pacing::Traffic},
};
use dn7_protocol::transfer::v1::{self as wire, Operation, Phase};
use std::{path::Path, time::Duration};
use tokio::{
    task::yield_now,
    time::{Instant, timeout, timeout_at},
};

pub async fn run(directory: &Path) -> crate::Result<()> {
    run_authorized(directory, None).await
}
pub async fn run_authorized(directory: &Path, metering: Option<&Path>) -> crate::Result<()> {
    use crate::metering::Config;
    let (settings, policy) = FileNode::load(directory, metering.is_some())?;
    let identity = Identity::load(directory)?;
    let config = metering
        .map(|path| Config::load(path, directory, &settings, policy.node.instance()))
        .transpose()?;
    policy.node.claim()?;
    let original = policy.node.books();
    let start = |books| runtime::run_service(settings, identity, policy, books);
    match config {
        Some(meter) => meter
            .run(start)
            .await
            .map_err(|_| crate::managed::MeteredServiceStopped.into()),
        None => start(original).await,
    }
}

impl Service for FileNode {
    type Control = Files;
    type Policy = runtime::Browser;
    async fn serve(self, io: Transport, ctx: Context<Files>) {
        let mut web = Exchange::new(io, ctx.policy.origin.clone());
        let result = exchange(&self, &ctx, &mut web).await;
        let _ = timeout(RPC_TIMEOUT, web.finish(result)).await;
    }
}

async fn exchange(
    policy: &FileNode,
    ctx: &Context<Files>,
    web: &mut Exchange<Transport>,
) -> Outcome<()> {
    let opening = async {
        let action = timeout(RPC_TIMEOUT, web.request(&ctx.expected))
            .await
            .map_err(|_| Fault::Invalid)??;
        match action {
            Action::Options => {
                web.options().await?;
                Ok::<_, Fault>(None)
            }
            Action::Transfer { request, length } => {
                let deadline = Instant::now() + Duration::from_secs(20);
                let (control, progress) = Authority::redeem(&ctx.link, request).await?;
                Ok(Some((control, progress, length, deadline)))
            }
        }
    };
    let Some((control, mut progress, length, deadline)) = tokio::select! {
        biased;
        _=ctx.drain.started()=>return Err(Fault::Unavailable),
        _=ctx.link.closed()=>return Err(Fault::Unavailable),
        v=opening=>v,
    }?
    else {
        return Ok(());
    };
    let result = tokio::select! {
        biased;
        _=ctx.policy.books.expired()=>Err(Fault::Unavailable),
        result=control.guard(
            &ctx.drain,
            transfer(policy, ctx, web, &mut progress, length, deadline),
        )=>result,
    };
    finish_transfer(web, &mut progress, result).await
}

// All SSH and payload work has stopped. Publish only the acknowledged
// status of this upload, once, without opening another target operation.
pub(super) async fn finish_transfer<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    web: &mut Exchange<S>,
    progress: &mut Progress,
    result: Outcome<()>,
) -> Outcome<()> {
    let result = progress.resolve(result);
    if result.is_err() {
        progress.stop().await;
    }
    result?;
    if progress.grant.operation == Operation::Upload {
        let status = wire::encode(&progress.status()).map_err(|_| Fault::Failed)?;
        web.json(progress.grant.transfer_id, &status).await?;
    }
    Ok(())
}

async fn transfer(
    policy: &FileNode,
    ctx: &Context<Files>,
    web: &mut Exchange<Transport>,
    log: &mut Progress,
    length: Option<u64>,
    deadline: Instant,
) -> Outcome<()> {
    let bound = policy.bind(&log.grant).ok_or(Fault::Denied)?;
    let operation = log.grant.operation;
    if operation == Operation::Upload && length != Some(log.grant.max_bytes.get()) {
        return Err(Fault::Denied);
    }
    log.record(Phase::Streaming).await?;
    use dn7_protocol::metering::v1::Kind;
    let task = match operation {
        Operation::List => None,
        op => Some(
            ctx.policy
                .books
                .authorize(
                    &log.grant.budget_ref,
                    *log.grant.transfer_id.value().as_uuid(),
                    if op == Operation::Download {
                        Kind::Download
                    } else {
                        Kind::Upload
                    },
                )
                .await?,
        ),
    };
    if let Some(task) = &task
        && operation == Operation::Upload
        && log.grant.max_bytes.get() != 0
    {
        task.check_payload()?;
    }
    let lease = task.as_ref().and_then(Task::lease);
    let work = async {
        // Re-enter the owner's select loop after each authority transition.
        yield_now().await;
        let setup = async {
            let connection = bound.connect().await.map_err(|_| Fault::Failed)?;
            yield_now().await;
            let stream = connection.sftp().await.map_err(|_| Fault::Failed)?;
            let files = FileSession::new(stream, bound.root, log.grant.clone()).await?;
            Ok::<_, Fault>((connection, files))
        };
        let (_connection, files) = timeout_at(deadline, setup)
            .await
            .map_err(|_| Fault::Failed)??;
        yield_now().await;
        if Instant::now() >= deadline {
            return Err(Fault::Failed);
        }
        match operation {
            Operation::List => {
                let listing = timeout(Duration::from_secs(30), files.list())
                    .await
                    .map_err(|_| Fault::Failed)??;
                let data = wire::encode(&listing).map_err(|_| Fault::Failed)?;
                yield_now().await;
                web.json(log.grant.transfer_id, &data).await?;
                log.record(Phase::Succeeded).await?;
            }
            Operation::Download => {
                download(files, web, log, task.as_ref().ok_or(Fault::Unavailable)?).await?
            }
            Operation::Upload => {
                upload(files, web, log, task.as_ref().ok_or(Fault::Unavailable)?).await?
            }
        }
        Ok(())
    };
    tokio::select! {
        biased;
        _=crate::metering::revoked(lease.as_ref())=>Err(Fault::Unavailable),
        result=work=>result
    }
}

async fn download(
    files: FileSession,
    web: &mut Exchange<Transport>,
    log: &mut Progress,
    task: &Task,
) -> Outcome<()> {
    let mut file = files.download().await?;
    let size = file.size();
    if size == 0 {
        file.finish().await?;
        yield_now().await;
        web.download(log.grant.transfer_id, 0).await?;
    } else {
        // Check before reading payload, then obtain the actual reservation
        // before committing HTTP success. Other writers may race this check.
        task.check_payload()?;
        loop {
            yield_now().await;
            let block = file.read(file.block_limit()).await?;
            let n = block.len();
            if log.confirmed + n as u64 == size {
                file.finish().await?;
                send_block(web, task, log, &block, size).await?;
                break;
            }
            send_block(web, task, log, &block, size).await?;
            log.checkpoint().await?;
        }
    }
    log.record(Phase::Succeeded).await?;
    Ok(())
}

async fn send_block(
    web: &mut Exchange<Transport>,
    task: &Task,
    log: &mut Progress,
    mut data: &[u8],
    size: u64,
) -> Outcome<()> {
    while !data.is_empty() {
        yield_now().await;
        let mut charge = task
            .schedule(Direction::Download, Traffic::File, data.len())
            .await?;
        let (part, remaining) = data.split_at(charge.bytes());
        if log.confirmed == 0 {
            // Header failure drops an unstarted reservation. Only binary
            // payload is metered, even on cancellation or revocation.
            web.download(log.grant.transfer_id, size).await?;
        }
        charge.start()?;
        web.send(part).await?;
        charge.confirm_all()?;
        log.confirmed += part.len() as u64;
        data = remaining;
        if !data.is_empty() {
            log.checkpoint().await?;
        }
    }
    Ok(())
}

async fn stage(
    file: &mut Upload,
    web: &mut Exchange<Transport>,
    log: &mut Progress,
    task: &Task,
) -> Outcome<()> {
    let total = log.grant.max_bytes.get();
    while log.confirmed < total {
        let n = (total - log.confirmed).min(file.block_limit() as u64) as usize;
        let data = web.block(n).await?;
        let mut offset = 0;
        while offset < n {
            yield_now().await;
            let mut charge = task
                .schedule(Direction::Upload, Traffic::File, n - offset)
                .await
                .map_err(|e| match e {
                    crate::usage::Error::Capacity => Fault::AtCapacity,
                    other => other.into(),
                })?;
            let len = charge.bytes();
            let part = data[offset..offset + len].to_vec();
            charge.start()?;
            file.write(part).await?;
            charge.confirm_all()?;
            log.confirmed += len as u64;
            offset += len;
            log.checkpoint().await?;
        }
    }
    yield_now().await;
    file.stage().await?;
    Ok(())
}

async fn upload(
    files: FileSession,
    web: &mut Exchange<Transport>,
    log: &mut Progress,
    task: &Task,
) -> Outcome<()> {
    // A lost OPEN can leave a private staging entry, even before the first write.
    let mut file = files.upload_tracked(&mut log.cleanup).await?;
    if let Err(fault) = stage(&mut file, web, log, task).await {
        // Refusal to forward another payload byte does not itself revoke
        // ownership. Yield to both guards before unlinking the staged file
        // on this connection. Never reconnect or cross a lost checkpoint.
        if matches!(fault, Fault::Failed | Fault::AtCapacity) {
            log.cleanup_if_authorized(file.cleanup()).await;
        }
        return Err(fault);
    }
    commit(file, log).await
}

pub(super) async fn commit(mut file: Upload, log: &mut Progress) -> Outcome<()> {
    let ack = log.record(Phase::Committing).await?;
    yield_now().await;
    let phase = match file.publish(&ack).await {
        Ok(Publication::Published) => Phase::Succeeded,
        Ok(Publication::Refused) => Phase::Failed,
        Ok(Publication::Uncertain) => Phase::Uncertain,
        Err(_) if file.not_sent() => Phase::Failed,
        Err(error) => return Err(error.into()),
    };
    if phase != Phase::Uncertain {
        log.cleanup_if_authorized(file.cleanup()).await;
    }
    log.record(phase).await?;
    Ok(())
}
