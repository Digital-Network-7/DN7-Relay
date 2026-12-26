//! A private in-memory SFTP peer injects failures after the real transfer
//! machine has acknowledged intent. Observe requests as well as final reports.
use super::*;
use crate::files::{http::Exchange, service, sftp::FileSession};
use bytes::Bytes;
use russh_sftp::{
    extensions,
    protocol::{Attrs, File, FileAttributes, Handle, Name, Packet, StatusCode, Version},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Injection {
    Parent(StatusCode),
    Temporary,
    Changed,
    MissingOwner,
    RemoveDenied,
    Revoked,
    Expired,
    Timeout,
    Disconnected,
    LinkDenied,
    LostLink,
}

#[derive(Debug, Default)]
struct Calls {
    checks: usize,
    links: usize,
    removes: usize,
}

async fn sftp(
    mut socket: DuplexStream,
    fault: Injection,
    calls: &mut Calls,
    blocked: &tokio::sync::Notify,
) {
    let mut temp = Vec::new();
    let mut closed = false;
    let mut attrs = FileAttributes {
        size: Some(0),
        permissions: Some(0o100600),
        uid: Some(1000),
        gid: Some(1000),
        atime: Some(1),
        mtime: Some(2),
        ..Default::default()
    };
    if fault == Injection::MissingOwner {
        attrs.uid = None;
        attrs.gid = None;
    }
    while let Ok(len) = socket.read_u32().await {
        assert!(len < 65536);
        let mut packet = vec![0; len as usize];
        socket.read_exact(&mut packet).await.unwrap();
        let request = Packet::try_from(&mut Bytes::from(packet)).unwrap();
        let id = request.get_request_id();
        let ok = || Packet::status(id, StatusCode::Ok, "", "");
        let denied = || Packet::error(id, StatusCode::PermissionDenied);
        let response = match request {
            Packet::Init(_) => {
                let mut v = Version::default();
                v.extensions.insert(extensions::HARDLINK.into(), "1".into());
                Packet::Version(v)
            }
            Packet::Open(o) => {
                assert!(temp.is_empty());
                temp = o.filename.as_bytes().to_vec();
                Packet::Handle(Handle {
                    id,
                    handle: "upload".into(),
                })
            }
            Packet::Write(write) => {
                assert!(!closed);
                *attrs.size.as_mut().unwrap() += write.data.len() as u64;
                ok()
            }
            Packet::Fstat(_) => Packet::Attrs(Attrs {
                id,
                attrs: attrs.clone(),
            }),
            Packet::Close(_) => {
                closed = true;
                ok()
            }
            Packet::Lstat(s) if s.path.as_bytes() == temp => {
                if calls.checks == 1 && fault == Injection::Temporary {
                    denied()
                } else {
                    let mut now = attrs.clone();
                    if calls.checks > 1 && fault == Injection::Changed {
                        now.uid = Some(1001)
                    }
                    Packet::Attrs(Attrs { id, attrs: now })
                }
            }
            Packet::Lstat(s) => {
                let root = s.path.as_bytes() == b"/base";
                if closed && root {
                    calls.checks += 1
                }
                if root
                    && calls.checks == 2
                    && matches!(fault, Injection::Expired | Injection::Revoked)
                {
                    blocked.notify_one();
                    pending::<()>().await;
                }
                let directory = Packet::Attrs(Attrs {
                    id,
                    attrs: FileAttributes {
                        permissions: Some(0o40700),
                        ..Default::default()
                    },
                });
                if root && calls.checks == 1 {
                    match fault {
                        Injection::Parent(code) => Packet::error(id, code),
                        Injection::Changed
                        | Injection::MissingOwner
                        | Injection::RemoveDenied
                        | Injection::Revoked
                        | Injection::Expired => denied(),
                        Injection::Timeout => pending().await,
                        Injection::Disconnected => break,
                        _ => directory,
                    }
                } else {
                    directory
                }
            }
            Packet::RealPath(s) => {
                let name = if s.path.as_bytes() == b"." {
                    File::dummy("/base")
                } else {
                    File::dummy(s.path)
                };
                Packet::Name(Name {
                    id,
                    files: vec![name],
                })
            }
            Packet::Extended(s) => {
                assert_eq!(s.request, extensions::HARDLINK);
                calls.links += 1;
                if fault == Injection::LostLink {
                    break;
                }
                denied()
            }
            Packet::Remove(s) => {
                assert_eq!(s.filename.as_bytes(), temp);
                calls.removes += 1;
                if fault == Injection::RemoveDenied {
                    denied()
                } else {
                    ok()
                }
            }
            _ => panic!("unexpected SFTP operation"),
        };
        let bytes = Bytes::try_from(response).unwrap();
        socket.write_all(&bytes).await.unwrap();
    }
    drop(socket);
    pending().await
}

async fn run(fault: Injection) -> (Status, Calls) {
    let ttl = if fault == Injection::Expired {
        3_000
    } else {
        60_000
    };
    let (guard, mut log, mut peer) = active(ttl).await;
    let drain = Drain::default();
    let blocked = tokio::sync::Notify::new();
    let (client, server) = tokio::io::duplex(65536);
    let receipt = async {
        for sequence in 1..=3 {
            let mut msg = recv(&mut peer).await;
            if sequence == 3 && fault == Injection::Expired {
                assert!(matches!(msg.body, Body::Renew(_)));
                msg = recv(&mut peer).await;
            }
            let Body::Report(report) = msg.body else {
                panic!("report expected")
            };
            assert_eq!(report.sequence.get(), sequence);
            if sequence == 2 {
                assert_eq!(report.phase, Phase::Committing);
                assert!(report.cleanup_pending);
            }
            send(&mut peer, msg.request_id, Body::Recorded(report)).await;
            if sequence == 2 && fault == Injection::Revoked {
                tokio::time::timeout(std::time::Duration::from_secs(2), blocked.notified())
                    .await
                    .expect(
                        "the pre-publication refusal did not reach the authorized cleanup check",
                    );
                send(
                    &mut peer,
                    None,
                    Body::Revoked(Lease {
                        transfer_id: report.transfer_id,
                        lease_id: report.lease_id,
                    }),
                )
                .await;
            }
        }
    };
    let transfer = async {
        let work = async {
            log.record(Phase::Streaming).await?;
            let connection = FileSession::new(client, "/base", log.grant.clone()).await?;
            let mut file = connection.upload_tracked(&mut log.cleanup).await?;
            while log.confirmed < log.grant.max_bytes.get() {
                let n = (log.grant.max_bytes.get() - log.confirmed).min(file.block_limit() as u64);
                file.write(vec![0; n as usize]).await?;
                log.confirmed += n;
            }
            file.stage().await?;
            service::commit(file, &mut log).await
        };
        let result = guard.guard(&drain, work).await;
        let (mut reader, web) = tokio::io::duplex(4096);
        let mut exchange = Exchange::new(web, "https://localhost".into());
        let outcome = service::finish_transfer(&mut exchange, &mut log, result).await;
        exchange.finish(outcome).await;
        let mut reply = String::new();
        reader.read_to_string(&mut reply).await.unwrap();
        if log.status().phase == Phase::Failed {
            assert!(reply.starts_with("HTTP/1.1 200 OK"));
            assert_eq!(
                reply.split_once("\r\n\r\n").unwrap().1.as_bytes(),
                wire::encode(&log.status()).unwrap()
            );
        }
        log.status()
    };
    let mut calls = Calls::default();
    let (status, ()) = tokio::select! {
        result=async{tokio::join!(transfer,receipt)}=>result,
        ()=sftp(server,fault,&mut calls,&blocked)=>unreachable!(),
        _=tokio::time::sleep(std::time::Duration::from_secs(90))=>panic!("transfer did not settle for {fault:?}"),
    };
    assert_eq!(status.sequence.get(), 3);
    assert_eq!(status.confirmed_bytes, grant().max_bytes);
    (status, calls)
}

#[tokio::test(start_paused = true)]
async fn explicit_prepublication_refusals_fail_without_sending_a_link() {
    for fault in [
        Injection::Parent(StatusCode::PermissionDenied),
        Injection::Parent(StatusCode::OpUnsupported),
        Injection::Temporary,
    ] {
        let (status, calls) = run(fault).await;
        assert_eq!(calls.links, 0);
        assert_eq!(status.phase, Phase::Failed, "{fault:?} {calls:?}");
        assert!(!status.cleanup_pending);
        assert_eq!(calls.removes, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn revoked_or_expired_during_cleanup_cannot_unlink_or_report_a_definitive_failure() {
    for fault in [Injection::Revoked, Injection::Expired] {
        let (status, calls) = run(fault).await;
        assert_eq!(status.phase, Phase::Uncertain, "{fault:?}");
        assert!(status.cleanup_pending);
        assert_eq!((calls.checks, calls.links, calls.removes), (2, 0, 0));
    }
}

#[tokio::test(start_paused = true)]
async fn unverified_ownership_or_remove_refusal_preserves_the_cleanup_record() {
    for fault in [
        Injection::Changed,
        Injection::MissingOwner,
        Injection::RemoveDenied,
        Injection::Parent(StatusCode::NoSuchFile),
    ] {
        let (status, calls) = run(fault).await;
        assert_eq!(calls.links, 0);
        assert_eq!(status.phase, Phase::Failed, "{fault:?} {calls:?}");
        assert!(status.cleanup_pending);
        assert_eq!(calls.removes, usize::from(fault == Injection::RemoveDenied));
    }
}

#[tokio::test(start_paused = true)]
async fn ambiguous_checks_and_missing_publication_replies_never_allow_cleanup() {
    for fault in [
        Injection::Parent(StatusCode::ConnectionLost),
        Injection::Parent(StatusCode::BadMessage),
        Injection::Parent(StatusCode::Failure),
        Injection::Timeout,
        Injection::Disconnected,
        Injection::LostLink,
    ] {
        let (status, calls) = run(fault).await;
        assert_eq!(status.phase, Phase::Uncertain, "{fault:?} {calls:?}");
        assert!(status.cleanup_pending);
        assert_eq!(calls.links, usize::from(fault == Injection::LostLink));
        assert_eq!(calls.removes, 0);
        assert_eq!(calls.checks, 1);
    }
    let (status, calls) = run(Injection::LinkDenied).await;
    assert_eq!(status.phase, Phase::Failed);
    assert!(!status.cleanup_pending);
    assert_eq!((calls.links, calls.removes), (1, 1));
}
