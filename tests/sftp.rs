//! Exercise the system OpenSSH SFTP server over private pipes. A separate
//! process and a private per-test root keep the user's files out of the test.
#![cfg(unix)]
use dn7_protocol::{
    transfer::v1::{self as wire, Body, Direction, EntryKind, Grant, Operation, Phase, Report},
    types::{ByteCount, SequenceNumber},
};
use dn7_relay::files::sftp::{FileError, FileSession, Publication, Upload};
use std::{
    fs::{self, DirBuilder},
    os::unix::{
        ffi::OsStringExt,
        fs::{DirBuilderExt, symlink},
    },
    path::{Path, PathBuf},
    process::Stdio,
    sync::Mutex,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
};
use uuid::Uuid;
struct Fixture {
    root: PathBuf,
    children: Mutex<Vec<Child>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for child in self.children.get_mut().unwrap() {
            let _ = child.start_kill();
        }
        fs::remove_dir_all(&self.root).unwrap();
    }
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("dn7-sftp-{}", Uuid::new_v4()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self {
            root: root.canonicalize().unwrap(),
            children: Mutex::default(),
        }
    }
    fn grant(&self, op: Operation, path: &str, size: u64) -> Grant {
        let Body::Granted(mut g) = wire::decode_control(
            Direction::Down,
            include_bytes!(concat!(
                env!("DN7_CORE"),
                "/contracts/transfer/v1/fixtures/valid/down.granted.json"
            )),
        )
        .unwrap()
        .body
        else {
            panic!("grant expected")
        };
        g.transfer_id = Uuid::new_v4().to_string().parse().unwrap();
        g.lease_id = Uuid::new_v4().to_string().parse().unwrap();
        g.operation = op;
        g.max_bytes = ByteCount::new(size);
        g.path = path.parse().unwrap();
        g
    }
    fn process(&self) -> (tokio::process::ChildStdout, tokio::process::ChildStdin) {
        let server = [
            "/usr/libexec/sftp-server",
            "/usr/lib/openssh/sftp-server",
            "/usr/libexec/openssh/sftp-server",
        ]
        .into_iter()
        .find(|s| Path::new(s).is_file())
        .expect("OpenSSH sftp-server is required");
        let mut child = Command::new(server)
            .current_dir(&self.root)
            .arg("-d")
            .arg(&self.root)
            .arg("-u")
            .arg("077")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let io = (child.stdout.take().unwrap(), child.stdin.take().unwrap());
        self.children.lock().unwrap().push(child);
        io
    }
    async fn session(&self, grant: &Grant) -> FileSession {
        let (r, w) = self.process();
        FileSession::new(
            tokio::io::join(r, w),
            self.root.to_str().unwrap(),
            grant.clone(),
        )
        .await
        .unwrap()
    }
    async fn stage(&self, grant: &Grant, data: &[u8]) -> Upload {
        let mut file = self.session(grant).await.upload().await.unwrap();
        for chunk in data.chunks(file.block_limit()) {
            file.write(chunk.to_vec()).await.unwrap();
        }
        file.stage().await.unwrap();
        file
    }
    fn remnants(&self) -> usize {
        fs::read_dir(&self.root)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_str()
                    .is_some_and(|s| s.starts_with(".dn7-upload-"))
            })
            .count()
    }
}
fn commit(g: &Grant) -> Report {
    Report {
        transfer_id: g.transfer_id,
        lease_id: g.lease_id,
        sequence: SequenceNumber::new(2),
        phase: Phase::Committing,
        confirmed_bytes: g.max_bytes,
        cleanup_pending: true,
    }
}

#[tokio::test]
async fn zero_cross_block_and_large_files_match_every_byte_and_list_safely() {
    let root = Fixture::new();
    for n in [0, 1, 65537, 4 * 1024 * 1024 + 29] {
        let name = format!("数据-{n}-%2F.bin");
        let g = root.grant(Operation::Upload, &name, n as u64);
        let data = (0..n).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let mut upload = root.stage(&g, &data).await;
        assert!(!root.root.join(&name).exists());
        assert_eq!(
            upload.publish(&commit(&g)).await,
            Ok(Publication::Published)
        );
        assert_eq!(upload.publish(&commit(&g)).await, Err(FileError::Order));
        upload.cleanup().await.unwrap();
        assert_eq!(root.remnants(), 0);
        let download = root.grant(Operation::Download, &name, n as u64);
        let mut read = root.session(&download).await.download().await.unwrap();
        assert_eq!(read.size(), n as u64);
        let mut at = 0;
        while at < n {
            let bytes = read.read(49152).await.unwrap();
            assert!(bytes.len() <= read.block_limit());
            assert!(bytes == data[at..at + bytes.len()]);
            at += bytes.len();
        }
        read.finish().await.unwrap();
        assert_eq!(at, n);
    }
    let entries = root
        .session(&root.grant(Operation::List, "", 0))
        .await
        .list()
        .await
        .unwrap()
        .entries;
    assert_eq!(entries.len(), 4);
    assert!(
        entries
            .iter()
            .all(|e| e.kind == EntryKind::File && e.bytes.is_some())
    );
}

#[tokio::test]
async fn same_name_concurrent_publication_has_exactly_one_winner_and_no_overwrite() {
    let root = Fixture::new();
    let a = root.grant(Operation::Upload, "report", 3);
    let b = root.grant(Operation::Upload, "report", 3);
    let mut one = root.stage(&a, b"one").await;
    let mut two = root.stage(&b, b"two").await;
    let first = commit(&a);
    let second = commit(&b);
    assert_eq!(one.publish(&second).await, Err(FileError::Denied));
    let (left, right) = tokio::join!(one.publish(&first), two.publish(&second));
    let bytes = match (left.unwrap(), right.unwrap()) {
        (Publication::Published, Publication::Refused) => b"one",
        (Publication::Refused, Publication::Published) => b"two",
        _ => panic!("expected one publication"),
    };
    one.cleanup().await.unwrap();
    two.cleanup().await.unwrap();
    assert_eq!(root.remnants(), 0);
    assert_eq!(fs::read(root.root.join("report")).unwrap(), bytes);
    let replacement = root.grant(Operation::Upload, "report", 3);
    let mut third = root.stage(&replacement, b"new").await;
    assert_eq!(
        third.publish(&commit(&replacement)).await,
        Ok(Publication::Refused)
    );
    third.cleanup().await.unwrap();
    assert_eq!(fs::read(root.root.join("report")).unwrap(), bytes);
}
#[tokio::test]
async fn interruption_length_limits_and_changed_file_never_claim_completion() {
    let root = Fixture::new();
    let g = root.grant(Operation::Upload, "partial", 8);
    let mut file = root.session(&g).await.upload().await.unwrap();
    file.write(b"half".to_vec()).await.unwrap();
    assert_eq!(file.stage().await, Err(FileError::Limit));
    assert_eq!(file.write(b"extra".to_vec()).await, Err(FileError::Limit));
    assert!(file.publish(&commit(&g)).await.is_err());
    file.cleanup().await.unwrap();
    assert!(!root.root.join("partial").exists());
    assert_eq!(root.remnants(), 0);
    let target = root.root.join("existing");
    fs::write(&target, b"abc").unwrap();
    let read = root.grant(Operation::Download, "existing", 2);
    assert!(matches!(
        root.session(&read).await.download().await,
        Err(FileError::Limit)
    ));
    let read = root.grant(Operation::Download, "existing", 3);
    let mut opened = root.session(&read).await.download().await.unwrap();
    assert_eq!(opened.read(3).await.unwrap(), b"abc");
    fs::write(target, b"more").unwrap();
    assert!(opened.finish().await.is_err());
}

#[tokio::test]
async fn reject_unsafe_components_parent_swap_and_invalid_utf8_without_lossy_lookup() {
    let root = Fixture::new();
    let other = Fixture::new();
    fs::write(other.root.join("never"), b"private").unwrap();
    symlink(other.root.join("never"), root.root.join("link")).unwrap();
    let g = root.grant(Operation::Download, "link", 7);
    assert!(matches!(
        root.session(&g).await.download().await,
        Err(FileError::UnsafeEntry)
    ));
    let sub = root.root.join("folder");
    DirBuilder::new().mode(0o700).create(&sub).unwrap();
    let g = root.grant(Operation::Upload, "folder/file", 1);
    let mut staged = root.stage(&g, b"x").await;
    fs::rename(&sub, root.root.join("moved")).unwrap();
    symlink(&other.root, &sub).unwrap();
    assert_eq!(
        staged.publish(&commit(&g)).await,
        Err(FileError::UnsafeEntry)
    );
    assert!(staged.cleanup().await.is_err());
    assert!(!other.root.join("file").exists());
    let bytes = std::ffi::OsString::from_vec(vec![b'x', 0xff]);
    // Some macOS volumes reject invalid UTF-8 at creation. Such a volume
    // cannot supply this fixture, so validate raw directory entries separately.
    if fs::write(root.root.join(bytes), b"opaque").is_ok() {
        let g = root.grant(Operation::List, "", 0);
        assert!(root.session(&g).await.list().await.is_err());
    }
}

#[tokio::test]
async fn lost_publication_ack_never_retries_rolls_back_or_cleans_an_unknown_entry() {
    let root = Fixture::new();
    let g = root.grant(Operation::Upload, "unknown", 3);
    let marker = root.root.join("unknown");
    let (mut stdout, mut stdin) = root.process();
    let (client, proxy) = tokio::io::duplex(65536);
    let (mut read, mut write) = tokio::io::split(proxy);
    let up = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut read, &mut stdin).await;
    });
    let down = tokio::spawn(async move {
        let mut buffer = [0; 8192];
        loop {
            let n = stdout.read(&mut buffer).await.unwrap();
            if n == 0 || marker.exists() {
                write.shutdown().await.unwrap();
                break;
            }
            write.write_all(&buffer[..n]).await.unwrap();
        }
    });
    let session = FileSession::new(client, root.root.to_str().unwrap(), g.clone())
        .await
        .unwrap();
    let mut upload = session.upload().await.unwrap();
    upload.write(b"new".to_vec()).await.unwrap();
    upload.stage().await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(3), upload.publish(&commit(&g))).await;
    assert!(matches!(result, Ok(Ok(Publication::Uncertain)) | Err(_)));
    assert_eq!(upload.publish(&commit(&g)).await, Err(FileError::Order));
    assert_eq!(upload.cleanup().await, Err(FileError::Order));
    assert_eq!(fs::read(root.root.join("unknown")).unwrap(), b"new");
    assert_eq!(root.remnants(), 1);
    down.await.unwrap();
    up.abort();
}
