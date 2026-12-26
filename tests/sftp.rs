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
        fs::{DirBuilderExt, PermissionsExt, symlink},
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
        self.spawn_server(None)
    }
    fn spawn_server(
        &self,
        max_file_bytes: Option<usize>,
    ) -> (tokio::process::ChildStdout, tokio::process::ChildStdin) {
        let server = [
            "/usr/libexec/sftp-server",
            "/usr/lib/openssh/sftp-server",
            "/usr/libexec/openssh/sftp-server",
        ]
        .into_iter()
        .find(|s| Path::new(s).is_file())
        .expect("OpenSSH sftp-server is required");
        let mut command = if let Some(limit) = max_file_bytes {
            // Only the disposable child gets this limit. Preserve the SFTP
            // channel so OpenSSH can return a failed WRITE and accept CLOSE.
            let mut capped = Command::new("python3");
            capped
                .args([
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    r#"
import os, resource, signal, sys
limit = int(sys.argv[1])
resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
os.execv(sys.argv[2], sys.argv[2:])
"#,
                ])
                .arg(limit.to_string())
                .arg(server);
            capped
        } else {
            Command::new(server)
        };
        let mut child = command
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
    fn staging_files(&self) -> impl Iterator<Item = PathBuf> {
        fs::read_dir(&self.root).unwrap().filter_map(|entry| {
            let entry = entry.unwrap();
            entry
                .file_name()
                .to_str()?
                .starts_with(".dn7-upload-")
                .then(|| entry.path())
        })
    }
    fn only_staging_file(&self) -> PathBuf {
        let mut files = self.staging_files();
        let path = files.next().unwrap();
        assert!(files.next().is_none());
        path
    }
    fn remnants(&self) -> usize {
        self.staging_files().count()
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
async fn a_full_visible_directory_can_include_a_real_private_upload() {
    let root = Fixture::new();
    let upload = root.grant(Operation::Upload, "draft", 3);
    let staged = root.stage(&upload, b"abc").await;
    for i in 0..wire::MAX_ENTRIES {
        fs::write(root.root.join(format!("entry-{i:04}")), b"").unwrap();
    }
    let list = root.grant(Operation::List, "", 0);
    let listing = root.session(&list).await.list().await.unwrap();
    assert_eq!(listing.entries.len(), wire::MAX_ENTRIES);
    for (i, entry) in listing.entries.iter().enumerate() {
        assert_eq!(entry.name.as_str(), format!("entry-{i:04}"));
    }
    assert!(wire::encode(&listing).unwrap().len() <= wire::MAX_LIST_BYTES);
    assert_eq!(root.remnants(), 1);
    fs::write(root.root.join("one-too-many"), b"").unwrap();
    assert!(matches!(
        root.session(&list).await.list().await,
        Err(FileError::Limit)
    ));
    staged.cleanup().await.unwrap();
}

#[tokio::test]
async fn a_directory_within_the_entry_limit_must_still_fit_the_encoded_listing() {
    let root = Fixture::new();
    let stem = "x".repeat(235);
    for i in 0..wire::MAX_ENTRIES {
        fs::write(root.root.join(format!("{stem}{i:04}")), b"").unwrap();
    }
    let list = root.grant(Operation::List, "", 0);
    assert!(matches!(
        root.session(&list).await.list().await,
        Err(FileError::Limit)
    ));
}

#[tokio::test]
async fn private_uploads_alone_cannot_drive_an_unbounded_scan() {
    let root = Fixture::new();
    let list = root.grant(Operation::List, "", 0);
    let add_staging = || {
        let name = format!(".dn7-upload-{}-{}", Uuid::new_v4(), Uuid::new_v4());
        fs::write(root.root.join(name), b"").unwrap();
    };
    for _ in 0..128 {
        add_staging();
    }
    assert!(
        root.session(&list)
            .await
            .list()
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    add_staging();
    assert!(matches!(
        root.session(&list).await.list().await,
        Err(FileError::Limit)
    ));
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
async fn a_cancelled_remote_stage_cannot_be_retried_or_published() {
    let root = Fixture::new();
    let g = root.grant(Operation::Upload, "cancelled", 3);
    let mut upload = root.session(&g).await.upload().await.unwrap();
    upload.write(b"abc".to_vec()).await.unwrap();
    {
        // A current-thread runtime cannot complete a remote FSTAT in this
        // first poll. Simulate the caller cancelling the in-flight operation.
        let mut pending = std::pin::pin!(upload.stage());
        assert!(futures_util::poll!(&mut pending).is_pending());
    }
    assert_eq!(upload.stage().await, Err(FileError::Order));
    assert_eq!(upload.publish(&commit(&g)).await, Err(FileError::Order));
    assert!(!root.root.join("cancelled").exists());
    upload.cleanup().await.unwrap();
    assert_eq!(root.remnants(), 0);
}

#[tokio::test]
async fn a_failed_remote_stage_stays_failed_even_if_the_length_later_matches() {
    let root = Fixture::new();
    let g = root.grant(Operation::Upload, "failed", 3);
    let mut upload = root.session(&g).await.upload().await.unwrap();
    upload.write(b"abc".to_vec()).await.unwrap();
    let staged = root.only_staging_file();
    // The server's length check failed. A later matching size alone cannot
    // prove that all of the original bytes were safely recorded.
    fs::write(&staged, b"ab").unwrap();
    assert_eq!(upload.stage().await, Err(FileError::Limit));
    fs::write(&staged, b"abc").unwrap();
    assert_eq!(upload.stage().await, Err(FileError::Order));
    assert_eq!(upload.publish(&commit(&g)).await, Err(FileError::Order));
    assert!(!root.root.join("failed").exists());
    upload.cleanup().await.unwrap();
    assert_eq!(root.remnants(), 0);
}

/// Exercise a remote file-size refusal after acknowledged bytes without
/// allocating a full disk, changing the parent limits or requiring privileges.
/// A write crossing the limit may have a short, unacknowledged tail. Never
/// report that tail as confirmed or delete a file whose size is unexpected.
#[tokio::test]
async fn remote_storage_limit_never_publishes_or_overwrites_a_destination() {
    const LIMIT: usize = 4096;
    for (first, name, existing) in [(LIMIT, "fresh", false), (LIMIT / 2, "original", true)] {
        let root = Fixture::new();
        let target = root.root.join(name);
        if existing {
            fs::write(&target, b"keep").unwrap();
        }
        let g = root.grant(Operation::Upload, name, (first + LIMIT) as u64);
        let (r, w) = root.spawn_server(Some(LIMIT));
        let mut upload = FileSession::new(
            tokio::io::join(r, w),
            root.root.to_str().unwrap(),
            g.clone(),
        )
        .await
        .unwrap()
        .upload()
        .await
        .unwrap();
        upload.write(vec![1; first]).await.unwrap();
        assert_eq!(upload.write(vec![2; LIMIT]).await, Err(FileError::Remote));
        assert_eq!(upload.write(vec![3]).await, Err(FileError::Order));
        assert_eq!(upload.stage().await, Err(FileError::Order));
        assert_eq!(upload.publish(&commit(&g)).await, Err(FileError::Order));

        let staged = root.only_staging_file();
        let actual = fs::read(&staged).unwrap();
        assert!((first..=LIMIT).contains(&actual.len()));
        assert_eq!(actual[..first], vec![1; first]);
        assert!(actual[first..].iter().all(|byte| *byte == 2));
        if actual.len() == first {
            upload.cleanup().await.unwrap();
            assert_eq!(root.remnants(), 0);
        } else {
            assert_eq!(upload.cleanup().await, Err(FileError::UnsafeEntry));
            assert_eq!(fs::read(staged).unwrap(), actual);
        }
        if existing {
            assert_eq!(fs::read(target).unwrap(), b"keep");
        } else {
            assert!(!target.exists());
        }
    }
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
    assert_eq!(staged.publish(&commit(&g)).await, Err(FileError::Order));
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
async fn changed_private_metadata_never_authorizes_publication_or_removal() {
    let root = Fixture::new();
    let grant = root.grant(Operation::Upload, "untouched", 3);
    let mut upload = root.stage(&grant, b"new").await;
    let temp = root.only_staging_file();
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(
        upload.publish(&commit(&grant)).await,
        Err(FileError::UnsafeEntry)
    );
    assert_eq!(upload.publish(&commit(&grant)).await, Err(FileError::Order));
    // A later matching size and mode cannot restore the original proof.
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(upload.cleanup().await.is_err());
    assert!(!root.root.join("untouched").exists());
    assert_eq!(fs::read(temp).unwrap(), b"new");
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
