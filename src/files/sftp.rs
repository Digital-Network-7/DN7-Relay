//! One operation per already authenticated SFTP V3 subsystem. The configured
//! starting directory is pinned. Target-side confinement and exclusive control
//! of its namespace are additional requirements, independent of these checks.
use crate::config::MAX_SESSIONS;
use dn7_protocol::{
    transfer::v1::{
        self as wire, BLOCK_BYTES, Entry, EntryKind, Grant, Listing, MAX_ENTRIES, Operation, Path,
    },
    types::{ByteCount, RequestId},
};
use russh_sftp::{
    client::{Config, RawSftpSession, error::Error as RemoteError, rawsession::Limits},
    extensions,
    protocol::{FileAttributes, OpenFlags, SftpHandle, StatusCode},
};
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

const PACKET: u32 = 256 * 1024;
const MAX_IO: usize = 32 * 1024;
const PRIVATE_PREFIX: &str = ".dn7-upload-";

/// Only predeclared errors leave the SFTP layer. A server message may
/// contain an absolute path, account name or other private metadata.
#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum FileError {
    #[error("operation is not in scope")]
    Denied,
    #[error("unrepresentable or unsafe entry")]
    UnsafeEntry,
    #[error("SFTP operation failed")]
    Remote,
    #[error("size or count does not match")]
    Limit,
    #[error("non-replacing publication unavailable")]
    Unsupported,
    #[error("SFTP operation out of order")]
    Order,
}

type Result<T> = std::result::Result<T, FileError>;
impl From<RemoteError> for FileError {
    fn from(_: RemoteError) -> Self {
        Self::Remote
    }
}

// Preserve definitive replies until the caller knows which side of the
// hardlink boundary it is on. Do not retain paths or remote diagnostics.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckError {
    Unsafe,
    Missing,
    Refused,
    Unknown,
}
type Checked<T> = std::result::Result<T, CheckError>;
impl From<RemoteError> for CheckError {
    fn from(error: RemoteError) -> Self {
        let RemoteError::Status(status) = error else {
            return Self::Unknown;
        };
        match status.status_code {
            StatusCode::NoSuchFile => Self::Missing,
            StatusCode::PermissionDenied | StatusCode::OpUnsupported => Self::Refused,
            // russh-sftp also maps unrecognized numeric codes to Failure.
            _ => Self::Unknown,
        }
    }
}
impl From<CheckError> for FileError {
    fn from(error: CheckError) -> Self {
        match error {
            CheckError::Unsafe => Self::UnsafeEntry,
            _ => Self::Remote,
        }
    }
}

fn staging_suffix(suffix: &str) -> bool {
    let Some((id, rest)) = suffix.split_at_checked(uuid::fmt::Hyphenated::LENGTH) else {
        return false;
    };
    id.parse::<wire::TransferId>().is_ok()
        && rest
            .strip_prefix('-')
            .is_some_and(|nonce| nonce.parse::<RequestId>().is_ok())
}

// The original raw budget includes the two dot entries. Only names in
// our exact upload format have extra room, at most one per session slot.
// A matching name by itself never authorizes access or removal.
#[derive(Default)]
struct DirectoryScan {
    ordinary: usize,
    private: usize,
    name_bytes: usize,
    dots: [bool; 2],
}
impl DirectoryScan {
    fn entry_name(&mut self, raw: &[u8]) -> Result<Option<Path>> {
        self.name_bytes = self
            .name_bytes
            .checked_add(raw.len())
            .ok_or(FileError::Limit)?;
        if self.name_bytes > wire::MAX_LIST_BYTES {
            return Err(FileError::Limit);
        }
        let name = std::str::from_utf8(raw).map_err(|_| FileError::UnsafeEntry)?;
        let private = name.strip_prefix(PRIVATE_PREFIX);
        if let Some(suffix) = private {
            self.private += 1;
            if self.private > MAX_SESSIONS {
                return Err(FileError::Limit);
            }
            if staging_suffix(suffix) {
                return Ok(None);
            }
        }
        self.ordinary += 1;
        if self.ordinary > MAX_ENTRIES + 2 {
            return Err(FileError::Limit);
        }
        if matches!(name, "." | "..") {
            if std::mem::replace(&mut self.dots[name.len() - 1], true) {
                return Err(FileError::Limit);
            }
            return Ok(None);
        }
        if private.is_some() {
            return Ok(None);
        }
        let path: Path = name.parse().map_err(|_| FileError::UnsafeEntry)?;
        if path.parts().count() != 1 {
            return Err(FileError::UnsafeEntry);
        }
        Ok(Some(path))
    }
}
pub(crate) fn valid_root(expected: &str) -> bool {
    expected.starts_with('/')
        && expected.len() <= 2048
        && !expected.chars().any(char::is_control)
        && (expected == "/"
            || !expected[1..]
                .split('/')
                .any(|s| matches!(s, "" | "." | "..")))
}
struct Remote {
    io: RawSftpSession,
    base: String,
    block: usize,
    hardlink: bool,
    sync: bool,
}

impl Remote {
    async fn new<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: S,
        expected: &str,
    ) -> Result<Self> {
        if !valid_root(expected) {
            return Err(FileError::Denied);
        }
        let config = Config {
            max_packet_len: PACKET,
            max_concurrent_reads: 1,
            max_concurrent_writes: 1,
            max_write_packet_len: MAX_IO as u32,
            request_timeout_secs: 10,
        };
        let mut io = RawSftpSession::new_with_config(stream, config);
        let version = io.init().await?;
        if version.version != 3 {
            return Err(FileError::Unsupported);
        }
        let enabled = |name: &str| version.extensions.get(name).is_some_and(|v| v == "1");
        let mut block = MAX_IO.min(BLOCK_BYTES) as u64;
        if enabled(extensions::LIMITS) {
            let limits = Limits::from(io.limits().await?);
            if let Some(n) = limits.packet_len {
                // Reserve room for handles and request framing.
                block = block.min(n.saturating_sub(512));
            }
            block = block
                .min(limits.read_len.unwrap_or(block))
                .min(limits.write_len.unwrap_or(block));
            if block == 0 {
                return Err(FileError::Unsupported);
            }
            io.set_limits(limits);
        }
        let root = Self {
            io,
            base: expected.into(),
            block: block as usize,
            hardlink: enabled(extensions::HARDLINK),
            sync: enabled(extensions::FSYNC),
        };
        root.directory(&root.base).await?;
        root.exact(".", expected).await?;
        Ok(root)
    }

    async fn exact(&self, path: &str, expected: &str) -> Checked<()> {
        let result = self.io.realpath(path).await?;
        if result.files.len() != 1 || result.files[0].filename.as_bytes() != expected.as_bytes() {
            return Err(CheckError::Unsafe);
        }
        Ok(())
    }

    async fn directory(&self, path: &str) -> Checked<()> {
        let attrs = self.io.lstat(path).await?.attrs;
        if !attrs.is_dir() || attrs.permissions.is_none_or(|mode| mode & 0o022 != 0) {
            return Err(CheckError::Unsafe);
        }
        self.exact(path, path).await
    }

    fn child(parent: &str, entry: &str) -> String {
        format!("{}/{}", parent.trim_end_matches('/'), entry)
    }

    async fn resolve(&self, path: &Path, directory: bool) -> Checked<String> {
        self.directory(&self.base).await?;
        let mut current = self.base.clone();
        let mut parts = path.parts().peekable();
        while let Some(part) = parts.next() {
            current = Self::child(&current, part);
            if directory || parts.peek().is_some() {
                self.directory(&current).await?;
            }
        }
        Ok(current)
    }

    async fn regular(&self, path: &str) -> Checked<FileAttributes> {
        let attrs = self.io.lstat(path).await?.attrs;
        if !attrs.is_regular() || attrs.size.is_none() {
            return Err(CheckError::Unsafe);
        }
        self.exact(path, path).await?;
        Ok(attrs)
    }

    async fn listing(&self, grant: &Grant) -> Result<Listing> {
        let path = self.resolve(&grant.path, true).await?;
        let h = self.io.opendir(path.as_str()).await?.handle;
        let mut entries = Vec::new();
        let mut scan = DirectoryScan::default();
        loop {
            let page = match self.io.readdir(&h).await {
                Ok(p) => p,
                Err(RemoteError::Status(s)) if s.status_code == StatusCode::Eof => break,
                Err(_) => return Err(FileError::Remote),
            };
            if page.files.is_empty() {
                return Err(FileError::Remote);
            }
            for file in page.files {
                let Some(name) = scan.entry_name(file.filename.as_bytes())? else {
                    continue;
                };
                if entries.len() >= MAX_ENTRIES {
                    return Err(FileError::Limit);
                }
                let a = file.attrs;
                let (kind, bytes) = if a.is_regular() {
                    (
                        EntryKind::File,
                        Some(ByteCount::new(a.size.ok_or(FileError::Remote)?)),
                    )
                } else if a.is_dir() {
                    (EntryKind::Directory, None)
                } else if a.is_symlink() {
                    (EntryKind::Link, None)
                } else {
                    (EntryKind::Other, None)
                };
                entries.push(Entry { name, kind, bytes });
            }
        }
        self.io.close(h).await?;
        self.directory(&path).await?;
        entries.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        let listing = Listing {
            transfer_id: grant.transfer_id,
            entries,
        };
        wire::encode(&listing).map_err(|_| FileError::Limit)?;
        Ok(listing)
    }
}

/// This adapter accepts only a validated transfer grant. It does not
/// accept a file name, host or credentials from the data request.
pub struct FileSession {
    remote: Remote,
    grant: Grant,
}
impl FileSession {
    pub async fn new<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: S,
        expected_root: &str,
        grant: Grant,
    ) -> Result<Self> {
        wire::Machine::new(grant.clone()).map_err(|_| FileError::Denied)?;
        let remote = Remote::new(stream, expected_root).await?;
        Ok(Self { remote, grant })
    }
    pub async fn list(self) -> Result<Listing> {
        if self.grant.operation != Operation::List {
            return Err(FileError::Denied);
        }
        self.remote.listing(&self.grant).await
    }
    pub async fn download(self) -> Result<Download> {
        let Self { remote, grant } = self;
        if grant.operation != Operation::Download {
            return Err(FileError::Denied);
        }
        let path = remote.resolve(&grant.path, false).await?;
        let initial = remote.regular(&path).await?;
        let len = initial.size.ok_or(FileError::Remote)?;
        if len > grant.max_bytes.get() {
            return Err(FileError::Limit);
        }
        let handle = remote
            .io
            .open(path.as_str(), OpenFlags::READ, FileAttributes::default())
            .await?
            .handle;
        let file = Download {
            remote,
            handle,
            path,
            initial,
            len,
            offset: 0,
        };
        file.verify().await?;
        Ok(file)
    }
    pub async fn upload(self) -> Result<Upload> {
        let mut attempted = false;
        self.upload_tracked(&mut attempted).await
    }
    pub(super) async fn upload_tracked(self, attempted: &mut bool) -> Result<Upload> {
        let Self { remote, grant } = self;
        if grant.operation != Operation::Upload {
            return Err(FileError::Denied);
        }
        if !remote.hardlink {
            return Err(FileError::Unsupported);
        }
        let target = remote.resolve(&grant.path, false).await?;
        let (parent, _) = target.rsplit_once('/').ok_or(FileError::UnsafeEntry)?;
        // A stopped task can be correlated without logging its path. The
        // suffix is independent of the public task ID. Neither name nor
        // task ID is authority to remove a file after losing this handle.
        let temp = Remote::child(
            parent,
            &format!("{PRIVATE_PREFIX}{}-{}", grant.transfer_id, Uuid::new_v4()),
        );
        let attrs = FileAttributes {
            permissions: Some(0o600),
            ..Default::default()
        };
        let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
        *attempted = true;
        let handle = remote.io.open(temp.as_str(), flags, attrs).await?.handle;
        Ok(Upload {
            remote,
            grant,
            temp,
            target,
            handle: Some(handle),
            offset: 0,
            staged: None,
            state: UploadState::Writing,
        })
    }
}

pub struct Download {
    remote: Remote,
    handle: SftpHandle,
    path: String,
    initial: FileAttributes,
    len: u64,
    offset: u64,
}
impl Download {
    pub fn size(&self) -> u64 {
        self.len
    }
    pub fn block_limit(&self) -> usize {
        self.remote.block
    }
    async fn verify(&self) -> Result<()> {
        let handle = self.remote.io.fstat(&self.handle).await?.attrs;
        let current = self.remote.regular(&self.path).await?;
        for attrs in [handle, current] {
            if !attrs.is_regular()
                || attrs.size != Some(self.len)
                || attrs.mtime != self.initial.mtime
                || attrs.uid != self.initial.uid
                || attrs.permissions != self.initial.permissions
            {
                return Err(FileError::UnsafeEntry);
            }
        }
        Ok(())
    }
    /// Read at most one bounded SFTP packet. A short remote file is a failure.
    pub async fn read(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = (self.len - self.offset).min(max.min(self.remote.block) as u64);
        if n == 0 {
            return Err(FileError::Order);
        }
        let data = self
            .remote
            .io
            .read(&self.handle, self.offset, n as u32)
            .await?
            .data;
        if data.is_empty() || data.len() as u64 > n {
            return Err(FileError::Limit);
        }
        self.offset += data.len() as u64;
        Ok(data)
    }
    /// Verify EOF, metadata and handle close before releasing the final
    /// packet to the receiver. Empty files need this verification too.
    pub async fn finish(self) -> Result<()> {
        if self.offset != self.len {
            return Err(FileError::Limit);
        }
        if !matches!(self.remote.io.read(&self.handle,self.offset,1).await,
            Err(RemoteError::Status(s)) if s.status_code==StatusCode::Eof)
        {
            return Err(FileError::Limit);
        }
        self.verify().await?;
        self.remote.io.close(self.handle).await?;
        Ok(())
    }
}

/// No transport failure after publication is evidence of non-publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publication {
    Published,
    Refused,
    Uncertain,
}

// Enter Interrupted before every fallible remote write or verification.
// A future dropped at an await point cannot advance its caller to Staged.
#[derive(Clone, Copy, Eq, PartialEq)]
enum UploadState {
    Writing,
    Interrupted,
    Staged,
    Checking,
    NotSent { may_recheck: bool },
    Publication(Publication),
}

// SFTP v3 exposes no stable file ID. Require agreement between the
// exclusive handle and the closed path, under the confined, single-writer
// namespace required by the adapter. Size is checked against offset too.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Staged {
    uid: u32,
    gid: u32,
    mode: u32,
    modified: u32,
}
impl Staged {
    fn read(attrs: &FileAttributes) -> Option<Self> {
        Some(Self {
            uid: attrs.uid?,
            gid: attrs.gid?,
            mode: attrs.permissions?,
            modified: attrs.mtime?,
        })
    }
}

pub struct Upload {
    remote: Remote,
    grant: Grant,
    temp: String,
    target: String,
    handle: Option<SftpHandle>,
    offset: u64,
    staged: Option<Staged>,
    state: UploadState,
}

impl Upload {
    pub fn block_limit(&self) -> usize {
        self.remote.block
    }
    /// A single write corresponds to a single SFTP acknowledgment. The caller
    /// must stop using the handle after a failed or cancelled write.
    pub async fn write(&mut self, data: Vec<u8>) -> Result<()> {
        let handle = self.handle.as_ref().ok_or(FileError::Order)?;
        if self.state != UploadState::Writing {
            return Err(FileError::Order);
        }
        if data.is_empty()
            || data.len() > self.remote.block
            || data.len() as u64 > self.grant.max_bytes.get() - self.offset
        {
            return Err(FileError::Limit);
        }
        let bytes = data.len() as u64;
        self.state = UploadState::Interrupted;
        self.remote.io.write(handle, self.offset, data).await?;
        self.state = UploadState::Writing;
        self.offset += bytes;
        Ok(())
    }

    async fn verify_temp(&self) -> Checked<Option<Staged>> {
        let attrs = self.remote.regular(&self.temp).await?;
        let evidence = Staged::read(&attrs);
        if attrs.size != Some(self.offset)
            || attrs.permissions.is_none_or(|mode| mode & 0o077 != 0)
            || (self.staged.is_some() && self.staged != evidence)
        {
            return Err(CheckError::Unsafe);
        }
        Ok(evidence)
    }

    /// Complete the remote staging file, including successful close. Once
    /// remote verification starts, errors and cancellation allow only cleanup.
    pub async fn stage(&mut self) -> Result<()> {
        if self.state != UploadState::Writing {
            return Err(FileError::Order);
        }
        if self.offset != self.grant.max_bytes.get() {
            return Err(FileError::Limit);
        }
        let handle = self.handle.as_ref().ok_or(FileError::Order)?;
        self.state = UploadState::Interrupted;
        let attrs = self.remote.io.fstat(handle).await?.attrs;
        if !attrs.is_regular() || attrs.size != Some(self.offset) {
            return Err(FileError::Limit);
        }
        if self.remote.sync {
            self.remote.io.fsync(handle).await?;
        }
        let handle = self.handle.take().ok_or(FileError::Order)?;
        self.remote.io.close(handle).await?;
        let closed = self.verify_temp().await?;
        if let Some(handle) = Staged::read(&attrs)
            && let Some(path) = closed
        {
            if handle != path {
                self.state = UploadState::NotSent { may_recheck: false };
                return Err(FileError::UnsafeEntry);
            }
            self.staged = Some(path);
        }
        self.state = UploadState::Staged;
        Ok(())
    }

    async fn check_paths(&self) -> Checked<()> {
        if self.remote.resolve(&self.grant.path, false).await? != self.target {
            return Err(CheckError::Unsafe);
        }
        self.verify_temp().await?;
        Ok(())
    }

    pub(super) fn not_sent(&self) -> bool {
        matches!(self.state, UploadState::NotSent { .. })
    }

    /// Invoke only after persisting and acknowledging commit intent. Verify
    /// parent components and the staged file again, without pre-checking the
    /// destination for existence. Only an atomic no-clobber link can win.
    pub async fn publish(&mut self, ack: &wire::Report) -> Result<Publication> {
        if self.state != UploadState::Staged {
            return Err(FileError::Order);
        }
        if ack.phase != wire::Phase::Committing
            || ack.transfer_id != self.grant.transfer_id
            || ack.lease_id != self.grant.lease_id
            || ack.confirmed_bytes != self.grant.max_bytes
            || ack.sequence.get() < 2
        {
            return Err(FileError::Denied);
        }
        self.state = UploadState::Checking;
        if let Err(error) = self.check_paths().await {
            if error != CheckError::Unknown {
                // Missing or changed paths cannot regain ownership just
                // because a later lookup happens to return the same name.
                self.state = UploadState::NotSent {
                    may_recheck: error == CheckError::Refused && self.staged.is_some(),
                };
            }
            return Err(error.into());
        }
        self.state = UploadState::Publication(Publication::Uncertain);
        let outcome = match self
            .remote
            .io
            .hardlink(self.temp.as_str(), self.target.as_str())
            .await
        {
            Ok(_) => Publication::Published,
            Err(RemoteError::Status(s))
                if matches!(
                    s.status_code,
                    StatusCode::PermissionDenied
                        | StatusCode::NoSuchFile
                        | StatusCode::Failure
                        | StatusCode::OpUnsupported
                ) =>
            {
                Publication::Refused
            }
            Err(_) => Publication::Uncertain,
        };
        self.state = UploadState::Publication(outcome);
        Ok(outcome)
    }

    /// Best effort, only on this live authenticated connection and under
    /// current authorization. Never remove the destination or follow a link.
    pub async fn cleanup(mut self) -> Result<()> {
        if matches!(
            self.state,
            UploadState::Checking
                | UploadState::NotSent { may_recheck: false }
                | UploadState::Publication(Publication::Uncertain)
        ) {
            return Err(FileError::Order);
        }
        if let Some(handle) = self.handle.take() {
            self.remote.io.close(handle).await?;
        }
        self.check_paths().await?;
        self.remote.io.remove(self.temp).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_canonical_staging_names_have_extra_room_in_a_full_scan() {
        let id = "3b2c96cd-5d27-41bb-b47e-f91c146a0d09";
        let nonce = "1ef2f43b-9cc8-40f3-be86-85c8bb6a8cce";
        let mut scan = DirectoryScan::default();
        assert_eq!(scan.entry_name(b"."), Ok(None));
        assert_eq!(scan.entry_name(b".."), Ok(None));
        for i in 0..MAX_ENTRIES {
            assert!(scan.entry_name(i.to_string().as_bytes()).unwrap().is_some());
        }
        let valid = format!("{PRIVATE_PREFIX}{id}-{nonce}");
        assert_eq!(scan.entry_name(valid.as_bytes()), Ok(None));
        for suffix in [
            "private".to_owned(),
            format!("{}-{nonce}", id.to_uppercase()),
            format!("{id}-{}", nonce.to_uppercase()),
            format!("{id}-{}", Uuid::nil()),
            format!("{id}_{nonce}"),
            format!("{id}-{nonce}.extra"),
            format!("{}中-{nonce}", "a".repeat(35)),
        ] {
            let mut full = DirectoryScan {
                ordinary: MAX_ENTRIES + 2,
                ..Default::default()
            };
            let name = format!("{PRIVATE_PREFIX}{suffix}");
            assert_eq!(full.entry_name(name.as_bytes()), Err(FileError::Limit));
        }
    }

    #[test]
    fn repeated_dot_entries_and_excess_raw_name_bytes_stop_the_scan() {
        for dot in [b".".as_slice(), b".."] {
            let mut scan = DirectoryScan::default();
            assert_eq!(scan.entry_name(dot), Ok(None));
            assert_eq!(scan.entry_name(dot), Err(FileError::Limit));
        }
        let mut scan = DirectoryScan {
            name_bytes: wire::MAX_LIST_BYTES - 1,
            ..Default::default()
        };
        assert!(scan.entry_name(b"a").unwrap().is_some());
        assert_eq!(scan.entry_name(b"."), Err(FileError::Limit));
    }

    #[test]
    fn raw_names_must_be_valid_without_lossy_replacement() {
        let mut scan = DirectoryScan::default();
        for bytes in [
            b"x\xff".as_slice(),
            b"a/b",
            b"a\0b",
            b"a\\b",
            b"\xed\xa0\x80",
        ] {
            assert_eq!(scan.entry_name(bytes), Err(FileError::UnsafeEntry));
        }
        for reserved in [b".".as_slice(), b"..", b".dn7-upload-private"] {
            assert_eq!(scan.entry_name(reserved), Ok(None));
        }
        let original = "第七网络%2F";
        assert_eq!(
            scan.entry_name(original.as_bytes())
                .unwrap()
                .unwrap()
                .as_str(),
            original
        );
    }
}
