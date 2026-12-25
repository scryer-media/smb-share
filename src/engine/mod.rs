//! The one seam between the public API and whatever holds the files.

use std::time::SystemTime;

use async_trait::async_trait;

use self::ahead::ReadAhead;
use crate::copy::CopyAbort;
use crate::error::ShareError;
use crate::path::{ShareName, SharePath};
use crate::work::WorkOpen;

pub(crate) mod ahead;
#[cfg(feature = "test-support")]
pub(crate) mod memory;
pub(crate) mod wire;

/// What the connection was agreed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub dialect: Dialect,
    pub encrypted: bool,
    pub protection: Protection,
    pub protection_cause: ProtectionCause,
    pub sign_in: SignIn,
    /// The most bytes one write request carries.
    pub max_write: u32,
    /// The most bytes one read request returns.
    pub max_read: u32,
    /// Asked for once, when the share is opened.
    pub sparse_files: SparseFiles,
}

/// What keeps others on the network from the requests and their answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protection {
    /// Nobody else can read or change them.
    Encrypted,
    /// Nobody else can change them.
    Signed,
    /// Anyone on the way can read and change them. A guest or anonymous
    /// session has no key to sign or encrypt with, whatever the server
    /// requires of others.
    Unprotected,
}

/// Why the connection has the [`Protection`] it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectionCause {
    /// Encrypted, because the caller insists on it.
    CallerRequired,
    /// Encrypted, because the server asks for it, for the session or for the
    /// share.
    ServerRequired,
    /// Encrypted, because the server has no fast signing and
    /// [`SlowSigning::EncryptInstead`](crate::SlowSigning::EncryptInstead)
    /// was set.
    SlowSigning,
    /// Signed. The server offered encryption, which was asked for in place of
    /// slow signing, and then answered no encrypted request.
    EncryptionRefused,
    /// Signed, with nothing that asked for more.
    NothingMoreAsked,
    /// Unprotected, because the session has no key.
    NoKey,
}

/// Who the server took the user for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignIn {
    /// The account that was named.
    Named,
    /// The server's guest.
    Guest,
    /// Nobody.
    Anonymous,
}

/// Whether the share's file system can leave the unwritten parts of a file
/// without room on its disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SparseFiles {
    Supported,
    Unsupported,
    /// The server would not say.
    Unknown,
}

/// The protocol version in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dialect {
    Smb2_0_2,
    Smb2_1,
    Smb3_0,
    Smb3_0_2,
    Smb3_1_1,
}

impl Dialect {
    /// Whether the version has encryption at all.
    pub(crate) fn can_encrypt(self) -> bool {
        match self {
            Self::Smb2_0_2 | Self::Smb2_1 => false,
            Self::Smb3_0 | Self::Smb3_0_2 | Self::Smb3_1_1 => true,
        }
    }
}

/// Room on the share, as the signed-in account sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    pub free_bytes: u64,
    pub total_bytes: u64,
}

/// One file or folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: ShareName,
    pub kind: EntryKind,
    pub size: u64,
    pub modified: SystemTime,
    /// When it was last read, as far as the server keeps track. Always `None`
    /// from a listing, which does not carry it.
    pub accessed: Option<SystemTime>,
    pub created: Option<SystemTime>,
    /// Whether it carries the read-only attribute.
    pub read_only: bool,
    pub identity: Option<FileIdentity>,
}

/// What the server says about an open file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFacts {
    pub size: u64,
    pub modified: SystemTime,
    /// When it was last read, as far as the server keeps track.
    pub accessed: Option<SystemTime>,
    pub created: Option<SystemTime>,
    /// Whether it carries the read-only attribute.
    pub read_only: bool,
    pub identity: Option<FileIdentity>,
}

/// What an entry is. `Link` is any reparse point, whatever it points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    File,
    Dir,
    Link,
}

/// Which file this is, whatever its name. Two entries with equal identities
/// are the same file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub volume: u64,
    pub file: u64,
}

/// Where a listing is. Dropping it ends the listing.
pub(crate) struct ListCursor(pub(crate) Box<dyn ListSource>);

/// The engine's side of a [`ListCursor`]: hands out one bounded batch at a
/// time, never an empty one, and `None` at the end and ever after.
#[async_trait]
pub(crate) trait ListSource: Send {
    async fn next(&mut self) -> Result<Option<Vec<Entry>>, ShareError>;
}

#[async_trait]
pub(crate) trait Engine: Send + Sync {
    fn capabilities(&self) -> Capabilities;
    async fn free_space(&self) -> Result<Space, ShareError>;
    async fn stat(&self, path: &SharePath) -> Result<Entry, ShareError>;
    async fn list_start(&self, dir: &SharePath) -> Result<ListCursor, ShareError>;
    async fn list_next(&self, cursor: &mut ListCursor) -> Result<Option<Vec<Entry>>, ShareError>;
    /// `AlreadyExists` when anything has the name.
    async fn create_dir(&self, path: &SharePath) -> Result<(), ShareError>;
    async fn remove_file(&self, path: &SharePath) -> Result<(), ShareError>;
    async fn remove_empty_dir(&self, path: &SharePath) -> Result<(), ShareError>;
    /// Removes a link, never what it leads to.
    async fn remove_link(&self, path: &SharePath) -> Result<(), ShareError>;
    /// Files and folders.
    async fn rename_no_replace(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError>;
    /// Files only: a folder at either end is `IsADirectory`.
    async fn rename_replace(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError>;
    async fn hard_link(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError>;
    /// The bytes copied. Never overwrites `to`.
    /// `IsALink` when either name is a link's.
    async fn server_copy(&self, from: &SharePath, to: &SharePath) -> Result<u64, ShareError>;
    /// The same, a part at a time. `CopyUnsupported` before anything is
    /// created, when the server says so.
    async fn start_copy(
        &self,
        from: &SharePath,
        to: &SharePath,
    ) -> Result<Box<dyn EngineCopy>, ShareError>;
    async fn set_modified(&self, path: &SharePath, at: SystemTime) -> Result<(), ShareError>;
    async fn set_read_only(&self, path: &SharePath, read_only: bool) -> Result<(), ShareError>;
    /// This and every other way to open a file answers `IsALink` for a link,
    /// and leaves what it leads to alone.
    async fn open_read(&self, path: &SharePath) -> Result<Box<dyn EngineRead>, ShareError>;
    /// `AlreadyExists` when anything has the name.
    async fn create_exclusive(&self, path: &SharePath) -> Result<Box<dyn EngineWrite>, ShareError>;
    /// Opens the file only when it is provably `identity` and holds at least
    /// `at` bytes. The first write lands at `at`.
    async fn reopen_for_resume(
        &self,
        path: &SharePath,
        at: u64,
        identity: FileIdentity,
    ) -> Result<Box<dyn EngineWrite>, ShareError>;
    async fn open_work(
        &self,
        path: &SharePath,
        mode: WorkOpen,
    ) -> Result<Box<dyn EngineWork>, ShareError>;
    /// Ends the session. Every later call is `ConnectionLost`.
    /// The whole file, or `TooLarge` when it is over `cap` bytes.
    async fn read_small(&self, path: &SharePath, cap: u32) -> Result<Vec<u8>, ShareError> {
        read_by_steps(self, path, cap).await
    }
    /// Writes a new file and flushes it. After a failure that is not the
    /// name's, the file is removed as far as the connection still allows it.
    async fn write_small(&self, path: &SharePath, bytes: &[u8]) -> Result<(), ShareError> {
        write_by_steps(self, path, bytes).await
    }
    async fn close(&self);
}

pub(crate) async fn read_by_steps<E: Engine + ?Sized>(
    engine: &E,
    path: &SharePath,
    cap: u32,
) -> Result<Vec<u8>, ShareError> {
    let mut file = engine.open_read(path).await?;
    let size = file.size();
    match u32::try_from(size) {
        Ok(len) if len <= cap => file.read_at(0, len).await,
        Ok(_) | Err(_) => Err(ShareError::TooLarge {
            size,
            cap: u64::from(cap),
        }),
    }
}

pub(crate) async fn write_by_steps<E: Engine + ?Sized>(
    engine: &E,
    path: &SharePath,
    bytes: &[u8],
) -> Result<(), ShareError> {
    let mut file = engine.create_exclusive(path).await?;
    let written = match file.write(bytes).await {
        Ok(()) => file.finish().await.map(|_| ()),
        Err(error) => {
            file.abort().await;
            Err(error)
        }
    };
    if written.is_err() {
        // The write's own failure is the answer, whatever this one says.
        let _ = engine.remove_file(path).await;
    }
    written
}

#[async_trait]
pub(crate) trait EngineRead: Send {
    /// The file's length when it was opened.
    fn size(&self) -> u64;
    /// How far to read ahead from now on. The default until this is called.
    fn set_ahead(&mut self, ahead: ReadAhead);
    /// Up to `len` bytes from `offset`; fewer only at the end of the file.
    async fn read_at(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, ShareError>;
    /// Bytes read after this are asked for after it.
    async fn facts(&mut self) -> Result<FileFacts, ShareError>;
    async fn close(self: Box<Self>);
}

#[async_trait]
pub(crate) trait EngineWrite: Send {
    /// Takes the whole chunk, in order after the one before. Once a call of
    /// this trait failed or was dropped, only `confirmed` and `abort` are
    /// called.
    async fn write(&mut self, chunk: &[u8]) -> Result<(), ShareError>;
    /// Waits for every write's answer, then flushes the file on the server.
    /// Returns the offset now durable, and the file's identity.
    async fn flush_durable(&mut self) -> Result<(u64, Option<FileIdentity>), ShareError>;
    /// The offset below which the server has answered every write.
    fn confirmed(&self) -> u64;
    /// Waits for every write's answer, flushes and closes. Returns the file's
    /// length as written, a resumed prefix included.
    async fn finish(self: Box<Self>) -> Result<u64, ShareError>;
    /// Closes the file. What was written stays under its name.
    async fn abort(self: Box<Self>);
}

/// A copy between two open files. Dropping it before it is finished or aborted
/// removes the new file through its own handle, without waiting.
#[async_trait]
pub(crate) trait EngineCopy: Send + Sync {
    /// The source's length when it was opened.
    fn len(&self) -> u64;
    /// The bytes copied, as far as the server has answered.
    fn copied(&self) -> u64;
    /// Copies up to `most` bytes, which is never 0, and at least one unless
    /// all are copied.
    async fn step(&mut self, most: u32) -> Result<(), ShareError>;
    /// Keeps the new file only when it is whole. Returns its length.
    async fn finish(self: Box<Self>) -> Result<u64, ShareError>;
    async fn abort(self: Box<Self>) -> CopyAbort;
}

/// A file open for reading and writing at any position. Calls may overlap.
/// Dropping it closes the file once every request it sent is answered.
#[async_trait]
pub(crate) trait EngineWork: Send + Sync {
    /// Takes every byte or fails. The range ends at or below `i64::MAX`.
    async fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), ShareError>;
    /// The same, for an engine that can do without a copy of its own.
    async fn write_vec_at(&self, offset: u64, bytes: Vec<u8>) -> Result<(), ShareError> {
        self.write_at(offset, &bytes).await
    }
    /// The bytes read; fewer than asked for only at the end of the file. The
    /// range ends at or below `i64::MAX`.
    async fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<usize, ShareError>;
    /// `len` is at most `i64::MAX`.
    async fn set_len(&self, len: u64) -> Result<(), ShareError>;
    async fn len(&self) -> Result<u64, ShareError>;
    async fn facts(&self) -> Result<FileFacts, ShareError>;
    async fn mark_sparse(&self) -> Result<(), ShareError>;
    /// Leaves the handle able to write.
    async fn set_read_only(&self, read_only: bool) -> Result<(), ShareError>;
    /// Sets room aside for the first `len` bytes and makes the file at least
    /// that long. `len` is at most `i64::MAX`.
    async fn reserve(&self, len: u64) -> Result<(), ShareError>;
    async fn flush(&self) -> Result<(), ShareError>;
    /// Waits until every request of the calls started before this one is
    /// answered, those of dropped calls too.
    async fn settle(&self);
    async fn close(self: Box<Self>) -> Result<(), ShareError>;
}
