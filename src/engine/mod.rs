//! The one seam between the public API and whatever holds the files.

use std::time::SystemTime;

use async_trait::async_trait;

use crate::error::ShareError;
use crate::path::{ShareName, SharePath};

#[cfg(feature = "test-support")]
pub(crate) mod memory;
pub(crate) mod wire;

/// What the connection was agreed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    pub dialect: Dialect,
    pub encrypted: bool,
    /// The most bytes one write request carries.
    pub max_write: u32,
    /// The most bytes one read request returns.
    pub max_read: u32,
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
    /// Files and folders.
    async fn rename_no_replace(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError>;
    /// Files only: a folder at either end is `IsADirectory`.
    async fn rename_replace(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError>;
    async fn hard_link(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError>;
    /// The bytes copied. Never overwrites `to`.
    async fn server_copy(&self, from: &SharePath, to: &SharePath) -> Result<u64, ShareError>;
    async fn set_modified(&self, path: &SharePath, at: SystemTime) -> Result<(), ShareError>;
    async fn clear_read_only(&self, path: &SharePath) -> Result<(), ShareError>;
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
    /// Ends the session. Every later call is `ConnectionLost`.
    async fn close(&self);
}

#[async_trait]
pub(crate) trait EngineRead: Send {
    /// The file's length when it was opened.
    fn size(&self) -> u64;
    /// Up to `len` bytes from `offset`; fewer only at the end of the file.
    async fn read_at(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, ShareError>;
    async fn close(self: Box<Self>);
}

#[async_trait]
pub(crate) trait EngineWrite: Send {
    /// Takes the whole chunk, in order after the one before.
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
