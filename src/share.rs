//! The public handle to one connected share.

use std::sync::Arc;
use std::time::SystemTime;

use tokio::sync::Mutex;

use crate::copy::ServerCopy;
use crate::dial::ShareDial;
use crate::engine::ahead::ReadAhead;
use crate::engine::{
    Capabilities, Engine, EngineRead, Entry, EntryKind, FileFacts, ListCursor, Space, wire,
};
use crate::error::ShareError;
use crate::path::SharePath;
use crate::place::{self, Placement, Prefer};
use crate::remove;
use crate::target::{Credentials, ShareTarget};
use crate::upload::{Checkpoint, Upload, UploadOptions, Verify};
use crate::work::{WorkHandle, WorkOpen};

/// How to connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectOptions {
    /// Refuse a connection that is not encrypted.
    pub require_encryption: bool,
    /// What to do about a server whose signing is slow. Without effect where
    /// `require_encryption` is set.
    pub slow_signing: SlowSigning,
    /// The largest message taken or sent, in bytes. Values outside 1 MiB to
    /// 16 MiB are brought to the nearer end.
    pub max_frame_bytes: u32,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            require_encryption: false,
            slow_signing: SlowSigning::default(),
            max_frame_bytes: 16 * 1024 * 1024,
        }
    }
}

/// What to do when a server that speaks SMB 3.1.1 signs only with one of the
/// slow algorithms, AES-CMAC or HMAC-SHA256, and offers encryption with AES-GCM.
///
/// Encrypting with AES-GCM takes the client much less work than signing with
/// either, and protects more. It moves the same kind of work to the server.
///
/// No other connection is changed by this. A server with AES-GMAC signs fast.
/// SMB 3.0 and 3.0.2 encrypt with AES-CCM, which is no faster than signing. A
/// guest or anonymous session has no key for either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SlowSigning {
    /// Encrypt the connection. When the server then answers no encrypted
    /// request, connect again and sign.
    #[default]
    EncryptInstead,
    /// Sign.
    Sign,
}

/// One share over one connection.
///
/// Any number of calls may be in flight at once. A lost connection is final:
/// from then on every call answers [`ShareError::ConnectionLost`].
///
/// "cancel: safe" on a method means that dropping its future leaves the share
/// correct for later calls. A request the server already has may still take
/// effect. An [`Upload`] is the exception to the first half: one of its calls
/// that is dropped ends it.
pub struct Share {
    engine: Arc<dyn Engine>,
}

impl Share {
    pub(crate) fn from_engine(engine: Arc<dyn Engine>) -> Self {
        Self { engine }
    }

    /// Dials, signs in and opens the share.
    ///
    /// Dials a second time only when a server offered the encryption that
    /// [`SlowSigning::EncryptInstead`] asks for and then did not serve it. The
    /// first connection is closed by then.
    ///
    /// cancel: safe. The connection is closed.
    pub async fn connect(
        dial: Arc<dyn ShareDial>,
        target: ShareTarget,
        credentials: Credentials,
        options: ConnectOptions,
    ) -> Result<Share, ShareError> {
        let engine = wire::connect(dial.as_ref(), &target, &credentials, options).await?;
        Ok(Self::from_engine(Arc::new(engine)))
    }

    /// The names of the server's disk shares, without the hidden ones.
    ///
    /// cancel: safe. The connection is closed.
    pub async fn list_shares(
        dial: Arc<dyn ShareDial>,
        host: &str,
        port: u16,
        credentials: Credentials,
    ) -> Result<Vec<String>, ShareError> {
        wire::list_shares(dial.as_ref(), host, port, &credentials).await
    }

    /// Another handle to the same connection.
    pub fn clone_handle(&self) -> Share {
        Self::from_engine(Arc::clone(&self.engine))
    }

    pub fn capabilities(&self) -> Capabilities {
        self.engine.capabilities()
    }

    /// cancel: safe.
    pub async fn free_space(&self) -> Result<Space, ShareError> {
        self.engine.free_space().await
    }

    /// The entry itself: a link answers as a link, not as what it leads to.
    /// The root has no name, so it answers `NameInvalid`.
    ///
    /// cancel: safe.
    pub async fn stat(&self, path: &SharePath) -> Result<Entry, ShareError> {
        self.engine.stat(path).await
    }

    /// Starts a listing of the folder. Nothing is asked per entry.
    ///
    /// cancel: safe.
    pub async fn list(&self, dir: &SharePath) -> Result<Listing, ShareError> {
        let cursor = self.engine.list_start(dir).await?;
        Ok(Listing {
            engine: Arc::clone(&self.engine),
            cursor,
        })
    }

    /// `AlreadyExists` when anything has the name.
    ///
    /// cancel: safe.
    pub async fn create_dir(&self, path: &SharePath) -> Result<(), ShareError> {
        self.engine.create_dir(path).await
    }

    /// Creates the folder and every missing folder above it. A folder that is
    /// there already is fine; a file in the way is `NotADirectory`.
    ///
    /// cancel: safe. Folders made so far stay.
    pub async fn create_dir_all(&self, path: &SharePath) -> Result<(), ShareError> {
        // Down to the deepest folder whose parent exists, then back up.
        let mut missing = Vec::new();
        let mut at = path.clone();
        while let Some(parent) = at.parent() {
            match self.ensure_dir(&at).await {
                Ok(()) => break,
                Err(ShareError::NotFound) if !parent.components().is_empty() => {
                    missing.push(at);
                    at = parent;
                }
                Err(error) => return Err(error),
            }
        }
        while let Some(dir) = missing.pop() {
            self.ensure_dir(&dir).await?;
        }
        Ok(())
    }

    async fn ensure_dir(&self, path: &SharePath) -> Result<(), ShareError> {
        match self.engine.create_dir(path).await {
            Err(ShareError::AlreadyExists) => match self.engine.stat(path).await?.kind {
                // A link may lead to a folder. If it does not, the next step
                // into it is refused.
                EntryKind::Dir | EntryKind::Link => Ok(()),
                EntryKind::File => Err(ShareError::NotADirectory),
            },
            created => created,
        }
    }

    /// `ReadOnly` when the file carries that attribute; it is never cleared
    /// here.
    ///
    /// cancel: safe.
    pub async fn remove_file(&self, path: &SharePath) -> Result<(), ShareError> {
        self.engine.remove_file(path).await
    }

    /// cancel: safe.
    pub async fn remove_empty_dir(&self, path: &SharePath) -> Result<(), ShareError> {
        self.engine.remove_empty_dir(path).await
    }

    /// Removes the folder with everything in it, read-only entries too. A link
    /// is removed as an entry, and what it leads to is left alone; that also
    /// holds when `path` is a link itself. `NotFound` when nothing is there,
    /// `NotADirectory` when it is a file.
    ///
    /// It works through the listing a page at a time, so a folder of any size
    /// or depth takes a bounded amount of memory. What someone else removes
    /// meanwhile is fine. The first failure ends it, and what was removed by
    /// then stays removed.
    ///
    /// The read-only attribute belongs to the file and not to its name, so a
    /// read-only file loses it under its other names too.
    ///
    /// cancel: safe. What was removed by then stays removed.
    pub async fn remove_dir_all(&self, path: &SharePath) -> Result<(), ShareError> {
        remove::remove_dir_all(self.engine.as_ref(), path).await
    }

    /// Renames a file or a folder. `AlreadyExists` when anything has the new
    /// name.
    ///
    /// cancel: safe.
    pub async fn rename_no_replace(
        &self,
        from: &SharePath,
        to: &SharePath,
    ) -> Result<(), ShareError> {
        self.engine.rename_no_replace(from, to).await
    }

    /// Renames a file, replacing the file `to` in one step on the server. A
    /// folder at either end is `IsADirectory`.
    ///
    /// cancel: safe.
    pub async fn rename_replace(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError> {
        self.engine.rename_replace(from, to).await
    }

    /// Puts the read-only attribute on a file or folder, or takes it off,
    /// leaving the others. Fine when it is that way already.
    ///
    /// cancel: safe.
    pub async fn set_read_only(&self, path: &SharePath, read_only: bool) -> Result<(), ShareError> {
        self.engine.set_read_only(path, read_only).await
    }

    /// Takes the read-only attribute off, leaving the others.
    ///
    /// cancel: safe.
    pub async fn clear_read_only(&self, path: &SharePath) -> Result<(), ShareError> {
        self.set_read_only(path, false).await
    }

    /// Gives the file a second name. Never overwrites `to`.
    ///
    /// cancel: safe.
    pub async fn hard_link(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError> {
        self.engine.hard_link(from, to).await
    }

    /// Copies a file on the server and returns its length. Never overwrites
    /// `to`. `IsALink` when either name is a link's, and nothing is copied or
    /// created then.
    ///
    /// cancel: safe. The copy still runs to its end on the server.
    pub async fn server_copy(&self, from: &SharePath, to: &SharePath) -> Result<u64, ShareError> {
        self.engine.server_copy(from, to).await
    }

    /// Starts a copy that the server makes and the caller drives, one bounded
    /// [`step`](ServerCopy::step) at a time. Opens the source and creates
    /// `to`, empty; copies nothing yet.
    ///
    /// `NotFound` when the source is missing. `AlreadyExists` when anything has
    /// the name `to`, which the server decides as it creates the file, so
    /// nothing is ever overwritten or cut. `IsALink` when either name is a
    /// link's. `CopyUnsupported` when the server does not copy files, which it
    /// is asked before `to` is created. A server that only says so to the first
    /// step answers it there.
    ///
    /// cancel: safe. A file it created is removed as when a [`ServerCopy`] is
    /// dropped.
    pub async fn start_server_copy(
        &self,
        from: &SharePath,
        to: &SharePath,
    ) -> Result<ServerCopy, ShareError> {
        Ok(ServerCopy::new(self.engine.start_copy(from, to).await?))
    }

    /// Puts a file under a new name the preferred way. Never overwrites `to`.
    /// Only a link falls back, to a server copy, and only when the server has
    /// no hard links. A copy is refused for links as
    /// [`server_copy`](Self::server_copy) says.
    ///
    /// cancel: safe.
    pub async fn place(
        &self,
        from: &SharePath,
        to: &SharePath,
        prefer: Prefer,
    ) -> Result<Placement, ShareError> {
        place::place(self.engine.as_ref(), from, to, prefer).await
    }

    /// Opens the file, reads one range and closes it. Fewer than `len` bytes
    /// come back only at the end of the file. For several ranges use
    /// [`open_read`](Self::open_read), which opens the file once.
    ///
    /// cancel: safe.
    pub async fn read_at(
        &self,
        path: &SharePath,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ShareError> {
        self.engine
            .open_read(path)
            .await?
            .read_at(offset, len)
            .await
    }

    /// Opens a file for reading ranges of it. `IsALink` when the name is a
    /// link's.
    ///
    /// cancel: safe.
    pub async fn open_read(&self, path: &SharePath) -> Result<ReadHandle, ShareError> {
        self.open_read_with(path, ReadAhead::default()).await
    }

    /// The same, and says how far the handle reads ahead of its caller.
    ///
    /// cancel: safe.
    pub async fn open_read_with(
        &self,
        path: &SharePath,
        ahead: ReadAhead,
    ) -> Result<ReadHandle, ShareError> {
        let mut file = self.engine.open_read(path).await?;
        file.set_ahead(ahead);
        Ok(ReadHandle {
            size: file.size(),
            file: Mutex::new(file),
        })
    }

    /// Opens a file for reading and writing at any position. Only
    /// [`WorkOpen::Replace`] cuts what it holds. `InUse` when something else
    /// has it open for writing. `IsALink` when the name is a link's, and
    /// nothing is created, cut or written then.
    ///
    /// While it is open, others may read, rename and remove the file but not
    /// write it. The handle stays with the file. A server may keep a removed
    /// file's name until the handle is closed; until then the name answers
    /// `InUse`.
    ///
    /// cancel: safe. A file it created stays, empty.
    pub async fn open_work(
        &self,
        path: &SharePath,
        mode: WorkOpen,
    ) -> Result<WorkHandle, ShareError> {
        Ok(WorkHandle::new(self.engine.open_work(path, mode).await?))
    }

    /// The whole file, or `TooLarge` when it is over `cap` bytes. `IsALink`
    /// when the name is a link's.
    ///
    /// cancel: safe.
    pub async fn read_small(&self, path: &SharePath, cap: u32) -> Result<Vec<u8>, ShareError> {
        self.engine.read_small(path, cap).await
    }

    /// Writes a new file and flushes it on the server. `AlreadyExists` when
    /// anything has the name, and `IsALink` when that is a link. After any
    /// other failure the file is removed if the connection still allows it.
    ///
    /// cancel: safe. Part of the file may stay under its name, so a file whose
    /// call was dropped has to be checked or removed.
    pub async fn write_small(&self, path: &SharePath, bytes: &[u8]) -> Result<(), ShareError> {
        self.engine.write_small(path, bytes).await
    }

    /// Writes a temporary file beside `path`, flushes it, and swaps it in with
    /// [`rename_replace`](Self::rename_replace). A reader sees the old file or
    /// the new one, never a mixture.
    ///
    /// cancel: safe. `path` has the old file or the whole new one. The
    /// temporary file may stay.
    pub async fn write_small_replacing(
        &self,
        path: &SharePath,
        bytes: &[u8],
    ) -> Result<(), ShareError> {
        let options = UploadOptions {
            verify: Verify::SizeOnly,
            modified: None,
            replace: true,
        };
        let mut upload = self.upload(path, options).await?;
        if let Err(error) = upload.write(bytes).await {
            upload.abort().await;
            return Err(error);
        }
        upload.finish().await.map(|_| ())
    }

    /// Sets the modified time. A time SMB cannot hold is set to the nearest
    /// one it can.
    ///
    /// cancel: safe.
    pub async fn set_modified(&self, path: &SharePath, at: SystemTime) -> Result<(), ShareError> {
        self.engine.set_modified(path, at).await
    }

    /// Starts an upload under a temporary name beside `dest`.
    ///
    /// cancel: safe. An empty temporary file may stay.
    pub async fn upload(
        &self,
        dest: &SharePath,
        options: UploadOptions,
    ) -> Result<Upload, ShareError> {
        Upload::start(Arc::clone(&self.engine), dest, options).await
    }

    /// Carries on an upload from a checkpoint, once the temporary file is
    /// proven to be the one the checkpoint names and to hold the bytes that
    /// were written. The next byte to write is the one at `checkpoint.offset`.
    /// `IsALink` when a link has the temporary file's name.
    ///
    /// This first reads the file up to that offset, whatever
    /// [`UploadOptions::verify`] says, and compares its CRC-64/NVME with
    /// the checkpoint's. Nothing is changed on the share before they agree:
    /// `ResumeRefused` with `ContentDiffers` when they do not, and with
    /// `Unverifiable` when the checkpoint was saved before there was a digest.
    /// The partial file stays where it is after either.
    /// `InUse` means the server still holds the lost connection's open file.
    ///
    /// cancel: safe. The checkpoint can be resumed from again.
    pub async fn resume_upload(
        &self,
        dest: &SharePath,
        checkpoint: &Checkpoint,
        options: UploadOptions,
    ) -> Result<Upload, ShareError> {
        Upload::resume(Arc::clone(&self.engine), dest, checkpoint, options).await
    }

    /// Ends the session for every handle to this connection. Dropping the last
    /// handle closes the connection too.
    ///
    /// cancel: ends the share.
    pub async fn close(self) {
        self.engine.close().await;
    }
}

/// A folder's entries, one server reply at a time.
pub struct Listing {
    engine: Arc<dyn Engine>,
    cursor: ListCursor,
}

impl Listing {
    /// The next entries, or `None` at the end.
    ///
    /// A name on the server that a [`ShareName`](crate::ShareName) cannot hold
    /// is reported as `NameInvalid`, after the entries that came with it. The
    /// listing goes on with the next call.
    ///
    /// cancel: safe. Nothing is skipped.
    pub async fn next_batch(&mut self) -> Result<Option<Vec<Entry>>, ShareError> {
        self.engine.list_next(&mut self.cursor).await
    }
}

/// One open file on the server. Others may rename or remove the file
/// meanwhile, and the handle stays with it.
pub struct ReadHandle {
    /// Held for a whole call, which keeps overlapping ones in order.
    file: Mutex<Box<dyn EngineRead>>,
    size: u64,
}

impl ReadHandle {
    /// The file's length when it was opened.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Up to `len` bytes from `offset`; fewer only at the end of the file. One
    /// round trip unless `len` is over the server's largest read.
    ///
    /// Calls that follow one another through the file are answered faster:
    /// from the second on, the handle also asks for what comes next, as its
    /// [`ReadAhead`] allows. A call may pass over a part of that and keeps the
    /// rest, and one may step back inside the answer the last call ended in.
    /// Any other lets go of it all and asks for its own bytes only, save that
    /// calls no more than 16 KiB apart go on from each other. A failure to read
    /// ahead is the answer of the call that reaches it, and the call after that
    /// asks again.
    ///
    /// Bytes read ahead are as they were when they were asked for, so what is
    /// written to the file meanwhile, by whomever, may not be in them. After
    /// [`facts`](Self::facts), a failure, or a call before or past what was
    /// asked for, none of those are left.
    ///
    /// Overlapping calls take turns, so they are in order when they were made
    /// in order.
    ///
    /// cancel: safe. The same call made again finds the bytes that came
    /// meanwhile, and none are passed over.
    pub async fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>, ShareError> {
        self.file.lock().await.read_at(offset, len).await
    }

    /// What the server says about the file now, whatever its name is by now.
    /// Takes its turn with the reads, and lets go of what was read ahead.
    ///
    /// One round trip. The first call that needs a file's identity on a
    /// connection takes one more, to ask which volume the share is.
    ///
    /// cancel: safe.
    pub async fn facts(&self) -> Result<FileFacts, ShareError> {
        self.file.lock().await.facts().await
    }

    /// Closes the file and waits for the server's answer. Dropping the handle
    /// closes it without waiting. Either way nothing goes on reading ahead.
    ///
    /// cancel: safe.
    pub async fn close(self) {
        self.file.into_inner().close().await;
    }
}
