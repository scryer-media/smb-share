//! A copy made by the server, one bounded part at a time.

use crate::engine::EngineCopy;
use crate::error::ShareError;

/// Where a [`ServerCopy`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyProgress {
    /// The bytes the server says it has copied, from the start of the file.
    pub copied: u64,
    /// Whether that is all of them. The new file is not on the server's disk
    /// for certain until [`finish`](ServerCopy::finish) has answered.
    pub complete: bool,
}

/// What [`ServerCopy::abort`] did with the new file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum CopyAbort {
    /// The server removed it. While others have it open, a server may keep
    /// its name until they close it.
    Removed,
    /// The server refused to remove it, for this reason. It is still there.
    Kept(ShareError),
    /// The server did not say, for this reason. It may still be there, and
    /// nothing was removed by name.
    Unconfirmed(ShareError),
}

/// A copy of one file to a new name on the same share, made by the server. No
/// bytes of the file cross the network.
///
/// It holds both files open. Others may read, rename and remove the new file
/// meanwhile but not write it, and may do anything with the source. Each
/// [`step`](Self::step) copies at most
/// [`MAX_STEP_BYTES`](Self::MAX_STEP_BYTES).
///
/// The new file has its name from the start and grows with each step. Until
/// [`finish`](Self::finish) succeeds it is a partial file, and is only ever
/// removed through the handle that created it: a file that someone else puts
/// under the name is never touched.
///
/// Dropping the copy removes the partial file, in the background and once a
/// step that is still running has ended, so at most one more step is copied.
/// It stays under its name when that cannot be done: the connection is lost or
/// closed, the runtime is shutting down, or the process ends.
/// [`abort`](Self::abort) says which it was.
pub struct ServerCopy {
    copy: Box<dyn EngineCopy>,
    step_bytes: u32,
}

impl ServerCopy {
    /// The most one step copies, and what it copies unless told otherwise: what
    /// servers take in one request. One that takes less says so, and gets less.
    pub const MAX_STEP_BYTES: u32 = 16 * 1024 * 1024;

    pub(crate) fn new(copy: Box<dyn EngineCopy>) -> Self {
        Self {
            copy,
            step_bytes: Self::MAX_STEP_BYTES,
        }
    }

    /// The source's length when the copy started, which is what it copies.
    // Whether the source is empty is `is_complete` before the first step.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u64 {
        self.copy.len()
    }

    /// The bytes copied by the steps that have answered.
    pub fn copied(&self) -> u64 {
        self.copy.copied()
    }

    /// Whether there is nothing left to copy. True from the start for an empty
    /// file.
    pub fn is_complete(&self) -> bool {
        self.copied() == self.len()
    }

    /// Has each later step copy at most `bytes`. Values outside 1 to
    /// [`MAX_STEP_BYTES`](Self::MAX_STEP_BYTES) are brought to the nearer end.
    pub fn set_step_bytes(&mut self, bytes: u32) {
        self.step_bytes = bytes.clamp(1, Self::MAX_STEP_BYTES);
    }

    /// Copies the next part with one request, or with two when the first shows
    /// that the server takes less at once. Asks nothing when the copy is
    /// complete.
    ///
    /// `CopyUnsupported` when the server turns out not to copy after all;
    /// `SourceChanged` when the source has become too short; `NoRoom` and
    /// `QuotaExceeded` when the new file does not fit. After an error
    /// [`copied`](Self::copied) is unchanged, and the copy can be aborted, or
    /// the same step tried again unless the connection is lost.
    ///
    /// cancel: safe. The part may still be copied. The next call waits for its
    /// answer first, and returns it when it is an error.
    pub async fn step(&mut self) -> Result<CopyProgress, ShareError> {
        self.copy.step(self.step_bytes).await?;
        Ok(CopyProgress {
            copied: self.copied(),
            complete: self.is_complete(),
        })
    }

    /// Checks both lengths, has the server put the new file on its disk, and
    /// closes it. Returns its length.
    ///
    /// `CopyIncomplete` when steps are left; `SourceChanged` when the source is
    /// no longer as long as it was. A source written over without a change in
    /// length is not noticed. After any error the new file is removed as
    /// [`abort`](Self::abort) does, except that after `ConnectionLost` it may
    /// be there, partial or whole.
    ///
    /// cancel: safe. The copy is still finished.
    pub async fn finish(self) -> Result<u64, ShareError> {
        self.copy.finish().await
    }

    /// Stops the copy and removes the new file through its own handle. Waits
    /// first for a step that was dropped before it answered.
    ///
    /// cancel: safe. The file is still removed.
    pub async fn abort(self) -> CopyAbort {
        self.copy.abort().await
    }
}
