//! A file used as working storage: read and written at any position.

use crate::engine::EngineWork;
use crate::error::ShareError;

/// The largest position SMB can name in a file.
const LAST: u64 = i64::MAX.unsigned_abs();

/// Which file [`Share::open_work`](crate::Share::open_work) takes. None of
/// them cuts a file that is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkOpen {
    /// A new, empty file. `AlreadyExists` when anything has the name.
    CreateNew,
    /// The file that is there. `NotFound` when none is.
    Existing,
    /// The file that is there, or a new, empty one.
    CreateOrOpen,
}

/// One open file on the server, read and written at any position.
///
/// Calls may overlap, from any number of tasks. All the work files of one
/// connection share one window of bytes in flight, and a call waits for room
/// in it before it takes a copy of more bytes. Overlapping calls that touch
/// the same bytes take effect in no set order.
///
/// [`set_len`](Self::set_len), [`flush`](Self::flush) and
/// [`close`](Self::close) wait for calls that started earlier, so a task that
/// awaits one of them must not hold the future of such a call without polling
/// or dropping it.
///
/// A failed call changes nothing about the handle. After a lost connection
/// every call answers [`ShareError::ConnectionLost`].
///
/// Dropping the handle closes the file on the server, after every request
/// already sent is answered.
pub struct WorkHandle {
    file: Box<dyn EngineWork>,
}

impl WorkHandle {
    pub(crate) fn new(file: Box<dyn EngineWork>) -> Self {
        Self { file }
    }

    /// Writes all of `bytes` at `offset`. A write past the end makes the file
    /// longer, and what lies between reads as zeros.
    ///
    /// More bytes than one request holds go out as several requests at once.
    /// No request is sent twice. After an error any part of the range may hold
    /// the new bytes, and nothing of this call is still on its way.
    ///
    /// The bytes are durable only once [`flush`](Self::flush) has answered.
    ///
    /// cancel: safe. Part of the range may still be written until the next
    /// [`flush`](Self::flush) or [`set_len`](Self::set_len) answers.
    pub async fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), ShareError> {
        let end = offset.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        within(end)?;
        if bytes.is_empty() {
            return Ok(());
        }
        self.file.write_at(offset, bytes).await
    }

    /// Fills `into` from `offset` and returns how many bytes it read; fewer
    /// than `into` holds only at the end of the file.
    ///
    /// cancel: safe.
    pub async fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<usize, ShareError> {
        let left = usize::try_from(LAST.saturating_sub(offset)).unwrap_or(usize::MAX);
        let len = into.len().min(left);
        match into.get_mut(..len) {
            Some(into) if !into.is_empty() => self.file.read_at(offset, into).await,
            Some(_) | None => Ok(0),
        }
    }

    /// Cuts the file to `len` bytes, or makes it that long with zeros. Waits
    /// for the calls already started on this handle.
    ///
    /// cancel: safe. The new length may still take effect.
    pub async fn set_len(&self, len: u64) -> Result<(), ShareError> {
        within(len)?;
        self.file.set_len(len).await
    }

    /// The file's length on the server now.
    ///
    /// cancel: safe.
    // Whether it is empty is a round trip too, and `len` already says so.
    #[allow(clippy::len_without_is_empty)]
    pub async fn len(&self) -> Result<u64, ShareError> {
        self.file.len().await
    }

    /// Waits for the calls already started on this handle, then has the
    /// server put the file on its disk. `Ok` is the server's word that it did.
    /// [`ShareError::FlushUnsupported`] when the server cannot give it.
    ///
    /// cancel: safe.
    pub async fn flush(&self) -> Result<(), ShareError> {
        self.file.flush().await
    }

    /// Closes the file and waits for the server's answer. It does not flush.
    ///
    /// cancel: safe. The file is still closed.
    pub async fn close(self) -> Result<(), ShareError> {
        self.file.close().await
    }
}

fn within(end: u64) -> Result<(), ShareError> {
    if end > LAST {
        Err(ShareError::TooLarge {
            size: end,
            cap: LAST,
        })
    } else {
        Ok(())
    }
}
