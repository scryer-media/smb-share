//! A file used as working storage: read and written at any position.

use std::ops::Range;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::engine::{EngineWork, FileFacts};
use crate::error::ShareError;

/// The largest position SMB can name in a file.
const LAST: u64 = i64::MAX.unsigned_abs();

/// Which file [`Share::open_work`](crate::Share::open_work) takes. Only
/// `Replace` cuts a file that is there. A link is `IsALink` to all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkOpen {
    /// A new, empty file. `AlreadyExists` when anything has the name.
    CreateNew,
    /// The file that is there. `NotFound` when none is.
    Existing,
    /// The file that is there, or a new, empty one.
    CreateOrOpen,
    /// The file that is there, cut to empty, or a new, empty one. The file is
    /// cut once it is open, so a refused open cuts nothing; its attributes and
    /// its mark as a sparse file stay.
    Replace,
}

/// One open file on the server, read and written at any position.
///
/// Calls may overlap, from any number of tasks. All the work files of one
/// connection share one window of bytes in flight, and a call waits for room
/// in it before it takes a copy of more bytes. Overlapping calls that touch
/// the same bytes take effect in no set order.
///
/// [`set_len`](Self::set_len), [`reserve`](Self::reserve),
/// [`mark_sparse`](Self::mark_sparse), [`set_read_only`](Self::set_read_only),
/// [`facts`](Self::facts), [`flush`](Self::flush) and [`close`](Self::close)
/// wait for calls that started earlier, so a task that awaits one of them must
/// not hold the future of such a call without polling or dropping it.
///
/// The handle stays with its file when the file is renamed, and when its name
/// is removed.
///
/// The handle can be used on after a failed or dropped call. What a write that
/// failed or was dropped left in its range is not known, and the handle
/// remembers that: [`flush`](Self::flush) answers
/// [`ShareError::RangeUnknown`] until the range is written again or cut off
/// with [`set_len`](Self::set_len). After a lost connection every call answers
/// [`ShareError::ConnectionLost`].
///
/// Dropping the handle closes the file on the server, after every request
/// already sent is answered.
pub struct WorkHandle {
    file: Box<dyn EngineWork>,
    /// Never held across a wait.
    unknown: Mutex<Unknown>,
}

impl WorkHandle {
    pub(crate) fn new(file: Box<dyn EngineWork>) -> Self {
        Self {
            file,
            unknown: Mutex::default(),
        }
    }

    /// Writes all of `bytes` at `offset`. A write past the end makes the file
    /// longer, and what lies between reads as zeros.
    ///
    /// More bytes than one request holds go out as several requests at once.
    /// No request is sent twice. After an error any part of the range may hold
    /// the new bytes, and nothing of this call is still on its way. The range
    /// is then one of the [`unknown_ranges`](Self::unknown_ranges), save after
    /// `TooLarge`, which sends nothing.
    ///
    /// Over an unknown range this first waits for the calls already started on
    /// this handle, so that nothing a dropped call sent lands on top of it.
    /// Calls started after it wait with it.
    ///
    /// The bytes are durable only once [`flush`](Self::flush) has answered
    /// `Ok`.
    ///
    /// cancel: safe for the handle, and the range is unknown from then on. Any
    /// part of it may hold the new bytes, and what was sent may still be
    /// written until the next [`flush`](Self::flush), [`set_len`](Self::set_len)
    /// or `write_at` over it answers.
    pub async fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), ShareError> {
        if let Some(writing) = self.begin(offset, bytes.len()).await? {
            self.file.write_at(offset, bytes).await?;
            writing.done();
        }
        Ok(())
    }

    /// [`write_at`](Self::write_at) for a buffer the caller has no more use
    /// for. The requests are made from the buffer itself and not from a copy
    /// of it, and it is freed once the last of them is made.
    ///
    /// cancel: as `write_at`.
    pub async fn write_vec_at(&self, offset: u64, bytes: Vec<u8>) -> Result<(), ShareError> {
        if let Some(writing) = self.begin(offset, bytes.len()).await? {
            self.file.write_vec_at(offset, bytes).await?;
            writing.done();
        }
        Ok(())
    }

    /// Readies a write of `len` bytes, or answers that there is nothing to
    /// write. The range is unknown when what it returns is dropped.
    async fn begin(&self, offset: u64, len: usize) -> Result<Option<Writing<'_>>, ShareError> {
        let end = offset.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
        within(end)?;
        if len == 0 {
            return Ok(None);
        }
        let writing = Writing {
            handle: self,
            range: offset..end,
            since: self.unknown().last,
        };
        let stale = self.unknown().overlaps(&writing.range);
        if stale {
            self.file.settle().await;
        }
        Ok(Some(writing))
    }

    /// The ranges in which a write was dropped or failed, in order, less what
    /// was written again or cut off since. What the file holds there is not
    /// known. They are never next to each other or empty.
    pub fn unknown_ranges(&self) -> Vec<Range<u64>> {
        let unknown = self.unknown();
        unknown.ranges.iter().map(|(_, at)| at.clone()).collect()
    }

    fn unknown(&self) -> MutexGuard<'_, Unknown> {
        self.unknown.lock().unwrap_or_else(PoisonError::into_inner)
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
    /// for the calls already started on this handle. What was unknown of the
    /// file past `len` is known then.
    ///
    /// cancel: safe. The new length may still take effect, so what the file's
    /// length is and what it holds past `len` is not known until another
    /// `set_len` answers. [`flush`](Self::flush) does not say so.
    pub async fn set_len(&self, len: u64) -> Result<(), ShareError> {
        within(len)?;
        let since = self.unknown().last;
        self.file.set_len(len).await?;
        self.unknown().settle(&(len..u64::MAX), since);
        Ok(())
    }

    /// The file's length on the server now.
    ///
    /// cancel: safe.
    // Whether it is empty is a round trip too, and `len` already says so.
    #[allow(clippy::len_without_is_empty)]
    pub async fn len(&self) -> Result<u64, ShareError> {
        self.file.len().await
    }

    /// What the server says about the file now, whatever its name is by now.
    /// Waits for the calls already started on this handle.
    ///
    /// One round trip. The first call that needs a file's identity on a
    /// connection takes one more, to ask which volume the share is.
    ///
    /// cancel: safe.
    pub async fn facts(&self) -> Result<FileFacts, ShareError> {
        self.file.facts().await
    }

    /// Lets the server leave the parts of the file that were never written
    /// without room on its disk. Waits for the calls already started on this
    /// handle. The bytes and the length stay as they are.
    ///
    /// [`ShareError::SparseUnsupported`] when the share or the server has no
    /// sparse files; when [`Capabilities`](crate::Capabilities) says so
    /// already, nothing is asked.
    ///
    /// cancel: safe. The mark may still take effect.
    pub async fn mark_sparse(&self) -> Result<(), ShareError> {
        self.file.mark_sparse().await
    }

    /// Sets or clears the read-only attribute of this file, whatever its name
    /// is by now, and leaves its other attributes and its times as they are.
    /// Waits for the calls already started on this handle.
    ///
    /// The attribute counts when a file is opened, so this handle can still
    /// write, change the length and clear the attribute again. A later
    /// [`open_work`](crate::Share::open_work) is `AccessDenied` until it is
    /// cleared.
    ///
    /// cancel: safe. The change may still take effect.
    pub async fn set_read_only(&self, read_only: bool) -> Result<(), ShareError> {
        self.file.set_read_only(read_only).await
    }

    /// Has the server set room aside for the first `len` bytes, and makes the
    /// file that long, with zeros, when it is shorter. The file is never cut.
    /// Waits for the calls already started on this handle.
    ///
    /// `NoRoom` or `QuotaExceeded` when there is not enough;
    /// [`ShareError::ReserveUnsupported`] when the server cannot set room
    /// aside. After an error the file is no shorter than it was.
    ///
    /// cancel: safe. The room and the new length may still take effect.
    pub async fn reserve(&self, len: u64) -> Result<(), ShareError> {
        within(len)?;
        self.file.reserve(len).await
    }

    /// Waits for the calls already started on this handle, then has the
    /// server put the file on its disk. `Ok` is the server's word that it did,
    /// and that every write on this handle before it was answered in full.
    /// [`ShareError::FlushUnsupported`] when the server cannot give it.
    ///
    /// [`ShareError::RangeUnknown`] when the file is on the disk and a write to
    /// that range was dropped or failed. It names the first such range;
    /// [`unknown_ranges`](Self::unknown_ranges) has them all. Everything
    /// outside them is as durable as after `Ok`.
    ///
    /// cancel: safe. Nothing is known to be durable.
    pub async fn flush(&self) -> Result<(), ShareError> {
        self.file.flush().await?;
        match self.unknown().ranges.first() {
            None => Ok(()),
            Some((_, at)) => Err(ShareError::RangeUnknown {
                offset: at.start,
                len: at.end - at.start,
            }),
        }
    }

    /// Closes the file and waits for the server's answer. It does not flush,
    /// and `Ok` says nothing about what was written.
    ///
    /// cancel: safe. The file is still closed.
    pub async fn close(self) -> Result<(), ShareError> {
        self.file.close().await
    }
}

/// What dropped and failed writes left behind. Such writes are rare and their
/// ranges are joined, so this stays small.
#[derive(Default)]
struct Unknown {
    /// The number of the last range noted.
    last: u64,
    /// In order, neither empty nor touching, each with the number of the last
    /// range that went into it.
    ranges: Vec<(u64, Range<u64>)>,
}

impl Unknown {
    fn overlaps(&self, range: &Range<u64>) -> bool {
        self.ranges
            .iter()
            .any(|(_, at)| at.start < range.end && range.start < at.end)
    }

    fn note(&mut self, mut range: Range<u64>) {
        self.last += 1;
        self.ranges.retain(|(_, at)| {
            let apart = at.end < range.start || range.end < at.start;
            if !apart {
                range = at.start.min(range.start)..at.end.max(range.end);
            }
            apart
        });
        let place = self.ranges.partition_point(|(_, at)| at.end < range.start);
        self.ranges.insert(place, (self.last, range));
    }

    /// Takes `range` out of what was noted up to number `since`. What was
    /// noted later may have reached the server later too.
    fn settle(&mut self, range: &Range<u64>, since: u64) {
        let noted = std::mem::take(&mut self.ranges);
        for (number, at) in noted {
            if number > since || range.end <= at.start || at.end <= range.start {
                self.ranges.push((number, at));
                continue;
            }
            for left in [at.start..range.start, range.end..at.end] {
                if left.start < left.end {
                    self.ranges.push((number, left));
                }
            }
        }
    }
}

/// A write under way. Its range is unknown unless it is [`done`](Self::done).
struct Writing<'a> {
    handle: &'a WorkHandle,
    range: Range<u64>,
    /// The last range noted before this write.
    since: u64,
}

impl Writing<'_> {
    fn done(mut self) {
        let range = std::mem::take(&mut self.range);
        self.handle.unknown().settle(&range, self.since);
    }
}

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        if !self.range.is_empty() {
            let range = std::mem::take(&mut self.range);
            self.handle.unknown().note(range);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ranges(unknown: &Unknown) -> Vec<Range<u64>> {
        unknown.ranges.iter().map(|(_, at)| at.clone()).collect()
    }

    #[test]
    fn ranges_that_touch_are_joined_and_kept_in_order() {
        let mut unknown = Unknown::default();
        for range in [40..50, 0..5, 20..30, 5..6, 29..41] {
            unknown.note(range);
        }
        assert_eq!(ranges(&unknown), [0..6, 20..50]);
        assert!(unknown.overlaps(&(5..6)));
        assert!(!unknown.overlaps(&(6..20)));
        assert!(unknown.overlaps(&(0..100)));
        unknown.note(1..60);
        assert_eq!(ranges(&unknown), [0..60]);
    }

    #[test]
    fn a_write_takes_out_its_own_range_and_nothing_noted_after_it() {
        let mut unknown = Unknown::default();
        unknown.note(0..100);
        let since = unknown.last;
        unknown.settle(&(40..60), since);
        assert_eq!(ranges(&unknown), [0..40, 60..100]);
        unknown.note(200..300);
        unknown.settle(&(0..1000), since);
        assert_eq!(ranges(&unknown), [200..300]);
        unknown.settle(&(250..u64::MAX), unknown.last);
        assert_eq!(ranges(&unknown), [200..250]);
    }

    /// Bit by bit against a plain map of the first bytes of a file.
    #[test]
    fn what_is_unknown_is_what_a_map_of_every_byte_says() {
        const BYTES: u64 = 48;
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut below = |end: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % end
        };
        for _ in 0..50 {
            let (mut unknown, mut map) = (Unknown::default(), [false; BYTES as usize]);
            for _ in 0..60 {
                let start = below(BYTES);
                let range = start..start + 1 + below(BYTES - start);
                let noted = below(2) == 0;
                if noted {
                    unknown.note(range.clone());
                } else {
                    unknown.settle(&range, unknown.last);
                }
                for at in range {
                    map[at as usize] = noted;
                }
                let found = ranges(&unknown);
                for at in 0..BYTES {
                    let said = found.iter().any(|range| range.contains(&at));
                    assert_eq!(said, map[at as usize], "{at} of {found:?}");
                }
                assert!(found.iter().all(|range| !range.is_empty()));
                assert!(found.windows(2).all(|two| two[0].end < two[1].start));
            }
        }
    }
}
