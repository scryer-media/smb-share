//! Open files and listings on the server.

use std::collections::VecDeque;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use smb2::pack::FileTime;
use smb2::{DirectoryEntry, DirectoryReader, FileAttributes, FileInfo, FileWriter};

use super::WireEngine;
use super::work::{OpenFile, finished, fundable};
use crate::engine::{
    EngineRead, EngineWrite, Entry, EntryKind, FileFacts, FileIdentity, ListSource,
};
use crate::error::ShareError;
use crate::path::{NamePolicy, NameRefused, ShareName};

/// 100 ns steps from 1601, where SMB times begin, to 1970.
const UNIX_EPOCH_STEPS: u64 = 116_444_736_000_000_000;
const STEPS_PER_SECOND: u64 = 10_000_000;

pub(super) struct WireRead {
    pub(super) file: OpenFile,
    /// The file's length when it was opened.
    pub(super) size: u64,
}

#[async_trait]
impl EngineRead for WireRead {
    fn size(&self) -> u64 {
        self.size
    }

    async fn read_at(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, ShareError> {
        let engine = &self.file.engine;
        engine.alive()?;
        // Asking no further than the end saves the question that would only
        // find it.
        let left = u32::try_from(self.size.saturating_sub(offset)).unwrap_or(u32::MAX);
        let len = len.min(left);
        let step = fundable(engine.capabilities.max_read, engine.conn.credit_ceiling());
        let mut bytes = Vec::new();
        loop {
            let have = len_of(&bytes);
            let asked = len.saturating_sub(have).min(step);
            if asked == 0 {
                return Ok(bytes);
            }
            let piece = self
                .file
                .read(offset.saturating_add(u64::from(have)), asked)
                .await?;
            let ended = len_of(&piece) < asked;
            if bytes.is_empty() {
                bytes = piece;
            } else {
                bytes.extend_from_slice(&piece);
            }
            // The file was cut since it was opened.
            if ended {
                return Ok(bytes);
            }
        }
    }

    async fn facts(&mut self) -> Result<FileFacts, ShareError> {
        self.file.engine.alive()?;
        self.file.facts().await
    }

    async fn close(self: Box<Self>) {
        // The file was only read; there is nothing a failed close could lose.
        let _ = finished(tokio::spawn(async move { self.file.close().await })).await;
    }
}

pub(super) struct WireWrite {
    pub(super) engine: WireEngine,
    pub(super) file: FileWriter,
    /// Where this writer began. The library counts from there.
    pub(super) base: u64,
}

#[async_trait]
impl EngineWrite for WireWrite {
    async fn write(&mut self, chunk: &[u8]) -> Result<(), ShareError> {
        self.engine.alive()?;
        self.file
            .write_chunk(chunk)
            .await
            .map_err(|error| self.engine.cause(error))
    }

    async fn flush_durable(&mut self) -> Result<(u64, Option<FileIdentity>), ShareError> {
        self.engine.alive()?;
        let flushed = self
            .file
            .flush_checkpoint()
            .await
            .map_err(|error| self.engine.cause(error))?;
        Ok((flushed.offset, flushed.identity.map(identity)))
    }

    fn confirmed(&self) -> u64 {
        self.base.saturating_add(self.file.bytes_written())
    }

    async fn finish(self: Box<Self>) -> Result<u64, ShareError> {
        self.engine.alive()?;
        let Self { engine, file, base } = *self;
        let written = file.finish().await.map_err(|error| engine.cause(error))?;
        Ok(base.saturating_add(written))
    }

    async fn abort(self: Box<Self>) {
        let _ = self.file.abort().await;
    }
}

pub(super) struct WireListing {
    pub(super) engine: WireEngine,
    pub(super) reader: DirectoryReader,
    pub(super) volume: Option<u64>,
    /// Names from the last reply that `ShareName` cannot hold, not reported
    /// yet.
    pub(super) refused: VecDeque<NameRefused>,
}

#[async_trait]
impl ListSource for WireListing {
    async fn next(&mut self) -> Result<Option<Vec<Entry>>, ShareError> {
        if let Some(reason) = self.refused.pop_front() {
            return Err(ShareError::NameInvalid(reason));
        }
        loop {
            self.engine.alive()?;
            let batch = self
                .reader
                .next_batch()
                .await
                .map_err(|error| self.engine.cause(error))?;
            let Some(batch) = batch else {
                return Ok(None);
            };
            let mut entries = Vec::with_capacity(batch.len());
            for found in batch {
                if matches!(found.name.as_str(), "." | "..") {
                    continue;
                }
                match ShareName::new(&found.name, NamePolicy::Refuse) {
                    Ok(name) => entries.push(listed(name, &found, self.volume)),
                    Err(reason) => self.refused.push_back(reason),
                }
            }
            if !entries.is_empty() {
                return Ok(Some(entries));
            }
            if let Some(reason) = self.refused.pop_front() {
                return Err(ShareError::NameInvalid(reason));
            }
        }
    }
}

fn listed(name: ShareName, found: &DirectoryEntry, volume: Option<u64>) -> Entry {
    let identity = match (volume, found.index_number) {
        (Some(volume), Some(file)) if file != 0 => Some(FileIdentity { volume, file }),
        _ => None,
    };
    let kind = kind(found.attributes, found.is_directory);
    Entry {
        name,
        kind,
        size: size(kind, found.size),
        modified: system_time(found.modified),
        // The reply has it, and the library does not pass it on.
        accessed: None,
        created: known_time(found.created),
        read_only: found.attributes.contains(FileAttributes::READONLY),
        identity,
    }
}

pub(super) fn entry(name: ShareName, found: &FileInfo, identity: Option<FileIdentity>) -> Entry {
    let kind = kind(found.attributes, found.is_directory);
    Entry {
        name,
        kind,
        size: size(kind, found.size),
        modified: system_time(found.modified),
        accessed: known_time(found.accessed),
        created: known_time(found.created),
        read_only: found.attributes.contains(FileAttributes::READONLY),
        identity,
    }
}

/// A folder's size is whatever the server's disk says about its own records,
/// so it is given as zero.
fn size(kind: EntryKind, size: u64) -> u64 {
    match kind {
        EntryKind::File | EntryKind::Link => size,
        EntryKind::Dir => 0,
    }
}

fn kind(attributes: FileAttributes, is_directory: bool) -> EntryKind {
    if attributes.contains(FileAttributes::REPARSE_POINT) {
        EntryKind::Link
    } else if is_directory {
        EntryKind::Dir
    } else {
        EntryKind::File
    }
}

pub(super) fn identity(found: smb2::FileIdentity) -> FileIdentity {
    FileIdentity {
        volume: u64::from(found.volume_serial),
        file: found.index_number,
    }
}

/// A server that does not keep a time sends zero.
pub(super) fn known_time(time: FileTime) -> Option<SystemTime> {
    match time {
        FileTime(0) => None,
        time => Some(system_time(time)),
    }
}

pub(super) fn system_time(FileTime(steps): FileTime) -> SystemTime {
    let span = |steps: u64| {
        Duration::from_secs(steps / STEPS_PER_SECOND)
            + Duration::from_nanos((steps % STEPS_PER_SECOND) * 100)
    };
    let time = if steps >= UNIX_EPOCH_STEPS {
        UNIX_EPOCH.checked_add(span(steps - UNIX_EPOCH_STEPS))
    } else {
        UNIX_EPOCH.checked_sub(span(UNIX_EPOCH_STEPS - steps))
    };
    time.unwrap_or(UNIX_EPOCH)
}

/// The nearest time SMB can hold. Zero and anything with the top bit set mean
/// something else to a server.
pub(super) fn file_time(at: SystemTime) -> FileTime {
    let steps = |span: Duration| u64::try_from(span.as_nanos() / 100).unwrap_or(u64::MAX);
    let steps = match at.duration_since(UNIX_EPOCH) {
        Ok(after) => UNIX_EPOCH_STEPS.saturating_add(steps(after)),
        Err(before) => UNIX_EPOCH_STEPS.saturating_sub(steps(before.duration())),
    };
    FileTime(steps.clamp(1, i64::MAX.unsigned_abs()))
}

fn len_of(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_survive_the_way_there_and_back() {
        for at in [
            UNIX_EPOCH,
            UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_700),
            UNIX_EPOCH - Duration::from_secs(86_400),
        ] {
            assert_eq!(system_time(file_time(at)), at);
        }
    }

    #[test]
    fn a_time_the_server_does_not_keep_is_none() {
        assert_eq!(known_time(FileTime(0)), None);
        assert_eq!(known_time(file_time(UNIX_EPOCH)), Some(UNIX_EPOCH));
    }

    #[test]
    fn a_time_smb_cannot_hold_becomes_the_nearest_one() {
        let five_centuries = Duration::from_secs(500 * 365 * 86_400);
        assert_eq!(file_time(UNIX_EPOCH - five_centuries), FileTime(1));
        let far = Duration::from_secs(1_000_000 * 365 * 86_400);
        assert_eq!(
            file_time(UNIX_EPOCH + far),
            FileTime(i64::MAX.unsigned_abs())
        );
    }

    #[test]
    fn any_time_from_a_server_is_read_without_overflow() {
        for steps in [0, 1, UNIX_EPOCH_STEPS, u64::MAX] {
            let _ = system_time(FileTime(steps));
        }
    }
}
