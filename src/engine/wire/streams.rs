//! Open files and listings on the server.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use smb2::pack::FileTime;
use smb2::{Bytes, DirectoryEntry, DirectoryReader, FileAttributes, FileInfo, FileWriter};
use tokio::sync::OwnedSemaphorePermit;

use super::WireEngine;
use super::work::{OpenFile, finished, fundable};
use crate::engine::ahead::{Ranges, ReadAhead, Window};
use crate::engine::{
    EngineRead, EngineWrite, Entry, EntryKind, FileFacts, FileIdentity, ListSource,
};
use crate::error::ShareError;
use crate::path::{NamePolicy, NameRefused, ShareName};

/// 100 ns steps from 1601, where SMB times begin, to 1970.
const UNIX_EPOCH_STEPS: u64 = 116_444_736_000_000_000;
const STEPS_PER_SECOND: u64 = 10_000_000;

/// The file of a reader. Each of its requests holds one of these, so the file
/// is closed after the last of them.
struct Opened(Arc<OpenFile>);

impl Ranges for Opened {
    type Room = OwnedSemaphorePermit;
    type Bytes = Bytes;

    fn alive(&self) -> Result<(), ShareError> {
        self.0.engine.alive()
    }

    fn largest(&self) -> u32 {
        let engine = &self.0.engine;
        fundable(engine.capabilities.max_read, engine.conn.credit_ceiling())
    }

    fn room(&self, len: u32) -> Option<OwnedSemaphorePermit> {
        self.0.engine.room_now(len)
    }

    fn read(
        &self,
        offset: u64,
        len: u32,
    ) -> impl Future<Output = Result<Bytes, ShareError>> + Send + 'static {
        let file = Arc::clone(&self.0);
        async move { file.read(offset, len).await }
    }
}

pub(super) struct WireRead(Window<Opened>);

impl WireRead {
    /// `size` is the file's length when it was opened.
    pub(super) fn new(file: OpenFile, size: u64) -> Self {
        Self(Window::new(Opened(Arc::new(file)), size))
    }
}

#[async_trait]
impl EngineRead for WireRead {
    fn size(&self) -> u64 {
        self.0.size()
    }

    fn set_ahead(&mut self, ahead: ReadAhead) {
        self.0.set_ahead(ahead);
    }

    async fn read_at(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, ShareError> {
        self.0.read_at(offset, len).await
    }

    async fn facts(&mut self) -> Result<FileFacts, ShareError> {
        self.0.forget();
        let file = &self.0.source().0;
        file.engine.alive()?;
        file.facts().await
    }

    async fn close(self: Box<Self>) {
        // The file was only read; there is nothing a failed close could lose.
        let _ = finished(tokio::spawn(async move {
            let Opened(file) = self.0.stop().await;
            file.close().await
        }))
        .await;
    }
}

pub(super) struct WireWrite {
    pub(super) engine: WireEngine,
    pub(super) file: FileWriter,
    /// Where this writer began. The library counts from there.
    pub(super) base: u64,
    /// Which file it is, when the server said so as it was created. The
    /// library knows only what it asked itself.
    pub(super) identity: Option<smb2::FileIdentity>,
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
        Ok((
            flushed.offset,
            flushed.identity.or(self.identity).map(identity),
        ))
    }

    fn confirmed(&self) -> u64 {
        self.base.saturating_add(self.file.bytes_written())
    }

    async fn finish(self: Box<Self>) -> Result<u64, ShareError> {
        self.engine.alive()?;
        let Self {
            engine, file, base, ..
        } = *self;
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

#[cfg(test)]
mod tests {
    use smb2::types::status::NtStatus;

    use super::super::scripted::{Asked, FILE, MAX_TRANSFER, Request, Script, Server, connected};
    use super::*;
    use crate::engine::Engine;
    use crate::path::SharePath;

    /// Fails a test that would otherwise wait for ever.
    async fn within<T>(wait: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(60), wait)
            .await
            .expect("in time")
    }

    /// One read of the largest size, counted from the start of the file.
    fn part(number: u64) -> u64 {
        number * u64::from(MAX_TRANSFER)
    }

    fn content(number: u64) -> Vec<u8> {
        vec![number as u8 + 1; MAX_TRANSFER as usize]
    }

    /// Expects a read of one whole part, and says which.
    async fn whole(server: &mut Server) -> (Request, u64) {
        let request = server.next().await;
        let Asked::Read(asked) = &request.asked else {
            panic!("not a read");
        };
        assert_eq!((asked.file_id, asked.length), (FILE, MAX_TRANSFER));
        let number = asked.offset / part(1);
        assert_eq!(asked.offset, part(number));
        (request, number)
    }

    /// A reader of a file of `parts` parts that has read the first one.
    async fn started(parts: u64) -> (Box<dyn EngineRead>, Server) {
        let (engine, mut server) = connected(Script::default()).await;
        let name = SharePath::parse("file", NamePolicy::Refuse).unwrap();
        let (opened, _) = tokio::join!(
            engine.open_read(&name),
            server.opened_with(FILE, part(parts))
        );
        let mut reader = opened.unwrap();
        let (first, ()) = tokio::join!(reader.read_at(0, MAX_TRANSFER), async {
            let (request, number) = whole(&mut server).await;
            server.read(&request, content(number)).await;
        });
        assert!(first == Ok(content(0)));
        (reader, server)
    }

    /// The reads that were sent before the file was closed, and nothing else.
    async fn closed_after_reads(server: &mut Server) {
        loop {
            match server.next().await.asked {
                Asked::Read(asked) => assert_eq!(asked.file_id, FILE),
                Asked::Close(file) => {
                    assert_eq!(file, FILE);
                    return;
                }
                _ => panic!("neither a read nor the close"),
            }
        }
    }

    #[tokio::test]
    async fn reads_in_order_overlap_and_are_closed_after_the_last() {
        within(async {
            let (mut reader, mut server) = started(20).await;
            let (second, ()) = tokio::join!(reader.read_at(part(1), MAX_TRANSFER), async {
                let (needed, first) = whole(&mut server).await;
                let (ahead, next) = whole(&mut server).await;
                assert_eq!((first, next), (1, 2));
                server.read(&ahead, content(next)).await;
                server.read(&needed, content(first)).await;
            });
            assert!(second == Ok(content(1)));
            // The one after is on its way before anything asks for it.
            let (ahead, number) = whole(&mut server).await;
            assert_eq!(number, 3);
            assert!(reader.read_at(part(2), MAX_TRANSFER).await == Ok(content(2)));
            server.read(&ahead, content(number)).await;
            assert!(reader.read_at(part(3), MAX_TRANSFER).await == Ok(content(3)));
            drop(reader);
            closed_after_reads(&mut server).await;
        })
        .await;
    }

    #[tokio::test]
    async fn a_reader_closes_with_reads_unanswered() {
        within(async {
            let (mut reader, mut server) = started(20).await;
            let (second, _unanswered) =
                tokio::join!(reader.read_at(part(1), MAX_TRANSFER), async {
                    let (needed, number) = whole(&mut server).await;
                    let ahead = whole(&mut server).await;
                    server.read(&needed, content(number)).await;
                    ahead
                });
            assert!(second == Ok(content(1)));
            tokio::select! {
                () = reader.close() => panic!("the close is not answered"),
                () = closed_after_reads(&mut server) => {}
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_short_reply_among_overlapping_ones_is_asked_for_the_rest() {
        within(async {
            let (mut reader, mut server) = started(4).await;
            let short = MAX_TRANSFER as usize - 1000;
            let (second, ()) = tokio::join!(reader.read_at(part(1), MAX_TRANSFER), async {
                let (needed, first) = whole(&mut server).await;
                let (ahead, next) = whole(&mut server).await;
                server.read(&ahead, content(next)).await;
                server.read(&needed, content(first)[..short].to_vec()).await;
                let rest = server.next().await;
                let Asked::Read(asked) = &rest.asked else {
                    panic!("not a read");
                };
                assert_eq!((asked.offset, asked.length), (part(1) + short as u64, 1000));
                server.read(&rest, content(first)[short..].to_vec()).await;
            });
            assert!(second == Ok(content(1)));
            assert!(reader.read_at(part(2), MAX_TRANSFER).await == Ok(content(2)));
        })
        .await;
    }

    #[tokio::test]
    async fn a_refusal_ahead_answers_the_call_that_reaches_it_once() {
        within(async {
            for (status, answer) in [
                (NtStatus::ACCESS_DENIED, Err(ShareError::AccessDenied)),
                (NtStatus::END_OF_FILE, Ok(Vec::new())),
            ] {
                let (mut reader, mut server) = started(3).await;
                let (second, ()) = tokio::join!(reader.read_at(part(1), MAX_TRANSFER), async {
                    let (needed, first) = whole(&mut server).await;
                    let (ahead, _) = whole(&mut server).await;
                    server.refuse(&ahead, status).await;
                    server.read(&needed, content(first)).await;
                });
                assert!(second == Ok(content(1)));
                assert_eq!(reader.read_at(part(2), MAX_TRANSFER).await, answer);
                let (again, ()) = tokio::join!(reader.read_at(part(2), MAX_TRANSFER), async {
                    let (request, number) = whole(&mut server).await;
                    server.read(&request, content(number)).await;
                });
                assert!(again == Ok(content(2)));
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_connection_lost_under_overlapping_reads_is_lost_for_good() {
        within(async {
            let (mut reader, mut server) = started(20).await;
            let (second, ()) = tokio::join!(reader.read_at(part(1), MAX_TRANSFER), async {
                whole(&mut server).await;
                whole(&mut server).await;
                drop(server);
            });
            let lost = Err(ShareError::ConnectionLost);
            assert_eq!(second, lost);
            assert_eq!(reader.read_at(part(1), MAX_TRANSFER).await, lost);
            reader.close().await;
        })
        .await;
    }

    #[tokio::test]
    async fn a_server_that_funds_few_requests_is_read_to_the_end() {
        const PARTS: u64 = 40;
        within(async {
            let script = Script {
                grant: 4,
                ..Script::default()
            };
            let (engine, mut server) = connected(script).await;
            let name = SharePath::parse("file", NamePolicy::Refuse).unwrap();
            let (opened, _) = tokio::join!(
                engine.open_read(&name),
                server.opened_with(FILE, part(PARTS))
            );
            let mut reader = opened.unwrap();
            // From here on each answer gives back what its request took.
            server.set_grant(8);
            let funded = engine.conn.credits();
            assert!((8..64).contains(&funded), "{funded}");
            let reading = async {
                for number in 0..PARTS {
                    let read = reader.read_at(part(number), MAX_TRANSFER).await;
                    assert!(read == Ok(content(number)));
                }
                reader.close().await;
            };
            let serving = async {
                for expected in 0..PARTS {
                    let (request, number) = whole(&mut server).await;
                    assert_eq!(number, expected);
                    server.read(&request, content(number)).await;
                }
                assert_eq!(server.closed().await, FILE);
            };
            tokio::join!(reading, serving);
        })
        .await;
    }

    #[tokio::test]
    async fn short_calls_in_order_become_long_requests_that_are_funded() {
        const PARTS: u64 = 40;
        const PIECE: u32 = MAX_TRANSFER / 8;
        within(async {
            let script = Script {
                grant: 4,
                ..Script::default()
            };
            let (engine, mut server) = connected(script).await;
            let name = SharePath::parse("file", NamePolicy::Refuse).unwrap();
            let (opened, _) = tokio::join!(
                engine.open_read(&name),
                server.opened_with(FILE, part(PARTS))
            );
            let mut reader = opened.unwrap();
            server.set_grant(8);
            let reading = async {
                for piece in 0..PARTS * 8 {
                    let offset = piece * u64::from(PIECE);
                    let read = reader.read_at(offset, PIECE).await.unwrap();
                    let same = |&byte| byte == (piece / 8) as u8 + 1;
                    assert!(read.len() == PIECE as usize && read.iter().all(same));
                }
                reader.close().await;
            };
            let serving = async {
                let (mut at, mut longest, mut requests) = (0, 0, 0);
                while at < part(PARTS) {
                    let request = server.next().await;
                    let Asked::Read(asked) = &request.asked else {
                        panic!("not a read");
                    };
                    assert_eq!(asked.offset, at);
                    assert!(asked.length <= MAX_TRANSFER);
                    at += u64::from(asked.length);
                    longest = longest.max(asked.length);
                    requests += 1;
                    let bytes = (asked.offset..at).map(|at| (at / part(1)) as u8 + 1);
                    let bytes = bytes.collect();
                    server.read(&request, bytes).await;
                }
                assert!(longest >= 4 * PIECE, "{longest}");
                assert!(requests < PARTS * 5, "{requests}");
                assert_eq!(server.closed().await, FILE);
            };
            tokio::join!(reading, serving);
        })
        .await;
    }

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
