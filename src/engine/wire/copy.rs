//! Copies between two files that are open on the server.
//!
//! Every step runs in a task that owns both files, so it goes to its end
//! whether or not the caller still waits, and nothing else is asked of them
//! until the server has answered it.

use std::sync::Arc;

use async_trait::async_trait;
use smb2::msg::create::{CreateDisposition, ShareAccess};
use smb2::types::flags::FileAccessMask;
use smb2::{CopyChunk, CopyChunkOutcome, ResumeKey, ServerSideCopyLimits};
use tokio::runtime::Handle;
use tokio::task::JoinHandle;

use super::ops::SHARE_ALL;
use super::work::{self, OpenFile};
use super::{WireEngine, convert};
use crate::copy::{CopyAbort, ServerCopy};
use crate::engine::EngineCopy;
use crate::error::{ShareError, VerifyFailure};
use crate::path::SharePath;

/// Both files, and how far the copy is. Dropping it before it is settled
/// removes the target.
pub(super) struct CopyFiles {
    engine: WireEngine,
    source: Arc<OpenFile>,
    target: Arc<OpenFile>,
    key: ResumeKey,
    len: u64,
    copied: u64,
    limits: ServerSideCopyLimits,
    /// Whether the target was kept or removed already.
    settled: bool,
    /// Where a drop, which can happen on any thread, leaves the removal.
    runtime: Handle,
}

impl Drop for CopyFiles {
    fn drop(&mut self) {
        if !self.settled {
            let (source, target) = (Arc::clone(&self.source), Arc::clone(&self.target));
            // On a runtime that is shutting down the task is dropped, and the
            // files are closed.
            self.runtime.spawn(async move {
                let _ = remove(&target).await;
                let _ = source.close().await;
            });
        }
    }
}

/// Removes the file through its own handle, and closes it.
async fn remove(file: &OpenFile) -> CopyAbort {
    let marked = file.mark_removed().await;
    let closed = file.close().await;
    match (marked, closed) {
        (Ok(()), Ok(())) => CopyAbort::Removed,
        (Ok(()), Err(error)) => CopyAbort::Unconfirmed(error),
        (Err(error), _) if error.ends_the_connection() || error == ShareError::Malformed => {
            CopyAbort::Unconfirmed(error)
        }
        (Err(error), _) => CopyAbort::Kept(error),
    }
}

/// The next part, in no more pieces and no longer ones than the limits allow.
fn part(copied: u64, len: u64, most: u32, limits: ServerSideCopyLimits) -> (Vec<CopyChunk>, u32) {
    let left = u32::try_from(len.saturating_sub(copied)).unwrap_or(u32::MAX);
    let whole = left.min(most).min(limits.max_data_size);
    let mut chunks = Vec::new();
    let mut taken = 0;
    for _ in 0..limits.max_chunks {
        let length = (whole - taken).min(limits.max_chunk_size);
        if length == 0 {
            break;
        }
        let at = copied + u64::from(taken);
        chunks.push(CopyChunk::new(at, at, length));
        taken += length;
    }
    (chunks, taken)
}

/// What both sides allow. `None` when the server's limits allow nothing.
fn within(
    ours: ServerSideCopyLimits,
    theirs: ServerSideCopyLimits,
) -> Option<ServerSideCopyLimits> {
    let limits = ServerSideCopyLimits {
        max_chunks: ours.max_chunks.min(theirs.max_chunks),
        max_chunk_size: ours.max_chunk_size.min(theirs.max_chunk_size),
        max_data_size: ours.max_data_size.min(theirs.max_data_size),
    };
    let usable = limits.max_chunks > 0 && limits.max_chunk_size > 0 && limits.max_data_size > 0;
    usable.then_some(limits)
}

impl CopyFiles {
    pub(super) async fn start(
        engine: WireEngine,
        from: &SharePath,
        to: &SharePath,
    ) -> Result<Self, ShareError> {
        let runtime = Handle::try_current().map_err(|_| ShareError::ConnectionLost)?;
        let (source, opened) = engine
            .clone()
            .open_itself(
                from,
                FileAccessMask::FILE_READ_DATA,
                SHARE_ALL,
                CreateDisposition::FileOpen,
            )
            .await?;
        // Asked for before anything is created: a server that does not copy
        // refuses here.
        let mut conn = engine.conn.clone();
        let key = engine.tree.request_resume_key(&mut conn, source.id()).await;
        let key = match key {
            Ok(key) => key,
            Err(error) => {
                let error = cause(&engine, convert::copy_error(error));
                let _ = source.close().await;
                return Err(error);
            }
        };
        // The server copies only into a file that is open for reading too, and
        // removes only through a handle that may delete.
        let made = engine
            .clone()
            .open_itself(
                to,
                FileAccessMask::FILE_READ_DATA
                    | FileAccessMask::FILE_WRITE_DATA
                    | FileAccessMask::FILE_WRITE_ATTRIBUTES
                    | FileAccessMask::DELETE,
                ShareAccess::FILE_SHARE_READ | ShareAccess::FILE_SHARE_DELETE,
                CreateDisposition::FileCreate,
            )
            .await;
        let (target, _) = match made {
            Ok(made) => made,
            Err(error) => {
                let _ = source.close().await;
                return Err(match error {
                    // To the caller the name is taken either way.
                    ShareError::IsADirectory => ShareError::AlreadyExists,
                    error => error,
                });
            }
        };
        Ok(Self {
            engine,
            source: Arc::new(source),
            target: Arc::new(target),
            key,
            len: opened.end_of_file,
            copied: 0,
            limits: ServerSideCopyLimits::CONSERVATIVE,
            settled: false,
            runtime,
        })
    }

    /// Copies a whole file and returns its length.
    pub(super) async fn whole(
        engine: WireEngine,
        from: &SharePath,
        to: &SharePath,
    ) -> Result<u64, ShareError> {
        let mut files = Self::start(engine, from, to).await?;
        let copied = files.to_the_end().await;
        files.close(copied).await
    }

    async fn to_the_end(&mut self) -> Result<(), ShareError> {
        while self.copied < self.len {
            self.step(ServerCopy::MAX_STEP_BYTES).await?;
        }
        match self.target.flush().await {
            // Without it the copy is not known to be on the disk.
            Err(ShareError::FlushUnsupported) => Err(ShareError::CopyUnsupported),
            flushed => flushed,
        }
    }

    async fn step(&mut self, most: u32) -> Result<(), ShareError> {
        self.engine.alive()?;
        // The second try is for a server that said it takes less at once.
        for _ in 0..2 {
            let (chunks, asked) = part(self.copied, self.len, most, self.limits);
            let mut conn = self.engine.conn.clone();
            let answer = self
                .engine
                .tree
                .copy_chunks(&mut conn, self.target.id(), &self.key, &chunks)
                .await
                .map_err(|error| cause(&self.engine, convert::chunk_error(error)))?;
            match answer {
                CopyChunkOutcome::Copied(done) => {
                    let wrote = done.total_bytes_written;
                    if wrote == 0 || wrote > u64::from(asked) {
                        return Err(ShareError::Malformed);
                    }
                    self.copied += wrote;
                    return Ok(());
                }
                CopyChunkOutcome::Rejected { limits } => {
                    self.limits = within(self.limits, limits).ok_or(ShareError::Malformed)?;
                }
            }
        }
        Err(ShareError::Malformed)
    }

    /// Whether the target is what was asked for, and on the server's disk.
    async fn check(&self) -> Result<(), ShareError> {
        if self.copied < self.len {
            return Err(ShareError::CopyIncomplete {
                copied: self.copied,
                len: self.len,
            });
        }
        if self.source.len().await? != self.len {
            return Err(ShareError::SourceChanged);
        }
        let found = self.target.len().await?;
        if found != self.len {
            return Err(ShareError::VerifyFailed(VerifyFailure::SizeDiffers {
                wrote: self.len,
                found,
            }));
        }
        self.target.flush().await
    }

    /// Closes both files, and keeps the target only when all went well.
    async fn close(mut self, done: Result<(), ShareError>) -> Result<u64, ShareError> {
        self.settled = true;
        let closed = match done {
            Ok(()) => self.target.close().await,
            Err(error) => {
                let _ = remove(&self.target).await;
                Err(error)
            }
        };
        let _ = self.source.close().await;
        closed.map(|()| self.len)
    }

    async fn abort(mut self) -> CopyAbort {
        self.settled = true;
        let removed = remove(&self.target).await;
        let _ = self.source.close().await;
        removed
    }
}

/// Says why the connection was lost, when that is what happened.
fn cause(engine: &WireEngine, error: ShareError) -> ShareError {
    match error {
        ShareError::ConnectionLost => engine.cause(smb2::Error::Disconnected),
        error => error,
    }
}

type Step = JoinHandle<(CopyFiles, Result<(), ShareError>)>;

pub(super) struct WireCopy {
    len: u64,
    copied: u64,
    /// Here between steps. Gone for good only when the runtime ended a step.
    files: Option<CopyFiles>,
    /// The step that has them meanwhile, also when its caller stopped waiting.
    running: Option<Step>,
}

impl WireCopy {
    pub(super) fn new(files: CopyFiles) -> Self {
        Self {
            len: files.len,
            copied: files.copied,
            files: Some(files),
            running: None,
        }
    }

    /// Waits for the step that is running, and returns its answer.
    async fn settle(&mut self) -> Result<(), ShareError> {
        let Some(step) = &mut self.running else {
            return Ok(());
        };
        let ended = step.await;
        self.running = None;
        let (files, done) = ended.map_err(|_| ShareError::ConnectionLost)?;
        self.copied = files.copied;
        self.files = Some(files);
        done
    }
}

#[async_trait]
impl EngineCopy for WireCopy {
    fn len(&self) -> u64 {
        self.len
    }

    fn copied(&self) -> u64 {
        self.copied
    }

    async fn step(&mut self, most: u32) -> Result<(), ShareError> {
        self.settle().await?;
        if self.files.is_some() && self.copied == self.len {
            return Ok(());
        }
        let mut files = self.files.take().ok_or(ShareError::ConnectionLost)?;
        self.running = Some(tokio::spawn(async move {
            let done = files.step(most).await;
            (files, done)
        }));
        self.settle().await
    }

    async fn finish(mut self: Box<Self>) -> Result<u64, ShareError> {
        work::finished(tokio::spawn(async move {
            let settled = self.settle().await;
            let files = self.files.take().ok_or(ShareError::ConnectionLost)?;
            let done = match settled {
                Ok(()) => files.check().await,
                Err(error) => Err(error),
            };
            files.close(done).await
        }))
        .await
    }

    async fn abort(mut self: Box<Self>) -> CopyAbort {
        let aborted = tokio::spawn(async move {
            let _ = self.settle().await;
            match self.files.take() {
                Some(files) => files.abort().await,
                None => CopyAbort::Unconfirmed(ShareError::ConnectionLost),
            }
        });
        aborted
            .await
            .unwrap_or(CopyAbort::Unconfirmed(ShareError::ConnectionLost))
    }
}

#[cfg(test)]
mod tests {
    use smb2::msg::copychunk::SrvCopychunkCopy;
    use smb2::pack::{ReadCursor, Unpack};
    use smb2::types::FileId;
    use smb2::types::status::NtStatus;

    use super::super::scripted::{Asked, FILE, Request, Script, Server, connected};
    use super::*;
    use crate::engine::Engine;
    use crate::error::Command;
    use crate::path::NamePolicy;

    const OPEN: FileId = FileId {
        persistent: 21,
        volatile: 22,
    };
    const MIB: u32 = 1024 * 1024;

    fn path(text: &str) -> SharePath {
        SharePath::parse(text, NamePolicy::Refuse).unwrap()
    }

    fn control(request: &Request) -> (u32, FileId) {
        let Asked::Ioctl(asked) = &request.asked else {
            panic!("not a control request");
        };
        (asked.ctl_code, asked.file_id)
    }

    /// A copy that has started: the source is `OPEN` and holds `len` bytes, and
    /// the target is `FILE`.
    async fn started(len: u64) -> (ServerCopy, Server) {
        let (engine, mut server) = connected(Script::default()).await;
        let (from, to) = (path("from"), path("to"));
        let (copy, ()) = tokio::join!(engine.start_copy(&from, &to), async {
            assert_eq!(server.opened_with(OPEN, len).await.name, "from");
            let key = server.next().await;
            assert_eq!(control(&key), (0x0014_0078, OPEN));
            server.controlled_with(&key, vec![7; 28]).await;
            let made = server.opened(FILE).await;
            assert_eq!(made.name, "to");
            assert_eq!(made.create_disposition, CreateDisposition::FileCreate);
            assert!(made.desired_access.contains(FileAccessMask::DELETE));
        });
        (ServerCopy::new(copy.unwrap()), server)
    }

    /// Expects a request for a part. Returns where each piece begins and how
    /// long it is.
    async fn asked_part(server: &mut Server) -> (Request, Vec<(u64, u32)>) {
        let request = server.next().await;
        assert_eq!(control(&request), (0x0014_40F2, FILE));
        let Asked::Ioctl(asked) = &request.asked else {
            panic!("not a control request");
        };
        let part = SrvCopychunkCopy::unpack(&mut ReadCursor::new(&asked.input_data)).unwrap();
        assert_eq!(part.source_key, [7; 24]);
        let pieces = part.chunks.iter().map(|chunk| {
            assert_eq!(chunk.source_offset, chunk.target_offset);
            (chunk.source_offset, chunk.length)
        });
        let pieces = pieces.collect();
        (request, pieces)
    }

    async fn copied(server: &mut Server, request: &Request, bytes: u32) {
        let done = [1, 0, bytes].map(u32::to_le_bytes).concat();
        server.controlled_with(request, done).await;
    }

    /// Expects the target to be removed through its own handle, and both files
    /// to be closed.
    async fn removed(server: &mut Server) {
        assert_eq!(removal(server).await, FILE);
        assert_eq!(server.closed().await, FILE);
        assert_eq!(server.closed().await, OPEN);
    }

    /// Expects the target's removal, and returns the handle it is asked of.
    async fn removal(server: &mut Server) -> FileId {
        let request = server.next().await;
        let Asked::SetInfo(asked) = &request.asked else {
            panic!("nothing is set");
        };
        assert_eq!((asked.file_info_class, &asked.buffer[..]), (13, &[1][..]));
        server.resized(&request).await;
        asked.file_id
    }

    fn standard(len: u64) -> Vec<u8> {
        let mut standard = vec![0; 24];
        standard[8..16].copy_from_slice(&len.to_le_bytes());
        standard
    }

    #[tokio::test]
    async fn each_step_is_one_request_that_goes_on_where_the_last_ended() {
        let len = u64::from(17 * MIB + 5);
        let (mut copy, mut server) = started(len).await;
        assert_eq!((copy.len(), copy.copied()), (len, 0));
        let (step, ()) = tokio::join!(copy.step(), async {
            let (request, pieces) = asked_part(&mut server).await;
            let expected: Vec<_> = (0..16).map(|n| (n * u64::from(MIB), MIB)).collect();
            assert_eq!(pieces, expected);
            // Less than it was asked for, and it says so.
            copied(&mut server, &request, 10 * MIB).await;
        });
        let step = step.unwrap();
        assert_eq!((step.copied, step.complete), (u64::from(10 * MIB), false));
        let (step, ()) = tokio::join!(copy.step(), async {
            let (request, pieces) = asked_part(&mut server).await;
            assert_eq!(pieces.first(), Some(&(u64::from(10 * MIB), MIB)));
            assert_eq!(pieces.last(), Some(&(u64::from(17 * MIB), 5)));
            copied(&mut server, &request, 7 * MIB + 5).await;
        });
        let step = step.unwrap();
        assert_eq!((step.copied, step.complete), (len, true));
        // Nothing is left, so nothing is asked.
        assert_eq!(copy.step().await, Ok(step));

        let (finished, ()) = tokio::join!(copy.finish(), async {
            server.length(standard(len)).await;
            server.length(standard(len)).await;
            let flush = server.next().await;
            assert!(matches!(flush.asked, Asked::Flush(FILE)));
            server.flushed(&flush).await;
            assert_eq!(server.closed().await, FILE);
            assert_eq!(server.closed().await, OPEN);
        });
        assert_eq!(finished, Ok(len));
    }

    #[tokio::test]
    async fn a_step_keeps_to_what_the_server_and_the_caller_allow() {
        let (mut copy, mut server) = started(u64::from(MIB)).await;
        let (step, ()) = tokio::join!(copy.step(), async {
            let (request, pieces) = asked_part(&mut server).await;
            assert_eq!(pieces, [(0, MIB)]);
            server.limited(&request, [2, 1000, 1500]).await;
            let (request, pieces) = asked_part(&mut server).await;
            assert_eq!(pieces, [(0, 1000), (1000, 500)]);
            copied(&mut server, &request, 1500).await;
        });
        assert_eq!(step.unwrap().copied, 1500);
        copy.set_step_bytes(700);
        let (step, ()) = tokio::join!(copy.step(), async {
            let (request, pieces) = asked_part(&mut server).await;
            assert_eq!(pieces, [(1500, 700)]);
            copied(&mut server, &request, 700).await;
        });
        assert_eq!(step.unwrap().copied, 2200);
    }

    #[tokio::test]
    async fn an_answer_that_makes_no_sense_ends_the_step() {
        let (mut copy, mut server) = started(100).await;
        for bytes in [0, 101] {
            let (step, ()) = tokio::join!(copy.step(), async {
                let (request, _) = asked_part(&mut server).await;
                copied(&mut server, &request, bytes).await;
            });
            assert_eq!(step, Err(ShareError::Malformed));
        }
        // Limits that allow nothing, and ones that were kept to already.
        let (step, ()) = tokio::join!(copy.step(), async {
            let (request, _) = asked_part(&mut server).await;
            server.limited(&request, [0, 0, 0]).await;
        });
        assert_eq!(step, Err(ShareError::Malformed));
        let (step, ()) = tokio::join!(copy.step(), async {
            for _ in 0..2 {
                let (request, _) = asked_part(&mut server).await;
                server.limited(&request, [16, MIB, 16 * MIB]).await;
            }
        });
        assert_eq!(step, Err(ShareError::Malformed));
        assert_eq!(copy.copied(), 0);
    }

    #[tokio::test]
    async fn a_server_without_copies_refuses_before_anything_is_made() {
        let (engine, mut server) = connected(Script::default()).await;
        let (from, to) = (path("from"), path("to"));
        let (copy, ()) = tokio::join!(engine.start_copy(&from, &to), async {
            server.opened_with(OPEN, 10).await;
            let key = server.next().await;
            server.refuse(&key, NtStatus::NOT_SUPPORTED).await;
            assert_eq!(server.closed().await, OPEN);
        });
        assert_eq!(copy.err(), Some(ShareError::CopyUnsupported));
    }

    #[tokio::test]
    async fn a_failed_step_says_why_and_can_be_aborted() {
        for (status, expected) in [
            (0xC000_00BB, ShareError::CopyUnsupported),
            (0xC000_001F, ShareError::SourceChanged),
            (0xC000_007F, ShareError::NoRoom),
            (0xC000_0022, ShareError::AccessDenied),
        ] {
            let (mut copy, mut server) = started(10).await;
            let (step, ()) = tokio::join!(copy.step(), async {
                let (request, _) = asked_part(&mut server).await;
                server.refuse(&request, NtStatus(status)).await;
            });
            assert_eq!(step, Err(expected));
            let (aborted, ()) = tokio::join!(copy.abort(), removed(&mut server));
            assert_eq!(aborted, CopyAbort::Removed);
        }
    }

    #[tokio::test]
    async fn an_abort_says_what_became_of_the_file() {
        let (copy, mut server) = started(10).await;
        let (aborted, ()) = tokio::join!(copy.abort(), async {
            let request = server.next().await;
            server.refuse(&request, NtStatus::CANNOT_DELETE).await;
            assert_eq!(server.closed().await, FILE);
            assert_eq!(server.closed().await, OPEN);
        });
        assert_eq!(aborted, CopyAbort::Kept(ShareError::ReadOnly));

        let (copy, server) = started(10).await;
        drop(server);
        assert_eq!(
            copy.abort().await,
            CopyAbort::Unconfirmed(ShareError::ConnectionLost)
        );
    }

    #[tokio::test]
    async fn a_copy_that_is_not_whole_is_not_finished() {
        let (copy, mut server) = started(10).await;
        let (finished, ()) = tokio::join!(copy.finish(), removed(&mut server));
        assert_eq!(
            finished,
            Err(ShareError::CopyIncomplete { copied: 0, len: 10 })
        );

        let differs = VerifyFailure::SizeDiffers { wrote: 0, found: 1 };
        for (source, target, expected) in [
            (1, None, ShareError::SourceChanged),
            (0, Some(1), ShareError::VerifyFailed(differs)),
        ] {
            let (copy, mut server) = started(0).await;
            assert!(copy.is_complete());
            let (finished, ()) = tokio::join!(copy.finish(), async {
                server.length(standard(source)).await;
                if let Some(target) = target {
                    server.length(standard(target)).await;
                }
                removed(&mut server).await;
            });
            assert_eq!(finished, Err(expected));
        }
    }

    #[tokio::test]
    async fn a_dropped_copy_removes_its_file_by_its_handle() {
        let (copy, mut server) = started(10).await;
        drop(copy);
        removed(&mut server).await;
    }

    #[tokio::test]
    async fn a_copy_dropped_during_a_step_ends_that_step_first() {
        let (mut copy, mut server) = started(10).await;
        let request = tokio::select! {
            biased;
            _ = copy.step() => panic!("the step was not answered"),
            (request, _) = asked_part(&mut server) => request,
        };
        drop(copy);
        copied(&mut server, &request, 10).await;
        removed(&mut server).await;
    }

    #[tokio::test]
    async fn a_step_nobody_waited_for_is_collected_by_the_next() {
        let (mut copy, mut server) = started(30).await;
        copy.set_step_bytes(10);
        for (answer, expected) in [(true, Ok(20)), (false, Err(0xC0AB_CDEF))] {
            let (request, pieces) = tokio::select! {
                biased;
                _ = copy.step() => panic!("the step was not answered"),
                asked = asked_part(&mut server) => asked,
            };
            if answer {
                assert_eq!(pieces, [(0, 10)]);
                copied(&mut server, &request, 10).await;
                let (step, ()) = tokio::join!(copy.step(), async {
                    let (request, pieces) = asked_part(&mut server).await;
                    assert_eq!(pieces, [(10, 10)]);
                    copied(&mut server, &request, 10).await;
                });
                assert_eq!(step.map(|step| step.copied), expected.map_err(protocol));
            } else {
                server.refuse(&request, NtStatus(0xC0AB_CDEF)).await;
                let step = copy.step().await;
                assert_eq!(step.map(|step| step.copied), expected.map_err(protocol));
            }
        }
        assert_eq!(copy.copied(), 20);
    }

    fn protocol(status: u32) -> ShareError {
        ShareError::Protocol {
            command: Command::Ioctl,
            status,
        }
    }
}
