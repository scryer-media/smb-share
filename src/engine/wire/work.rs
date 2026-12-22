//! Files open for reading and writing at any position.
//!
//! Every request runs in a task of its own, so it goes to its end whether or
//! not the caller still waits, and holds the file's gate until the server has
//! answered it. That keeps a request from reaching the server after the file
//! is closed, when the server may have given the same id to another file.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use smb2::client::connection::Frame;
use smb2::client::stream::FileDownload;
use smb2::msg::create::{
    CreateDisposition, CreateRequest, CreateResponse, ImpersonationLevel, ShareAccess,
};
use smb2::msg::flush::FlushRequest;
use smb2::msg::query_info::{InfoType, QueryInfoRequest, QueryInfoResponse};
use smb2::msg::read::{ReadRequest, ReadResponse};
use smb2::msg::set_info::SetInfoRequest;
use smb2::msg::write::{WriteRequest, WriteResponse};
use smb2::pack::{Pack, ReadCursor, Unpack};
use smb2::types::flags::FileAccessMask;
use smb2::types::status::NtStatus;
use smb2::types::{Command, CreditCharge, FileId, OplockLevel};
use smb2::{FileAttributes, UPLOAD_CHUNK_SIZE};
use tokio::sync::{OwnedRwLockReadGuard, OwnedSemaphorePermit, RwLock};
use tokio::task::JoinHandle;

use super::ops::FILE_NON_DIRECTORY_FILE;
use super::{WireEngine, convert};
use crate::engine::EngineWork;
use crate::error::ShareError;
use crate::work::WorkOpen;

/// The bytes one credit pays for.
const UNIT: u32 = 64 * 1024;
/// What all the work files of a connection may have in flight, in credits:
/// 16 MiB, which is 32 parts of the largest size.
pub(super) const WINDOW: usize = 256;
/// The most parts one call has in flight or waiting to be collected.
const PARTS: usize = 32;
/// Where in a message the bytes of a write begin, and where a reply to a read
/// is asked to put them.
const WRITE_DATA_OFFSET: u16 = 0x70;
const READ_DATA_OFFSET: u8 = 0x50;
/// FileEndOfFileInformation
const END_OF_FILE_INFORMATION: u8 = 20;
/// FileStandardInformation, and its length.
const STANDARD_INFORMATION: u8 = 5;
const STANDARD_INFORMATION_LEN: u32 = 24;

/// Held shared by each call until its last request is answered, and alone by
/// what must not overlap one.
type Shared = Arc<OwnedRwLockReadGuard<()>>;

pub(super) struct WireWork {
    file: Arc<OpenFile>,
    gate: Arc<RwLock<()>>,
}

/// The file on the server. Every task that sends a request for it holds one of
/// these, so the last of them closes it.
struct OpenFile {
    engine: WireEngine,
    id: FileId,
    /// Set before the close is sent, which is sent once.
    closing: AtomicBool,
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        if !*self.closing.get_mut() {
            let mut conn = self.engine.conn.clone();
            // Dropped unread, it queues the close and waits for nothing.
            drop(FileDownload::new(
                &self.engine.tree,
                &mut conn,
                self.id,
                0,
                UNIT,
            ));
        }
    }
}

pub(super) async fn open(
    engine: WireEngine,
    name: String,
    mode: WorkOpen,
) -> Result<WireWork, ShareError> {
    let request = CreateRequest {
        requested_oplock_level: OplockLevel::None,
        impersonation_level: ImpersonationLevel::Impersonation,
        desired_access: FileAccessMask::new(
            FileAccessMask::FILE_READ_DATA
                | FileAccessMask::FILE_WRITE_DATA
                | FileAccessMask::FILE_READ_ATTRIBUTES
                | FileAccessMask::FILE_WRITE_ATTRIBUTES
                | FileAccessMask::SYNCHRONIZE,
        ),
        file_attributes: FileAttributes::NORMAL,
        share_access: ShareAccess(ShareAccess::FILE_SHARE_READ),
        create_disposition: match mode {
            WorkOpen::CreateNew => CreateDisposition::FileCreate,
            WorkOpen::Existing => CreateDisposition::FileOpen,
            WorkOpen::CreateOrOpen => CreateDisposition::FileOpenIf,
        },
        create_options: FILE_NON_DIRECTORY_FILE,
        name,
        create_contexts: Vec::new(),
    };
    let reply = engine.ask(Command::Create, &request, 1).await?;
    let opened: CreateResponse = match engine.answer(Command::Create, &reply) {
        // A server names the folder that holds the name; to a caller making
        // a new file, the name is taken either way.
        Err(ShareError::IsADirectory) if mode == WorkOpen::CreateNew => {
            return Err(ShareError::AlreadyExists);
        }
        other => other?,
    };
    Ok(WireWork {
        file: Arc::new(OpenFile {
            engine,
            id: opened.file_id,
            closing: AtomicBool::new(false),
        }),
        gate: Arc::new(RwLock::new(())),
    })
}

impl WireEngine {
    async fn ask(
        &self,
        command: Command,
        request: &dyn Pack,
        charge: u16,
    ) -> Result<Frame, ShareError> {
        self.conn
            .execute_with_credits(
                command,
                request,
                Some(self.tree.tree_id),
                CreditCharge(charge),
            )
            .await
            .map_err(|error| self.cause(error))
    }

    /// The body of a reply that says the request was done.
    fn answer<T: Unpack>(&self, command: Command, reply: &Frame) -> Result<T, ShareError> {
        if reply.header.status != NtStatus::SUCCESS {
            return Err(convert::status(command, reply.header.status));
        }
        T::unpack(&mut ReadCursor::new(&reply.body)).map_err(|error| self.cause(error))
    }

    /// Waits for room to send a part of at most `left` bytes, and says how
    /// long it may be. `most` is the largest the server takes.
    async fn room(
        &self,
        left: usize,
        most: u32,
    ) -> Result<(u32, OwnedSemaphorePermit), ShareError> {
        let ceiling = self.conn.credit_ceiling();
        let len = u32::try_from(left)
            .unwrap_or(u32::MAX)
            .min(part_size(most, ceiling));
        let permit = Arc::clone(&self.window)
            .acquire_many_owned(cost(charge(len), ceiling))
            .await
            // The window is never closed.
            .map_err(|_| ShareError::ConnectionLost)?;
        self.alive()?;
        Ok((len, permit))
    }
}

/// How many bytes one request carries. As uploads do, no more than 512 KiB,
/// and no more than half of what a server with a small window will ever fund.
fn part_size(most: u32, ceiling: Option<u16>) -> u32 {
    let most = most.clamp(1, UPLOAD_CHUNK_SIZE);
    match ceiling {
        None => most,
        Some(ceiling) => most.min(u32::from((ceiling / 2).max(1)).saturating_mul(UNIT)),
    }
}

/// The credits a request for `len` bytes costs.
fn charge(len: u32) -> u16 {
    u16::try_from(len.div_ceil(UNIT).max(1)).unwrap_or(u16::MAX)
}

/// What a request takes of the window. More than its credits when the server
/// has shown that it funds fewer than the window holds, so that what is in
/// flight never exceeds what it funds.
fn cost(charge: u16, ceiling: Option<u16>) -> u32 {
    let window = u32::try_from(WINDOW).unwrap_or(u32::MAX);
    let funded = ceiling.map_or(window, |ceiling| u32::from(ceiling).clamp(1, window));
    (u32::from(charge) * window).div_ceil(funded).min(window)
}

/// The value of a task that was not cancelled. Only a runtime that is shutting
/// down ends one early.
async fn finished<T>(task: JoinHandle<Result<T, ShareError>>) -> Result<T, ShareError> {
    task.await.unwrap_or(Err(ShareError::ConnectionLost))
}

impl OpenFile {
    async fn write(&self, offset: u64, data: Vec<u8>) -> Result<(), ShareError> {
        let sent = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let request = WriteRequest {
            data_offset: WRITE_DATA_OFFSET,
            offset,
            file_id: self.id,
            channel: 0,
            remaining_bytes: 0,
            write_channel_info_offset: 0,
            write_channel_info_length: 0,
            flags: 0,
            data,
        };
        let reply = self
            .engine
            .ask(Command::Write, &request, charge(sent))
            .await?;
        let WriteResponse { count: wrote, .. } = self.engine.answer(Command::Write, &reply)?;
        match wrote.cmp(&sent) {
            std::cmp::Ordering::Equal => Ok(()),
            std::cmp::Ordering::Less => Err(ShareError::ShortWrite { sent, wrote }),
            std::cmp::Ordering::Greater => Err(ShareError::Malformed),
        }
    }

    /// Up to `len` bytes; fewer only at the end of the file.
    async fn read(&self, offset: u64, len: u32) -> Result<Vec<u8>, ShareError> {
        let mut bytes = Vec::new();
        loop {
            let have = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            let left = len.saturating_sub(have);
            if left == 0 {
                return Ok(bytes);
            }
            let request = ReadRequest {
                padding: READ_DATA_OFFSET,
                flags: 0,
                length: left,
                offset: offset.saturating_add(u64::from(have)),
                file_id: self.id,
                minimum_count: 0,
                channel: 0,
                remaining_bytes: 0,
                read_channel_info: Vec::new(),
            };
            let reply = self
                .engine
                .ask(Command::Read, &request, charge(left))
                .await?;
            if reply.header.status == NtStatus::END_OF_FILE {
                return Ok(bytes);
            }
            let ReadResponse { mut data, .. } = self.engine.answer(Command::Read, &reply)?;
            if data.is_empty() {
                return Ok(bytes);
            }
            // A server may answer with more than it was asked for.
            data.truncate(usize::try_from(left).unwrap_or(usize::MAX));
            if bytes.is_empty() {
                bytes = data;
            } else {
                bytes.extend_from_slice(&data);
            }
        }
    }

    async fn set_len(&self, len: u64) -> Result<(), ShareError> {
        let request = SetInfoRequest {
            info_type: InfoType::File,
            file_info_class: END_OF_FILE_INFORMATION,
            additional_information: 0,
            file_id: self.id,
            buffer: len.to_le_bytes().to_vec(),
        };
        let reply = self.engine.ask(Command::SetInfo, &request, 1).await?;
        match reply.header.status {
            NtStatus::SUCCESS => Ok(()),
            refused => Err(convert::status(Command::SetInfo, refused)),
        }
    }

    async fn len(&self) -> Result<u64, ShareError> {
        let request = QueryInfoRequest {
            info_type: InfoType::File,
            file_info_class: STANDARD_INFORMATION,
            output_buffer_length: STANDARD_INFORMATION_LEN,
            additional_information: 0,
            flags: 0,
            file_id: self.id,
            input_buffer: Vec::new(),
        };
        let reply = self.engine.ask(Command::QueryInfo, &request, 1).await?;
        let found: QueryInfoResponse = self.engine.answer(Command::QueryInfo, &reply)?;
        end_of_file(&found.output_buffer).ok_or(ShareError::Malformed)
    }

    async fn flush(&self) -> Result<(), ShareError> {
        let request = FlushRequest { file_id: self.id };
        let reply = self.engine.ask(Command::Flush, &request, 1).await?;
        match reply.header.status {
            NtStatus::SUCCESS => Ok(()),
            refused => Err(convert::flush_status(refused)),
        }
    }

    async fn close(&self) -> Result<(), ShareError> {
        self.engine.alive()?;
        self.closing.store(true, Ordering::Release);
        let mut conn = self.engine.conn.clone();
        self.engine
            .tree
            .close_handle(&mut conn, self.id)
            .await
            .map_err(|error| self.engine.cause(error))
    }
}

/// The file's length out of a FileStandardInformation: eight bytes of
/// allocated size, then this. A signed number on the wire.
fn end_of_file(information: &[u8]) -> Option<u64> {
    let bytes = information.get(8..16)?.try_into().ok()?;
    u64::try_from(i64::from_le_bytes(bytes)).ok()
}

impl WireWork {
    async fn shared(&self) -> Shared {
        Arc::new(Arc::clone(&self.gate).read_owned().await)
    }

    /// Runs one request to its end even when the caller stops waiting.
    async fn run<T, F, C, G>(&self, held: G, call: C) -> Result<T, ShareError>
    where
        T: Send + 'static,
        G: Send + 'static,
        F: Future<Output = Result<T, ShareError>> + Send,
        C: FnOnce(Arc<OpenFile>) -> F + Send + 'static,
    {
        self.file.engine.alive()?;
        let file = Arc::clone(&self.file);
        finished(tokio::spawn(async move {
            let answered = call(file).await;
            drop(held);
            answered
        }))
        .await
    }

    /// Sends the parts of a write. Leaves in `parts` what is not answered yet.
    async fn send(
        &self,
        offset: u64,
        bytes: &[u8],
        parts: &mut VecDeque<JoinHandle<Result<(), ShareError>>>,
    ) -> Result<(), ShareError> {
        let held = self.shared().await;
        let engine = &self.file.engine;
        let (mut at, mut rest) = (offset, bytes);
        while !rest.is_empty() {
            while parts.len() >= PARTS || parts.front().is_some_and(JoinHandle::is_finished) {
                if let Some(part) = parts.pop_front() {
                    finished(part).await?;
                }
            }
            let (len, permit) = engine
                .room(rest.len(), engine.capabilities.max_write)
                .await?;
            let cut = usize::try_from(len).unwrap_or(usize::MAX).min(rest.len());
            let (part, after) = rest.split_at(cut);
            let (file, held, data) = (Arc::clone(&self.file), Arc::clone(&held), part.to_vec());
            parts.push_back(tokio::spawn(async move {
                let written = file.write(at, data).await;
                drop((permit, held));
                written
            }));
            at = at.saturating_add(u64::from(len));
            rest = after;
        }
        Ok(())
    }
}

#[async_trait]
impl EngineWork for WireWork {
    async fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), ShareError> {
        self.file.engine.alive()?;
        let mut parts = VecDeque::new();
        let mut written = self.send(offset, bytes, &mut parts).await;
        // Also after a failure, so that nothing lands behind the caller's back.
        for part in parts {
            written = written.and(finished(part).await);
        }
        written
    }

    async fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<usize, ShareError> {
        let engine = &self.file.engine;
        engine.alive()?;
        let held = self.shared().await;
        let mut parts: VecDeque<(u32, JoinHandle<Result<Vec<u8>, ShareError>>)> = VecDeque::new();
        let (mut asked, mut read) = (0, 0);
        loop {
            if asked < into.len() && parts.len() < PARTS {
                let (len, permit) = engine
                    .room(into.len() - asked, engine.capabilities.max_read)
                    .await?;
                let at = offset.saturating_add(u64::try_from(asked).unwrap_or(u64::MAX));
                let (file, held) = (Arc::clone(&self.file), Arc::clone(&held));
                parts.push_back((
                    len,
                    tokio::spawn(async move {
                        let found = file.read(at, len).await;
                        drop((permit, held));
                        found
                    }),
                ));
                asked += usize::try_from(len).unwrap_or(usize::MAX);
                if !parts.front().is_some_and(|(_, part)| part.is_finished()) {
                    continue;
                }
            }
            let Some((len, part)) = parts.pop_front() else {
                return Ok(read);
            };
            let found = finished(part).await?;
            let end = read + found.len();
            into.get_mut(read..end)
                .ok_or(ShareError::Malformed)?
                .copy_from_slice(&found);
            read = end;
            // The end of the file. What the later parts found does not follow
            // on from this one.
            if u32::try_from(found.len()).is_ok_and(|found| found < len) {
                return Ok(read);
            }
        }
    }

    async fn set_len(&self, len: u64) -> Result<(), ShareError> {
        self.file.engine.alive()?;
        let alone = Arc::clone(&self.gate).write_owned().await;
        self.run(alone, move |file| async move { file.set_len(len).await })
            .await
    }

    async fn len(&self) -> Result<u64, ShareError> {
        let held = self.shared().await;
        self.run(held, |file| async move { file.len().await }).await
    }

    async fn flush(&self) -> Result<(), ShareError> {
        self.file.engine.alive()?;
        // Alone for a moment: every write started before is answered then. New
        // ones need not wait for the server's disk.
        let held = Arc::clone(&self.gate).write_owned().await.downgrade();
        self.run(held, |file| async move { file.flush().await })
            .await
    }

    async fn close(self: Box<Self>) -> Result<(), ShareError> {
        let Self { file, gate } = *self;
        finished(tokio::spawn(async move {
            let _alone = gate.write_owned().await;
            file.close().await
        }))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::super::scripted::{Asked, FILE, MAX_TRANSFER, Script, Server, connected};
    use super::*;
    use crate::engine::{Engine, SparseFiles};
    use crate::error::Command as Failed;
    use crate::path::{NamePolicy, SharePath};
    use crate::work::WorkHandle;

    const PART: usize = MAX_TRANSFER as usize;

    fn path() -> SharePath {
        SharePath::parse("dir/file", NamePolicy::Refuse).unwrap()
    }

    async fn work(script: Script) -> (WireEngine, Arc<WorkHandle>, Server) {
        let (engine, mut server) = connected(script).await;
        let file = path();
        let (opened, asked) = tokio::join!(
            engine.open_work(&file, WorkOpen::CreateNew),
            server.opened(FILE)
        );
        assert_eq!(asked.create_disposition, CreateDisposition::FileCreate);
        (engine, Arc::new(WorkHandle::new(opened.unwrap())), server)
    }

    fn standard_information(len: i64) -> Vec<u8> {
        let mut bytes = vec![0; 24];
        bytes[8..16].copy_from_slice(&len.to_le_bytes());
        bytes
    }

    fn write(
        file: &Arc<WorkHandle>,
        offset: u64,
        bytes: Vec<u8>,
    ) -> JoinHandle<Result<(), ShareError>> {
        let file = Arc::clone(file);
        tokio::spawn(async move { file.write_at(offset, &bytes).await })
    }

    #[tokio::test]
    async fn each_way_to_open_asks_for_its_own() {
        for (mode, disposition) in [
            (WorkOpen::CreateNew, CreateDisposition::FileCreate),
            (WorkOpen::Existing, CreateDisposition::FileOpen),
            (WorkOpen::CreateOrOpen, CreateDisposition::FileOpenIf),
        ] {
            let (engine, mut server) = connected(Script::default()).await;
            let file = path();
            let (opened, asked) = tokio::join!(engine.open_work(&file, mode), server.opened(FILE));
            opened.map(drop).unwrap();
            assert_eq!(asked.create_disposition, disposition);
            assert_eq!(asked.name, "dir\\file");
            assert_eq!(asked.share_access.0, ShareAccess::FILE_SHARE_READ);
            assert_eq!(server.closed().await, FILE);
        }
    }

    #[tokio::test]
    async fn the_share_says_whether_files_can_be_sparse() {
        for (file_system, expected) in [
            (Ok(0x0000_0040 | 0x0000_0004), SparseFiles::Supported),
            (Ok(0x0000_0004), SparseFiles::Unsupported),
            (Err(NtStatus::ACCESS_DENIED), SparseFiles::Unknown),
        ] {
            let script = Script {
                file_system,
                ..Script::default()
            };
            let (engine, _server) = connected(script).await;
            assert_eq!(engine.capabilities().sparse_files, expected);
        }
    }

    #[tokio::test]
    async fn a_large_write_goes_out_in_parts_and_ends_with_the_last_answer() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let bytes: Vec<u8> = (0..PART * 3 + 5).map(|at| (at % 251) as u8).collect();
        let writing = write(&file, 100, bytes.clone());

        // All of them are on their way before the first is answered.
        let mut parts = Vec::new();
        for _ in 0..4 {
            parts.push(server.write().await);
        }
        let mut found = vec![0; bytes.len()];
        for (_, offset, data) in &parts {
            let at = usize::try_from(*offset).unwrap() - 100;
            found[at..at + data.len()].copy_from_slice(data);
        }
        assert!(found == bytes, "the parts are not the bytes written");

        let last = parts.pop().unwrap();
        for (request, _, data) in parts.iter().rev() {
            server.wrote(request, data.len() as u32).await;
        }
        let (len, ()) = tokio::join!(file.len(), server.length(standard_information(5)));
        assert_eq!(len, Ok(5));
        assert!(!writing.is_finished());
        server.wrote(&last.0, last.2.len() as u32).await;
        assert_eq!(writing.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn writes_wait_for_room_in_the_window() {
        let (engine, file, mut server) = work(Script::default()).await;
        // Two calls together, each with more than half a window of its own.
        let half = PARTS / 2 + 4;
        let calls = [
            write(&file, 0, vec![1; half * PART]),
            write(&file, 1 << 40, vec![2; half * PART]),
        ];
        let mut parts = VecDeque::new();
        for _ in 0..PARTS {
            parts.push_back(server.write().await);
        }
        assert_eq!(engine.window.available_permits(), 0);
        // This went out after them, and no other write did before it.
        let (len, ()) = tokio::join!(file.len(), server.length(standard_information(0)));
        assert_eq!(len, Ok(0));

        for _ in PARTS..2 * half {
            let (request, _, data) = parts.pop_front().unwrap();
            server.wrote(&request, data.len() as u32).await;
            parts.push_back(server.write().await);
        }
        for (request, _, data) in parts {
            server.wrote(&request, data.len() as u32).await;
        }
        for call in calls {
            assert_eq!(call.await.unwrap(), Ok(()));
        }
        assert_eq!(engine.window.available_permits(), WINDOW);
    }

    #[tokio::test]
    async fn a_short_or_long_acknowledgement_is_an_error() {
        let (_engine, file, mut server) = work(Script::default()).await;
        for (count, expected) in [
            (
                99,
                ShareError::ShortWrite {
                    sent: 100,
                    wrote: 99,
                },
            ),
            (
                0,
                ShareError::ShortWrite {
                    sent: 100,
                    wrote: 0,
                },
            ),
            (101, ShareError::Malformed),
        ] {
            let writing = write(&file, 0, vec![1; 100]);
            let (request, _, _) = server.write().await;
            server.wrote(&request, count).await;
            assert_eq!(writing.await.unwrap(), Err(expected));
        }
    }

    #[tokio::test]
    async fn a_failed_part_fails_the_write_once_the_others_are_answered() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let writing = write(&file, 0, vec![1; 2 * PART]);
        let (first, _, _) = server.write().await;
        let (second, _, data) = server.write().await;
        server.refuse(&first, NtStatus::DISK_FULL).await;
        let (len, ()) = tokio::join!(file.len(), server.length(standard_information(0)));
        assert_eq!(len, Ok(0));
        assert!(!writing.is_finished());
        server.wrote(&second, data.len() as u32).await;
        assert_eq!(writing.await.unwrap(), Err(ShareError::NoRoom));
    }

    #[tokio::test]
    async fn a_connection_lost_in_the_middle_of_a_write_is_retryable_and_sends_nothing_again() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let writing = write(&file, 0, vec![1; 3 * PART]);
        let mut offsets = Vec::new();
        for answered in [true, false, false] {
            let (request, offset, data) = server.write().await;
            offsets.push(offset);
            if answered {
                server.wrote(&request, data.len() as u32).await;
            }
        }
        offsets.sort_unstable();
        assert_eq!(offsets, [0, PART as u64, 2 * PART as u64]);
        drop(server);
        let error = writing.await.unwrap().unwrap_err();
        assert_eq!(error, ShareError::ConnectionLost);
        assert!(error.is_retryable());
        assert_eq!(
            file.write_at(0, &[1]).await,
            Err(ShareError::ConnectionLost)
        );
        assert_eq!(file.flush().await, Err(ShareError::ConnectionLost));
        assert_eq!(file.len().await, Err(ShareError::ConnectionLost));
        assert_eq!(file.set_len(0).await, Err(ShareError::ConnectionLost));
        assert_eq!(
            file.read_at(0, &mut [0]).await,
            Err(ShareError::ConnectionLost)
        );
        let file = Arc::into_inner(file).unwrap();
        assert_eq!(file.close().await, Err(ShareError::ConnectionLost));
    }

    #[tokio::test]
    async fn a_flush_follows_the_writes_before_it_and_says_what_the_server_said() {
        let (_engine, file, mut server) = work(Script::default()).await;
        for (status, expected) in [
            (NtStatus::SUCCESS, Ok(())),
            (NtStatus::NOT_SUPPORTED, Err(ShareError::FlushUnsupported)),
            (
                NtStatus::INVALID_DEVICE_REQUEST,
                Err(ShareError::FlushUnsupported),
            ),
            (NtStatus::NOT_IMPLEMENTED, Err(ShareError::FlushUnsupported)),
            (NtStatus::DISK_FULL, Err(ShareError::NoRoom)),
            (
                NtStatus(0xC000_0185),
                Err(ShareError::Protocol {
                    command: Failed::Flush,
                    status: 0xC000_0185,
                }),
            ),
        ] {
            let writing = write(&file, 0, vec![1; 10]);
            let (request, _, _) = server.write().await;
            let flushing = {
                let file = Arc::clone(&file);
                tokio::spawn(async move { file.flush().await })
            };
            // The write is given up on, and the flush still waits for it.
            writing.abort();
            assert!(writing.await.unwrap_err().is_cancelled());
            server.wrote(&request, 10).await;
            let request = server.next().await;
            assert!(matches!(request.asked, Asked::Flush(FILE)));
            if status == NtStatus::SUCCESS {
                server.flushed(&request).await;
            } else {
                server.refuse(&request, status).await;
            }
            assert_eq!(flushing.await.unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn a_dropped_file_is_closed_after_its_last_request() {
        let (engine, file, mut server) = work(Script::default()).await;
        let writing = write(&file, 0, vec![1; 10]);
        let (request, _, _) = server.write().await;
        writing.abort();
        assert!(writing.await.unwrap_err().is_cancelled());
        drop(file);

        // Something else goes out first: the close waits for the write.
        let (other, name) = (
            FileId {
                persistent: 1,
                volatile: 1,
            },
            path(),
        );
        let (opened, _) = tokio::join!(
            engine.open_work(&name, WorkOpen::Existing),
            server.opened(other)
        );
        server.wrote(&request, 10).await;
        assert_eq!(server.closed().await, FILE);

        let (closed, id) = tokio::join!(opened.unwrap().close(), server.closed());
        assert_eq!((closed, id), (Ok(()), other));
    }

    #[tokio::test]
    async fn a_read_carries_on_after_a_short_reply_and_stops_at_the_end() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let reading = {
            let file = Arc::clone(&file);
            tokio::spawn(async move {
                let mut into = [0; 10];
                file.read_at(5, &mut into).await.map(|len| (len, into))
            })
        };
        for (offset, length, reply) in [
            (5, 10, Some(vec![1; 4])),
            (9, 6, Some(vec![2; 3])),
            (12, 3, None),
        ] {
            let request = server.next().await;
            let Asked::Read(asked) = &request.asked else {
                panic!("not a read");
            };
            assert_eq!((asked.offset, asked.length), (offset, length));
            match reply {
                Some(data) => server.read(&request, data).await,
                None => server.refuse(&request, NtStatus::END_OF_FILE).await,
            }
        }
        assert_eq!(
            reading.await.unwrap(),
            Ok((7, [1, 1, 1, 1, 2, 2, 2, 0, 0, 0]))
        );
    }

    #[tokio::test]
    async fn a_reply_longer_than_the_read_is_cut() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let mut into = [0; 4];
        let (read, ()) = tokio::join!(file.read_at(0, &mut into), async {
            let request = server.next().await;
            server.read(&request, vec![3; 100]).await;
        });
        assert_eq!((read, into), (Ok(4), [3; 4]));
    }

    #[tokio::test]
    async fn a_length_that_makes_no_sense_is_malformed() {
        let (_engine, file, mut server) = work(Script::default()).await;
        for (reply, expected) in [
            (standard_information(i64::MAX), Ok(i64::MAX as u64)),
            (standard_information(-1), Err(ShareError::Malformed)),
            (vec![0; 15], Err(ShareError::Malformed)),
            (Vec::new(), Err(ShareError::Malformed)),
        ] {
            let (len, ()) = tokio::join!(file.len(), server.length(reply));
            assert_eq!(len, expected);
        }
    }

    #[tokio::test]
    async fn a_new_length_is_sent_after_the_writes_before_it() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let writing = write(&file, 0, vec![1; 10]);
        let (request, _, _) = server.write().await;
        let cutting = {
            let file = Arc::clone(&file);
            tokio::spawn(async move { file.set_len(3).await })
        };
        server.wrote(&request, 10).await;
        assert_eq!(writing.await.unwrap(), Ok(()));
        let request = server.next().await;
        let Asked::SetInfo(asked) = &request.asked else {
            panic!("not a new length");
        };
        assert_eq!(asked.file_info_class, 20);
        assert_eq!(asked.buffer, 3u64.to_le_bytes());
        server.resized(&request).await;
        assert_eq!(cutting.await.unwrap(), Ok(()));
    }

    #[test]
    fn what_is_in_flight_stays_inside_what_the_server_funds() {
        for ceiling in [
            None,
            Some(1),
            Some(2),
            Some(3),
            Some(16),
            Some(100),
            Some(8192),
        ] {
            for most in [1, 1000, UNIT, 8 * UNIT, 128 * UNIT] {
                let len = part_size(most, ceiling);
                assert!(len > 0 && len <= most.min(UPLOAD_CHUNK_SIZE));
                let parts = WINDOW as u32 / cost(charge(len), ceiling);
                assert!(parts > 0, "{ceiling:?} {most}");
                let funded = ceiling.map_or(WINDOW as u32, u32::from);
                assert!(
                    parts * u32::from(charge(len)) <= funded,
                    "{ceiling:?} {most}"
                );
            }
        }
    }
}
