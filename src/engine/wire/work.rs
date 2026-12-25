//! Files open for reading and writing at any position.
//!
//! Every request runs in a task of its own, so it goes to its end whether or
//! not the caller still waits, and holds the file's gate until the server has
//! answered it. That keeps a request from reaching the server after the file
//! is closed, when the server may have given the same id to another file.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use smb2::client::connection::Frame;
use smb2::client::stream::FileDownload;
use smb2::msg::create::{CreateDisposition, CreateRequest, CreateResponse, ShareAccess};
use smb2::msg::flush::FlushRequest;
use smb2::msg::ioctl::{IoctlRequest, SMB2_0_IOCTL_IS_FSCTL};
use smb2::msg::query_info::{InfoType, QueryInfoRequest, QueryInfoResponse};
use smb2::msg::read::{ReadRequest, ReadResponse};
use smb2::msg::set_info::SetInfoRequest;
use smb2::msg::write::{WriteRequest, WriteResponse};
use smb2::pack::{FileTime, Pack, ReadCursor, Unpack, WriteCursor};
use smb2::types::flags::FileAccessMask;
use smb2::types::status::NtStatus;
use smb2::types::{Command, CreditCharge, FileId};
use smb2::{Bytes, FileAttributes, UPLOAD_CHUNK_SIZE};
use tokio::sync::{OwnedRwLockReadGuard, OwnedSemaphorePermit, RwLock};
use tokio::task::JoinHandle;

use super::ops::with_read_only;
use super::{WireEngine, convert, streams};
use crate::engine::{EngineWork, FileFacts, FileIdentity, SparseFiles};
use crate::error::ShareError;
use crate::path::SharePath;
use crate::work::WorkOpen;

/// The bytes one credit pays for.
const UNIT: u32 = 64 * 1024;
/// What all the work files and the readers of a connection may have in flight,
/// in credits: 16 MiB, which is 32 parts of the largest size. A reader's one
/// request for what its caller waits for goes out whether or not there is room.
pub(super) const WINDOW: usize = 256;
/// The most parts one call has in flight or waiting to be collected.
const PARTS: usize = 32;
/// Where in a message the bytes of a write begin, and where a reply to a read
/// is asked to put them.
const WRITE_DATA_OFFSET: u16 = 0x70;
const READ_DATA_OFFSET: u8 = 0x50;
/// FileDispositionInformation
const DISPOSITION_INFORMATION: u8 = 13;
/// FileAllocationInformation
const ALLOCATION_INFORMATION: u8 = 19;
/// FileEndOfFileInformation
const END_OF_FILE_INFORMATION: u8 = 20;
/// FileStandardInformation, and its length.
const STANDARD_INFORMATION: u8 = 5;
const STANDARD_INFORMATION_LEN: u32 = 24;
/// FileBasicInformation, and its length: four times, then the attributes.
const BASIC_INFORMATION: u8 = 4;
const BASIC_INFORMATION_LEN: u32 = 40;
/// FileAllInformation. It ends with the file's path, which may be cut short.
const ALL_INFORMATION: u8 = 18;
const ALL_INFORMATION_LEN: u32 = UNIT;
/// FSCTL_SET_SPARSE
const SET_SPARSE: u32 = 0x0009_00C4;

/// Held shared by each call until its last request is answered, and alone by
/// what must not overlap one.
type Shared = Arc<OwnedRwLockReadGuard<()>>;

pub(super) struct WireWork {
    file: Arc<OpenFile>,
    gate: Arc<RwLock<()>>,
}

/// The file on the server. Every task that sends a request for it holds one of
/// these, so the last of them closes it.
pub(super) struct OpenFile {
    pub(super) engine: WireEngine,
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
    path: &SharePath,
    mode: WorkOpen,
) -> Result<WireWork, ShareError> {
    let access = FileAccessMask::FILE_READ_DATA
        | FileAccessMask::FILE_WRITE_DATA
        | FileAccessMask::FILE_WRITE_ATTRIBUTES;
    // One writer at a time, and nobody kept from moving the file.
    let share = ShareAccess::FILE_SHARE_READ | ShareAccess::FILE_SHARE_DELETE;
    let disposition = match mode {
        WorkOpen::CreateNew => CreateDisposition::FileCreate,
        WorkOpen::Existing => CreateDisposition::FileOpen,
        // An open that replaces cuts before it says what it opened.
        WorkOpen::CreateOrOpen | WorkOpen::Replace => CreateDisposition::FileOpenIf,
    };
    let opened = engine.open_itself(path, access, share, disposition).await;
    let (file, opened) = match opened {
        // A server names the folder that holds the name; to a caller making
        // a new file, the name is taken either way.
        Err(ShareError::IsADirectory) if mode == WorkOpen::CreateNew => {
            return Err(ShareError::AlreadyExists);
        }
        other => other?,
    };
    match mode {
        // Nobody else can have it open for writing, so it is still that long.
        WorkOpen::Replace if opened.end_of_file > 0 => file.set_len(0).await?,
        WorkOpen::Replace | WorkOpen::CreateNew | WorkOpen::Existing | WorkOpen::CreateOrOpen => {}
    }
    Ok(WireWork {
        file: Arc::new(file),
        gate: Arc::new(RwLock::new(())),
    })
}

impl WireEngine {
    pub(super) async fn ask(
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
    pub(super) fn answer<T: Unpack>(
        &self,
        command: Command,
        reply: &Frame,
    ) -> Result<T, ShareError> {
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

    /// Room for a request that may as well be sent later, when both the
    /// window and the credits on hand have it now. Taken without a wait, so
    /// nothing waits here for what a reader holds itself.
    pub(super) fn room_now(&self, len: u32) -> Option<OwnedSemaphorePermit> {
        let charge = charge(len);
        if self.conn.credits() < charge {
            return None;
        }
        Arc::clone(&self.window)
            .try_acquire_many_owned(cost(charge, self.conn.credit_ceiling()))
            .ok()
    }
}

/// How many bytes one request carries. As uploads do, no more than 512 KiB,
/// and no more than half of what a server with a small window will ever fund.
pub(super) fn part_size(most: u32, ceiling: Option<u16>) -> u32 {
    fundable(most.min(UPLOAD_CHUNK_SIZE), ceiling)
}

/// `most`, or half of what the server will ever fund when that is less.
pub(super) fn fundable(most: u32, ceiling: Option<u16>) -> u32 {
    let most = most.max(1);
    match ceiling {
        None => most,
        Some(ceiling) => most.min(u32::from((ceiling / 2).max(1)).saturating_mul(UNIT)),
    }
}

/// The credits a request for `len` bytes costs.
pub(super) fn charge(len: u32) -> u16 {
    u16::try_from(len.div_ceil(UNIT).max(1)).unwrap_or(u16::MAX)
}

pub(super) fn read_request(file_id: FileId, offset: u64, length: u32) -> ReadRequest {
    ReadRequest {
        padding: READ_DATA_OFFSET,
        flags: 0,
        length,
        offset,
        file_id,
        minimum_count: 0,
        channel: 0,
        remaining_bytes: 0,
        read_channel_info: Vec::new(),
    }
}

pub(super) fn write_request(file_id: FileId, offset: u64, data: Vec<u8>) -> WriteRequest {
    WriteRequest {
        data_offset: WRITE_DATA_OFFSET,
        offset,
        file_id,
        channel: 0,
        remaining_bytes: 0,
        write_channel_info_offset: 0,
        write_channel_info_length: 0,
        flags: 0,
        data,
    }
}

/// A write that lets go of its bytes once they are in a message. The request
/// itself is kept until the answer comes, and would keep them as long.
struct Outgoing {
    file_id: FileId,
    offset: u64,
    len: u32,
    /// Gone once the request is packed, which happens once.
    data: Mutex<Option<Bytes>>,
}

impl Outgoing {
    fn new(file_id: FileId, offset: u64, data: Bytes) -> Self {
        Self {
            file_id,
            offset,
            len: u32::try_from(data.len()).unwrap_or(u32::MAX),
            data: Mutex::new(Some(data)),
        }
    }
}

/// The same bytes as a [`write_request`] makes.
impl Pack for Outgoing {
    fn pack(&self, cursor: &mut WriteCursor) {
        cursor.write_u16_le(WriteRequest::STRUCTURE_SIZE);
        cursor.write_u16_le(WRITE_DATA_OFFSET);
        cursor.write_u32_le(self.len);
        cursor.write_u64_le(self.offset);
        cursor.write_u64_le(self.file_id.persistent);
        cursor.write_u64_le(self.file_id.volatile);
        // The channel, the bytes that remain, where the channel's information
        // is and how long, and the flags: 16 bytes, none of them used.
        cursor.write_zeros(16);
        let data = self.data.lock();
        // Packed again, the length above would promise bytes that do not
        // follow, and a server refuses that. No other bytes could go out.
        if let Some(data) = data.unwrap_or_else(PoisonError::into_inner).take() {
            cursor.write_bytes(&data);
        }
    }
}

/// The bytes a write has not sent yet.
enum Rest<'a> {
    /// The caller's, which may change once the call is over or dropped. The
    /// requests go on without the caller, so each takes a copy of its part.
    Lent(&'a [u8]),
    /// Handed over, so that the requests share them.
    Given(Bytes),
}

impl Rest<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Lent(bytes) => bytes.len(),
            Self::Given(bytes) => bytes.len(),
        }
    }

    /// The next part, of up to `len` bytes.
    fn part(&mut self, len: usize) -> Bytes {
        let len = len.min(self.len());
        match self {
            Self::Lent(bytes) => {
                let (part, after) = bytes.split_at(len);
                *bytes = after;
                Bytes::copy_from_slice(part)
            }
            Self::Given(bytes) => bytes.split_to(len),
        }
    }
}

/// Whether the server wrote all that it was sent.
pub(super) fn is_whole(sent: u32, wrote: u32) -> Result<(), ShareError> {
    match wrote.cmp(&sent) {
        std::cmp::Ordering::Equal => Ok(()),
        std::cmp::Ordering::Less => Err(ShareError::ShortWrite { sent, wrote }),
        std::cmp::Ordering::Greater => Err(ShareError::Malformed),
    }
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
pub(super) async fn finished<T>(task: JoinHandle<Result<T, ShareError>>) -> Result<T, ShareError> {
    task.await.unwrap_or(Err(ShareError::ConnectionLost))
}

impl OpenFile {
    pub(super) async fn open(
        engine: WireEngine,
        request: &CreateRequest,
    ) -> Result<(Self, CreateResponse), ShareError> {
        let reply = engine.ask(Command::Create, request, 1).await?;
        let opened: CreateResponse = engine.answer(Command::Create, &reply)?;
        Ok((Self::held(engine, opened.file_id), opened))
    }

    /// A file the server has just opened, for this to close.
    pub(super) fn held(engine: WireEngine, id: FileId) -> Self {
        Self {
            engine,
            id,
            closing: AtomicBool::new(false),
        }
    }

    async fn write(&self, offset: u64, data: Bytes) -> Result<(), ShareError> {
        let request = Outgoing::new(self.id, offset, data);
        let sent = request.len;
        let reply = self
            .engine
            .ask(Command::Write, &request, charge(sent))
            .await?;
        let WriteResponse { count: wrote, .. } = self.engine.answer(Command::Write, &reply)?;
        is_whole(sent, wrote)
    }

    /// Up to `len` bytes; fewer only at the end of the file. They are the
    /// reply's own unless it takes more than one reply.
    pub(super) async fn read(&self, offset: u64, len: u32) -> Result<Bytes, ShareError> {
        let mut first = Bytes::new();
        // Everything so far, once that is more than the first reply brought.
        let mut all = Vec::new();
        loop {
            let have = u32::try_from(first.len().max(all.len())).unwrap_or(u32::MAX);
            let left = len.saturating_sub(have);
            if left == 0 {
                break;
            }
            let at = offset.saturating_add(u64::from(have));
            let request = read_request(self.id, at, left);
            let reply = self
                .engine
                .ask(Command::Read, &request, charge(left))
                .await?;
            if reply.header.status == NtStatus::END_OF_FILE {
                break;
            }
            if reply.header.status != NtStatus::SUCCESS {
                return Err(convert::status(Command::Read, reply.header.status));
            }
            // A view of the reply, checked against its length.
            let mut data =
                ReadResponse::payload(&reply.body).map_err(|error| self.engine.cause(error))?;
            if data.is_empty() {
                break;
            }
            // A server may answer with more than it was asked for.
            data.truncate(usize::try_from(left).unwrap_or(usize::MAX));
            if first.is_empty() {
                first = data;
            } else {
                if all.is_empty() {
                    all.extend_from_slice(&first);
                }
                all.extend_from_slice(&data);
            }
        }
        Ok(if all.is_empty() {
            first
        } else {
            Bytes::from(all)
        })
    }

    pub(super) fn id(&self) -> FileId {
        self.id
    }

    /// Sets one of the file's two sizes, and returns what the server said.
    async fn set_size(&self, class: u8, size: u64) -> Result<NtStatus, ShareError> {
        let request = SetInfoRequest {
            info_type: InfoType::File,
            file_info_class: class,
            additional_information: 0,
            file_id: self.id,
            buffer: size.to_le_bytes().to_vec(),
        };
        let reply = self.engine.ask(Command::SetInfo, &request, 1).await?;
        Ok(reply.header.status)
    }

    async fn attributes(&self) -> Result<FileAttributes, ShareError> {
        let request = QueryInfoRequest {
            info_type: InfoType::File,
            file_info_class: BASIC_INFORMATION,
            output_buffer_length: BASIC_INFORMATION_LEN,
            additional_information: 0,
            flags: 0,
            file_id: self.id,
            input_buffer: Vec::new(),
        };
        let reply = self.engine.ask(Command::QueryInfo, &request, 1).await?;
        let found: QueryInfoResponse = self.engine.answer(Command::QueryInfo, &reply)?;
        found
            .output_buffer
            .get(32..36)
            .and_then(|bytes| bytes.try_into().ok())
            .map(|bytes| FileAttributes(u32::from_le_bytes(bytes)))
            .ok_or(ShareError::Malformed)
    }

    async fn set_read_only(&self, read_only: bool) -> Result<(), ShareError> {
        let Some(wanted) = with_read_only(self.attributes().await?, read_only) else {
            return Ok(());
        };
        // A time of zero stays as it is.
        let mut buffer = vec![0; 32];
        buffer.extend_from_slice(&wanted.0.to_le_bytes());
        buffer.extend_from_slice(&[0; 4]);
        let request = SetInfoRequest {
            info_type: InfoType::File,
            file_info_class: BASIC_INFORMATION,
            additional_information: 0,
            file_id: self.id,
            buffer,
        };
        let reply = self.engine.ask(Command::SetInfo, &request, 1).await?;
        match reply.header.status {
            NtStatus::SUCCESS => Ok(()),
            refused => Err(convert::status(Command::SetInfo, refused)),
        }
    }

    async fn set_len(&self, len: u64) -> Result<(), ShareError> {
        match self.set_size(END_OF_FILE_INFORMATION, len).await? {
            NtStatus::SUCCESS => Ok(()),
            refused => Err(convert::status(Command::SetInfo, refused)),
        }
    }

    async fn reserve(&self, len: u64) -> Result<(), ShareError> {
        let holds = self.len().await?;
        // An allocation below the file's length would cut it.
        let room = len.max(holds);
        match self.set_size(ALLOCATION_INFORMATION, room).await? {
            NtStatus::SUCCESS => {}
            refused => return Err(convert::reserve_status(refused)),
        }
        if holds < len {
            self.set_len(len).await?;
        }
        Ok(())
    }

    async fn mark_sparse(&self) -> Result<(), ShareError> {
        let request = IoctlRequest {
            ctl_code: SET_SPARSE,
            file_id: self.id,
            max_input_response: 0,
            max_output_response: 0,
            flags: SMB2_0_IOCTL_IS_FSCTL,
            input_data: vec![1],
        };
        let reply = self.engine.ask(Command::Ioctl, &request, 1).await?;
        match reply.header.status {
            NtStatus::SUCCESS => Ok(()),
            refused => Err(convert::sparse_status(refused)),
        }
    }

    pub(super) async fn facts(&self) -> Result<FileFacts, ShareError> {
        let volume = self.engine.volume().await?;
        let request = QueryInfoRequest {
            info_type: InfoType::File,
            file_info_class: ALL_INFORMATION,
            output_buffer_length: ALL_INFORMATION_LEN,
            additional_information: 0,
            flags: 0,
            file_id: self.id,
            input_buffer: Vec::new(),
        };
        let reply = self.engine.ask(Command::QueryInfo, &request, 1).await?;
        let status = reply.header.status;
        if !status.is_success_or_partial() {
            return Err(convert::status(Command::QueryInfo, status));
        }
        let found = QueryInfoResponse::unpack(&mut ReadCursor::new(&reply.body))
            .map_err(|error| self.engine.cause(error))?;
        facts(&found.output_buffer, volume).ok_or(ShareError::Malformed)
    }

    pub(super) async fn len(&self) -> Result<u64, ShareError> {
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

    /// Has the server remove the file when it is closed, whatever its name is
    /// by now. The file must be open for deleting.
    pub(super) async fn mark_removed(&self) -> Result<(), ShareError> {
        let request = SetInfoRequest {
            info_type: InfoType::File,
            file_info_class: DISPOSITION_INFORMATION,
            additional_information: 0,
            file_id: self.id,
            buffer: vec![1],
        };
        let reply = self.engine.ask(Command::SetInfo, &request, 1).await?;
        match reply.header.status {
            NtStatus::SUCCESS => Ok(()),
            refused => Err(convert::status(Command::SetInfo, refused)),
        }
    }

    pub(super) async fn flush(&self) -> Result<(), ShareError> {
        let request = FlushRequest { file_id: self.id };
        let reply = self.engine.ask(Command::Flush, &request, 1).await?;
        match reply.header.status {
            NtStatus::SUCCESS => Ok(()),
            refused => Err(convert::flush_status(refused)),
        }
    }

    pub(super) async fn close(&self) -> Result<(), ShareError> {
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

/// Out of a FileAllInformation: the times and attributes, then the sizes, then
/// the file's number.
fn facts(information: &[u8], volume: Option<u64>) -> Option<FileFacts> {
    let number = |at: usize| -> Option<u64> {
        let bytes = information.get(at..at + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    };
    let attributes = information.get(32..36)?.try_into().ok()?;
    let attributes = FileAttributes(u32::from_le_bytes(attributes));
    let file = number(64)?;
    Some(FileFacts {
        size: end_of_file(information.get(40..)?)?,
        modified: streams::system_time(FileTime(number(16)?)),
        accessed: streams::known_time(FileTime(number(8)?)),
        created: streams::known_time(FileTime(number(0)?)),
        read_only: attributes.contains(FileAttributes::READONLY),
        identity: volume
            .filter(|_| file != 0)
            .map(|volume| FileIdentity { volume, file }),
    })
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
        mut rest: Rest<'_>,
        parts: &mut VecDeque<JoinHandle<Result<(), ShareError>>>,
    ) -> Result<(), ShareError> {
        let held = self.shared().await;
        let engine = &self.file.engine;
        let mut at = offset;
        while rest.len() > 0 {
            while parts.len() >= PARTS || parts.front().is_some_and(JoinHandle::is_finished) {
                if let Some(part) = parts.pop_front() {
                    finished(part).await?;
                }
            }
            let (len, permit) = engine
                .room(rest.len(), engine.capabilities.max_write)
                .await?;
            let data = rest.part(usize::try_from(len).unwrap_or(usize::MAX));
            let (file, held) = (Arc::clone(&self.file), Arc::clone(&held));
            parts.push_back(tokio::spawn(async move {
                let written = file.write(at, data).await;
                drop((permit, held));
                written
            }));
            at = at.saturating_add(u64::from(len));
        }
        Ok(())
    }

    async fn write_all(&self, offset: u64, bytes: Rest<'_>) -> Result<(), ShareError> {
        self.file.engine.alive()?;
        let mut parts = VecDeque::new();
        let mut written = self.send(offset, bytes, &mut parts).await;
        // Also after a failure, so that nothing lands behind the caller's back.
        for part in parts {
            written = written.and(finished(part).await);
        }
        written
    }
}

#[async_trait]
impl EngineWork for WireWork {
    async fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), ShareError> {
        self.write_all(offset, Rest::Lent(bytes)).await
    }

    async fn write_vec_at(&self, offset: u64, bytes: Vec<u8>) -> Result<(), ShareError> {
        self.write_all(offset, Rest::Given(Bytes::from(bytes)))
            .await
    }

    async fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<usize, ShareError> {
        let engine = &self.file.engine;
        engine.alive()?;
        let held = self.shared().await;
        let mut parts: VecDeque<(u32, JoinHandle<Result<Bytes, ShareError>>)> = VecDeque::new();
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

    async fn facts(&self) -> Result<FileFacts, ShareError> {
        self.file.engine.alive()?;
        let held = Arc::clone(&self.gate).write_owned().await.downgrade();
        self.run(held, |file| async move { file.facts().await })
            .await
    }

    async fn mark_sparse(&self) -> Result<(), ShareError> {
        let engine = &self.file.engine;
        engine.alive()?;
        match engine.capabilities.sparse_files {
            SparseFiles::Unsupported => return Err(ShareError::SparseUnsupported),
            SparseFiles::Supported | SparseFiles::Unknown => {}
        }
        let alone = Arc::clone(&self.gate).write_owned().await;
        self.run(alone, |file| async move { file.mark_sparse().await })
            .await
    }

    async fn set_read_only(&self, read_only: bool) -> Result<(), ShareError> {
        self.file.engine.alive()?;
        let alone = Arc::clone(&self.gate).write_owned().await;
        self.run(alone, move |file| async move {
            file.set_read_only(read_only).await
        })
        .await
    }

    async fn reserve(&self, len: u64) -> Result<(), ShareError> {
        self.file.engine.alive()?;
        let alone = Arc::clone(&self.gate).write_owned().await;
        self.run(alone, move |file| async move { file.reserve(len).await })
            .await
    }

    async fn flush(&self) -> Result<(), ShareError> {
        self.file.engine.alive()?;
        // Alone for a moment: every write started before is answered then. New
        // ones need not wait for the server's disk.
        let held = Arc::clone(&self.gate).write_owned().await.downgrade();
        self.run(held, |file| async move { file.flush().await })
            .await
    }

    async fn settle(&self) {
        drop(self.gate.write().await);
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
    use smb2::msg::negotiate::{CIPHER_AES_128_GCM, SIGNING_AES_CMAC, SIGNING_AES_GMAC};
    use smb2::msg::session_setup::SessionFlags;

    use super::super::scripted::{Asked, FILE, MAX_TRANSFER, Script, Server, VOLUME, connected};
    use super::*;
    use crate::engine::{Engine, Protection};
    use crate::error::Command as Failed;
    use crate::path::NamePolicy;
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

    /// The library has a reader of these replies that copies the bytes, and one
    /// that does not. Both have to take and refuse the same replies.
    #[test]
    fn a_reply_is_read_in_place_as_the_library_reads_it() {
        let mut packed = WriteCursor::new();
        ReadResponse {
            data_offset: READ_DATA_OFFSET,
            data_remaining: 0,
            flags: 0,
            data: (0..100).collect(),
        }
        .pack(&mut packed);
        let whole = packed.into_inner();
        let changed = |at: usize, to: &[u8]| {
            let mut body = whole.clone();
            body[at..at + to.len()].copy_from_slice(to);
            body
        };
        let mut bodies = vec![
            changed(0, &[16]),
            changed(4, &[0; 4]),
            changed(4, &[0xFF; 4]),
            [whole.as_slice(), &[0xEE; 7]].concat(),
        ];
        bodies.extend((0..=whole.len()).map(|len| whole[..len].to_vec()));
        for body in bodies {
            let library = ReadResponse::unpack(&mut ReadCursor::new(&body))
                .map(|reply| reply.data)
                .map_err(convert::error);
            let body = Bytes::from(body);
            let read = ReadResponse::payload(&body).map_err(convert::error);
            if let Ok(read) = &read
                && !read.is_empty()
            {
                assert_eq!(read.as_ptr(), body[16..].as_ptr(), "in place");
            }
            assert_eq!(read.map(Vec::from), library, "{} bytes", body.len());
        }
    }

    #[tokio::test]
    async fn each_way_to_open_asks_for_its_own() {
        for (mode, disposition) in [
            (WorkOpen::CreateNew, CreateDisposition::FileCreate),
            (WorkOpen::Existing, CreateDisposition::FileOpen),
            (WorkOpen::CreateOrOpen, CreateDisposition::FileOpenIf),
            (WorkOpen::Replace, CreateDisposition::FileOpenIf),
        ] {
            let (engine, mut server) = connected(Script::default()).await;
            let file = path();
            let (opened, asked) = tokio::join!(engine.open_work(&file, mode), server.opened(FILE));
            opened.map(drop).unwrap();
            assert_eq!(asked.create_disposition, disposition);
            assert_eq!(asked.name, "dir\\file");
            assert_eq!(asked.create_options, 0x0020_0040);
            assert_eq!(
                asked.share_access.0,
                ShareAccess::FILE_SHARE_READ | ShareAccess::FILE_SHARE_DELETE
            );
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
        assert_eq!(file.reserve(1).await, Err(ShareError::ConnectionLost));
        assert_eq!(file.mark_sparse().await, Err(ShareError::ConnectionLost));
        assert_eq!(
            file.set_read_only(true).await,
            Err(ShareError::ConnectionLost)
        );
        assert_eq!(file.facts().await, Err(ShareError::ConnectionLost));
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
            // The server's word is not enough for a write nobody saw answered.
            (
                NtStatus::SUCCESS,
                Err(ShareError::RangeUnknown { offset: 0, len: 10 }),
            ),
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

        let writing = write(&file, 0, vec![1; 10]);
        let (request, _, _) = server.write().await;
        server.wrote(&request, 10).await;
        assert_eq!(writing.await.unwrap(), Ok(()));
        let (flushed, ()) = tokio::join!(file.flush(), async {
            let request = server.next().await;
            assert!(matches!(request.asked, Asked::Flush(FILE)));
            server.flushed(&request).await;
        });
        assert_eq!(flushed, Ok(()));
    }

    /// The server may take overlapping writes in any order, so the first must
    /// be over before the second goes out.
    #[tokio::test]
    async fn a_range_is_written_again_only_after_the_dropped_write_is_answered() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let dropped = write(&file, 0, vec![1; 10]);
        let (stale, _, _) = server.write().await;
        dropped.abort();
        assert!(dropped.await.unwrap_err().is_cancelled());

        // A write that does not touch the range has nothing to wait for.
        let apart = write(&file, 100, vec![3; 10]);
        let (request, offset, _) = server.write().await;
        assert_eq!(offset, 100);
        server.wrote(&request, 10).await;
        assert_eq!(apart.await.unwrap(), Ok(()));
        let again = write(&file, 5, vec![2; 10]);
        tokio::select! {
            _ = server.next() => panic!("a request before the answer"),
            () = async {
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                }
            } => {}
        }

        // Refused, which nobody hears of.
        server.refuse(&stale, NtStatus::DISK_FULL).await;
        let (request, offset, data) = server.write().await;
        assert_eq!((offset, data), (5, vec![2; 10]));
        server.wrote(&request, 10).await;
        assert_eq!(again.await.unwrap(), Ok(()));
        assert_eq!(file.unknown_ranges(), [0..5]);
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

    fn sparse(file_system: Result<u32, NtStatus>) -> Script {
        Script {
            file_system,
            ..Script::default()
        }
    }

    #[tokio::test]
    async fn a_file_is_marked_sparse_after_the_writes_before_it() {
        for file_system in [Ok(0x0000_0040), Err(NtStatus::ACCESS_DENIED)] {
            let (_engine, file, mut server) = work(sparse(file_system)).await;
            for (status, expected) in [
                (NtStatus::SUCCESS, Ok(())),
                (NtStatus::NOT_SUPPORTED, Err(ShareError::SparseUnsupported)),
                (
                    NtStatus::INVALID_DEVICE_REQUEST,
                    Err(ShareError::SparseUnsupported),
                ),
                (NtStatus::ACCESS_DENIED, Err(ShareError::AccessDenied)),
            ] {
                let writing = write(&file, 0, vec![1; 10]);
                let (request, _, _) = server.write().await;
                let marking = {
                    let file = Arc::clone(&file);
                    tokio::spawn(async move { file.mark_sparse().await })
                };
                server.wrote(&request, 10).await;
                assert_eq!(writing.await.unwrap(), Ok(()));
                let request = server.next().await;
                let Asked::Ioctl(asked) = &request.asked else {
                    panic!("not a mark");
                };
                assert_eq!((asked.ctl_code, asked.file_id), (0x0009_00C4, FILE));
                assert_eq!((asked.flags, asked.input_data.as_slice()), (1, &[1][..]));
                if status == NtStatus::SUCCESS {
                    server.controlled(&request).await;
                } else {
                    server.refuse(&request, status).await;
                }
                assert_eq!(marking.await.unwrap(), expected);
            }
        }
    }

    fn basic_information(attributes: u32) -> Vec<u8> {
        let mut bytes = vec![0; 40];
        bytes[32..36].copy_from_slice(&attributes.to_le_bytes());
        bytes
    }

    #[tokio::test]
    async fn an_open_file_turns_read_only_after_the_writes_before_it_and_back() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let writing = write(&file, 0, vec![1; 10]);
        let (request, _, _) = server.write().await;
        let marking = {
            let file = Arc::clone(&file);
            tokio::spawn(async move { file.set_read_only(true).await })
        };
        // The write is given up on, and the mark still waits for it.
        writing.abort();
        assert!(writing.await.unwrap_err().is_cancelled());
        server.wrote(&request, 10).await;
        // By its handle: nothing is opened.
        server
            .told(InfoType::File, 4, basic_information(0x20))
            .await;
        assert_eq!(server.set().await, (4, basic_information(0x21)));
        assert_eq!(marking.await.unwrap(), Ok(()));

        for (has, read_only, sent) in [
            (0x21, true, None),
            (0x21, false, Some(0x20)),
            (0x01, false, Some(0x80)),
            // Sparse is not for this request to set.
            (0x0220, true, Some(0x21)),
            (0x20, false, None),
        ] {
            let (set, ()) = tokio::join!(file.set_read_only(read_only), async {
                let has = basic_information(has);
                server.told(InfoType::File, 4, has).await;
                if let Some(sent) = sent {
                    assert_eq!(server.set().await, (4, basic_information(sent)));
                }
            });
            assert_eq!(set, Ok(()));
        }
    }

    #[tokio::test]
    async fn a_mark_that_is_refused_says_why() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let (set, ()) = tokio::join!(file.set_read_only(true), async {
            let request = server.question(InfoType::File, 4).await;
            server.refuse(&request, NtStatus::ACCESS_DENIED).await;
        });
        assert_eq!(set, Err(ShareError::AccessDenied));
        let (set, ()) = tokio::join!(file.set_read_only(true), async {
            server.told(InfoType::File, 4, vec![0; 35]).await;
        });
        assert_eq!(set, Err(ShareError::Malformed));
        let (set, ()) = tokio::join!(file.set_read_only(true), async {
            server
                .told(InfoType::File, 4, basic_information(0x20))
                .await;
            let request = server.next().await;
            assert!(matches!(request.asked, Asked::SetInfo(_)));
            server.refuse(&request, NtStatus::ACCESS_DENIED).await;
        });
        assert_eq!(set, Err(ShareError::AccessDenied));
    }

    #[tokio::test]
    async fn a_share_without_sparse_files_is_not_asked_for_one() {
        let (_engine, file, mut server) = work(sparse(Ok(0))).await;
        assert_eq!(file.mark_sparse().await, Err(ShareError::SparseUnsupported));
        // The next thing the server sees is the next call.
        let (len, ()) = tokio::join!(file.len(), server.length(standard_information(5)));
        assert_eq!(len, Ok(5));
    }

    #[tokio::test]
    async fn room_is_set_aside_without_ever_cutting_the_file() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let size = |size: u64| size.to_le_bytes().to_vec();
        for (holds, asked, expected) in [
            (10, 100, vec![(19, size(100)), (20, size(100))]),
            (100, 100, vec![(19, size(100))]),
            (500, 100, vec![(19, size(500))]),
        ] {
            let (reserved, ()) = tokio::join!(file.reserve(asked), async {
                server.length(standard_information(holds)).await;
                for expected in expected {
                    assert_eq!(server.set().await, expected);
                }
            });
            assert_eq!(reserved, Ok(()));
        }
        let last = i64::MAX.unsigned_abs();
        assert_eq!(
            file.reserve(last + 1).await,
            Err(ShareError::TooLarge {
                size: last + 1,
                cap: last
            })
        );
    }

    #[tokio::test]
    async fn room_that_is_refused_leaves_the_length_alone() {
        let (_engine, file, mut server) = work(Script::default()).await;
        for (status, expected) in [
            (NtStatus::DISK_FULL, ShareError::NoRoom),
            (NtStatus(0xC000_0044), ShareError::QuotaExceeded),
            (NtStatus::NOT_SUPPORTED, ShareError::ReserveUnsupported),
            (NtStatus::INVALID_INFO_CLASS, ShareError::ReserveUnsupported),
        ] {
            let (reserved, ()) = tokio::join!(file.reserve(100), async {
                server.length(standard_information(0)).await;
                let request = server.next().await;
                assert!(matches!(request.asked, Asked::SetInfo(_)));
                server.refuse(&request, status).await;
            });
            assert_eq!(reserved, Err(expected));
        }
        // Nothing but the next call follows.
        let (len, ()) = tokio::join!(file.len(), server.length(standard_information(0)));
        assert_eq!(len, Ok(0));
    }

    #[tokio::test]
    async fn room_is_set_aside_after_the_writes_before_it() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let writing = write(&file, 0, vec![1; 10]);
        let (request, _, _) = server.write().await;
        let reserving = {
            let file = Arc::clone(&file);
            tokio::spawn(async move { file.reserve(5).await })
        };
        server.wrote(&request, 10).await;
        assert_eq!(writing.await.unwrap(), Ok(()));
        server.length(standard_information(10)).await;
        assert_eq!(server.set().await, (19, 10u64.to_le_bytes().to_vec()));
        assert_eq!(reserving.await.unwrap(), Ok(()));
    }

    /// Created, read and written on the first, second and third day of SMB
    /// time, 77 bytes long, and read-only.
    fn all_information(file: u64) -> Vec<u8> {
        const DAY: u64 = 864_000_000_000;
        let mut bytes = vec![0; 100];
        for (at, value) in [
            (0, DAY),
            (8, 2 * DAY),
            (16, 3 * DAY),
            (24, 4 * DAY),
            (40, 4096),
            (48, 77),
            (64, file),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes[32] = 0x21;
        bytes
    }

    #[tokio::test]
    async fn the_facts_come_in_one_question_after_the_writes_before_it() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let writing = write(&file, 0, vec![1; 10]);
        let (request, _, _) = server.write().await;
        let asking = {
            let file = Arc::clone(&file);
            tokio::spawn(async move { file.facts().await })
        };
        server.wrote(&request, 10).await;
        assert_eq!(writing.await.unwrap(), Ok(()));
        // Which volume it is, once for the whole connection.
        assert_eq!(server.stated(0x10).await, "");
        let request = server.question(InfoType::File, 18).await;
        let whole = QueryInfoResponse {
            output_buffer: all_information(42),
        };
        // The path at the end did not fit.
        server.answer_in_part(&request, &whole).await;
        let day = |day: u64| streams::system_time(FileTime(day * 864_000_000_000));
        let expected = FileFacts {
            size: 77,
            modified: day(3),
            accessed: Some(day(2)),
            created: Some(day(1)),
            read_only: true,
            identity: Some(FileIdentity {
                volume: u64::from(VOLUME),
                file: 42,
            }),
        };
        assert_eq!(asking.await.unwrap(), Ok(expected));

        let mut blank = all_information(0);
        blank[..16].fill(0);
        blank[32] = 0x80;
        let (facts, ()) = tokio::join!(file.facts(), server.told(InfoType::File, 18, blank));
        assert_eq!(
            facts,
            Ok(FileFacts {
                accessed: None,
                created: None,
                read_only: false,
                identity: None,
                ..expected
            })
        );
    }

    #[tokio::test]
    async fn facts_that_make_no_sense_are_malformed() {
        let (_engine, file, mut server) = work(Script::default()).await;
        let mut negative = all_information(42);
        negative[48..56].copy_from_slice(&(-1i64).to_le_bytes());
        let mut asked_before = false;
        for reply in [negative, all_information(42)[..71].to_vec(), Vec::new()] {
            let (facts, ()) = tokio::join!(file.facts(), async {
                if !asked_before {
                    server.stated(0x10).await;
                }
                server.told(InfoType::File, 18, reply).await;
            });
            asked_before = true;
            assert_eq!(facts, Err(ShareError::Malformed));
        }
        let (facts, ()) = tokio::join!(file.facts(), async {
            let request = server.question(InfoType::File, 18).await;
            server.refuse(&request, NtStatus::ACCESS_DENIED).await;
        });
        assert_eq!(facts, Err(ShareError::AccessDenied));
    }

    #[tokio::test]
    async fn a_reader_keeps_nobody_out_and_knows_its_file() {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path();
        let holds = u64::from(MAX_TRANSFER) + 10;
        let (opened, asked) =
            tokio::join!(engine.open_read(&name), server.opened_with(FILE, holds));
        let mut reader = opened.unwrap();
        assert_eq!(asked.name, "dir\\file");
        assert_eq!(asked.create_disposition, CreateDisposition::FileOpen);
        assert_eq!(asked.share_access.0, 7);
        assert_eq!(reader.size(), holds);

        // No question goes past the end, and none is over the largest read.
        let (read, ()) = tokio::join!(reader.read_at(4, u32::MAX), async {
            for (offset, length) in [(4, MAX_TRANSFER), (4 + u64::from(MAX_TRANSFER), 6)] {
                let request = server.next().await;
                let Asked::Read(asked) = &request.asked else {
                    panic!("not a read");
                };
                assert_eq!((asked.offset, asked.length), (offset, length));
                server.read(&request, vec![1; length as usize]).await;
            }
        });
        assert!(read.unwrap() == vec![1; MAX_TRANSFER as usize + 6]);
        assert_eq!(reader.read_at(holds, 10).await, Ok(Vec::new()));

        let (facts, ()) = tokio::join!(reader.facts(), async {
            server.stated(0x10).await;
            server.told(InfoType::File, 18, all_information(42)).await;
        });
        assert_eq!(facts.unwrap().size, 77);
        let ((), closed) = tokio::join!(reader.close(), server.closed());
        assert_eq!(closed, FILE);
    }

    #[tokio::test]
    async fn a_dropped_reader_is_closed() {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path();
        let (opened, _) = tokio::join!(engine.open_read(&name), server.opened(FILE));
        drop(opened.unwrap());
        assert_eq!(server.closed().await, FILE);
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

    fn content(len: usize) -> Vec<u8> {
        // 251 is prime, so no two parts look alike.
        (0_u8..=250).cycle().take(len).collect()
    }

    #[test]
    fn an_outgoing_write_is_packed_as_the_library_packs_one_and_lets_go() {
        for len in [1, 100, PART] {
            let data = Bytes::from(content(len));
            let mut expected = WriteCursor::new();
            write_request(FILE, 12_345, data.to_vec()).pack(&mut expected);
            let request = Outgoing::new(FILE, 12_345, data.clone());
            assert!(!data.is_unique());
            let mut packed = WriteCursor::new();
            request.pack(&mut packed);
            assert!(packed.into_inner() == expected.into_inner(), "{len} bytes");
            assert!(data.is_unique(), "the request still holds its bytes");
            // Never other bytes, should it ever be packed again: fewer than it
            // says, which no server takes.
            let mut again = WriteCursor::new();
            request.pack(&mut again);
            assert_eq!(again.position(), 48);
        }
    }

    #[test]
    fn only_lent_bytes_are_copied() {
        let bytes = content(100);
        let mut rest = Rest::Lent(&bytes);
        let part = rest.part(60);
        assert_ne!(part.as_ptr(), bytes.as_ptr());
        assert_eq!((part, rest.len()), (Bytes::from(content(60)), 40));

        let start = bytes.as_ptr();
        let mut rest = Rest::Given(Bytes::from(bytes));
        let parts = [rest.part(60), rest.part(60)];
        assert_eq!(rest.len(), 0);
        assert_eq!(parts[0].as_ptr(), start);
        assert_eq!(parts[1].as_ptr(), start.wrapping_add(60));
        assert_eq!(parts.concat(), content(100));
    }

    /// How a session can protect what it sends.
    fn protections() -> [(Script, Protection); 4] {
        let keyed = Script {
            user: "user",
            session: SessionFlags(0),
            ..Script::default()
        };
        let signed = |signing| Script {
            signing: Some(signing),
            ..keyed
        };
        [
            (Script::default(), Protection::Unprotected),
            (signed(SIGNING_AES_CMAC), Protection::Signed),
            (signed(SIGNING_AES_GMAC), Protection::Signed),
            (
                Script {
                    cipher: Some(CIPHER_AES_128_GCM),
                    ..signed(SIGNING_AES_CMAC)
                },
                Protection::Encrypted,
            ),
        ]
    }

    /// The scripted server checks each signature and tag.
    #[tokio::test]
    async fn every_byte_arrives_at_its_place_around_the_ends_of_parts() {
        const CREDIT: usize = UNIT as usize;
        for (script, protection) in protections() {
            let (engine, file, mut server) = work(script).await;
            assert_eq!(engine.capabilities.protection, protection);
            for len in [
                1,
                CREDIT - 1,
                CREDIT,
                CREDIT + 1,
                PART - 1,
                PART,
                PART + 1,
                2 * PART - 1,
                2 * PART,
                2 * PART + 1,
            ] {
                let bytes = content(len);
                for given in [false, true] {
                    let (file, bytes) = (Arc::clone(&file), bytes.clone());
                    let expected = bytes.clone();
                    let writing = tokio::spawn(async move {
                        if given {
                            file.write_vec_at(7, bytes).await
                        } else {
                            file.write_at(7, &bytes).await
                        }
                    });
                    let mut found = vec![0; len];
                    for _ in 0..len.div_ceil(PART) {
                        let (request, offset, data) = server.write().await;
                        let at = usize::try_from(offset).unwrap() - 7;
                        assert_eq!(at % PART, 0);
                        assert_eq!(data.len(), PART.min(len - at));
                        found[at..at + data.len()].copy_from_slice(&data);
                        server.wrote(&request, data.len() as u32).await;
                    }
                    assert_eq!(writing.await.unwrap(), Ok(()));
                    assert!(found == expected, "{protection:?}, {len}, given: {given}");
                }
            }
        }
    }

    /// Runs `call` as far as it gets without anything else running, and drops
    /// it there.
    async fn started(call: impl Future<Output = Result<(), ShareError>>) {
        let mut call = std::pin::pin!(call);
        std::future::poll_fn(|cx| {
            assert!(call.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }

    #[tokio::test]
    async fn a_buffer_that_changes_after_the_call_changes_nothing_on_its_way() {
        for (script, _) in protections() {
            let (_engine, file, mut server) = work(script).await;
            let bytes = content(2 * PART);
            let mut buffer = bytes.clone();
            // On one thread the requests have not even been packed yet.
            started(file.write_at(0, &buffer)).await;
            buffer.fill(0xFF);
            for _ in 0..2 {
                let (request, offset, data) = server.write().await;
                let at = usize::try_from(offset).unwrap();
                assert!(data == bytes[at..at + PART]);
                server.wrote(&request, data.len() as u32).await;
            }
        }
    }

    /// Says when nobody holds the bytes any more.
    struct Watched(Vec<u8>, Arc<AtomicBool>);

    impl AsRef<[u8]> for Watched {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl Drop for Watched {
        fn drop(&mut self) {
            self.1.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn a_buffer_handed_over_is_let_go_when_the_last_request_is_made() {
        let (engine, mut server) = connected(Script::default()).await;
        let file = WireWork {
            file: Arc::new(OpenFile::held(engine, FILE)),
            gate: Arc::default(),
        };
        let gone = Arc::new(AtomicBool::new(false));
        let bytes = Bytes::from_owner(Watched(content(3 * PART), Arc::clone(&gone)));
        let (written, ()) = tokio::join!(file.write_all(0, Rest::Given(bytes)), async {
            let mut requests = Vec::new();
            for _ in 0..3 {
                requests.push(server.write().await);
            }
            assert!(gone.load(Ordering::Acquire), "before any is answered");
            for (request, _, data) in requests {
                server.wrote(&request, data.len() as u32).await;
            }
        });
        assert_eq!(written, Ok(()));
    }

    #[tokio::test]
    async fn a_dropped_write_of_a_given_buffer_leaves_its_range_unknown() {
        let (_engine, file, mut server) = work(Script::default()).await;
        assert_eq!(file.write_vec_at(9, Vec::new()).await, Ok(()));
        started(file.write_vec_at(5, vec![1; 10])).await;
        assert_eq!(file.unknown_ranges(), [5..15]);
        let (request, offset, data) = server.write().await;
        assert_eq!((offset, data), (5, vec![1; 10]));
        server.wrote(&request, 10).await;
        let writing = {
            let file = Arc::clone(&file);
            tokio::spawn(async move { file.write_vec_at(5, vec![2; 10]).await })
        };
        let (request, ..) = server.write().await;
        server.wrote(&request, 10).await;
        assert_eq!(writing.await.unwrap(), Ok(()));
        assert!(file.unknown_ranges().is_empty());
    }
}
