//! Files that fit in one request: read in one round trip, written in two.
//!
//! The requests of one message are related: each acts on the file the first
//! one opened, and is refused when the one before it was.

use smb2::client::connection::Frame;
use smb2::msg::close::CloseRequest;
use smb2::msg::create::{CreateDisposition, CreateRequest, CreateResponse};
use smb2::msg::flush::FlushRequest;
use smb2::msg::read::ReadResponse;
use smb2::msg::write::{WriteRequest, WriteResponse};
use smb2::pack::{ReadCursor, Unpack};
use smb2::types::flags::FileAccessMask;
use smb2::types::status::NtStatus;
use smb2::types::{Command, CreditCharge, FileId};
use smb2::{CompoundOp, FileAttributes, UPLOAD_CHUNK_SIZE};

use super::ops::{SHARE_ALL, is_link};
use super::work::{self, OpenFile};
use super::{WireEngine, convert};
use crate::error::ShareError;
use crate::path::SharePath;

/// STATUS_INVALID_HANDLE
const INVALID_HANDLE: NtStatus = NtStatus(0xC000_0008);

const CLOSE: CloseRequest = CloseRequest {
    flags: 0,
    file_id: FileId::SENTINEL,
};

/// How far one message got.
pub(super) enum Small<T> {
    Done(T),
    /// Nothing was changed, and it takes a request at a time.
    BySteps,
}

/// Whether a server that takes no related requests would answer one like this.
fn is_not_related(status: NtStatus) -> bool {
    matches!(
        status,
        NtStatus::INVALID_PARAMETER
            | NtStatus::NOT_SUPPORTED
            | NtStatus::FILE_CLOSED
            | INVALID_HANDLE
    )
}

impl WireEngine {
    /// Sends related requests in one message. `None` when the server does not
    /// fund them together, and then nothing was sent.
    async fn related(&self, ops: &[CompoundOp<'_>]) -> Result<Option<Vec<Answer>>, ShareError> {
        match self.conn.execute_compound(ops).await {
            Ok(answers) => Ok(Some(
                answers
                    .into_iter()
                    .map(|answer| answer.map_err(|error| self.cause(error)))
                    .collect(),
            )),
            Err(smb2::Error::CreditStarvation { .. }) => Ok(None),
            Err(error) => Err(self.cause(error)),
        }
    }

    /// Opens a file and closes it, in one round trip.
    pub(super) async fn touch(
        &self,
        request: &CreateRequest,
    ) -> Result<CreateResponse, ShareError> {
        let tree = Some(self.tree.tree_id);
        let sent = self
            .conn
            .execute_compound(&[
                CompoundOp::new(Command::Create, request, tree),
                CompoundOp::new(Command::Close, &CLOSE, tree),
            ])
            .await
            .map_err(|error| self.cause(error))?;
        let mut answers = sent.into_iter();
        let (Some(opened), Some(closed)) = (answers.next(), answers.next()) else {
            return Err(ShareError::Malformed);
        };
        let opened = opened.map_err(|error| self.cause(error))?;
        let opened: CreateResponse = self.answer(Command::Create, &opened)?;
        if !is_done(&closed.map_err(|error| self.cause(error))) {
            OpenFile::held(self.clone(), opened.file_id).close().await?;
        }
        Ok(opened)
    }

    /// Opens, reads and closes a file in one message.
    pub(super) async fn read_whole(
        &self,
        path: &SharePath,
        cap: u32,
    ) -> Result<Small<Vec<u8>>, ShareError> {
        let open = self.request_itself(
            path,
            FileAccessMask::FILE_READ_DATA,
            SHARE_ALL,
            CreateDisposition::FileOpen,
        );
        let len = work::part_size(
            cap.min(self.capabilities.max_read),
            self.conn.credit_ceiling(),
        );
        let read = work::read_request(FileId::SENTINEL, 0, len);
        let tree = Some(self.tree.tree_id);
        let sent = self
            .related(&[
                CompoundOp::new(Command::Create, &open, tree),
                CompoundOp {
                    command: Command::Read,
                    body: &read,
                    tree_id: tree,
                    credit_charge: CreditCharge(work::charge(len)),
                },
                CompoundOp::new(Command::Close, &CLOSE, tree),
            ])
            .await?;
        let Some(sent) = sent else {
            return Ok(Small::BySteps);
        };
        let mut answers = sent.into_iter();
        let (Some(opened), Some(read), Some(closed)) =
            (answers.next(), answers.next(), answers.next())
        else {
            return Err(ShareError::Malformed);
        };
        let opened = opened?;
        if is_not_related(opened.header.status) {
            return Ok(Small::BySteps);
        }
        let opened: CreateResponse = match self.answer(Command::Create, &opened) {
            Ok(opened) => opened,
            Err(error) => return Err(self.clone().link_or(path, error).await),
        };
        if !is_done(&closed) {
            // A refused read took the close down with it.
            let _ = OpenFile::held(self.clone(), opened.file_id).close().await;
        }
        if is_link(FileAttributes(opened.file_attributes)) {
            return Err(ShareError::IsALink);
        }
        let size = opened.end_of_file;
        if size > u64::from(cap) {
            return Err(ShareError::TooLarge {
                size,
                cap: u64::from(cap),
            });
        }
        if size == 0 {
            return Ok(Small::Done(Vec::new()));
        }
        let read = read?;
        if is_not_related(read.header.status) || read.header.status == NtStatus::END_OF_FILE {
            return Ok(Small::BySteps);
        }
        let ReadResponse { mut data, .. } = self.answer(Command::Read, &read)?;
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if data.len() < size {
            // More than one request holds, or cut since it was opened.
            return Ok(Small::BySteps);
        }
        // What was added since it was opened is left out.
        data.truncate(size);
        Ok(Small::Done(data))
    }

    /// Whether this many bytes go into one message with the open before them
    /// and the flush after them.
    pub(super) fn takes_whole(&self, path: &SharePath, len: usize) -> bool {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        // Two bytes for each unit of the name, which a frame has no room set
        // aside for.
        let name = self
            .wire_path(path)
            .encode_utf16()
            .count()
            .saturating_mul(2);
        let framed = len.saturating_add(u64::try_from(name).unwrap_or(u64::MAX));
        len <= u64::from(UPLOAD_CHUNK_SIZE)
            && framed <= u64::from(self.capabilities.max_write)
            && len <= self.conn.compound_write_limit()
    }

    /// Creates a file, writes and flushes it in one message, and closes it in
    /// a second one. The flush comes last in its message: a server may take
    /// its time over one, and some cannot when another request follows. After
    /// a failure the file is closed, then removed as far as that is possible.
    pub(super) async fn write_whole(
        &mut self,
        path: &SharePath,
        data: Vec<u8>,
    ) -> Result<Small<()>, ShareError> {
        let access = FileAccessMask::FILE_WRITE_DATA | FileAccessMask::FILE_WRITE_ATTRIBUTES;
        let open = self.request_itself(path, access, SHARE_ALL, CreateDisposition::FileCreate);
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let mut write = work::write_request(FileId::SENTINEL, 0, data);
        let flush = FlushRequest {
            file_id: FileId::SENTINEL,
        };
        let tree = Some(self.tree.tree_id);
        let mut ops = vec![CompoundOp::new(Command::Create, &open, tree)];
        if len > 0 {
            ops.push(CompoundOp {
                command: Command::Write,
                body: &write,
                tree_id: tree,
                credit_charge: CreditCharge(work::charge(len)),
            });
        }
        ops.push(CompoundOp::new(Command::Flush, &flush, tree));
        let sent = self.related(&ops).await?;
        drop(ops);
        let Some(sent) = sent else {
            return Ok(Small::BySteps);
        };
        let mut answers = sent.into_iter();
        let opened = answers.next().ok_or(ShareError::Malformed)??;
        if is_not_related(opened.header.status) {
            return Ok(Small::BySteps);
        }
        if opened.header.status != NtStatus::SUCCESS {
            let refused = convert::status(Command::Create, opened.header.status);
            return Err(self.clone().link_or(path, refused).await);
        }
        let done = match CreateResponse::unpack(&mut ReadCursor::new(&opened.body)) {
            Ok(opened) => {
                let file = OpenFile::held(self.clone(), opened.file_id);
                write.file_id = file.id();
                let written = self.settled(&file, &write, len, answers).await;
                let closed = file.close().await;
                written.and(closed)
            }
            Err(error) => Err(self.cause(error)),
        };
        if done.is_err() {
            // The write's own failure is the answer, whatever this one says.
            let name = path.to_string();
            let _ = self.tree.delete_file(&mut self.conn, &name).await;
        }
        done.map(Small::Done)
    }

    /// What became of the write and the flush. Those a server refused only
    /// for being related are sent again on their own: the same bytes to the
    /// same place.
    async fn settled(
        &self,
        file: &OpenFile,
        write: &WriteRequest,
        len: u32,
        mut answers: impl Iterator<Item = Answer> + Send,
    ) -> Result<(), ShareError> {
        if len > 0 {
            let mut wrote = answers.next().ok_or(ShareError::Malformed)??;
            if is_not_related(wrote.header.status) {
                wrote = self.ask(Command::Write, write, work::charge(len)).await?;
            }
            let WriteResponse { count, .. } = self.answer(Command::Write, &wrote)?;
            work::is_whole(len, count)?;
        }
        let mut flushed = answers.next().ok_or(ShareError::Malformed)??;
        if is_not_related(flushed.header.status) {
            let flush = FlushRequest { file_id: file.id() };
            flushed = self.ask(Command::Flush, &flush, 1).await?;
        }
        match flushed.header.status {
            NtStatus::SUCCESS => Ok(()),
            refused => Err(convert::status(Command::Flush, refused)),
        }
    }
}

type Answer = Result<Frame, ShareError>;

fn is_done(answer: &Answer) -> bool {
    answer
        .as_ref()
        .is_ok_and(|answer| answer.header.status == NtStatus::SUCCESS)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::super::scripted::{Asked, FILE, MAX_TRANSFER, Request, Script, Server, connected};
    use super::*;
    use crate::engine::Engine;
    use crate::path::NamePolicy;

    /// A failure's bound: a correct run never comes near it.
    const LONG: Duration = Duration::from_secs(60);
    const FULL: NtStatus = NtStatus::DISK_FULL;
    const LINK: u32 = FileAttributes::REPARSE_POINT;

    fn path(text: &str) -> SharePath {
        SharePath::parse(text, NamePolicy::Refuse).unwrap()
    }

    /// Reads a file while the server does this.
    async fn read(cap: u32, script: impl AsyncFnOnce(&mut Server)) -> Result<Vec<u8>, ShareError> {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path("a");
        let both = async { tokio::join!(engine.read_small(&name, cap), script(&mut server)) };
        let (read, ()) = timeout(LONG, both).await.expect("in time");
        assert!(!server.has_more());
        read
    }

    /// Writes a file while the server does this.
    async fn write(bytes: &[u8], script: impl AsyncFnOnce(&mut Server)) -> Result<(), ShareError> {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path("a");
        let both = async { tokio::join!(engine.write_small(&name, bytes), script(&mut server)) };
        let (written, ()) = timeout(LONG, both).await.expect("in time");
        assert!(!server.has_more());
        written
    }

    /// Expects a read, and leaves it unanswered.
    async fn asked_to_read(server: &mut Server, len: u32) -> Request {
        let request = server.next().await;
        let Asked::Read(asked) = &request.asked else {
            panic!("not a read");
        };
        assert_eq!((asked.offset, asked.length), (0, len));
        request
    }

    /// Expects the file to be created, and creates it.
    async fn created(server: &mut Server) {
        let asked = server.opened(FILE).await;
        assert_eq!(asked.name, "a");
        assert_eq!(asked.create_disposition, CreateDisposition::FileCreate);
        assert_eq!(asked.create_options, 0x0020_0040);
        let writes = FileAccessMask::FILE_WRITE_DATA | FileAccessMask::FILE_WRITE_ATTRIBUTES;
        assert_eq!(asked.desired_access.bits() & writes, writes);
        assert!(server.has_more());
    }

    async fn asked_to_flush(server: &mut Server) -> (Request, FileId) {
        let request = server.next().await;
        let Asked::Flush(file) = request.asked else {
            panic!("not a flush");
        };
        (request, file)
    }

    /// Expects the file to be created a step at a time, and refuses it.
    async fn goes_by_steps(server: &mut Server) {
        let request = server.next().await;
        assert!(matches!(request.asked, Asked::Create(_)));
        server.refuse(&request, FULL).await;
        let question = server.next().await;
        assert!(matches!(question.asked, Asked::QueryInfo(_)));
        server.refuse(&question, FULL).await;
        server.refuses_the_rest(FULL).await;
    }

    /// Expects the file to be closed on its own, and then removed.
    async fn cleaned_up(server: &mut Server) {
        assert!(!server.has_more());
        assert_eq!(server.closed().await, FILE);
        assert_eq!(server.removed().await.name, "a");
    }

    #[tokio::test]
    async fn a_small_file_is_read_in_one_message() {
        let found = read(100, async |server| {
            let asked = server.opened_with(FILE, 5).await;
            assert_eq!(asked.name, "a");
            assert_eq!(asked.create_disposition, CreateDisposition::FileOpen);
            assert_eq!(asked.create_options, 0x0020_0040);
            assert!(server.has_more());
            let request = asked_to_read(server, 100).await;
            // One byte came after it was opened.
            server.read(&request, b"bytes+".to_vec()).await;
            assert!(server.has_more());
            assert_eq!(server.closed().await, FileId::SENTINEL);
        })
        .await;
        assert_eq!(found, Ok(b"bytes".to_vec()));
    }

    #[tokio::test]
    async fn a_file_is_small_up_to_its_cap() {
        for (size, cap, expected) in [
            (0, 0, Ok(Vec::new())),
            (0, 9, Ok(Vec::new())),
            (1, 0, Err(ShareError::TooLarge { size: 1, cap: 0 })),
            (10, 9, Err(ShareError::TooLarge { size: 10, cap: 9 })),
        ] {
            let found = read(cap, async |server| {
                server.opened_with(FILE, size).await;
                let request = asked_to_read(server, cap.max(1)).await;
                if size == 0 {
                    server.refuse(&request, NtStatus::END_OF_FILE).await;
                    server.refuses_the_rest(NtStatus::END_OF_FILE).await;
                    assert_eq!(server.closed().await, FILE);
                } else {
                    server.read(&request, vec![1; cap.max(1) as usize]).await;
                    server.closed().await;
                }
            })
            .await;
            assert_eq!(found, expected);
        }
    }

    #[tokio::test]
    async fn a_link_is_not_read() {
        let found = read(9, async |server| {
            server.opened_as(FILE, 0, LINK).await;
            let request = asked_to_read(server, 9).await;
            server.refuse(&request, NtStatus::NOT_SUPPORTED).await;
            server.refuses_the_rest(NtStatus::NOT_SUPPORTED).await;
            assert_eq!(server.closed().await, FILE);
        })
        .await;
        assert_eq!(found, Err(ShareError::IsALink));
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_opened_or_read_says_why() {
        let missing = NtStatus::OBJECT_NAME_NOT_FOUND;
        let found = read(9, async |server| {
            let request = server.next().await;
            server.refuse(&request, missing).await;
            server.refuses_the_rest(missing).await;
        })
        .await;
        assert_eq!(found, Err(ShareError::NotFound));

        let locked = NtStatus::FILE_LOCK_CONFLICT;
        let found = read(9, async |server| {
            server.opened_with(FILE, 5).await;
            let request = asked_to_read(server, 9).await;
            server.refuse(&request, locked).await;
            server.refuses_the_rest(locked).await;
            // The close went down with the read.
            assert_eq!(server.closed().await, FILE);
        })
        .await;
        assert_eq!(found, Err(ShareError::InUse));
    }

    #[tokio::test]
    async fn what_one_message_does_not_hold_is_read_a_step_at_a_time() {
        let by_steps = async |server: &mut Server, bytes: &[u8]| {
            let size = u32::try_from(bytes.len()).unwrap();
            server.opened_with(FILE, u64::from(size)).await;
            assert!(!server.has_more());
            let mut at = 0;
            while at < bytes.len() {
                let request = server.next().await;
                let Asked::Read(asked) = &request.asked else {
                    panic!("not a read");
                };
                let end = bytes.len().min(at + asked.length as usize);
                assert_eq!(asked.offset, at as u64);
                server.read(&request, bytes[at..end].to_vec()).await;
                at = end;
            }
            assert_eq!(server.closed().await, FILE);
        };
        let large = vec![7; MAX_TRANSFER as usize + 1];
        let found = read(u32::MAX, async |server| {
            server.opened_with(FILE, large.len() as u64).await;
            let request = asked_to_read(server, MAX_TRANSFER).await;
            server
                .read(&request, large[..MAX_TRANSFER as usize].to_vec())
                .await;
            server.closed().await;
            by_steps(server, &large).await;
        })
        .await;
        assert_eq!(found.map(|found| found == large), Ok(true));

        // The server takes no related requests: none at all, or only the first.
        let invalid = NtStatus::INVALID_PARAMETER;
        for opens in [false, true] {
            let found = read(9, async |server| {
                if opens {
                    server.opened_with(FILE, 5).await;
                } else {
                    let request = server.next().await;
                    server.refuse(&request, invalid).await;
                }
                server.refuses_the_rest(invalid).await;
                if opens {
                    assert_eq!(server.closed().await, FILE);
                }
                by_steps(server, b"bytes").await;
            })
            .await;
            assert_eq!(found, Ok(b"bytes".to_vec()));
        }
    }

    #[tokio::test]
    async fn a_small_file_is_written_and_flushed_in_one_message() {
        for bytes in [b"bytes".as_slice(), b""] {
            let written = write(bytes, async |server| {
                created(server).await;
                if !bytes.is_empty() {
                    let (request, offset, data) = server.write().await;
                    assert_eq!((offset, data.as_slice()), (0, bytes));
                    server.wrote(&request, 5).await;
                }
                let (request, file) = asked_to_flush(server).await;
                assert_eq!(file, FileId::SENTINEL);
                // Nothing follows a flush in its message.
                assert!(!server.has_more());
                server.flushed(&request).await;
                assert_eq!(server.closed().await, FILE);
            })
            .await;
            assert_eq!(written, Ok(()));
        }
    }

    #[tokio::test]
    async fn a_name_in_use_is_left_alone() {
        let taken = NtStatus::OBJECT_NAME_COLLISION;
        for (attributes, expected) in [
            (FileAttributes::NORMAL, ShareError::AlreadyExists),
            (LINK, ShareError::IsALink),
        ] {
            let written = write(b"bytes", async |server| {
                let request = server.next().await;
                server.refuse(&request, taken).await;
                server.refuses_the_rest(taken).await;
                server.stated(attributes).await;
            })
            .await;
            assert_eq!(written, Err(expected));
        }
    }

    #[tokio::test]
    async fn a_file_that_is_not_all_written_is_removed() {
        let written = write(b"bytes", async |server| {
            created(server).await;
            let (request, ..) = server.write().await;
            server.refuse(&request, FULL).await;
            server.refuses_the_rest(FULL).await;
            cleaned_up(server).await;
        })
        .await;
        assert_eq!(written, Err(ShareError::NoRoom));

        let written = write(b"bytes", async |server| {
            created(server).await;
            let (request, ..) = server.write().await;
            server.wrote(&request, 3).await;
            let (request, _) = asked_to_flush(server).await;
            server.flushed(&request).await;
            cleaned_up(server).await;
        })
        .await;
        assert_eq!(written, Err(ShareError::ShortWrite { sent: 5, wrote: 3 }));
    }

    #[tokio::test]
    async fn a_file_that_is_not_flushed_or_closed_is_removed() {
        let written = write(b"bytes", async |server| {
            created(server).await;
            let (request, ..) = server.write().await;
            server.wrote(&request, 5).await;
            let (request, _) = asked_to_flush(server).await;
            server.refuse(&request, FULL).await;
            cleaned_up(server).await;
        })
        .await;
        assert_eq!(written, Err(ShareError::NoRoom));

        let written = write(b"bytes", async |server| {
            created(server).await;
            let (request, ..) = server.write().await;
            server.wrote(&request, 5).await;
            let (request, _) = asked_to_flush(server).await;
            server.flushed(&request).await;
            let close = server.next().await;
            assert!(matches!(close.asked, Asked::Close(FILE)));
            server.refuse(&close, FULL).await;
            assert_eq!(server.removed().await.name, "a");
        })
        .await;
        assert_eq!(written, Err(ShareError::NoRoom));
    }

    #[tokio::test]
    async fn a_server_that_relates_no_requests_is_asked_one_at_a_time() {
        let invalid = NtStatus::INVALID_PARAMETER;
        // It made the file, so the rest goes to that very file.
        let written = write(b"bytes", async |server| {
            created(server).await;
            server.refuses_the_rest(invalid).await;
            let request = server.next().await;
            let Asked::Write(asked) = &request.asked else {
                panic!("not a write");
            };
            assert_eq!((asked.file_id, asked.offset), (FILE, 0));
            assert_eq!(asked.data, b"bytes");
            assert!(!server.has_more());
            server.wrote(&request, 5).await;
            let (request, file) = asked_to_flush(server).await;
            assert_eq!(file, FILE);
            server.flushed(&request).await;
            assert_eq!(server.closed().await, FILE);
        })
        .await;
        assert_eq!(written, Ok(()));

        // It made nothing.
        let written = write(b"bytes", async |server| {
            let request = server.next().await;
            server.refuse(&request, invalid).await;
            server.refuses_the_rest(invalid).await;
            goes_by_steps(server).await;
        })
        .await;
        assert_eq!(written, Err(ShareError::NoRoom));
    }

    #[tokio::test]
    async fn more_than_one_message_holds_is_written_by_steps() {
        let bytes = vec![7; MAX_TRANSFER as usize + 1];
        let written = write(&bytes, async |server| goes_by_steps(server).await).await;
        assert_eq!(written, Err(ShareError::NoRoom));
    }

    #[tokio::test]
    async fn a_name_leaves_less_room_for_bytes() {
        let (engine, _server) = connected(Script::default()).await;
        let most = MAX_TRANSFER as usize;
        assert!(engine.takes_whole(&path("a"), most - 2));
        assert!(!engine.takes_whole(&path("a"), most));
        assert!(!engine.takes_whole(&path("aa"), most - 2));
    }

    #[tokio::test]
    async fn the_shares_own_folder_is_not_a_small_file() {
        let (engine, _server) = connected(Script::default()).await;
        let root = SharePath::root();
        assert_eq!(
            engine.read_small(&root, 9).await,
            Err(ShareError::IsADirectory)
        );
        assert_eq!(
            engine.write_small(&root, b"x").await,
            Err(ShareError::AlreadyExists)
        );
    }
}
