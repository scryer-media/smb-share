//! Every engine call, on the server.

use std::collections::VecDeque;
use std::future::Future;
use std::time::SystemTime;

use async_trait::async_trait;
use smb2::client::connection::Frame;
use smb2::msg::close::CloseRequest;
use smb2::msg::create::{
    CreateDisposition, CreateRequest, CreateResponse, ImpersonationLevel, ShareAccess,
};
use smb2::msg::query_info::{InfoType, QueryInfoRequest, QueryInfoResponse};
use smb2::msg::set_info::SetInfoRequest;
use smb2::pack::{ReadCursor, Unpack};
use smb2::types::flags::FileAccessMask;
use smb2::types::status::NtStatus;
use smb2::types::{Command, FileId, OplockLevel};
use smb2::{
    CompoundOp, FileAttributes, FileTimes, FileWriter, ListOptions, WriteCheckpoint, encode_path,
};

use super::streams::{self, WireListing, WireRead, WireWrite};
use super::{WireEngine, cause, convert, work};
use crate::engine::{
    Capabilities, Engine, EngineRead, EngineWork, EngineWrite, Entry, FileIdentity, ListCursor,
    Space,
};
use crate::error::{ResumeRefusal, ShareError};
use crate::path::{NameRefused, SharePath};
use crate::work::WorkOpen;

/// The target must not be a folder.
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
/// Open a link itself, not what it leads to.
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const SHARE_ALL: u32 =
    ShareAccess::FILE_SHARE_READ | ShareAccess::FILE_SHARE_WRITE | ShareAccess::FILE_SHARE_DELETE;
/// FileInternalInformation
const INTERNAL_INFORMATION: u8 = 6;
/// FileFsVolumeInformation
const VOLUME_INFORMATION: u8 = 1;

/// What a file's second name is for.
#[derive(Clone, Copy)]
enum SecondName {
    /// The file's new name, in place of the old one and of a file that has it.
    Replace,
    /// One more name. Never takes one that is in use.
    Link,
}

impl WireEngine {
    /// Refuses a call on a connection that is already gone.
    pub(super) fn alive(&self) -> Result<(), ShareError> {
        if self.conn.is_disconnected() {
            Err(ShareError::ConnectionLost)
        } else {
            Ok(())
        }
    }

    pub(super) fn cause(&self, error: smb2::Error) -> ShareError {
        cause(&self.conn, &self.fault, error)
    }

    /// Runs a call to its end even when the caller stops waiting. A call is
    /// several requests, and the last ones close what the first one opened. An
    /// opened file that nobody takes is dropped, which closes it.
    pub(super) async fn run<T, F, C>(&self, call: C) -> Result<T, ShareError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, ShareError>> + Send + 'static,
        C: FnOnce(WireEngine) -> F,
    {
        self.alive()?;
        let task = tokio::spawn(call(self.clone()));
        // The task ends early only when the runtime itself is shutting down.
        task.await.unwrap_or(Err(ShareError::ConnectionLost))
    }

    /// Keeps each write request inside the frame cap.
    fn within_frames(&self, file: FileWriter) -> FileWriter {
        let chunk = file.chunk_size().min(self.capabilities.max_write);
        file.with_chunk_size(chunk)
    }

    /// The path as a request carries it.
    fn wire_path(&self, path: &SharePath) -> String {
        let encoded = encode_path(&path.to_string());
        if self.tree.is_dfs {
            format!("{}\\{}\\{encoded}", self.host, self.tree.share_name)
        } else {
            encoded
        }
    }

    async fn info(&mut self, path: &str) -> Result<smb2::FileInfo, ShareError> {
        self.info_and_identity(path).await.map(|(info, _)| info)
    }

    async fn info_and_identity(
        &mut self,
        path: &str,
    ) -> Result<(smb2::FileInfo, Option<FileIdentity>), ShareError> {
        match self.tree.stat_with_identity(&mut self.conn, path).await {
            Ok((info, identity)) => Ok((info, identity.map(streams::identity))),
            Err(error) => Err(self.cause(error)),
        }
    }

    pub(super) async fn volume(&self) -> Result<Option<u64>, ShareError> {
        self.volume
            .get_or_try_init(|| async {
                let (_, identity) = self.clone().info_and_identity("").await?;
                Ok(identity.map(|identity| identity.volume))
            })
            .await
            .copied()
    }

    /// Opens a file, gives it a name and closes it, in one round trip. A
    /// folder is refused by the open itself.
    async fn second_name(
        &mut self,
        from: &SharePath,
        to: &SharePath,
        purpose: SecondName,
    ) -> Result<(), ShareError> {
        let open = CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask::new(
                FileAccessMask::DELETE | FileAccessMask::FILE_READ_ATTRIBUTES,
            ),
            file_attributes: 0,
            share_access: ShareAccess(
                ShareAccess::FILE_SHARE_READ
                    | ShareAccess::FILE_SHARE_WRITE
                    | ShareAccess::FILE_SHARE_DELETE,
            ),
            create_disposition: CreateDisposition::FileOpen,
            create_options: FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            name: self.wire_path(from),
            create_contexts: Vec::new(),
        };
        let (class, replace) = match purpose {
            SecondName::Replace => (10, true),
            SecondName::Link => (11, false),
        };
        let name = SetInfoRequest {
            info_type: InfoType::File,
            file_info_class: class,
            additional_information: 0,
            file_id: FileId::SENTINEL,
            // Never the DFS form: the server takes this one from the share's
            // root.
            buffer: name_buffer(&encode_path(&to.to_string()), replace),
        };
        let close = CloseRequest {
            flags: 0,
            file_id: FileId::SENTINEL,
        };
        let tree = Some(self.tree.tree_id);
        let sent = self
            .conn
            .execute_compound(&[
                CompoundOp::new(Command::Create, &open, tree),
                CompoundOp::new(Command::SetInfo, &name, tree),
                CompoundOp::new(Command::Close, &close, tree),
            ])
            .await
            .map_err(|error| self.cause(error))?;
        let mut answers = sent.into_iter();
        let (Some(opened), Some(named)) = (answers.next(), answers.next()) else {
            return Err(ShareError::Malformed);
        };
        let opened = opened.map_err(|error| self.cause(error))?;
        if opened.header.status != NtStatus::SUCCESS {
            return Err(convert::status(Command::Create, opened.header.status));
        }
        let status = match named {
            Ok(named) if named.header.status == NtStatus::SUCCESS => return Ok(()),
            Ok(named) => Ok(named.header.status),
            Err(error) => Err(self.cause(error)),
        };
        // The close in the same message failed along with the step before it.
        if let Ok(opened) = CreateResponse::unpack(&mut ReadCursor::new(&opened.body)) {
            let _ = self.tree.close_handle(&mut self.conn, opened.file_id).await;
        }
        Err(match (status, purpose) {
            (Ok(status), SecondName::Link) => convert::link_status(status),
            (Ok(status), SecondName::Replace) => convert::status(Command::SetInfo, status),
            (Err(error), _) => error,
        })
    }

    async fn replace(&mut self, from: &SharePath, to: &SharePath) -> Result<(), ShareError> {
        match self.second_name(from, to, SecondName::Replace).await {
            // Servers answer a name they will not replace in either way.
            Err(error @ (ShareError::AlreadyExists | ShareError::AccessDenied)) => {
                match self.info(&to.to_string()).await {
                    Ok(info) if info.is_directory => Err(ShareError::IsADirectory),
                    Ok(info) if info.attributes.contains(FileAttributes::READONLY) => {
                        Err(ShareError::ReadOnly)
                    }
                    Ok(_) if self.is_open(to).await => Err(ShareError::InUse),
                    Ok(_) | Err(_) => Err(error),
                }
            }
            renamed => renamed,
        }
    }

    /// Opens what has the name itself. A link is closed again and refused.
    pub(super) async fn open_itself(
        self,
        path: &SharePath,
        access: u32,
        share: u32,
        disposition: CreateDisposition,
    ) -> Result<(work::OpenFile, CreateResponse), ShareError> {
        let request = self.request_itself(path, access, share, disposition);
        match work::OpenFile::open(self.clone(), &request).await {
            Ok((file, opened)) if is_link(FileAttributes(opened.file_attributes)) => {
                let _ = file.close().await;
                Err(ShareError::IsALink)
            }
            Ok(opened) => Ok(opened),
            Err(error) => Err(self.link_or(path, error).await),
        }
    }

    fn request_itself(
        &self,
        path: &SharePath,
        access: u32,
        share: u32,
        disposition: CreateDisposition,
    ) -> CreateRequest {
        CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask::new(
                access | FileAccessMask::FILE_READ_ATTRIBUTES | FileAccessMask::SYNCHRONIZE,
            ),
            file_attributes: FileAttributes::NORMAL,
            share_access: ShareAccess(share),
            create_disposition: disposition,
            create_options: FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            name: self.wire_path(path),
            create_contexts: Vec::new(),
        }
    }

    /// Why an open was refused: a link can be refused for its name, for being
    /// a folder's, or for its attributes, before anyone says it is a link.
    async fn link_or(mut self, path: &SharePath, refused: ShareError) -> ShareError {
        let asks = matches!(
            refused,
            ShareError::AlreadyExists | ShareError::IsADirectory | ShareError::AccessDenied
        );
        if asks
            && let Ok(found) = self.info(&path.to_string()).await
            && is_link(found.attributes)
        {
            return ShareError::IsALink;
        }
        refused
    }

    /// Creates an empty file and closes it, in one round trip. Returns which
    /// file it is, when the server says.
    async fn create_empty(
        &mut self,
        path: &SharePath,
    ) -> Result<Option<smb2::FileIdentity>, ShareError> {
        // The access the writer asks for next. Without it a server can answer
        // that a new name is not found on a share that may not be written.
        let access = FileAccessMask::FILE_WRITE_DATA | FileAccessMask::FILE_WRITE_ATTRIBUTES;
        let open = self.request_itself(path, access, SHARE_ALL, CreateDisposition::FileCreate);
        let ask = |info_type, file_info_class, output_buffer_length| QueryInfoRequest {
            info_type,
            file_info_class,
            output_buffer_length,
            additional_information: 0,
            flags: 0,
            file_id: FileId::SENTINEL,
            input_buffer: Vec::new(),
        };
        let number = ask(InfoType::File, INTERNAL_INFORMATION, 8);
        // The volume's label comes after what is read of it.
        let volume = ask(InfoType::Filesystem, VOLUME_INFORMATION, 128);
        let close = CloseRequest {
            flags: 0,
            file_id: FileId::SENTINEL,
        };
        let tree = Some(self.tree.tree_id);
        let sent = self
            .conn
            .execute_compound(&[
                CompoundOp::new(Command::Create, &open, tree),
                CompoundOp::new(Command::QueryInfo, &number, tree),
                CompoundOp::new(Command::QueryInfo, &volume, tree),
                CompoundOp::new(Command::Close, &close, tree),
            ])
            .await
            .map_err(|error| self.cause(error))?;
        let mut answers = sent.into_iter();
        let (Some(opened), Some(number), Some(volume), Some(closed)) = (
            answers.next(),
            answers.next(),
            answers.next(),
            answers.next(),
        ) else {
            return Err(ShareError::Malformed);
        };
        let opened = opened.map_err(|error| self.cause(error))?;
        if opened.header.status != NtStatus::SUCCESS {
            let refused = convert::status(Command::Create, opened.header.status);
            return Err(self.clone().link_or(path, refused).await);
        }
        let is_closed = closed.is_ok_and(|closed| closed.header.status == NtStatus::SUCCESS);
        if !is_closed && let Ok(opened) = CreateResponse::unpack(&mut ReadCursor::new(&opened.body))
        {
            // A refused question took the close down with it.
            let _ = self.tree.close_handle(&mut self.conn, opened.file_id).await;
        }
        let told = |answer: Result<Frame, smb2::Error>| {
            let answer = answer.ok()?;
            if answer.header.status != NtStatus::SUCCESS {
                return None;
            }
            QueryInfoResponse::unpack(&mut ReadCursor::new(&answer.body))
                .ok()
                .map(|answer| answer.output_buffer)
        };
        Ok(told(number)
            .zip(told(volume))
            .and_then(|(number, volume)| identity(&number, &volume)))
    }

    /// Creates a file and opens it for an upload.
    ///
    /// The library's writer opens by name, and has no way to ask for a link
    /// itself. So the file is created first, by a request that has, and the
    /// writer is held to that very file: it closes any other without having
    /// written to it.
    async fn create_for_upload(&mut self, path: &SharePath) -> Result<FileWriter, ShareError> {
        let identity = self.create_empty(path).await?;
        let name = path.to_string();
        let opened = if identity.is_some() {
            let start = WriteCheckpoint::new(0, identity);
            self.tree
                .resume_file_writer(self.conn.clone(), &name, &start)
                .await
        } else {
            // Nothing could tell the writer's file from another. It creates
            // one itself, where a moment ago there was no link.
            self.tree
                .delete_file(&mut self.conn, &name)
                .await
                .map_err(|error| self.cause(error))?;
            self.tree
                .create_file_writer_exclusive(self.conn.clone(), &name)
                .await
        };
        match opened.map_err(|error| self.cause(error)) {
            Ok(file) => Ok(self.within_frames(file)),
            // The name went to someone else in between, or to nobody.
            Err(ShareError::ResumeRefused(ResumeRefusal::Replaced)) => {
                Err(ShareError::AlreadyExists)
            }
            Err(ShareError::ResumeRefused(ResumeRefusal::Missing)) => Err(ShareError::NotFound),
            Err(error) => {
                if identity.is_some() {
                    let _ = self.tree.delete_file(&mut self.conn, &name).await;
                }
                Err(error)
            }
        }
    }

    /// Whether anyone has the file open: an open that shares nothing is refused
    /// then, and changes nothing otherwise.
    async fn is_open(&self, path: &SharePath) -> bool {
        let request = CreateRequest {
            requested_oplock_level: OplockLevel::None,
            impersonation_level: ImpersonationLevel::Impersonation,
            desired_access: FileAccessMask::new(FileAccessMask::DELETE),
            file_attributes: 0,
            share_access: ShareAccess(0),
            create_disposition: CreateDisposition::FileOpen,
            create_options: FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
            name: self.wire_path(path),
            create_contexts: Vec::new(),
        };
        match work::OpenFile::open(self.clone(), &request).await {
            Ok((file, _)) => {
                let _ = file.close().await;
                false
            }
            Err(error) => error == ShareError::InUse,
        }
    }

    async fn copy(&mut self, from: &SharePath, to: &SharePath) -> Result<u64, ShareError> {
        let (source, opened) = self
            .clone()
            .open_itself(
                from,
                FileAccessMask::FILE_READ_DATA,
                SHARE_ALL,
                CreateDisposition::FileOpen,
            )
            .await?;
        // The server copies only into a file that is open for reading too.
        let made = self
            .clone()
            .open_itself(
                to,
                FileAccessMask::FILE_READ_DATA
                    | FileAccessMask::FILE_WRITE_DATA
                    | FileAccessMask::FILE_WRITE_ATTRIBUTES,
                SHARE_ALL,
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
        let copied = self.copy_all(&source, &target, opened.end_of_file).await;
        let _ = target.close().await;
        let _ = source.close().await;
        if copied.is_err() {
            let name = to.to_string();
            let _ = self.tree.delete_file(&mut self.conn, &name).await;
        }
        copied
    }

    async fn copy_all(
        &mut self,
        source: &work::OpenFile,
        target: &work::OpenFile,
        len: u64,
    ) -> Result<u64, ShareError> {
        let key = self
            .tree
            .request_resume_key(&mut self.conn, source.id())
            .await
            .map_err(|error| self.copy_cause(error))?;
        let copied = self
            .tree
            .server_side_copy_range(&mut self.conn, target.id(), &key, 0, 0, len)
            .await
            .map_err(|error| self.copy_cause(error))?;
        match target.flush().await {
            Ok(()) => Ok(copied),
            // Without it the copy is not known to be on the disk.
            Err(ShareError::FlushUnsupported) => Err(ShareError::CopyUnsupported),
            Err(error) => Err(error),
        }
    }

    fn copy_cause(&self, error: smb2::Error) -> ShareError {
        match convert::copy_error(error) {
            ShareError::ConnectionLost => self.cause(smb2::Error::Disconnected),
            error => error,
        }
    }

    async fn mark_read_only(&mut self, path: &str, read_only: bool) -> Result<(), ShareError> {
        let attributes = self.info(path).await?.attributes;
        let Some(wanted) = with_read_only(attributes, read_only) else {
            return Ok(());
        };
        let times = FileTimes::new().set_attributes(wanted);
        self.tree
            .set_times(&mut self.conn, path, times)
            .await
            .map_err(|error| self.cause(error))
    }
}

/// What to set so that only this attribute changes; `None` when it is that way
/// already. The attributes are set as a whole, and none at all is a value of
/// its own.
pub(super) fn with_read_only(
    attributes: FileAttributes,
    read_only: bool,
) -> Option<FileAttributes> {
    if attributes.contains(FileAttributes::READONLY) == read_only {
        return None;
    }
    let others = attributes.0 & FileAttributes::SETTABLE & !FileAttributes::READONLY;
    Some(FileAttributes(match (read_only, others) {
        (true, others) => others | FileAttributes::READONLY,
        (false, 0) => FileAttributes::NORMAL,
        (false, others) => others,
    }))
}

fn is_link(attributes: FileAttributes) -> bool {
    attributes.contains(FileAttributes::REPARSE_POINT)
}

/// Out of a FileInternalInformation and a FileFsVolumeInformation, whose
/// serial number follows the volume's creation time. Zero in either says
/// nothing.
fn identity(number: &[u8], volume: &[u8]) -> Option<smb2::FileIdentity> {
    let index_number = u64::from_le_bytes(number.get(..8)?.try_into().ok()?);
    let volume_serial = u32::from_le_bytes(volume.get(8..12)?.try_into().ok()?);
    (index_number != 0 && volume_serial != 0).then_some(smb2::FileIdentity {
        volume_serial,
        index_number,
    })
}

/// The body that gives an open file a name: whether to replace, seven bytes of
/// padding, no root folder, the name's length in bytes, the name.
fn name_buffer(name: &str, replace: bool) -> Vec<u8> {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut buffer = Vec::with_capacity(20 + name.len());
    buffer.push(u8::from(replace));
    buffer.extend_from_slice(&[0; 15]);
    buffer.extend_from_slice(&u32::try_from(name.len()).unwrap_or(u32::MAX).to_le_bytes());
    buffer.extend_from_slice(&name);
    buffer
}

/// The path as text, or `at_root` for the share's own folder.
fn named(path: &SharePath, at_root: ShareError) -> Result<String, ShareError> {
    match path.file_name() {
        Some(_) => Ok(path.to_string()),
        None => Err(at_root),
    }
}

#[async_trait]
impl Engine for WireEngine {
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    async fn free_space(&self) -> Result<Space, ShareError> {
        self.run(|mut on| async move {
            match on.tree.fs_info(&mut on.conn).await {
                Ok(info) => Ok(Space {
                    free_bytes: info.free_bytes,
                    total_bytes: info.total_bytes,
                }),
                Err(error) => Err(on.cause(error)),
            }
        })
        .await
    }

    async fn stat(&self, path: &SharePath) -> Result<Entry, ShareError> {
        let name = path
            .file_name()
            .ok_or(ShareError::NameInvalid(NameRefused::Empty))?
            .clone();
        let path = path.to_string();
        self.run(|mut on| async move {
            let (info, identity) = on.info_and_identity(&path).await?;
            Ok(streams::entry(name, &info, identity))
        })
        .await
    }

    async fn list_start(&self, dir: &SharePath) -> Result<ListCursor, ShareError> {
        let dir = dir.to_string();
        self.run(|on| async move {
            let volume = on.volume().await?;
            let options = ListOptions::new().index_numbers(true);
            let reader = on
                .tree
                .open_directory_reader_with(on.conn.clone(), &dir, options)
                .await
                .map_err(|error| on.cause(error))?;
            Ok(ListCursor(Box::new(WireListing {
                engine: on,
                reader,
                volume,
                refused: VecDeque::new(),
            })))
        })
        .await
    }

    async fn list_next(&self, cursor: &mut ListCursor) -> Result<Option<Vec<Entry>>, ShareError> {
        cursor.0.next().await
    }

    async fn create_dir(&self, path: &SharePath) -> Result<(), ShareError> {
        let path = named(path, ShareError::AlreadyExists)?;
        self.run(|mut on| async move {
            let made = on.tree.create_directory(&mut on.conn, &path).await;
            made.map_err(|error| on.cause(error))
        })
        .await
    }

    async fn remove_file(&self, path: &SharePath) -> Result<(), ShareError> {
        let path = named(path, ShareError::IsADirectory)?;
        self.run(|mut on| async move {
            let removed = on.tree.delete_file(&mut on.conn, &path).await;
            removed.map_err(|error| on.cause(error))
        })
        .await
    }

    async fn remove_empty_dir(&self, path: &SharePath) -> Result<(), ShareError> {
        let path = named(path, ShareError::AccessDenied)?;
        self.run(|mut on| async move {
            let removed = on.tree.delete_directory(&mut on.conn, &path).await;
            removed.map_err(|error| on.cause(error))
        })
        .await
    }

    async fn remove_link(&self, path: &SharePath) -> Result<(), ShareError> {
        let path = named(path, ShareError::AccessDenied)?;
        self.run(|mut on| async move {
            let removed = on.tree.delete_link(&mut on.conn, &path).await;
            removed.map_err(|error| on.cause(error))
        })
        .await
    }

    async fn rename_no_replace(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError> {
        let from = named(from, ShareError::AccessDenied)?;
        let to = named(to, ShareError::AlreadyExists)?;
        self.run(|mut on| async move {
            let renamed = on.tree.rename(&mut on.conn, &from, &to).await;
            renamed.map_err(|error| on.cause(error))
        })
        .await
    }

    async fn rename_replace(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError> {
        named(from, ShareError::IsADirectory)?;
        named(to, ShareError::IsADirectory)?;
        let (from, to) = (from.clone(), to.clone());
        self.run(|mut on| async move { on.replace(&from, &to).await })
            .await
    }

    async fn hard_link(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError> {
        named(from, ShareError::IsADirectory)?;
        named(to, ShareError::AlreadyExists)?;
        let (from, to) = (from.clone(), to.clone());
        self.run(|mut on| async move { on.second_name(&from, &to, SecondName::Link).await })
            .await
    }

    async fn server_copy(&self, from: &SharePath, to: &SharePath) -> Result<u64, ShareError> {
        named(from, ShareError::IsADirectory)?;
        named(to, ShareError::AlreadyExists)?;
        let (from, to) = (from.clone(), to.clone());
        self.run(|mut on| async move { on.copy(&from, &to).await })
            .await
    }

    async fn set_modified(&self, path: &SharePath, at: SystemTime) -> Result<(), ShareError> {
        let path = path.to_string();
        let times = FileTimes::new().set_modified(streams::file_time(at));
        self.run(move |mut on| async move {
            let set = on.tree.set_times(&mut on.conn, &path, times).await;
            set.map_err(|error| on.cause(error))
        })
        .await
    }

    async fn set_read_only(&self, path: &SharePath, read_only: bool) -> Result<(), ShareError> {
        let path = path.to_string();
        self.run(move |mut on| async move { on.mark_read_only(&path, read_only).await })
            .await
    }

    async fn open_read(&self, path: &SharePath) -> Result<Box<dyn EngineRead>, ShareError> {
        named(path, ShareError::IsADirectory)?;
        let path = path.clone();
        self.run(|on| async move {
            let (file, opened) = on
                .open_itself(
                    &path,
                    FileAccessMask::FILE_READ_DATA,
                    SHARE_ALL,
                    CreateDisposition::FileOpen,
                )
                .await?;
            Ok(Box::new(WireRead {
                file,
                size: opened.end_of_file,
            }) as Box<dyn EngineRead>)
        })
        .await
    }

    async fn create_exclusive(&self, path: &SharePath) -> Result<Box<dyn EngineWrite>, ShareError> {
        named(path, ShareError::AlreadyExists)?;
        let path = path.clone();
        self.run(|mut on| async move {
            let file = on.create_for_upload(&path).await?;
            Ok(Box::new(WireWrite {
                engine: on,
                file,
                base: 0,
            }) as Box<dyn EngineWrite>)
        })
        .await
    }

    async fn reopen_for_resume(
        &self,
        path: &SharePath,
        at: u64,
        identity: FileIdentity,
    ) -> Result<Box<dyn EngineWrite>, ShareError> {
        let name = named(path, ShareError::IsADirectory)?;
        let path = path.clone();
        // SMB numbers volumes in 32 bits, so a larger number is another
        // volume's.
        let volume_serial = u32::try_from(identity.volume)
            .map_err(|_| ShareError::ResumeRefused(ResumeRefusal::Replaced))?;
        let checkpoint = WriteCheckpoint::new(
            at,
            Some(smb2::FileIdentity {
                volume_serial,
                index_number: identity.file,
            }),
        );
        self.run(move |on| async move {
            let itself = on
                .clone()
                .open_itself(&path, 0, SHARE_ALL, CreateDisposition::FileOpen)
                .await;
            match itself {
                Ok((file, _)) => file.close().await?,
                Err(ShareError::NotFound) => {
                    return Err(ShareError::ResumeRefused(ResumeRefusal::Missing));
                }
                Err(error) => return Err(error),
            }
            // The library's writer opens by name, and would follow a link that
            // came since. It writes to the checkpoint's file or to none.
            let opened = on
                .tree
                .resume_file_writer(on.conn.clone(), &name, &checkpoint)
                .await;
            let file = on.within_frames(opened.map_err(|error| on.cause(error))?);
            Ok(Box::new(WireWrite {
                engine: on,
                file,
                base: at,
            }) as Box<dyn EngineWrite>)
        })
        .await
    }

    async fn open_work(
        &self,
        path: &SharePath,
        mode: WorkOpen,
    ) -> Result<Box<dyn EngineWork>, ShareError> {
        named(
            path,
            match mode {
                WorkOpen::CreateNew => ShareError::AlreadyExists,
                WorkOpen::Existing | WorkOpen::CreateOrOpen | WorkOpen::Replace => {
                    ShareError::IsADirectory
                }
            },
        )?;
        let path = path.clone();
        self.run(move |on| async move {
            let file = work::open(on, &path, mode).await?;
            Ok(Box::new(file) as Box<dyn EngineWork>)
        })
        .await
    }

    async fn close(&self) {
        // Runs to its end whether or not the caller waits for it.
        let _ = self
            .run(|mut on| async move {
                let _ = on.tree.disconnect(&mut on.conn).await;
                on.conn.mark_dead();
                Ok(())
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::scripted::{CREATED, FILE, Script, Server, connected};
    use super::*;
    use crate::engine::EntryKind;
    use crate::path::NamePolicy;
    use crate::remove::remove_dir_all;
    use crate::work::WorkHandle;

    const READ_ONLY: u32 = 0x01;
    const FOLDER: u32 = 0x10;
    const ARCHIVE: u32 = 0x20;
    const LINK: u32 = 0x400;
    const OPEN: FileId = FileId {
        persistent: 21,
        volatile: 22,
    };

    fn path(text: &str) -> SharePath {
        SharePath::parse(text, NamePolicy::Refuse).unwrap()
    }

    /// Expects a rename that replaces, and answers its middle step.
    async fn renamed(server: &mut Server, from: &str, to: &str, status: NtStatus) {
        let asked = server.opened(FILE).await;
        assert_eq!(asked.name, from);
        // It has to live with every handle that is open on the file.
        assert_eq!(asked.share_access.0, 7);
        let request = server.next().await;
        let super::super::scripted::Asked::SetInfo(set) = &request.asked else {
            panic!("not a new name");
        };
        assert_eq!(set.file_info_class, 10);
        assert_eq!(set.buffer, name_buffer(to, true));
        if status == NtStatus::SUCCESS {
            server.resized(&request).await;
            server.closed().await;
        } else {
            server.refuse(&request, status).await;
            // The one that came along, and the one sent on its own.
            let close = server.next().await;
            server.refuse(&close, status).await;
            server.closed().await;
        }
    }

    const EVERY_WORK_OPEN: [WorkOpen; 4] = [
        WorkOpen::CreateNew,
        WorkOpen::Existing,
        WorkOpen::CreateOrOpen,
        WorkOpen::Replace,
    ];

    /// The open asks to write, so a share that may not be written refuses it.
    fn assert_writes(asked: &CreateRequest) {
        let writes = FileAccessMask::FILE_WRITE_DATA | FileAccessMask::FILE_WRITE_ATTRIBUTES;
        assert_eq!(asked.desired_access.bits() & writes, writes);
    }

    /// Expects a new file to be made and closed in one message.
    async fn made(server: &mut Server, number: u64) {
        let asked = server.opened(FILE).await;
        assert_eq!(asked.create_disposition, CreateDisposition::FileCreate);
        assert_eq!(asked.create_options, 0x0020_0040);
        assert_writes(&asked);
        server.numbered(number).await;
        assert_eq!(server.closed().await, FileId::SENTINEL);
    }

    /// Expects the library's writer to open what is there now.
    async fn written_to(server: &mut Server, number: u64) {
        let asked = server.opened(OPEN).await;
        assert_eq!(asked.create_disposition, CreateDisposition::FileOpen);
        server.numbered(number).await;
        let name = server.question(InfoType::File, 48).await;
        server.refuse(&name, NtStatus::NOT_SUPPORTED).await;
    }

    async fn refused(server: &mut Server, status: NtStatus) -> CreateRequest {
        let request = server.next().await;
        let super::super::scripted::Asked::Create(asked) = &request.asked else {
            panic!("not an open");
        };
        server.refuse(&request, status).await;
        asked.clone()
    }

    #[tokio::test]
    async fn an_open_link_is_closed_and_nothing_else_is_asked_of_it() {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path("a");
        let (opened, asked) = tokio::join!(engine.open_read(&name), async {
            let asked = server.opened_as(OPEN, 10, LINK).await;
            assert_eq!(server.closed().await, OPEN);
            asked
        });
        assert_eq!(opened.err(), Some(ShareError::IsALink));
        assert_eq!(asked.create_options, 0x0020_0040);

        for mode in EVERY_WORK_OPEN {
            let (opened, asked) = tokio::join!(engine.open_work(&name, mode), async {
                let asked = server.opened_as(OPEN, 10, LINK | ARCHIVE).await;
                assert_eq!(server.closed().await, OPEN);
                asked
            });
            assert_eq!(opened.err(), Some(ShareError::IsALink), "{mode:?}");
            assert_eq!(asked.create_options, 0x0020_0040);
        }

        let identity = FileIdentity { volume: 1, file: 1 };
        let (opened, asked) = tokio::join!(engine.reopen_for_resume(&name, 0, identity), async {
            let asked = server.opened_as(OPEN, 10, LINK).await;
            assert_eq!(server.closed().await, OPEN);
            asked
        });
        assert_eq!(opened.err(), Some(ShareError::IsALink));
        assert_eq!(asked.create_options, 0x0020_0040);
    }

    #[tokio::test]
    async fn an_open_refused_over_a_link_says_so() {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path("a");
        for (status, attributes, expected) in [
            (
                NtStatus::OBJECT_NAME_COLLISION,
                LINK,
                Some(ShareError::IsALink),
            ),
            (
                NtStatus::FILE_IS_A_DIRECTORY,
                LINK | FOLDER,
                Some(ShareError::IsALink),
            ),
            (
                NtStatus::ACCESS_DENIED,
                LINK | READ_ONLY,
                Some(ShareError::IsALink),
            ),
            (
                NtStatus::OBJECT_NAME_COLLISION,
                ARCHIVE,
                Some(ShareError::AlreadyExists),
            ),
            (
                NtStatus::FILE_IS_A_DIRECTORY,
                FOLDER,
                Some(ShareError::AlreadyExists),
            ),
        ] {
            let (opened, ()) = tokio::join!(engine.open_work(&name, WorkOpen::CreateNew), async {
                refused(&mut server, status).await;
                assert_eq!(server.stated(attributes).await, "a");
            });
            assert_eq!(opened.err(), expected);
        }
        for (attributes, expected) in [
            (LINK, ShareError::IsALink),
            (ARCHIVE, ShareError::AlreadyExists),
        ] {
            let (opened, ()) = tokio::join!(engine.create_exclusive(&name), async {
                let status = NtStatus::OBJECT_NAME_COLLISION;
                let asked = refused(&mut server, status).await;
                assert_eq!(asked.create_disposition, CreateDisposition::FileCreate);
                assert_eq!(asked.create_options, 0x0020_0040);
                // What came along with it in one message.
                for _ in 0..3 {
                    let with = server.next().await;
                    server.refuse(&with, status).await;
                }
                assert_eq!(server.stated(attributes).await, "a");
            });
            assert_eq!(opened.err(), Some(expected));
        }
    }

    #[tokio::test]
    async fn a_new_file_that_may_not_be_written_is_denied() {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path("a");
        let (opened, asked) = tokio::join!(engine.create_exclusive(&name), async {
            let asked = refused(&mut server, NtStatus::ACCESS_DENIED).await;
            // What came along with it in one message.
            for _ in 0..3 {
                let with = server.next().await;
                server.refuse(&with, NtStatus::ACCESS_DENIED).await;
            }
            // Nothing has the name, so it is not a link's: a question with six
            // more in its message.
            let status = NtStatus::OBJECT_NAME_NOT_FOUND;
            assert_eq!(refused(&mut server, status).await.name, "a");
            for _ in 0..6 {
                let with = server.next().await;
                server.refuse(&with, status).await;
            }
            asked
        });
        assert_eq!(opened.err(), Some(ShareError::AccessDenied));
        assert_eq!(asked.create_disposition, CreateDisposition::FileCreate);
        assert_writes(&asked);
    }

    #[tokio::test]
    async fn replacing_cuts_a_file_only_once_it_is_open() {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path("a");
        let (opened, (asked, cut)) =
            tokio::join!(engine.open_work(&name, WorkOpen::Replace), async {
                let asked = server.opened_with(OPEN, 10).await;
                (asked, server.set().await)
            });
        assert_eq!(asked.create_disposition, CreateDisposition::FileOpenIf);
        // The end of the file, at its start.
        assert_eq!(cut, (20, vec![0; 8]));
        let (closed, id) = tokio::join!(opened.unwrap().close(), server.closed());
        assert_eq!((closed, id), (Ok(()), OPEN));
    }

    #[tokio::test]
    async fn an_upload_writes_to_the_file_it_made_and_to_no_other() {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path("a");
        let (opened, ()) = tokio::join!(engine.create_exclusive(&name), async {
            made(&mut server, 7).await;
            written_to(&mut server, 7).await;
        });
        let (dropped, id) = (opened.map(drop), server.closed().await);
        assert_eq!((dropped, id), (Ok(()), OPEN));

        // By now the name leads to something else.
        let (opened, ()) = tokio::join!(engine.create_exclusive(&name), async {
            made(&mut server, 7).await;
            written_to(&mut server, 8).await;
            assert_eq!(server.closed().await, OPEN);
        });
        assert_eq!(opened.err(), Some(ShareError::AlreadyExists));
    }

    #[tokio::test]
    async fn an_upload_starts_where_files_have_no_numbers() {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path("a");
        let (opened, asked) = tokio::join!(engine.create_exclusive(&name), async {
            made(&mut server, 0).await;
            assert_eq!(server.removed().await.name, "a");
            let asked = server.opened(OPEN).await;
            server.numbered(0).await;
            let named = server.question(InfoType::File, 48).await;
            server.refuse(&named, NtStatus::NOT_SUPPORTED).await;
            asked
        });
        assert_eq!(asked.create_disposition, CreateDisposition::FileCreate);
        let (dropped, id) = (opened.map(drop), server.closed().await);
        assert_eq!((dropped, id), (Ok(()), OPEN));
    }

    #[tokio::test]
    async fn a_file_is_renamed_under_an_open_handle_that_stays_with_it() {
        let (engine, mut server) = connected(Script::default()).await;
        let (from, to) = (path("a"), path("b"));
        let (file, _) = tokio::join!(
            engine.open_work(&from, WorkOpen::CreateNew),
            server.opened(OPEN)
        );
        let file = WorkHandle::new(file.unwrap());
        let (moved, ()) = tokio::join!(
            engine.rename_replace(&from, &to),
            renamed(&mut server, "a", "b", NtStatus::SUCCESS)
        );
        assert_eq!(moved, Ok(()));
        let (wrote, asked) = tokio::join!(file.write_at(3, b"abc"), async {
            let (request, offset, data) = server.write().await;
            server.wrote(&request, 3).await;
            (offset, data)
        });
        assert_eq!((wrote, asked), (Ok(()), (3, b"abc".to_vec())));
        let (closed, id) = tokio::join!(file.close(), server.closed());
        assert_eq!((closed, id), (Ok(()), OPEN));
    }

    #[tokio::test]
    async fn a_source_that_may_not_be_moved_is_in_use() {
        let (engine, mut server) = connected(Script::default()).await;
        let (from, to) = (path("a"), path("b"));
        let (moved, ()) = tokio::join!(engine.rename_replace(&from, &to), async {
            for _ in 0..3 {
                let request = server.next().await;
                server.refuse(&request, NtStatus::SHARING_VIOLATION).await;
            }
        });
        assert_eq!(moved, Err(ShareError::InUse));
    }

    #[tokio::test]
    async fn a_target_the_server_will_not_replace_says_why() {
        let (engine, mut server) = connected(Script::default()).await;
        let (from, to) = (path("a"), path("b"));
        for (attributes, open, expected) in [
            (FOLDER, None, ShareError::IsADirectory),
            (READ_ONLY, None, ShareError::ReadOnly),
            (ARCHIVE, Some(true), ShareError::InUse),
            (ARCHIVE, Some(false), ShareError::AccessDenied),
        ] {
            let (moved, ()) = tokio::join!(engine.rename_replace(&from, &to), async {
                renamed(&mut server, "a", "b", NtStatus::ACCESS_DENIED).await;
                assert_eq!(server.stated(attributes).await, "b");
                match open {
                    Some(true) => {
                        let request = server.next().await;
                        server.refuse(&request, NtStatus::SHARING_VIOLATION).await;
                    }
                    Some(false) => {
                        let asked = server.opened(OPEN).await;
                        assert_eq!((asked.name.as_str(), asked.share_access.0), ("b", 0));
                        assert_eq!(server.closed().await, OPEN);
                    }
                    None => {}
                }
            });
            assert_eq!(moved, Err(expected));
        }
    }

    /// The source is open as `OPEN` and holds 10 bytes, and the target as
    /// `FILE`. Expects the request for the source's key.
    async fn copying(server: &mut Server) -> super::super::scripted::Request {
        let from = server.opened_with(OPEN, 10).await;
        assert_eq!(from.name, "from");
        assert_eq!(from.create_disposition, CreateDisposition::FileOpen);
        let to = server.opened(FILE).await;
        assert_eq!(to.name, "to");
        assert_eq!(to.create_disposition, CreateDisposition::FileCreate);
        for asked in [from, to] {
            assert_eq!(asked.create_options, 0x0020_0040);
        }
        let request = server.next().await;
        assert_eq!(control(&request), (0x0014_0078, OPEN));
        request
    }

    fn control(request: &super::super::scripted::Request) -> (u32, FileId) {
        let super::super::scripted::Asked::Ioctl(asked) = &request.asked else {
            panic!("not a control request");
        };
        (asked.ctl_code, asked.file_id)
    }

    #[tokio::test]
    async fn a_copy_runs_between_the_two_files_it_opened() {
        let (engine, mut server) = connected(Script::default()).await;
        let (from, to) = (path("from"), path("to"));
        let (copied, ()) = tokio::join!(engine.server_copy(&from, &to), async {
            let key = copying(&mut server).await;
            server.controlled_with(&key, vec![7; 28]).await;
            let request = server.next().await;
            assert_eq!(control(&request), (0x0014_40F2, FILE));
            // One part, all of it, ten bytes.
            let done = [1u32, 0, 10].map(u32::to_le_bytes).concat();
            server.controlled_with(&request, done).await;
            let flush = server.next().await;
            assert!(matches!(
                flush.asked,
                super::super::scripted::Asked::Flush(FILE)
            ));
            server.flushed(&flush).await;
            assert_eq!(server.closed().await, FILE);
            assert_eq!(server.closed().await, OPEN);
        });
        assert_eq!(copied, Ok(10));
    }

    #[tokio::test]
    async fn a_copy_that_is_refused_takes_its_file_away() {
        let (engine, mut server) = connected(Script::default()).await;
        let (from, to) = (path("from"), path("to"));
        let (copied, ()) = tokio::join!(engine.server_copy(&from, &to), async {
            let key = copying(&mut server).await;
            server.refuse(&key, NtStatus::NOT_SUPPORTED).await;
            assert_eq!(server.closed().await, FILE);
            assert_eq!(server.closed().await, OPEN);
            assert_eq!(server.removed().await.name, "to");
        });
        assert_eq!(copied, Err(ShareError::CopyUnsupported));
    }

    #[tokio::test]
    async fn a_copy_from_or_onto_a_link_is_refused_before_it_starts() {
        let (engine, mut server) = connected(Script::default()).await;
        let (from, to) = (path("from"), path("to"));
        let (copied, ()) = tokio::join!(engine.server_copy(&from, &to), async {
            assert_eq!(server.opened_as(OPEN, 10, LINK).await.name, "from");
            assert_eq!(server.closed().await, OPEN);
        });
        assert_eq!(copied, Err(ShareError::IsALink));

        for (status, attributes, expected) in [
            (NtStatus::OBJECT_NAME_COLLISION, LINK, ShareError::IsALink),
            (
                NtStatus::FILE_IS_A_DIRECTORY,
                LINK | FOLDER,
                ShareError::IsALink,
            ),
            (
                NtStatus::OBJECT_NAME_COLLISION,
                ARCHIVE,
                ShareError::AlreadyExists,
            ),
            (
                NtStatus::FILE_IS_A_DIRECTORY,
                FOLDER,
                ShareError::AlreadyExists,
            ),
        ] {
            let (copied, ()) = tokio::join!(engine.server_copy(&from, &to), async {
                server.opened_with(OPEN, 10).await;
                assert_eq!(refused(&mut server, status).await.name, "to");
                assert_eq!(server.stated(attributes).await, "to");
                assert_eq!(server.closed().await, OPEN);
            });
            assert_eq!(copied, Err(expected));
        }
    }

    #[tokio::test]
    async fn the_read_only_attribute_goes_on_and_off_alone() {
        let (engine, mut server) = connected(Script::default()).await;
        let name = path("a");
        for (has, read_only, sent) in [
            (ARCHIVE, true, Some(ARCHIVE | READ_ONLY)),
            (ARCHIVE | READ_ONLY, false, Some(ARCHIVE)),
            (READ_ONLY, false, Some(FileAttributes::NORMAL)),
            (READ_ONLY, true, None),
            (ARCHIVE, false, None),
        ] {
            let (set, ()) = tokio::join!(engine.set_read_only(&name, read_only), async {
                assert_eq!(server.stated(has).await, "a");
                if let Some(sent) = sent {
                    assert_eq!(server.opened(FILE).await.name, "a");
                    let (class, value) = server.set().await;
                    assert_eq!((class, &value[..32]), (4, &[0; 32][..]));
                    assert_eq!(value[32..36], sent.to_le_bytes());
                    server.closed().await;
                }
            });
            assert_eq!(set, Ok(()));
        }
    }

    #[tokio::test]
    async fn a_listing_says_when_an_entry_was_made_and_whether_it_is_read_only() {
        let (engine, mut server) = connected(Script::default()).await;
        let dir = path("dir");
        let (batch, ()) = tokio::join!(
            async {
                let mut cursor = engine.list_start(&dir).await.unwrap();
                engine.list_next(&mut cursor).await.unwrap().unwrap()
            },
            async {
                server.stated(FOLDER).await;
                server.opened(OPEN).await;
                server
                    .listed(OPEN, &[("a", ARCHIVE | READ_ONLY), ("b", FOLDER | LINK)])
                    .await;
            }
        );
        let made = Some(streams::system_time(smb2::pack::FileTime(CREATED)));
        let found: Vec<_> = batch
            .iter()
            .map(|entry| (entry.kind, entry.read_only, entry.created, entry.accessed))
            .collect();
        assert_eq!(
            found,
            [
                (EntryKind::File, true, made, None),
                (EntryKind::Link, false, made, None),
            ]
        );
    }

    /// One link the listing knows as one, one it calls a folder, a read-only
    /// file, and a folder with a file in it.
    #[tokio::test]
    async fn a_folder_goes_with_everything_in_it_and_no_link_is_followed() {
        let (engine, mut server) = connected(Script::default()).await;
        let top = path("dir");
        let inner = FileId {
            persistent: 31,
            volatile: 32,
        };
        let (removed, ()) = tokio::join!(remove_dir_all(&engine, &top), async {
            assert_eq!(server.stated(FOLDER).await, "dir");
            // Which volume it is, for the listing.
            assert_eq!(server.stated(FOLDER).await, "");
            assert_eq!(server.opened(OPEN).await.name, "dir");
            let entries = [
                (".", FOLDER),
                ("..", FOLDER),
                ("away", FOLDER | LINK),
                ("hidden", FOLDER),
                ("locked", READ_ONLY),
                ("inner", FOLDER),
            ];
            server.listed(OPEN, &entries).await;

            let removed = server.removed().await;
            assert_eq!(removed.name, "dir\\away");
            assert_eq!(removed.create_options, FILE_OPEN_REPARSE_POINT);

            assert_eq!(server.stated(FOLDER | LINK).await, "dir\\hidden");
            let removed = server.removed().await;
            assert_eq!(removed.name, "dir\\hidden");
            assert_eq!(removed.create_options, FILE_OPEN_REPARSE_POINT);

            assert_eq!(server.stated(READ_ONLY).await, "dir\\locked");
            server.opened(FILE).await;
            assert_eq!(server.set().await.0, 4);
            server.closed().await;
            assert_eq!(server.removed().await.name, "dir\\locked");

            assert_eq!(server.stated(FOLDER).await, "dir\\inner");
            assert_eq!(server.opened(inner).await.name, "dir\\inner");
            server.listed(inner, &[("file", ARCHIVE)]).await;
            assert_eq!(server.removed().await.name, "dir\\inner\\file");
            server.listed(inner, &[]).await;
            assert_eq!(server.closed().await, inner);
            assert_eq!(server.removed().await.name, "dir\\inner");

            server.listed(OPEN, &[]).await;
            assert_eq!(server.closed().await, OPEN);
            assert_eq!(server.removed().await.name, "dir");
        });
        assert_eq!(removed, Ok(()));
    }

    #[test]
    fn a_name_is_sent_with_its_length_in_bytes() {
        let mut expected = vec![1];
        expected.extend_from_slice(&[0; 15]);
        expected.extend_from_slice(&[6, 0, 0, 0]);
        expected.extend_from_slice(&[b'a', 0, b'\\', 0, 0xE9, 0]);
        assert_eq!(name_buffer("a\\\u{E9}", true), expected);
        assert_eq!(name_buffer("", false), vec![0; 20]);
    }
}
