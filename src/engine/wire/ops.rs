//! Every engine call, on the server.

use std::collections::VecDeque;
use std::future::Future;
use std::time::SystemTime;

use async_trait::async_trait;
use smb2::msg::close::CloseRequest;
use smb2::msg::create::{
    CreateDisposition, CreateRequest, CreateResponse, ImpersonationLevel, ShareAccess,
};
use smb2::msg::query_info::InfoType;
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
pub(super) const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
/// Open a link itself, not what it leads to.
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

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

    async fn volume(&self) -> Result<Option<u64>, ShareError> {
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
                    Ok(_) | Err(_) => Err(error),
                }
            }
            renamed => renamed,
        }
    }

    async fn copy(&mut self, from: &str, to: &str) -> Result<u64, ShareError> {
        if self.info(from).await?.is_directory {
            return Err(ShareError::IsADirectory);
        }
        // Creating it first is what proves nothing had the name.
        let claimed = self
            .tree
            .create_file_writer_exclusive(self.conn.clone(), to)
            .await
            .map_err(|error| self.cause(error))?;
        let _ = claimed.abort().await;
        let copied = self
            .tree
            .server_side_copy_file(&mut self.conn, from, to)
            .await;
        match copied {
            Ok(bytes) => Ok(bytes),
            Err(error) => {
                let error = match convert::copy_error(error) {
                    ShareError::ConnectionLost => self.cause(smb2::Error::Disconnected),
                    error => error,
                };
                let _ = self.tree.delete_file(&mut self.conn, to).await;
                Err(error)
            }
        }
    }

    async fn writable(&mut self, path: &str) -> Result<(), ShareError> {
        let attributes = self.info(path).await?.attributes;
        if !attributes.contains(FileAttributes::READONLY) {
            return Ok(());
        }
        // The attributes are set as a whole, and none at all is a value of its
        // own.
        let kept = attributes.0 & FileAttributes::SETTABLE & !FileAttributes::READONLY;
        let kept = if kept == 0 {
            FileAttributes::NORMAL
        } else {
            kept
        };
        let times = FileTimes::new().set_attributes(FileAttributes(kept));
        self.tree
            .set_times(&mut self.conn, path, times)
            .await
            .map_err(|error| self.cause(error))
    }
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
            let kind = streams::kind(info.attributes, info.is_directory);
            Ok(streams::entry(
                name,
                kind,
                info.size,
                info.modified,
                identity,
            ))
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
        let from = named(from, ShareError::IsADirectory)?;
        let to = named(to, ShareError::AlreadyExists)?;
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

    async fn clear_read_only(&self, path: &SharePath) -> Result<(), ShareError> {
        let path = path.to_string();
        self.run(|mut on| async move { on.writable(&path).await })
            .await
    }

    async fn open_read(&self, path: &SharePath) -> Result<Box<dyn EngineRead>, ShareError> {
        let path = named(path, ShareError::IsADirectory)?;
        self.run(|on| async move {
            let opened = on.tree.open_file_reader(on.conn.clone(), &path).await;
            let file = opened.map_err(|error| on.cause(error))?;
            if file.info().is_directory {
                return Err(ShareError::IsADirectory);
            }
            Ok(Box::new(WireRead { engine: on, file }) as Box<dyn EngineRead>)
        })
        .await
    }

    async fn create_exclusive(&self, path: &SharePath) -> Result<Box<dyn EngineWrite>, ShareError> {
        let path = named(path, ShareError::AlreadyExists)?;
        self.run(|on| async move {
            let opened = on
                .tree
                .create_file_writer_exclusive(on.conn.clone(), &path)
                .await;
            let file = on.within_frames(opened.map_err(|error| on.cause(error))?);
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
        let path = named(path, ShareError::IsADirectory)?;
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
            let opened = on
                .tree
                .resume_file_writer(on.conn.clone(), &path, &checkpoint)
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
                WorkOpen::Existing | WorkOpen::CreateOrOpen => ShareError::IsADirectory,
            },
        )?;
        let name = self.wire_path(path);
        self.run(move |on| async move {
            let file = work::open(on, name, mode).await?;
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
    use super::*;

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
