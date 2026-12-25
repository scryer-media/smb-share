//! The server's end of a connection, for tests that decide each answer.

mod keys;

use std::collections::VecDeque;
use std::future::Future;
use std::sync::Mutex;

use async_trait::async_trait;
use smb2::FileAttributes;
use smb2::msg::close::{CloseRequest, CloseResponse};
use smb2::msg::create::{CreateAction, CreateRequest, CreateResponse};
use smb2::msg::directory_info::{DirectoryInfoEntry, pack_entries};
use smb2::msg::flush::FlushRequest;
use smb2::msg::header::{ErrorResponse, Header};
use smb2::msg::ioctl::{IoctlRequest, IoctlResponse};
use smb2::msg::negotiate::{HASH_ALGORITHM_SHA512, NegotiateContext, NegotiateResponse};
use smb2::msg::query_directory::{QueryDirectoryRequest, QueryDirectoryResponse};
use smb2::msg::query_info::{InfoType, QueryInfoRequest, QueryInfoResponse};
use smb2::msg::read::{ReadRequest, ReadResponse};
use smb2::msg::session_setup::{SessionFlags, SessionSetupRequest, SessionSetupResponse};
use smb2::msg::set_info::{SetInfoRequest, SetInfoResponse};
use smb2::msg::tree_connect::{ShareType, TreeConnectResponse};
use smb2::msg::write::{WriteRequest, WriteResponse};
use smb2::pack::{FileTime, Guid, Pack, ReadCursor, Unpack, WriteCursor};
use smb2::types::flags::{Capabilities, SecurityMode, ShareCapabilities, ShareFlags};
use smb2::types::status::NtStatus;
use smb2::types::{Command, Dialect, FileId, OplockLevel, SessionId, TreeId};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use self::keys::Keys;
use super::{WireEngine, connect};
use crate::dial::{DialRefused, ShareDial, Stream};
use crate::error::ShareError;
use crate::share::ConnectOptions;
use crate::target::{Credentials, ShareTarget};

/// Far more than any test has in flight, so a send never waits for the test to
/// read it.
const PIPE: usize = 64 * 1024 * 1024;
const SESSION: SessionId = SessionId(5);
pub(super) const MAX_TRANSFER: u32 = 512 * 1024;
pub(super) const FILE: FileId = FileId {
    persistent: 7,
    volatile: 9,
};

/// The volume every file is on.
pub(super) const VOLUME: u32 = 0x1234;
/// When every listed entry was created: a day after SMB times begin.
pub(super) const CREATED: u64 = 864_000_000_000;

/// How the server presents itself.
#[derive(Clone, Copy)]
pub(super) struct Script {
    /// The credits each answer grants.
    pub(super) grant: u16,
    /// What the file system says it can do, or the status that refuses to.
    pub(super) file_system: Result<u32, NtStatus>,
    pub(super) dialect: Dialect,
    /// The name the client signs in with.
    pub(super) user: &'static str,
    /// What the server says about the session.
    pub(super) session: SessionFlags,
    /// The signing algorithm it picks on 3.1.1, when it names one.
    pub(super) signing: Option<u16>,
    /// The cipher it picks on 3.1.1. Any at all means that a 3.0 one encrypts.
    pub(super) cipher: Option<u16>,
}

impl Script {
    /// Whether the session has a key.
    fn is_keyed(&self) -> bool {
        self.user != "Guest" && !self.user.is_empty()
    }
}

impl Default for Script {
    fn default() -> Self {
        Self {
            grant: 512,
            file_system: Ok(0),
            dialect: Dialect::Smb3_1_1,
            // A guest session is the one kind that needs no keys on the
            // server's side.
            user: "Guest",
            session: SessionFlags(SessionFlags::IS_GUEST),
            signing: None,
            cipher: None,
        }
    }
}

pub(super) enum Asked {
    Negotiate,
    SessionSetup(SessionSetupRequest),
    TreeConnect,
    Create(CreateRequest),
    Close(FileId),
    Flush(FileId),
    Read(ReadRequest),
    Write(WriteRequest),
    QueryInfo(QueryInfoRequest),
    SetInfo(SetInfoRequest),
    QueryDirectory(QueryDirectoryRequest),
    Ioctl(IoctlRequest),
}

pub(super) struct Request {
    header: Header,
    pub(super) asked: Asked,
}

pub(super) struct Server {
    stream: DuplexStream,
    grant: u16,
    /// The rest of a message that held several requests.
    waiting: VecDeque<(Header, Vec<u8>)>,
    keys: Keys,
}

/// A share open on a scripted server, with every request so far answered.
pub(super) async fn connected(script: Script) -> (WireEngine, Server) {
    let (connecting, mut server) = connecting(script, ConnectOptions::default());
    let (engine, ()) = tokio::join!(connecting, server.open_share(script));
    (engine.expect("the share opens"), server)
}

/// A client on its way to a scripted server, which answers when it is told to.
pub(super) fn connecting(
    script: Script,
    options: ConnectOptions,
) -> (impl Future<Output = Result<WireEngine, ShareError>>, Server) {
    let (near, server) = dialled(script.grant);
    (connecting_over(near, script, options), server)
}

/// The same, for a client that may dial twice. The servers are in the order
/// they are dialled in.
pub(super) fn connecting_twice(
    script: Script,
    options: ConnectOptions,
) -> (
    impl Future<Output = Result<WireEngine, ShareError>>,
    [Server; 2],
) {
    let (Near(first), server) = dialled(script.grant);
    let (Near(second), again) = dialled(script.grant);
    let mut streams = first.into_inner().unwrap();
    streams.append(&mut second.into_inner().unwrap());
    let near = Near(Mutex::new(streams));
    (connecting_over(near, script, options), [server, again])
}

async fn connecting_over(
    near: Near,
    script: Script,
    options: ConnectOptions,
) -> Result<WireEngine, ShareError> {
    let credentials = Credentials::without_password(script.user);
    connect(&near, &target(), &credentials, options).await
}

/// Both ends of a connection on which nothing is said yet.
pub(super) fn dialled(grant: u16) -> (Near, Server) {
    dialled_through(grant, PIPE)
}

/// A share open on a server that has at most `pipe` bytes on their way to it.
pub(super) async fn connected_through(pipe: usize) -> (WireEngine, Server) {
    let script = Script::default();
    let (near, mut server) = dialled_through(script.grant, pipe);
    let connecting = connecting_over(near, script, ConnectOptions::default());
    let (engine, ()) = tokio::join!(connecting, server.open_share(script));
    (engine.expect("the share opens"), server)
}

fn dialled_through(grant: u16, pipe: usize) -> (Near, Server) {
    let (near, far) = tokio::io::duplex(pipe);
    let server = Server {
        stream: far,
        grant,
        waiting: VecDeque::new(),
        keys: Keys::default(),
    };
    (Near(Mutex::new(VecDeque::from([near]))), server)
}

pub(super) fn target() -> ShareTarget {
    ShareTarget {
        host: "server".to_owned(),
        port: 445,
        share: "share".to_owned(),
    }
}

/// Hands out the client's end of each connection, once.
pub(super) struct Near(Mutex<VecDeque<DuplexStream>>);

#[async_trait]
impl ShareDial for Near {
    async fn dial(&self, _target: &ShareTarget) -> Result<Box<dyn Stream>, DialRefused> {
        let stream = self.0.lock().unwrap().pop_front();
        Ok(Box::new(stream.expect("no more dials than connections")))
    }
}

fn parse<T: Unpack>(body: &[u8]) -> T {
    T::unpack(&mut ReadCursor::new(body)).expect("a request that parses")
}

/// An ECHO answer: its length and nothing else.
struct Echoed;

impl Pack for Echoed {
    fn pack(&self, cursor: &mut WriteCursor) {
        cursor.write_u16_le(4);
        cursor.write_u16_le(0);
    }
}

impl Server {
    /// Expects a client's first request, and agrees on this dialect.
    pub(super) async fn greeted(&mut self, dialect: Dialect) {
        let script = Script {
            dialect,
            ..Script::default()
        };
        self.greeted_as(script).await;
    }

    /// The same, and picks the algorithms the script says.
    pub(super) async fn greeted_as(&mut self, script: Script) {
        let Script {
            dialect,
            signing,
            cipher,
            ..
        } = script;
        let mut capabilities = Capabilities::LARGE_MTU;
        let mut negotiate_contexts = Vec::new();
        if dialect == Dialect::Smb3_1_1 {
            if signing.is_some() || cipher.is_some() {
                negotiate_contexts.push(NegotiateContext::PreauthIntegrity {
                    hash_algorithms: vec![HASH_ALGORITHM_SHA512],
                    salt: vec![1; 32],
                });
            }
            negotiate_contexts.extend(cipher.map(|cipher| NegotiateContext::Encryption {
                ciphers: vec![cipher],
            }));
            negotiate_contexts.extend(signing.map(|algorithm| NegotiateContext::Signing {
                algorithms: vec![algorithm],
            }));
        } else if cipher.is_some() {
            capabilities |= Capabilities::ENCRYPTION;
        }
        self.keys.agree(dialect, signing, cipher);
        let hello = self.next().await;
        assert!(matches!(hello.asked, Asked::Negotiate));
        self.answer(
            &hello,
            &NegotiateResponse {
                security_mode: SecurityMode::new(SecurityMode::SIGNING_ENABLED),
                dialect_revision: dialect,
                server_guid: Guid {
                    data1: 1,
                    data2: 2,
                    data3: 3,
                    data4: [4; 8],
                },
                capabilities: Capabilities::new(capabilities),
                max_transact_size: 1024 * 1024,
                max_read_size: MAX_TRANSFER,
                max_write_size: MAX_TRANSFER,
                system_time: 0,
                server_start_time: 0,
                security_buffer: Vec::new(),
                negotiate_contexts,
            },
        )
        .await;
    }

    /// Whether the client closes the connection with nothing more to say.
    pub(super) async fn hears_no_more(&mut self) -> bool {
        self.waiting.is_empty() && self.stream.read_u8().await.is_err()
    }

    /// Waits for a message to begin, and leaves the rest of it.
    pub(super) async fn hears_a_beginning(&mut self) {
        self.stream.read_u32().await.expect("a message");
    }

    pub(super) async fn hang_up(&mut self) {
        self.stream.shutdown().await.expect("hang up");
    }

    /// The credits each answer grants from now on.
    pub(super) fn set_grant(&mut self, grant: u16) {
        self.grant = grant;
    }

    pub(super) async fn open_share(&mut self, script: Script) {
        let tree = self.asked_for_the_share(script).await;
        self.gives_the_share(&tree).await;
        self.told_of_the_file_system(script.file_system).await;
    }

    /// Up to the request for the share, which is left unanswered.
    pub(super) async fn asked_for_the_share(&mut self, script: Script) -> Request {
        self.greeted_as(script).await;
        self.accept(script.session, script.is_keyed().then_some(script.user))
            .await;
        let tree = self.next().await;
        assert!(matches!(tree.asked, Asked::TreeConnect));
        tree
    }

    pub(super) async fn gives_the_share(&mut self, to: &Request) {
        self.answer(
            to,
            &TreeConnectResponse {
                share_type: ShareType::Disk,
                share_flags: ShareFlags::default(),
                capabilities: ShareCapabilities::default(),
                maximal_access: u32::MAX,
            },
        )
        .await;
        if self.keys.proves_the_dialect() {
            let request = self.next().await;
            assert!(matches!(request.asked, Asked::Ioctl(_)));
            self.refuse(&request, NtStatus::NOT_SUPPORTED).await;
        }
    }

    async fn told_of_the_file_system(&mut self, file_system: Result<u32, NtStatus>) {
        self.opened(FILE).await;
        let query = self.next().await;
        let Asked::QueryInfo(asked) = &query.asked else {
            panic!("not a question about the file system");
        };
        assert_eq!(asked.info_type, InfoType::Filesystem);
        match file_system {
            Ok(flags) => {
                let mut output_buffer = flags.to_le_bytes().to_vec();
                output_buffer.extend_from_slice(&255u32.to_le_bytes());
                output_buffer.extend_from_slice(&0u32.to_le_bytes());
                self.answer(&query, &QueryInfoResponse { output_buffer })
                    .await;
            }
            Err(status) => self.refuse(&query, status).await,
        }
        self.closed().await;
    }

    /// Expects a sign-in, and accepts it with these flags.
    pub(super) async fn signed_in(&mut self, flags: SessionFlags) {
        self.accept(flags, None).await;
    }

    /// The same. With a user, whose password is empty, the session has a key.
    async fn accept(&mut self, flags: SessionFlags, user: Option<&str>) {
        let mut challenge = b"NTLMSSP\0".to_vec();
        challenge.extend_from_slice(&2u32.to_le_bytes());
        challenge.extend_from_slice(&[0; 20]);
        for (status, session_flags, security_buffer) in [
            (
                NtStatus::MORE_PROCESSING_REQUIRED,
                SessionFlags(0),
                challenge,
            ),
            (NtStatus::SUCCESS, flags, Vec::new()),
        ] {
            let request = self.next().await;
            let Asked::SessionSetup(asked) = &request.asked else {
                panic!("not a sign-in");
            };
            if status == NtStatus::SUCCESS
                && let Some(user) = user
            {
                self.keys.derive(user, &asked.security_buffer);
            }
            let body = SessionSetupResponse {
                session_flags,
                security_buffer,
            };
            self.reply(&request.header, status, &body).await;
        }
    }

    async fn receive(&mut self) -> (Header, Vec<u8>) {
        if let Some(request) = self.waiting.pop_front() {
            return request;
        }
        let len = self.stream.read_u32().await.expect("a message");
        let mut message = vec![0; len as usize];
        self.stream
            .read_exact(&mut message)
            .await
            .expect("the whole message");
        let message = self.keys.open(message);
        let mut at = 0;
        loop {
            let header: Header = parse(&message[at..]);
            let next = header.next_command as usize;
            let end = if next == 0 { message.len() } else { at + next };
            let body = message[at + Header::SIZE..end].to_vec();
            self.waiting.push_back((header, body));
            if next == 0 {
                break;
            }
            at = end;
        }
        self.waiting.pop_front().expect("at least one request")
    }

    /// The next request. The client's own check that the server is there is
    /// answered on the way.
    pub(super) async fn next(&mut self) -> Request {
        loop {
            let (header, body) = self.receive().await;
            let asked = match header.command {
                Command::Echo => {
                    self.reply(&header, NtStatus::SUCCESS, &Echoed).await;
                    continue;
                }
                Command::Negotiate => Asked::Negotiate,
                Command::SessionSetup => Asked::SessionSetup(parse(&body)),
                Command::TreeConnect => Asked::TreeConnect,
                Command::Create => Asked::Create(parse(&body)),
                Command::Close => Asked::Close(parse::<CloseRequest>(&body).file_id),
                Command::Flush => Asked::Flush(parse::<FlushRequest>(&body).file_id),
                Command::Read => Asked::Read(parse(&body)),
                Command::Write => Asked::Write(parse(&body)),
                Command::QueryInfo => Asked::QueryInfo(parse(&body)),
                Command::SetInfo => Asked::SetInfo(parse(&body)),
                Command::QueryDirectory => Asked::QueryDirectory(parse(&body)),
                Command::Ioctl => Asked::Ioctl(parse(&body)),
                other => panic!("an unexpected {other:?}"),
            };
            return Request { header, asked };
        }
    }

    async fn reply(&mut self, to: &Header, status: NtStatus, body: &dyn Pack) {
        let mut header = Header::new_request(to.command);
        header.flags.set_response();
        header.credits = self.grant;
        header.status = status;
        header.message_id = to.message_id;
        header.session_id = SESSION;
        header.tree_id = Some(TreeId(1));
        let mut message = WriteCursor::new();
        header.pack(&mut message);
        body.pack(&mut message);
        let message = self.keys.seal(message.into_inner(), to.message_id);
        let len = u32::try_from(message.len()).expect("a short message");
        self.stream.write_u32(len).await.expect("send");
        self.stream.write_all(&message).await.expect("send");
    }

    /// Whether the last request came encrypted.
    pub(super) fn heard_encrypted(&self) -> bool {
        self.keys.heard_encrypted()
    }

    /// Answers in the clear from here on, signed.
    pub(super) fn stops_encrypting(&mut self) {
        self.keys.stop_encrypting();
    }

    /// Sends a message encrypted with a key the client does not have.
    pub(super) async fn encrypted(&mut self) {
        let mut message = b"\xFDSMB".to_vec();
        message.extend_from_slice(&[7; 96]);
        let len = u32::try_from(message.len()).expect("a short message");
        self.stream.write_u32(len).await.expect("send");
        self.stream.write_all(&message).await.expect("send");
    }

    pub(super) async fn answer(&mut self, to: &Request, body: &dyn Pack) {
        self.reply(&to.header, NtStatus::SUCCESS, body).await;
    }

    /// An answer that holds less than there is.
    pub(super) async fn answer_in_part(&mut self, to: &Request, body: &dyn Pack) {
        self.reply(&to.header, NtStatus::BUFFER_OVERFLOW, body)
            .await;
    }

    pub(super) async fn refuse(&mut self, to: &Request, status: NtStatus) {
        let body = ErrorResponse {
            error_context_count: 0,
            error_data: Vec::new(),
        };
        self.reply(&to.header, status, &body).await;
    }

    /// Whether the last request's message holds another one.
    pub(super) fn has_more(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Refuses what else the last request's message holds, as a server does
    /// once a request that the others are related to has failed.
    pub(super) async fn refuses_the_rest(&mut self, status: NtStatus) {
        while self.has_more() {
            let request = self.next().await;
            self.refuse(&request, status).await;
        }
    }

    /// Expects a file to be opened, and opens it as `file`.
    pub(super) async fn opened(&mut self, file_id: FileId) -> CreateRequest {
        self.opened_with(file_id, 0).await
    }

    /// The same, for a file that holds `end_of_file` bytes.
    pub(super) async fn opened_with(&mut self, file_id: FileId, end_of_file: u64) -> CreateRequest {
        self.opened_as(file_id, end_of_file, FileAttributes::NORMAL)
            .await
    }

    /// The same, for something with these attributes.
    pub(super) async fn opened_as(
        &mut self,
        file_id: FileId,
        end_of_file: u64,
        file_attributes: u32,
    ) -> CreateRequest {
        let request = self.next().await;
        let Asked::Create(asked) = &request.asked else {
            panic!("not an open");
        };
        let asked = asked.clone();
        let never = FileTime(0);
        self.answer(
            &request,
            &CreateResponse {
                oplock_level: OplockLevel::None,
                flags: 0,
                create_action: CreateAction::FileCreated,
                creation_time: never,
                last_access_time: never,
                last_write_time: never,
                change_time: never,
                allocation_size: 0,
                end_of_file,
                file_attributes,
                file_id,
                create_contexts: Vec::new(),
            },
        )
        .await;
        asked
    }

    /// Expects a file to be closed, and closes it.
    pub(super) async fn closed(&mut self) -> FileId {
        let request = self.next().await;
        let Asked::Close(file) = request.asked else {
            panic!("not a close");
        };
        let never = FileTime(0);
        self.answer(
            &request,
            &CloseResponse {
                flags: 0,
                creation_time: never,
                last_access_time: never,
                last_write_time: never,
                change_time: never,
                allocation_size: 0,
                end_of_file: 0,
                file_attributes: 0,
            },
        )
        .await;
        file
    }

    /// Expects a write, and leaves it unanswered.
    pub(super) async fn write(&mut self) -> (Request, u64, Vec<u8>) {
        let request = self.next().await;
        let Asked::Write(asked) = &request.asked else {
            panic!("not a write");
        };
        let (offset, data) = (asked.offset, asked.data.clone());
        (request, offset, data)
    }

    pub(super) async fn wrote(&mut self, to: &Request, count: u32) {
        let body = WriteResponse {
            count,
            remaining: 0,
            write_channel_info_offset: 0,
            write_channel_info_length: 0,
        };
        self.answer(to, &body).await;
    }

    pub(super) async fn read(&mut self, to: &Request, data: Vec<u8>) {
        let body = ReadResponse {
            data_offset: 0x50,
            data_remaining: 0,
            flags: 0,
            data,
        };
        self.answer(to, &body).await;
    }

    /// Expects a question about the file's length, and answers with `bytes`.
    pub(super) async fn length(&mut self, output_buffer: Vec<u8>) {
        self.told(InfoType::File, 5, output_buffer).await;
    }

    /// Expects a question of this class, and answers it.
    pub(super) async fn told(&mut self, info_type: InfoType, class: u8, output_buffer: Vec<u8>) {
        let request = self.question(info_type, class).await;
        self.answer(&request, &QueryInfoResponse { output_buffer })
            .await;
    }

    /// Expects a question of this class, and leaves it unanswered.
    pub(super) async fn question(&mut self, info_type: InfoType, class: u8) -> Request {
        let request = self.next().await;
        let Asked::QueryInfo(asked) = &request.asked else {
            panic!("not a question about the file");
        };
        assert_eq!((asked.info_type, asked.file_info_class), (info_type, class));
        request
    }

    /// Expects something about an open file to be set, and sets it. Returns
    /// the class and the value.
    pub(super) async fn set(&mut self) -> (u8, Vec<u8>) {
        let request = self.next().await;
        let Asked::SetInfo(asked) = &request.asked else {
            panic!("nothing is set");
        };
        let set = (asked.file_info_class, asked.buffer.clone());
        self.resized(&request).await;
        set
    }

    /// Expects a `stat`, and answers with these attributes and the volume
    /// [`VOLUME`]. Returns the name asked about.
    pub(super) async fn stated(&mut self, attributes: u32) -> String {
        let asked = self.opened(FILE).await;
        let mut basic = vec![0; 40];
        basic[32..36].copy_from_slice(&attributes.to_le_bytes());
        self.told(InfoType::File, 4, basic).await;
        let mut standard = vec![0; 24];
        standard[21] = u8::from(attributes & FileAttributes::DIRECTORY != 0);
        self.told(InfoType::File, 5, standard).await;
        self.told(InfoType::File, 6, 1u64.to_le_bytes().to_vec())
            .await;
        let mut volume = vec![0; 18];
        volume[8..12].copy_from_slice(&VOLUME.to_le_bytes());
        self.told(InfoType::Filesystem, 1, volume).await;
        self.told(InfoType::File, 35, vec![0; 8]).await;
        self.closed().await;
        asked.name
    }

    /// Expects to be asked which file is open, and answers `number` on
    /// [`VOLUME`].
    pub(super) async fn numbered(&mut self, number: u64) {
        self.told(InfoType::File, 6, number.to_le_bytes().to_vec())
            .await;
        let mut volume = vec![0; 18];
        volume[8..12].copy_from_slice(&VOLUME.to_le_bytes());
        self.told(InfoType::Filesystem, 1, volume).await;
    }

    /// Expects the next part of a listing, and answers with these entries, or
    /// that there are no more.
    pub(super) async fn listed(&mut self, file: FileId, entries: &[(&str, u32)]) {
        let request = self.next().await;
        let Asked::QueryDirectory(asked) = &request.asked else {
            panic!("not a listing");
        };
        assert_eq!(asked.file_id, file);
        if entries.is_empty() {
            return self.refuse(&request, NtStatus::NO_MORE_FILES).await;
        }
        let entries: Vec<_> = entries
            .iter()
            .map(|(name, attributes)| DirectoryInfoEntry {
                file_attributes: *attributes,
                file_id: Some(1),
                file_name: (*name).to_owned(),
                creation_time: FileTime(CREATED),
                ..DirectoryInfoEntry::default()
            })
            .collect();
        let output_buffer = pack_entries(asked.file_information_class, &entries).unwrap();
        self.answer(&request, &QueryDirectoryResponse { output_buffer })
            .await;
    }

    /// Expects the next part of a listing, and answers with all the entries it
    /// has room for. Returns how much that is, in bytes.
    pub(super) async fn listed_full(&mut self, file: FileId) -> u32 {
        /// What an entry with a name of 255 units takes at most.
        const ENTRY: u32 = 616;
        let request = self.next().await;
        let Asked::QueryDirectory(asked) = &request.asked else {
            panic!("not a listing");
        };
        assert_eq!(asked.file_id, file);
        let room = asked.output_buffer_length;
        let entry = DirectoryInfoEntry {
            file_attributes: FileAttributes::NORMAL,
            file_id: Some(1),
            file_name: "a".repeat(255),
            ..DirectoryInfoEntry::default()
        };
        let entries = vec![entry; (room / ENTRY) as usize];
        let output_buffer = pack_entries(asked.file_information_class, &entries).unwrap();
        self.answer(&request, &QueryDirectoryResponse { output_buffer })
            .await;
        room
    }

    /// Expects a removal, and carries it out.
    pub(super) async fn removed(&mut self) -> CreateRequest {
        let asked = self.opened(FILE).await;
        assert_eq!(self.set().await, (13, vec![1]));
        self.closed().await;
        asked
    }

    /// Expects a request to a file's file system, and carries it out.
    pub(super) async fn controlled(&mut self, to: &Request) {
        self.controlled_with(to, Vec::new()).await;
    }

    /// The same, with something to say.
    pub(super) async fn controlled_with(&mut self, to: &Request, output_data: Vec<u8>) {
        let Asked::Ioctl(asked) = &to.asked else {
            panic!("not a control request");
        };
        let body = IoctlResponse {
            ctl_code: asked.ctl_code,
            file_id: asked.file_id,
            flags: 0,
            output_data,
        };
        self.answer(to, &body).await;
    }

    /// Refuses a part of a copy as more than the server takes at once: at most
    /// this many pieces, bytes in a piece, and bytes together.
    pub(super) async fn limited(&mut self, to: &Request, limits: [u32; 3]) {
        let Asked::Ioctl(asked) = &to.asked else {
            panic!("not a control request");
        };
        let body = IoctlResponse {
            ctl_code: asked.ctl_code,
            file_id: asked.file_id,
            flags: 0,
            output_data: limits.map(u32::to_le_bytes).concat(),
        };
        self.reply(&to.header, NtStatus::INVALID_PARAMETER, &body)
            .await;
    }

    pub(super) async fn resized(&mut self, to: &Request) {
        self.answer(to, &SetInfoResponse).await;
    }

    pub(super) async fn flushed(&mut self, to: &Request) {
        self.answer(to, &Echoed).await;
    }
}
