//! Runs every operation against a real server and prints PASS or FAIL for each.
//!
//! ```text
//! wire_probe <address:port> <password file> <signed|encrypted>
//! ```
//!
//! The server has a share `media` for the user `weaver`. Its folder `seed`
//! holds `large` (512 MiB, beginning with `head` and ending with `tail`), and
//! the read-only files `locked` and `locked-too`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fmt;
use std::io;
use std::net::{Shutdown, SocketAddr};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use async_trait::async_trait;
use smb_share::{
    Checkpoint, ConnectOptions, Credentials, DialRefused, Entry, EntryKind, NamePolicy, Placement,
    Prefer, Share, ShareDial, ShareError, SharePath, ShareTarget, SlowSigning, Stream, Upload,
    UploadOptions, Verify,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

const MIB: usize = 1024 * 1024;
const LARGE: u64 = 512 * 1024 * 1024;

/// Dials one address, counts the messages sent, and can cut the stream.
struct Dialer {
    to: SocketAddr,
    sent: Arc<AtomicU64>,
    last: Mutex<Option<std::net::TcpStream>>,
}

impl Dialer {
    fn new(to: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            to,
            sent: Arc::default(),
            last: Mutex::new(None),
        })
    }

    fn sent(&self) -> u64 {
        self.sent.load(Ordering::SeqCst)
    }

    fn cut(&self) {
        let last = self.last.lock().unwrap().take().unwrap();
        last.shutdown(Shutdown::Both).unwrap();
    }
}

#[async_trait]
impl ShareDial for Dialer {
    async fn dial(&self, _target: &ShareTarget) -> Result<Box<dyn Stream>, DialRefused> {
        let stream = TcpStream::connect(self.to)
            .await
            .map_err(|_| DialRefused::Unreachable)?;
        let stream = stream.into_std().map_err(|_| DialRefused::Unreachable)?;
        *self.last.lock().unwrap() = Some(stream.try_clone().unwrap());
        Ok(Box::new(Counted {
            stream: TcpStream::from_std(stream).unwrap(),
            sent: Arc::clone(&self.sent),
            header: Vec::new(),
            body_left: 0,
        }))
    }
}

/// Follows the outgoing frames to count them.
struct Counted {
    stream: TcpStream,
    sent: Arc<AtomicU64>,
    header: Vec<u8>,
    body_left: usize,
}

impl Counted {
    fn follow(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.body_left > 0 {
                let step = self.body_left.min(bytes.len());
                self.body_left -= step;
                bytes = &bytes[step..];
                continue;
            }
            self.header.push(bytes[0]);
            bytes = &bytes[1..];
            if let [_, high, middle, low] = self.header[..] {
                self.body_left = u32::from_be_bytes([0, high, middle, low]) as usize;
                self.header.clear();
                self.sent.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(count)) = &written {
            self.follow(&buf[..*count]);
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

enum Wrong {
    Failed(ShareError),
    Differs(String),
}

impl From<ShareError> for Wrong {
    fn from(error: ShareError) -> Self {
        Self::Failed(error)
    }
}

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed(error) => write!(f, "{error:?}"),
            Self::Differs(how) => f.write_str(how),
        }
    }
}

type Checked = Result<(), Wrong>;

fn same<T: PartialEq + fmt::Debug>(what: &str, found: T, wanted: T) -> Checked {
    if found == wanted {
        Ok(())
    } else {
        Err(Wrong::Differs(format!(
            "{what}: found {found:?}, wanted {wanted:?}"
        )))
    }
}

fn refused<T>(what: &str, answer: Result<T, ShareError>, wanted: ShareError) -> Checked {
    same(what, answer.map(|_| ()), Err(wanted))
}

struct Tally {
    failed: u32,
}

impl Tally {
    fn note(&mut self, name: &str, result: Checked) {
        match result {
            Ok(()) => println!("PASS {name}"),
            Err(wrong) => {
                self.failed += 1;
                println!("FAIL {name}: {wrong}");
            }
        }
    }
}

struct Server {
    to: SocketAddr,
    password: String,
    encrypted: bool,
}

impl Server {
    fn credentials(&self) -> Credentials {
        Credentials::new("weaver", self.password.clone(), "")
    }

    async fn connect(&self, dialer: &Arc<Dialer>) -> Result<Share, ShareError> {
        Share::connect(
            Arc::clone(dialer) as Arc<dyn ShareDial>,
            self.target("media"),
            self.credentials(),
            ConnectOptions {
                require_encryption: self.encrypted,
                slow_signing: SlowSigning::Sign,
                ..ConnectOptions::default()
            },
        )
        .await
    }

    fn target(&self, share: &str) -> ShareTarget {
        ShareTarget {
            host: self.to.ip().to_string(),
            port: self.to.port(),
            share: share.to_owned(),
        }
    }
}

fn path(text: &str) -> SharePath {
    SharePath::parse(text, NamePolicy::Refuse).unwrap()
}

fn upload(verify: Verify, replace: bool) -> UploadOptions {
    UploadOptions {
        verify,
        modified: None,
        replace,
    }
}

/// Bytes that differ from place to place, so a shifted or repeated block
/// shows.
fn pattern(len: usize) -> Vec<u8> {
    (0_u32..)
        .flat_map(|at| at.wrapping_mul(0x9E37_79B1).to_le_bytes())
        .take(len)
        .collect()
}

async fn send(upload: &mut Upload, bytes: &[u8]) -> Result<(), ShareError> {
    for chunk in bytes.chunks(MIB + 17) {
        upload.write(chunk).await?;
    }
    Ok(())
}

async fn whole(share: &Share, path: &SharePath) -> Result<Vec<u8>, ShareError> {
    let file = share.open_read(path).await?;
    let mut bytes = Vec::new();
    loop {
        let piece = file.read_at(bytes.len() as u64, 4 * MIB as u32).await?;
        if piece.is_empty() {
            file.close().await;
            return Ok(bytes);
        }
        bytes.extend_from_slice(&piece);
    }
}

async fn entries(share: &Share, dir: &SharePath) -> Result<Vec<Entry>, ShareError> {
    let mut listing = share.list(dir).await?;
    let mut all = Vec::new();
    while let Some(batch) = listing.next_batch().await? {
        all.extend(batch);
    }
    Ok(all)
}

async fn listing(share: &Share, dialer: &Dialer) -> Checked {
    let dir = path("many");
    share.create_dir(&dir).await?;
    for number in 0..300 {
        share
            .write_small(&path(&format!("many/file {number:03}")), b"x")
            .await?;
    }
    share.create_dir(&path("many/folder")).await?;
    let before = dialer.sent();
    let all = entries(share, &dir).await?;
    let requests = dialer.sent() - before;
    println!("     {} entries in {requests} messages", all.len());
    same("entries", all.len(), 301)?;
    same("few requests", requests <= 10, true)?;
    same(
        "every identity",
        all.iter().all(|entry| entry.identity.is_some()),
        true,
    )?;
    same(
        "folders",
        all.iter()
            .filter(|entry| entry.kind == EntryKind::Dir)
            .count(),
        1,
    )?;
    let listed = all
        .into_iter()
        .find(|entry| entry.name.as_str() == "file 007")
        .unwrap();
    same(
        "listed and asked for",
        listed,
        share.stat(&path("many/file 007")).await?,
    )
}

async fn folders(share: &Share) -> Checked {
    share.create_dir(&path("new")).await?;
    refused(
        "again",
        share.create_dir(&path("new")).await,
        ShareError::AlreadyExists,
    )?;
    share.create_dir_all(&path("new/a/b/c")).await?;
    share.create_dir_all(&path("new/a/b/c")).await?;
    refused(
        "not empty",
        share.remove_empty_dir(&path("new/a")).await,
        ShareError::DirectoryNotEmpty,
    )?;
    refused(
        "no parent",
        share.create_dir(&path("nowhere/a")).await,
        ShareError::NotFound,
    )?;
    share.write_small(&path("new/file"), b"1").await?;
    refused(
        "through a file",
        share.create_dir_all(&path("new/file")).await,
        ShareError::NotADirectory,
    )?;
    refused(
        "a folder as a file",
        share.remove_file(&path("new/a")).await,
        ShareError::IsADirectory,
    )?;
    refused(
        "a file as a folder",
        share.remove_empty_dir(&path("new/file")).await,
        ShareError::NotADirectory,
    )?;
    refused(
        "listing a file",
        share.list(&path("new/file")).await,
        ShareError::NotADirectory,
    )?;
    share.remove_empty_dir(&path("new/a/b/c")).await?;
    refused(
        "gone",
        share.stat(&path("new/a/b/c")).await,
        ShareError::NotFound,
    )
}

async fn upload_verified(share: &Share, bytes: &[u8]) -> Checked {
    let dest = path("movie.mkv");
    let modified = UNIX_EPOCH + Duration::new(1_600_000_000, 500);
    let options = UploadOptions {
        verify: Verify::ReadBack,
        modified: Some(modified),
        replace: false,
    };
    let mut started = share.upload(&dest, options).await?;
    send(&mut started, bytes).await?;
    let delivered = started.finish().await?;
    same("size", delivered.size, bytes.len() as u64)?;
    let found = share.stat(&dest).await?;
    same("size on the server", found.size, bytes.len() as u64)?;
    same("identity", found.identity, delivered.identity)?;
    same("modified", found.modified, modified)?;
    same("bytes", whole(share, &dest).await? == bytes, true)?;

    let mut second = share.upload(&dest, upload(Verify::SizeOnly, false)).await?;
    second.write(b"other").await?;
    refused("taken", second.finish().await, ShareError::AlreadyExists)?;
    same(
        "untouched",
        share.stat(&dest).await?.identity,
        found.identity,
    )?;
    no_partials(share).await
}

async fn no_partials(share: &Share) -> Checked {
    let left = entries(share, &SharePath::root())
        .await?
        .into_iter()
        .filter(|entry| entry.name.as_str().ends_with(".part"))
        .count();
    same("temporary files left", left, 0)
}

async fn resume(server: &Server, bytes: &[u8]) -> Checked {
    let dest = path("resumed.mkv");
    let options = upload(Verify::ReadBack, false);
    let dialer = Dialer::new(server.to);
    let share = server.connect(&dialer).await?;
    let mut first = share.upload(&dest, options).await?;
    let half = bytes.len() / 2;
    send(&mut first, &bytes[..half]).await?;
    let saved = first.checkpoint().await?.to_bytes();
    // More than the checkpoint covers, so the resumed file has a tail to
    // overwrite.
    send(&mut first, &bytes[half..half + 3 * MIB]).await?;
    dialer.cut();
    let lost = loop {
        if let Err(error) = first.write(&bytes[..MIB]).await {
            break error;
        }
    };
    same("the write", lost, ShareError::ConnectionLost)?;
    refused(
        "every later call",
        share.free_space().await,
        ShareError::ConnectionLost,
    )?;
    drop(first);
    drop(share);

    let checkpoint = Checkpoint::from_bytes(&saved)?;
    same("offset", checkpoint.offset, half as u64)?;
    let share = server.connect(&Dialer::new(server.to)).await?;
    let mut in_use = 0_u32;
    let mut second = loop {
        match share.resume_upload(&dest, &checkpoint, options).await {
            // Until the server has noticed the first connection is gone.
            Err(ShareError::InUse) => in_use += 1,
            answer => break answer?,
        }
    };
    println!("     in use {in_use} times before the resume");
    same("confirmed", second.confirmed_bytes(), half as u64)?;
    send(&mut second, &bytes[half..]).await?;
    same("size", second.finish().await?.size, bytes.len() as u64)?;
    same("bytes", whole(&share, &dest).await? == bytes, true)?;
    refused(
        "the temporary file is gone",
        share.resume_upload(&dest, &checkpoint, options).await,
        ShareError::ResumeRefused(smb_share::ResumeRefusal::Missing),
    )
}

async fn rename_no_replace(share: &Share) -> Checked {
    share.write_small(&path("one"), b"1").await?;
    share.write_small(&path("two"), b"2").await?;
    refused(
        "a taken name",
        share.rename_no_replace(&path("one"), &path("two")).await,
        ShareError::AlreadyExists,
    )?;
    share
        .rename_no_replace(&path("one"), &path("three"))
        .await?;
    refused(
        "the old name",
        share.stat(&path("one")).await,
        ShareError::NotFound,
    )?;
    same(
        "the bytes",
        share.read_small(&path("three"), 9).await?,
        b"1".to_vec(),
    )?;
    share.create_dir_all(&path("season/extras")).await?;
    share.write_small(&path("season/extras/e1"), b"e").await?;
    share
        .rename_no_replace(&path("season"), &path("Season 01"))
        .await?;
    same(
        "inside the folder",
        share.read_small(&path("Season 01/extras/e1"), 9).await?,
        b"e".to_vec(),
    )
}

async fn rename_replace(share: &Share) -> Checked {
    share.write_small(&path("old"), b"old").await?;
    share.write_small(&path("newer"), b"new").await?;
    share.rename_replace(&path("newer"), &path("old")).await?;
    same(
        "the bytes",
        share.read_small(&path("old"), 9).await?,
        b"new".to_vec(),
    )?;
    share.write_small_replacing(&path("old"), b"newest").await?;
    same(
        "again",
        share.read_small(&path("old"), 9).await?,
        b"newest".to_vec(),
    )?;
    share.create_dir(&path("in the way")).await?;
    refused(
        "onto a folder",
        share
            .rename_replace(&path("old"), &path("in the way"))
            .await,
        ShareError::IsADirectory,
    )?;
    refused(
        "a folder",
        share
            .rename_replace(&path("in the way"), &path("old"))
            .await,
        ShareError::IsADirectory,
    )?;
    refused(
        "too large",
        share.read_small(&path("old"), 5).await,
        ShareError::TooLarge { size: 6, cap: 5 },
    )
}

async fn hard_link(share: &Share, dialer: &Dialer) -> Checked {
    share.write_small(&path("linked-from"), b"linked").await?;
    let before = dialer.sent();
    share
        .hard_link(&path("linked-from"), &path("linked-to"))
        .await?;
    same("messages", dialer.sent() - before, 1)?;
    let from = share.stat(&path("linked-from")).await?.identity;
    same("known", from.is_some(), true)?;
    same(
        "identity",
        share.stat(&path("linked-to")).await?.identity,
        from,
    )?;
    refused(
        "a taken name",
        share
            .hard_link(&path("linked-from"), &path("linked-to"))
            .await,
        ShareError::AlreadyExists,
    )?;
    refused(
        "a folder",
        share.hard_link(&path("many"), &path("many-too")).await,
        ShareError::IsADirectory,
    )?;
    refused(
        "nothing",
        share.hard_link(&path("nothing"), &path("many-too")).await,
        ShareError::NotFound,
    )
}

async fn server_copy(share: &Share, dialer: &Dialer, bytes: &[u8]) -> Checked {
    let (from, to) = (path("movie.mkv"), path("copy.mkv"));
    let before = dialer.sent();
    same(
        "bytes",
        share.server_copy(&from, &to).await?,
        bytes.len() as u64,
    )?;
    println!("     {} messages", dialer.sent() - before);
    same("content", whole(share, &to).await? == bytes, true)?;
    refused(
        "a taken name",
        share.server_copy(&from, &path("old")).await,
        ShareError::AlreadyExists,
    )?;
    same(
        "untouched",
        share.read_small(&path("old"), 9).await?,
        b"newest".to_vec(),
    )?;
    refused(
        "a folder",
        share.server_copy(&path("many"), &path("many-too")).await,
        ShareError::IsADirectory,
    )?;
    refused(
        "nothing made",
        share.stat(&path("many-too")).await,
        ShareError::NotFound,
    )?;
    share.remove_file(&to).await?;
    Ok(())
}

async fn placed(share: &Share, prefer: Prefer, wanted: Placement, stays: bool) -> Checked {
    let (from, to) = (path("place-from"), path("place-to"));
    share.write_small(&from, b"placed").await?;
    same("how", share.place(&from, &to, prefer).await?, wanted)?;
    same("bytes", share.read_small(&to, 9).await?, b"placed".to_vec())?;
    if stays {
        same(
            "source",
            share.read_small(&from, 9).await?,
            b"placed".to_vec(),
        )?;
        share.remove_file(&from).await?;
    } else {
        refused("source", share.stat(&from).await, ShareError::NotFound)?;
    }
    share.write_small(&from, b"second").await?;
    refused(
        "a taken name",
        share.place(&from, &to, prefer).await,
        ShareError::AlreadyExists,
    )?;
    same(
        "untouched",
        share.read_small(&to, 9).await?,
        b"placed".to_vec(),
    )?;
    share.remove_file(&from).await?;
    share.remove_file(&to).await?;
    Ok(())
}

async fn read_ends(share: &Share, dialer: &Dialer) -> Checked {
    let large = path("seed/large");
    let file = share.open_read(&large).await?;
    same("size", file.size(), LARGE)?;
    let before = dialer.sent();
    same("start", file.read_at(0, 4).await?, b"head".to_vec())?;
    same("end", file.read_at(LARGE - 4, 4).await?, b"tail".to_vec())?;
    same("messages for two reads", dialer.sent() - before, 2)?;
    same(
        "over the end",
        file.read_at(LARGE - 2, 100).await?,
        b"il".to_vec(),
    )?;
    same(
        "past the end",
        file.read_at(LARGE + 5, 100).await?,
        Vec::new(),
    )?;
    let longest = share.capabilities().max_read;
    let long = file.read_at(0, longest + 1).await?;
    same("over one read", long.len(), longest as usize + 1)?;
    file.close().await;
    same(
        "by path",
        share.read_at(&large, LARGE - 4, 4).await?,
        b"tail".to_vec(),
    )?;
    refused(
        "a folder",
        share.open_read(&path("many")).await,
        ShareError::IsADirectory,
    )
}

async fn modified(share: &Share) -> Checked {
    for at in [
        UNIX_EPOCH + Duration::from_secs(1),
        UNIX_EPOCH + Duration::from_secs(1_234_567_890),
    ] {
        share.set_modified(&path("old"), at).await?;
        same("file", share.stat(&path("old")).await?.modified, at)?;
        share.set_modified(&path("many"), at).await?;
        same("folder", share.stat(&path("many")).await?.modified, at)?;
    }
    Ok(())
}

async fn read_only(share: &Share) -> Checked {
    let locked = path("seed/locked");
    refused(
        "removing",
        share.remove_file(&locked).await,
        ShareError::ReadOnly,
    )?;
    share.clear_read_only(&locked).await?;
    share.clear_read_only(&locked).await?;
    share.remove_file(&locked).await?;
    refused("gone", share.stat(&locked).await, ShareError::NotFound)?;
    // Whether these are refused is the server's choice, so they are only shown.
    let (from, to) = (path("seed/locked-too"), path("seed/moved"));
    let moved = share.rename_no_replace(&from, &to).await;
    println!("     renaming a read-only file answers {moved:?}");
    let locked = if moved.is_ok() { to } else { from };
    share.write_small(&path("replacement"), b"r").await?;
    let replaced = share.rename_replace(&path("replacement"), &locked).await;
    println!("     replacing a read-only file answers {replaced:?}");
    Ok(())
}

async fn overlapping(share: &Share, bytes: &[u8]) -> Checked {
    let movie = path("movie.mkv");
    let (written, listed, read) = tokio::join!(
        async {
            let mut sent = share
                .upload(&path("beside.mkv"), upload(Verify::ReadBack, false))
                .await?;
            send(&mut sent, bytes).await?;
            sent.finish().await
        },
        async {
            let mut counts = Vec::new();
            for _ in 0..20 {
                counts.push(entries(share, &path("many")).await?.len());
            }
            Ok::<_, ShareError>(counts)
        },
        whole(share, &movie),
    );
    same("upload", written?.size, bytes.len() as u64)?;
    same("listings", listed?, vec![301; 20])?;
    same("read", read? == bytes, true)?;
    share.remove_file(&path("beside.mkv")).await?;
    Ok(())
}

async fn dropped_calls(share: &Share) -> Checked {
    // Each future is polled once, so its request is on the way, then dropped.
    for number in 0..50 {
        let name = path(&format!("many/file {number:03}"));
        let mut stat = Box::pin(share.stat(&name));
        let mut open = Box::pin(share.open_read(&name));
        std::future::poll_fn(|cx| {
            let _ = stat.as_mut().poll(cx);
            let _ = open.as_mut().poll(cx);
            Poll::Ready(())
        })
        .await;
    }
    same("entries", entries(share, &path("many")).await?.len(), 301)
}

/// A frame cap below the server's own sizes.
async fn small_frames(server: &Server, bytes: &[u8]) -> Checked {
    let share = Share::connect(
        Dialer::new(server.to),
        server.target("media"),
        server.credentials(),
        ConnectOptions {
            require_encryption: server.encrypted,
            slow_signing: SlowSigning::Sign,
            max_frame_bytes: MIB as u32,
        },
    )
    .await?;
    let bytes = &bytes[..6 * MIB + 5];
    let dest = path("small-frames");
    let mut sent = share.upload(&dest, upload(Verify::ReadBack, false)).await?;
    // Far over one frame in a single call.
    sent.write(&bytes[..5 * MIB]).await?;
    let checkpoint = sent.checkpoint().await?;
    same("offset", checkpoint.offset, 5 * MIB as u64)?;
    sent.write(&bytes[5 * MIB..]).await?;
    same("size", sent.finish().await?.size, bytes.len() as u64)?;
    same("bytes", whole(&share, &dest).await? == bytes, true)?;
    same("entries", entries(&share, &path("many")).await?.len(), 301)?;
    share.remove_file(&dest).await?;
    Ok(())
}

async fn refusals(server: &Server) -> Checked {
    let connect = |target, credentials, options| {
        Share::connect(Dialer::new(server.to), target, credentials, options)
    };
    refused(
        "wrong password",
        connect(
            server.target("media"),
            Credentials::new("weaver", "not the password", ""),
            ConnectOptions::default(),
        )
        .await,
        ShareError::SignInRefused,
    )?;
    refused(
        "unknown share",
        connect(
            server.target("missing"),
            server.credentials(),
            ConnectOptions::default(),
        )
        .await,
        ShareError::ShareNotFound,
    )
}

async fn shares(server: &Server) -> Checked {
    let names = Share::list_shares(
        Dialer::new(server.to),
        &server.to.ip().to_string(),
        server.to.port(),
        server.credentials(),
    )
    .await?;
    same("names", names, vec!["media".to_owned()])
}

async fn closing(server: &Server) -> Checked {
    let share = server.connect(&Dialer::new(server.to)).await?;
    let other = share.clone_handle();
    share.close().await;
    refused(
        "the other handle",
        other.free_space().await,
        ShareError::ConnectionLost,
    )
}

#[tokio::main]
async fn main() -> ExitCode {
    let [address, password, mode] = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .expect("usage: wire_probe <address:port> <password file> <signed|encrypted>");
    let server = Server {
        to: address.parse().unwrap(),
        password: std::fs::read_to_string(password).unwrap().trim().to_owned(),
        encrypted: match mode.as_str() {
            "signed" => false,
            "encrypted" => true,
            _ => panic!("signed or encrypted"),
        },
    };
    let mut tally = Tally { failed: 0 };
    let dialer = Dialer::new(server.to);
    let share = match server.connect(&dialer).await {
        Ok(share) => share,
        Err(error) => {
            println!("FAIL connect: {error:?}");
            return ExitCode::FAILURE;
        }
    };
    println!("     {:?}", share.capabilities());
    let encrypted = share.capabilities().encrypted;
    tally.note("connect", same("encrypted", encrypted, server.encrypted));

    let bytes = pattern(48 * MIB + 333);
    tally.note("list", listing(&share, &dialer).await);
    tally.note("create_dir and folders", folders(&share).await);
    tally.note("upload", upload_verified(&share, &bytes).await);
    tally.note("resume", resume(&server, &bytes).await);
    tally.note("rename_no_replace", rename_no_replace(&share).await);
    tally.note("rename_replace", rename_replace(&share).await);
    tally.note("hard_link", hard_link(&share, &dialer).await);
    tally.note("server_copy", server_copy(&share, &dialer, &bytes).await);
    let ways = [
        ("place link", Prefer::Link, Placement::Linked, true),
        ("place rename", Prefer::Rename, Placement::Renamed, false),
        (
            "place copy",
            Prefer::Copy,
            Placement::Copied { bytes: 6 },
            true,
        ),
    ];
    for (name, prefer, wanted, stays) in ways {
        tally.note(name, placed(&share, prefer, wanted, stays).await);
    }
    tally.note("read_at", read_ends(&share, &dialer).await);
    tally.note("set_modified", modified(&share).await);
    tally.note("read-only files", read_only(&share).await);
    let space = share.free_space().await.map_err(Wrong::from);
    tally.note(
        "free_space",
        space.and_then(|space| {
            same(
                "sensible",
                space.free_bytes > 0 && space.free_bytes <= space.total_bytes,
                true,
            )
        }),
    );
    tally.note("overlapping calls", overlapping(&share, &bytes).await);
    tally.note("dropped calls", dropped_calls(&share).await);
    tally.note("small frames", small_frames(&server, &bytes).await);
    tally.note("no temporary files", no_partials(&share).await);
    tally.note("list_shares", shares(&server).await);
    tally.note("refused connections", refusals(&server).await);
    tally.note("close", closing(&server).await);
    share.close().await;
    println!("{} failed", tally.failed);
    if tally.failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
