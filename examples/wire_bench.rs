//! Measures one thing against a real server and prints it as one line of JSON.
//!
//! `wire_bench <address:port> <password file> <default|signed|encrypted|guest> <case> [arguments]`
//!
//! | case | arguments |
//! | --- | --- |
//! | `connect` | times |
//! | `read` | path, bytes a read, readers, connections, and the most to read ahead if not the default |
//! | `work-read` | path, bytes a read |
//! | `probe` | path, spots, bytes asked for at each, bytes fetched at least |
//! | `parse` | path, headers: a media file's start and end, then small reads with short gaps between them |
//! | `upload` | path, length, bytes a write, `size` or `readback` |
//! | `sessions-read` | folder, files, bytes a read, sessions |
//! | `sessions-upload` | folder, files, bytes a file, bytes a write, sessions |
//! | `work-write` | path, length, bytes a write, writers, and where each write's bytes come from if not from one buffer for all: a new one that is `lent` or `given` |
//! | `stat` | path, times, at once |
//! | `list` | path |
//! | `small` | new folder, files, bytes a file, at once |
//! | `remove` | folder |
//! | `copy` | from, to, `whole` or `stepped` |
//! | `digest` | bytes (needs no server; the first three are ignored) |
//!
//! It signs in as `rig` to the share `media`, as `testing/samba` sets them up,
//! or with `guest` as a guest to the share `public`, where nothing is protected.
//! `SMB_SHARE_USER` and `SMB_SHARE_NAME` give another user and share.
//! The `sessions-` cases share the files `0`, `1` and so on in a folder out
//! among sessions with a connection each, so the bytes moved are the same
//! however many sessions there are.
//! `frames` are messages sent; `turns` are those sent when no answer was
//! awaited, so on a network each costs at least one round trip. With
//! encryption, `turns` is too high when requests overlap: an answer that only
//! says to wait cannot be told from a real one. Nor can it when it comes with
//! the answers to a message's other requests, as after `small`'s writes. `cpu_ms` is of
//! this process as `ps` has it, to 10 ms. `BENCH_WORKERS` sets the runtime's
//! threads. `default` leaves it to the crate how the connection is protected.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use smb_share::{
    ConnectOptions, Credentials, DialRefused, Halves, NamePolicy, ReadAhead, ReadHandle, Share,
    ShareDial, SharePath, ShareTarget, SlowSigning, Stream, UploadOptions, Verify, WorkOpen,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// What is asked of the connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Protect {
    /// Whatever the crate makes of the server.
    Default,
    Signed,
    Encrypted,
    /// Signed in as a guest, who has no key to protect anything with.
    Guest,
}

/// What went over every connection.
#[derive(Default)]
struct Counts {
    frames: AtomicU64,
    answers: AtomicU64,
    turns: AtomicU64,
    most_awaited: AtomicU64,
    bytes_out: AtomicU64,
    bytes_in: AtomicU64,
    writes: AtomicU64,
    reads: AtomicU64,
    /// Requests by command. Encrypted ones cannot be told apart.
    commands: Mutex<BTreeMap<&'static str, u64>>,
}

impl Counts {
    fn totals(&self) -> [u64; 7] {
        [
            &self.frames,
            &self.answers,
            &self.turns,
            &self.bytes_out,
            &self.bytes_in,
            &self.writes,
            &self.reads,
        ]
        .map(|count| count.load(Ordering::SeqCst))
    }
}

fn command_name(command: u16) -> &'static str {
    const NAMES: [&str; 19] = [
        "negotiate",
        "session_setup",
        "logoff",
        "tree_connect",
        "tree_disconnect",
        "create",
        "close",
        "flush",
        "read",
        "write",
        "lock",
        "ioctl",
        "cancel",
        "echo",
        "query_directory",
        "change_notify",
        "query_info",
        "set_info",
        "oplock_break",
    ];
    NAMES.get(usize::from(command)).copied().unwrap_or("other")
}

/// Follows length-prefixed frames through a stream of bytes.
#[derive(Default)]
struct Frames {
    length: Vec<u8>,
    /// The start of the current message header.
    head: Vec<u8>,
    /// Bytes to pass over before the next message header of the frame.
    skip: usize,
    body_left: usize,
}

const HEAD: usize = 24;

/// `STATUS_PENDING`, as it is on the wire.
const PENDING: [u8; 4] = 0x0000_0103_u32.to_le_bytes();

impl Frames {
    /// Calls `frame` at each frame's start, and `request` for each message
    /// header in it.
    fn follow(
        &mut self,
        mut bytes: &[u8],
        mut frame: impl FnMut(),
        mut request: impl FnMut(&[u8]),
    ) {
        while !bytes.is_empty() {
            if self.body_left == 0 {
                self.length.push(bytes[0]);
                bytes = &bytes[1..];
                if let [_, high, middle, low] = self.length[..] {
                    self.body_left = u32::from_be_bytes([0, high, middle, low]) as usize;
                    self.length.clear();
                    self.head.clear();
                    self.skip = 0;
                    frame();
                }
                continue;
            }
            let here = bytes.len().min(self.body_left);
            let step = if self.skip > 0 {
                let step = here.min(self.skip);
                self.skip -= step;
                step
            } else {
                let step = here.min(HEAD - self.head.len());
                self.head.extend_from_slice(&bytes[..step]);
                if self.head.len() == HEAD {
                    request(&self.head);
                    let next = u32::from_le_bytes(self.head[20..24].try_into().unwrap()) as usize;
                    let plain = self.head.starts_with(b"\xFESMB");
                    self.skip = if plain && next > HEAD {
                        next - HEAD
                    } else {
                        usize::MAX
                    };
                    self.head.clear();
                }
                step
            };
            self.body_left -= step;
            bytes = &bytes[step..];
        }
    }
}

struct CountedRead {
    stream: OwnedReadHalf,
    counts: Arc<Counts>,
    back: Frames,
}

struct CountedWrite {
    stream: OwnedWriteHalf,
    counts: Arc<Counts>,
    out: Frames,
}

impl AsyncRead for CountedRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        if read.is_ready() {
            let Self { counts, back, .. } = &mut *self;
            let new = &buf.filled()[before..];
            counts.reads.fetch_add(1, Ordering::SeqCst);
            counts
                .bytes_in
                .fetch_add(new.len() as u64, Ordering::SeqCst);
            back.follow(
                new,
                || {
                    counts.answers.fetch_add(1, Ordering::SeqCst);
                },
                |head| {
                    // The real answer is still to come.
                    if head.starts_with(b"\xFESMB") && head[8..12] == PENDING {
                        counts.answers.fetch_sub(1, Ordering::SeqCst);
                    }
                },
            );
        }
        read
    }
}

impl CountedWrite {
    /// Counts one write that took the first `count` bytes of `bufs`.
    fn wrote(&mut self, bufs: &[IoSlice<'_>], count: usize) {
        let Self { counts, out, .. } = self;
        counts.writes.fetch_add(1, Ordering::SeqCst);
        counts.bytes_out.fetch_add(count as u64, Ordering::SeqCst);
        let mut left = count;
        for buf in bufs {
            let taken = buf.len().min(left);
            left -= taken;
            out.follow(
                &buf[..taken],
                || {
                    let sent = counts.frames.fetch_add(1, Ordering::SeqCst);
                    let awaited = sent.saturating_sub(counts.answers.load(Ordering::SeqCst));
                    if awaited == 0 {
                        counts.turns.fetch_add(1, Ordering::SeqCst);
                    }
                    counts.most_awaited.fetch_max(awaited + 1, Ordering::SeqCst);
                },
                |head| {
                    let name = if head.starts_with(b"\xFESMB") {
                        command_name(u16::from_le_bytes([head[12], head[13]]))
                    } else {
                        "encrypted"
                    };
                    *counts.commands.lock().unwrap().entry(name).or_default() += 1;
                },
            );
        }
    }
}

impl AsyncWrite for CountedWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(count)) = &written {
            self.wrote(&[IoSlice::new(buf)], *count);
        }
        written
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(count)) = &written {
            self.wrote(bufs, *count);
        }
        written
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct Dialer {
    to: SocketAddr,
    counts: Arc<Counts>,
}

#[async_trait]
impl ShareDial for Dialer {
    async fn dial(&self, target: &ShareTarget) -> Result<Box<dyn Stream>, DialRefused> {
        let Halves { read, write } = self.dial_halves(target).await?;
        Ok(Box::new(tokio::io::join(read, write)))
    }

    async fn dial_halves(&self, _target: &ShareTarget) -> Result<Halves, DialRefused> {
        let stream = TcpStream::connect(self.to)
            .await
            .map_err(|_| DialRefused::Unreachable)?;
        stream.set_nodelay(true).unwrap();
        let (read, write) = stream.into_split();
        Ok(Halves {
            read: Box::new(CountedRead {
                stream: read,
                counts: Arc::clone(&self.counts),
                back: Frames::default(),
            }),
            write: Box::new(CountedWrite {
                stream: write,
                counts: Arc::clone(&self.counts),
                out: Frames::default(),
            }),
        })
    }
}

fn setting_or(name: &str, usual: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| usual.to_owned())
}

/// How to reach the server, and what was sent to it.
struct Rig {
    to: SocketAddr,
    password: String,
    protection: Protect,
    counts: Arc<Counts>,
}

impl Rig {
    async fn connect(&self) -> Share {
        let dialer = Dialer {
            to: self.to,
            counts: Arc::clone(&self.counts),
        };
        let (share, user) = match self.protection {
            Protect::Guest => ("public", Credentials::without_password("Guest")),
            _ => (
                "media",
                Credentials::new(
                    &setting_or("SMB_SHARE_USER", "rig"),
                    self.password.clone(),
                    "",
                ),
            ),
        };
        let share = setting_or("SMB_SHARE_NAME", share);
        let target = ShareTarget {
            host: self.to.ip().to_string(),
            port: self.to.port(),
            share,
        };
        let options = ConnectOptions {
            require_encryption: self.protection == Protect::Encrypted,
            slow_signing: match self.protection {
                Protect::Default => SlowSigning::EncryptInstead,
                Protect::Signed | Protect::Encrypted | Protect::Guest => SlowSigning::Sign,
            },
            max_frame_bytes: 16 * 1024 * 1024,
        };
        Share::connect(Arc::new(dialer), target, user, options)
            .await
            .unwrap()
    }

    /// Runs `work`, which returns the bytes it moved, and prints what it took.
    async fn measure(&self, name: &str, times: u64, work: impl Future<Output = u64>) {
        let before = self.counts.totals();
        self.counts.commands.lock().unwrap().clear();
        self.counts.most_awaited.store(0, Ordering::SeqCst);
        let cpu = cpu_time();
        let start = Instant::now();
        let moved = work.await;
        let wall = start.elapsed();
        let cpu = cpu_time().saturating_sub(cpu);
        let mut after = self.counts.totals();
        for (after, before) in after.iter_mut().zip(before) {
            *after -= before;
        }
        let [frames, _, turns, bytes_out, bytes_in, writes, reads] = after;
        let commands: Vec<String> = (self.counts.commands.lock().unwrap().iter())
            .map(|(name, count)| format!("\"{name}\":{count}"))
            .collect();
        println!(
            "{{\"case\":\"{name}\",\"times\":{times},\"bytes\":{moved},\"wall_ms\":{:.2},\
             \"mb_s\":{:.1},\"cpu_ms\":{},\"frames\":{frames},\"turns\":{turns},\
             \"most_awaited\":{},\"bytes_out\":{bytes_out},\"bytes_in\":{bytes_in},\
             \"socket_writes\":{writes},\"socket_reads\":{reads},\"commands\":{{{}}}}}",
            wall.as_secs_f64() * 1e3,
            moved as f64 / 1e6 / wall.as_secs_f64(),
            cpu.as_millis(),
            self.counts.most_awaited.load(Ordering::SeqCst),
            commands.join(","),
        );
    }
}

/// The processor time this process has used, user and system.
fn cpu_time() -> Duration {
    let pid = std::process::id().to_string();
    let out = Command::new("ps")
        .args(["-o", "time=", "-p", &pid])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let seconds = text.trim().split(':').fold(0.0, |total, part| {
        total * 60.0 + part.parse::<f64>().unwrap()
    });
    Duration::from_secs_f64(seconds)
}

fn path(text: &str) -> SharePath {
    SharePath::parse(text, NamePolicy::Refuse).unwrap()
}

/// Bytes that do not repeat within a block or compress.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// Runs `one` for every number below `count`, `at_once` at a time.
async fn each<F>(count: u64, at_once: u64, one: impl Fn(u64) -> F + Clone + Send + 'static)
where
    F: Future<Output = ()> + Send,
{
    let next = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..at_once {
        let next = Arc::clone(&next);
        let one = one.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let number = next.fetch_add(1, Ordering::SeqCst);
                if number >= count {
                    return;
                }
                one(number).await;
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

async fn read(rig: &Rig, from: &str, piece: u32, readers: u64, connections: u64, ahead: ReadAhead) {
    let mut files = Vec::new();
    for _ in 0..connections {
        let share = rig.connect().await;
        for _ in 0..readers {
            files.push(share.open_read_with(&path(from), ahead).await.unwrap());
        }
    }
    let size = files[0].size();
    let pieces = size.div_ceil(u64::from(piece));
    let files: Arc<Vec<Mutex<Option<ReadHandle>>>> = Arc::new(
        files
            .into_iter()
            .map(|file| Mutex::new(Some(file)))
            .collect(),
    );
    let name = format!("read piece={piece} readers={readers} connections={connections}");
    rig.measure(&name, pieces, async {
        let next = Arc::new(AtomicU64::new(0));
        let mut tasks = Vec::new();
        for number in 0..files.len() {
            let file = files[number].lock().unwrap().take().unwrap();
            let next = Arc::clone(&next);
            tasks.push(tokio::spawn(async move {
                let mut got = 0;
                loop {
                    let at = next.fetch_add(1, Ordering::SeqCst) * u64::from(piece);
                    if at >= size {
                        return got;
                    }
                    got += file.read_at(at, piece).await.unwrap().len() as u64;
                }
            }));
        }
        let mut got = 0;
        for task in tasks {
            got += task.await.unwrap();
        }
        got
    })
    .await;
}

async fn work_read(rig: &Rig, from: &str, piece: usize) {
    let share = rig.connect().await;
    let file = share
        .open_work(&path(from), WorkOpen::Existing)
        .await
        .unwrap();
    let size = file.len().await.unwrap();
    let mut buffer = vec![0; piece];
    rig.measure(
        &format!("work-read piece={piece}"),
        size.div_ceil(piece as u64),
        async {
            let mut at = 0;
            while at < size {
                at += file.read_at(at, &mut buffer).await.unwrap() as u64;
            }
            at
        },
    )
    .await;
}

/// Reads as a caller with one read-ahead buffer does: a spot in the buffer
/// costs nothing, any other fetches at least `fetch` bytes.
async fn probe(rig: &Rig, from: &str, spots: u64, asked: u32, fetch: u32) {
    let share = rig.connect().await;
    let name = format!("probe spots={spots} asked={asked} fetch={fetch}");
    rig.measure(&name, spots, async {
        let file = share.open_read(&path(from)).await.unwrap();
        let mut got = 0;
        for spot in 0..spots {
            // Spread over the file, never in order.
            let at = file.size() / spots * (spot * 61 % spots);
            got += file.read_at(at, asked.max(fetch)).await.unwrap().len() as u64;
        }
        file.close().await;
        got
    })
    .await;
}

/// Reads as one that looks for the parts of a media file does: its start, its
/// end, its start again, and then 4 KiB at each of `headers` places a little
/// further on every time.
async fn parse(rig: &Rig, from: &str, headers: u64) {
    const ENDS: u32 = 64 * 1024;
    const HEADER: u32 = 4 * 1024;
    let share = rig.connect().await;
    let file = share.open_read(&path(from)).await.unwrap();
    let mut calls = vec![(0, ENDS), (file.size() - u64::from(ENDS), ENDS), (0, ENDS)];
    let mut at = file.size() / 2;
    for header in 0..headers {
        calls.push((at, HEADER));
        at += u64::from(HEADER) + 1024 + header * 1237 % 6000;
    }
    let name = format!("parse headers={headers}");
    rig.measure(&name, calls.len() as u64, async {
        let mut got = 0;
        for (offset, len) in calls {
            got += file.read_at(offset, len).await.unwrap().len() as u64;
        }
        got
    })
    .await;
    file.close().await;
}

async fn upload(rig: &Rig, to: &str, length: u64, piece: usize, verify: Verify) {
    let share = rig.connect().await;
    let bytes = noise(piece);
    let name = format!("upload piece={piece} verify={verify:?}");
    rig.measure(&name, length.div_ceil(piece as u64), async {
        let options = UploadOptions {
            verify,
            modified: None,
            replace: true,
        };
        let start = Instant::now();
        let mut upload = share.upload(&path(to), options).await.unwrap();
        let mut left = length;
        while left > 0 {
            let step = left.min(piece as u64);
            upload.write(&bytes[..step as usize]).await.unwrap();
            left -= step;
        }
        let written = start.elapsed();
        let size = upload.finish().await.unwrap().size;
        eprintln!(
            "written after {written:?}, finished after {:?}",
            start.elapsed()
        );
        size
    })
    .await;
}

/// Runs `one` on a session of its own for each of `sessions`, with that
/// session's share of the files, and returns the bytes they moved.
async fn on_sessions<F>(
    rig: &Rig,
    name: &str,
    files: u64,
    sessions: u64,
    one: impl Fn(Share, Vec<u64>) -> F,
) where
    F: Future<Output = u64> + Send + 'static,
{
    let mut shares = Vec::new();
    for _ in 0..sessions {
        shares.push(rig.connect().await);
    }
    eprintln!("{:?}", shares[0].capabilities());
    rig.measure(name, files, async {
        let mut tasks = Vec::new();
        for (first, share) in (0..).zip(shares) {
            let own = (first..files).step_by(sessions as usize).collect();
            tasks.push(tokio::spawn(one(share, own)));
        }
        let mut moved = 0;
        for task in tasks {
            moved += task.await.unwrap();
        }
        moved
    })
    .await;
}

async fn sessions_read(rig: &Rig, folder: &str, files: u64, piece: u32, sessions: u64) {
    let name = format!("sessions-read piece={piece} sessions={sessions}");
    on_sessions(rig, &name, files, sessions, |share, own| {
        let folder = folder.to_owned();
        async move {
            let mut moved = 0;
            for number in own {
                let from = path(&format!("{folder}/{number}"));
                let file = share.open_read(&from).await.unwrap();
                let mut at = 0;
                while at < file.size() {
                    at += file.read_at(at, piece).await.unwrap().len() as u64;
                }
                file.close().await;
                moved += at;
            }
            moved
        }
    })
    .await;
}

async fn sessions_upload(
    rig: &Rig,
    folder: &str,
    files: u64,
    length: u64,
    piece: usize,
    sessions: u64,
) {
    let bytes = Arc::new(noise(piece));
    let name = format!("sessions-upload piece={piece} sessions={sessions}");
    on_sessions(rig, &name, files, sessions, |share, own| {
        let (folder, bytes) = (folder.to_owned(), Arc::clone(&bytes));
        async move {
            let mut moved = 0;
            for number in own {
                let options = UploadOptions {
                    verify: Verify::SizeOnly,
                    modified: None,
                    replace: true,
                };
                let to = path(&format!("{folder}/{number}"));
                let mut upload = share.upload(&to, options).await.unwrap();
                let mut left = length;
                while left > 0 {
                    let step = left.min(bytes.len() as u64);
                    upload.write(&bytes[..step as usize]).await.unwrap();
                    left -= step;
                }
                moved += upload.finish().await.unwrap().size;
            }
            moved
        }
    })
    .await;
}

/// Where the bytes of a write to a work file come from.
#[derive(Clone, Copy, Debug)]
enum Buffer {
    /// One buffer, lent to every write.
    Shared,
    /// A new one for each write, as when one is filled from a download.
    Lent,
    Given,
}

async fn work_write(rig: &Rig, to: &str, length: u64, piece: usize, writers: u64, buffer: Buffer) {
    let share = rig.connect().await;
    let file = Arc::new(
        share
            .open_work(&path(to), WorkOpen::CreateNew)
            .await
            .unwrap(),
    );
    let bytes = Arc::new(noise(piece));
    let pieces = length / piece as u64;
    let name = format!("work-write piece={piece} writers={writers} buffer={buffer:?}");
    rig.measure(&name, pieces, async {
        let shared = Arc::clone(&file);
        each(pieces, writers, move |number| {
            let (file, bytes) = (Arc::clone(&shared), Arc::clone(&bytes));
            async move {
                let at = number * bytes.len() as u64;
                match buffer {
                    Buffer::Shared => file.write_at(at, &bytes).await,
                    Buffer::Lent => file.write_at(at, &bytes.to_vec()).await,
                    Buffer::Given => file.write_vec_at(at, bytes.to_vec()).await,
                }
                .unwrap()
            }
        })
        .await;
        file.flush().await.unwrap();
        pieces * piece as u64
    })
    .await;
}

async fn stat(rig: &Rig, of: &str, times: u64, at_once: u64) {
    let share = Arc::new(rig.connect().await);
    let of = path(of);
    rig.measure(&format!("stat at_once={at_once}"), times, async {
        each(times, at_once, move |_| {
            let (share, of) = (Arc::clone(&share), of.clone());
            async move {
                share.stat(&of).await.unwrap();
            }
        })
        .await;
        0
    })
    .await;
}

async fn list(rig: &Rig, folder: &str) {
    let share = rig.connect().await;
    let entries = AtomicU64::new(0);
    rig.measure("list", 1, async {
        let mut listing = share.list(&path(folder)).await.unwrap();
        while let Some(batch) = listing.next_batch().await.unwrap() {
            entries.fetch_add(batch.len() as u64, Ordering::SeqCst);
        }
        0
    })
    .await;
    eprintln!("{} entries", entries.into_inner());
}

#[derive(Clone, Copy, Debug)]
enum Small {
    Write,
    ReadSmall,
    Link,
    Rename,
    RemoveLink,
}

async fn small(rig: &Rig, folder: &str, files: u64, bytes: usize, at_once: u64) {
    let share = Arc::new(rig.connect().await);
    share.create_dir_all(&path(folder)).await.unwrap();
    let content = Arc::new(noise(bytes));
    let folder: Arc<str> = folder.into();
    for step in [
        Small::Write,
        Small::ReadSmall,
        Small::Link,
        Small::Rename,
        Small::RemoveLink,
    ] {
        let (share, content, folder) = (
            Arc::clone(&share),
            Arc::clone(&content),
            Arc::clone(&folder),
        );
        let moved = match step {
            Small::Write | Small::ReadSmall => files * bytes as u64,
            _ => 0,
        };
        rig.measure(&format!("small {step:?} at_once={at_once}"), files, async {
            each(files, at_once, move |number| {
                let (share, content) = (Arc::clone(&share), Arc::clone(&content));
                let name = |kind: &str| path(&format!("{folder}/{kind}-{number:05}"));
                let (file, link, moved) = (name("file"), name("link"), name("moved"));
                async move {
                    match step {
                        Small::Write => share.write_small(&file, &content).await.unwrap(),
                        Small::ReadSmall => {
                            let cap = u32::try_from(content.len()).unwrap();
                            let found = share.read_small(&file, cap).await.unwrap();
                            assert_eq!(found, *content);
                        }
                        Small::Link => share.hard_link(&file, &link).await.unwrap(),
                        Small::Rename => share.rename_no_replace(&link, &moved).await.unwrap(),
                        Small::RemoveLink => share.remove_file(&moved).await.unwrap(),
                    }
                }
            })
            .await;
            moved
        })
        .await;
    }
}

async fn copy(rig: &Rig, from: &str, to: &str, stepped: bool) {
    let share = rig.connect().await;
    let (from, to) = (path(from), path(to));
    rig.measure(&format!("copy stepped={stepped}"), 1, async {
        if !stepped {
            return share.server_copy(&from, &to).await.unwrap();
        }
        let mut copy = share.start_server_copy(&from, &to).await.unwrap();
        while !copy.step().await.unwrap().complete {}
        copy.finish().await.unwrap()
    })
    .await;
    share.remove_file(&to).await.unwrap();
}

async fn run(case: &str, rig: &Rig, arguments: &[String]) {
    let text = |at: usize| arguments[at].as_str();
    let number = |at: usize| arguments[at].parse::<u64>().unwrap();
    let small_number = |at: usize| arguments[at].parse::<u32>().unwrap();
    match case {
        "connect" => {
            let times = number(0);
            rig.measure("connect", times, async {
                for _ in 0..times {
                    rig.connect().await.close().await;
                }
                0
            })
            .await;
            let share = rig.connect().await;
            eprintln!("{:?}", share.capabilities());
        }
        "read" => {
            let ahead = match arguments.get(4) {
                None => ReadAhead::default(),
                Some(_) => ReadAhead::Sequential {
                    limit: small_number(4),
                },
            };
            read(rig, text(0), small_number(1), number(2), number(3), ahead).await;
        }
        "work-read" => work_read(rig, text(0), small_number(1) as usize).await,
        "probe" => probe(rig, text(0), number(1), small_number(2), small_number(3)).await,
        "parse" => parse(rig, text(0), number(1)).await,
        "upload" => {
            let verify = match text(3) {
                "size" => Verify::SizeOnly,
                "readback" => Verify::ReadBack,
                other => panic!("no such check: {other}"),
            };
            upload(rig, text(0), number(1), small_number(2) as usize, verify).await;
        }
        "sessions-read" => {
            sessions_read(rig, text(0), number(1), small_number(2), number(3)).await;
        }
        "sessions-upload" => {
            let piece = small_number(3) as usize;
            sessions_upload(rig, text(0), number(1), number(2), piece, number(4)).await;
        }
        "work-write" => {
            let buffer = match arguments.get(4).map(String::as_str) {
                None => Buffer::Shared,
                Some("lent") => Buffer::Lent,
                Some("given") => Buffer::Given,
                Some(other) => panic!("no such buffer: {other}"),
            };
            let piece = small_number(2) as usize;
            work_write(rig, text(0), number(1), piece, number(3), buffer).await;
        }
        "stat" => stat(rig, text(0), number(1), number(2)).await,
        "list" => list(rig, text(0)).await,
        "small" => small(rig, text(0), number(1), small_number(2) as usize, number(3)).await,
        "remove" => {
            let share = rig.connect().await;
            rig.measure("remove", 1, async {
                share.remove_dir_all(&path(text(0))).await.unwrap();
                0
            })
            .await;
        }
        "copy" => copy(rig, text(0), text(1), text(2) == "stepped").await,
        "digest" => {
            let bytes = noise(1024 * 1024);
            let length = number(0);
            rig.measure("digest", 1, async {
                let mut crc = crc_turbo::Digest::new(crc_turbo::CrcAlgorithm::Crc64Nvme);
                for _ in 0..length / bytes.len() as u64 {
                    crc.update(&bytes);
                }
                std::hint::black_box(crc.finalize());
                length
            })
            .await;
        }
        other => panic!("no such case: {other}"),
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [to, password, protection, case, rest @ ..] = arguments.as_slice() else {
        panic!(
            "wire_bench <address:port> <password file> <default|signed|encrypted|guest> <case> [arguments]"
        );
    };
    let rig = Rig {
        to: to.parse().unwrap(),
        password: std::fs::read_to_string(password).unwrap().trim().to_owned(),
        protection: match protection.as_str() {
            "default" => Protect::Default,
            "signed" => Protect::Signed,
            "encrypted" => Protect::Encrypted,
            "guest" => Protect::Guest,
            other => panic!("no such protection: {other}"),
        },
        counts: Arc::default(),
    };
    let workers = std::env::var("BENCH_WORKERS").map_or(2, |count| count.parse().unwrap());
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .unwrap()
        .block_on(run(case, &rig, rest));
}
