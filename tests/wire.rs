//! The behaviour of a share, against the Samba servers in `testing/samba` or a server that is
//! there already, for which `testing/external` has a script.
//!
//! Every test is ignored unless asked for, and needs a server that `up.sh` starts. `test.sh` runs
//! them against one, as this does:
//!
//! ```text
//! SMB_SHARE_ADDR=127.0.0.1:14460 SMB_SHARE_PASS_FILE=<file> \
//! SMB_SHARE_DIALECT=3.1.1 SMB_SHARE_ENCRYPTION=offered SMB_SHARE_SIGNING=slow \
//! SMB_SHARE_GUESTS=no SMB_SHARE_ANONYMOUS=no-share \
//!   cargo test --locked --test wire -- --ignored --nocapture
//! ```
//!
//! Another server's account and shares are not those of `testing/samba`. These name them:
//! `SMB_SHARE_USER`, `SMB_SHARE_NAME` (written to), `SMB_SHARE_LOCKED` (read only, and empty),
//! `SMB_SHARE_NAMES` (a share, or a folder on one, with the files `seed.sh` puts in `names`) and
//! `SMB_SHARE_LISTED` (every share that is no secret, with commas between them).
//!
//! Lines that start with `VERIFY` say what the server should hold; `verify.sh` checks them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod scenarios;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use aws_lc_rs::digest::{SHA256, digest};
use scenarios::{
    PLAIN, READ_BACK, at, entries, every_call_says_the_connection_is_lost, names, path, pattern,
    read_all, released, resume_and_finish, upload_to_checkpoint,
};
use smb_share::{
    ConnectOptions, CopyAbort, Credentials, DialRefused, Dialect, EntryKind, Protection,
    ProtectionCause, Share, ShareDial, ShareError, SharePath, ShareTarget, SignIn, SlowSigning,
    Stream, WorkOpen,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

fn setting(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} is not set: see the top of tests/wire.rs"))
}

/// A setting that is what `testing/samba` has unless it is given.
fn setting_or(key: &str, samba: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| samba.to_owned())
}

fn user() -> String {
    setting_or("SMB_SHARE_USER", "rig")
}

/// The share the tests write to.
fn main_share() -> String {
    setting_or("SMB_SHARE_NAME", "media")
}

fn address() -> SocketAddr {
    setting("SMB_SHARE_ADDR")
        .parse()
        .expect("SMB_SHARE_ADDR must be an address and port")
}

fn password() -> String {
    std::fs::read_to_string(setting("SMB_SHARE_PASS_FILE"))
        .expect("SMB_SHARE_PASS_FILE must name a readable file")
        .trim()
        .to_owned()
}

/// What the server does about encryption.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Encryption {
    Off,
    /// Only when the client asks.
    Offered,
    /// Whether the client asks or not.
    Always,
    /// As offered, and the share the tests write to is encrypted whether the client asks or not.
    Share,
}

fn encryption() -> Encryption {
    match setting("SMB_SHARE_ENCRYPTION").as_str() {
        "off" => Encryption::Off,
        "offered" => Encryption::Offered,
        "always" => Encryption::Always,
        "share" => Encryption::Share,
        other => panic!("SMB_SHARE_ENCRYPTION is {other}, not off, offered, always or share"),
    }
}

/// Whether the server signs with AES-GMAC, which costs no more than encrypting.
fn signs_fast() -> bool {
    match setting("SMB_SHARE_SIGNING").as_str() {
        "fast" => true,
        "slow" => false,
        other => panic!("SMB_SHARE_SIGNING is {other}, not fast or slow"),
    }
}

/// The one dialect the server and the crate should agree on.
fn dialect() -> Dialect {
    match setting("SMB_SHARE_DIALECT").as_str() {
        "2.1" => Dialect::Smb2_1,
        "3.0" => Dialect::Smb3_0,
        "3.0.2" => Dialect::Smb3_0_2,
        "3.1.1" => Dialect::Smb3_1_1,
        other => panic!("SMB_SHARE_DIALECT is {other}, not 2.1, 3.0, 3.0.2 or 3.1.1"),
    }
}

/// Whether the server lets guests in, and has the share `public` for them.
fn guests() -> bool {
    match setting("SMB_SHARE_GUESTS").as_str() {
        "yes" => true,
        "no" => false,
        other => panic!("SMB_SHARE_GUESTS is {other}, not yes or no"),
    }
}

/// What a client gets that signs in as nobody and asks for the share `public`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Anonymous {
    LetIn,
    /// A session, and no such share.
    NoShare,
    NoSession,
    /// A session, and answers it has no key to read.
    Encrypted,
}

fn anonymous() -> Anonymous {
    match setting("SMB_SHARE_ANONYMOUS").as_str() {
        "let-in" => Anonymous::LetIn,
        "no-share" => Anonymous::NoShare,
        "no-session" => Anonymous::NoSession,
        "encrypted" => Anonymous::Encrypted,
        other => {
            panic!("SMB_SHARE_ANONYMOUS is {other}, not let-in, no-share, no-session or encrypted")
        }
    }
}

/// Whether the server encrypts a connection that does not ask for it.
fn encrypted() -> bool {
    match encryption() {
        Encryption::Off | Encryption::Offered | Encryption::Share => false,
        Encryption::Always => true,
    }
}

/// What a connection has that insists on nothing.
fn by_default() -> (Protection, ProtectionCause) {
    match encryption() {
        Encryption::Always | Encryption::Share => {
            (Protection::Encrypted, ProtectionCause::ServerRequired)
        }
        Encryption::Offered if dialect() == Dialect::Smb3_1_1 && !signs_fast() => {
            (Protection::Encrypted, ProtectionCause::SlowSigning)
        }
        Encryption::Offered | Encryption::Off => {
            (Protection::Signed, ProtectionCause::NothingMoreAsked)
        }
    }
}

fn credentials() -> Credentials {
    Credentials::new(user(), password(), "")
}

fn target(share: &str) -> ShareTarget {
    let address = address();
    ShareTarget {
        host: address.ip().to_string(),
        port: address.port(),
        share: share.to_owned(),
    }
}

fn options(require_encryption: bool) -> ConnectOptions {
    ConnectOptions {
        require_encryption,
        slow_signing: SlowSigning::default(),
        max_frame_bytes: 16 * 1024 * 1024,
    }
}

/// Cuts a connection at the moment a test chooses.
#[derive(Default)]
struct Switch {
    cut: AtomicBool,
    reader: Mutex<Option<Waker>>,
}

impl Switch {
    fn cut(&self) {
        self.cut.store(true, Ordering::SeqCst);
        if let Some(reader) = self.reader.lock().unwrap().take() {
            reader.wake();
        }
    }

    fn is_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }
}

struct Wire {
    tcp: TcpStream,
    switch: Arc<Switch>,
    sent: Option<Sent>,
}

/// Everything a connection sent.
type Sent = Arc<Mutex<Vec<u8>>>;

/// What every request after the sign-in has. They must all have the same, but for the one that
/// opens a share that encrypts by itself: only its answer says so, and it goes out signed.
fn protection(sent: &Sent) -> Protection {
    const NEGOTIATE: u16 = 0;
    const SESSION_SETUP: u16 = 1;
    const TREE_CONNECT: u16 = 3;
    const SIGNED: u32 = 0x0000_0008;

    let sent = sent.lock().unwrap();
    let mut rest = sent.as_slice();
    let mut found = None;
    while let Some((length, after)) = rest.split_first_chunk::<4>() {
        let length = u32::from_be_bytes(*length) as usize;
        let (frame, after) = after.split_at(length);
        rest = after;
        let this = match &frame[..4] {
            b"\xFDSMB" => Protection::Encrypted,
            b"\xFESMB" => {
                let command = u16::from_le_bytes(frame[12..14].try_into().unwrap());
                let flags = u32::from_le_bytes(frame[16..20].try_into().unwrap());
                match command {
                    NEGOTIATE | SESSION_SETUP => continue,
                    TREE_CONNECT if encryption() == Encryption::Share && flags & SIGNED != 0 => {
                        continue;
                    }
                    _ if flags & SIGNED != 0 => Protection::Signed,
                    _ => Protection::Unprotected,
                }
            }
            other => panic!("a frame begins with {other:02x?}"),
        };
        assert_eq!(*found.get_or_insert(this), this, "requests differ");
    }
    found.expect("a request after the sign-in")
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        *self.switch.reader.lock().unwrap() = Some(cx.waker().clone());
        if self.switch.is_cut() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.switch.is_cut() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let written = std::task::ready!(Pin::new(&mut self.tcp).poll_write(cx, buf))?;
        if let Some(sent) = &self.sent {
            sent.lock().unwrap().extend_from_slice(&buf[..written]);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// Dials the address the test was given, and only that.
#[derive(Default)]
struct Dial {
    switch: Arc<Switch>,
    sent: Option<Sent>,
}

#[async_trait]
impl ShareDial for Dial {
    async fn dial(&self, target: &ShareTarget) -> Result<Box<dyn Stream>, DialRefused> {
        let address = address();
        assert_eq!(target.host, address.ip().to_string());
        assert_eq!(target.port, address.port());
        let tcp = TcpStream::connect(address)
            .await
            .map_err(|_| DialRefused::Unreachable)?;
        tcp.set_nodelay(true)
            .map_err(|_| DialRefused::Unreachable)?;
        Ok(Box::new(Wire {
            tcp,
            switch: Arc::clone(&self.switch),
            sent: self.sent.clone(),
        }))
    }
}

async fn connect_to(share: &str) -> Share {
    Share::connect(
        Arc::new(Dial::default()),
        target(share),
        credentials(),
        options(encrypted()),
    )
    .await
    .expect("connect")
}

async fn connect() -> Share {
    connect_to(&main_share()).await
}

async fn connect_with_switch() -> (Share, Arc<Switch>) {
    let switch = Arc::new(Switch::default());
    let share = Share::connect(
        Arc::new(Dial {
            switch: Arc::clone(&switch),
            sent: None,
        }),
        target(&main_share()),
        credentials(),
        options(encrypted()),
    )
    .await
    .expect("connect");
    (share, switch)
}

/// Connects, and keeps what is sent for `protection`.
async fn connect_as(
    share: &str,
    credentials: Credentials,
    options: ConnectOptions,
) -> Result<(Share, Sent), ShareError> {
    let sent = Sent::default();
    let dial = Dial {
        switch: Arc::default(),
        sent: Some(Arc::clone(&sent)),
    };
    let share = Share::connect(Arc::new(dial), target(share), credentials, options).await?;
    Ok((share, sent))
}

/// A folder no other test and no earlier run has.
async fn own_folder(share: &Share, test: &str) -> SharePath {
    for number in 0.. {
        let dir = path(&format!("{test}-{number}"));
        match share.create_dir(&dir).await {
            Ok(()) => return dir,
            Err(ShareError::AlreadyExists) => {}
            Err(error) => panic!("cannot create {dir}: {error}"),
        }
    }
    unreachable!("the numbers do not end")
}

fn verify_bytes(file: &SharePath, bytes: &[u8]) {
    let hash: String = digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!("VERIFY sha256 {hash} {file}");
}

fn verify_links(file: &SharePath, count: u64) {
    println!("VERIFY links {count} {file}");
}

fn verify_inode(file: &SharePath, inode: u64) {
    println!("VERIFY inode {inode} {file}");
}

/// One test per scenario that needs only a share and an empty folder.
macro_rules! scenarios {
    ($($name:ident $(($($extra:expr),+))?;)+) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "needs a server"]
        async fn $name() {
            let share = connect().await;
            let dir = own_folder(&share, stringify!($name)).await;
            scenarios::$name(&share, &dir $($(, $extra)+)?).await;
            share.close().await;
        }
    )+};
}

scenarios! {
    create_dir_is_exclusive;
    create_dir_all_makes_what_is_missing;
    an_upload_appears_only_when_finished;
    an_empty_upload_is_an_empty_file;
    finish_never_overwrites;
    a_replacing_upload_swaps_in;
    read_back_accepts_what_was_written(30_000_000);
    an_upload_carries_its_modified_time;
    a_file_being_written_is_in_use;
    a_dropped_upload_can_be_resumed;
    a_resume_is_refused_when_the_file_is_not_the_one;
    an_upload_is_resumed_only_over_the_bytes_it_wrote;
    abort_removes_the_temporary_file;
    two_uploads_to_one_name_do_not_meet;
    rename_moves_files_and_folders;
    rename_no_replace_keeps_what_is_there;
    rename_replace_is_for_files_only;
    a_hard_link_is_the_same_file;
    server_copy_makes_another_file;
    a_copy_is_made_in_steps;
    an_empty_file_is_copied_without_a_step;
    a_stepped_copy_never_takes_a_name;
    an_aborted_copy_removes_only_its_own_file;
    a_dropped_copy_leaves_nothing;
    a_source_that_changes_length_is_noticed;
    a_copy_with_steps_left_is_not_finished;
    place_does_what_was_preferred;
    place_never_overwrites;
    small_files_are_capped_and_exclusive;
    write_small_replacing_swaps_in;
    names_match_in_any_case_and_keep_theirs;
    reads_return_the_range_asked_for(20_000_000);
    removal_checks_what_it_removes;
    paths_that_make_no_sense_are_refused;
    overlapping_calls_do_not_mix;
    a_work_file_is_written_in_any_order(30_000_000);
    a_work_file_grows_and_shrinks;
    a_work_file_is_opened_the_way_it_was_asked;
    an_open_file_says_what_it_is;
    a_file_moves_under_its_open_handles;
    a_file_is_removed_under_its_open_handles;
    a_folder_goes_with_everything_in_it;
    the_read_only_attribute_is_set_and_cleared;
    an_open_file_is_marked_read_only;
    room_is_set_aside_for_a_work_file;
    a_work_file_is_marked_sparse;
    writers_and_readers_of_one_work_file_do_not_mix(3_000_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_long_listing_comes_in_batches() {
    let share = connect().await;
    let dir = own_folder(&share, "a_long_listing").await;
    let batches = scenarios::a_listing_says_what_stat_says(&share, &dir, 1500).await;
    println!("1501 entries in {batches} batches");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn the_server_holds_what_was_placed() {
    let share = connect().await;
    let dir = own_folder(&share, "the_server_holds").await;
    let bytes = pattern(10_000_000, 11);
    let (file, link, copy) = (at(&dir, "file"), at(&dir, "link"), at(&dir, "copy"));
    let mut upload = share.upload(&file, READ_BACK).await.expect("start");
    for chunk in bytes.chunks(777_777) {
        upload.write(chunk).await.expect("write");
    }
    let delivered = upload.finish().await.expect("finish");
    share.hard_link(&file, &link).await.expect("link");
    share.server_copy(&file, &copy).await.expect("copy");
    let stepped = at(&dir, "stepped");
    let mut copying = share
        .start_server_copy(&file, &stepped)
        .await
        .expect("start");
    copying.set_step_bytes(3_000_000);
    while !copying.step().await.expect("step").complete {}
    copying.finish().await.expect("finish");
    for placed in [&file, &link, &copy, &stepped] {
        verify_bytes(placed, &bytes);
    }
    let inode = delivered.identity.expect("an identity").file;
    verify_inode(&file, inode);
    verify_inode(&link, inode);
    verify_links(&file, 2);
    verify_links(&copy, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn an_upload_resumes_after_the_connection_is_cut() {
    let bytes = pattern(12_000_000, 12);
    for (file, options) in [("size", PLAIN), ("read-back", READ_BACK)] {
        let (share, switch) = connect_with_switch().await;
        let dir = own_folder(&share, "after_a_cut").await;
        let dest = at(&dir, file);
        let (mut upload, checkpoint) =
            upload_to_checkpoint(&share, &dest, options, &bytes, 5_000_000).await;
        // Some of this may reach the server. None of it was flushed.
        upload
            .write(&bytes[5_000_000..9_000_000])
            .await
            .expect("write");
        switch.cut();
        assert_eq!(
            upload.finish().await.err(),
            Some(ShareError::ConnectionLost)
        );
        every_call_says_the_connection_is_lost(&share, &dir).await;

        let again = connect().await;
        assert_eq!(again.stat(&dest).await, Err(ShareError::NotFound));
        released(&again, &at(&dir, checkpoint.temp.as_str())).await;
        resume_and_finish(&again, &dest, &checkpoint, options, &bytes).await;
        assert_eq!(names(&again, &dir).await, [file]);
        verify_bytes(&dest, &bytes);
        verify_links(&dest, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_cut_connection_ends_open_files_and_listings_too() {
    let (share, switch) = connect_with_switch().await;
    let dir = own_folder(&share, "a_cut").await;
    share
        .write_small(&at(&dir, "a"), b"x")
        .await
        .expect("write");
    let reader = share.open_read(&at(&dir, "a")).await.expect("open");
    let mut listing = share.list(&dir).await.expect("list");
    let sibling = share.clone_handle();
    switch.cut();
    assert_eq!(reader.read_at(0, 1).await, Err(ShareError::ConnectionLost));
    assert_eq!(
        listing.next_batch().await.err(),
        Some(ShareError::ConnectionLost)
    );
    every_call_says_the_connection_is_lost(&sibling, &dir).await;
}

/// Polls `future` up to `polls` times, each when it asks to be, then drops it unfinished.
async fn cancel_after<F: Future>(polls: usize, future: F) {
    let mut future = pin!(future);
    let mut left = polls;
    std::future::poll_fn(|cx| {
        if left == 0 {
            return Poll::Ready(());
        }
        left -= 1;
        match future.as_mut().poll(cx) {
            Poll::Ready(_) => Poll::Ready(()),
            // The last poll was spent, so nothing is left to wait for.
            Poll::Pending if left == 0 => Poll::Ready(()),
            Poll::Pending => Poll::Pending,
        }
    })
    .await;
}

/// Nothing is removed by name after a cut, so the partial file stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_copy_whose_connection_is_cut_cannot_confirm_its_removal() {
    let (share, switch) = connect_with_switch().await;
    let dir = own_folder(&share, "a_cut_copy").await;
    let (from, to) = (at(&dir, "from"), at(&dir, "to"));
    share
        .write_small(&from, b"0123456789")
        .await
        .expect("write");
    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    copy.set_step_bytes(4);
    copy.step().await.expect("step");
    switch.cut();
    assert_eq!(copy.step().await, Err(ShareError::ConnectionLost));
    assert_eq!(
        copy.abort().await,
        CopyAbort::Unconfirmed(ShareError::ConnectionLost)
    );
    let share = connect().await;
    assert_eq!(names(&share, &dir).await, ["from", "to"]);
    share.close().await;
}

/// After a call is dropped part-way, the share answers correctly or says the connection is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_dropped_call_leaves_the_share_correct_or_lost() {
    let bytes = pattern(3_000_000, 13);
    let mut share = connect().await;
    let dir = own_folder(&share, "a_dropped_call").await;
    let known = at(&dir, "known");
    let mut upload = share.upload(&known, PLAIN).await.expect("start");
    upload.write(&bytes).await.expect("write");
    upload.finish().await.expect("finish");

    for polls in 1..=6 {
        for call in 0..15 {
            let new = at(&dir, &format!("new {polls} {call}"));
            match call {
                0 => cancel_after(polls, share.stat(&known)).await,
                1 => cancel_after(polls, entries(&share, &dir)).await,
                2 => cancel_after(polls, share.read_at(&known, 5, 2_000_000)).await,
                3 => cancel_after(polls, share.free_space()).await,
                4 => cancel_after(polls, share.create_dir(&new)).await,
                5 => cancel_after(polls, share.write_small(&new, b"small")).await,
                6 => cancel_after(polls, share.hard_link(&known, &new)).await,
                7 => cancel_after(polls, share.server_copy(&known, &new)).await,
                8 => cancel_after(polls, share.write_small_replacing(&new, b"small")).await,
                9 => cancel_after(polls, share.rename_no_replace(&new, &known)).await,
                10 => cancel_after(polls, share.rename_replace(&new, &at(&dir, "x"))).await,
                11 => cancel_after(polls, share.remove_file(&new)).await,
                12 => cancel_after(polls, share.open_read(&known)).await,
                13 => {
                    cancel_after(polls, async {
                        let mut copy = share.start_server_copy(&known, &new).await?;
                        copy.step().await?;
                        copy.finish().await
                    })
                    .await;
                }
                _ => {
                    cancel_after(polls, async {
                        let mut upload = share.upload(&new, READ_BACK).await?;
                        upload.write(&bytes).await?;
                        upload.finish().await
                    })
                    .await;
                }
            }
            match share.read_at(&known, 1_000_000, 4096).await {
                Ok(read) => {
                    assert_eq!(read, &bytes[1_000_000..1_004_096], "call {call}");
                    let entry = share.stat(&known).await.expect("stat");
                    assert_eq!(entry.size, bytes.len() as u64, "call {call}");
                }
                Err(ShareError::ConnectionLost) => {
                    println!("call {call}, dropped after {polls} polls, ended the share");
                    share = connect().await;
                }
                Err(error) => panic!("call {call}, dropped after {polls} polls: {error}"),
            }
        }
    }
    assert_eq!(read_all(&share, &known).await, bytes);
    verify_bytes(&known, &bytes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn the_connection_is_what_the_server_was_set_to() {
    let (share, sent) = connect_as(&main_share(), credentials(), options(encrypted()))
        .await
        .expect("connect");
    let capabilities = share.capabilities();
    let space = share.free_space().await.expect("space");
    let protection = protection(&sent);
    println!("CONNECTION {capabilities:?} {protection:?}");
    assert_eq!(capabilities.dialect, dialect());
    let (expected, cause) = if encrypted() {
        (Protection::Encrypted, ProtectionCause::CallerRequired)
    } else {
        by_default()
    };
    assert_eq!(protection, expected);
    assert_eq!(capabilities.protection, expected);
    assert_eq!(capabilities.protection_cause, cause);
    assert_eq!(capabilities.encrypted, expected == Protection::Encrypted);
    assert_eq!(capabilities.sign_in, SignIn::Named);
    assert!(capabilities.max_write >= 65_536);
    assert!(capabilities.max_read >= 65_536);
    assert!(space.free_bytes > 0 && space.free_bytes <= space.total_bytes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn encryption_is_had_or_refused() {
    let connect = async |options| {
        let (share, sent) = connect_as(&main_share(), credentials(), options).await?;
        share.free_space().await?;
        let protection = protection(&sent);
        assert_eq!(share.capabilities().protection, protection);
        assert_eq!(
            share.capabilities().encrypted,
            protection == Protection::Encrypted
        );
        Ok::<_, ShareError>((protection, share.capabilities().protection_cause))
    };
    let signing = ConnectOptions {
        slow_signing: SlowSigning::Sign,
        ..options(false)
    };
    let (asked, unasked) = (connect(options(true)).await, connect(options(false)).await);
    let declined = connect(signing).await;
    println!("CONNECTION encryption asked for: {asked:?}, not asked for: {unasked:?}");
    println!("CONNECTION left to sign: {declined:?}");
    let can_encrypt = dialect() >= Dialect::Smb3_0;
    let insisted = Ok((Protection::Encrypted, ProtectionCause::CallerRequired));
    let signed = Ok((Protection::Signed, ProtectionCause::NothingMoreAsked));
    let unavailable = Err(ShareError::EncryptionUnavailable);
    let refused = Err(ShareError::SessionRefused);
    let (expected_asked, expected_unasked, expected_declined) = match encryption() {
        Encryption::Off => (unavailable, signed.clone(), signed),
        Encryption::Offered => (insisted, Ok(by_default()), signed),
        Encryption::Share => (insisted, Ok(by_default()), Ok(by_default())),
        Encryption::Always if can_encrypt => (insisted, Ok(by_default()), Ok(by_default())),
        Encryption::Always => (unavailable, refused.clone(), refused),
    };
    assert_eq!(asked, expected_asked);
    assert_eq!(unasked, expected_unasked);
    assert_eq!(declined, expected_declined);
}

/// A guest has no key to sign or encrypt with, so nothing a guest sends is protected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn guests_are_let_in_or_refused() {
    for (user, sign_in) in [("Guest", SignIn::Guest), ("", SignIn::Anonymous)] {
        let connect = async |encrypt| {
            connect_as(
                "public",
                Credentials::without_password(user),
                options(encrypt),
            )
            .await
        };
        let answer = connect(false).await;
        if !guests() {
            let error = answer.map(drop).expect_err("a guest was let in");
            println!("CONNECTION guest {user:?}: {error:?}");
            let expected = match (sign_in, anonymous()) {
                (SignIn::Named | SignIn::Guest, _) => ShareError::SignInRefused,
                (SignIn::Anonymous, Anonymous::NoShare) => ShareError::ShareNotFound,
                (SignIn::Anonymous, Anonymous::NoSession) => ShareError::SessionRefused,
                (SignIn::Anonymous, Anonymous::Encrypted) => ShareError::EncryptionRequired,
                (SignIn::Anonymous, Anonymous::LetIn) => panic!("nobody was refused"),
            };
            assert_eq!(error, expected);
            continue;
        }
        let (share, sent) = answer.unwrap_or_else(|error| panic!("guest {user:?}: {error:?}"));
        let dir = own_folder(&share, "guests").await;
        scenarios::an_upload_appears_only_when_finished(&share, &dir).await;
        let protection = protection(&sent);
        let capabilities = share.capabilities();
        println!("CONNECTION guest {user:?}: {capabilities:?} {protection:?}");
        assert_eq!(protection, Protection::Unprotected);
        assert_eq!(capabilities.protection, Protection::Unprotected);
        assert_eq!(capabilities.protection_cause, ProtectionCause::NoKey);
        assert_eq!(capabilities.sign_in, sign_in);
        assert!(!capabilities.encrypted);
        assert_eq!(
            connect(true).await.map(drop).err(),
            Some(ShareError::EncryptionUnavailable)
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_connection_that_cannot_be_made_says_why() {
    let connect = |share: &str, credentials| {
        Share::connect(
            Arc::new(Dial::default()),
            target(share),
            credentials,
            options(encrypted()),
        )
    };
    assert_eq!(
        connect(
            &main_share(),
            Credentials::new(user(), password().repeat(2), "")
        )
        .await
        .err(),
        Some(ShareError::SignInRefused)
    );
    assert_eq!(
        connect(
            &main_share(),
            Credentials::new("nobody-here", password(), "")
        )
        .await
        .err(),
        Some(if guests() {
            ShareError::GuestRefused
        } else {
            ShareError::SignInRefused
        })
    );
    assert_eq!(
        connect("no-such-share", credentials()).await.err(),
        Some(ShareError::ShareNotFound)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn only_visible_disk_shares_are_listed() {
    let address = address();
    let mut shares = Share::list_shares(
        Arc::new(Dial::default()),
        &address.ip().to_string(),
        address.port(),
        credentials(),
    )
    .await
    .expect("list the shares");
    shares.sort();
    let samba = if guests() {
        "locked,media,names,public,sensitive,small"
    } else {
        "locked,media,names,sensitive,small"
    };
    let expected = setting_or("SMB_SHARE_LISTED", samba);
    let mut expected: Vec<_> = expected.split(',').collect();
    expected.sort_unstable();
    assert_eq!(shares, expected);
}

/// `up.sh` puts the files there. Their names were not sent by this crate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn names_of_any_script_and_length_are_listed_and_opened() {
    let mut expected = [
        "Ünïcödé – año/Été à Paris.mkv".to_owned(),
        "映画/千と千尋の神隠し.mkv".to_owned(),
        "Фильмы/Сталкер.mkv".to_owned(),
        "أفلام/فيلم.mkv".to_owned(),
        "emoji 🎬/clip 🎞.mkv".to_owned(),
        "decomposed/e\u{301}te\u{301}.mkv".to_owned(),
        format!("long/{}.mkv", "a".repeat(251)),
        format!("long/{}", "映".repeat(85)),
        format!("deep/{}file.mkv", format!("{}/", "d".repeat(50)).repeat(12)),
    ];
    expected.sort();

    let place = setting_or("SMB_SHARE_NAMES", "names");
    let (share, top) = place.split_once('/').unwrap_or((&place, ""));
    let share = connect_to(share).await;
    let mut files = Vec::new();
    let mut dirs = vec![path(top)];
    while let Some(dir) = dirs.pop() {
        for (name, entry) in entries(&share, &dir).await {
            let found = at(&dir, &name);
            match entry.kind {
                EntryKind::Dir => dirs.push(found),
                EntryKind::File => {
                    assert_eq!(read_all(&share, &found).await, b"found\n", "{found}");
                    let found = found.to_string();
                    let below = found.strip_prefix(top).expect("inside the folder");
                    files.push(below.trim_start_matches('/').to_owned());
                }
                other => panic!("{found} is a {other:?}"),
            }
        }
    }
    files.sort();
    assert_eq!(files, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_case_sensitive_share_tells_names_apart() {
    let share = connect_to("sensitive").await;
    let dir = own_folder(&share, "a_case_sensitive_share").await;
    for name in ["Name", "name"] {
        share
            .write_small(&at(&dir, name), name.as_bytes())
            .await
            .expect("write");
    }
    assert_eq!(names(&share, &dir).await, ["Name", "name"]);
    assert_eq!(read_all(&share, &at(&dir, "Name")).await, b"Name");
    assert_eq!(read_all(&share, &at(&dir, "name")).await, b"name");
    assert_eq!(
        share.stat(&at(&dir, "NAME")).await,
        Err(ShareError::NotFound)
    );
    share.remove_file(&at(&dir, "Name")).await.expect("remove");
    assert_eq!(names(&share, &dir).await, ["name"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_share_without_write_access_denies_it() {
    let share = connect_to(&setting_or("SMB_SHARE_LOCKED", "locked")).await;
    assert_eq!(names(&share, &path("")).await, Vec::<String>::new());
    assert_eq!(
        share.create_dir(&path("dir")).await,
        Err(ShareError::AccessDenied)
    );
    assert_eq!(
        share.write_small(&path("file"), b"x").await,
        Err(ShareError::AccessDenied)
    );
    assert_eq!(
        share.upload(&path("file"), PLAIN).await.err(),
        Some(ShareError::AccessDenied)
    );
    assert_eq!(
        share.write_small_replacing(&path("file"), b"x").await,
        Err(ShareError::AccessDenied)
    );
    for mode in [
        WorkOpen::CreateNew,
        WorkOpen::CreateOrOpen,
        WorkOpen::Replace,
    ] {
        assert_eq!(
            share.open_work(&path("file"), mode).await.err(),
            Some(ShareError::AccessDenied),
            "{mode:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_new_file_in_a_missing_folder_is_not_found() {
    let share = connect().await;
    let dir = own_folder(&share, "a_missing_folder").await;
    assert_eq!(
        share
            .write_small(&at(&at(&dir, "none"), "file"), b"x")
            .await,
        Err(ShareError::NotFound)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_full_share_is_no_room() {
    let share = connect_to("small").await;
    let dir = own_folder(&share, "a_full_share").await;
    let mut upload = share.upload(&at(&dir, "file"), PLAIN).await.expect("start");
    let chunk = pattern(1_000_000, 14);
    let mut outcome = Ok(());
    for _ in 0..20 {
        outcome = upload.write(&chunk).await;
        if outcome.is_err() {
            break;
        }
    }
    if outcome.is_ok() {
        outcome = upload.checkpoint().await.map(drop);
    }
    assert_eq!(outcome, Err(ShareError::NoRoom));
    upload.abort().await;
    assert_eq!(names(&share, &dir).await, Vec::<String>::new());
    share
        .write_small(&at(&dir, "small"), b"there is room again")
        .await
        .expect("write");
}

/// `up.sh` puts the file there, since no call here sets the attribute. It can be used once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn a_read_only_file_stays_until_it_is_cleared() {
    let share = connect().await;
    let file = path("seed/read-only");
    let found = share
        .stat(&file)
        .await
        .expect("the file up.sh made: this test needs a server started afresh");
    assert_eq!(found.kind, EntryKind::File);
    scenarios::a_read_only_file_stays_until_it_is_cleared(&share, &file, b"bytes\n").await;
}

/// `up.sh` puts the file there: zeros but for two markers, one just past 4 GiB and one at the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a server"]
async fn offsets_past_four_gibibytes_reach_the_right_bytes() {
    const FOUR_GIB: u64 = 4 << 30;
    const END: u64 = 5 << 30;
    const PAST_FOUR_GIB: &[u8; 16] = b"past four gib 01";
    const AT_THE_END: &[u8; 16] = b"the last bytes 2";

    let share = connect().await;
    let file = path("large/file");
    let found = share.stat(&file).await.expect("the file up.sh made");
    assert_eq!(found.kind, EntryKind::File);
    assert_eq!(found.size, END + 16);

    let reader = share.open_read(&file).await.expect("open");
    assert_eq!(reader.size(), END + 16);
    assert_eq!(
        reader.read_at(FOUR_GIB + 1, 16).await.expect("read"),
        PAST_FOUR_GIB
    );
    // Longer than what is left, so the file ends where it should too.
    assert_eq!(reader.read_at(END, 64).await.expect("read"), AT_THE_END);

    let mut around = vec![0; 64];
    around[17..33].copy_from_slice(PAST_FOUR_GIB);
    assert_eq!(
        reader.read_at(FOUR_GIB - 16, 64).await.expect("read"),
        around
    );
    reader.close().await;
}
