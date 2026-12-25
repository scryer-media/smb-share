//! What a share must do whichever engine is behind it. Each scenario gets a connected share and
//! an empty folder of its own.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use smb_share::{
    Checkpoint, CopyAbort, Entry, EntryKind, NamePolicy, NameRefused, Placement, Prefer,
    ResumeRefusal, Share, ShareError, ShareName, SharePath, SparseFiles, UploadOptions, Verify,
    WorkHandle, WorkOpen,
};
use tokio::task::JoinSet;

pub const PLAIN: UploadOptions = UploadOptions {
    verify: Verify::SizeOnly,
    modified: None,
    replace: false,
};

pub const READ_BACK: UploadOptions = UploadOptions {
    verify: Verify::ReadBack,
    modified: None,
    replace: false,
};

pub const REPLACING: UploadOptions = UploadOptions {
    verify: Verify::SizeOnly,
    modified: None,
    replace: true,
};

pub fn path(text: &str) -> SharePath {
    SharePath::parse(text, NamePolicy::Refuse).expect("a valid path")
}

pub fn name(text: &str) -> ShareName {
    ShareName::new(text, NamePolicy::Refuse).expect("a valid name")
}

/// `text` below `dir`.
pub fn at(dir: &SharePath, text: &str) -> SharePath {
    path(text)
        .components()
        .iter()
        .fold(dir.clone(), |path, name| path.join(name))
}

/// Bytes that differ from place to place, so that a misplaced block shows.
pub fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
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

pub async fn read_all(share: &Share, file: &SharePath) -> Vec<u8> {
    let handle = share.open_read(file).await.expect("open for reading");
    let mut bytes = Vec::new();
    let size = handle.size();
    while (bytes.len() as u64) < size {
        let piece = handle
            .read_at(bytes.len() as u64, 256 * 1024)
            .await
            .expect("read");
        assert!(!piece.is_empty(), "a read inside the file returned nothing");
        bytes.extend_from_slice(&piece);
    }
    handle.close().await;
    bytes
}

pub async fn entries(share: &Share, dir: &SharePath) -> BTreeMap<String, Entry> {
    let mut listing = share.list(dir).await.expect("list");
    let mut all = BTreeMap::new();
    while let Some(batch) = listing.next_batch().await.expect("next batch") {
        assert!(!batch.is_empty(), "an empty batch");
        for entry in batch {
            let before = all.insert(entry.name.to_string(), entry);
            assert!(before.is_none(), "listed twice: {before:?}");
        }
    }
    all
}

pub async fn names(share: &Share, dir: &SharePath) -> Vec<String> {
    entries(share, dir).await.into_keys().collect()
}

fn is_temporary(name: &str) -> bool {
    name.strip_prefix(".smbshare-")
        .and_then(|rest| rest.strip_suffix(".part"))
        .is_some_and(|hex| hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub async fn create_dir_is_exclusive(share: &Share, dir: &SharePath) {
    let new = at(dir, "new");
    share.create_dir(&new).await.expect("the first create");
    assert_eq!(share.create_dir(&new).await, Err(ShareError::AlreadyExists));

    let file = at(dir, "file");
    share.write_small(&file, b"x").await.expect("write");
    assert_eq!(
        share.create_dir(&file).await,
        Err(ShareError::AlreadyExists)
    );
    assert_eq!(
        share.create_dir(&at(dir, "none/new")).await,
        Err(ShareError::NotFound)
    );
}

pub async fn create_dir_all_makes_what_is_missing(share: &Share, dir: &SharePath) {
    let deep = at(dir, "a/b/c");
    share.create_dir_all(&deep).await.expect("create all");
    share.create_dir_all(&deep).await.expect("create again");
    assert_eq!(share.stat(&deep).await.expect("stat").kind, EntryKind::Dir);
    assert_eq!(names(share, &at(dir, "a")).await, ["b"]);
}

pub async fn an_upload_appears_only_when_finished(share: &Share, dir: &SharePath) {
    let dest = at(dir, "movie.mkv");
    let bytes = pattern(300_000, 1);
    let mut upload = share.upload(&dest, PLAIN).await.expect("start");
    for chunk in bytes.chunks(70_001) {
        upload.write(chunk).await.expect("write");
    }
    assert_eq!(share.stat(&dest).await, Err(ShareError::NotFound));
    let during = names(share, dir).await;
    assert_eq!(during.len(), 1, "{during:?}");
    assert!(is_temporary(&during[0]), "{during:?}");

    let delivered = upload.finish().await.expect("finish");
    assert_eq!(delivered.size, 300_000);
    let found = share.stat(&dest).await.expect("stat");
    assert_eq!(found.size, 300_000);
    assert_eq!(found.kind, EntryKind::File);
    assert!(delivered.identity.is_some());
    assert_eq!(delivered.identity, found.identity);
    assert_eq!(names(share, dir).await, ["movie.mkv"]);
    assert_eq!(read_all(share, &dest).await, bytes);
}

pub async fn an_empty_upload_is_an_empty_file(share: &Share, dir: &SharePath) {
    let dest = at(dir, "empty");
    let upload = share.upload(&dest, READ_BACK).await.expect("start");
    assert_eq!(upload.finish().await.expect("finish").size, 0);
    assert_eq!(share.stat(&dest).await.expect("stat").size, 0);
    assert_eq!(names(share, dir).await, ["empty"]);
}

pub async fn finish_never_overwrites(share: &Share, dir: &SharePath) {
    let dest = at(dir, "taken");
    let mut upload = share.upload(&dest, PLAIN).await.expect("start");
    upload.write(b"new bytes").await.expect("write");
    share.write_small(&dest, b"old").await.expect("write small");
    assert_eq!(upload.finish().await.err(), Some(ShareError::AlreadyExists));
    assert_eq!(read_all(share, &dest).await, b"old");
    assert_eq!(names(share, dir).await, ["taken"]);
}

pub async fn a_replacing_upload_swaps_in(share: &Share, dir: &SharePath) {
    let dest = at(dir, "file");
    share.write_small(&dest, b"old").await.expect("write small");
    let mut upload = share.upload(&dest, REPLACING).await.expect("start");
    upload.write(b"new bytes").await.expect("write");
    assert_eq!(read_all(share, &dest).await, b"old");
    upload.finish().await.expect("finish");
    assert_eq!(read_all(share, &dest).await, b"new bytes");
    assert_eq!(names(share, dir).await, ["file"]);
}

pub async fn read_back_accepts_what_was_written(share: &Share, dir: &SharePath, len: usize) {
    let dest = at(dir, "checked");
    let bytes = pattern(len, 2);
    let mut upload = share.upload(&dest, READ_BACK).await.expect("start");
    for chunk in bytes.chunks(1_000_003) {
        upload.write(chunk).await.expect("write");
    }
    assert_eq!(upload.finish().await.expect("finish").size, len as u64);
    assert_eq!(read_all(share, &dest).await, bytes);
}

/// Nobody else opens a file while it is written.
pub async fn a_file_being_written_is_in_use(share: &Share, dir: &SharePath) {
    let dest = at(dir, "file");
    let (upload, checkpoint) = upload_to_checkpoint(share, &dest, PLAIN, &[1; 10], 10).await;
    let temp = at(dir, checkpoint.temp.as_str());
    assert_eq!(share.stat(&temp).await.map(|found| found.size), Ok(10));
    assert_eq!(share.open_read(&temp).await.err(), Some(ShareError::InUse));
    assert_eq!(
        share.resume_upload(&dest, &checkpoint, PLAIN).await.err(),
        Some(ShareError::InUse)
    );
    assert_eq!(share.remove_file(&temp).await, Err(ShareError::InUse));
    assert_eq!(
        share.rename_no_replace(&temp, &at(dir, "other")).await,
        Err(ShareError::InUse)
    );
    upload.finish().await.expect("finish");
    assert_eq!(names(share, dir).await, ["file"]);
}

pub async fn an_upload_carries_its_modified_time(share: &Share, dir: &SharePath) {
    let when = UNIX_EPOCH + Duration::from_secs(1_234_567_890);
    let dest = at(dir, "file");
    let options = UploadOptions {
        modified: Some(when),
        ..PLAIN
    };
    let mut upload = share.upload(&dest, options).await.expect("start");
    upload.write(b"bytes").await.expect("write");
    upload.finish().await.expect("finish");
    assert_eq!(share.stat(&dest).await.expect("stat").modified, when);

    let later = when + Duration::from_secs(1);
    share.set_modified(&dest, later).await.expect("set");
    assert_eq!(share.stat(&dest).await.expect("stat").modified, later);
}

/// Writes `bytes` up to a checkpoint at `flushed` and leaves the upload open.
pub async fn upload_to_checkpoint(
    share: &Share,
    dest: &SharePath,
    options: UploadOptions,
    bytes: &[u8],
    flushed: usize,
) -> (smb_share::Upload, Checkpoint) {
    let mut upload = share.upload(dest, options).await.expect("start");
    upload.write(&bytes[..flushed]).await.expect("write");
    let checkpoint = upload.checkpoint().await.expect("checkpoint");
    assert_eq!(checkpoint.offset, flushed as u64);
    assert_eq!(upload.confirmed_bytes(), flushed as u64);
    (upload, checkpoint)
}

/// Waits until the server has let go of a file whose upload was dropped or cut off. Until then it
/// answers `InUse`.
pub async fn released(share: &Share, file: &SharePath) {
    loop {
        match share.open_read(file).await {
            Ok(handle) => return handle.close().await,
            Err(ShareError::InUse) => {}
            Err(error) => panic!("cannot open {file}: {error}"),
        }
    }
}

/// Carries on from a checkpoint that has been through its saved form.
pub async fn resume_and_finish(
    share: &Share,
    dest: &SharePath,
    checkpoint: &Checkpoint,
    options: UploadOptions,
    bytes: &[u8],
) {
    let saved = Checkpoint::from_bytes(&checkpoint.to_bytes()).expect("a readable checkpoint");
    let mut upload = share
        .resume_upload(dest, &saved, options)
        .await
        .expect("resume");
    assert_eq!(upload.confirmed_bytes(), saved.offset);
    let rest = usize::try_from(saved.offset).expect("a small offset");
    for chunk in bytes[rest..].chunks(50_000) {
        upload.write(chunk).await.expect("write the rest");
    }
    let delivered = upload.finish().await.expect("finish");
    assert_eq!(delivered.size, bytes.len() as u64);
    assert_eq!(delivered.identity, Some(saved.identity));
    assert_eq!(read_all(share, dest).await, bytes);
}

pub async fn a_dropped_upload_can_be_resumed(share: &Share, dir: &SharePath) {
    let bytes = pattern(400_000, 3);
    for (file, options) in [("size", PLAIN), ("read-back", READ_BACK)] {
        let dest = at(dir, file);
        let (upload, checkpoint) =
            upload_to_checkpoint(share, &dest, options, &bytes, 150_000).await;
        drop(upload);
        released(share, &at(dir, checkpoint.temp.as_str())).await;
        assert_eq!(
            share
                .stat(&at(dir, checkpoint.temp.as_str()))
                .await
                .map(|e| e.size),
            Ok(150_000)
        );
        resume_and_finish(share, &dest, &checkpoint, options, &bytes).await;
    }
    assert_eq!(names(share, dir).await, ["read-back", "size"]);
}

pub async fn a_resume_is_refused_when_the_file_is_not_the_one(share: &Share, dir: &SharePath) {
    let dest = at(dir, "file");
    let bytes = pattern(1000, 4);
    let (upload, checkpoint) = upload_to_checkpoint(share, &dest, PLAIN, &bytes, 1000).await;
    drop(upload);
    let temp = at(dir, checkpoint.temp.as_str());
    released(share, &temp).await;

    let further = Checkpoint {
        offset: 1001,
        digest: checkpoint.digest,
        identity: checkpoint.identity,
        temp: checkpoint.temp.clone(),
    };
    assert_eq!(
        share.resume_upload(&dest, &further, PLAIN).await.err(),
        Some(ShareError::ResumeRefused(ResumeRefusal::Truncated {
            length: 1000
        }))
    );

    // Kept under another name, so that the new file cannot be given the same identity.
    share
        .rename_no_replace(&temp, &at(dir, "aside"))
        .await
        .expect("move aside");
    assert_eq!(
        share.resume_upload(&dest, &checkpoint, PLAIN).await.err(),
        Some(ShareError::ResumeRefused(ResumeRefusal::Missing))
    );

    share.write_small(&temp, &bytes).await.expect("a stand-in");
    assert_eq!(
        share.resume_upload(&dest, &checkpoint, PLAIN).await.err(),
        Some(ShareError::ResumeRefused(ResumeRefusal::Replaced))
    );
    assert_eq!(read_all(share, &temp).await, bytes);
}

/// A partial file of the right name, identity and length is not enough.
pub async fn an_upload_is_resumed_only_over_the_bytes_it_wrote(share: &Share, dir: &SharePath) {
    let dest = at(dir, "file");
    let bytes = pattern(300_000, 5);
    let (upload, checkpoint) =
        upload_to_checkpoint(share, &dest, PLAIN, &bytes[..200_000], 200_000).await;
    drop(upload);
    let temp = at(dir, checkpoint.temp.as_str());
    released(share, &temp).await;
    let written = &bytes[..200_000];
    let differs = ShareError::ResumeRefused(ResumeRefusal::ContentDiffers);

    let mut hole = written.to_vec();
    hole[70_000..90_000].fill(0);
    let (mut first, mut last) = (written.to_vec(), written.to_vec());
    first[0] ^= 1;
    last[199_999] ^= 0x80;
    let mut swapped = written.to_vec();
    swapped[..100_000].rotate_left(50_000);
    let short = ShareError::ResumeRefused(ResumeRefusal::Truncated { length: 199_999 });
    for (held, refusal) in [
        (hole.as_slice(), &differs),
        (first.as_slice(), &differs),
        (last.as_slice(), &differs),
        (swapped.as_slice(), &differs),
        (&written[..199_999], &short),
    ] {
        overwrite(share, &temp, held).await;
        for options in [PLAIN, READ_BACK] {
            assert_eq!(
                share.resume_upload(&dest, &checkpoint, options).await.err(),
                Some(refusal.clone())
            );
        }
        assert!(read_all(share, &temp).await == held, "the partial changed");
        assert_eq!(names(share, dir).await, [checkpoint.temp.as_str()]);
    }

    // Saved before there was a digest: all else is right, and nothing says so.
    overwrite(share, &temp, written).await;
    let old = Checkpoint {
        digest: None,
        ..checkpoint.clone()
    };
    let old = Checkpoint::from_bytes(&old.to_bytes()).expect("still readable");
    assert_eq!(
        share.resume_upload(&dest, &old, PLAIN).await.err(),
        Some(ShareError::ResumeRefused(ResumeRefusal::Unverifiable))
    );
    assert!(read_all(share, &temp).await == written);

    resume_and_finish(share, &dest, &checkpoint, READ_BACK, &bytes).await;
    assert_eq!(names(share, dir).await, ["file"]);
}

/// Gives the file that is there other bytes, and leaves it the same file.
async fn overwrite(share: &Share, file: &SharePath, bytes: &[u8]) {
    let open = work(share, file, WorkOpen::Existing).await;
    open.set_len(bytes.len() as u64).await.expect("length");
    open.write_at(0, bytes).await.expect("write");
    open.close().await.expect("close");
}

pub async fn abort_removes_the_temporary_file(share: &Share, dir: &SharePath) {
    let mut upload = share.upload(&at(dir, "file"), PLAIN).await.expect("start");
    upload.write(b"bytes").await.expect("write");
    assert_eq!(names(share, dir).await.len(), 1);
    upload.abort().await;
    assert_eq!(names(share, dir).await, Vec::<String>::new());
}

pub async fn two_uploads_to_one_name_do_not_meet(share: &Share, dir: &SharePath) {
    let dest = at(dir, "file");
    let mut first = share.upload(&dest, PLAIN).await.expect("start");
    let mut second = share.upload(&dest, PLAIN).await.expect("start another");
    first.write(b"first").await.expect("write");
    second.write(b"second").await.expect("write");
    assert_eq!(names(share, dir).await.len(), 2);
    first.finish().await.expect("finish");
    assert_eq!(second.finish().await.err(), Some(ShareError::AlreadyExists));
    assert_eq!(read_all(share, &dest).await, b"first");
    assert_eq!(names(share, dir).await, ["file"]);
}

pub async fn rename_moves_files_and_folders(share: &Share, dir: &SharePath) {
    share.create_dir(&at(dir, "from")).await.expect("create");
    share.create_dir(&at(dir, "to")).await.expect("create");
    share
        .write_small(&at(dir, "from/file"), b"bytes")
        .await
        .expect("write");
    let before = share.stat(&at(dir, "from/file")).await.expect("stat");

    share
        .rename_no_replace(&at(dir, "from/file"), &at(dir, "to/moved"))
        .await
        .expect("move a file");
    let after = share.stat(&at(dir, "to/moved")).await.expect("stat");
    assert_eq!(after.identity, before.identity);
    assert_eq!(names(share, &at(dir, "from")).await, Vec::<String>::new());

    share
        .rename_no_replace(&at(dir, "to"), &at(dir, "from/inner"))
        .await
        .expect("move a folder");
    assert_eq!(names(share, dir).await, ["from"]);
    assert_eq!(
        read_all(share, &at(dir, "from/inner/moved")).await,
        b"bytes"
    );
    assert_eq!(
        share
            .rename_no_replace(&at(dir, "none"), &at(dir, "other"))
            .await,
        Err(ShareError::NotFound)
    );
}

pub async fn rename_no_replace_keeps_what_is_there(share: &Share, dir: &SharePath) {
    for file in ["a", "b"] {
        share
            .write_small(&at(dir, file), file.as_bytes())
            .await
            .expect("write");
    }
    for folder in ["c", "d"] {
        share.create_dir(&at(dir, folder)).await.expect("create");
    }
    for (from, to) in [("a", "b"), ("c", "d"), ("a", "c"), ("c", "a")] {
        assert_eq!(
            share.rename_no_replace(&at(dir, from), &at(dir, to)).await,
            Err(ShareError::AlreadyExists),
            "{from} to {to}"
        );
    }
    assert_eq!(names(share, dir).await, ["a", "b", "c", "d"]);
    assert_eq!(read_all(share, &at(dir, "a")).await, b"a");
    assert_eq!(read_all(share, &at(dir, "b")).await, b"b");
}

pub async fn rename_replace_is_for_files_only(share: &Share, dir: &SharePath) {
    for file in ["a", "b", "c"] {
        share
            .write_small(&at(dir, file), file.as_bytes())
            .await
            .expect("write");
    }
    share.create_dir(&at(dir, "folder")).await.expect("create");

    share
        .rename_replace(&at(dir, "a"), &at(dir, "b"))
        .await
        .expect("replace");
    assert_eq!(read_all(share, &at(dir, "b")).await, b"a");
    share
        .rename_replace(&at(dir, "b"), &at(dir, "new"))
        .await
        .expect("nothing to replace");
    assert_eq!(names(share, dir).await, ["c", "folder", "new"]);

    for (from, to) in [("c", "folder"), ("folder", "c"), ("folder", "other")] {
        assert_eq!(
            share.rename_replace(&at(dir, from), &at(dir, to)).await,
            Err(ShareError::IsADirectory),
            "{from} to {to}"
        );
    }
    assert_eq!(names(share, dir).await, ["c", "folder", "new"]);
}

pub async fn a_hard_link_is_the_same_file(share: &Share, dir: &SharePath) {
    let (from, to) = (at(dir, "from"), at(dir, "to"));
    share.write_small(&from, b"bytes").await.expect("write");
    share.create_dir(&at(dir, "folder")).await.expect("create");
    share.hard_link(&from, &to).await.expect("link");
    let identity = share.stat(&from).await.expect("stat").identity;
    assert!(identity.is_some());
    assert_eq!(share.stat(&to).await.expect("stat").identity, identity);
    assert_eq!(read_all(share, &to).await, b"bytes");

    assert_eq!(
        share.hard_link(&from, &to).await,
        Err(ShareError::AlreadyExists)
    );
    assert_eq!(
        share.hard_link(&at(dir, "folder"), &at(dir, "x")).await,
        Err(ShareError::IsADirectory)
    );
    assert_eq!(
        share.hard_link(&at(dir, "none"), &at(dir, "x")).await,
        Err(ShareError::NotFound)
    );
}

pub async fn server_copy_makes_another_file(share: &Share, dir: &SharePath) {
    let (from, to) = (at(dir, "from"), at(dir, "to"));
    let bytes = pattern(2_500_000, 5);
    let mut upload = share.upload(&from, PLAIN).await.expect("start");
    upload.write(&bytes).await.expect("write");
    upload.finish().await.expect("finish");

    assert_eq!(share.server_copy(&from, &to).await, Ok(2_500_000));
    assert_eq!(read_all(share, &to).await, bytes);
    let (a, b) = (
        share.stat(&from).await.expect("stat").identity,
        share.stat(&to).await.expect("stat").identity,
    );
    assert!(a.is_some() && b.is_some() && a != b);

    share
        .write_small(&at(dir, "taken"), b"old")
        .await
        .expect("write");
    assert_eq!(
        share.server_copy(&from, &at(dir, "taken")).await,
        Err(ShareError::AlreadyExists)
    );
    assert_eq!(read_all(share, &at(dir, "taken")).await, b"old");
    assert_eq!(
        share.server_copy(&at(dir, "none"), &at(dir, "x")).await,
        Err(ShareError::NotFound)
    );
    assert_eq!(names(share, dir).await, ["from", "taken", "to"]);
}

/// Waits until nothing has the name.
pub async fn gone(share: &Share, file: &SharePath) {
    loop {
        match share.stat(file).await {
            Err(ShareError::NotFound) => return,
            Ok(_) | Err(ShareError::InUse) => tokio::task::yield_now().await,
            Err(error) => panic!("cannot ask about {file}: {error}"),
        }
    }
}

pub async fn a_copy_is_made_in_steps(share: &Share, dir: &SharePath) {
    let (from, to) = (at(dir, "from"), at(dir, "to"));
    let bytes = pattern(2_500_000, 6);
    let mut upload = share.upload(&from, PLAIN).await.expect("start");
    upload.write(&bytes).await.expect("write");
    upload.finish().await.expect("finish");

    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    assert_eq!((copy.len(), copy.copied()), (2_500_000, 0));
    assert_eq!(share.stat(&to).await.expect("stat").size, 0);
    copy.set_step_bytes(1_000_000);
    let mut before = 0;
    loop {
        let step = copy.step().await.expect("step");
        assert!(step.copied > before && step.copied - before <= 1_000_000);
        assert_eq!(step.complete, step.copied == 2_500_000);
        before = step.copied;
        if step.complete {
            break;
        }
    }
    assert_eq!(copy.finish().await, Ok(2_500_000));
    assert_eq!(read_all(share, &to).await, bytes);
    assert_eq!(names(share, dir).await, ["from", "to"]);
}

pub async fn an_empty_file_is_copied_without_a_step(share: &Share, dir: &SharePath) {
    let (from, to) = (at(dir, "from"), at(dir, "to"));
    share.write_small(&from, b"").await.expect("write");
    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    assert!(copy.is_complete());
    let step = copy.step().await.expect("step");
    assert_eq!((step.copied, step.complete), (0, true));
    assert_eq!(copy.finish().await, Ok(0));
    assert_eq!(read_all(share, &to).await, b"");
}

pub async fn a_stepped_copy_never_takes_a_name(share: &Share, dir: &SharePath) {
    let (from, taken) = (at(dir, "from"), at(dir, "taken"));
    share.write_small(&from, b"new").await.expect("write");
    share.write_small(&taken, b"old").await.expect("write");
    share.create_dir(&at(dir, "folder")).await.expect("create");
    for (from, to, expected) in [
        (&from, &taken, ShareError::AlreadyExists),
        (&from, &at(dir, "folder"), ShareError::AlreadyExists),
        (&at(dir, "folder"), &at(dir, "x"), ShareError::IsADirectory),
        (&at(dir, "none"), &at(dir, "x"), ShareError::NotFound),
    ] {
        let refused = share.start_server_copy(from, to).await.err();
        assert_eq!(refused, Some(expected));
    }
    assert_eq!(read_all(share, &taken).await, b"old");
    assert_eq!(names(share, dir).await, ["folder", "from", "taken"]);
}

/// The partial file is moved away, and another put under its name.
pub async fn an_aborted_copy_removes_only_its_own_file(share: &Share, dir: &SharePath) {
    let (from, to, moved) = (at(dir, "from"), at(dir, "to"), at(dir, "moved"));
    share
        .write_small(&from, b"0123456789")
        .await
        .expect("write");
    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    copy.set_step_bytes(4);
    copy.step().await.expect("step");
    share.rename_no_replace(&to, &moved).await.expect("rename");
    share.write_small(&to, b"another").await.expect("write");
    assert_eq!(copy.abort().await, CopyAbort::Removed);
    assert_eq!(names(share, dir).await, ["from", "to"]);
    assert_eq!(read_all(share, &to).await, b"another");
    assert_eq!(read_all(share, &from).await, b"0123456789");
}

pub async fn a_dropped_copy_leaves_nothing(share: &Share, dir: &SharePath) {
    let (from, to) = (at(dir, "from"), at(dir, "to"));
    share
        .write_small(&from, b"0123456789")
        .await
        .expect("write");
    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    copy.set_step_bytes(4);
    copy.step().await.expect("step");
    drop(copy);
    gone(share, &to).await;
    assert_eq!(names(share, dir).await, ["from"]);
    assert_eq!(read_all(share, &from).await, b"0123456789");
}

pub async fn a_source_that_changes_length_is_noticed(share: &Share, dir: &SharePath) {
    let (from, to) = (at(dir, "from"), at(dir, "to"));
    share
        .write_small(&from, b"0123456789")
        .await
        .expect("write");

    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    copy.set_step_bytes(4);
    copy.step().await.expect("step");
    let source = work(share, &from, WorkOpen::Existing).await;
    source.set_len(5).await.expect("cut");
    assert_eq!(copy.step().await, Err(ShareError::SourceChanged));
    assert_eq!(copy.copied(), 4);
    assert_eq!(copy.abort().await, CopyAbort::Removed);

    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    assert!(copy.step().await.expect("step").complete);
    source.write_at(5, b"more").await.expect("write");
    assert_eq!(copy.finish().await, Err(ShareError::SourceChanged));
    source.close().await.expect("close");
    assert_eq!(names(share, dir).await, ["from"]);
}

pub async fn a_copy_with_steps_left_is_not_finished(share: &Share, dir: &SharePath) {
    let (from, to) = (at(dir, "from"), at(dir, "to"));
    share
        .write_small(&from, b"0123456789")
        .await
        .expect("write");
    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    copy.set_step_bytes(4);
    copy.step().await.expect("step");
    let refused = ShareError::CopyIncomplete { copied: 4, len: 10 };
    assert_eq!(copy.finish().await, Err(refused));
    assert_eq!(names(share, dir).await, ["from"]);
}

pub async fn place_does_what_was_preferred(share: &Share, dir: &SharePath) {
    let from = at(dir, "from");
    share.write_small(&from, b"bytes").await.expect("write");
    let identity = share.stat(&from).await.expect("stat").identity;

    assert_eq!(
        share.place(&from, &at(dir, "linked"), Prefer::Link).await,
        Ok(Placement::Linked)
    );
    assert_eq!(
        share.place(&from, &at(dir, "copied"), Prefer::Copy).await,
        Ok(Placement::Copied { bytes: 5 })
    );
    assert_eq!(
        share
            .place(&from, &at(dir, "renamed"), Prefer::Rename)
            .await,
        Ok(Placement::Renamed)
    );
    let found = entries(share, dir).await;
    assert_eq!(
        found.keys().collect::<Vec<_>>(),
        ["copied", "linked", "renamed"]
    );
    assert_eq!(found["linked"].identity, identity);
    assert_eq!(found["renamed"].identity, identity);
    assert_ne!(found["copied"].identity, identity);
    assert_eq!(read_all(share, &at(dir, "copied")).await, b"bytes");
}

pub async fn place_never_overwrites(share: &Share, dir: &SharePath) {
    let (from, to) = (at(dir, "from"), at(dir, "to"));
    share.write_small(&from, b"new").await.expect("write");
    share.write_small(&to, b"old").await.expect("write");
    for prefer in [Prefer::Link, Prefer::Rename, Prefer::Copy] {
        assert_eq!(
            share.place(&from, &to, prefer).await,
            Err(ShareError::AlreadyExists)
        );
        assert_eq!(read_all(share, &from).await, b"new");
        assert_eq!(read_all(share, &to).await, b"old");
    }
    assert_eq!(names(share, dir).await, ["from", "to"]);
}

pub async fn small_files_are_capped_and_exclusive(share: &Share, dir: &SharePath) {
    let file = at(dir, "file");
    share
        .write_small(&file, b"0123456789")
        .await
        .expect("write");
    assert_eq!(
        share.write_small(&file, b"other").await,
        Err(ShareError::AlreadyExists)
    );
    assert_eq!(
        share.read_small(&file, 10).await.expect("at the cap"),
        b"0123456789"
    );
    assert_eq!(
        share.read_small(&file, 9).await,
        Err(ShareError::TooLarge { size: 10, cap: 9 })
    );
    assert_eq!(
        share.read_small(&at(dir, "none"), 9).await,
        Err(ShareError::NotFound)
    );
}

pub async fn write_small_replacing_swaps_in(share: &Share, dir: &SharePath) {
    let file = at(dir, "file");
    for bytes in [&b"first"[..], b"second, longer", b"3"] {
        share
            .write_small_replacing(&file, bytes)
            .await
            .expect("write");
        assert_eq!(share.read_small(&file, 100).await.expect("read"), bytes);
        assert_eq!(names(share, dir).await, ["file"]);
    }
}

/// Lists a folder of `count` files and one folder, and returns how many batches it took.
pub async fn a_listing_says_what_stat_says(share: &Share, dir: &SharePath, count: usize) -> usize {
    assert_eq!(names(share, dir).await, Vec::<String>::new());
    let mut expected = vec!["a folder".to_owned()];
    share
        .create_dir(&at(dir, "a folder"))
        .await
        .expect("create");
    for index in 0..count {
        let file = format!("file {index:04}");
        share
            .write_small(&at(dir, &file), &vec![7; index % 50])
            .await
            .expect("write");
        expected.push(file);
    }

    let mut listing = share.list(dir).await.expect("list");
    let mut found = BTreeMap::new();
    let mut batches = 0;
    while let Some(batch) = listing.next_batch().await.expect("next batch") {
        batches += 1;
        for entry in batch {
            found.insert(entry.name.to_string(), entry);
        }
    }
    assert_eq!(found.keys().cloned().collect::<Vec<_>>(), expected);
    for (index, name) in expected.iter().enumerate() {
        let entry = &found[name];
        let stat = share.stat(&at(dir, name)).await.expect("stat");
        assert!(entry.identity.is_some());
        assert_eq!(entry.identity, stat.identity, "{name}");
        assert_eq!(entry.modified, stat.modified, "{name}");
        assert_eq!(entry.created, stat.created, "{name}");
        assert_eq!(entry.read_only, stat.read_only, "{name}");
        assert_eq!(entry.kind, stat.kind, "{name}");
        if index == 0 {
            assert_eq!(entry.kind, EntryKind::Dir);
        } else {
            assert_eq!(entry.kind, EntryKind::File);
            assert_eq!(entry.size, ((index - 1) % 50) as u64);
            assert_eq!(stat.size, entry.size);
        }
    }

    assert_eq!(
        share.list(&at(dir, "file 0000")).await.err(),
        Some(ShareError::NotADirectory)
    );
    assert_eq!(
        share.list(&at(dir, "none")).await.err(),
        Some(ShareError::NotFound)
    );
    batches
}

pub async fn names_match_in_any_case_and_keep_theirs(share: &Share, dir: &SharePath) {
    share
        .write_small(&at(dir, "Été.TXT"), b"bytes")
        .await
        .expect("write");
    assert_eq!(read_all(share, &at(dir, "été.txt")).await, b"bytes");
    assert_eq!(
        share.write_small(&at(dir, "ÉTÉ.txt"), b"x").await,
        Err(ShareError::AlreadyExists)
    );
    assert_eq!(names(share, dir).await, ["Été.TXT"]);
    share
        .rename_no_replace(&at(dir, "Été.TXT"), &at(dir, "été.txt"))
        .await
        .expect("change the case");
    assert_eq!(names(share, dir).await, ["été.txt"]);
}

pub async fn reads_return_the_range_asked_for(share: &Share, dir: &SharePath, len: usize) {
    let file = at(dir, "file");
    let bytes = pattern(len, 6);
    let mut upload = share.upload(&file, PLAIN).await.expect("start");
    upload.write(&bytes).await.expect("write");
    upload.finish().await.expect("finish");

    let handle = share.open_read(&file).await.expect("open");
    assert_eq!(handle.size(), len as u64);
    let end = len as u64;
    let whole = u32::try_from(len).expect("a small file");
    for (offset, want) in [
        (0, 1),
        (0, 4096),
        (end - 10, 10),
        (end - 10, 100),
        (end, 10),
        (end + 1000, 10),
        (12_345, 100_000),
        (0, whole),
        (5, 0),
    ] {
        let from = usize::try_from(offset).expect("small").min(len);
        let to = (from + want as usize).min(len);
        assert_eq!(
            handle.read_at(offset, want).await.expect("read"),
            &bytes[from..to],
            "{want} at {offset}"
        );
        assert_eq!(
            share.read_at(&file, offset, want).await.expect("read"),
            &bytes[from..to],
            "{want} at {offset}"
        );
    }
    handle.close().await;
    assert_eq!(
        share.open_read(&at(dir, "none")).await.err(),
        Some(ShareError::NotFound)
    );
    assert_eq!(
        share.open_read(dir).await.err(),
        Some(ShareError::IsADirectory)
    );
}

pub async fn removal_checks_what_it_removes(share: &Share, dir: &SharePath) {
    let (folder, file) = (at(dir, "folder"), at(dir, "folder/file"));
    share.create_dir(&folder).await.expect("create");
    share.write_small(&file, b"x").await.expect("write");
    assert_eq!(
        share.remove_empty_dir(&folder).await,
        Err(ShareError::DirectoryNotEmpty)
    );
    assert_eq!(
        share.remove_empty_dir(&file).await,
        Err(ShareError::NotADirectory)
    );
    assert_eq!(
        share.remove_file(&folder).await,
        Err(ShareError::IsADirectory)
    );
    share.remove_file(&file).await.expect("remove the file");
    assert_eq!(share.remove_file(&file).await, Err(ShareError::NotFound));
    share
        .remove_empty_dir(&folder)
        .await
        .expect("remove the folder");
    assert_eq!(
        share.remove_empty_dir(&folder).await,
        Err(ShareError::NotFound)
    );
    assert_eq!(names(share, dir).await, Vec::<String>::new());
}

/// A file where a folder should be, a folder moved into itself, and the root.
pub async fn paths_that_make_no_sense_are_refused(share: &Share, dir: &SharePath) {
    let (file, inside) = (at(dir, "file"), at(dir, "file/inside"));
    share.write_small(&file, b"x").await.expect("write");
    assert_eq!(share.stat(&inside).await, Err(ShareError::NotFound));
    assert_eq!(share.create_dir(&inside).await, Err(ShareError::NotFound));
    assert_eq!(
        share.create_dir_all(&inside).await,
        Err(ShareError::NotADirectory)
    );
    assert_eq!(
        share.create_dir_all(&file).await,
        Err(ShareError::NotADirectory)
    );

    let folder = at(dir, "folder");
    share.create_dir(&folder).await.expect("create");
    assert_eq!(
        share
            .rename_no_replace(&folder, &at(dir, "folder/inside"))
            .await,
        Err(ShareError::InUse)
    );
    share
        .rename_no_replace(&file, &file)
        .await
        .expect("its own name");
    assert_eq!(names(share, dir).await, ["file", "folder"]);

    let root = SharePath::root();
    assert_eq!(
        share.stat(&root).await,
        Err(ShareError::NameInvalid(NameRefused::Empty))
    );
    assert_eq!(
        share.create_dir(&root).await,
        Err(ShareError::AlreadyExists)
    );
    assert_eq!(
        share.upload(&root, PLAIN).await.err(),
        Some(ShareError::AlreadyExists)
    );
    assert_eq!(
        share.remove_file(&root).await,
        Err(ShareError::IsADirectory)
    );
    assert_eq!(
        share.remove_empty_dir(&root).await,
        Err(ShareError::AccessDenied)
    );
    assert_eq!(
        share.rename_no_replace(&root, &at(dir, "x")).await,
        Err(ShareError::AccessDenied)
    );
}

/// `file` carries the read-only attribute and holds `bytes`. Leaves nothing.
pub async fn a_read_only_file_stays_until_it_is_cleared(
    share: &Share,
    file: &SharePath,
    bytes: &[u8],
) {
    let dir = file.parent().expect("a folder");
    let renamed = at(&dir, "renamed");
    for _ in 0..2 {
        assert_eq!(share.remove_file(file).await, Err(ShareError::ReadOnly));
    }
    // A rename is no removal, and the attribute goes with the file.
    share
        .rename_no_replace(file, &renamed)
        .await
        .expect("rename");
    assert_eq!(share.remove_file(&renamed).await, Err(ShareError::ReadOnly));
    assert_eq!(read_all(share, &renamed).await, bytes);
    share.clear_read_only(&renamed).await.expect("clear");
    share.clear_read_only(&renamed).await.expect("clear again");
    share.remove_file(&renamed).await.expect("remove");
    assert_eq!(names(share, &dir).await, Vec::<String>::new());
}

/// Uploads, links, copies, renames, reads and listings in flight at once on one share.
pub async fn overlapping_calls_do_not_mix(share: &Share, dir: &SharePath) {
    const SOURCE: usize = 600_000;
    let source = at(dir, "source");
    let bytes = pattern(SOURCE, 7);
    let mut upload = share.upload(&source, PLAIN).await.expect("start");
    upload.write(&bytes).await.expect("write");
    upload.finish().await.expect("finish");

    let handle = std::sync::Arc::new(share.open_read(&source).await.expect("open"));
    let mut tasks = JoinSet::new();
    for task in 0..8_u64 {
        let own = at(dir, &format!("task {task}"));
        let (writer, reader, scanner) = (
            share.clone_handle(),
            share.clone_handle(),
            share.clone_handle(),
        );
        let from = source.clone();
        tasks.spawn({
            let own = own.clone();
            async move {
                writer.create_dir(&own).await.expect("create");
                let dest = at(&own, "file");
                let mine = pattern(200_000, 100 + task);
                let mut upload = writer.upload(&dest, READ_BACK).await.expect("start");
                for chunk in mine.chunks(30_000) {
                    upload.write(chunk).await.expect("write");
                }
                upload.finish().await.expect("finish");
                writer
                    .rename_no_replace(&dest, &at(&own, "renamed"))
                    .await
                    .expect("rename");
                writer
                    .hard_link(&from, &at(&own, "link"))
                    .await
                    .expect("link");
                writer
                    .server_copy(&from, &at(&own, "copy"))
                    .await
                    .expect("copy");
                assert_eq!(read_all(&writer, &at(&own, "renamed")).await, mine);
                assert_eq!(names(&writer, &own).await, ["copy", "link", "renamed"]);
            }
        });
        let (from, all, handle) = (source.clone(), bytes.clone(), handle.clone());
        tasks.spawn(async move {
            for step in 0..20_u64 {
                let offset = (task * 7919 + step * 28_111) % (SOURCE as u64 - 5000);
                let range = offset as usize..offset as usize + 5000;
                assert_eq!(
                    handle.read_at(offset, 5000).await.expect("read"),
                    &all[range.clone()]
                );
                assert_eq!(
                    reader.read_at(&from, offset, 5000).await.expect("read"),
                    &all[range]
                );
            }
        });
        let scanned = dir.clone();
        tasks.spawn(async move {
            for _ in 0..5 {
                assert_eq!(
                    entries(&scanner, &scanned).await["source"].size,
                    SOURCE as u64
                );
            }
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.expect("a task failed");
    }
    assert_eq!(names(share, dir).await.len(), 9);
}

/// Every call on a share whose connection is gone.
pub async fn work(share: &Share, file: &SharePath, mode: WorkOpen) -> WorkHandle {
    share.open_work(file, mode).await.expect("open for work")
}

/// The first `len` bytes from `offset`, or as many as the file has.
pub async fn read_work(file: &WorkHandle, offset: u64, len: usize) -> Vec<u8> {
    let mut bytes = vec![0xAA; len];
    let read = file.read_at(offset, &mut bytes).await.expect("read");
    bytes.truncate(read);
    bytes
}

pub async fn a_work_file_is_written_in_any_order(share: &Share, dir: &SharePath, len: usize) {
    let (name, moved) = (at(dir, "work"), at(dir, "moved"));
    let bytes = pattern(len, 7);
    let file = work(share, &name, WorkOpen::CreateNew).await;
    let piece = len / 7 + 1;
    let pieces: Vec<_> = bytes.chunks(piece).enumerate().collect();
    // Odd ones from the back, then even ones from the front.
    let odd = pieces.iter().rev().filter(|(number, _)| number % 2 == 1);
    let even = pieces.iter().filter(|(number, _)| number % 2 == 0);
    for (number, data) in odd.chain(even) {
        file.write_at((number * piece) as u64, data)
            .await
            .expect("write");
    }
    assert_eq!(file.len().await, Ok(len as u64));
    assert!(read_work(&file, 0, len + 10).await == bytes, "read back");
    // Another handle reads it while it is open.
    assert!(read_all(share, &name).await == bytes, "read by another");

    // In place, across a boundary between pieces.
    file.write_at(piece as u64 - 3, b"rewritten")
        .await
        .expect("write");
    let mut expected = bytes;
    expected[piece - 3..piece + 6].copy_from_slice(b"rewritten");
    assert_eq!(
        read_work(&file, piece as u64 - 4, 11).await,
        expected[piece - 4..piece + 7]
    );
    file.flush().await.expect("flush");
    file.close().await.expect("close");
    share.rename_no_replace(&name, &moved).await.expect("move");
    assert!(read_all(share, &moved).await == expected, "after the move");
}

pub async fn a_work_file_grows_and_shrinks(share: &Share, dir: &SharePath) {
    let file = work(share, &at(dir, "work"), WorkOpen::CreateNew).await;
    assert_eq!(file.len().await, Ok(0));
    assert_eq!(read_work(&file, 0, 10).await, b"");

    file.write_at(100_000, b"end").await.expect("past the end");
    assert_eq!(file.len().await, Ok(100_003));
    assert_eq!(read_work(&file, 99_998, 10).await, b"\0\0end");
    assert!(read_work(&file, 0, 100_000).await == vec![0; 100_000]);
    assert_eq!(read_work(&file, 100_003, 10).await, b"");
    assert_eq!(read_work(&file, 500_000, 10).await, b"");

    file.set_len(100_001).await.expect("shrink");
    assert_eq!(file.len().await, Ok(100_001));
    assert_eq!(read_work(&file, 100_000, 10).await, b"e");
    // What was cut does not come back.
    file.set_len(100_004).await.expect("grow");
    assert_eq!(file.len().await, Ok(100_004));
    assert_eq!(read_work(&file, 100_000, 10).await, b"e\0\0\0");
    file.set_len(0).await.expect("empty");
    assert_eq!(file.len().await, Ok(0));

    file.write_at(5, b"").await.expect("nothing to write");
    assert_eq!(file.len().await, Ok(0));
    let last = i64::MAX.unsigned_abs();
    let too_large = |size| Err(ShareError::TooLarge { size, cap: last });
    assert_eq!(file.write_at(last, b"x").await, too_large(last + 1));
    assert_eq!(file.write_at(u64::MAX, b"x").await, too_large(u64::MAX));
    assert_eq!(file.set_len(last + 1).await, too_large(last + 1));
    assert_eq!(read_work(&file, u64::MAX, 10).await, b"");
    file.close().await.expect("close");
}

pub async fn a_work_file_is_opened_the_way_it_was_asked(share: &Share, dir: &SharePath) {
    let name = at(dir, "work");
    let open = async |file: &SharePath, mode| share.open_work(file, mode).await.err();
    let all = [
        WorkOpen::CreateNew,
        WorkOpen::Existing,
        WorkOpen::CreateOrOpen,
        WorkOpen::Replace,
    ];
    assert_eq!(
        open(&name, WorkOpen::Existing).await,
        Some(ShareError::NotFound)
    );
    assert_eq!(names(share, dir).await, Vec::<String>::new());
    for mode in all {
        assert_eq!(
            open(&at(dir, "none/work"), mode).await,
            Some(ShareError::NotFound)
        );
    }

    let file = work(share, &name, WorkOpen::CreateOrOpen).await;
    file.write_at(0, b"bytes").await.expect("write");
    // One at a time, and a refused one cuts nothing.
    for mode in [
        WorkOpen::Existing,
        WorkOpen::CreateOrOpen,
        WorkOpen::Replace,
    ] {
        assert_eq!(open(&name, mode).await, Some(ShareError::InUse));
    }
    assert_eq!(read_work(&file, 0, 10).await, b"bytes");
    file.close().await.expect("close");

    assert_eq!(
        open(&name, WorkOpen::CreateNew).await,
        Some(ShareError::AlreadyExists)
    );
    for mode in [WorkOpen::Existing, WorkOpen::CreateOrOpen] {
        let file = work(share, &name, mode).await;
        assert_eq!(read_work(&file, 0, 10).await, b"bytes");
        // Dropped, not closed: the next open finds it free.
        drop(file);
    }
    // Cut when it is there, and made when it is not.
    for _ in 0..2 {
        let file = work(share, &name, WorkOpen::Replace).await;
        assert_eq!(file.len().await, Ok(0));
        file.write_at(0, b"new").await.expect("write");
        assert_eq!(read_work(&file, 0, 10).await, b"new");
        file.close().await.expect("close");
        assert_eq!(read_all(share, &name).await, b"new");
        share.remove_file(&name).await.expect("remove");
    }

    for folder in [&path(""), dir] {
        assert_eq!(
            open(folder, WorkOpen::CreateNew).await,
            Some(ShareError::AlreadyExists)
        );
        for mode in [
            WorkOpen::Existing,
            WorkOpen::CreateOrOpen,
            WorkOpen::Replace,
        ] {
            assert_eq!(open(folder, mode).await, Some(ShareError::IsADirectory));
        }
    }
}

/// The facts of an open file are what `stat` says of its name.
pub async fn an_open_file_says_what_it_is(share: &Share, dir: &SharePath) {
    let name = at(dir, "work");
    let file = work(share, &name, WorkOpen::CreateNew).await;
    file.write_at(100, b"end").await.expect("write");
    file.flush().await.expect("flush");
    let facts = file.facts().await.expect("facts");
    assert_eq!(facts.size, 103);
    assert!(!facts.read_only);
    let stat = share.stat(&name).await.expect("stat");
    assert_eq!(facts.identity, stat.identity);
    assert_eq!(facts.created, stat.created);
    assert_eq!(stat.size, 103);
    file.close().await.expect("close");

    share.set_read_only(&name, true).await.expect("read-only");
    let stat = share.stat(&name).await.expect("stat");
    let reader = share.open_read(&name).await.expect("open");
    let read = reader.facts().await.expect("facts");
    assert_eq!((read.size, read.read_only), (103, true));
    assert_eq!(read.identity, facts.identity);
    assert_eq!(read.modified, stat.modified);
    assert_eq!(read.created, stat.created);
    reader.close().await;
    share.set_read_only(&name, false).await.expect("writable");
}

/// A handle that is open on a file neither keeps it from getting another name
/// nor loses it by that.
pub async fn a_file_moves_under_its_open_handles(share: &Share, dir: &SharePath) {
    let (first, second, third) = (at(dir, "first"), at(dir, "second"), at(dir, "third"));
    let file = work(share, &first, WorkOpen::CreateNew).await;
    file.write_at(0, b"before").await.expect("write");
    file.flush().await.expect("flush");
    let reader = share.open_read(&first).await.expect("open");

    share
        .rename_no_replace(&first, &second)
        .await
        .expect("rename");
    share.write_small(&first, b"other").await.expect("write");
    file.write_at(6, b" and after").await.expect("write");
    file.flush().await.expect("flush");
    assert_eq!(reader.read_at(0, 6).await.expect("read"), b"before");

    share.write_small(&third, b"old").await.expect("write");
    share.rename_replace(&second, &third).await.expect("rename");
    file.write_at(0, b"BEFORE").await.expect("write");
    assert_eq!(read_work(&file, 0, 100).await, b"BEFORE and after");
    let facts = file.facts().await.expect("facts");
    file.close().await.expect("close");
    assert_eq!(reader.read_at(0, 6).await.expect("read"), b"BEFORE");
    reader.close().await;

    assert_eq!(names(share, dir).await, ["first", "third"]);
    assert_eq!(read_all(share, &third).await, b"BEFORE and after");
    assert_eq!(read_all(share, &first).await, b"other");
    let stat = share.stat(&third).await.expect("stat");
    assert_eq!(stat.identity, facts.identity);
}

/// Whether a server gives up the name of an open file at once is its own
/// matter. It is free when the handles are closed, and the one refusal on the
/// way there is `InUse`.
pub async fn a_file_is_removed_under_its_open_handles(share: &Share, dir: &SharePath) {
    let name = at(dir, "work");
    let file = work(share, &name, WorkOpen::CreateNew).await;
    file.write_at(0, b"bytes").await.expect("write");
    let reader = share.open_read(&name).await.expect("open");
    share.remove_file(&name).await.expect("remove");
    assert_eq!(read_work(&file, 0, 10).await, b"bytes");
    assert_eq!(reader.read_at(0, 5).await.expect("read"), b"bytes");
    reader.close().await;
    file.close().await.expect("close");
    assert_eq!(names(share, dir).await, Vec::<String>::new());

    let (new, target) = (at(dir, "new"), at(dir, "target"));
    share.write_small(&new, b"new").await.expect("write");
    share.write_small(&target, b"old").await.expect("write");
    let reader = share.open_read(&target).await.expect("open");
    let replaced = share.rename_replace(&new, &target).await;
    assert_eq!(reader.read_at(0, 3).await.expect("read"), b"old");
    reader.close().await;
    match replaced {
        Ok(()) => {}
        Err(ShareError::InUse) => share.rename_replace(&new, &target).await.expect("rename"),
        Err(error) => panic!("{error}"),
    }
    assert_eq!(names(share, dir).await, ["target"]);
    assert_eq!(read_all(share, &target).await, b"new");
}

pub async fn a_folder_goes_with_everything_in_it(share: &Share, dir: &SharePath) {
    let top = at(dir, "top");
    assert_eq!(share.remove_dir_all(&top).await, Err(ShareError::NotFound));
    assert_eq!(
        share.remove_dir_all(&path("")).await,
        Err(ShareError::AccessDenied)
    );
    let beside = at(dir, "beside");
    share.write_small(&beside, b"stays").await.expect("write");
    assert_eq!(
        share.remove_dir_all(&beside).await,
        Err(ShareError::NotADirectory)
    );

    share.create_dir(&top).await.expect("create");
    share.remove_dir_all(&top).await.expect("an empty one");
    assert_eq!(names(share, dir).await, ["beside"]);

    // Deeper than any number of listings it could keep open, with something
    // on both sides of the way down.
    let mut at_depth = top.clone();
    for _ in 0..30 {
        share.create_dir_all(&at_depth).await.expect("create");
        for file in ["a", "z"] {
            share
                .write_small(&at(&at_depth, file), b"x")
                .await
                .expect("write");
        }
        share.create_dir(&at(&at_depth, "y")).await.expect("create");
        at_depth = at(&at_depth, "m");
    }
    for index in 0..150 {
        let file = at(&top, &format!("file {index}"));
        share.write_small(&file, b"x").await.expect("write");
    }
    for locked in [at(&top, "a"), at(&top, "m/z"), at(&top, "m/y")] {
        share.set_read_only(&locked, true).await.expect("read-only");
    }
    share.remove_dir_all(&top).await.expect("remove");
    assert_eq!(names(share, dir).await, ["beside"]);
    assert_eq!(read_all(share, &beside).await, b"stays");
}

pub async fn the_read_only_attribute_is_set_and_cleared(share: &Share, dir: &SharePath) {
    let file = at(dir, "file");
    assert_eq!(
        share.set_read_only(&file, true).await,
        Err(ShareError::NotFound)
    );
    share.write_small(&file, b"bytes").await.expect("write");
    let modified = share.stat(&file).await.expect("stat").modified;
    for read_only in [true, true, false, false, true] {
        share.set_read_only(&file, read_only).await.expect("set");
        let stat = share.stat(&file).await.expect("stat");
        assert_eq!((stat.read_only, stat.modified), (read_only, modified));
        assert_eq!(entries(share, dir).await["file"].read_only, read_only);
    }
    for mode in [
        WorkOpen::Existing,
        WorkOpen::CreateOrOpen,
        WorkOpen::Replace,
    ] {
        assert_eq!(
            share.open_work(&file, mode).await.err(),
            Some(ShareError::AccessDenied)
        );
    }
    assert_eq!(read_all(share, &file).await, b"bytes");
    assert_eq!(share.remove_file(&file).await, Err(ShareError::ReadOnly));
    share.set_read_only(&file, false).await.expect("clear");
    share.remove_file(&file).await.expect("remove");
}

/// The attribute goes to the open file and not to what has its old name, and
/// the handle that set it can still write.
pub async fn an_open_file_is_marked_read_only(share: &Share, dir: &SharePath) {
    let (first, second) = (at(dir, "first"), at(dir, "second"));
    let file = work(share, &first, WorkOpen::CreateNew).await;
    file.write_at(0, b"before").await.expect("write");
    share
        .rename_no_replace(&first, &second)
        .await
        .expect("rename");
    share.write_small(&first, b"other").await.expect("write");

    for read_only in [true, true, false, false, true] {
        file.set_read_only(read_only).await.expect("set");
        assert_eq!(file.facts().await.expect("facts").read_only, read_only);
        let entries = entries(share, dir).await;
        assert_eq!(entries["second"].read_only, read_only);
        assert!(!entries["first"].read_only);
    }
    file.write_at(6, b" and after").await.expect("write");
    file.write_at(20, b"far").await.expect("write");
    file.set_len(16).await.expect("shrink");
    file.flush().await.expect("flush");
    assert_eq!(read_work(&file, 0, 100).await, b"before and after");
    file.close().await.expect("close");

    assert_eq!(
        share.open_work(&second, WorkOpen::Existing).await.err(),
        Some(ShareError::AccessDenied)
    );
    assert_eq!(read_all(share, &second).await, b"before and after");
    share.set_read_only(&second, false).await.expect("clear");
}

pub async fn room_is_set_aside_for_a_work_file(share: &Share, dir: &SharePath) {
    let file = work(share, &at(dir, "work"), WorkOpen::CreateNew).await;
    file.write_at(0, b"bytes").await.expect("write");
    file.reserve(100_000).await.expect("reserve");
    assert_eq!(file.len().await, Ok(100_000));
    assert_eq!(read_work(&file, 0, 8).await, b"bytes\0\0\0");
    for shorter in [0, 10, 100_000] {
        file.reserve(shorter).await.expect("reserve");
        assert_eq!(file.len().await, Ok(100_000));
    }
    assert_eq!(read_work(&file, 0, 5).await, b"bytes");
    let last = i64::MAX.unsigned_abs();
    assert_eq!(
        file.reserve(last + 1).await,
        Err(ShareError::TooLarge {
            size: last + 1,
            cap: last
        })
    );
    file.close().await.expect("close");
}

/// The answer agrees with what the share said it has.
pub async fn a_work_file_is_marked_sparse(share: &Share, dir: &SharePath) {
    let file = work(share, &at(dir, "work"), WorkOpen::CreateNew).await;
    file.write_at(0, b"bytes").await.expect("write");
    match (share.capabilities().sparse_files, file.mark_sparse().await) {
        (SparseFiles::Supported | SparseFiles::Unknown, Ok(())) => {
            file.mark_sparse().await.expect("again");
        }
        (SparseFiles::Unsupported | SparseFiles::Unknown, Err(ShareError::SparseUnsupported)) => {}
        (said, answered) => panic!("{said:?}, {answered:?}"),
    }
    file.write_at(1_000_000, b"far").await.expect("write");
    assert_eq!(read_work(&file, 0, 8).await, b"bytes\0\0\0");
    assert_eq!(read_work(&file, 999_999, 9).await, b"\0far");
    file.close().await.expect("close");
}

pub async fn writers_and_readers_of_one_work_file_do_not_mix(
    share: &Share,
    dir: &SharePath,
    piece: usize,
) {
    const WRITERS: usize = 12;
    let name = at(dir, "work");
    let file = Arc::new(work(share, &name, WorkOpen::CreateNew).await);
    let mut tasks = JoinSet::new();
    for number in 0..WRITERS {
        let file = Arc::clone(&file);
        tasks.spawn(async move {
            let bytes = pattern(piece, number as u64);
            let offset = ((WRITERS - 1 - number) * piece) as u64;
            file.write_at(offset, &bytes).await.expect("write");
            assert!(
                read_work(&file, offset, piece).await == bytes,
                "writer {number} read something else"
            );
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.expect("a writer");
    }
    file.flush().await.expect("flush");
    let expected: Vec<u8> = (0..WRITERS)
        .rev()
        .flat_map(|number| pattern(piece, number as u64))
        .collect();
    assert!(read_work(&file, 0, expected.len()).await == expected);
    drop(file);
    assert!(read_all(share, &name).await == expected);
}

pub async fn every_call_says_the_connection_is_lost(share: &Share, dir: &SharePath) {
    let (a, b) = (at(dir, "a"), at(dir, "b"));
    let lost = ShareError::ConnectionLost;
    let checkpoint = Checkpoint {
        offset: 0,
        digest: Some(0),
        identity: smb_share::FileIdentity { volume: 1, file: 1 },
        temp: name("temp"),
    };
    assert_eq!(share.free_space().await.err(), Some(lost.clone()));
    assert_eq!(share.stat(&a).await.err(), Some(lost.clone()));
    assert_eq!(share.list(dir).await.err(), Some(lost.clone()));
    assert_eq!(share.create_dir(&a).await.err(), Some(lost.clone()));
    assert_eq!(share.create_dir_all(&a).await.err(), Some(lost.clone()));
    assert_eq!(share.remove_file(&a).await.err(), Some(lost.clone()));
    assert_eq!(share.remove_empty_dir(&a).await.err(), Some(lost.clone()));
    assert_eq!(share.remove_dir_all(&a).await.err(), Some(lost.clone()));
    assert_eq!(
        share.set_read_only(&a, true).await.err(),
        Some(lost.clone())
    );
    assert_eq!(
        share.rename_no_replace(&a, &b).await.err(),
        Some(lost.clone())
    );
    assert_eq!(share.rename_replace(&a, &b).await.err(), Some(lost.clone()));
    assert_eq!(share.hard_link(&a, &b).await.err(), Some(lost.clone()));
    assert_eq!(share.server_copy(&a, &b).await.err(), Some(lost.clone()));
    assert_eq!(
        share.start_server_copy(&a, &b).await.err(),
        Some(lost.clone())
    );
    for prefer in [Prefer::Link, Prefer::Rename, Prefer::Copy] {
        assert_eq!(share.place(&a, &b, prefer).await.err(), Some(lost.clone()));
    }
    assert_eq!(share.read_at(&a, 0, 1).await.err(), Some(lost.clone()));
    assert_eq!(share.open_read(&a).await.err(), Some(lost.clone()));
    assert_eq!(share.read_small(&a, 1).await.err(), Some(lost.clone()));
    for mode in [
        WorkOpen::CreateNew,
        WorkOpen::Existing,
        WorkOpen::CreateOrOpen,
        WorkOpen::Replace,
    ] {
        assert_eq!(share.open_work(&a, mode).await.err(), Some(lost.clone()));
    }
    assert_eq!(share.write_small(&a, b"x").await.err(), Some(lost.clone()));
    assert_eq!(
        share.write_small_replacing(&a, b"x").await.err(),
        Some(lost.clone())
    );
    assert_eq!(
        share.set_modified(&a, SystemTime::UNIX_EPOCH).await.err(),
        Some(lost.clone())
    );
    assert_eq!(share.clear_read_only(&a).await.err(), Some(lost.clone()));
    assert_eq!(share.upload(&a, PLAIN).await.err(), Some(lost.clone()));
    assert_eq!(
        share.resume_upload(&a, &checkpoint, PLAIN).await.err(),
        Some(lost)
    );
}
