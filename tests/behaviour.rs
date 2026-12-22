//! The behaviour of a share, against the in-memory engine.
#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod scenarios;

use scenarios::{
    PLAIN, READ_BACK, at, every_call_says_the_connection_is_lost, name, names, path, pattern,
    read_all, read_work, resume_and_finish, upload_to_checkpoint, work,
};
use smb_share::{
    Checkpoint, Command, MemoryShare, Placement, Prefer, Share, ShareError, SharePath,
    VerifyFailure, WorkOpen,
};

const ROOM: u64 = 64 * 1024 * 1024;

/// An empty share, a connection to it, and an empty folder on it.
async fn fresh() -> (MemoryShare, Share, SharePath) {
    let memory = MemoryShare::new(ROOM);
    let share = memory.share();
    let dir = path("dir");
    share.create_dir(&dir).await.expect("create the folder");
    (memory, share, dir)
}

/// One test per scenario that needs only a share and an empty folder.
macro_rules! scenarios {
    ($($name:ident $(($($extra:expr),+))?;)+) => {$(
        #[tokio::test]
        async fn $name() {
            let (_memory, share, dir) = fresh().await;
            scenarios::$name(&share, &dir $($(, $extra)+)?).await;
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
    read_back_accepts_what_was_written(5_000_000);
    an_upload_carries_its_modified_time;
    a_file_being_written_is_in_use;
    a_dropped_upload_can_be_resumed;
    a_resume_is_refused_when_the_file_is_not_the_one;
    abort_removes_the_temporary_file;
    two_uploads_to_one_name_do_not_meet;
    rename_moves_files_and_folders;
    rename_no_replace_keeps_what_is_there;
    rename_replace_is_for_files_only;
    a_hard_link_is_the_same_file;
    server_copy_makes_another_file;
    place_does_what_was_preferred;
    place_never_overwrites;
    small_files_are_capped_and_exclusive;
    write_small_replacing_swaps_in;
    names_match_in_any_case_and_keep_theirs;
    reads_return_the_range_asked_for(500_000);
    removal_checks_what_it_removes;
    paths_that_make_no_sense_are_refused;
    a_work_file_is_written_in_any_order(300_000);
    a_work_file_grows_and_shrinks;
    a_work_file_is_opened_the_way_it_was_asked;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overlapping_calls_do_not_mix() {
    let (_memory, share, dir) = fresh().await;
    scenarios::overlapping_calls_do_not_mix(&share, &dir).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writers_and_readers_of_one_work_file_do_not_mix() {
    let (_memory, share, dir) = fresh().await;
    scenarios::writers_and_readers_of_one_work_file_do_not_mix(&share, &dir, 100_000).await;
}

#[tokio::test]
async fn a_lost_connection_takes_what_a_work_file_did_not_flush() {
    let (memory, share, dir) = fresh().await;
    let name = at(&dir, "work");
    let free = async || memory.share().free_space().await.expect("space").free_bytes;
    let before = free().await;
    let file = work(&share, &name, WorkOpen::CreateNew).await;
    file.write_at(10, b"flushed").await.expect("write");
    file.flush().await.expect("flush");
    file.write_at(0, b"0123456789").await.expect("write");
    file.set_len(12).await.expect("shrink");
    memory.drop_after(3, 0);
    let error = file.write_at(12, b"lost").await.expect_err("lost");
    assert_eq!(error, ShareError::ConnectionLost);
    assert!(error.is_retryable());

    let lost = ShareError::ConnectionLost;
    assert_eq!(file.write_at(0, b"x").await, Err(lost.clone()));
    assert_eq!(file.read_at(0, &mut [0]).await, Err(lost.clone()));
    assert_eq!(file.set_len(0).await, Err(lost.clone()));
    assert_eq!(file.len().await, Err(lost.clone()));
    assert_eq!(file.flush().await, Err(lost.clone()));
    assert_eq!(file.close().await, Err(lost));

    assert_eq!(
        memory.file_bytes(&name).as_deref(),
        Some(&b"\0\0\0\0\0\0\0\0\0\0flushed"[..])
    );
    assert_eq!(free().await, before - 17);
    let again = work(&memory.share(), &name, WorkOpen::Existing).await;
    again.write_at(0, b"again").await.expect("write");
}

#[tokio::test]
async fn a_work_file_passes_on_what_the_server_said() {
    let (memory, share, dir) = fresh().await;
    let name = at(&dir, "work");
    let file = work(&share, &name, WorkOpen::CreateNew).await;
    memory.short_next_write(4);
    assert_eq!(
        file.write_at(0, b"abcdef").await,
        Err(ShareError::ShortWrite { sent: 6, wrote: 4 })
    );
    file.write_at(0, b"abcdef").await.expect("the next one");

    memory.fail_next_flush(ShareError::FlushUnsupported);
    assert_eq!(file.flush().await, Err(ShareError::FlushUnsupported));
    assert_eq!(memory.durable_bytes(&name), Some(0));
    file.flush().await.expect("the next one");
    assert_eq!(memory.durable_bytes(&name), Some(6));

    memory.fail_next_write(ShareError::QuotaExceeded);
    assert_eq!(file.write_at(6, b"x").await, Err(ShareError::QuotaExceeded));
    assert_eq!(file.set_len(ROOM + 1).await, Err(ShareError::NoRoom));
    assert_eq!(file.write_at(ROOM, b"x").await, Err(ShareError::NoRoom));
    assert_eq!(read_work(&file, 0, 10).await, b"abcdef");
    file.close().await.expect("close");

    assert!(memory.set_read_only(&name));
    assert_eq!(
        share.open_work(&name, WorkOpen::Existing).await.err(),
        Some(ShareError::AccessDenied)
    );
}

#[tokio::test]
async fn a_length_that_differs_fails_the_check() {
    for options in [PLAIN, READ_BACK] {
        let (memory, share, dir) = fresh().await;
        let dest = at(&dir, "file");
        let (upload, checkpoint) = upload_to_checkpoint(&share, &dest, options, &[1; 10], 10).await;
        assert!(memory.append(&at(&dir, checkpoint.temp.as_str()), &[2; 100]));
        assert_eq!(
            upload.finish().await.err(),
            Some(ShareError::VerifyFailed(VerifyFailure::SizeDiffers {
                wrote: 10,
                found: 110,
            }))
        );
        assert_eq!(names(&share, &dir).await, Vec::<String>::new());
    }
}

#[tokio::test]
async fn a_long_listing_comes_in_batches() {
    let (_memory, share, dir) = fresh().await;
    let batches = scenarios::a_listing_says_what_stat_says(&share, &dir, 200).await;
    assert!(batches > 1, "{batches}");
}

#[tokio::test]
async fn read_back_catches_a_flipped_byte() {
    // The first byte, one on a read boundary, and the last.
    for flipped in [0, 65_536, 199_999] {
        let (memory, share, dir) = fresh().await;
        let dest = at(&dir, "file");
        let mut upload = share.upload(&dest, READ_BACK).await.expect("start");
        upload.write(&pattern(200_000, 1)).await.expect("write");
        memory.flip_on_read(flipped);
        assert_eq!(
            upload.finish().await.err(),
            Some(ShareError::VerifyFailed(VerifyFailure::ContentDiffers))
        );
        assert_eq!(names(&share, &dir).await, Vec::<String>::new());
    }
}

#[tokio::test]
async fn read_back_leaves_what_a_replacing_upload_would_have_replaced() {
    let (memory, share, dir) = fresh().await;
    let dest = at(&dir, "file");
    share.write_small(&dest, b"old").await.expect("write");
    let options = smb_share::UploadOptions {
        replace: true,
        ..READ_BACK
    };
    let mut upload = share.upload(&dest, options).await.expect("start");
    upload.write(b"new bytes").await.expect("write");
    memory.flip_on_read(4);
    assert_eq!(
        upload.finish().await.err(),
        Some(ShareError::VerifyFailed(VerifyFailure::ContentDiffers))
    );
    assert_eq!(names(&share, &dir).await, ["file"]);
    assert_eq!(read_all(&share, &dest).await, b"old");
}

#[tokio::test]
async fn an_upload_resumes_after_the_connection_drops() {
    let bytes = pattern(400_000, 2);
    // What the server kept past the checkpoint: nothing, a little, and more than the whole file.
    for tail in [0, 1000, 1_000_000] {
        for options in [PLAIN, READ_BACK] {
            let (memory, share, dir) = fresh().await;
            let dest = at(&dir, "file");
            let (mut upload, checkpoint) =
                upload_to_checkpoint(&share, &dest, options, &bytes, 150_000).await;
            memory.drop_after(100_000, tail);
            assert_eq!(
                upload.write(&bytes[150_000..300_000]).await,
                Err(ShareError::ConnectionLost)
            );
            assert_eq!(
                upload.finish().await.err(),
                Some(ShareError::ConnectionLost)
            );
            every_call_says_the_connection_is_lost(&share, &dir).await;

            let temp = at(&dir, checkpoint.temp.as_str());
            assert_eq!(memory.durable_bytes(&temp), Some(150_000));
            let kept = memory.file_bytes(&temp).expect("the temporary file");
            assert_eq!(kept.len() as u64, 150_000 + tail);
            assert_eq!(kept[..150_000], bytes[..150_000]);

            let again = memory.share();
            assert_eq!(again.stat(&dest).await, Err(ShareError::NotFound));
            resume_and_finish(&again, &dest, &checkpoint, options, &bytes).await;
            assert_eq!(names(&again, &dir).await, ["file"]);
        }
    }
}

#[tokio::test]
async fn a_resumed_read_back_checks_the_part_written_before() {
    let (memory, share, dir) = fresh().await;
    let dest = at(&dir, "file");
    let bytes = pattern(200_000, 3);
    let (upload, checkpoint) =
        upload_to_checkpoint(&share, &dest, READ_BACK, &bytes, 100_000).await;
    drop(upload);
    let mut upload = share
        .resume_upload(&dest, &checkpoint, READ_BACK)
        .await
        .expect("resume");
    upload.write(&bytes[100_000..]).await.expect("write");
    memory.flip_on_read(50_000);
    assert_eq!(
        upload.finish().await.err(),
        Some(ShareError::VerifyFailed(VerifyFailure::ContentDiffers))
    );
    assert_eq!(names(&share, &dir).await, Vec::<String>::new());
}

#[tokio::test]
async fn a_lost_connection_ends_open_files_and_listings_too() {
    let (memory, share, dir) = fresh().await;
    share
        .write_small(&at(&dir, "a"), b"x")
        .await
        .expect("write");
    let reader = share.open_read(&at(&dir, "a")).await.expect("open");
    let mut listing = share.list(&dir).await.expect("list");
    let sibling = share.clone_handle();
    let apart = memory.share();
    memory.drop_after(0, 0);
    assert_eq!(
        share.write_small(&at(&dir, "b"), b"x").await,
        Err(ShareError::ConnectionLost)
    );
    assert_eq!(reader.read_at(0, 1).await, Err(ShareError::ConnectionLost));
    assert_eq!(
        listing.next_batch().await.err(),
        Some(ShareError::ConnectionLost)
    );
    every_call_says_the_connection_is_lost(&sibling, &dir).await;
    assert_eq!(read_all(&apart, &at(&dir, "a")).await, b"x");
}

#[tokio::test]
async fn closing_one_handle_ends_the_session_for_all_of_them() {
    let (memory, share, dir) = fresh().await;
    let sibling = share.clone_handle();
    share.close().await;
    every_call_says_the_connection_is_lost(&sibling, &dir).await;
    assert_eq!(names(&memory.share(), &path("")).await, [dir.to_string()]);
}

#[tokio::test]
async fn a_failed_write_is_the_uploads_answer() {
    for error in [
        ShareError::AccessDenied,
        ShareError::QuotaExceeded,
        ShareError::Protocol {
            command: Command::Write,
            status: 0xC000_0185,
        },
    ] {
        let (memory, share, dir) = fresh().await;
        let dest = at(&dir, "file");
        let mut upload = share.upload(&dest, PLAIN).await.expect("start");
        upload.write(b"first").await.expect("write");
        memory.fail_next_write(error.clone());
        assert_eq!(upload.write(b"second").await, Err(error.clone()));
        assert_eq!(upload.finish().await.err(), Some(error));
        assert_eq!(share.stat(&dest).await, Err(ShareError::NotFound));
    }
}

#[tokio::test]
async fn running_out_of_room_is_no_room() {
    let memory = MemoryShare::new(1000);
    let share = memory.share();
    let dest = path("file");
    let mut upload = share.upload(&dest, PLAIN).await.expect("start");
    upload.write(&[1; 900]).await.expect("it fits");
    let space = share.free_space().await.expect("space");
    assert_eq!((space.free_bytes, space.total_bytes), (100, 1000));
    assert_eq!(upload.write(&[1; 101]).await, Err(ShareError::NoRoom));
    upload.abort().await;
    assert_eq!(share.free_space().await.expect("space").free_bytes, 1000);

    share.write_small(&dest, &[1; 600]).await.expect("it fits");
    assert_eq!(
        share.server_copy(&dest, &path("copy")).await,
        Err(ShareError::NoRoom)
    );
    assert_eq!(
        share.write_small(&path("small"), &[1; 401]).await,
        Err(ShareError::NoRoom)
    );
    share.hard_link(&dest, &path("link")).await.expect("link");
    assert_eq!(share.free_space().await.expect("space").free_bytes, 400);
    share.remove_file(&dest).await.expect("remove");
    assert_eq!(share.free_space().await.expect("space").free_bytes, 400);
    share.remove_file(&path("link")).await.expect("remove");
    assert_eq!(share.free_space().await.expect("space").free_bytes, 1000);
}

#[tokio::test]
async fn a_failed_small_write_leaves_nothing() {
    let (memory, share, dir) = fresh().await;
    let file = at(&dir, "file");
    memory.fail_next_write(ShareError::NoRoom);
    assert_eq!(
        share.write_small(&file, b"x").await,
        Err(ShareError::NoRoom)
    );
    assert_eq!(names(&share, &dir).await, Vec::<String>::new());

    share.write_small(&file, b"old").await.expect("write");
    memory.fail_next_write(ShareError::NoRoom);
    assert_eq!(
        share.write_small_replacing(&file, b"new").await,
        Err(ShareError::NoRoom)
    );
    assert_eq!(names(&share, &dir).await, ["file"]);
    assert_eq!(read_all(&share, &file).await, b"old");
}

#[tokio::test]
async fn links_share_bytes_and_are_counted() {
    let (memory, share, dir) = fresh().await;
    let (a, b) = (at(&dir, "a"), at(&dir, "b"));
    share.write_small(&a, b"bytes").await.expect("write");
    assert_eq!(memory.link_count(&a), Some(1));
    share.hard_link(&a, &b).await.expect("link");
    assert_eq!(memory.link_count(&a), Some(2));
    assert_eq!(memory.link_count(&b), Some(2));
    share.remove_file(&a).await.expect("remove");
    assert_eq!(memory.link_count(&b), Some(1));
    assert_eq!(memory.file_bytes(&b).as_deref(), Some(&b"bytes"[..]));
}

#[tokio::test]
async fn place_copies_only_when_links_are_unsupported() {
    let (memory, share, dir) = fresh().await;
    let from = at(&dir, "from");
    share.write_small(&from, b"bytes").await.expect("write");
    memory.set_links_supported(false);
    assert_eq!(
        share.hard_link(&from, &at(&dir, "x")).await,
        Err(ShareError::LinksUnsupported)
    );
    assert_eq!(
        share.place(&from, &at(&dir, "to"), Prefer::Link).await,
        Ok(Placement::Copied { bytes: 5 })
    );
    assert_eq!(read_all(&share, &at(&dir, "to")).await, b"bytes");
    assert_eq!(memory.link_count(&from), Some(1));
    // The copy it falls back to does not overwrite either.
    assert_eq!(
        share.place(&from, &at(&dir, "to"), Prefer::Link).await,
        Err(ShareError::AlreadyExists)
    );

    memory.set_copy_supported(false);
    for prefer in [Prefer::Link, Prefer::Copy] {
        assert_eq!(
            share.place(&from, &at(&dir, "none"), prefer).await,
            Err(ShareError::CopyUnsupported)
        );
    }
    assert_eq!(names(&share, &dir).await, ["from", "to"]);

    // With links on, no other failure turns into a copy.
    memory.set_links_supported(true);
    memory.set_copy_supported(true);
    assert_eq!(
        share
            .place(&at(&dir, "missing"), &at(&dir, "none"), Prefer::Link)
            .await,
        Err(ShareError::NotFound)
    );
    assert_eq!(names(&share, &dir).await, ["from", "to"]);
}

#[tokio::test]
async fn a_read_only_file_stays_until_it_is_cleared() {
    let (memory, share, dir) = fresh().await;
    let file = at(&dir, "read-only");
    share.write_small(&file, b"bytes").await.expect("write");
    assert!(memory.set_read_only(&file));
    scenarios::a_read_only_file_stays_until_it_is_cleared(&share, &file, b"bytes").await;
}

#[tokio::test]
async fn a_read_only_file_is_not_replaced() {
    let (memory, share, dir) = fresh().await;
    let (file, new) = (at(&dir, "file"), at(&dir, "new"));
    share.write_small(&file, b"old").await.expect("write");
    share.write_small(&new, b"new").await.expect("write");
    assert!(memory.set_read_only(&file));
    assert_eq!(
        share.rename_replace(&new, &file).await,
        Err(ShareError::ReadOnly)
    );
    assert_eq!(
        share.write_small_replacing(&file, b"other").await,
        Err(ShareError::ReadOnly)
    );
    assert_eq!(names(&share, &dir).await, ["file", "new"]);
    assert_eq!(read_all(&share, &file).await, b"old");
}

#[tokio::test]
async fn a_checkpoint_that_does_not_decode_is_an_error() {
    let checkpoint = Checkpoint {
        offset: 0x0102_0304_0506_0708,
        identity: smb_share::FileIdentity {
            volume: u64::MAX,
            file: 7,
        },
        temp: name(".smbshare-0123456789abcdef.part"),
    };
    let saved = checkpoint.to_bytes();
    let read = Checkpoint::from_bytes(&saved).expect("a round trip");
    assert_eq!(read.offset, checkpoint.offset);
    assert_eq!(read.identity, checkpoint.identity);
    assert_eq!(read.temp, checkpoint.temp);

    let mut newer = saved.clone();
    newer[0] = newer[0].wrapping_add(1);
    let numbers_alone = &saved[..saved.len() - checkpoint.temp.as_str().len()];
    for bytes in [&[][..], &saved[..1], &saved[..12], numbers_alone, &newer] {
        assert_eq!(
            Checkpoint::from_bytes(bytes).err(),
            Some(ShareError::CheckpointUnreadable)
        );
    }
}
