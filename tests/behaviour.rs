//! The behaviour of a share, against the in-memory engine.
#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod scenarios;

use std::future::Future;
use std::ops::Range;
use std::task::Poll;

use crc_turbo::{CrcAlgorithm, checksum};
use scenarios::{
    PLAIN, READ_BACK, REPLACING, at, every_call_says_the_connection_is_lost, name, names, path,
    pattern, read_all, read_work, resume_and_finish, upload_to_checkpoint, work,
};
use smb_share::{
    Checkpoint, Command, CopyAbort, EntryKind, MemoryShare, Placement, Prefer, ReadAhead,
    ReadHandle, Share, ShareError, SharePath, SparseFiles, VerifyFailure, WorkOpen,
};

const ROOM: u64 = 64 * 1024 * 1024;

/// What a checkpoint says about the bytes before it.
fn crc(bytes: &[u8]) -> u64 {
    checksum(CrcAlgorithm::Crc64Nvme, bytes)
}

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
    reads_return_the_range_asked_for(500_000);
    removal_checks_what_it_removes;
    paths_that_make_no_sense_are_refused;
    a_work_file_is_written_in_any_order(300_000);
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
    assert_eq!(file.facts().await, Err(lost.clone()));
    assert_eq!(file.mark_sparse().await, Err(lost.clone()));
    assert_eq!(file.set_read_only(true).await, Err(lost.clone()));
    assert_eq!(file.reserve(1).await, Err(lost.clone()));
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
async fn a_share_without_sparse_files_or_reservations_says_so() {
    let (memory, share, dir) = fresh().await;
    let name = at(&dir, "work");
    let file = work(&share, &name, WorkOpen::CreateNew).await;
    file.write_at(0, b"bytes").await.expect("write");

    assert_eq!(memory.is_sparse(&name), Some(false));
    memory.set_sparse_supported(false);
    assert_eq!(share.capabilities().sparse_files, SparseFiles::Unsupported);
    assert_eq!(file.mark_sparse().await, Err(ShareError::SparseUnsupported));
    assert_eq!(memory.is_sparse(&name), Some(false));
    memory.set_sparse_supported(true);
    assert_eq!(share.capabilities().sparse_files, SparseFiles::Supported);
    file.mark_sparse().await.expect("mark");
    assert_eq!(memory.is_sparse(&name), Some(true));

    memory.set_reserve_supported(false);
    assert_eq!(file.reserve(10).await, Err(ShareError::ReserveUnsupported));
    memory.set_reserve_supported(true);
    memory.fail_next_reserve(ShareError::QuotaExceeded);
    assert_eq!(file.reserve(10).await, Err(ShareError::QuotaExceeded));
    assert_eq!(file.reserve(ROOM + 1).await, Err(ShareError::NoRoom));
    assert_eq!(file.len().await, Ok(5));
    file.reserve(ROOM).await.expect("reserve");
    let space = share.free_space().await.expect("space");
    assert_eq!(space.free_bytes, 0);
    file.close().await.expect("close");

    // An emptied file keeps its mark, and gives its room back.
    drop(work(&share, &name, WorkOpen::Replace).await);
    assert_eq!(memory.is_sparse(&name), Some(true));
    let space = share.free_space().await.expect("space");
    assert_eq!(space.free_bytes, ROOM);
}

#[tokio::test]
async fn a_name_is_free_as_soon_as_an_open_file_loses_it() {
    let (memory, share, dir) = fresh().await;
    let (name, new) = (at(&dir, "work"), at(&dir, "new"));
    let file = work(&share, &name, WorkOpen::CreateNew).await;
    file.write_at(0, b"old").await.expect("write");
    share.write_small(&new, b"new").await.expect("write");
    share.rename_replace(&new, &name).await.expect("rename");
    file.write_at(3, b"er").await.expect("write");
    assert_eq!(read_work(&file, 0, 10).await, b"older");
    assert_eq!(memory.file_bytes(&name).as_deref(), Some(&b"new"[..]));
    share.remove_file(&name).await.expect("remove");
    share.write_small(&name, b"third").await.expect("write");
    file.close().await.expect("close");
    assert_eq!(read_all(&share, &name).await, b"third");
}

#[tokio::test]
async fn a_link_is_removed_and_what_it_leads_to_stays() {
    let (memory, share, dir) = fresh().await;
    let (top, kept) = (at(&dir, "top"), at(&dir, "kept"));
    share.create_dir(&top).await.expect("create");
    share.create_dir(&kept).await.expect("create");
    let file = at(&kept, "file");
    share.write_small(&file, b"bytes").await.expect("write");
    let (to_dir, to_file) = (at(&top, "to a folder"), at(&top, "to a file"));
    assert!(memory.add_link(&to_dir, &kept));
    assert!(memory.add_link(&to_file, &file));
    assert!(!memory.add_link(&to_file, &file));
    assert!(!memory.add_link(&at(&top, "x"), &at(&top, "nothing")));

    // The entry itself is a link; what is opened is behind it.
    for link in [&to_dir, &to_file] {
        assert_eq!(share.stat(link).await.expect("stat").kind, EntryKind::Link);
    }
    assert_eq!(names(&share, &to_dir).await, ["file"]);
    assert_eq!(read_all(&share, &at(&to_dir, "file")).await, b"bytes");

    assert!(memory.set_read_only(&to_file));
    share.remove_dir_all(&top).await.expect("remove");
    assert_eq!(names(&share, &dir).await, ["kept"]);
    assert_eq!(read_all(&share, &file).await, b"bytes");

    // The folder asked for may be a link too.
    assert!(memory.add_link(&top, &kept));
    share.remove_dir_all(&top).await.expect("remove");
    assert_eq!(names(&share, &dir).await, ["kept"]);
    assert_eq!(names(&share, &kept).await, ["file"]);
}

#[tokio::test]
async fn no_open_follows_a_link() {
    let (memory, share, dir) = fresh().await;
    let (file, folder) = (at(&dir, "file"), at(&dir, "folder"));
    share.write_small(&file, b"bytes").await.expect("write");
    share.create_dir(&folder).await.expect("create");
    let (to_file, to_folder) = (at(&dir, "to a file"), at(&dir, "to a folder"));
    assert!(memory.add_link(&to_file, &file));
    assert!(memory.add_link(&to_folder, &folder));
    let before = names(&share, &dir).await;

    for link in [&to_file, &to_folder] {
        let is_a_link = Some(ShareError::IsALink);
        assert_eq!(share.open_read(link).await.err(), is_a_link);
        assert_eq!(share.read_small(link, 100).await.err(), is_a_link);
        assert_eq!(share.write_small(link, b"other").await.err(), is_a_link);
        for mode in [
            WorkOpen::CreateNew,
            WorkOpen::Existing,
            WorkOpen::CreateOrOpen,
            WorkOpen::Replace,
        ] {
            let opened = share.open_work(link, mode).await;
            assert_eq!(opened.err(), is_a_link, "{mode:?}");
        }
        assert_eq!(share.stat(link).await.expect("stat").kind, EntryKind::Link);
    }
    assert_eq!(memory.file_bytes(&file).as_deref(), Some(&b"bytes"[..]));
    assert_eq!(share.stat(&file).await.expect("stat").size, 5);
    assert_eq!(names(&share, &dir).await, before);
    assert_eq!(names(&share, &folder).await, Vec::<String>::new());
}

#[tokio::test]
async fn no_copy_follows_a_link() {
    let (memory, share, dir) = fresh().await;
    let (file, folder) = (at(&dir, "file"), at(&dir, "folder"));
    share.write_small(&file, b"bytes").await.expect("write");
    share.create_dir(&folder).await.expect("create");
    let (to_file, to_folder) = (at(&dir, "to a file"), at(&dir, "to a folder"));
    assert!(memory.add_link(&to_file, &file));
    assert!(memory.add_link(&to_folder, &folder));
    let (new, source) = (at(&dir, "new"), at(&dir, "source"));
    share.write_small(&source, b"other").await.expect("write");
    let before = names(&share, &dir).await;
    let free = share.free_space().await.expect("space").free_bytes;

    for link in [&to_file, &to_folder] {
        for (from, to) in [(link, &new), (&source, link)] {
            assert_eq!(share.server_copy(from, to).await, Err(ShareError::IsALink));
            assert_eq!(
                share.start_server_copy(from, to).await.err(),
                Some(ShareError::IsALink)
            );
            assert_eq!(
                share.place(from, to, Prefer::Copy).await,
                Err(ShareError::IsALink)
            );
        }
        assert_eq!(share.stat(link).await.expect("stat").kind, EntryKind::Link);
    }
    assert_eq!(names(&share, &dir).await, before);
    assert_eq!(names(&share, &folder).await, Vec::<String>::new());
    assert_eq!(read_all(&share, &file).await, b"bytes");
    let space = share.free_space().await.expect("space");
    assert_eq!(space.free_bytes, free);
}

#[tokio::test]
async fn an_upload_does_not_resume_through_a_link() {
    for options in [PLAIN, READ_BACK] {
        let (memory, share, dir) = fresh().await;
        let dest = at(&dir, "file");
        let bytes = pattern(200_000, 3);
        let (upload, checkpoint) =
            upload_to_checkpoint(&share, &dest, options, &bytes, 100_000).await;
        drop(upload);
        // The very file the checkpoint names, behind a link with its name.
        let (temp, moved) = (at(&dir, checkpoint.temp.as_str()), at(&dir, "moved"));
        share.rename_no_replace(&temp, &moved).await.expect("move");
        assert!(memory.add_link(&temp, &moved));
        let kept = memory.file_bytes(&moved);

        let resumed = share.resume_upload(&dest, &checkpoint, options).await;
        assert_eq!(resumed.err(), Some(ShareError::IsALink));
        assert_eq!(memory.file_bytes(&moved), kept);
        assert_eq!(share.stat(&dest).await, Err(ShareError::NotFound));
    }
}

#[tokio::test]
async fn what_was_removed_before_a_failure_stays_removed() {
    let (_memory, share, dir) = fresh().await;
    let top = at(&dir, "top");
    share.create_dir(&top).await.expect("create");
    for file in ["a", "z"] {
        let file = at(&top, file);
        share.write_small(&file, b"x").await.expect("write");
    }
    let held = at(&top, "m");
    share.create_dir(&held).await.expect("create");
    let upload = share.upload(&at(&held, "file"), PLAIN).await;
    let upload = upload.expect("start");
    assert_eq!(share.remove_dir_all(&top).await, Err(ShareError::InUse));
    // It goes by name here.
    assert_eq!(names(&share, &top).await, ["m", "z"]);
    upload.abort().await;
    share.remove_dir_all(&top).await.expect("remove");
    assert_eq!(names(&share, &dir).await, Vec::<String>::new());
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
async fn read_back_asks_for_every_byte_once_and_for_the_rest_of_a_short_reply() {
    let bytes = pattern(20 * PIECE as usize + 9, 1);
    for (short, requests) in [(None, 21), (Some(1), 22), (Some(5), 22), (Some(20), 22)] {
        let (memory, share, dir) = fresh().await;
        let dest = at(&dir, "file");
        let mut upload = share.upload(&dest, READ_BACK).await.expect("start");
        upload.write(&bytes).await.expect("write");
        if let Some(nth) = short {
            memory.short_read(nth, 1000);
        }
        upload.finish().await.expect("finish");
        assert_eq!(memory.read_requests(), requests, "{short:?}");
        assert!(read_all(&share, &dest).await == bytes);
    }
}

#[tokio::test]
async fn read_back_that_fails_part_way_says_why() {
    let bytes = pattern(20 * PIECE as usize + 9, 1);
    for nth in [1, 2, 7, 21] {
        let (memory, share, dir) = fresh().await;
        let dest = at(&dir, "file");
        let mut upload = share.upload(&dest, READ_BACK).await.expect("start");
        upload.write(&bytes).await.expect("write");
        memory.fail_read(nth, ShareError::AccessDenied);
        assert_eq!(upload.finish().await.err(), Some(ShareError::AccessDenied));
        assert_eq!(names(&share, &dir).await, Vec::<String>::new());

        let mut upload = share.upload(&dest, READ_BACK).await.expect("start");
        upload.write(&bytes).await.expect("write");
        memory.lose_connection_before_read(nth);
        assert_eq!(
            upload.finish().await.err(),
            Some(ShareError::ConnectionLost)
        );
        assert_eq!(memory.share().stat(&dest).await, Err(ShareError::NotFound));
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

/// The checksum goes on over every resume as if there had been none.
#[tokio::test]
async fn an_upload_resumed_again_and_again_keeps_the_checksum_of_the_whole() {
    let (_, share, dir) = fresh().await;
    let dest = at(&dir, "file");
    let bytes = pattern(300_001, 6);
    let (mut upload, mut checkpoint) =
        upload_to_checkpoint(&share, &dest, READ_BACK, &bytes, 0).await;
    let mut sent = 0;
    for until in [1, 70_000, 70_000, 299_990] {
        drop(upload);
        let saved = Checkpoint::from_bytes(&checkpoint.to_bytes()).expect("readable");
        upload = share
            .resume_upload(&dest, &saved, READ_BACK)
            .await
            .expect("resume");
        for chunk in bytes[sent..until].chunks(9_999) {
            upload.write(chunk).await.expect("write");
        }
        checkpoint = upload.checkpoint().await.expect("checkpoint");
        assert_eq!(checkpoint.offset, until as u64);
        assert_eq!(checkpoint.digest, Some(crc(&bytes[..until])));
        sent = until;
    }
    drop(upload);
    resume_and_finish(&share, &dest, &checkpoint, READ_BACK, &bytes).await;
    assert_eq!(names(&share, &dir).await, ["file"]);
}

#[tokio::test]
async fn a_share_without_copies_starts_none() {
    let (memory, share, dir) = fresh().await;
    let (from, to) = (at(&dir, "from"), at(&dir, "to"));
    share
        .write_small(&from, b"0123456789")
        .await
        .expect("write");
    memory.set_copy_supported(false);
    let refused = share.start_server_copy(&from, &to).await.err();
    assert_eq!(refused, Some(ShareError::CopyUnsupported));
    assert_eq!(names(&share, &dir).await, ["from"]);

    // Some servers only say so to the first step.
    memory.set_copy_supported(true);
    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    memory.set_copy_supported(false);
    assert_eq!(copy.step().await, Err(ShareError::CopyUnsupported));
    assert_eq!(copy.abort().await, CopyAbort::Removed);
    assert_eq!(names(&share, &dir).await, ["from"]);
}

#[tokio::test]
async fn a_failed_step_can_be_tried_again_or_aborted() {
    let (memory, share, dir) = fresh().await;
    let (from, to) = (at(&dir, "from"), at(&dir, "to"));
    share
        .write_small(&from, b"0123456789")
        .await
        .expect("write");
    let free = share.free_space().await.expect("space").free_bytes;
    memory.set_copy_batch(4);
    memory.fail_copy_step(2, ShareError::AccessDenied);
    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    assert_eq!(copy.step().await.expect("step").copied, 4);
    assert_eq!(copy.step().await, Err(ShareError::AccessDenied));
    assert_eq!(copy.copied(), 4);
    assert_eq!(copy.step().await.expect("step").copied, 8);
    memory.fail_copy_step(1, ShareError::NoRoom);
    assert_eq!(copy.step().await, Err(ShareError::NoRoom));
    assert_eq!(copy.abort().await, CopyAbort::Removed);
    assert_eq!(names(&share, &dir).await, ["from"]);
    let space = share.free_space().await.expect("space");
    assert_eq!(space.free_bytes, free);
}

#[tokio::test]
async fn a_copy_that_does_not_fit_is_no_room() {
    let memory = MemoryShare::new(15);
    let share = memory.share();
    let (from, to) = (path("from"), path("to"));
    share
        .write_small(&from, b"0123456789")
        .await
        .expect("write");
    memory.set_copy_batch(4);
    let mut copy = share.start_server_copy(&from, &to).await.expect("start");
    copy.step().await.expect("it fits");
    assert_eq!(copy.step().await, Err(ShareError::NoRoom));
    drop(copy);
    assert_eq!(names(&share, &path("")).await, ["from"]);
    assert_eq!(share.free_space().await.expect("space").free_bytes, 5);
}

#[tokio::test]
async fn a_lost_connection_leaves_the_partial_copy() {
    for (after, left) in [(false, &b"0123"[..]), (true, &b"01234567"[..])] {
        let (memory, share, dir) = fresh().await;
        let (from, to) = (at(&dir, "from"), at(&dir, "to"));
        share
            .write_small(&from, b"0123456789")
            .await
            .expect("write");
        memory.set_copy_batch(4);
        if after {
            memory.lose_connection_after_copy_step(2);
        } else {
            memory.lose_connection_before_copy_step(2);
        }
        let mut copy = share.start_server_copy(&from, &to).await.expect("start");
        copy.step().await.expect("step");
        assert_eq!(copy.step().await, Err(ShareError::ConnectionLost));
        assert_eq!(copy.copied(), 4);
        assert_eq!(
            copy.abort().await,
            CopyAbort::Unconfirmed(ShareError::ConnectionLost)
        );
        assert_eq!(memory.file_bytes(&to).as_deref(), Some(left));
        // Nobody is writing it any more.
        let again = memory.share();
        again.remove_file(&to).await.expect("remove");
        assert_eq!(names(&again, &dir).await, ["from"]);
    }
}

#[tokio::test]
async fn a_partial_copy_that_became_read_only_is_kept() {
    let (memory, share, dir) = fresh().await;
    let (from, to) = (at(&dir, "from"), at(&dir, "to"));
    share.write_small(&from, b"bytes").await.expect("write");
    let copy = share.start_server_copy(&from, &to).await.expect("start");
    assert!(memory.set_read_only(&to));
    assert_eq!(copy.abort().await, CopyAbort::Kept(ShareError::ReadOnly));
    assert_eq!(names(&share, &dir).await, ["from", "to"]);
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
    assert_eq!(reader.facts().await, Err(ShareError::ConnectionLost));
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

/// Polls a call once and then drops it. What it answered if that was enough.
async fn dropped<F: Future>(call: F) -> Option<F::Output> {
    let mut call = Box::pin(call);
    std::future::poll_fn(|cx| {
        Poll::Ready(match call.as_mut().poll(cx) {
            Poll::Ready(answer) => Some(answer),
            Poll::Pending => None,
        })
    })
    .await
}

/// Every call of the upload answers `error`, and nothing is left on the share.
async fn is_over(
    mut upload: smb_share::Upload,
    error: ShareError,
    share: &Share,
    dir: &SharePath,
    left: &[&str],
) {
    for _ in 0..2 {
        assert_eq!(upload.checkpoint().await, Err(error.clone()));
        assert_eq!(upload.write(b"more").await, Err(error.clone()));
    }
    assert_eq!(upload.finish().await, Err(error));
    assert_eq!(names(share, dir).await, left);
}

/// The share's own writer forgets each of these at once, and would flush and
/// finish as if nothing had happened.
#[tokio::test]
async fn an_upload_ends_with_a_dropped_write() {
    let (memory, share, dir) = fresh().await;
    for stored in [0, 3, u32::MAX] {
        let mut upload = share.upload(&at(&dir, "file"), PLAIN).await.expect("start");
        upload.write(b"first").await.expect("write");
        memory.stall_next_write(stored);
        assert_eq!(dropped(upload.write(b"second")).await, None);
        is_over(upload, ShareError::UploadInterrupted, &share, &dir, &[]).await;
    }

    // Never polled, so nothing was asked for.
    let mut upload = share.upload(&at(&dir, "file"), PLAIN).await.expect("start");
    drop(upload.write(b"first"));
    drop(upload.checkpoint());
    upload.write(b"second").await.expect("write");
    upload.finish().await.expect("finish");
    assert_eq!(read_all(&share, &at(&dir, "file")).await, b"second");
}

#[tokio::test]
async fn an_upload_ends_with_a_dropped_checkpoint() {
    let (memory, share, dir) = fresh().await;
    let dest = at(&dir, "file");
    let mut upload = share.upload(&dest, PLAIN).await.expect("start");
    upload.write(b"bytes").await.expect("write");
    memory.stall_next_flush();
    assert_eq!(dropped(upload.checkpoint()).await, None);
    is_over(upload, ShareError::UploadInterrupted, &share, &dir, &[]).await;

    // The checkpoint before it stays good.
    let bytes = pattern(5000, 1);
    let (mut upload, checkpoint) = upload_to_checkpoint(&share, &dest, PLAIN, &bytes, 1000).await;
    upload.write(&bytes[1000..2000]).await.expect("write");
    memory.stall_next_flush();
    assert_eq!(dropped(upload.checkpoint()).await, None);
    let left = [checkpoint.temp.as_str()];
    is_over(upload, ShareError::UploadInterrupted, &share, &dir, &left).await;
    resume_and_finish(&share, &dest, &checkpoint, PLAIN, &bytes).await;
}

#[tokio::test]
async fn an_upload_ends_with_the_error_it_answered() {
    let (memory, share, dir) = fresh().await;
    let full = ShareError::QuotaExceeded;
    for on_flush in [false, true] {
        let mut upload = share.upload(&at(&dir, "file"), PLAIN).await.expect("start");
        upload.write(b"first").await.expect("write");
        if on_flush {
            memory.fail_next_flush(full.clone());
            assert_eq!(upload.checkpoint().await, Err(full.clone()));
        } else {
            memory.fail_next_write(full.clone());
            assert_eq!(upload.write(b"second").await, Err(full.clone()));
        }
        is_over(upload, full.clone(), &share, &dir, &[]).await;
    }
    let mut upload = share.upload(&at(&dir, "file"), PLAIN).await.expect("start");
    memory.short_next_write(2);
    let short = ShareError::ShortWrite { sent: 5, wrote: 2 };
    assert_eq!(upload.write(b"bytes").await, Err(short.clone()));
    is_over(upload, short, &share, &dir, &[]).await;
}

/// Whatever goes wrong and whoever hears of it, a checkpoint and a finished
/// file cover only bytes the server took.
#[tokio::test]
async fn no_upload_vouches_for_a_byte_the_server_did_not_take() {
    let (memory, share, dir) = fresh().await;
    let dest = at(&dir, "file");
    let (mut resumed, mut finished) = (0, 0);
    for seed in 1..=300_u64 {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut below = |end: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % end as u64) as usize
        };
        let bytes = pattern(20_000, seed);
        let mut upload = share.upload(&dest, REPLACING).await.expect("start");
        let mut last: Option<Checkpoint> = None;
        let mut sent = 0;
        loop {
            // One call in ten goes wrong.
            let fault = below(40);
            let count = below(4) as u32 * 300;
            if below(4) == 0 {
                match fault {
                    0 | 1 => memory.fail_next_flush(ShareError::NoRoom),
                    2 | 3 => memory.stall_next_flush(),
                    _ => {}
                }
                let answer = dropped(upload.checkpoint()).await;
                assert_eq!(matches!(answer, Some(Ok(_))), fault > 3, "seed {seed}");
                let Some(Ok(checkpoint)) = answer else {
                    break;
                };
                assert_eq!(checkpoint.offset, sent as u64);
                assert_eq!(checkpoint.digest, Some(crc(&bytes[..sent])));
                let temp = at(&dir, checkpoint.temp.as_str());
                let held = memory.file_bytes(&temp).expect("the partial file");
                assert!(held == bytes[..sent], "seed {seed}");
                assert_eq!(memory.durable_bytes(&temp), Some(sent as u64));
                last = Some(checkpoint);
            } else {
                let len = (1 + below(3000)).min(bytes.len() - sent);
                match fault {
                    0 => memory.fail_next_write(ShareError::NoRoom),
                    1 => memory.short_next_write(count.min(len as u32 - 1)),
                    2 | 3 => memory.stall_next_write(count),
                    _ => {}
                }
                let answer = dropped(upload.write(&bytes[sent..sent + len])).await;
                assert_eq!(answer == Some(Ok(())), fault > 3, "seed {seed}");
                if answer != Some(Ok(())) {
                    break;
                }
                sent += len;
            }
            if sent == bytes.len() {
                break;
            }
        }

        if sent == bytes.len() && upload.checkpoint().await.is_ok() {
            upload.finish().await.expect("nothing went wrong");
            finished += 1;
        } else {
            upload.checkpoint().await.expect_err("it is over");
            upload.write(b"x").await.expect_err("it is over");
            upload.finish().await.expect_err("it is over");
            let Some(checkpoint) = last else {
                continue;
            };
            let mut again = share
                .resume_upload(&dest, &checkpoint, REPLACING)
                .await
                .expect("resume");
            let rest = checkpoint.offset as usize;
            again.write(&bytes[rest..]).await.expect("write the rest");
            again.finish().await.expect("finish");
            resumed += 1;
        }
        assert!(read_all(&share, &dest).await == bytes, "seed {seed}");
        assert_eq!(names(&share, &dir).await, ["file"]);
    }
    assert!(resumed > 20 && finished > 20, "{resumed} and {finished}");
}

/// What a flush says of a file with this range unknown.
fn unknown(range: Range<u64>) -> Result<(), ShareError> {
    Err(ShareError::RangeUnknown {
        offset: range.start,
        len: range.end - range.start,
    })
}

#[tokio::test]
async fn a_work_file_says_which_of_its_bytes_are_unknown() {
    let (memory, share, dir) = fresh().await;
    let name = at(&dir, "work");
    let file = work(&share, &name, WorkOpen::CreateNew).await;
    file.write_at(0, &[1; 100]).await.expect("write");
    file.flush().await.expect("flush");

    memory.stall_next_write(5);
    assert_eq!(dropped(file.write_at(20, &[2; 10])).await, None);
    memory.fail_next_write(ShareError::QuotaExceeded);
    assert_eq!(
        file.write_at(60, &[2; 10]).await,
        Err(ShareError::QuotaExceeded)
    );
    // These sent nothing.
    drop(file.write_at(80, &[2; 10]));
    file.write_at(u64::MAX, b"x").await.expect_err("too far");
    assert_eq!(file.unknown_ranges(), [20..30, 60..70]);

    // The rest is as durable as it gets.
    file.write_at(100, &[1; 10]).await.expect("write");
    assert_eq!(file.flush().await, unknown(20..30));
    assert_eq!(memory.durable_bytes(&name), Some(110));

    file.write_at(18, &[3; 7]).await.expect("write");
    assert_eq!(file.flush().await, unknown(25..30));
    file.write_at(25, &[3; 5]).await.expect("write");
    assert_eq!(file.flush().await, unknown(60..70));
    file.set_len(64).await.expect("shrink");
    assert_eq!(file.flush().await, unknown(60..64));
    file.set_len(60).await.expect("shrink");
    file.flush().await.expect("everything is known");
    assert_eq!(file.unknown_ranges(), Vec::<Range<u64>>::new());

    let mut expected = vec![1; 60];
    expected[18..30].fill(3);
    assert_eq!(read_work(&file, 0, 100).await, expected);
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
        digest: Some(0xABAB_ABAB_ABAB_ABAB),
        identity: smb_share::FileIdentity {
            volume: u64::MAX,
            file: 7,
        },
        temp: name(".smbshare-0123456789abcdef.part"),
    };
    let saved = checkpoint.to_bytes();
    let read = Checkpoint::from_bytes(&saved).expect("a round trip");
    assert_eq!(read.offset, checkpoint.offset);
    assert_eq!(read.digest, checkpoint.digest);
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

/// What one request of a read handle brings at most.
const PIECE: u32 = 64 * 1024;

/// A file of 40 pieces, and what it holds.
async fn long_file(share: &Share, dir: &SharePath) -> (SharePath, Vec<u8>) {
    let (file, bytes) = (at(dir, "long"), pattern(40 * PIECE as usize, 21));
    let mut upload = share.upload(&file, PLAIN).await.expect("start");
    upload.write(&bytes).await.expect("write");
    upload.finish().await.expect("finish");
    (file, bytes)
}

fn piece(number: usize) -> std::ops::Range<usize> {
    number * PIECE as usize..(number + 1) * PIECE as usize
}

/// Reads piece after piece from `from` until one fails or is not whole.
/// Returns what came, and the failure.
async fn read_on(reader: &ReadHandle, from: usize) -> (Vec<u8>, Option<ShareError>) {
    let mut all = Vec::new();
    loop {
        let offset = (piece(from).start + all.len()) as u64;
        match reader.read_at(offset, PIECE).await {
            Ok(read) => {
                all.extend_from_slice(&read);
                if read.len() < PIECE as usize {
                    return (all, None);
                }
            }
            Err(error) => return (all, Some(error)),
        }
    }
}

#[tokio::test]
async fn a_short_reply_leaves_no_gap_in_a_file_read_in_order() {
    let (memory, share, dir) = fresh().await;
    let (file, bytes) = long_file(&share, &dir).await;
    for nth in [1, 2, 3, 9, 40] {
        memory.short_read(nth, 1000);
        assert!(read_all(&share, &file).await == bytes, "request {nth}");
    }
}

#[tokio::test]
async fn a_failed_request_answers_for_its_own_bytes_once() {
    let (memory, share, dir) = fresh().await;
    let (file, bytes) = long_file(&share, &dir).await;
    for nth in [1, 2, 3, 9, 40] {
        let reader = share.open_read(&file).await.expect("open");
        memory.fail_read(nth, ShareError::AccessDenied);
        let (read, failed) = read_on(&reader, 0).await;
        let failed_at = nth as usize - 1;
        assert!(read == bytes[..piece(failed_at).start], "request {nth}");
        assert_eq!(failed, Some(ShareError::AccessDenied));
        let (read, failed) = read_on(&reader, failed_at).await;
        assert!(read == bytes[piece(failed_at).start..], "request {nth}");
        assert_eq!(failed, None);
        reader.close().await;
    }
}

#[tokio::test]
async fn a_connection_lost_while_reading_ahead_is_lost_for_the_reader() {
    let (memory, share, dir) = fresh().await;
    let (file, bytes) = long_file(&share, &dir).await;
    let reader = share.open_read(&file).await.expect("open");
    memory.lose_connection_before_read(9);
    let (read, failed) = read_on(&reader, 0).await;
    assert!(read.len() < piece(9).start && read == bytes[..read.len()]);
    assert_eq!(failed, Some(ShareError::ConnectionLost));
    assert_eq!(reader.read_at(0, 1).await, Err(ShareError::ConnectionLost));
    every_call_says_the_connection_is_lost(&share, &dir).await;
    assert!(read_all(&memory.share(), &file).await == bytes);
}

#[tokio::test]
async fn a_file_cut_under_its_reader_ends_early() {
    let (_memory, share, dir) = fresh().await;
    let (file, bytes) = long_file(&share, &dir).await;
    let reader = share.open_read(&file).await.expect("open");
    for number in 0..4 {
        let read = reader.read_at(piece(number).start as u64, PIECE).await;
        assert!(read.expect("read") == bytes[piece(number)]);
    }
    let cut = share
        .open_work(&file, WorkOpen::Existing)
        .await
        .expect("open to cut");
    let left = piece(20).start as u64 + 10;
    cut.set_len(left).await.expect("cut");
    cut.close().await.expect("close");
    let (read, failed) = read_on(&reader, 4).await;
    assert!(read == bytes[piece(4).start..left as usize]);
    assert_eq!(failed, None);
    assert_eq!(reader.read_at(left, PIECE).await, Ok(Vec::new()));
}

#[tokio::test]
async fn facts_let_go_of_what_was_read_ahead() {
    let (_memory, share, dir) = fresh().await;
    let (file, bytes) = long_file(&share, &dir).await;
    let reader = share.open_read(&file).await.expect("open");
    for number in 0..4 {
        let read = reader.read_at(piece(number).start as u64, PIECE).await;
        assert!(read.expect("read") == bytes[piece(number)]);
    }
    let writer = work(&share, &file, WorkOpen::Existing).await;
    let new = vec![0xA5; PIECE as usize];
    let at = piece(4).start as u64;
    writer.write_at(at, &new).await.expect("write");
    writer.close().await.expect("close");
    reader.facts().await.expect("facts");
    assert!(reader.read_at(at, PIECE).await.expect("read") == new);
}

#[tokio::test]
async fn calls_here_and_there_make_one_request_each() {
    let (memory, share, dir) = fresh().await;
    let (file, bytes) = long_file(&share, &dir).await;
    let reader = share.open_read(&file).await.expect("open");
    let before = memory.read_requests();
    for step in 0..160 {
        let offset = step * 700_001 % (bytes.len() - 5200);
        let read = reader.read_at(offset as u64, 5200).await.expect("read");
        assert!(read == bytes[offset..offset + 5200]);
    }
    assert_eq!(memory.read_requests() - before, 160);
}

#[tokio::test]
async fn whole_requests_here_and_there_make_one_request_each() {
    let (memory, share, dir) = fresh().await;
    let (file, bytes) = long_file(&share, &dir).await;
    let reader = share.open_read(&file).await.expect("open");
    let before = memory.read_requests();
    let piece = PIECE as usize;
    for step in 0..160 {
        let offset = step * 700_001 % (bytes.len() - piece);
        let read = reader.read_at(offset as u64, PIECE).await.expect("read");
        assert!(read == bytes[offset..offset + piece]);
    }
    assert_eq!(memory.read_requests() - before, 160);
}

#[tokio::test]
async fn short_gaps_are_read_over_and_facts_let_go_of_them_too() {
    let (memory, share, dir) = fresh().await;
    let (file, bytes) = long_file(&share, &dir).await;
    let reader = share.open_read(&file).await.expect("open");
    let before = memory.read_requests();
    let mut at = 0;
    for _ in 0..100 {
        let read = reader.read_at(at as u64, 1000).await.expect("read");
        assert!(read == bytes[at..at + 1000]);
        at += 5000;
    }
    let requests = memory.read_requests() - before;
    assert!(requests < 20, "{requests}");
    let new = vec![0xA5; bytes.len()];
    let writer = work(&share, &file, WorkOpen::Existing).await;
    writer.write_at(0, &new).await.expect("write");
    writer.close().await.expect("close");
    reader.facts().await.expect("facts");
    for _ in 0..3 {
        let read = reader.read_at(at as u64, 1000).await.expect("read");
        assert!(read == new[at..at + 1000]);
        at += 5000;
    }
}

#[tokio::test]
async fn an_exact_reader_makes_no_request_of_its_own() {
    let (memory, share, dir) = fresh().await;
    let (file, bytes) = long_file(&share, &dir).await;
    let reader = share
        .open_read_with(&file, ReadAhead::Exact)
        .await
        .expect("open");
    let before = memory.read_requests();
    for number in 0..10 {
        let read = reader.read_at(piece(number).start as u64, PIECE).await;
        assert!(read.expect("read") == bytes[piece(number)]);
        assert_eq!(memory.read_requests() - before, number as u64 + 1);
    }
}

#[tokio::test]
async fn an_upload_and_a_work_file_hold_what_was_written_around_the_ends_of_parts() {
    const PART: usize = 512 * 1024;
    let (_memory, share, dir) = fresh().await;
    for len in [1, PART - 1, PART, PART + 1, 2 * PART, 2 * PART + 1] {
        let bytes = pattern(len, len as u64);
        let name = at(&dir, &format!("upload-{len}"));
        let mut upload = share.upload(&name, READ_BACK).await.expect("upload");
        for piece in bytes.chunks(PART / 3) {
            let mut buffer = piece.to_vec();
            upload.write(&buffer).await.expect("write");
            buffer.fill(0xFF);
        }
        let delivered = upload.finish().await.expect("finish");
        assert_eq!(delivered.size, len as u64);
        assert!(read_all(&share, &name).await == bytes, "{len} bytes");

        for given in [false, true] {
            let name = at(&dir, &format!("work-{len}-{given}"));
            let file = work(&share, &name, WorkOpen::CreateNew).await;
            if given {
                file.write_vec_at(3, bytes.clone()).await.expect("write");
            } else {
                file.write_at(3, &bytes).await.expect("write");
            }
            file.flush().await.expect("flush");
            file.close().await.expect("close");
            let held = read_all(&share, &name).await;
            assert!(held[..3] == [0; 3] && held[3..] == bytes, "{len} bytes");
        }
    }
}
