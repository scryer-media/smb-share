//! Uploads: written under a temporary name, checked, then renamed into place.

use std::sync::Arc;
use std::time::SystemTime;

use aws_lc_rs::digest::{self, SHA256};
use crc_turbo::{CrcAlgorithm, Digest};

use crate::engine::{Engine, EngineWrite, EntryKind, FileIdentity};
use crate::error::{ResumeRefusal, ShareError, VerifyFailure};
use crate::path::{NamePolicy, ShareName, SharePath};

/// How many temporary names are tried before giving up.
const TEMP_NAMES: u64 = 1024;
/// How much is checksummed before other tasks get a turn, and how much one read
/// asks for on the way there. Several of those are in flight at once, so
/// larger ones would only take more memory.
const CRC_STEP: u32 = 1024 * 1024;

/// How an upload ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadOptions {
    pub verify: Verify,
    /// The modified time the file gets. `None` leaves the server's.
    pub modified: Option<SystemTime>,
    /// Whether a file already at the destination is replaced. When it is not,
    /// it makes the upload fail with `AlreadyExists`.
    pub replace: bool,
}

/// What is checked before the file gets its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    /// The length the server reports.
    SizeOnly,
    /// The length, and every byte read back and compared by CRC-64/NVME. That
    /// finds damage: holes, and bytes that are wrong, missing or misplaced. It
    /// is no proof against a server that means to deceive.
    ReadBack,
}

/// What a finished upload left on the share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delivered {
    pub size: u64,
    pub identity: Option<FileIdentity>,
}

/// Where an upload can carry on after a lost connection. Every byte before
/// `offset` was flushed on the server.
///
/// Keep it as [`to_bytes`](Self::to_bytes) has it. One that is kept field by
/// field and loses the digest cannot be resumed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub offset: u64,
    /// The CRC-64/NVME of the bytes before `offset`, as they were handed to
    /// the upload. Resuming compares it with what the file on the share holds.
    /// `None` only in a checkpoint that was saved before there was one, and
    /// resuming from that is refused as `Unverifiable`.
    pub digest: Option<u64>,
    pub identity: FileIdentity,
    /// The temporary file, beside the destination.
    pub temp: ShareName,
}

/// The layout after this byte, numbers little-endian: offset, volume, file and
/// digest in eight bytes each, the temporary name's length in two, then the
/// name in UTF-8 and nothing more.
const CHECKPOINT_VERSION: u8 = 2;
/// The same without the digest.
const CHECKPOINT_WITHOUT_DIGEST: u8 = 1;

impl Checkpoint {
    pub fn to_bytes(&self) -> Vec<u8> {
        let name = self.temp.as_str().as_bytes();
        // A name is at most 255 UTF-16 units, which is at most 765 bytes.
        let name_len = u16::try_from(name.len()).unwrap_or(u16::MAX);
        let mut bytes = Vec::with_capacity(35 + name.len());
        bytes.push(match self.digest {
            Some(_) => CHECKPOINT_VERSION,
            None => CHECKPOINT_WITHOUT_DIGEST,
        });
        bytes.extend_from_slice(&self.offset.to_le_bytes());
        bytes.extend_from_slice(&self.identity.volume.to_le_bytes());
        bytes.extend_from_slice(&self.identity.file.to_le_bytes());
        if let Some(digest) = self.digest {
            bytes.extend_from_slice(&digest.to_le_bytes());
        }
        bytes.extend_from_slice(&name_len.to_le_bytes());
        bytes.extend_from_slice(name);
        bytes
    }

    /// `CheckpointUnreadable` for anything [`to_bytes`](Self::to_bytes) did
    /// not write, in this version or an earlier one.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ShareError> {
        Self::decode(bytes).ok_or(ShareError::CheckpointUnreadable)
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (&version, rest) = bytes.split_first()?;
        let has_digest = match version {
            CHECKPOINT_VERSION => true,
            CHECKPOINT_WITHOUT_DIGEST => false,
            _ => return None,
        };
        let (offset, rest) = take_u64(rest)?;
        let (volume, rest) = take_u64(rest)?;
        let (file, rest) = take_u64(rest)?;
        let (digest, rest) = if has_digest {
            let (digest, rest) = take_u64(rest)?;
            (Some(digest), rest)
        } else {
            (None, rest)
        };
        let (name_len, name) = rest.split_first_chunk::<2>()?;
        if name.len() != usize::from(u16::from_le_bytes(*name_len)) {
            return None;
        }
        let name = std::str::from_utf8(name).ok()?;
        Some(Self {
            offset,
            digest,
            identity: FileIdentity { volume, file },
            temp: ShareName::new(name, NamePolicy::Refuse).ok()?,
        })
    }
}

fn take_u64(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (value, rest) = bytes.split_first_chunk::<8>()?;
    Some((u64::from_le_bytes(*value), rest))
}

/// The running CRC-64/NVME of a file's bytes, which guards them against
/// accidents only.
#[derive(Clone, Copy)]
struct ContentCrc(Digest);

impl ContentCrc {
    /// What the algorithm turns its state over with to make the checksum.
    const XOR_OUT: u64 = u64::MAX;

    fn new() -> Self {
        Self(Digest::new(CrcAlgorithm::Crc64Nvme))
    }

    /// Carries on after bytes whose checksum is `value`, without them.
    fn after(value: u64) -> Self {
        Self(Digest::new_with_init_state(
            CrcAlgorithm::Crc64Nvme,
            value ^ Self::XOR_OUT,
        ))
    }

    fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// Of the bytes so far; more can be added after it.
    fn value(&self) -> u64 {
        self.0.finalize()
    }
}

/// A file on its way to the share.
///
/// The bytes go to a temporary file beside the destination. Dropping the
/// upload leaves that file, which is what resuming needs;
/// [`abort`](Self::abort) removes it.
///
/// A [`write`](Self::write) or [`checkpoint`](Self::checkpoint) that fails, or
/// whose future is dropped once it was polled, ends the upload: nobody was
/// told what became of its bytes, so nothing vouches for the file any more.
/// From then on every call answers the failure, or
/// [`ShareError::UploadInterrupted`] after a drop. What is left is to abort or
/// drop the upload, and to resume from an earlier checkpoint if there is one.
pub struct Upload {
    engine: Arc<dyn Engine>,
    file: Box<dyn EngineWrite>,
    dest: SharePath,
    temp: SharePath,
    temp_name: ShareName,
    options: UploadOptions,
    /// Every byte so far, a resumed prefix included.
    taken: u64,
    /// Of every byte in `taken`: for the checkpoints, and for a read-back.
    crc: ContentCrc,
    /// What every later call answers: the first failure, or that a call was
    /// not seen to its end. Set before each request is waited for and cleared
    /// only once it succeeded, so a dropped call leaves it set.
    failed: Option<ShareError>,
    /// Whether the caller holds a checkpoint that names the temporary file.
    resumable: bool,
}

impl Upload {
    pub(crate) async fn start(
        engine: Arc<dyn Engine>,
        dest: &SharePath,
        options: UploadOptions,
    ) -> Result<Self, ShareError> {
        let (parent, name) = place_of(dest, options)?;
        let seed = temp_seed(name);
        for counter in 0..TEMP_NAMES {
            let temp_name = temp_name(seed.wrapping_add(counter))?;
            let temp = parent.join(&temp_name);
            match engine.create_exclusive(&temp).await {
                Ok(file) => {
                    return Ok(Self {
                        engine,
                        file,
                        dest: dest.clone(),
                        temp,
                        temp_name,
                        options,
                        taken: 0,
                        crc: ContentCrc::new(),
                        failed: None,
                        resumable: false,
                    });
                }
                Err(ShareError::AlreadyExists | ShareError::IsALink) => {}
                Err(error) => return Err(error),
            }
        }
        Err(ShareError::AlreadyExists)
    }

    pub(crate) async fn resume(
        engine: Arc<dyn Engine>,
        dest: &SharePath,
        checkpoint: &Checkpoint,
        options: UploadOptions,
    ) -> Result<Self, ShareError> {
        let (parent, _) = place_of(dest, options)?;
        let expected = checkpoint
            .digest
            .ok_or(refused(ResumeRefusal::Unverifiable))?;
        let temp = parent.join(&checkpoint.temp);
        // Read before the file is opened for writing, which shuts readers out
        // and may cut the file.
        let held = crc_of_prefix(engine.as_ref(), &temp, checkpoint).await?;
        if held != expected {
            return Err(refused(ResumeRefusal::ContentDiffers));
        }
        let file = engine
            .reopen_for_resume(&temp, checkpoint.offset, checkpoint.identity)
            .await?;
        Ok(Self {
            engine,
            file,
            dest: dest.clone(),
            temp,
            temp_name: checkpoint.temp.clone(),
            options,
            taken: checkpoint.offset,
            crc: ContentCrc::after(expected),
            failed: None,
            resumable: true,
        })
    }

    /// Adds the next bytes. `Ok` means they are taken, not that the server has
    /// them: a refusal may come as the answer of a later call.
    ///
    /// A failed write ends the upload: every later call answers the same
    /// error.
    ///
    /// cancel: ends the upload. Once the future was polled, dropping it before
    /// it is done makes every later call answer
    /// [`ShareError::UploadInterrupted`]. The share itself stays correct.
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), ShareError> {
        self.begin()?;
        self.taken = self.taken.saturating_add(len_of(chunk));
        self.crc.update(chunk);
        let written = self.file.write(chunk).await;
        self.end(written)
    }

    /// Flushes everything written so far on the server and says where an
    /// upload could carry on from.
    ///
    /// A failure ends the upload, as one of [`write`](Self::write) does. The
    /// one exception is `ResumeRefused` with `IdentityUnavailable`: the bytes
    /// are flushed, but on this server no upload can be resumed. That upload
    /// can still be written to and finished.
    ///
    /// cancel: ends the upload, as for [`write`](Self::write). Checkpoints
    /// from before the call stay good.
    pub async fn checkpoint(&mut self) -> Result<Checkpoint, ShareError> {
        self.begin()?;
        let taken = self.taken;
        let flushed = match self.file.flush_durable().await {
            // An engine that lost count would vouch for bytes it never sent.
            Ok((offset, _)) if offset != taken => Err(size_differs(taken, offset)),
            flushed => flushed,
        };
        let (offset, identity) = self.end(flushed)?;
        let identity = identity.ok_or(refused(ResumeRefusal::IdentityUnavailable))?;
        self.resumable = true;
        Ok(Checkpoint {
            offset,
            digest: Some(self.crc.value()),
            identity,
            temp: self.temp_name.clone(),
        })
    }

    /// The bytes the server has answered for, a resumed prefix included. For
    /// showing progress: only a [`checkpoint`](Self::checkpoint) says what an
    /// upload can be resumed from.
    pub fn confirmed_bytes(&self) -> u64 {
        self.file.confirmed()
    }

    /// Sends the rest, flushes, checks the file and gives it its name. After
    /// an earlier call failed or was dropped, it answers that and does none of
    /// it.
    ///
    /// `VerifyFailed`, and a destination that cannot be taken, remove the
    /// temporary file. After any other failure it stays if a checkpoint names
    /// it, so the upload can be resumed, and is removed if none does.
    ///
    /// cancel: safe. The destination has the whole, checked file or is as it
    /// was; without an answer only the share can say which. The temporary file
    /// may stay.
    pub async fn finish(self) -> Result<Delivered, ShareError> {
        let Self {
            engine,
            file,
            dest,
            temp,
            temp_name: _,
            options,
            taken,
            crc,
            failed,
            resumable,
        } = self;
        let engine = engine.as_ref();
        let closed = match failed {
            Some(error) => {
                file.abort().await;
                Err(error)
            }
            None => file.finish().await,
        };
        let delivered = match closed {
            Ok(wrote) if wrote != taken => Err(size_differs(taken, wrote)),
            Ok(_) => deliver(engine, &temp, &dest, options, taken, crc.value()).await,
            Err(error) => Err(error),
        };
        if let Err(error) = &delivered {
            let settled = matches!(
                error,
                ShareError::VerifyFailed(_) | ShareError::AlreadyExists | ShareError::IsADirectory
            );
            if settled || !resumable {
                // The upload's own failure is the answer.
                let _ = engine.remove_file(&temp).await;
            }
        }
        delivered
    }

    /// Closes and removes the temporary file, as far as the connection allows.
    ///
    /// cancel: safe. The temporary file may stay.
    pub async fn abort(self) {
        self.file.abort().await;
        let _ = self.engine.remove_file(&self.temp).await;
    }

    /// Refuses a call after a failed or dropped one, and otherwise takes this
    /// one for dropped until [`end`](Self::end) has its answer.
    fn begin(&mut self) -> Result<(), ShareError> {
        match &self.failed {
            Some(error) => Err(error.clone()),
            None => {
                self.failed = Some(ShareError::UploadInterrupted);
                Ok(())
            }
        }
    }

    fn end<T>(&mut self, result: Result<T, ShareError>) -> Result<T, ShareError> {
        self.failed = result.as_ref().err().cloned();
        result
    }
}

/// The checks and the rename, on a file that is flushed and closed.
async fn deliver(
    engine: &dyn Engine,
    temp: &SharePath,
    dest: &SharePath,
    options: UploadOptions,
    wrote: u64,
    crc: u64,
) -> Result<Delivered, ShareError> {
    let found = engine.stat(temp).await?;
    if found.size != wrote {
        return Err(size_differs(wrote, found.size));
    }
    match options.verify {
        Verify::SizeOnly => {}
        Verify::ReadBack => {
            if crc_of_whole(engine, temp, wrote).await? != crc {
                return Err(ShareError::VerifyFailed(VerifyFailure::ContentDiffers));
            }
        }
    }
    if let Some(at) = options.modified {
        engine.set_modified(temp, at).await?;
    }
    if options.replace {
        engine.rename_replace(temp, dest).await?;
    } else {
        engine.rename_no_replace(temp, dest).await?;
    }
    Ok(Delivered {
        size: wrote,
        identity: found.identity,
    })
}

async fn crc_of_whole(
    engine: &dyn Engine,
    path: &SharePath,
    wrote: u64,
) -> Result<u64, ShareError> {
    let (read, crc) = crc_of_start(engine, path, wrote).await?;
    if read != wrote {
        return Err(size_differs(wrote, read));
    }
    Ok(crc)
}

/// The checksum of the partial file's bytes before the checkpoint, read from the
/// share. Changes nothing there.
async fn crc_of_prefix(
    engine: &dyn Engine,
    temp: &SharePath,
    checkpoint: &Checkpoint,
) -> Result<u64, ShareError> {
    let found = match engine.stat(temp).await {
        Err(ShareError::NotFound) => return Err(refused(ResumeRefusal::Missing)),
        found => found?,
    };
    match found.kind {
        EntryKind::Link => return Err(ShareError::IsALink),
        EntryKind::File | EntryKind::Dir => {}
    }
    match found.identity {
        None => return Err(refused(ResumeRefusal::IdentityUnavailable)),
        Some(identity) if identity != checkpoint.identity => {
            return Err(refused(ResumeRefusal::Replaced));
        }
        Some(_) => {}
    }
    let truncated = |length| refused(ResumeRefusal::Truncated { length });
    if found.size < checkpoint.offset {
        return Err(truncated(found.size));
    }
    let (read, crc) = crc_of_start(engine, temp, checkpoint.offset).await?;
    if read < checkpoint.offset {
        return Err(truncated(read));
    }
    Ok(crc)
}

/// Reads the file's first `end` bytes in order, ahead of the checksum as
/// [`ReadAhead`](crate::ReadAhead) has it by default. Returns how many there
/// were, and their checksum.
async fn crc_of_start(
    engine: &dyn Engine,
    path: &SharePath,
    end: u64,
) -> Result<(u64, u64), ShareError> {
    let mut crc = ContentCrc::new();
    let step = engine.capabilities().max_read.clamp(1, CRC_STEP);
    let mut file = engine.open_read(path).await?;
    let mut at = 0_u64;
    while at < end {
        let len = u32::try_from(end - at).map_or(step, |left| left.min(step));
        let piece = file.read_at(at, len).await?;
        if piece.is_empty() {
            break;
        }
        at = at.saturating_add(len_of(&piece));
        crc.update(&piece);
        tokio::task::yield_now().await;
    }
    // Waited for, so the file is free to be opened for writing or renamed.
    file.close().await;
    Ok((at, crc.value()))
}

fn refused(reason: ResumeRefusal) -> ShareError {
    ShareError::ResumeRefused(reason)
}

fn size_differs(wrote: u64, found: u64) -> ShareError {
    ShareError::VerifyFailed(VerifyFailure::SizeDiffers { wrote, found })
}

/// The folder and the name of the destination. The root is a folder that is
/// always there.
fn place_of(
    dest: &SharePath,
    options: UploadOptions,
) -> Result<(SharePath, &ShareName), ShareError> {
    match (dest.parent(), dest.file_name()) {
        (Some(parent), Some(name)) => Ok((parent, name)),
        _ if options.replace => Err(ShareError::IsADirectory),
        _ => Err(ShareError::AlreadyExists),
    }
}

fn temp_seed(name: &ShareName) -> u64 {
    digest::digest(&SHA256, name.as_str().as_bytes())
        .as_ref()
        .iter()
        .take(8)
        .fold(0, |seed, byte| (seed << 8) | u64::from(*byte))
}

fn temp_name(value: u64) -> Result<ShareName, ShareError> {
    ShareName::new(&format!(".smbshare-{value:016x}.part"), NamePolicy::Refuse)
        .map_err(ShareError::NameInvalid)
}

fn len_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checkpoint() -> Checkpoint {
        Checkpoint {
            offset: 0x0102_0304_0506_0708,
            digest: Some(0x2122_2324_2526_2728),
            identity: FileIdentity {
                volume: 0x1122_3344,
                file: u64::MAX,
            },
            temp: temp_name(0xAB).unwrap(),
        }
    }

    #[test]
    fn a_checkpoint_survives_its_bytes() {
        let saved = checkpoint();
        let bytes = saved.to_bytes();
        assert_eq!(bytes.first(), Some(&CHECKPOINT_VERSION));
        assert_eq!(Checkpoint::from_bytes(&bytes), Ok(saved));
    }

    #[test]
    fn a_checkpoint_is_saved_byte_for_byte_like_this() {
        let mut bytes = vec![2];
        bytes.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
        bytes.extend_from_slice(&[0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0]);
        bytes.extend_from_slice(&[0xFF; 8]);
        bytes.extend_from_slice(&[0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21]);
        bytes.extend_from_slice(&[31, 0]);
        bytes.extend_from_slice(b".smbshare-00000000000000ab.part");
        assert_eq!(checkpoint().to_bytes(), bytes);
    }

    /// Byte for byte what the version before the digest saved.
    #[test]
    fn a_checkpoint_saved_without_a_digest_is_read_without_one() {
        let mut bytes = vec![1];
        bytes.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
        bytes.extend_from_slice(&[0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0]);
        bytes.extend_from_slice(&[0xFF; 8]);
        bytes.extend_from_slice(&[31, 0]);
        bytes.extend_from_slice(b".smbshare-00000000000000ab.part");
        let read = Checkpoint {
            digest: None,
            ..checkpoint()
        };
        assert_eq!(Checkpoint::from_bytes(&bytes), Ok(read.clone()));
        assert_eq!(read.to_bytes(), bytes);
        for length in 0..bytes.len() {
            assert_eq!(
                Checkpoint::from_bytes(&bytes[..length]),
                Err(ShareError::CheckpointUnreadable),
                "{length} bytes"
            );
        }
        // Neither version is taken for the other.
        for (saved, other) in [
            (bytes, CHECKPOINT_VERSION),
            (checkpoint().to_bytes(), CHECKPOINT_WITHOUT_DIGEST),
        ] {
            let mut relabelled = saved;
            relabelled[0] = other;
            assert_eq!(
                Checkpoint::from_bytes(&relabelled),
                Err(ShareError::CheckpointUnreadable)
            );
        }
    }

    #[test]
    fn a_checkpoint_cut_short_anywhere_or_run_on_is_refused() {
        let bytes = checkpoint().to_bytes();
        let mut longer = bytes.clone();
        longer.push(b'x');
        assert_eq!(
            Checkpoint::from_bytes(&longer),
            Err(ShareError::CheckpointUnreadable)
        );
        for length in 0..bytes.len() {
            assert_eq!(
                Checkpoint::from_bytes(&bytes[..length]),
                Err(ShareError::CheckpointUnreadable),
                "{length} bytes"
            );
        }
    }

    #[test]
    fn a_checkpoint_of_another_version_is_refused() {
        let mut bytes = checkpoint().to_bytes();
        for version in [0, CHECKPOINT_VERSION + 1, u8::MAX] {
            bytes[0] = version;
            assert_eq!(
                Checkpoint::from_bytes(&bytes),
                Err(ShareError::CheckpointUnreadable)
            );
        }
    }

    #[test]
    fn a_checkpoint_cannot_name_a_file_outside_the_folder() {
        for name in [&b"../other"[..], b"a\\b", b"..", b"\xFF"] {
            let mut bytes = checkpoint().to_bytes();
            bytes.truncate(33);
            bytes.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
            bytes.extend_from_slice(name);
            assert_eq!(
                Checkpoint::from_bytes(&bytes),
                Err(ShareError::CheckpointUnreadable)
            );
        }
    }

    fn crc(bytes: &[u8]) -> u64 {
        let mut crc = ContentCrc::new();
        crc.update(bytes);
        crc.value()
    }

    /// Bytes that do not repeat from one block to the next.
    fn content(length: u32) -> Vec<u8> {
        (0..length)
            .map(|at| (at.wrapping_mul(0x9E37_79B1) >> 24) as u8)
            .collect()
    }

    #[test]
    fn the_checksum_is_crc_64_nvme() {
        // The algorithm's published check value.
        assert_eq!(crc(b"123456789"), 0xAE8B_1486_0A79_9888);
        assert_eq!(crc(b""), 0);
    }

    #[test]
    fn a_checksum_carried_on_is_the_one_of_the_whole() {
        let bytes = content(10_000);
        for split in [0, 1, 7, 8, 255, 256, 4096, 9_999, 10_000] {
            let (before, rest) = bytes.split_at(split);
            let mut carried = ContentCrc::after(crc(before));
            assert_eq!(carried.value(), crc(before), "at {split}");
            for chunk in rest.chunks(777) {
                carried.update(chunk);
            }
            assert_eq!(carried.value(), crc(&bytes), "at {split}");
        }
    }

    #[test]
    fn accidents_change_the_checksum() {
        const BLOCK: usize = 4096;
        let bytes = content(8 * 4096);
        let whole = crc(&bytes);
        let changed = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut damaged = bytes.clone();
            change(&mut damaged);
            assert_ne!(damaged, bytes);
            crc(&damaged)
        };
        for block in 0..8 {
            let hole = block * BLOCK..(block + 1) * BLOCK;
            assert_ne!(changed(&|b| b[hole.clone()].fill(0)), whole, "{block}");
        }
        assert_ne!(changed(&|b| b[0] ^= 1), whole);
        assert_ne!(changed(&|b| b[8 * BLOCK - 1] ^= 0x80), whole);
        assert_ne!(
            changed(&|b| {
                let (first, second) = b[BLOCK..3 * BLOCK].split_at_mut(BLOCK);
                first.swap_with_slice(second);
            }),
            whole
        );
        for length in [0, 1, BLOCK, 8 * BLOCK - 1] {
            assert_ne!(changed(&|b| b.truncate(length)), whole, "{length} bytes");
        }
    }

    /// Zeros are counted, so a hole is not taken for nothing at all, nor for
    /// a hole of another length.
    #[test]
    fn runs_of_zeros_have_checksums_of_their_own() {
        let zeros = vec![0; 4096];
        let checksums: std::collections::BTreeSet<_> = (0..=zeros.len())
            .map(|length| crc(&zeros[..length]))
            .collect();
        assert_eq!(checksums.len(), zeros.len() + 1);
    }

    #[test]
    fn temporary_names_have_sixteen_hex_digits() {
        assert_eq!(
            temp_name(0xAB).unwrap().as_str(),
            ".smbshare-00000000000000ab.part"
        );
    }

    #[test]
    fn a_destination_always_gets_the_same_first_temporary_name() {
        let name = ShareName::new("movie.mkv", NamePolicy::Refuse).unwrap();
        // The first eight bytes of the name's SHA-256.
        assert_eq!(temp_seed(&name), 0xADEA_38C6_0E98_31C2);
    }
}
