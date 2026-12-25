//! Uploads: written under a temporary name, checked, then renamed into place.

use std::sync::Arc;
use std::time::SystemTime;

use aws_lc_rs::digest::{self, SHA256};

use crate::engine::{Engine, EngineWrite, EntryKind, FileIdentity};
use crate::error::{ResumeRefusal, ShareError, VerifyFailure};
use crate::path::{NamePolicy, ShareName, SharePath};

/// How many temporary names are tried before giving up.
const TEMP_NAMES: u64 = 1024;
/// How much is hashed before other tasks get a turn, and how much one read
/// asks for on the way there. Several of those are in flight at once, so
/// larger ones would only take more memory.
const HASH_STEP: u32 = 1024 * 1024;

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
    /// The length, and every byte read back and compared by SHA-256.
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
    /// The SHA-256 of the bytes before `offset`, as they were handed to the
    /// upload. Resuming compares it with what the file on the share holds.
    /// `None` only in a checkpoint that was saved before there was one, and
    /// resuming from that is refused as `Unverifiable`.
    pub digest: Option<[u8; DIGEST_LEN]>,
    pub identity: FileIdentity,
    /// The temporary file, beside the destination.
    pub temp: ShareName,
}

const DIGEST_LEN: usize = digest::SHA256_OUTPUT_LEN;

/// The layout after this byte, numbers little-endian: offset, volume and file
/// in eight bytes each, the digest, the temporary name's length in two, then
/// the name in UTF-8 and nothing more.
const CHECKPOINT_VERSION: u8 = 2;
/// The same without the digest.
const CHECKPOINT_WITHOUT_DIGEST: u8 = 1;

impl Checkpoint {
    pub fn to_bytes(&self) -> Vec<u8> {
        let name = self.temp.as_str().as_bytes();
        // A name is at most 255 UTF-16 units, which is at most 765 bytes.
        let name_len = u16::try_from(name.len()).unwrap_or(u16::MAX);
        let mut bytes = Vec::with_capacity(27 + DIGEST_LEN + name.len());
        bytes.push(match self.digest {
            Some(_) => CHECKPOINT_VERSION,
            None => CHECKPOINT_WITHOUT_DIGEST,
        });
        bytes.extend_from_slice(&self.offset.to_le_bytes());
        bytes.extend_from_slice(&self.identity.volume.to_le_bytes());
        bytes.extend_from_slice(&self.identity.file.to_le_bytes());
        bytes.extend_from_slice(self.digest.as_ref().map_or(&[], |digest| &digest[..]));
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
            let (digest, rest) = rest.split_first_chunk::<DIGEST_LEN>()?;
            (Some(*digest), rest)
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
    hash: digest::Context,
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
                        hash: digest::Context::new(&SHA256),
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
        let hash = hash_prefix(engine.as_ref(), &temp, checkpoint).await?;
        if hash.clone().finish().as_ref() != expected {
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
            hash,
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
        self.hash.update(chunk);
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
            digest: digest_of(&self.hash),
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
            hash,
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
            Ok(_) => deliver(engine, &temp, &dest, options, taken, hash).await,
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
    hash: digest::Context,
) -> Result<Delivered, ShareError> {
    let found = engine.stat(temp).await?;
    if found.size != wrote {
        return Err(size_differs(wrote, found.size));
    }
    match options.verify {
        Verify::SizeOnly => {}
        Verify::ReadBack => {
            let read = read_whole(engine, temp, wrote).await?;
            if read.finish().as_ref() != hash.finish().as_ref() {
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

async fn read_whole(
    engine: &dyn Engine,
    path: &SharePath,
    wrote: u64,
) -> Result<digest::Context, ShareError> {
    let mut hash = digest::Context::new(&SHA256);
    let read = hash_range(engine, path, wrote, &mut hash).await?;
    if read != wrote {
        return Err(size_differs(wrote, read));
    }
    Ok(hash)
}

/// The hash of the partial file's bytes before the checkpoint, read from the
/// share. Changes nothing there.
async fn hash_prefix(
    engine: &dyn Engine,
    temp: &SharePath,
    checkpoint: &Checkpoint,
) -> Result<digest::Context, ShareError> {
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
    let mut hash = digest::Context::new(&SHA256);
    let read = if found.size < checkpoint.offset {
        found.size
    } else {
        hash_range(engine, temp, checkpoint.offset, &mut hash).await?
    };
    if read < checkpoint.offset {
        return Err(refused(ResumeRefusal::Truncated { length: read }));
    }
    Ok(hash)
}

/// Hashes the file's first `end` bytes in order. They are read ahead of the
/// hash as [`ReadAhead`](crate::ReadAhead) has it by default. Returns how many
/// there were.
async fn hash_range(
    engine: &dyn Engine,
    path: &SharePath,
    end: u64,
    hash: &mut digest::Context,
) -> Result<u64, ShareError> {
    let step = engine.capabilities().max_read.clamp(1, HASH_STEP);
    let mut file = engine.open_read(path).await?;
    let mut at = 0_u64;
    while at < end {
        let len = u32::try_from(end - at).map_or(step, |left| left.min(step));
        let piece = file.read_at(at, len).await?;
        if piece.is_empty() {
            break;
        }
        at = at.saturating_add(len_of(&piece));
        hash.update(&piece);
        tokio::task::yield_now().await;
    }
    // Waited for, so the file is free to be opened for writing or renamed.
    file.close().await;
    Ok(at)
}

fn refused(reason: ResumeRefusal) -> ShareError {
    ShareError::ResumeRefused(reason)
}

fn size_differs(wrote: u64, found: u64) -> ShareError {
    ShareError::VerifyFailed(VerifyFailure::SizeDiffers { wrote, found })
}

/// Of the bytes hashed so far; more can be added after it.
fn digest_of(hash: &digest::Context) -> Option<[u8; DIGEST_LEN]> {
    // A SHA-256 is always that long.
    hash.clone().finish().as_ref().try_into().ok()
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
            digest: Some(std::array::from_fn(|at| at as u8)),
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
            bytes.truncate(25 + DIGEST_LEN);
            bytes.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
            bytes.extend_from_slice(name);
            assert_eq!(
                Checkpoint::from_bytes(&bytes),
                Err(ShareError::CheckpointUnreadable)
            );
        }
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
