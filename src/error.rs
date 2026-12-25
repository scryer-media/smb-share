//! Every way a call can fail, as closed types.

use crate::dial::DialRefused;
use crate::path::NameRefused;

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShareError {
    #[error("no connection to the server: {0}")]
    Dial(DialRefused),
    /// The connection is gone. Connect a new share, then retry or resume.
    #[error("the connection to the server was lost")]
    ConnectionLost,
    #[error("the server stopped answering")]
    ServerUnresponsive,
    #[error("the server refused the user name or password")]
    SignInRefused,
    /// The server offered a guest session in place of the named account.
    #[error("the server offered a guest session instead of signing in")]
    GuestRefused,
    /// The server refused the session and not the user name or password: it
    /// accepted them, or does not say.
    #[error("the server refused the session")]
    SessionRefused,
    /// Encryption is required and this connection cannot have it.
    #[error("encryption is required but the server does not offer it")]
    EncryptionUnavailable,
    /// The server encrypts, and a guest or anonymous session has no key to
    /// read it with. Signing in with an account gives it one.
    #[error("the server requires encryption, which a session without an account cannot have")]
    EncryptionRequired,
    /// A reply failed its signature or could not be decrypted, or came in the
    /// clear when it had to be encrypted.
    #[error("a reply from the server failed its integrity check")]
    Tampered,
    #[error("access denied")]
    AccessDenied,
    #[error("not found")]
    NotFound,
    #[error("the name is already taken")]
    AlreadyExists,
    #[error("not a folder")]
    NotADirectory,
    #[error("is a folder")]
    IsADirectory,
    /// The name is a link's. Files are only opened under their own names.
    #[error("is a link")]
    IsALink,
    #[error("the folder is not empty")]
    DirectoryNotEmpty,
    #[error("the file is in use")]
    InUse,
    /// The file carries the read-only attribute, so the server will not
    /// delete or rename it.
    #[error("the file is read-only")]
    ReadOnly,
    #[error("the share is full")]
    NoRoom,
    #[error("the account's quota is used up")]
    QuotaExceeded,
    #[error("the name cannot be used: {0}")]
    NameInvalid(NameRefused),
    #[error("the server does not support hard links")]
    LinksUnsupported,
    #[error("the server does not support copying on the server")]
    CopyUnsupported,
    /// The source of a copy is not as long as it was when the copy started.
    #[error("the source changed while it was being copied")]
    SourceChanged,
    /// A copy was to be finished with steps left.
    #[error("only {copied} of {len} bytes were copied")]
    CopyIncomplete { copied: u64, len: u64 },
    #[error("the two paths are on different volumes")]
    DifferentShare,
    #[error("the file is {size} bytes, over the limit of {cap}")]
    TooLarge { size: u64, cap: u64 },
    /// Something other than a file's name does not fit its place in a request.
    /// Nothing was sent.
    #[error("a request needs {len} bytes where at most {max} fit")]
    FieldTooLong { len: u64, max: u64 },
    /// The server took fewer bytes than one write request carried. Which of
    /// the caller's bytes are in the file is not known.
    #[error("the server wrote {wrote} of the {sent} bytes it was sent")]
    ShortWrite { sent: u32, wrote: u32 },
    /// An earlier call of this upload was dropped before it was answered, or
    /// failed. What the server holds is not known, so the upload can only be
    /// aborted or dropped. An earlier checkpoint can still be resumed from.
    #[error("an earlier call of this upload was dropped or failed")]
    UploadInterrupted,
    /// A write to this range of a work file was dropped before it was
    /// answered, or failed, and the range was not written again since. It may
    /// hold the old bytes, the new ones or some of each.
    #[error("what the file holds in the {len} bytes from {offset} is not known")]
    RangeUnknown { offset: u64, len: u64 },
    /// The server has no way to say that a file's bytes are on its disk.
    #[error("the server does not support flushing a file")]
    FlushUnsupported,
    /// The share's file system, or the server, has no sparse files.
    #[error("the share does not support sparse files")]
    SparseUnsupported,
    /// The server has no way to set room aside for a file.
    #[error("the server does not support reserving room for a file")]
    ReserveUnsupported,
    #[error("the uploaded file failed its check: {0}")]
    VerifyFailed(VerifyFailure),
    #[error("the upload cannot be resumed: {0}")]
    ResumeRefused(ResumeRefusal),
    #[error("the saved checkpoint cannot be read")]
    CheckpointUnreadable,
    #[error("the share does not exist on the server")]
    ShareNotFound,
    /// A server status with no variant of its own, kept as its number.
    #[error("the server answered {command:?} with status 0x{status:08X}")]
    Protocol { command: Command, status: u32 },
    /// A reply that does not parse.
    #[error("the server sent a reply that cannot be read")]
    Malformed,
}

/// STATUS_INSUFFICIENT_RESOURCES
const INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
/// STATUS_INSUFF_SERVER_RESOURCES
const INSUFF_SERVER_RESOURCES: u32 = 0xC000_0205;

impl ShareError {
    /// Whether the same work can succeed later with nothing changed by a
    /// person: after a fresh connection, or once the server has room to answer.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Dial(refused) => match refused {
                DialRefused::Unreachable | DialRefused::RouteDown | DialRefused::Refused => true,
                DialRefused::NameNotFound => false,
            },
            Self::ConnectionLost | Self::ServerUnresponsive => true,
            Self::Protocol { command: _, status } => {
                matches!(*status, INSUFFICIENT_RESOURCES | INSUFF_SERVER_RESOURCES)
            }
            Self::SignInRefused
            | Self::GuestRefused
            | Self::SessionRefused
            | Self::EncryptionUnavailable
            | Self::EncryptionRequired
            | Self::Tampered
            | Self::AccessDenied
            | Self::NotFound
            | Self::AlreadyExists
            | Self::NotADirectory
            | Self::IsADirectory
            | Self::IsALink
            | Self::DirectoryNotEmpty
            | Self::InUse
            | Self::ReadOnly
            | Self::NoRoom
            | Self::QuotaExceeded
            | Self::NameInvalid(_)
            | Self::LinksUnsupported
            | Self::CopyUnsupported
            | Self::SourceChanged
            | Self::CopyIncomplete { .. }
            | Self::DifferentShare
            | Self::TooLarge { .. }
            | Self::FieldTooLong { .. }
            | Self::ShortWrite { .. }
            | Self::UploadInterrupted
            | Self::RangeUnknown { .. }
            | Self::FlushUnsupported
            | Self::SparseUnsupported
            | Self::ReserveUnsupported
            | Self::VerifyFailed(_)
            | Self::ResumeRefused(_)
            | Self::CheckpointUnreadable
            | Self::ShareNotFound
            | Self::Malformed => false,
        }
    }

    /// Whether a connection that answered this has nothing more to give.
    pub(crate) fn ends_the_connection(&self) -> bool {
        match self {
            Self::ConnectionLost
            | Self::ServerUnresponsive
            | Self::Tampered
            | Self::EncryptionRequired => true,
            Self::Dial(_)
            | Self::SignInRefused
            | Self::GuestRefused
            | Self::SessionRefused
            | Self::EncryptionUnavailable
            | Self::AccessDenied
            | Self::NotFound
            | Self::AlreadyExists
            | Self::NotADirectory
            | Self::IsADirectory
            | Self::IsALink
            | Self::DirectoryNotEmpty
            | Self::InUse
            | Self::ReadOnly
            | Self::NoRoom
            | Self::QuotaExceeded
            | Self::NameInvalid(_)
            | Self::LinksUnsupported
            | Self::CopyUnsupported
            | Self::SourceChanged
            | Self::CopyIncomplete { .. }
            | Self::DifferentShare
            | Self::TooLarge { .. }
            | Self::FieldTooLong { .. }
            | Self::ShortWrite { .. }
            | Self::UploadInterrupted
            | Self::RangeUnknown { .. }
            | Self::FlushUnsupported
            | Self::SparseUnsupported
            | Self::ReserveUnsupported
            | Self::VerifyFailed(_)
            | Self::ResumeRefused(_)
            | Self::CheckpointUnreadable
            | Self::ShareNotFound
            | Self::Protocol { .. }
            | Self::Malformed => false,
        }
    }
}

/// How a finished upload differs from what was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyFailure {
    #[error("{wrote} bytes were written and the server holds {found}")]
    SizeDiffers { wrote: u64, found: u64 },
    #[error("the server holds different bytes")]
    ContentDiffers,
}

/// Why an upload cannot carry on from its checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResumeRefusal {
    #[error("the partial file is gone")]
    Missing,
    #[error("another file is in its place")]
    Replaced,
    #[error("the server does not say which file it is")]
    IdentityUnavailable,
    #[error("the partial file is only {length} bytes")]
    Truncated { length: u64 },
    /// The checkpoint was saved by a version that did not keep a digest of the
    /// bytes before it, so nothing can show that they are the right ones.
    #[error("the checkpoint has nothing to check the partial file against")]
    Unverifiable,
    /// The bytes before the checkpoint are not the ones that were written.
    #[error("the partial file holds different bytes")]
    ContentDiffers,
}

/// The request a server status answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Command {
    Negotiate,
    SessionSetup,
    TreeConnect,
    Create,
    Close,
    Flush,
    Read,
    Write,
    QueryDirectory,
    QueryInfo,
    SetInfo,
    Ioctl,
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every variant once, with the answer it must give. A new variant fails
    /// to compile in `is_retryable` before it can be missed here.
    #[test]
    fn retryable_is_what_a_later_attempt_can_fix() {
        let retryable = [
            ShareError::Dial(DialRefused::Unreachable),
            ShareError::Dial(DialRefused::RouteDown),
            ShareError::Dial(DialRefused::Refused),
            ShareError::ConnectionLost,
            ShareError::ServerUnresponsive,
            ShareError::Protocol {
                command: Command::Write,
                status: INSUFFICIENT_RESOURCES,
            },
            ShareError::Protocol {
                command: Command::Write,
                status: INSUFF_SERVER_RESOURCES,
            },
        ];
        for error in retryable {
            assert!(error.is_retryable(), "{error:?}");
        }
        let settled = [
            ShareError::Dial(DialRefused::NameNotFound),
            ShareError::SignInRefused,
            ShareError::GuestRefused,
            ShareError::SessionRefused,
            ShareError::EncryptionUnavailable,
            ShareError::EncryptionRequired,
            ShareError::Tampered,
            ShareError::AccessDenied,
            ShareError::NotFound,
            ShareError::AlreadyExists,
            ShareError::NotADirectory,
            ShareError::IsADirectory,
            ShareError::IsALink,
            ShareError::DirectoryNotEmpty,
            ShareError::InUse,
            ShareError::ReadOnly,
            ShareError::NoRoom,
            ShareError::QuotaExceeded,
            ShareError::NameInvalid(NameRefused::Empty),
            ShareError::LinksUnsupported,
            ShareError::CopyUnsupported,
            ShareError::SourceChanged,
            ShareError::CopyIncomplete { copied: 1, len: 2 },
            ShareError::DifferentShare,
            ShareError::TooLarge { size: 2, cap: 1 },
            ShareError::FieldTooLong { len: 2, max: 1 },
            ShareError::ShortWrite { sent: 2, wrote: 1 },
            ShareError::UploadInterrupted,
            ShareError::RangeUnknown { offset: 0, len: 1 },
            ShareError::FlushUnsupported,
            ShareError::SparseUnsupported,
            ShareError::ReserveUnsupported,
            ShareError::VerifyFailed(VerifyFailure::ContentDiffers),
            ShareError::ResumeRefused(ResumeRefusal::Missing),
            ShareError::ResumeRefused(ResumeRefusal::Unverifiable),
            ShareError::ResumeRefused(ResumeRefusal::ContentDiffers),
            ShareError::CheckpointUnreadable,
            ShareError::ShareNotFound,
            ShareError::Protocol {
                command: Command::Create,
                status: 0xC000_0001,
            },
            ShareError::Malformed,
        ];
        for error in settled {
            assert!(!error.is_retryable(), "{error:?}");
        }
    }
}
