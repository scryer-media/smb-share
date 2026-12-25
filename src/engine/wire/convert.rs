//! The one place where the protocol library's errors become `ShareError`.

use smb2::types::Command as WireCommand;
use smb2::types::status::NtStatus;
use smb2::{Error, RequestField, ResumeRefusal as WireRefusal};

use crate::error::{Command, ResumeRefusal, ShareError};
use crate::path::NameRefused;

/// STATUS_QUOTA_EXCEEDED
const QUOTA_EXCEEDED: NtStatus = NtStatus(0xC000_0044);
/// STATUS_DISK_QUOTA_EXCEEDED
const DISK_QUOTA_EXCEEDED: NtStatus = NtStatus(0xC000_0802);
/// STATUS_NOT_SAME_DEVICE
const NOT_SAME_DEVICE: NtStatus = NtStatus(0xC000_00D4);
/// STATUS_INVALID_VIEW_SIZE
const INVALID_VIEW_SIZE: NtStatus = NtStatus(0xC000_001F);

pub(super) fn error(error: Error) -> ShareError {
    match error {
        Error::Protocol { status, command } => self::status(command, status),

        Error::Auth { .. } => ShareError::SignInRefused,
        Error::GuestSessionRefused { .. } => ShareError::GuestRefused,
        Error::EncryptionUnavailable { .. } | Error::EncryptionRequired => {
            ShareError::EncryptionUnavailable
        }
        // Whether a signature is missing or wrong, or a reply came in the
        // clear when it had to be encrypted: none of its bytes can be trusted.
        Error::SignatureInvalid { .. } | Error::NegotiateValidationFailed { .. } => {
            ShareError::Tampered
        }

        Error::Timeout
        | Error::ServerUnresponsive { .. }
        | Error::SendTimeout { .. }
        | Error::CreditStarvation { .. } => ShareError::ServerUnresponsive,

        Error::Disconnected
        | Error::SendFailed { .. }
        | Error::Io(_)
        | Error::SessionExpired
        | Error::HandleInvalidated { .. }
        | Error::DurableHandleLost { .. }
        | Error::ReconnectFailed { .. }
        | Error::ConnectFailed { .. }
        | Error::HostLookupFailed { .. }
        | Error::Cancelled => ShareError::ConnectionLost,

        Error::ResumeRefused { reason, .. } => match reason {
            WireRefusal::Missing => refused(ResumeRefusal::Missing),
            WireRefusal::Replaced => refused(ResumeRefusal::Replaced),
            WireRefusal::IdentityUnavailable => refused(ResumeRefusal::IdentityUnavailable),
            WireRefusal::Truncated { length } => refused(ResumeRefusal::Truncated { length }),
            // The library may add reasons. Each one is a file it could not
            // prove to be the right one.
            _ => refused(ResumeRefusal::Replaced),
        },

        // The path is served by another server, which is not followed.
        Error::DfsReferralRequired { .. } => ShareError::Protocol {
            command: Command::Create,
            status: NtStatus::PATH_NOT_COVERED.0,
        },
        // This server does not serve the share.
        Error::ShareRedirected { .. } => ShareError::ShareNotFound,

        Error::ShortWrite { sent, wrote } => ShareError::ShortWrite { sent, wrote },
        // The first failure was told already, or went to a call that was
        // dropped.
        Error::WriterFailed => ShareError::UploadInterrupted,
        Error::FieldTooLong { field, len, max } => too_long(field, len, max),
        Error::FileTooLargeForMemory { size } => ShareError::TooLarge {
            size,
            // The library does not say how much there was room for: less than
            // the file, and never more than one buffer can hold.
            cap: size
                .saturating_sub(1)
                .min(u64::try_from(isize::MAX).unwrap_or(u64::MAX)),
        },

        Error::InvalidData { .. } => ShareError::Malformed,

        // From calls this crate never makes.
        Error::DfsNoReachableTarget { .. }
        | Error::DfsTargetUnreachable { .. }
        | Error::DfsTargetNotAllowed { .. }
        | Error::DfsTooManyReferrals { .. }
        | Error::FileTooLargeForSingleRead { .. }
        | Error::FileChanged { .. }
        | Error::NamedStreamsUnsupported { .. }
        | Error::StreamDeleteIgnored { .. } => ShareError::Malformed,

        // Every error the library has today is named above. It may add some,
        // and one this crate does not know is a reply it cannot make sense of.
        _ => ShareError::Malformed,
    }
}

fn refused(reason: ResumeRefusal) -> ShareError {
    ShareError::ResumeRefused(reason)
}

fn too_long(field: RequestField, len: usize, max: usize) -> ShareError {
    let count = |bytes: usize| u64::try_from(bytes).unwrap_or(u64::MAX);
    match field {
        // Sent as a path from the share's root.
        RequestField::FileName => ShareError::NameInvalid(NameRefused::PathTooLong),
        RequestField::SearchPattern
        | RequestField::SharePath
        | RequestField::ServerName
        | RequestField::LockCount
        | RequestField::SecurityToken
        | RequestField::ReadChannelInfo => ShareError::FieldTooLong {
            len: count(len),
            max: count(max),
        },
        // The library may add fields. None is a file's name.
        _ => ShareError::FieldTooLong {
            len: count(len),
            max: count(max),
        },
    }
}

/// What a server status means for the request it answered.
pub(super) fn status(command: WireCommand, status: NtStatus) -> ShareError {
    match status {
        NtStatus::NO_SUCH_FILE
        | NtStatus::OBJECT_NAME_NOT_FOUND
        | NtStatus::OBJECT_PATH_NOT_FOUND => ShareError::NotFound,
        NtStatus::OBJECT_NAME_COLLISION => ShareError::AlreadyExists,
        // No share is open yet for anyone to be denied.
        NtStatus::ACCESS_DENIED if command == WireCommand::SessionSetup => {
            ShareError::SessionRefused
        }
        NtStatus::ACCESS_DENIED => ShareError::AccessDenied,
        NtStatus::CANNOT_DELETE => ShareError::ReadOnly,
        NtStatus::FILE_IS_A_DIRECTORY => ShareError::IsADirectory,
        NtStatus::NOT_A_DIRECTORY => ShareError::NotADirectory,
        NtStatus::DIRECTORY_NOT_EMPTY => ShareError::DirectoryNotEmpty,
        NtStatus::SHARING_VIOLATION | NtStatus::FILE_LOCK_CONFLICT | NtStatus::DELETE_PENDING => {
            ShareError::InUse
        }
        NtStatus::DISK_FULL => ShareError::NoRoom,
        QUOTA_EXCEEDED | DISK_QUOTA_EXCEEDED => ShareError::QuotaExceeded,
        NOT_SAME_DEVICE => ShareError::DifferentShare,
        NtStatus::BAD_NETWORK_NAME => ShareError::ShareNotFound,
        NtStatus::LOGON_FAILURE
        | NtStatus::ACCOUNT_RESTRICTION
        | NtStatus::INVALID_LOGON_HOURS
        | NtStatus::INVALID_WORKSTATION
        | NtStatus::PASSWORD_EXPIRED
        | NtStatus::PASSWORD_MUST_CHANGE
        | NtStatus::ACCOUNT_DISABLED
        | NtStatus::ACCOUNT_EXPIRED
        | NtStatus::ACCOUNT_LOCKED_OUT => ShareError::SignInRefused,
        NtStatus::NETWORK_NAME_DELETED
        | NtStatus::USER_SESSION_DELETED
        | NtStatus::NETWORK_SESSION_EXPIRED => ShareError::ConnectionLost,
        NtStatus(status) => ShareError::Protocol {
            command: self::command(command),
            status,
        },
    }
}

/// What a refused hard link means. A server without links answers in one of
/// three ways that mean something else for other requests.
pub(super) fn link_status(status: NtStatus) -> ShareError {
    match status {
        NtStatus::NOT_SUPPORTED
        | NtStatus::INVALID_DEVICE_REQUEST
        | NtStatus::INVALID_PARAMETER => ShareError::LinksUnsupported,
        other => self::status(WireCommand::SetInfo, other),
    }
}

/// What a refused flush means. The request is one a server may not have.
pub(super) fn flush_status(status: NtStatus) -> ShareError {
    match status {
        NtStatus::NOT_SUPPORTED | NtStatus::INVALID_DEVICE_REQUEST | NtStatus::NOT_IMPLEMENTED => {
            ShareError::FlushUnsupported
        }
        other => self::status(WireCommand::Flush, other),
    }
}

/// What a refused mark for sparse files means. The request is one a server may
/// not have, and one a file system may not take.
pub(super) fn sparse_status(status: NtStatus) -> ShareError {
    match status {
        NtStatus::NOT_SUPPORTED | NtStatus::INVALID_DEVICE_REQUEST | NtStatus::NOT_IMPLEMENTED => {
            ShareError::SparseUnsupported
        }
        other => self::status(WireCommand::Ioctl, other),
    }
}

/// What a refused allocation means. A server may not have the request, or not
/// know this kind of information.
pub(super) fn reserve_status(status: NtStatus) -> ShareError {
    match status {
        NtStatus::NOT_SUPPORTED
        | NtStatus::INVALID_DEVICE_REQUEST
        | NtStatus::NOT_IMPLEMENTED
        | NtStatus::INVALID_INFO_CLASS => ShareError::ReserveUnsupported,
        other => self::status(WireCommand::SetInfo, other),
    }
}

/// What a failed server copy means. The request is the one this server may not
/// have at all.
pub(super) fn copy_error(error: Error) -> ShareError {
    match error {
        Error::Protocol {
            status:
                NtStatus::NOT_SUPPORTED | NtStatus::INVALID_DEVICE_REQUEST | NtStatus::NOT_IMPLEMENTED,
            command: _,
        } => ShareError::CopyUnsupported,
        other => self::error(other),
    }
}

/// What a failed part of a server copy means. Only parts the source had when
/// it was opened are asked for, so one past its end says that it was cut.
pub(super) fn chunk_error(error: Error) -> ShareError {
    match error {
        Error::Protocol {
            status: NtStatus::END_OF_FILE | INVALID_VIEW_SIZE,
            command: _,
        } => ShareError::SourceChanged,
        other => copy_error(other),
    }
}

fn command(command: WireCommand) -> Command {
    match command {
        WireCommand::Negotiate => Command::Negotiate,
        WireCommand::SessionSetup => Command::SessionSetup,
        WireCommand::TreeConnect => Command::TreeConnect,
        WireCommand::Create => Command::Create,
        WireCommand::Close => Command::Close,
        WireCommand::Flush => Command::Flush,
        WireCommand::Read => Command::Read,
        WireCommand::Write => Command::Write,
        WireCommand::QueryDirectory => Command::QueryDirectory,
        WireCommand::QueryInfo => Command::QueryInfo,
        WireCommand::SetInfo => Command::SetInfo,
        WireCommand::Ioctl => Command::Ioctl,
        WireCommand::Logoff
        | WireCommand::TreeDisconnect
        | WireCommand::Lock
        | WireCommand::Cancel
        | WireCommand::Echo
        | WireCommand::ChangeNotify
        | WireCommand::OplockBreak => Command::Other,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use smb2::SignatureFailure;
    use smb2::types::MessageId;

    use super::*;

    #[test]
    fn each_status_has_its_meaning() {
        let table = [
            (0xC000_000F, ShareError::NotFound),
            (0xC000_0034, ShareError::NotFound),
            (0xC000_003A, ShareError::NotFound),
            (0xC000_0035, ShareError::AlreadyExists),
            (0xC000_0022, ShareError::AccessDenied),
            (0xC000_0121, ShareError::ReadOnly),
            (0xC000_00BA, ShareError::IsADirectory),
            (0xC000_0103, ShareError::NotADirectory),
            (0xC000_0101, ShareError::DirectoryNotEmpty),
            (0xC000_0043, ShareError::InUse),
            (0xC000_0054, ShareError::InUse),
            (0xC000_0056, ShareError::InUse),
            (0xC000_007F, ShareError::NoRoom),
            (0xC000_0044, ShareError::QuotaExceeded),
            (0xC000_0802, ShareError::QuotaExceeded),
            (0xC000_00D4, ShareError::DifferentShare),
            (0xC000_00CC, ShareError::ShareNotFound),
            (0xC000_006D, ShareError::SignInRefused),
            (0xC000_006E, ShareError::SignInRefused),
            (0xC000_006F, ShareError::SignInRefused),
            (0xC000_0070, ShareError::SignInRefused),
            (0xC000_0071, ShareError::SignInRefused),
            (0xC000_0072, ShareError::SignInRefused),
            (0xC000_0193, ShareError::SignInRefused),
            (0xC000_0224, ShareError::SignInRefused),
            (0xC000_0234, ShareError::SignInRefused),
            (0xC000_00C9, ShareError::ConnectionLost),
            (0xC000_0203, ShareError::ConnectionLost),
            (0xC000_035C, ShareError::ConnectionLost),
        ];
        for (number, meaning) in table {
            let answered = Error::Protocol {
                status: NtStatus(number),
                command: WireCommand::Create,
            };
            assert_eq!(error(answered), meaning, "0x{number:08X}");
        }
    }

    #[test]
    fn access_denied_to_a_sign_in_is_about_the_session() {
        let denied = NtStatus::ACCESS_DENIED;
        assert_eq!(
            status(WireCommand::SessionSetup, denied),
            ShareError::SessionRefused
        );
        assert_eq!(
            status(WireCommand::TreeConnect, denied),
            ShareError::AccessDenied
        );
        assert_eq!(
            status(WireCommand::SessionSetup, NtStatus::LOGON_FAILURE),
            ShareError::SignInRefused
        );
    }

    #[test]
    fn an_unknown_status_keeps_its_number_and_its_request() {
        for (sent, reported) in [
            (WireCommand::Write, Command::Write),
            (WireCommand::Echo, Command::Other),
        ] {
            assert_eq!(
                status(sent, NtStatus(0xC0AB_CDEF)),
                ShareError::Protocol {
                    command: reported,
                    status: 0xC0AB_CDEF
                }
            );
        }
    }

    #[test]
    fn a_link_refused_as_a_request_means_no_links() {
        for number in [0xC000_00BB, 0xC000_0010, 0xC000_000D] {
            assert_eq!(link_status(NtStatus(number)), ShareError::LinksUnsupported);
        }
        assert_eq!(
            link_status(NtStatus::OBJECT_NAME_COLLISION),
            ShareError::AlreadyExists
        );
        assert_eq!(link_status(NOT_SAME_DEVICE), ShareError::DifferentShare);
    }

    #[test]
    fn a_mark_or_an_allocation_refused_as_a_request_means_there_is_none() {
        for number in [0xC000_00BB, 0xC000_0010, 0xC000_0002] {
            let status = NtStatus(number);
            assert_eq!(sparse_status(status), ShareError::SparseUnsupported);
            assert_eq!(reserve_status(status), ShareError::ReserveUnsupported);
        }
        let unknown_class = NtStatus(0xC000_0003);
        assert_eq!(
            reserve_status(unknown_class),
            ShareError::ReserveUnsupported
        );
        assert_eq!(
            sparse_status(unknown_class),
            ShareError::Protocol {
                command: Command::Ioctl,
                status: 0xC000_0003
            }
        );
        for (status, meaning) in [
            (NtStatus::DISK_FULL, ShareError::NoRoom),
            (QUOTA_EXCEEDED, ShareError::QuotaExceeded),
        ] {
            assert_eq!(reserve_status(status), meaning);
        }
    }

    #[test]
    fn a_part_past_the_end_means_the_source_changed() {
        let answered = |number| Error::Protocol {
            status: NtStatus(number),
            command: WireCommand::Ioctl,
        };
        for number in [0xC000_0011, 0xC000_001F] {
            assert_eq!(chunk_error(answered(number)), ShareError::SourceChanged);
        }
        for (number, meaning) in [
            (0xC000_00BB, ShareError::CopyUnsupported),
            (0xC000_007F, ShareError::NoRoom),
            (0xC000_0022, ShareError::AccessDenied),
        ] {
            assert_eq!(chunk_error(answered(number)), meaning);
        }
    }

    #[test]
    fn a_copy_refused_as_a_request_means_no_server_copy() {
        for number in [0xC000_00BB, 0xC000_0010, 0xC000_0002] {
            let answered = Error::Protocol {
                status: NtStatus(number),
                command: WireCommand::Ioctl,
            };
            assert_eq!(copy_error(answered), ShareError::CopyUnsupported);
        }
        let full = Error::Protocol {
            status: NtStatus::DISK_FULL,
            command: WireCommand::Ioctl,
        };
        assert_eq!(copy_error(full), ShareError::NoRoom);
    }

    #[test]
    fn failures_without_a_status_have_their_meaning() {
        let table = [
            (Error::Disconnected, ShareError::ConnectionLost),
            (Error::SessionExpired, ShareError::ConnectionLost),
            (
                Error::SendFailed {
                    command: WireCommand::Write,
                    source: std::io::Error::other(""),
                },
                ShareError::ConnectionLost,
            ),
            (Error::Timeout, ShareError::ServerUnresponsive),
            (
                Error::SendTimeout {
                    command: WireCommand::Write,
                    bytes: 1,
                    waited: Duration::ZERO,
                },
                ShareError::ServerUnresponsive,
            ),
            (
                Error::CreditStarvation {
                    needed: 1,
                    available: 0,
                    waited: Duration::ZERO,
                },
                ShareError::ServerUnresponsive,
            ),
            (
                Error::ServerUnresponsive {
                    silent_for: Duration::ZERO,
                },
                ShareError::ServerUnresponsive,
            ),
            (
                Error::Auth {
                    message: String::new(),
                },
                ShareError::SignInRefused,
            ),
            (
                Error::GuestSessionRefused {
                    username: String::new(),
                    anonymous: false,
                },
                ShareError::GuestRefused,
            ),
            (Error::EncryptionRequired, ShareError::EncryptionUnavailable),
            (
                Error::NegotiateValidationFailed {
                    reason: String::new(),
                },
                ShareError::Tampered,
            ),
            (Error::invalid_data(""), ShareError::Malformed),
            (
                Error::ShortWrite { sent: 9, wrote: 4 },
                ShareError::ShortWrite { sent: 9, wrote: 4 },
            ),
            (Error::WriterFailed, ShareError::UploadInterrupted),
            (
                Error::FileTooLargeForMemory { size: 100 },
                ShareError::TooLarge { size: 100, cap: 99 },
            ),
            (
                Error::FileTooLargeForMemory { size: u64::MAX },
                ShareError::TooLarge {
                    size: u64::MAX,
                    cap: isize::MAX as u64,
                },
            ),
            (
                Error::DfsReferralRequired {
                    path: String::new(),
                },
                ShareError::Protocol {
                    command: Command::Create,
                    status: 0xC000_0257,
                },
            ),
            (
                Error::ShareRedirected {
                    share: String::new(),
                },
                ShareError::ShareNotFound,
            ),
        ];
        for (from, meaning) in table {
            assert_eq!(error(from), meaning);
        }
    }

    #[test]
    fn a_reply_that_was_not_protected_as_it_had_to_be_is_tampered() {
        for reason in [
            SignatureFailure::Missing,
            SignatureFailure::Mismatch,
            SignatureFailure::NotEncrypted,
        ] {
            let answered = Error::SignatureInvalid {
                command: WireCommand::Read,
                message_id: MessageId(7),
                reason,
            };
            assert_eq!(error(answered), ShareError::Tampered, "{reason:?}");
        }
    }

    #[test]
    fn what_does_not_fit_a_request_says_whether_it_is_the_name() {
        let answered = |field| Error::FieldTooLong {
            field,
            len: 70_000,
            max: 65_535,
        };
        assert_eq!(
            error(answered(RequestField::FileName)),
            ShareError::NameInvalid(NameRefused::PathTooLong)
        );
        for field in [
            RequestField::SearchPattern,
            RequestField::SharePath,
            RequestField::ServerName,
            RequestField::LockCount,
            RequestField::SecurityToken,
            RequestField::ReadChannelInfo,
        ] {
            assert_eq!(
                error(answered(field)),
                ShareError::FieldTooLong {
                    len: 70_000,
                    max: 65_535
                },
                "{field:?}"
            );
        }
    }

    #[test]
    fn a_refused_resume_keeps_its_reason() {
        let table = [
            (WireRefusal::Missing, ResumeRefusal::Missing),
            (WireRefusal::Replaced, ResumeRefusal::Replaced),
            (
                WireRefusal::IdentityUnavailable,
                ResumeRefusal::IdentityUnavailable,
            ),
            (
                WireRefusal::Truncated { length: 7 },
                ResumeRefusal::Truncated { length: 7 },
            ),
        ];
        for (reason, meaning) in table {
            let answered = Error::ResumeRefused {
                path: String::new(),
                offset: 9,
                reason,
            };
            assert_eq!(error(answered), ShareError::ResumeRefused(meaning));
        }
    }
}
