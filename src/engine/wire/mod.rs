//! The engine that talks to a server, and the only code that names the
//! protocol library.

mod convert;
mod copy;
mod framing;
mod ops;
#[cfg(test)]
mod scripted;
mod streams;
mod work;

use std::sync::Arc;

use smb2::client::connection::Connection;
use smb2::{Session, Tree};
use tokio::sync::{OnceCell, Semaphore};

use self::framing::{FrameFault, SessionAnswer};
use crate::dial::ShareDial;
use crate::engine::{Capabilities, Dialect, Protection, SignIn, SparseFiles};
use crate::error::ShareError;
use crate::share::ConnectOptions;
use crate::target::{Credentials, ShareTarget};

/// Room left in a frame for everything around the file bytes: headers,
/// encryption and padding.
const FRAME_OVERHEAD: u32 = 4096;
/// FILE_SUPPORTS_SPARSE_FILES
const SPARSE_FILES: u32 = 0x0000_0040;

/// One connection with one share open on it.
#[derive(Clone)]
pub(crate) struct WireEngine {
    conn: Connection,
    tree: Arc<Tree>,
    /// The host as dialled. A share in a DFS namespace takes paths that begin
    /// with it.
    host: Arc<str>,
    fault: FrameFault,
    capabilities: Capabilities,
    /// The share's volume, asked for once. `None` when the server will not
    /// say.
    volume: Arc<OnceCell<Option<u64>>>,
    /// What the work files on this connection may have in flight together.
    window: Arc<Semaphore>,
}

/// A connection that is signed in, with no share open yet.
struct SignedIn {
    conn: Connection,
    fault: FrameFault,
    cap: u32,
    session: Session,
    sign_in: SignIn,
}

async fn sign_in(
    dial: &dyn ShareDial,
    target: &ShareTarget,
    credentials: &Credentials,
    options: ConnectOptions,
) -> Result<SignedIn, ShareError> {
    let stream = dial.dial(target).await.map_err(ShareError::Dial)?;
    let cap = framing::frame_cap(options.max_frame_bytes);
    let (sender, receiver, fault, answer) = framing::split(stream, cap);
    let mut conn =
        Connection::from_transport(Box::new(sender), Box::new(receiver), target.host.clone());
    // A compressed reply could unpack to more than the frame cap allows.
    conn.set_compression_requested(false);
    conn.set_require_encryption(options.require_encryption);
    if let Err(error) = conn.negotiate().await {
        return Err(cause(&conn, &fault, error));
    }
    let params = conn.params().ok_or(ShareError::Malformed)?;
    // Refused before the sign-in goes out: nothing after it could encrypt.
    if options.require_encryption && !dialect(params.dialect).can_encrypt() {
        return Err(ShareError::EncryptionUnavailable);
    }
    let session = Session::setup(
        &mut conn,
        credentials.user(),
        credentials.password(),
        credentials.domain(),
    )
    .await;
    let session = match session {
        Ok(session) => session,
        Err(error) => return Err(cause(&conn, &fault, error)),
    };
    if options.require_encryption && !conn.should_encrypt() {
        return Err(ShareError::EncryptionUnavailable);
    }
    let sign_in = signed_in_as(&answer, &session)?;
    Ok(SignedIn {
        conn,
        fault,
        cap,
        session,
        sign_in,
    })
}

/// Who the server's answer to the sign-in says the user is.
///
/// A server may leave out that a session is anonymous, and Samba does. The
/// session then has no key, which only a guest and nobody at all go without.
fn signed_in_as(answer: &SessionAnswer, session: &Session) -> Result<SignIn, ShareError> {
    let flags = answer.flags().ok_or(ShareError::Malformed)?;
    Ok(if flags.is_guest() {
        SignIn::Guest
    } else if flags.is_null() || !session.should_sign {
        SignIn::Anonymous
    } else {
        SignIn::Named
    })
}

/// What every request on the connection has from here on.
fn protection(conn: &Connection, session: &Session) -> Protection {
    if conn.should_encrypt() {
        Protection::Encrypted
    } else if session.should_sign {
        Protection::Signed
    } else {
        Protection::Unprotected
    }
}

pub(crate) async fn connect(
    dial: &dyn ShareDial,
    target: &ShareTarget,
    credentials: &Credentials,
    options: ConnectOptions,
) -> Result<WireEngine, ShareError> {
    let SignedIn {
        mut conn,
        fault,
        cap,
        session,
        sign_in,
    } = sign_in(dial, target, credentials, options).await?;
    let tree = match Tree::connect(&mut conn, &target.share).await {
        Ok(tree) => tree,
        Err(error) => return Err(cause(&conn, &fault, error)),
    };
    let sparse_files = sparse_files(&mut conn, &tree, &fault).await?;
    let params = conn.params().ok_or(ShareError::Malformed)?;
    let largest = cap.saturating_sub(FRAME_OVERHEAD);
    let capabilities = Capabilities {
        dialect: dialect(params.dialect),
        encrypted: conn.should_encrypt(),
        protection: protection(&conn, &session),
        sign_in,
        max_write: params.max_write_size.min(largest),
        max_read: params.max_read_size.min(largest),
        sparse_files,
    };
    Ok(WireEngine {
        conn,
        tree: Arc::new(tree),
        host: Arc::from(target.host.as_str()),
        fault,
        capabilities,
        volume: Arc::new(OnceCell::new()),
        window: Arc::new(Semaphore::new(work::WINDOW)),
    })
}

/// A server that will not say is no reason to refuse the share. A connection
/// that did not survive the question is.
async fn sparse_files(
    conn: &mut Connection,
    tree: &Tree,
    fault: &FrameFault,
) -> Result<SparseFiles, ShareError> {
    let error = match tree.fs_attributes(conn).await {
        Ok(found) if found.flags & SPARSE_FILES != 0 => return Ok(SparseFiles::Supported),
        Ok(_) => return Ok(SparseFiles::Unsupported),
        Err(error) => cause(conn, fault, error),
    };
    if error.ends_the_connection() || conn.is_disconnected() {
        Err(error)
    } else {
        Ok(SparseFiles::Unknown)
    }
}

pub(crate) async fn list_shares(
    dial: &dyn ShareDial,
    host: &str,
    port: u16,
    credentials: &Credentials,
) -> Result<Vec<String>, ShareError> {
    let target = ShareTarget {
        host: host.to_owned(),
        port,
        share: "IPC$".to_owned(),
    };
    let SignedIn {
        mut conn, fault, ..
    } = sign_in(dial, &target, credentials, ConnectOptions::default()).await?;
    let listed = smb2::client::shares::list_shares(&mut conn).await;
    let listed = match listed {
        Ok(shares) => Ok(shares.into_iter().map(|share| share.name).collect()),
        Err(error) => Err(cause(&conn, &fault, error)),
    };
    conn.mark_dead();
    listed
}

/// Converts an error, and says why when the reason is a reply that broke the
/// connection. The library reports those as a lost connection.
fn cause(conn: &Connection, fault: &FrameFault, error: smb2::Error) -> ShareError {
    let error = convert::error(error);
    if error != ShareError::ConnectionLost {
        return error;
    }
    let seen = conn.diagnostics().metrics;
    if seen.decrypt_failures > 0 {
        match conn.current_session() {
            // Without a key nothing could have been decrypted. The server
            // encrypts anyway, whoever is signed in.
            Some(session) if !session.should_sign => ShareError::EncryptionRequired,
            Some(_) | None => ShareError::Tampered,
        }
    } else if fault.is_set() || seen.malformed_frames > 0 || seen.decompress_failures > 0 {
        ShareError::Malformed
    } else {
        // Also when the session ended and the stream did not: from here on
        // every call answers the same.
        conn.mark_dead();
        ShareError::ConnectionLost
    }
}

fn dialect(dialect: smb2::types::Dialect) -> Dialect {
    match dialect {
        smb2::types::Dialect::Smb2_0_2 => Dialect::Smb2_0_2,
        smb2::types::Dialect::Smb2_1 => Dialect::Smb2_1,
        smb2::types::Dialect::Smb3_0 => Dialect::Smb3_0,
        smb2::types::Dialect::Smb3_0_2 => Dialect::Smb3_0_2,
        smb2::types::Dialect::Smb3_1_1 => Dialect::Smb3_1_1,
    }
}

#[cfg(test)]
mod tests {
    use smb2::msg::session_setup::SessionFlags;
    use smb2::types::Dialect as WireDialect;

    use super::scripted::{Script, connecting, dialled, target};
    use super::*;

    const REQUIRED: ConnectOptions = ConnectOptions {
        require_encryption: true,
        max_frame_bytes: 16 * 1024 * 1024,
    };

    #[tokio::test]
    async fn no_sign_in_is_sent_where_encryption_is_required_and_there_is_none() {
        for dialect in [WireDialect::Smb2_0_2, WireDialect::Smb2_1] {
            let script = Script {
                dialect,
                user: "user",
                ..Script::default()
            };
            let (connecting, mut server) = connecting(script, REQUIRED);
            let (refused, ()) = tokio::join!(connecting, server.greeted(dialect));
            assert_eq!(refused.err(), Some(ShareError::EncryptionUnavailable));
            assert!(server.hears_no_more().await, "{dialect:?}");
        }
    }

    #[tokio::test]
    async fn the_servers_answer_says_who_is_signed_in() {
        const GUEST: u16 = SessionFlags::IS_GUEST;
        const NULL: u16 = SessionFlags::IS_NULL;
        const ENCRYPT: u16 = SessionFlags::ENCRYPT_DATA;
        let (keyed, keyless) = (Protection::Signed, Protection::Unprotected);
        for (user, flags, expected, protected) in [
            ("user", 0, SignIn::Named, keyed),
            ("Guest", GUEST, SignIn::Guest, keyless),
            ("", GUEST, SignIn::Guest, keyless),
            ("Guest", NULL, SignIn::Anonymous, keyless),
            ("", NULL, SignIn::Anonymous, keyless),
            ("", 0, SignIn::Anonymous, keyless),
            ("", ENCRYPT, SignIn::Anonymous, keyless),
        ] {
            // On this version the answer to a sign-in is not signed, so the
            // scripted server needs no key.
            let dialect = WireDialect::Smb2_1;
            let (near, mut server) = dialled(Script::default().grant);
            let credentials = Credentials::new(user, "", "");
            let options = ConnectOptions::default();
            let (target, flags) = (target(), SessionFlags(flags));
            let (signed_in, ()) =
                tokio::join!(sign_in(&near, &target, &credentials, options), async {
                    server.greeted(dialect).await;
                    server.signed_in(flags).await;
                });
            let signed_in = signed_in.map(|found| {
                let protection = protection(&found.conn, &found.session);
                (found.sign_in, protection)
            });
            assert_eq!(signed_in, Ok((expected, protected)), "{user:?}, {flags:?}");
        }
    }

    /// The named one is on a version that does not sign its sign-in, so the
    /// scripted server needs no key.
    #[tokio::test]
    async fn an_encrypted_reply_is_tampering_only_where_there_is_a_key() {
        let encrypting = SessionFlags(SessionFlags::ENCRYPT_DATA);
        let guest = SessionFlags(SessionFlags::IS_GUEST);
        for (dialect, user, session, meaning) in [
            (
                WireDialect::Smb3_0_2,
                "",
                encrypting,
                ShareError::EncryptionRequired,
            ),
            (
                WireDialect::Smb3_1_1,
                "Guest",
                guest,
                ShareError::EncryptionRequired,
            ),
            (
                WireDialect::Smb2_1,
                "user",
                SessionFlags(0),
                ShareError::Tampered,
            ),
        ] {
            let script = Script {
                dialect,
                user,
                session,
                ..Script::default()
            };
            let (connecting, mut server) = connecting(script, ConnectOptions::default());
            let (refused, ()) = tokio::join!(connecting, async {
                server.greeted(dialect).await;
                server.signed_in(session).await;
                server.next().await;
                server.encrypted().await;
            });
            assert_eq!(refused.err(), Some(meaning), "{user:?}");
        }
    }
}
