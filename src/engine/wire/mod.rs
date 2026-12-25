//! The engine that talks to a server, and the only code that names the
//! protocol library.

mod convert;
mod copy;
mod framing;
mod ops;
#[cfg(test)]
mod scripted;
mod small;
mod streams;
mod work;

use std::sync::Arc;

use smb2::client::connection::{Connection, NegotiatedParams};
use smb2::crypto::encryption::Cipher;
use smb2::crypto::signing::SigningAlgorithm;
use smb2::{Session, Tree};
use tokio::sync::{OnceCell, Semaphore};

use self::framing::{FrameFault, SessionAnswer};
use crate::dial::ShareDial;
use crate::engine::{Capabilities, Dialect, Protection, ProtectionCause, SignIn, SparseFiles};
use crate::error::ShareError;
use crate::share::{ConnectOptions, SlowSigning};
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
    /// The most bytes a reply may carry and still fit a frame.
    largest_reply: u32,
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
    answer: SessionAnswer,
    /// Whether it is encrypted for want of fast signing, and neither the
    /// caller nor the server's answer to the sign-in asks for it.
    by_choice: bool,
}

/// What came of an attempt to open the share.
enum Attempt {
    Opened(Box<WireEngine>),
    /// The server offered encryption and answered no encrypted request. Only
    /// where encryption was this side's choice.
    EncryptionRefused,
}

async fn sign_in(
    dial: &dyn ShareDial,
    target: &ShareTarget,
    credentials: &Credentials,
    options: ConnectOptions,
) -> Result<SignedIn, ShareError> {
    let halves = dial.dial_halves(target).await.map_err(ShareError::Dial)?;
    let cap = framing::frame_cap(options.max_frame_bytes);
    let (sender, receiver, fault, answer) = framing::over(halves, cap);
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
    let prefers = prefers_encryption(&params, credentials, options);
    if prefers {
        conn.set_require_encryption(true);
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
    let asked_to = answer.flags().is_some_and(|flags| flags.encrypt_data());
    Ok(SignedIn {
        conn,
        fault,
        cap,
        session,
        sign_in,
        answer,
        by_choice: prefers && !asked_to,
    })
}

/// Whether to encrypt although nobody insists on it, because signing would be
/// slow.
///
/// Measured on the client, encrypting with the AES-GCM of 3.1.1 takes 2.6 times
/// less processor time than signing with AES-CMAC for a read, and 2.1 times
/// less for a write. The AES-CCM of 3.0 is no clear gain: 0.95 s against 1.30 s
/// for each GB read, and 1.36 s against 1.20 s for each GB written. 3.0 is
/// therefore left to sign.
fn prefers_encryption(
    params: &NegotiatedParams,
    credentials: &Credentials,
    options: ConnectOptions,
) -> bool {
    let asked = match options.slow_signing {
        SlowSigning::EncryptInstead => !options.require_encryption,
        SlowSigning::Sign => false,
    };
    let slow = match params.signing_algorithm {
        SigningAlgorithm::AesGmac => false,
        SigningAlgorithm::AesCmac | SigningAlgorithm::HmacSha256 => true,
    };
    let fast_cipher = match params.cipher {
        Some(Cipher::Aes128Gcm | Cipher::Aes256Gcm) => true,
        Some(Cipher::Aes128Ccm | Cipher::Aes256Ccm) | None => false,
    };
    // Who may end up in a session without a key, which cannot encrypt.
    let keyless = credentials.user().is_empty() || credentials.user().eq_ignore_ascii_case("guest");
    asked && slow && fast_cipher && !keyless && dialect(params.dialect) == Dialect::Smb3_1_1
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

/// Why it is that. `chosen` is whether this side turned encryption on by itself.
fn protection_cause(
    protection: Protection,
    options: ConnectOptions,
    chosen: bool,
) -> ProtectionCause {
    match protection {
        Protection::Encrypted if options.require_encryption => ProtectionCause::CallerRequired,
        Protection::Encrypted if chosen => ProtectionCause::SlowSigning,
        Protection::Encrypted => ProtectionCause::ServerRequired,
        Protection::Signed => ProtectionCause::NothingMoreAsked,
        Protection::Unprotected => ProtectionCause::NoKey,
    }
}

pub(crate) async fn connect(
    dial: &dyn ShareDial,
    target: &ShareTarget,
    credentials: &Credentials,
    options: ConnectOptions,
) -> Result<WireEngine, ShareError> {
    if let Attempt::Opened(engine) = attempt(dial, target, credentials, options).await? {
        return Ok(*engine);
    }
    let signing = ConnectOptions {
        slow_signing: SlowSigning::Sign,
        ..options
    };
    match attempt(dial, target, credentials, signing).await? {
        Attempt::Opened(mut engine) => {
            let cause = &mut engine.capabilities.protection_cause;
            // The server may insist on the second connection.
            if *cause == ProtectionCause::NothingMoreAsked {
                *cause = ProtectionCause::EncryptionRefused;
            }
            Ok(*engine)
        }
        // Encryption is no choice of this side's on a connection that signs.
        Attempt::EncryptionRefused => Err(ShareError::EncryptionUnavailable),
    }
}

async fn attempt(
    dial: &dyn ShareDial,
    target: &ShareTarget,
    credentials: &Credentials,
    options: ConnectOptions,
) -> Result<Attempt, ShareError> {
    let SignedIn {
        mut conn,
        fault,
        cap,
        session,
        sign_in,
        answer,
        by_choice,
    } = sign_in(dial, target, credentials, options).await?;
    let tree = Tree::connect(&mut conn, &target.share).await;
    // The first request that goes out encrypted. An answer that came encrypted
    // is the server's own, whatever it says. The library also takes one that is
    // only signed, so that is looked at here.
    if by_choice && !answer.is_encrypted() {
        conn.mark_dead();
        return Ok(Attempt::EncryptionRefused);
    }
    let tree = match tree {
        Ok(tree) => tree,
        Err(error) => return Err(cause(&conn, &fault, error)),
    };
    let sparse_files = sparse_files(&mut conn, &tree, &fault).await?;
    let params = conn.params().ok_or(ShareError::Malformed)?;
    let largest = cap.saturating_sub(FRAME_OVERHEAD);
    let protection = protection(&conn, &session);
    let chosen = by_choice && !tree.encrypt_data;
    let capabilities = Capabilities {
        dialect: dialect(params.dialect),
        encrypted: conn.should_encrypt(),
        protection,
        protection_cause: protection_cause(protection, options, chosen),
        sign_in,
        max_write: params.max_write_size.min(largest),
        max_read: params.max_read_size.min(largest),
        sparse_files,
    };
    Ok(Attempt::Opened(Box::new(WireEngine {
        conn,
        tree: Arc::new(tree),
        host: Arc::from(target.host.as_str()),
        fault,
        capabilities,
        largest_reply: largest,
        volume: Arc::new(OnceCell::new()),
        window: Arc::new(Semaphore::new(work::WINDOW)),
    })))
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
    // A few short messages, for which it makes no difference how they are
    // protected.
    let options = ConnectOptions {
        slow_signing: SlowSigning::Sign,
        ..ConnectOptions::default()
    };
    let SignedIn {
        mut conn, fault, ..
    } = sign_in(dial, &target, credentials, options).await?;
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
    use std::time::Duration;

    use smb2::msg::negotiate::{
        CIPHER_AES_128_CCM, CIPHER_AES_128_GCM, CIPHER_AES_256_CCM, CIPHER_AES_256_GCM,
        SIGNING_AES_CMAC, SIGNING_AES_GMAC, SIGNING_HMAC_SHA256,
    };
    use smb2::msg::session_setup::SessionFlags;
    use smb2::types::Dialect as WireDialect;
    use smb2::types::status::NtStatus;
    use tokio::time::timeout;

    use super::scripted::{self, Script, Server, connecting, connecting_twice, dialled, target};
    use super::*;
    use crate::dial::{DialRefused, Halves, Stream};

    const REQUIRED: ConnectOptions = ConnectOptions {
        require_encryption: true,
        slow_signing: SlowSigning::EncryptInstead,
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
            let credentials = Credentials::without_password(user);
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

    /// A failure bound only.
    const LONG: Duration = Duration::from_secs(60);

    /// Fails instead of waiting for ever.
    async fn within<T>(call: impl Future<Output = T>) -> T {
        timeout(LONG, call).await.expect("an answer in time")
    }

    /// A server that signs slowly and encrypts fast, and an account on it.
    fn slow_signing() -> Script {
        Script {
            user: "user",
            session: SessionFlags(0),
            signing: Some(SIGNING_AES_CMAC),
            cipher: Some(CIPHER_AES_128_GCM),
            ..Script::default()
        }
    }

    /// Connects to a server that serves whatever it is asked, on the one
    /// connection there is.
    async fn opened(script: Script, options: ConnectOptions) -> Capabilities {
        let (connecting, mut server) = connecting(script, options);
        let (engine, ()) =
            within(async { tokio::join!(connecting, server.open_share(script)) }).await;
        let capabilities = engine.expect("the share opens").capabilities;
        assert_eq!(server.heard_encrypted(), capabilities.encrypted);
        capabilities
    }

    fn protected(found: Capabilities) -> (Protection, ProtectionCause) {
        assert_eq!(found.encrypted, found.protection == Protection::Encrypted);
        (found.protection, found.protection_cause)
    }

    #[tokio::test]
    async fn a_server_without_fast_signing_is_asked_to_encrypt() {
        let expected = (Protection::Encrypted, ProtectionCause::SlowSigning);
        for signing in [None, Some(SIGNING_HMAC_SHA256), Some(SIGNING_AES_CMAC)] {
            for cipher in [CIPHER_AES_128_GCM, CIPHER_AES_256_GCM] {
                let script = Script {
                    signing,
                    cipher: Some(cipher),
                    ..slow_signing()
                };
                let found = opened(script, ConnectOptions::default()).await;
                assert_eq!(protected(found), expected, "{signing:?}, {cipher}");
            }
        }
    }

    #[tokio::test]
    async fn a_server_is_left_to_sign_where_encryption_is_no_gain() {
        let signed = (Protection::Signed, ProtectionCause::NothingMoreAsked);
        let slow = slow_signing();
        for script in [
            Script {
                signing: Some(SIGNING_AES_GMAC),
                ..slow
            },
            Script {
                cipher: None,
                ..slow
            },
            Script {
                cipher: Some(CIPHER_AES_128_CCM),
                ..slow
            },
            Script {
                cipher: Some(CIPHER_AES_256_CCM),
                ..slow
            },
            Script {
                dialect: WireDialect::Smb3_0,
                ..slow
            },
            Script {
                dialect: WireDialect::Smb3_0_2,
                ..slow
            },
        ] {
            let found = opened(script, ConnectOptions::default()).await;
            let (dialect, signing, cipher) = (script.dialect, script.signing, script.cipher);
            assert_eq!(
                protected(found),
                signed,
                "{dialect:?}, {signing:?}, {cipher:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_caller_may_have_slow_signing_all_the_same() {
        let options = ConnectOptions {
            slow_signing: SlowSigning::Sign,
            ..ConnectOptions::default()
        };
        let found = opened(slow_signing(), options).await;
        let signed = (Protection::Signed, ProtectionCause::NothingMoreAsked);
        assert_eq!(protected(found), signed);
    }

    #[tokio::test]
    async fn a_guest_is_not_asked_to_encrypt() {
        for (user, flags) in [
            ("Guest", SessionFlags::IS_GUEST),
            ("", SessionFlags::IS_NULL),
        ] {
            let script = Script {
                user,
                session: SessionFlags(flags),
                ..slow_signing()
            };
            let found = opened(script, ConnectOptions::default()).await;
            let open = (Protection::Unprotected, ProtectionCause::NoKey);
            assert_eq!(protected(found), open, "{user:?}");
        }
    }

    #[tokio::test]
    async fn who_asked_for_encryption_is_told_apart() {
        let asking = Script {
            session: SessionFlags(SessionFlags::ENCRYPT_DATA),
            ..slow_signing()
        };
        let fast = Script {
            signing: Some(SIGNING_AES_GMAC),
            ..asking
        };
        let default = ConnectOptions::default();
        for (script, options, cause) in [
            (slow_signing(), REQUIRED, ProtectionCause::CallerRequired),
            (asking, REQUIRED, ProtectionCause::CallerRequired),
            (asking, default, ProtectionCause::ServerRequired),
            (fast, default, ProtectionCause::ServerRequired),
        ] {
            let found = opened(script, options).await;
            assert_eq!(protected(found), (Protection::Encrypted, cause));
        }
    }

    /// How a server that offered encryption can fail to serve it.
    #[derive(Debug, Clone, Copy)]
    enum Refusing {
        HangsUp,
        SaysNo,
        /// Takes the request and answers it in the clear.
        DoesNotEncrypt,
    }

    impl Refusing {
        /// Up to the client's giving the connection up.
        async fn refuse(self, server: &mut Server, script: Script) {
            let request = server.asked_for_the_share(script).await;
            assert!(server.heard_encrypted());
            server.stops_encrypting();
            match self {
                Self::HangsUp => {
                    server.hang_up().await;
                    return;
                }
                Self::SaysNo => server.refuse(&request, NtStatus::ACCESS_DENIED).await,
                Self::DoesNotEncrypt => server.gives_the_share(&request).await,
            }
            assert!(server.hears_no_more().await);
        }
    }

    const REFUSING: [Refusing; 3] = [
        Refusing::HangsUp,
        Refusing::SaysNo,
        Refusing::DoesNotEncrypt,
    ];

    #[tokio::test]
    async fn a_server_that_offers_encryption_and_refuses_it_is_signed_with() {
        let script = slow_signing();
        for how in REFUSING {
            let (connecting, [mut first, mut second]) =
                connecting_twice(script, ConnectOptions::default());
            let (engine, ()) = within(async {
                tokio::join!(connecting, async {
                    how.refuse(&mut first, script).await;
                    second.open_share(script).await;
                })
            })
            .await;
            assert!(!second.heard_encrypted());
            let found = engine.expect("the share opens").capabilities;
            let signed = (Protection::Signed, ProtectionCause::EncryptionRefused);
            assert_eq!(protected(found), signed, "{how:?}");
        }
    }

    /// One dial is all there is, so a second one would panic.
    #[tokio::test]
    async fn encryption_the_caller_insists_on_is_not_given_up() {
        let script = slow_signing();
        for (how, expected) in [
            (Refusing::HangsUp, ShareError::ConnectionLost),
            // Whoever is on the way can say this in the clear.
            (Refusing::SaysNo, ShareError::Tampered),
            (Refusing::DoesNotEncrypt, ShareError::Tampered),
        ] {
            let (connecting, mut server) = connecting(script, REQUIRED);
            let (refused, ()) =
                within(async { tokio::join!(connecting, how.refuse(&mut server, script)) }).await;
            assert_eq!(refused.err(), Some(expected), "{how:?}");
        }
    }

    #[tokio::test]
    async fn an_encrypted_answer_is_the_servers_own_whatever_it_says() {
        let script = slow_signing();
        for (status, expected) in [
            (NtStatus::BAD_NETWORK_NAME, ShareError::ShareNotFound),
            (NtStatus::ACCESS_DENIED, ShareError::AccessDenied),
        ] {
            let (connecting, mut server) = connecting(script, ConnectOptions::default());
            let (refused, ()) = within(async {
                tokio::join!(connecting, async {
                    let request = server.asked_for_the_share(script).await;
                    server.refuse(&request, status).await;
                })
            })
            .await;
            assert_eq!(refused.err(), Some(expected));
        }
    }

    /// A dialler that has halves of its own to give.
    struct Apart(scripted::Near);

    #[async_trait::async_trait]
    impl ShareDial for Apart {
        async fn dial(&self, _: &ShareTarget) -> Result<Box<dyn Stream>, DialRefused> {
            panic!("asked for the stream in one piece");
        }

        async fn dial_halves(&self, target: &ShareTarget) -> Result<Halves, DialRefused> {
            self.0.dial(target).await.map(Halves::of)
        }
    }

    #[tokio::test]
    async fn a_dialler_is_asked_for_halves() {
        let script = slow_signing();
        let (near, mut server) = dialled(script.grant);
        let (near, target) = (Apart(near), target());
        let credentials = Credentials::without_password(script.user);
        let connecting = connect(&near, &target, &credentials, ConnectOptions::default());
        let (engine, ()) =
            within(async { tokio::join!(connecting, server.open_share(script)) }).await;
        assert!(engine.expect("the share opens").capabilities.encrypted);
    }

    /// Whoever only has a stream to give is told why it gives none.
    #[tokio::test]
    async fn a_dial_that_is_refused_is_refused_with_halves_too() {
        struct Refuses;
        #[async_trait::async_trait]
        impl ShareDial for Refuses {
            async fn dial(&self, _: &ShareTarget) -> Result<Box<dyn Stream>, DialRefused> {
                Err(DialRefused::RouteDown)
            }
        }
        let credentials = Credentials::without_password("user");
        let options = ConnectOptions::default();
        let refused = connect(&Refuses, &target(), &credentials, options).await;
        assert_eq!(
            refused.err(),
            Some(ShareError::Dial(DialRefused::RouteDown))
        );
    }
}
