//! The engine that talks to a server, and the only code that names the
//! protocol library.

mod convert;
mod framing;
mod ops;
mod streams;

use std::sync::Arc;

use smb2::client::connection::Connection;
use smb2::{Session, Tree};
use tokio::sync::OnceCell;

use self::framing::FrameFault;
use crate::dial::ShareDial;
use crate::engine::{Capabilities, Dialect};
use crate::error::ShareError;
use crate::share::ConnectOptions;
use crate::target::{Credentials, ShareTarget};

/// Room left in a frame for everything around the file bytes: headers,
/// encryption and padding.
const FRAME_OVERHEAD: u32 = 4096;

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
}

/// A connection that is signed in, with no share open yet.
struct SignedIn {
    conn: Connection,
    fault: FrameFault,
    cap: u32,
}

async fn sign_in(
    dial: &dyn ShareDial,
    target: &ShareTarget,
    credentials: &Credentials,
    options: ConnectOptions,
) -> Result<SignedIn, ShareError> {
    let stream = dial.dial(target).await.map_err(ShareError::Dial)?;
    let cap = framing::frame_cap(options.max_frame_bytes);
    let (sender, receiver, fault) = framing::split(stream, cap);
    let mut conn =
        Connection::from_transport(Box::new(sender), Box::new(receiver), target.host.clone());
    // A compressed reply could unpack to more than the frame cap allows.
    conn.set_compression_requested(false);
    conn.set_require_encryption(options.require_encryption);
    if let Err(error) = conn.negotiate().await {
        return Err(cause(&conn, &fault, error));
    }
    if let Err(error) = Session::setup(
        &mut conn,
        credentials.user(),
        credentials.password(),
        credentials.domain(),
    )
    .await
    {
        return Err(cause(&conn, &fault, error));
    }
    if options.require_encryption && !conn.should_encrypt() {
        return Err(ShareError::EncryptionUnavailable);
    }
    Ok(SignedIn { conn, fault, cap })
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
    } = sign_in(dial, target, credentials, options).await?;
    let tree = match Tree::connect(&mut conn, &target.share).await {
        Ok(tree) => tree,
        Err(error) => return Err(cause(&conn, &fault, error)),
    };
    let params = conn.params().ok_or(ShareError::Malformed)?;
    let largest = cap.saturating_sub(FRAME_OVERHEAD);
    let capabilities = Capabilities {
        dialect: dialect(params.dialect),
        encrypted: conn.should_encrypt(),
        max_write: params.max_write_size.min(largest),
        max_read: params.max_read_size.min(largest),
    };
    Ok(WireEngine {
        conn,
        tree: Arc::new(tree),
        host: Arc::from(target.host.as_str()),
        fault,
        capabilities,
        volume: Arc::new(OnceCell::new()),
    })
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
        ShareError::Tampered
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
