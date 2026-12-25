//! The caller's side of the network: who opens the connection.

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::target::ShareTarget;

/// A connected byte stream to the server.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// Opens the one connection a [`Share`](crate::Share) runs on. The crate has
/// no other way to reach the network.
///
/// The crate sees only the stream, so the socket's options are the dialler's:
///
/// - Set `TCP_NODELAY`. A request is handed over whole and flushed. Without
///   the option the end of one can be held back until the server acknowledges
///   what came before, which a server may put off for tens of milliseconds.
/// - Leave the buffer sizes (`SO_SNDBUF`, `SO_RCVBUF`) to the system. Systems
///   fit them to the link as it runs, and a size that is set stays as it is,
///   which limits the speed of a fast link that is far away.
///
/// A stream that is not a plain socket should take what it has room for and
/// say so at once, as a socket does. A write that answers only when all of a
/// large request is out looks stuck until then. A wrapper around a socket does
/// well to pass on `poll_write_vectored` and `is_write_vectored`: the length
/// in front of a request and the request itself are written together, and
/// without them part of the request is copied for that.
#[async_trait]
pub trait ShareDial: Send + Sync + 'static {
    async fn dial(&self, target: &ShareTarget) -> Result<Box<dyn Stream>, DialRefused>;
}

/// Why the dialer gave no stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum DialRefused {
    #[error("the server cannot be reached")]
    Unreachable,
    #[error("the network route is down")]
    RouteDown,
    #[error("the server's name was not found")]
    NameNotFound,
    #[error("the server refused the connection")]
    Refused,
}
