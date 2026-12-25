//! The caller's side of the network: who opens the connection.

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::target::ShareTarget;

/// A connected byte stream to the server.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// The two directions of one connection, each used on its own.
///
/// The crate reads and writes at the same time, from different tasks. When the
/// connection ends it lets go of both halves, `write` maybe a little earlier.
pub struct Halves {
    pub read: Box<dyn AsyncRead + Send + Unpin>,
    pub write: Box<dyn AsyncWrite + Send + Unpin>,
}

impl Halves {
    /// Two halves that share one stream. Only one of them is in the stream at
    /// a time, so while it takes or brings bytes the other waits. It does not
    /// wait while the stream has nothing to read or no room.
    pub fn of(stream: Box<dyn Stream>) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            read: Box::new(read),
            write: Box::new(write),
        }
    }
}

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

    /// Opens the connection as two halves. This is what the crate calls. As it
    /// stands it calls [`dial`](Self::dial) and shares the stream between two
    /// [`Halves`].
    ///
    /// A dialler whose stream comes apart into halves that need nothing from
    /// each other, as a TCP socket's do with `into_split`, does well to give
    /// those: a read that is copying bytes then never holds up a write, nor
    /// the other way round. What is said of the stream above goes for each
    /// half.
    async fn dial_halves(&self, target: &ShareTarget) -> Result<Halves, DialRefused> {
        self.dial(target).await.map(Halves::of)
    }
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
