//! The caller's side of the network: who opens the connection.

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::target::ShareTarget;

/// A connected byte stream to the server.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// Opens the one connection a [`Share`](crate::Share) runs on. The crate has
/// no other way to reach the network.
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
