//! The caller's side of discovery: the sockets, and the one HTTP exchange.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use async_trait::async_trait;

use super::wsd::UrlPath;

/// The TTL (IPv4) and hop limit (IPv6) to set for multicast sends. Both groups
/// are on the local link, and an mDNS responder may drop anything lower.
pub const MULTICAST_HOPS: u8 = 255;

/// What a socket is for, and so how the caller has to have opened it.
///
/// Every socket is a UDP socket of the kind's own IP version, on one network
/// interface, with multicast sends going out on that interface
/// (`IP_MULTICAST_IF`, `IPV6_MULTICAST_IF`) and with [`MULTICAST_HOPS`] as
/// their TTL or hop limit. An IPv6 socket is IPv6 only. Hand over one socket
/// per kind for each interface to be searched.
///
/// The mDNS kinds take one of two forms:
///
/// - Bound to port 5353 with address and port reuse on, and joined to
///   [`group`](Self::group) on the interface. This hears every answer, and
///   announcements too.
/// - Bound to any other free port, joined to nothing. Servers then answer
///   straight to that port (RFC 6762 section 6.7). Use it where port 5353
///   cannot be shared.
///
/// The WS-Discovery kinds are bound to any free port and joined to nothing:
/// servers answer to the port that asked. A second socket of the same kind,
/// bound to port 3702 with address reuse on and joined to the group, also
/// hears servers announce themselves; it is worth having only on a long run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketKind {
    MdnsV4,
    MdnsV6,
    WsDiscoveryV4,
    WsDiscoveryV6,
}

impl SocketKind {
    /// The multicast group and port this kind sends to.
    ///
    /// | kind | group | port |
    /// | --- | --- | --- |
    /// | mDNS | 224.0.0.251, ff02::fb | 5353 |
    /// | WS-Discovery | 239.255.255.250, ff02::c | 3702 |
    pub const fn group(self) -> SocketAddr {
        match self {
            Self::MdnsV4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353),
            Self::MdnsV6 => SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb)),
                5353,
            ),
            Self::WsDiscoveryV4 => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 3702)
            }
            Self::WsDiscoveryV6 => SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xc)),
                3702,
            ),
        }
    }
}

/// One UDP socket, opened by the caller as its [`SocketKind`] says.
///
/// Both calls must be cancel-safe: a future dropped before it is ready has
/// sent nothing and lost no datagram. The calls of the common async UDP
/// sockets are.
#[async_trait]
pub trait DiscoverySocket: Send {
    /// Sends one datagram. `to` is always the group of the socket's kind.
    ///
    /// A refusal loses that datagram only; the socket is still used.
    async fn send_to(&mut self, datagram: &[u8], to: SocketAddr) -> Result<(), SocketRefused>;

    /// Waits for one datagram, puts it in `buf` and returns its length and
    /// where it came from. What does not fit is cut off.
    ///
    /// The address of an IPv6 sender carries the interface in its scope id.
    /// Only datagrams from the interface's own network may be handed over
    /// (RFC 6762 section 11): one that was sent to the group always is, and
    /// for one sent to this host alone the caller compares the sender with
    /// the interface's own addresses and prefixes.
    ///
    /// A refusal ends the use of this socket. An error that only reports an
    /// earlier send, such as "port unreachable", is not one: the caller skips
    /// it and goes on waiting.
    async fn recv_from(&mut self, buf: &mut [u8]) -> Result<(usize, SocketAddr), SocketRefused>;
}

/// Why a socket did not send or receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum SocketRefused {
    #[error("the socket is closed")]
    Closed,
    #[error("the network is down")]
    NetworkDown,
    #[error("the group cannot be reached from this interface")]
    Unreachable,
    /// The system does not let this app use the local network.
    #[error("the system does not allow it")]
    NotPermitted,
    #[error("the datagram is too large to send")]
    TooLarge,
}

/// Does the one HTTP exchange that turns an answer into a computer's name.
#[async_trait]
pub trait MetadataFetch: Send + Sync + 'static {
    /// Sends one POST of `request.body` over plain HTTP to `request.address`
    /// and returns the body of a 200 answer.
    ///
    /// The address came from the network. The caller dials it as it is, on the
    /// network that was searched, follows no redirect, sends no credentials or
    /// cookies, and stops with `TooLarge` past `request.max_response` bytes.
    ///
    /// The crate sets no timeout, and a server may never answer, so the caller
    /// bounds how long this takes. Up to 16 run at once.
    async fn post(&self, request: &MetadataRequest) -> Result<Vec<u8>, FetchRefused>;
}

/// One POST for a [`MetadataFetch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataRequest {
    /// Always the address the answer came from. It is also what the `Host`
    /// header names, without the scope id.
    pub address: SocketAddr,
    pub path: UrlPath,
    /// The value of the `Content-Type` header.
    pub content_type: &'static str,
    pub body: Vec<u8>,
    /// The most bytes of answer to take.
    pub max_response: usize,
}

/// Why there is no metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum FetchRefused {
    #[error("the server cannot be reached")]
    Unreachable,
    #[error("the network route is down")]
    RouteDown,
    #[error("the server refused the connection")]
    Refused,
    #[error("the server did not answer in time")]
    TimedOut,
    #[error("the server's answer is not a successful HTTP answer")]
    BadAnswer,
    #[error("the server's answer is too large")]
    TooLarge,
}
