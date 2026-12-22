//! Finding SMB servers on the local network, by mDNS and by WS-Discovery.
//!
//! The crate opens no socket here either. The caller opens the UDP sockets,
//! as [`SocketKind`] says, and hands them to [`Discovery::run`]. The one HTTP
//! exchange that WS-Discovery needs goes through [`MetadataFetch`].
//!
//! Nothing here has a timer. The caller listens for as long as it wants to
//! and drops the [`Discovery`]; two to four seconds is enough for most
//! servers to answer.
//!
//! Nothing found here is proven. Any machine on the network can claim any
//! name and any address, so a [`Found`] is a suggestion to show, never a
//! reason to send a password without asking.
//!
//! The functions that build and read messages are public and touch no
//! socket, for a platform that has its own way to send and receive them.

mod driver;
pub mod mdns;
mod name;
mod servers;
mod socket;
pub mod wsd;
mod xml;

pub use driver::{Discovery, DiscoveryOptions, Notes, SocketFault, SocketStep};
pub use name::{DiscoveredNameRefused, GroupName, Membership, ServerName};
pub use servers::{Found, MAX_ADDRESSES, MAX_SERVERS, SMB_PORT, ServerId, Via};
pub use socket::{
    DiscoverySocket, FetchRefused, MULTICAST_HOPS, MetadataFetch, MetadataRequest, SocketKind,
    SocketRefused,
};
pub use xml::XmlRefused;
