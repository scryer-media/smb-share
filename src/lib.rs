//! Place and manage files on an SMB share.
//!
//! The crate opens no socket and resolves no name: the caller hands it a
//! [`ShareDial`] and every byte travels on the stream that returns. A lost
//! connection is never redialled here. Every later call answers
//! [`ShareError::ConnectionLost`], and the caller connects a new [`Share`] and
//! resumes from a [`Checkpoint`].
//!
//! [`discovery`] finds servers on the local network, over sockets that the
//! caller opens.
//!
//! No call has a timeout. Callers race calls against their own timers;
//! each method says what dropping its future does.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod copy;
mod dial;
pub mod discovery;
mod engine;
mod error;
mod path;
mod place;
mod remove;
mod share;
mod target;
mod upload;
mod work;

pub use copy::{CopyAbort, CopyProgress, ServerCopy};
pub use dial::{DialRefused, Halves, ShareDial, Stream};
pub use engine::ahead::ReadAhead;
#[cfg(feature = "test-support")]
pub use engine::memory::MemoryShare;
pub use engine::{
    Capabilities, Dialect, Entry, EntryKind, FileFacts, FileIdentity, Protection, ProtectionCause,
    SignIn, Space, SparseFiles,
};
pub use error::{Command, ResumeRefusal, ShareError, VerifyFailure};
pub use path::{NamePolicy, NameRefused, ShareName, SharePath};
pub use place::{Placement, Prefer};
pub use share::{ConnectOptions, Listing, ReadHandle, Share, SlowSigning};
pub use target::{Credentials, ShareTarget};
pub use upload::{Checkpoint, Delivered, Upload, UploadOptions, Verify};
pub use work::{WorkHandle, WorkOpen};

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    /// What would open a socket, resolve a name, follow a share elsewhere or
    /// sign in another way. Written in halves so this list does not match
    /// itself.
    const BANNED: [&str; 13] = [
        concat!("smb2", "::connect"),
        concat!("Smb", "Client"),
        concat!("Client", "Config"),
        concat!("Connection::", "connect"),
        concat!("Tcp", "Transport"),
        concat!("Tcp", "Stream"),
        concat!("Udp", "Socket"),
        concat!("To", "SocketAddrs"),
        concat!("lookup", "_host"),
        concat!("ker", "beros"),
        concat!("Ker", "beros"),
        concat!("client::", "dfs"),
        concat!("Dfs", "Resolver"),
    ];

    fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                found.push(path);
            }
        }
    }

    fn code(line: &str) -> &str {
        line.split_once("//").map_or(line, |(code, _)| code)
    }

    #[test]
    fn no_source_file_names_a_banned_entry_point() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&src, &mut files);
        assert!(files.len() > 10, "only {} files found", files.len());
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            for (number, line) in text.lines().enumerate() {
                for name in BANNED {
                    assert!(
                        !code(line).contains(name),
                        "{}:{} names {name}",
                        file.display(),
                        number + 1
                    );
                }
            }
        }
    }

    /// What discovery could reach the network, a clock or a random source
    /// with. The caller does all of that.
    const BANNED_IN_DISCOVERY: [&str; 14] = [
        concat!(".bi", "nd("),
        concat!("::bi", "nd("),
        concat!("Tcp", "Listener"),
        concat!("sock", "et2"),
        concat!("std::", "os"),
        concat!("std::", "env"),
        concat!("std::", "fs"),
        concat!("std::", "time"),
        concat!("tokio::", "net"),
        concat!("tokio::", "time"),
        concat!("to_socket", "_addrs"),
        concat!("getaddr", "info"),
        concat!("rand", "::"),
        concat!("get", "random"),
    ];

    #[test]
    fn discovery_has_no_network_clock_or_random_source_of_its_own() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("discovery");
        let mut files = Vec::new();
        sources(&dir, &mut files);
        assert!(files.len() >= 8, "only {} files found", files.len());
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            for (number, line) in text.lines().enumerate() {
                for name in BANNED.iter().chain(&BANNED_IN_DISCOVERY) {
                    assert!(
                        !code(line).contains(name),
                        "{}:{} names {name}",
                        file.display(),
                        number + 1
                    );
                }
            }
        }
    }

    #[test]
    fn only_the_wire_engine_names_the_protocol_library() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let wire = src.join("engine").join("wire");
        let mut files = Vec::new();
        sources(&src, &mut files);
        for file in files.iter().filter(|file| !file.starts_with(&wire)) {
            let text = std::fs::read_to_string(file).unwrap();
            for (number, line) in text.lines().enumerate() {
                assert!(
                    !code(line).contains(concat!("smb2", "::")),
                    "{}:{}",
                    file.display(),
                    number + 1
                );
            }
        }
    }
}
