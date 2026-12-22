//! Names that came from the network, checked before anyone sees them.

use std::fmt;

/// The longest name kept, in bytes of UTF-8.
const MAX_NAME_BYTES: usize = 255;

/// Why a name from the network was not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum DiscoveredNameRefused {
    #[error("the name is empty")]
    Empty,
    #[error("the name is longer than 255 bytes")]
    TooLong,
    #[error("the name is not UTF-8")]
    NotUtf8,
    /// A control character, a line separator, or a character that changes the
    /// direction in which the text around it is shown.
    #[error("the name holds a character that cannot be shown safely")]
    UnsafeChar,
}

/// What a server calls itself: a computer name, or the name its owner gave it.
///
/// It is 1 to 255 bytes long and safe to show on one line. It is for showing
/// only: it may hold spaces and any script, and need not be a name that
/// resolves.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerName(String);

impl ServerName {
    /// Checks a name. Spaces around it are dropped.
    pub fn new(name: &str) -> Result<Self, DiscoveredNameRefused> {
        checked(name).map(Self)
    }

    pub(super) fn from_bytes(name: &[u8]) -> Result<Self, DiscoveredNameRefused> {
        std::str::from_utf8(name)
            .map_err(|_| DiscoveredNameRefused::NotUtf8)
            .and_then(Self::new)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The name of a workgroup or a domain, under the rules of a [`ServerName`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupName(String);

impl GroupName {
    /// Checks a name. Spaces around it are dropped.
    pub fn new(name: &str) -> Result<Self, DiscoveredNameRefused> {
        checked(name).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GroupName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a computer says it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Membership {
    Workgroup(GroupName),
    Domain(GroupName),
}

fn checked(name: &str) -> Result<String, DiscoveredNameRefused> {
    let name = name.trim();
    if name.is_empty() {
        return Err(DiscoveredNameRefused::Empty);
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(DiscoveredNameRefused::TooLong);
    }
    if name.chars().any(is_unsafe) {
        return Err(DiscoveredNameRefused::UnsafeChar);
    }
    Ok(name.to_owned())
}

fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{61c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_names_are_kept_without_the_spaces_around_them() {
        for (given, kept) in [
            ("NAS", "NAS"),
            (" Living Room Mac \n", "Living Room Mac"),
            ("Büro.Server", "Büro.Server"),
            ("書斎", "書斎"),
        ] {
            assert_eq!(ServerName::new(given).unwrap().as_str(), kept);
            assert_eq!(GroupName::new(given).unwrap().as_str(), kept);
        }
    }

    #[test]
    fn names_that_cannot_be_shown_are_refused() {
        for (given, why) in [
            ("", DiscoveredNameRefused::Empty),
            ("  \t", DiscoveredNameRefused::Empty),
            ("a\nb", DiscoveredNameRefused::UnsafeChar),
            ("a\0b", DiscoveredNameRefused::UnsafeChar),
            ("a\u{1b}[2Jb", DiscoveredNameRefused::UnsafeChar),
            ("a\u{202e}b", DiscoveredNameRefused::UnsafeChar),
            ("a\u{2028}b", DiscoveredNameRefused::UnsafeChar),
        ] {
            assert_eq!(ServerName::new(given), Err(why), "{given:?}");
        }
        assert_eq!(
            ServerName::from_bytes(b"\xff"),
            Err(DiscoveredNameRefused::NotUtf8)
        );
    }

    #[test]
    fn a_name_is_at_most_255_bytes() {
        assert!(ServerName::new(&"a".repeat(255)).is_ok());
        assert_eq!(
            ServerName::new(&"a".repeat(256)),
            Err(DiscoveredNameRefused::TooLong)
        );
    }
}
