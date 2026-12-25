//! Names and paths on a share, checked before anything is sent.
//!
//! A [`ShareName`] or [`SharePath`] that exists is one every SMB server can store as written.
//! Case and Unicode form are kept exactly as given.

use std::fmt;

/// The longest name a server stores, in UTF-16 units.
const MAX_NAME_UNITS: usize = 255;

/// What to do with a character or an ending a server cannot store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamePolicy {
    /// Refuse the name.
    Refuse,
    /// Put this character in place of each forbidden character and each trailing space or period.
    ///
    /// It must itself be allowed anywhere in a name, the end included, so a space, a period and
    /// "/" are refused as replacements.
    Replace(char),
}

/// Why a name was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NameRefused {
    #[error("the name is empty")]
    Empty,
    #[error("the name is \".\"")]
    Dot,
    #[error("the name is \"..\"")]
    DotDot,
    #[error("the name holds a \"/\"")]
    Separator,
    #[error("the name holds the forbidden character {0:?}")]
    ForbiddenChar(char),
    #[error("the name holds a control character")]
    ControlChar,
    #[error("the name ends in a space or a period")]
    TrailingSpaceOrDot,
    #[error("the name is reserved for a device")]
    ReservedDeviceName,
    #[error("the name is longer than 255 UTF-16 units")]
    TooLong,
    /// The path to the name, as the server is sent it.
    #[error("the path is longer than 32767 UTF-16 units")]
    PathTooLong,
    #[error("the replacement character is not allowed in a name")]
    ReplacementForbidden,
}

/// One component of a path: a file or folder name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShareName(String);

impl ShareName {
    /// Checks `name` under `policy`.
    ///
    /// A "/" is refused under both policies, as are the empty name, ".", ".." and device names.
    pub fn new(name: &str, policy: NamePolicy) -> Result<Self, NameRefused> {
        if let NamePolicy::Replace(with) = policy
            && (check_char(with).is_err() || is_bad_ending(with))
        {
            return Err(NameRefused::ReplacementForbidden);
        }
        match name {
            "" => return Err(NameRefused::Empty),
            "." => return Err(NameRefused::Dot),
            ".." => return Err(NameRefused::DotDot),
            _ => {}
        }
        if name.contains('/') {
            return Err(NameRefused::Separator);
        }
        let name = match policy {
            NamePolicy::Refuse => {
                name.chars().try_for_each(check_char)?;
                if name.ends_with(is_bad_ending) {
                    return Err(NameRefused::TrailingSpaceOrDot);
                }
                name.to_owned()
            }
            NamePolicy::Replace(with) => replace_forbidden(name, with),
        };
        if is_device_name(&name) {
            return Err(NameRefused::ReservedDeviceName);
        }
        if name.encode_utf16().count() > MAX_NAME_UNITS {
            return Err(NameRefused::TooLong);
        }
        Ok(Self(name))
    }

    /// The name as it is sent to the server.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ShareName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A path relative to the root of the share. No components means the root itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharePath(Vec<ShareName>);

impl SharePath {
    /// The root of the share.
    pub fn root() -> Self {
        Self(Vec::new())
    }

    /// Reads a "/"-separated path, checking every component under `policy`.
    ///
    /// The empty string is the root. A leading, trailing or doubled "/" leaves an empty component
    /// and is refused. A "\" is a forbidden character, never a separator.
    pub fn parse(path: &str, policy: NamePolicy) -> Result<Self, NameRefused> {
        if path.is_empty() {
            return Ok(Self::root());
        }
        path.split('/')
            .map(|component| ShareName::new(component, policy))
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    /// The path of `name` inside this folder.
    pub fn join(&self, name: &ShareName) -> Self {
        let mut components = Vec::with_capacity(self.0.len() + 1);
        components.extend_from_slice(&self.0);
        components.push(name.clone());
        Self(components)
    }

    /// The folder holding this path. The root has none.
    pub fn parent(&self) -> Option<Self> {
        self.0.split_last().map(|(_, parent)| Self(parent.to_vec()))
    }

    /// The last component. The root has none.
    pub fn file_name(&self) -> Option<&ShareName> {
        self.0.last()
    }

    /// The components from the root down.
    pub fn components(&self) -> &[ShareName] {
        &self.0
    }
}

impl fmt::Display for SharePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, name) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("/")?;
            }
            f.write_str(name.as_str())?;
        }
        Ok(())
    }
}

/// Whether a character may stand somewhere in a name.
fn check_char(c: char) -> Result<(), NameRefused> {
    match c {
        '/' => Err(NameRefused::Separator),
        '\u{0}'..='\u{1f}' => Err(NameRefused::ControlChar),
        '"' | '*' | ':' | '<' | '>' | '?' | '\\' | '|' | '\u{f000}'..='\u{f0ff}' => {
            Err(NameRefused::ForbiddenChar(c))
        }
        _ => Ok(()),
    }
}

fn is_bad_ending(c: char) -> bool {
    matches!(c, ' ' | '.')
}

/// Puts `with` in place of every forbidden character and every space or period in the ending run.
fn replace_forbidden(name: &str, with: char) -> String {
    let kept = name.trim_end_matches(is_bad_ending);
    let ending = name.chars().count() - kept.chars().count();
    kept.chars()
        .map(|c| if check_char(c).is_ok() { c } else { with })
        .chain(std::iter::repeat_n(with, ending))
        .collect()
}

/// Whether Windows reserves this name for a device, with or without an extension.
fn is_device_name(name: &str) -> bool {
    let stem = name.split_once('.').map_or(name, |(stem, _)| stem);
    matches!(
        stem.to_ascii_uppercase().as_bytes(),
        b"CON"
            | b"PRN"
            | b"AUX"
            | b"NUL"
            | [b'C', b'O', b'M', b'1'..=b'9']
            | [b'L', b'P', b'T', b'1'..=b'9']
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLACE: NamePolicy = NamePolicy::Replace('_');

    fn refused(name: &str, policy: NamePolicy) -> NameRefused {
        ShareName::new(name, policy).expect_err("the name should be refused")
    }

    fn accepted(name: &str, policy: NamePolicy) -> String {
        ShareName::new(name, policy)
            .expect("the name should be accepted")
            .as_str()
            .to_owned()
    }

    fn path(text: &str) -> SharePath {
        SharePath::parse(text, NamePolicy::Refuse).expect("the path should be accepted")
    }

    #[test]
    fn ordinary_names_are_kept_exactly() {
        for name in [
            "Movie (2024) [1080p].mkv",
            ".hidden",
            " leading space",
            "a..b",
            "...a",
            "tab-free ünïcode 日本語 🎬",
            "e\u{301}",
            "\u{7f}",
            "\u{efff}\u{f100}",
        ] {
            assert_eq!(accepted(name, NamePolicy::Refuse), name);
            assert_eq!(accepted(name, REPLACE), name);
        }
    }

    #[test]
    fn empty_and_dot_names_are_refused_under_both_policies() {
        for policy in [NamePolicy::Refuse, REPLACE] {
            assert_eq!(refused("", policy), NameRefused::Empty);
            assert_eq!(refused(".", policy), NameRefused::Dot);
            assert_eq!(refused("..", policy), NameRefused::DotDot);
        }
    }

    #[test]
    fn a_separator_in_one_name_is_refused_under_both_policies() {
        for policy in [NamePolicy::Refuse, REPLACE] {
            assert_eq!(refused("a/b", policy), NameRefused::Separator);
            assert_eq!(refused("/", policy), NameRefused::Separator);
        }
    }

    #[test]
    fn each_forbidden_character_is_refused_or_replaced() {
        for c in ['"', '*', ':', '<', '>', '?', '\\', '|'] {
            let name = format!("a{c}b");
            assert_eq!(
                refused(&name, NamePolicy::Refuse),
                NameRefused::ForbiddenChar(c)
            );
            assert_eq!(accepted(&name, REPLACE), "a_b");
        }
    }

    #[test]
    fn the_whole_private_use_range_is_forbidden() {
        for c in '\u{f000}'..='\u{f0ff}' {
            let name = format!("a{c}b");
            assert_eq!(
                refused(&name, NamePolicy::Refuse),
                NameRefused::ForbiddenChar(c)
            );
            assert_eq!(accepted(&name, REPLACE), "a_b");
        }
    }

    #[test]
    fn each_control_character_is_refused_or_replaced() {
        for c in '\u{0}'..='\u{1f}' {
            let name = format!("a{c}b");
            assert_eq!(refused(&name, NamePolicy::Refuse), NameRefused::ControlChar);
            assert_eq!(accepted(&name, REPLACE), "a_b");
        }
    }

    #[test]
    fn a_trailing_space_or_period_is_refused_or_replaced() {
        for (name, replaced) in [
            ("a ", "a_"),
            ("a.", "a_"),
            ("a. .", "a___"),
            ("a.b.", "a.b_"),
            ("a b ", "a b_"),
            (" ", "_"),
            ("...", "___"),
        ] {
            assert_eq!(
                refused(name, NamePolicy::Refuse),
                NameRefused::TrailingSpaceOrDot
            );
            assert_eq!(accepted(name, REPLACE), replaced);
        }
    }

    #[test]
    fn every_forbidden_part_of_a_name_is_replaced() {
        assert_eq!(
            accepted("What? A \"Name\": 1\\2.", NamePolicy::Replace('-')),
            "What- A -Name-- 1-2-"
        );
    }

    #[test]
    fn device_names_are_refused_under_both_policies() {
        let mut names: Vec<String> = ["CON", "PRN", "AUX", "NUL"].map(String::from).to_vec();
        for digit in 1..=9 {
            names.push(format!("COM{digit}"));
            names.push(format!("LPT{digit}"));
        }
        for name in names {
            let lower = name.to_ascii_lowercase();
            let mixed = format!("{}{}", &name[..1], &lower[1..]);
            for cased in [name, lower, mixed] {
                for full in [
                    cased.clone(),
                    format!("{cased}.txt"),
                    format!("{cased}.tar.gz"),
                ] {
                    for policy in [NamePolicy::Refuse, REPLACE] {
                        assert_eq!(refused(&full, policy), NameRefused::ReservedDeviceName);
                    }
                }
            }
        }
    }

    #[test]
    fn names_that_only_resemble_a_device_are_allowed() {
        for name in [
            "CONSOLE", "COM", "COM0", "COM10", "LPT0", "xCON", "my.con", "NUL_",
        ] {
            assert_eq!(accepted(name, NamePolicy::Refuse), name);
        }
    }

    #[test]
    fn a_device_name_made_by_the_replacement_is_refused() {
        assert_eq!(
            refused("COM:", NamePolicy::Replace('1')),
            NameRefused::ReservedDeviceName
        );
    }

    #[test]
    fn length_is_counted_in_utf16_units() {
        for policy in [NamePolicy::Refuse, REPLACE] {
            let longest = "a".repeat(255);
            assert_eq!(accepted(&longest, policy), longest);
            assert_eq!(refused(&"a".repeat(256), policy), NameRefused::TooLong);

            // One UTF-16 unit, three UTF-8 bytes.
            let wide = "日".repeat(255);
            assert_eq!(accepted(&wide, policy), wide);

            // Two UTF-16 units each.
            let pairs = format!("a{}", "🎬".repeat(127));
            assert_eq!(accepted(&pairs, policy), pairs);
            assert_eq!(refused(&"🎬".repeat(128), policy), NameRefused::TooLong);
        }
    }

    #[test]
    fn length_is_checked_after_replacing() {
        let name = format!("{}:", "a".repeat(254));
        assert_eq!(accepted(&name, REPLACE).len(), 255);
        assert_eq!(
            refused(&name, NamePolicy::Replace('🎬')),
            NameRefused::TooLong
        );
    }

    #[test]
    fn a_replacement_that_is_not_allowed_everywhere_is_refused() {
        for with in [
            '/', '\\', ':', '"', '*', '<', '>', '?', '|', '\0', '\u{1f}', '\u{f000}', '\u{f0ff}',
            ' ', '.',
        ] {
            assert_eq!(
                refused("fine", NamePolicy::Replace(with)),
                NameRefused::ReplacementForbidden
            );
        }
    }

    #[test]
    fn a_backslash_never_separates() {
        assert_eq!(
            SharePath::parse("a\\b", NamePolicy::Refuse),
            Err(NameRefused::ForbiddenChar('\\'))
        );
        let replaced = SharePath::parse("a\\b", REPLACE).expect("the path should be accepted");
        assert_eq!(replaced.components().len(), 1);
        assert_eq!(replaced.to_string(), "a_b");
    }

    #[test]
    fn parse_and_display_round_trip() {
        for text in ["", "a", "a/b", "TV/Show Name/Season 01/e01.mkv", "Été/日本"] {
            let parsed = path(text);
            assert_eq!(parsed.to_string(), text);
            assert_eq!(path(&parsed.to_string()), parsed);
        }
    }

    #[test]
    fn a_path_is_refused_for_any_bad_component() {
        for (text, why) in [
            ("/a", NameRefused::Empty),
            ("a/", NameRefused::Empty),
            ("a//b", NameRefused::Empty),
            ("/", NameRefused::Empty),
            ("a/./b", NameRefused::Dot),
            ("a/../b", NameRefused::DotDot),
            ("a/b:c/d", NameRefused::ForbiddenChar(':')),
            ("a/nul/d", NameRefused::ReservedDeviceName),
            ("a /b", NameRefused::TrailingSpaceOrDot),
        ] {
            assert_eq!(SharePath::parse(text, NamePolicy::Refuse), Err(why));
        }
    }

    #[test]
    fn the_empty_path_is_the_root() {
        let root = path("");
        assert_eq!(root, SharePath::root());
        assert!(root.components().is_empty());
        assert_eq!(root.parent(), None);
        assert_eq!(root.file_name(), None);
        assert_eq!(root.to_string(), "");
    }

    #[test]
    fn join_parent_and_file_name_agree() {
        let name = ShareName::new("file.bin", NamePolicy::Refuse).expect("a plain name");
        let dir = path("a/b");
        let file = dir.join(&name);
        assert_eq!(file.to_string(), "a/b/file.bin");
        assert_eq!(file.file_name(), Some(&name));
        assert_eq!(file.parent(), Some(dir));
        assert_eq!(
            file.components()
                .iter()
                .map(ShareName::as_str)
                .collect::<Vec<_>>(),
            ["a", "b", "file.bin"]
        );
        assert_eq!(
            SharePath::root().join(&name).parent(),
            Some(SharePath::root())
        );
    }
}
