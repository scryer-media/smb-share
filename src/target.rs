//! What to connect to, and as whom.

use std::fmt;
use std::hint::black_box;

/// The share to connect to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ShareTarget {
    /// Handed to the dialer as it is; the crate never resolves it.
    pub host: String,
    pub port: u16,
    pub share: String,
}

/// The account to sign in with. The password is never printed, and its memory
/// is zeroed on drop.
pub struct Credentials {
    user: String,
    password: Secret,
    domain: String,
}

impl Credentials {
    /// `domain` is empty for a local account on the server.
    pub fn new(
        user: impl Into<String>,
        password: impl Into<String>,
        domain: impl Into<String>,
    ) -> Self {
        Self {
            user: user.into(),
            password: Secret(password.into()),
            domain: domain.into(),
        }
    }

    /// For signing in as a guest or with no name at all: neither has a password.
    pub fn without_password(user: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            password: Secret(String::new()),
            domain: String::new(),
        }
    }

    pub(crate) fn user(&self) -> &str {
        &self.user
    }

    pub(crate) fn password(&self) -> &str {
        &self.password.0
    }

    pub(crate) fn domain(&self) -> &str {
        &self.domain
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Credentials({}, ***)", self.user)
    }
}

struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        // Keeps the writes above from being removed as dead stores.
        black_box(&mut bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_password() {
        let credentials = Credentials::new("media", "hunter2", "HOME");
        assert_eq!(format!("{credentials:?}"), "Credentials(media, ***)");
    }
}
