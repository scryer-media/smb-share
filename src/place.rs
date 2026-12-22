//! Putting a file that is already on the share under a second name.

use crate::engine::Engine;
use crate::error::ShareError;
use crate::path::SharePath;

/// How a file should reach its new name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Prefer {
    /// A hard link, or a copy made by the server where it has no links.
    Link,
    /// A rename. The old name is gone afterwards.
    Rename,
    /// A copy made by the server.
    Copy,
}

/// How a file did reach its new name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Placement {
    Linked,
    Renamed,
    Copied { bytes: u64 },
}

/// Never overwrites `to`. The one fallback is from a link to a copy, on
/// `LinksUnsupported` alone.
pub(crate) async fn place(
    engine: &dyn Engine,
    from: &SharePath,
    to: &SharePath,
    prefer: Prefer,
) -> Result<Placement, ShareError> {
    match prefer {
        Prefer::Link => match engine.hard_link(from, to).await {
            Ok(()) => Ok(Placement::Linked),
            Err(ShareError::LinksUnsupported) => copy(engine, from, to).await,
            Err(error) => Err(error),
        },
        Prefer::Rename => {
            engine.rename_no_replace(from, to).await?;
            Ok(Placement::Renamed)
        }
        Prefer::Copy => copy(engine, from, to).await,
    }
}

async fn copy(
    engine: &dyn Engine,
    from: &SharePath,
    to: &SharePath,
) -> Result<Placement, ShareError> {
    let bytes = engine.server_copy(from, to).await?;
    Ok(Placement::Copied { bytes })
}
