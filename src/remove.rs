//! Taking a folder away with everything in it.

use std::collections::VecDeque;
use std::mem;

use crate::engine::{Engine, Entry, EntryKind, ListCursor};
use crate::error::ShareError;
use crate::path::SharePath;

/// How many folders above the one being emptied keep their place in their
/// listing. One further up is listed again when its turn comes; what was
/// removed is not in it any more.
const KEPT: usize = 8;

/// One way through a folder's listing.
struct Pass {
    /// `None` at the end.
    cursor: Option<ListCursor>,
    batch: VecDeque<Entry>,
    /// Whether anything left the folder since the listing began.
    removed: bool,
}

impl Pass {
    /// A folder that is gone lists as an empty one.
    async fn start(engine: &dyn Engine, dir: &SharePath) -> Result<Self, ShareError> {
        let cursor = match engine.list_start(dir).await {
            Ok(cursor) => Some(cursor),
            Err(ShareError::NotFound) => None,
            Err(error) => return Err(error),
        };
        Ok(Self {
            cursor,
            batch: VecDeque::new(),
            removed: false,
        })
    }

    async fn next(&mut self, engine: &dyn Engine) -> Result<Option<Entry>, ShareError> {
        loop {
            if let Some(entry) = self.batch.pop_front() {
                return Ok(Some(entry));
            }
            let Some(cursor) = &mut self.cursor else {
                return Ok(None);
            };
            match engine.list_next(cursor).await? {
                Some(batch) => self.batch = batch.into(),
                None => self.cursor = None,
            }
        }
    }
}

/// Works through one folder at a time, deepest first, and holds one listing
/// batch for each of at most [`KEPT`] folders above it.
pub(crate) async fn remove_dir_all(engine: &dyn Engine, top: &SharePath) -> Result<(), ShareError> {
    if top.file_name().is_none() {
        return Err(ShareError::AccessDenied);
    }
    let found = engine.stat(top).await?;
    match found.kind {
        EntryKind::File => return Err(ShareError::NotADirectory),
        EntryKind::Link => return remove(engine, top, EntryKind::Link, found.read_only).await,
        EntryKind::Dir => {}
    }

    let mut at = top.clone();
    let mut pass = Pass::start(engine, &at).await?;
    let mut above: VecDeque<Pass> = VecDeque::new();
    loop {
        if let Some(entry) = pass.next(engine).await? {
            let path = at.join(&entry.name);
            let kind = match entry.kind {
                EntryKind::File | EntryKind::Link => entry.kind,
                // Asked once more before stepping in: what a listing calls a
                // folder may be a link by now, or only to this question.
                EntryKind::Dir => match engine.stat(&path).await {
                    Ok(found) => found.kind,
                    Err(ShareError::NotFound) => continue,
                    Err(error) => return Err(error),
                },
            };
            match kind {
                EntryKind::File | EntryKind::Link => {
                    remove(engine, &path, kind, entry.read_only).await?;
                    pass.removed = true;
                }
                EntryKind::Dir => {
                    let inside = Pass::start(engine, &path).await?;
                    above.push_back(mem::replace(&mut pass, inside));
                    if above.len() > KEPT {
                        above.pop_front();
                    }
                    at = path;
                }
            }
            continue;
        }

        match remove(engine, &at, EntryKind::Dir, false).await {
            Ok(()) => {}
            // Removing entries can make a server's listing skip others. A pass
            // that removed nothing would only find the same again.
            Err(ShareError::DirectoryNotEmpty) if pass.removed => {
                pass = Pass::start(engine, &at).await?;
                continue;
            }
            Err(error) => return Err(error),
        }
        if at == *top {
            return Ok(());
        }
        let Some(parent) = at.parent() else {
            return Ok(());
        };
        at = parent;
        pass = match above.pop_back() {
            Some(pass) => pass,
            None => Pass::start(engine, &at).await?,
        };
        pass.removed = true;
    }
}

/// Removes one entry, read-only or not. One that is gone already is fine.
async fn remove(
    engine: &dyn Engine,
    path: &SharePath,
    kind: EntryKind,
    read_only: bool,
) -> Result<(), ShareError> {
    if !read_only {
        match remove_as_it_is(engine, path, kind).await {
            Err(ShareError::ReadOnly) => {}
            answered => return answered,
        }
    }
    match engine.set_read_only(path, false).await {
        Ok(()) => remove_as_it_is(engine, path, kind).await,
        Err(ShareError::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

async fn remove_as_it_is(
    engine: &dyn Engine,
    path: &SharePath,
    kind: EntryKind,
) -> Result<(), ShareError> {
    let removed = match kind {
        EntryKind::File => engine.remove_file(path).await,
        EntryKind::Link => engine.remove_link(path).await,
        EntryKind::Dir => engine.remove_empty_dir(path).await,
    };
    match removed {
        Err(ShareError::NotFound) => Ok(()),
        answered => answered,
    }
}
