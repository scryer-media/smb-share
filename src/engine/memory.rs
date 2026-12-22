//! An in-process share for tests: the same calls as a real one, and failures on demand.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use super::{
    Capabilities, Dialect, Engine, EngineRead, EngineWork, EngineWrite, Entry, EntryKind,
    FileIdentity, ListCursor, ListSource, Space, SparseFiles,
};
use crate::error::{ResumeRefusal, ShareError};
use crate::path::{NameRefused, ShareName, SharePath};
use crate::share::Share;
use crate::work::WorkOpen;

const VOLUME: u64 = 0x5348_4152;
const ROOT: u64 = 1;
/// The most entries one listing batch holds.
const BATCH: usize = 64;
const MAX_TRANSFER: u32 = 64 * 1024;
/// What fills the part of a file that was never flushed when a connection drops.
const LOST: u8 = 0xEE;
/// The time of the first change. Each later change is one second on.
const CLOCK_START: Duration = Duration::from_secs(1_600_000_000);

/// A share held in memory, with names matched as SMB servers match them: any case finds a file,
/// and the case it was given is kept.
///
/// A file being written is open to nobody else, as on a real share: reading, renaming, linking,
/// copying, removing or resuming it answers `InUse` until the writer is finished or dropped. A
/// work file can also be read and copied while it is open.
///
/// Every knob acts at an exact point, never after a time.
pub struct MemoryShare {
    state: Arc<Mutex<State>>,
}

impl MemoryShare {
    /// An empty share with room for `total_bytes` of file data. Folders take no room.
    pub fn new(total_bytes: u64) -> Self {
        let root = Node {
            links: 1,
            open: 0,
            modified: UNIX_EPOCH + CLOCK_START,
            read_only: false,
            body: Body::Dir(BTreeMap::new()),
        };
        Self {
            state: Arc::new(Mutex::new(State {
                nodes: BTreeMap::from([(ROOT, root)]),
                last_node: ROOT,
                ticks: 0,
                total: total_bytes,
                free: total_bytes,
                live: BTreeSet::new(),
                last_connection: 0,
                links: true,
                copies: true,
                fail_next_write: None,
                short_next_write: None,
                fail_next_flush: None,
                drop_plan: None,
                flip_at: None,
            })),
        }
    }

    /// A new connection to this share. Losing one leaves the others working.
    pub fn share(&self) -> Share {
        let mut state = lock(&self.state);
        state.last_connection += 1;
        let connection = state.last_connection;
        state.live.insert(connection);
        drop(state);
        Share::from_engine(Arc::new(MemoryEngine(Link {
            state: Arc::clone(&self.state),
            connection,
        })))
    }

    /// The next write of file data stores nothing and answers `error`.
    pub fn fail_next_write(&self, error: ShareError) {
        lock(&self.state).fail_next_write = Some(error);
    }

    /// The next write through a [`WorkHandle`](crate::WorkHandle) stores at most its first `wrote`
    /// bytes and answers `ShortWrite`.
    pub fn short_next_write(&self, wrote: u32) {
        lock(&self.state).short_next_write = Some(wrote);
    }

    /// The next flush through a [`WorkHandle`](crate::WorkHandle) makes nothing durable and
    /// answers `error`.
    pub fn fail_next_flush(&self, error: ShareError) {
        lock(&self.state).fail_next_flush = Some(error);
    }

    /// Drops the connection whose write brings the bytes stored from now on to `bytes`. With 0 the
    /// next write drops it and stores nothing.
    ///
    /// Each file that connection was writing keeps what was flushed, followed by `tail` bytes
    /// that are not the ones written.
    pub fn drop_after(&self, bytes: u64, tail: u64) {
        lock(&self.state).drop_plan = Some(DropPlan { bytes, tail });
    }

    /// The next read that covers `offset` of any file returns that byte changed. The stored byte
    /// stays as it is.
    pub fn flip_on_read(&self, offset: u64) {
        lock(&self.state).flip_at = Some(offset);
    }

    /// Whether the share makes hard links. On at first.
    pub fn set_links_supported(&self, supported: bool) {
        lock(&self.state).links = supported;
    }

    /// Whether the share copies files itself. On at first.
    pub fn set_copy_supported(&self, supported: bool) {
        lock(&self.state).copies = supported;
    }

    /// Gives the file or folder the read-only attribute: it can be renamed, but not removed or
    /// replaced. `false` when nothing is there.
    pub fn set_read_only(&self, path: &SharePath) -> bool {
        let mut state = lock(&self.state);
        let Ok(id) = state.find(path) else {
            return false;
        };
        match state.nodes.get_mut(&id) {
            Some(node) => {
                node.read_only = true;
                true
            }
            None => false,
        }
    }

    /// Adds bytes to the end of a file behind its writer's back. `false` when no file is there.
    pub fn append(&self, path: &SharePath, bytes: &[u8]) -> bool {
        let mut state = lock(&self.state);
        let Ok(id) = state.find(path) else {
            return false;
        };
        let Ok(file) = state.file_mut(id) else {
            return false;
        };
        file.bytes.extend_from_slice(bytes);
        state.free = state.free.saturating_sub(len_of(bytes));
        true
    }

    /// Everything the file holds, flushed or not. `None` when no file is there.
    pub fn file_bytes(&self, path: &SharePath) -> Option<Vec<u8>> {
        lock(&self.state)
            .file_at(path)
            .map(|file| file.bytes.clone())
    }

    /// How many of the file's bytes were flushed. `None` when no file is there.
    pub fn durable_bytes(&self, path: &SharePath) -> Option<u64> {
        lock(&self.state).file_at(path).map(|file| file.durable)
    }

    /// How many names the file has. `None` when no file is there.
    pub fn link_count(&self, path: &SharePath) -> Option<u64> {
        let state = lock(&self.state);
        state.file_at(path)?;
        let id = state.find(path).ok()?;
        state.nodes.get(&id).map(|node| node.links)
    }

    /// The names in a folder. `None` when no folder is there.
    pub fn names(&self, dir: &SharePath) -> Option<Vec<ShareName>> {
        let state = lock(&self.state);
        let id = state.find(dir).ok()?;
        match &state.nodes.get(&id)?.body {
            Body::Dir(children) => Some(children.values().map(|c| c.name.clone()).collect()),
            Body::File(_) => None,
        }
    }
}

/// Takes the lock. A test that panicked while holding it does not stop the others.
fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How a server compares names: by single-character uppercase.
fn fold(name: &ShareName) -> String {
    name.as_str()
        .chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(single), None) => single,
                _ => c,
            }
        })
        .collect()
}

fn len_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

fn index(offset: u64) -> usize {
    usize::try_from(offset).unwrap_or(usize::MAX)
}

struct DropPlan {
    bytes: u64,
    tail: u64,
}

struct Child {
    name: ShareName,
    node: u64,
}

struct FileBody {
    bytes: Vec<u8>,
    /// How much from the start was flushed.
    durable: u64,
    /// Who is writing it, until the handle is closed.
    writer: Option<Writer>,
}

enum Writer {
    /// Bytes in order, so `durable` says what was flushed.
    Upload { connection: u64 },
    /// Bytes at any position. `flushed` is the whole file at the last flush, or when it was
    /// opened.
    Work { connection: u64, flushed: Vec<u8> },
}

impl Writer {
    fn connection(&self) -> u64 {
        match self {
            Self::Upload { connection }
            | Self::Work {
                connection,
                flushed: _,
            } => *connection,
        }
    }
}

impl FileBody {
    fn is_written_by(&self, connection: u64) -> bool {
        self.writer
            .as_ref()
            .is_some_and(|writer| writer.connection() == connection)
    }
}

enum Body {
    /// Children by folded name.
    Dir(BTreeMap<String, Child>),
    File(FileBody),
}

struct Node {
    links: u64,
    /// Open handles. A file with no names left lives until the last one closes.
    open: u64,
    modified: SystemTime,
    read_only: bool,
    body: Body,
}

/// Where a name is, or would go: the folder and the folded name.
struct Slot {
    dir: u64,
    key: String,
    name: ShareName,
}

struct State {
    nodes: BTreeMap<u64, Node>,
    last_node: u64,
    ticks: u64,
    total: u64,
    free: u64,
    live: BTreeSet<u64>,
    last_connection: u64,
    links: bool,
    copies: bool,
    fail_next_write: Option<ShareError>,
    short_next_write: Option<u32>,
    fail_next_flush: Option<ShareError>,
    drop_plan: Option<DropPlan>,
    flip_at: Option<u64>,
}

impl State {
    fn now(&mut self) -> SystemTime {
        self.ticks += 1;
        UNIX_EPOCH + CLOCK_START + Duration::from_secs(self.ticks)
    }

    fn node(&self, id: u64) -> Result<&Node, ShareError> {
        self.nodes.get(&id).ok_or(ShareError::NotFound)
    }

    fn node_mut(&mut self, id: u64) -> Result<&mut Node, ShareError> {
        self.nodes.get_mut(&id).ok_or(ShareError::NotFound)
    }

    fn file(&self, id: u64) -> Result<&FileBody, ShareError> {
        match &self.node(id)?.body {
            Body::File(file) => Ok(file),
            Body::Dir(_) => Err(ShareError::IsADirectory),
        }
    }

    /// The file, when nobody is writing it.
    fn idle_file(&self, id: u64) -> Result<&FileBody, ShareError> {
        let file = self.file(id)?;
        match file.writer {
            Some(_) => Err(ShareError::InUse),
            None => Ok(file),
        }
    }

    /// The file, when others may read it.
    fn readable_file(&self, id: u64) -> Result<&FileBody, ShareError> {
        let file = self.file(id)?;
        match file.writer {
            Some(Writer::Upload { .. }) => Err(ShareError::InUse),
            Some(Writer::Work { .. }) | None => Ok(file),
        }
    }

    fn file_mut(&mut self, id: u64) -> Result<&mut FileBody, ShareError> {
        match &mut self.node_mut(id)?.body {
            Body::File(file) => Ok(file),
            Body::Dir(_) => Err(ShareError::IsADirectory),
        }
    }

    fn file_at(&self, path: &SharePath) -> Option<&FileBody> {
        self.file(self.find(path).ok()?).ok()
    }

    /// The children of a folder. A file used as a folder on the way to a name is `NotFound`, as
    /// servers answer it.
    fn children(&self, id: u64) -> Result<&BTreeMap<String, Child>, ShareError> {
        match &self.node(id)?.body {
            Body::Dir(children) => Ok(children),
            Body::File(_) => Err(ShareError::NotFound),
        }
    }

    fn children_mut(&mut self, id: u64) -> Result<&mut BTreeMap<String, Child>, ShareError> {
        match &mut self.node_mut(id)?.body {
            Body::Dir(children) => Ok(children),
            Body::File(_) => Err(ShareError::NotFound),
        }
    }

    /// The node of each component from the root down, the root first.
    fn walk(&self, components: &[ShareName]) -> Result<Vec<u64>, ShareError> {
        let mut at = ROOT;
        let mut nodes = vec![at];
        for name in components {
            at = self
                .children(at)?
                .get(&fold(name))
                .ok_or(ShareError::NotFound)?
                .node;
            nodes.push(at);
        }
        Ok(nodes)
    }

    fn find(&self, path: &SharePath) -> Result<u64, ShareError> {
        Ok(self
            .walk(path.components())?
            .last()
            .copied()
            .unwrap_or(ROOT))
    }

    /// The slot of `path`, whether or not it is taken. The root has none, which is `at_root`.
    fn slot(&self, path: &SharePath, at_root: ShareError) -> Result<Slot, ShareError> {
        let Some((name, parents)) = path.components().split_last() else {
            return Err(at_root);
        };
        let dir = self.walk(parents)?.last().copied().unwrap_or(ROOT);
        self.children(dir)?;
        Ok(Slot {
            dir,
            key: fold(name),
            name: name.clone(),
        })
    }

    fn at(&self, slot: &Slot) -> Result<Option<u64>, ShareError> {
        Ok(self.children(slot.dir)?.get(&slot.key).map(|c| c.node))
    }

    /// The slot of a new name: `AlreadyExists` when anything has it.
    fn vacant(&self, path: &SharePath) -> Result<Slot, ShareError> {
        let slot = self.slot(path, ShareError::AlreadyExists)?;
        match self.at(&slot)? {
            Some(_) => Err(ShareError::AlreadyExists),
            None => Ok(slot),
        }
    }

    fn insert(&mut self, slot: Slot, node: u64) -> Result<(), ShareError> {
        self.children_mut(slot.dir)?.insert(
            slot.key,
            Child {
                name: slot.name,
                node,
            },
        );
        Ok(())
    }

    fn create(&mut self, slot: Slot, body: Body) -> Result<u64, ShareError> {
        let modified = self.now();
        self.last_node += 1;
        let id = self.last_node;
        self.nodes.insert(
            id,
            Node {
                links: 1,
                open: 0,
                modified,
                read_only: false,
                body,
            },
        );
        self.insert(slot, id)?;
        Ok(id)
    }

    /// Takes a name away, and the node with it when that was the last one.
    fn unlink(&mut self, slot: &Slot) -> Result<(), ShareError> {
        let child = self
            .children_mut(slot.dir)?
            .remove(&slot.key)
            .ok_or(ShareError::NotFound)?;
        let node = self.node_mut(child.node)?;
        node.links = node.links.saturating_sub(1);
        self.reap(child.node);
        Ok(())
    }

    fn release(&mut self, id: u64) {
        if let Some(node) = self.nodes.get_mut(&id) {
            node.open = node.open.saturating_sub(1);
        }
        self.reap(id);
    }

    /// Frees a node nothing names and nothing holds open.
    fn reap(&mut self, id: u64) {
        let unused = self
            .nodes
            .get(&id)
            .is_some_and(|node| node.links == 0 && node.open == 0);
        if unused
            && let Some(node) = self.nodes.remove(&id)
            && let Body::File(file) = node.body
        {
            self.free += len_of(&file.bytes);
        }
    }

    fn entry(&self, name: ShareName, id: u64) -> Result<Entry, ShareError> {
        let node = self.node(id)?;
        let (kind, size) = match &node.body {
            Body::Dir(_) => (EntryKind::Dir, 0),
            Body::File(file) => (EntryKind::File, len_of(&file.bytes)),
        };
        Ok(Entry {
            name,
            kind,
            size,
            modified: node.modified,
            identity: Some(identity(id)),
        })
    }

    fn rename(
        &mut self,
        from: &SharePath,
        to: &SharePath,
        replace: bool,
    ) -> Result<(), ShareError> {
        let source = self.slot(from, ShareError::AccessDenied)?;
        let id = self.at(&source)?.ok_or(ShareError::NotFound)?;
        let node = self.node(id)?;
        match &node.body {
            Body::Dir(_) if replace => return Err(ShareError::IsADirectory),
            Body::Dir(_) => {
                // Moving a folder into itself needs it closed and open at once.
                let above = to.components().split_last().map_or(&[][..], |(_, up)| up);
                if self.walk(above)?.contains(&id) {
                    return Err(ShareError::InUse);
                }
            }
            Body::File(_) => {
                self.idle_file(id)?;
            }
        }
        let target = self.slot(
            to,
            if replace {
                ShareError::IsADirectory
            } else {
                ShareError::AlreadyExists
            },
        )?;
        // The same name in another case is the file's own name, not one in the way.
        let own_name = target.dir == source.dir && target.key == source.key;
        if !own_name && let Some(taken) = self.at(&target)? {
            if !replace {
                return Err(ShareError::AlreadyExists);
            }
            self.idle_file(taken)?;
            if self.node(taken)?.read_only {
                return Err(ShareError::ReadOnly);
            }
            self.unlink(&target)?;
        }
        self.children_mut(source.dir)?.remove(&source.key);
        self.insert(target, id)
    }

    /// Ends a connection, losing what its open files had not flushed.
    fn lose(&mut self, connection: u64, tail: u64) {
        self.live.remove(&connection);
        for node in self.nodes.values_mut() {
            if let Body::File(file) = &mut node.body
                && file.is_written_by(connection)
            {
                self.free += len_of(&file.bytes);
                match file.writer.take() {
                    Some(Writer::Work { flushed, .. }) => file.bytes = flushed,
                    Some(Writer::Upload { .. }) | None => {
                        file.bytes.truncate(index(file.durable));
                    }
                }
                self.free = self.free.saturating_sub(len_of(&file.bytes));
                let tail = tail.min(self.free);
                file.bytes.resize(file.bytes.len() + index(tail), LOST);
                self.free -= tail;
            }
        }
    }

    /// Stores `chunk` at `offset`, as far as the knobs and the room allow.
    fn write(
        &mut self,
        connection: u64,
        id: u64,
        offset: u64,
        chunk: &[u8],
    ) -> Result<(), ShareError> {
        if chunk.is_empty() {
            return Ok(());
        }
        if let Some(error) = self.fail_next_write.take() {
            return Err(error);
        }
        let stored = match &self.drop_plan {
            Some(plan) => chunk.get(..index(plan.bytes)).unwrap_or(chunk),
            None => chunk,
        };
        let end = if stored.is_empty() {
            0
        } else {
            offset + len_of(stored)
        };
        let growth = end.saturating_sub(len_of(&self.file(id)?.bytes));
        if growth > self.free {
            return Err(ShareError::NoRoom);
        }
        let modified = self.now();
        self.node_mut(id)?.modified = modified;
        let file = self.file_mut(id)?;
        if index(end) > file.bytes.len() {
            file.bytes.resize(index(end), 0);
        }
        if let Some(target) = file.bytes.get_mut(index(offset)..index(end)) {
            target.copy_from_slice(stored);
        }
        self.free -= growth;

        let whole = stored.len() == chunk.len();
        if let Some(plan) = &mut self.drop_plan {
            plan.bytes -= len_of(stored);
            if plan.bytes == 0 {
                let tail = plan.tail;
                self.drop_plan = None;
                self.lose(connection, tail);
            }
        }
        if whole {
            Ok(())
        } else {
            Err(ShareError::ConnectionLost)
        }
    }

    fn set_len(&mut self, id: u64, len: u64) -> Result<(), ShareError> {
        let before = len_of(&self.file(id)?.bytes);
        if len.saturating_sub(before) > self.free {
            return Err(ShareError::NoRoom);
        }
        let modified = self.now();
        self.node_mut(id)?.modified = modified;
        let file = self.file_mut(id)?;
        file.bytes.resize(index(len), 0);
        file.durable = file.durable.min(len);
        self.free = self.free + before - len;
        Ok(())
    }

    fn read(&mut self, id: u64, offset: u64, len: u32) -> Result<Vec<u8>, ShareError> {
        let bytes = &self.file(id)?.bytes;
        let end = offset.saturating_add(u64::from(len)).min(len_of(bytes));
        let mut read = bytes
            .get(index(offset)..index(end))
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        if let Some(at) = self.flip_at
            && let Some(byte) = at
                .checked_sub(offset)
                .and_then(|within| read.get_mut(index(within)))
        {
            *byte = !*byte;
            self.flip_at = None;
        }
        Ok(read)
    }
}

fn identity(node: u64) -> FileIdentity {
    FileIdentity {
        volume: VOLUME,
        file: node,
    }
}

/// One connection to the state.
#[derive(Clone)]
struct Link {
    state: Arc<Mutex<State>>,
    connection: u64,
}

impl Link {
    /// The state, while the connection is up.
    fn state(&self) -> Result<MutexGuard<'_, State>, ShareError> {
        let state = lock(&self.state);
        if state.live.contains(&self.connection) {
            Ok(state)
        } else {
            Err(ShareError::ConnectionLost)
        }
    }

    fn hold(&self, state: &mut State, node: u64) -> Result<Handle, ShareError> {
        state.node_mut(node)?.open += 1;
        Ok(Handle {
            link: self.clone(),
            node,
        })
    }
}

/// An open file. Dropping it lets go of the file.
struct Handle {
    link: Link,
    node: u64,
}

impl Drop for Handle {
    fn drop(&mut self) {
        lock(&self.link.state).release(self.node);
    }
}

struct MemoryEngine(Link);

#[async_trait]
impl Engine for MemoryEngine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            dialect: Dialect::Smb3_1_1,
            encrypted: false,
            max_write: MAX_TRANSFER,
            max_read: MAX_TRANSFER,
            sparse_files: SparseFiles::Unsupported,
        }
    }

    async fn free_space(&self) -> Result<Space, ShareError> {
        let state = self.0.state()?;
        Ok(Space {
            free_bytes: state.free,
            total_bytes: state.total,
        })
    }

    async fn stat(&self, path: &SharePath) -> Result<Entry, ShareError> {
        let state = self.0.state()?;
        let name = path
            .file_name()
            .ok_or(ShareError::NameInvalid(NameRefused::Empty))?;
        state.entry(name.clone(), state.find(path)?)
    }

    async fn list_start(&self, dir: &SharePath) -> Result<ListCursor, ShareError> {
        let mut state = self.0.state()?;
        let id = state.find(dir)?;
        match &state.node(id)?.body {
            Body::Dir(_) => {}
            Body::File(_) => return Err(ShareError::NotADirectory),
        }
        Ok(ListCursor(Box::new(MemoryListing {
            dir: self.0.hold(&mut state, id)?,
            after: None,
        })))
    }

    async fn list_next(&self, cursor: &mut ListCursor) -> Result<Option<Vec<Entry>>, ShareError> {
        cursor.0.next().await
    }

    async fn create_dir(&self, path: &SharePath) -> Result<(), ShareError> {
        let mut state = self.0.state()?;
        let slot = state.vacant(path)?;
        state.create(slot, Body::Dir(BTreeMap::new()))?;
        Ok(())
    }

    async fn remove_file(&self, path: &SharePath) -> Result<(), ShareError> {
        let mut state = self.0.state()?;
        let slot = state.slot(path, ShareError::IsADirectory)?;
        let id = state.at(&slot)?.ok_or(ShareError::NotFound)?;
        state.idle_file(id)?;
        if state.node(id)?.read_only {
            return Err(ShareError::ReadOnly);
        }
        state.unlink(&slot)
    }

    async fn remove_empty_dir(&self, path: &SharePath) -> Result<(), ShareError> {
        let mut state = self.0.state()?;
        let slot = state.slot(path, ShareError::AccessDenied)?;
        let id = state.at(&slot)?.ok_or(ShareError::NotFound)?;
        let node = state.node(id)?;
        match &node.body {
            Body::File(_) => return Err(ShareError::NotADirectory),
            Body::Dir(children) if !children.is_empty() => {
                return Err(ShareError::DirectoryNotEmpty);
            }
            Body::Dir(_) => {}
        }
        if node.read_only {
            return Err(ShareError::ReadOnly);
        }
        state.unlink(&slot)
    }

    async fn rename_no_replace(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError> {
        self.0.state()?.rename(from, to, false)
    }

    async fn rename_replace(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError> {
        self.0.state()?.rename(from, to, true)
    }

    async fn hard_link(&self, from: &SharePath, to: &SharePath) -> Result<(), ShareError> {
        let mut state = self.0.state()?;
        let id = state.find(from)?;
        state.idle_file(id)?;
        if !state.links {
            return Err(ShareError::LinksUnsupported);
        }
        let slot = state.vacant(to)?;
        state.insert(slot, id)?;
        state.node_mut(id)?.links += 1;
        Ok(())
    }

    async fn server_copy(&self, from: &SharePath, to: &SharePath) -> Result<u64, ShareError> {
        let mut state = self.0.state()?;
        let id = state.find(from)?;
        state.file(id)?;
        let slot = state.vacant(to)?;
        let bytes = state.readable_file(id)?.bytes.clone();
        if !state.copies {
            return Err(ShareError::CopyUnsupported);
        }
        let size = len_of(&bytes);
        if size > state.free {
            return Err(ShareError::NoRoom);
        }
        state.create(
            slot,
            Body::File(FileBody {
                bytes,
                durable: size,
                writer: None,
            }),
        )?;
        state.free -= size;
        Ok(size)
    }

    async fn set_modified(&self, path: &SharePath, at: SystemTime) -> Result<(), ShareError> {
        let mut state = self.0.state()?;
        let id = state.find(path)?;
        state.node_mut(id)?.modified = at;
        Ok(())
    }

    async fn clear_read_only(&self, path: &SharePath) -> Result<(), ShareError> {
        let mut state = self.0.state()?;
        let id = state.find(path)?;
        state.node_mut(id)?.read_only = false;
        Ok(())
    }

    async fn open_read(&self, path: &SharePath) -> Result<Box<dyn EngineRead>, ShareError> {
        let mut state = self.0.state()?;
        let id = state.find(path)?;
        let size = len_of(&state.readable_file(id)?.bytes);
        Ok(Box::new(MemoryRead {
            file: self.0.hold(&mut state, id)?,
            size,
        }))
    }

    async fn create_exclusive(&self, path: &SharePath) -> Result<Box<dyn EngineWrite>, ShareError> {
        let mut state = self.0.state()?;
        let slot = state.vacant(path)?;
        let id = state.create(
            slot,
            Body::File(FileBody {
                bytes: Vec::new(),
                durable: 0,
                writer: Some(Writer::Upload {
                    connection: self.0.connection,
                }),
            }),
        )?;
        Ok(Box::new(MemoryWrite {
            file: self.0.hold(&mut state, id)?,
            position: 0,
            resumed: false,
            failed: None,
        }))
    }

    async fn reopen_for_resume(
        &self,
        path: &SharePath,
        at: u64,
        expected: FileIdentity,
    ) -> Result<Box<dyn EngineWrite>, ShareError> {
        let mut state = self.0.state()?;
        let id = match state.find(path) {
            Err(ShareError::NotFound) => {
                return Err(ShareError::ResumeRefused(ResumeRefusal::Missing));
            }
            found => found?,
        };
        if identity(id) != expected {
            return Err(ShareError::ResumeRefused(ResumeRefusal::Replaced));
        }
        if state.node(id)?.open > 0 {
            return Err(ShareError::InUse);
        }
        let file = state.file_mut(id)?;
        let length = len_of(&file.bytes);
        if length < at {
            return Err(ShareError::ResumeRefused(ResumeRefusal::Truncated {
                length,
            }));
        }
        file.durable = at;
        file.writer = Some(Writer::Upload {
            connection: self.0.connection,
        });
        Ok(Box::new(MemoryWrite {
            file: self.0.hold(&mut state, id)?,
            position: at,
            resumed: true,
            failed: None,
        }))
    }

    async fn open_work(
        &self,
        path: &SharePath,
        mode: WorkOpen,
    ) -> Result<Box<dyn EngineWork>, ShareError> {
        let mut state = self.0.state()?;
        let slot = state.slot(
            path,
            match mode {
                WorkOpen::CreateNew => ShareError::AlreadyExists,
                WorkOpen::Existing | WorkOpen::CreateOrOpen => ShareError::IsADirectory,
            },
        )?;
        let id = match (state.at(&slot)?, mode) {
            (Some(_), WorkOpen::CreateNew) => return Err(ShareError::AlreadyExists),
            (None, WorkOpen::Existing) => return Err(ShareError::NotFound),
            (Some(id), WorkOpen::Existing | WorkOpen::CreateOrOpen) => id,
            (None, WorkOpen::CreateNew | WorkOpen::CreateOrOpen) => state.create(
                slot,
                Body::File(FileBody {
                    bytes: Vec::new(),
                    durable: 0,
                    writer: None,
                }),
            )?,
        };
        let flushed = state.idle_file(id)?.bytes.clone();
        if state.node(id)?.read_only {
            return Err(ShareError::AccessDenied);
        }
        state.file_mut(id)?.writer = Some(Writer::Work {
            connection: self.0.connection,
            flushed,
        });
        Ok(Box::new(MemoryWork {
            file: self.0.hold(&mut state, id)?,
        }))
    }

    async fn close(&self) {
        lock(&self.0.state).live.remove(&self.0.connection);
    }
}

struct MemoryListing {
    dir: Handle,
    /// The folded name the last batch ended on.
    after: Option<String>,
}

#[async_trait]
impl ListSource for MemoryListing {
    async fn next(&mut self) -> Result<Option<Vec<Entry>>, ShareError> {
        let state = self.dir.link.state()?;
        let start = match &self.after {
            Some(key) => Bound::Excluded(key.as_str()),
            None => Bound::Unbounded,
        };
        let mut last = None;
        let batch = state
            .children(self.dir.node)?
            .range::<str, _>((start, Bound::Unbounded))
            .take(BATCH)
            .map(|(key, child)| {
                last = Some(key.clone());
                state.entry(child.name.clone(), child.node)
            })
            .collect::<Result<Vec<_>, _>>()?;
        drop(state);
        if last.is_none() {
            return Ok(None);
        }
        self.after = last;
        Ok(Some(batch))
    }
}

struct MemoryRead {
    file: Handle,
    size: u64,
}

#[async_trait]
impl EngineRead for MemoryRead {
    fn size(&self) -> u64 {
        self.size
    }

    async fn read_at(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, ShareError> {
        self.file.link.state()?.read(self.file.node, offset, len)
    }

    async fn close(self: Box<Self>) {}
}

struct MemoryWrite {
    file: Handle,
    position: u64,
    /// A resumed file is cut to its last written byte when it finishes.
    resumed: bool,
    /// The first failure. The handle answers it from then on.
    failed: Option<ShareError>,
}

impl MemoryWrite {
    fn check(&self) -> Result<(), ShareError> {
        match &self.failed {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    fn flush(&self) -> Result<(), ShareError> {
        self.check()?;
        let mut state = self.file.link.state()?;
        let file = state.file_mut(self.file.node)?;
        file.durable = file.durable.max(self.position);
        Ok(())
    }
}

impl Drop for MemoryWrite {
    /// Opens the file to others again. Its unflushed bytes stay.
    fn drop(&mut self) {
        let mut state = lock(&self.file.link.state);
        if let Ok(file) = state.file_mut(self.file.node)
            && file.is_written_by(self.file.link.connection)
        {
            file.writer = None;
        }
    }
}

#[async_trait]
impl EngineWrite for MemoryWrite {
    async fn write(&mut self, chunk: &[u8]) -> Result<(), ShareError> {
        self.check()?;
        let written = self.file.link.state().and_then(|mut state| {
            state.write(
                self.file.link.connection,
                self.file.node,
                self.position,
                chunk,
            )
        });
        match &written {
            Ok(()) => self.position += len_of(chunk),
            Err(error) => self.failed = Some(error.clone()),
        }
        written
    }

    async fn flush_durable(&mut self) -> Result<(u64, Option<FileIdentity>), ShareError> {
        self.flush()?;
        Ok((self.position, Some(identity(self.file.node))))
    }

    fn confirmed(&self) -> u64 {
        self.position
    }

    async fn finish(self: Box<Self>) -> Result<u64, ShareError> {
        self.flush()?;
        let mut state = self.file.link.state()?;
        if self.resumed {
            let file = state.file_mut(self.file.node)?;
            let before = len_of(&file.bytes);
            file.bytes.truncate(index(self.position));
            let cut = before - len_of(&file.bytes);
            state.free += cut;
        }
        Ok(self.position)
    }

    async fn abort(self: Box<Self>) {}
}

struct MemoryWork {
    file: Handle,
}

impl Drop for MemoryWork {
    /// Opens the file to other writers again. Its unflushed bytes stay.
    fn drop(&mut self) {
        let mut state = lock(&self.file.link.state);
        if let Ok(file) = state.file_mut(self.file.node)
            && file.is_written_by(self.file.link.connection)
        {
            file.writer = None;
        }
    }
}

#[async_trait]
impl EngineWork for MemoryWork {
    async fn write_at(&self, offset: u64, bytes: &[u8]) -> Result<(), ShareError> {
        let mut state = self.file.link.state()?;
        let (connection, node) = (self.file.link.connection, self.file.node);
        let Some(wrote) = state.short_next_write.take() else {
            return state.write(connection, node, offset, bytes);
        };
        let kept = bytes.get(..index(u64::from(wrote))).unwrap_or(bytes);
        state.write(connection, node, offset, kept)?;
        let count = |bytes: &[u8]| u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        Err(ShareError::ShortWrite {
            sent: count(bytes),
            wrote: count(kept),
        })
    }

    async fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<usize, ShareError> {
        let mut state = self.file.link.state()?;
        let len = u32::try_from(into.len()).unwrap_or(u32::MAX);
        let read = state.read(self.file.node, offset, len)?;
        for (to, from) in into.iter_mut().zip(&read) {
            *to = *from;
        }
        Ok(read.len())
    }

    async fn set_len(&self, len: u64) -> Result<(), ShareError> {
        self.file.link.state()?.set_len(self.file.node, len)
    }

    async fn len(&self) -> Result<u64, ShareError> {
        Ok(len_of(&self.file.link.state()?.file(self.file.node)?.bytes))
    }

    async fn flush(&self) -> Result<(), ShareError> {
        let mut state = self.file.link.state()?;
        if let Some(error) = state.fail_next_flush.take() {
            return Err(error);
        }
        let file = state.file_mut(self.file.node)?;
        file.durable = len_of(&file.bytes);
        if let Some(Writer::Work { flushed, .. }) = &mut file.writer {
            flushed.clone_from(&file.bytes);
        }
        Ok(())
    }

    async fn close(self: Box<Self>) -> Result<(), ShareError> {
        self.file.link.state().map(|_| ())
    }
}
