//! An in-process share for tests: the same calls as a real one, and failures on demand.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::ops::Bound;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use super::ahead::{Ranges, ReadAhead, Window};
use super::{
    Capabilities, Dialect, Engine, EngineCopy, EngineRead, EngineWork, EngineWrite, Entry,
    EntryKind, FileFacts, FileIdentity, ListCursor, ListSource, Protection, ProtectionCause,
    SignIn, Space, SparseFiles,
};
use crate::copy::{CopyAbort, ServerCopy};
use crate::error::{ResumeRefusal, ShareError, VerifyFailure};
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
/// A file being uploaded is open to nobody else, as on a real share: reading, renaming, linking,
/// copying, removing or resuming it answers `InUse` until the writer is finished or dropped. A
/// work file is only kept from other writers.
///
/// Unlike some servers, it frees the name of a removed file at once, also while the file is open.
/// A sparse file takes as much room as any other.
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
            created: UNIX_EPOCH + CLOCK_START,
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
                copy_batch: ServerCopy::MAX_STEP_BYTES,
                copy_fault: None,
                sparse: true,
                reserves: true,
                fail_next_write: None,
                short_next_write: None,
                stall_next_write: None,
                fail_next_flush: None,
                stall_next_flush: false,
                fail_next_reserve: None,
                drop_plan: None,
                flip_at: None,
                reads: 0,
                read_fault: None,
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

    /// The next write of file data stores at most its first `wrote` bytes and answers `ShortWrite`.
    pub fn short_next_write(&self, wrote: u32) {
        lock(&self.state).short_next_write = Some(wrote);
    }

    /// The next write of file data stores at most its first `stored` bytes and is never answered,
    /// so its call ends only by being dropped. The file's own writer goes on as if all of the
    /// bytes had been stored: only what is above it can know better.
    pub fn stall_next_write(&self, stored: u32) {
        lock(&self.state).stall_next_write = Some(stored);
    }

    /// The next flush, of a [`WorkHandle`](crate::WorkHandle) or an [`Upload`](crate::Upload),
    /// makes nothing durable and answers `error`.
    pub fn fail_next_flush(&self, error: ShareError) {
        lock(&self.state).fail_next_flush = Some(error);
    }

    /// The next flush, of a [`WorkHandle`](crate::WorkHandle) or an [`Upload`](crate::Upload),
    /// makes nothing durable and is never answered, so its call ends only by being dropped.
    pub fn stall_next_flush(&self) {
        lock(&self.state).stall_next_flush = true;
    }

    /// The next [`reserve`](crate::WorkHandle::reserve) changes nothing and answers `error`.
    pub fn fail_next_reserve(&self, error: ShareError) {
        lock(&self.state).fail_next_reserve = Some(error);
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

    /// How many requests the handles of [`Share::open_read`] have made, those that read ahead
    /// among them. One request asks for at most 64 KiB.
    pub fn read_requests(&self) -> u64 {
        lock(&self.state).reads
    }

    /// The `nth` request of a [`ReadHandle`](crate::ReadHandle) from now on answers `error`; 1 is
    /// the next. The requests of all handles count, and only the last of this and the two calls
    /// below is in force.
    pub fn fail_read(&self, nth: u32, error: ShareError) {
        self.set_read_fault(nth, ReadFault::Fail(error));
    }

    /// The `nth` request of a [`ReadHandle`](crate::ReadHandle) from now on is answered with at
    /// most `bytes` bytes, though the file goes on. 0 is taken as 1.
    pub fn short_read(&self, nth: u32, bytes: u32) {
        self.set_read_fault(nth, ReadFault::Short(bytes.max(1)));
    }

    /// Drops the connection as the `nth` request of a [`ReadHandle`](crate::ReadHandle) from now
    /// on arrives.
    pub fn lose_connection_before_read(&self, nth: u32) {
        self.set_read_fault(nth, ReadFault::Lose);
    }

    fn set_read_fault(&self, nth: u32, fault: ReadFault) {
        lock(&self.state).read_fault = Some((nth.max(1), fault));
    }

    /// Whether the share makes hard links. On at first.
    pub fn set_links_supported(&self, supported: bool) {
        lock(&self.state).links = supported;
    }

    /// Whether the share copies files itself. On at first. Turned off while a
    /// [`ServerCopy`] is under way, its next step answers `CopyUnsupported`.
    pub fn set_copy_supported(&self, supported: bool) {
        lock(&self.state).copies = supported;
    }

    /// The most bytes one step of a [`ServerCopy`] copies, whatever it asks for. 0 is taken as 1.
    pub fn set_copy_batch(&self, bytes: u32) {
        lock(&self.state).copy_batch = bytes.max(1);
    }

    /// The `nth` step of a [`ServerCopy`] from now on copies nothing and answers `error`; 1 is the
    /// next. The steps of all copies count, and only the last of this and the two calls below is
    /// in force.
    pub fn fail_copy_step(&self, nth: u32, error: ShareError) {
        self.set_copy_fault(nth, CopyFault::Fail(error));
    }

    /// Drops the connection as the `nth` step of a [`ServerCopy`] from now on starts, which copies
    /// nothing.
    pub fn lose_connection_before_copy_step(&self, nth: u32) {
        self.set_copy_fault(nth, CopyFault::LoseBefore);
    }

    /// Drops the connection once the `nth` step of a [`ServerCopy`] from now on is copied, before
    /// it is answered.
    pub fn lose_connection_after_copy_step(&self, nth: u32) {
        self.set_copy_fault(nth, CopyFault::LoseAfter);
    }

    fn set_copy_fault(&self, nth: u32, fault: CopyFault) {
        lock(&self.state).copy_fault = Some((nth.max(1), fault));
    }

    /// Whether the share has sparse files, which its capabilities say too. On at first.
    pub fn set_sparse_supported(&self, supported: bool) {
        lock(&self.state).sparse = supported;
    }

    /// Whether the share sets room aside for a file. On at first.
    pub fn set_reserve_supported(&self, supported: bool) {
        lock(&self.state).reserves = supported;
    }

    /// Makes `path` a link to the file or folder at `target`, which no call of a share can.
    /// `false` when the name is taken, or nothing is at `target`.
    ///
    /// Listing the link, or a path through it, leads to the target. Renaming, removing and
    /// `stat` are about the link itself, and opening it or copying it is `IsALink`.
    pub fn add_link(&self, path: &SharePath, target: &SharePath) -> bool {
        let mut state = lock(&self.state);
        let Ok(target) = state.find(target) else {
            return false;
        };
        let Ok(slot) = state.vacant(path) else {
            return false;
        };
        state.create(slot, Body::Link(target)).is_ok()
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

    /// Whether the file was marked sparse. `None` when no file is there.
    pub fn is_sparse(&self, path: &SharePath) -> Option<bool> {
        lock(&self.state).file_at(path).map(|file| file.sparse)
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
            Body::File(_) | Body::Link(_) => None,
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

fn beginning(bytes: &[u8], len: u32) -> &[u8] {
    bytes.get(..index(u64::from(len))).unwrap_or(bytes)
}

fn index(offset: u64) -> usize {
    usize::try_from(offset).unwrap_or(usize::MAX)
}

struct DropPlan {
    bytes: u64,
    tail: u64,
}

/// What the request of a read handle that is due meets.
enum ReadFault {
    Fail(ShareError),
    Short(u32),
    Lose,
}

enum CopyFault {
    Fail(ShareError),
    LoseBefore,
    LoseAfter,
}

struct Child {
    name: ShareName,
    node: u64,
}

struct FileBody {
    bytes: Vec<u8>,
    /// How much from the start was flushed.
    durable: u64,
    sparse: bool,
    /// Who is writing it, until the handle is closed.
    writer: Option<Writer>,
}

enum Writer {
    /// Bytes in order, so `durable` says what was flushed.
    Upload { connection: u64 },
    /// Bytes at any position. `flushed` is the whole file at the last flush, or when it was
    /// opened.
    Work { connection: u64, flushed: Vec<u8> },
    /// The share itself, for a copy. A lost connection takes nothing back.
    Copy { connection: u64 },
}

impl Writer {
    fn connection(&self) -> u64 {
        match self {
            Self::Upload { connection }
            | Self::Copy { connection }
            | Self::Work {
                connection,
                flushed: _,
            } => *connection,
        }
    }
}

impl FileBody {
    fn empty() -> Self {
        Self {
            bytes: Vec::new(),
            durable: 0,
            sparse: false,
            writer: None,
        }
    }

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
    /// Leads to this node, for as long as it is there.
    Link(u64),
}

struct Node {
    links: u64,
    /// Open handles. A file with no names left lives until the last one closes.
    open: u64,
    created: SystemTime,
    modified: SystemTime,
    read_only: bool,
    body: Body,
}

/// Where a name is, or would go: the folder and the folded name.
#[derive(Clone)]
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
    copy_batch: u32,
    /// How many steps from now, and what happens then.
    copy_fault: Option<(u32, CopyFault)>,
    sparse: bool,
    reserves: bool,
    fail_next_write: Option<ShareError>,
    short_next_write: Option<u32>,
    stall_next_write: Option<u32>,
    fail_next_flush: Option<ShareError>,
    stall_next_flush: bool,
    fail_next_reserve: Option<ShareError>,
    drop_plan: Option<DropPlan>,
    flip_at: Option<u64>,
    /// The requests of read handles so far.
    reads: u64,
    /// How many of those from now, and what happens then.
    read_fault: Option<(u32, ReadFault)>,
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

    /// Where a link leads in the end, or the node itself. A link leads only to what was there
    /// before it, so there is no way round in a circle.
    fn resolve(&self, id: u64) -> Result<u64, ShareError> {
        let mut at = id;
        loop {
            match self.node(at)?.body {
                Body::Link(target) => at = target,
                Body::Dir(_) | Body::File(_) => return Ok(at),
            }
        }
    }

    fn not_a_link(&self, id: u64) -> Result<u64, ShareError> {
        match self.node(id)?.body {
            Body::Link(_) => Err(ShareError::IsALink),
            Body::Dir(_) | Body::File(_) => Ok(id),
        }
    }

    fn file(&self, id: u64) -> Result<&FileBody, ShareError> {
        match &self.node(self.resolve(id)?)?.body {
            Body::File(file) => Ok(file),
            Body::Dir(_) => Err(ShareError::IsADirectory),
            Body::Link(_) => Err(ShareError::NotFound),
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
            Some(Writer::Work { .. } | Writer::Copy { .. }) | None => Ok(file),
        }
    }

    /// Whether the file or link may get another name or lose one, whoever has it open.
    fn nameable(&self, id: u64) -> Result<(), ShareError> {
        match &self.node(id)?.body {
            Body::Link(_) => Ok(()),
            Body::File(_) | Body::Dir(_) => self.readable_file(id).map(|_| ()),
        }
    }

    fn file_mut(&mut self, id: u64) -> Result<&mut FileBody, ShareError> {
        let id = self.resolve(id)?;
        match &mut self.node_mut(id)?.body {
            Body::File(file) => Ok(file),
            Body::Dir(_) => Err(ShareError::IsADirectory),
            Body::Link(_) => Err(ShareError::NotFound),
        }
    }

    fn file_at(&self, path: &SharePath) -> Option<&FileBody> {
        self.file(self.find(path).ok()?).ok()
    }

    /// The children of a folder. A file used as a folder on the way to a name is `NotFound`, as
    /// servers answer it.
    fn children(&self, id: u64) -> Result<&BTreeMap<String, Child>, ShareError> {
        match &self.node(self.resolve(id)?)?.body {
            Body::Dir(children) => Ok(children),
            Body::File(_) | Body::Link(_) => Err(ShareError::NotFound),
        }
    }

    fn children_mut(&mut self, id: u64) -> Result<&mut BTreeMap<String, Child>, ShareError> {
        let id = self.resolve(id)?;
        match &mut self.node_mut(id)?.body {
            Body::Dir(children) => Ok(children),
            Body::File(_) | Body::Link(_) => Err(ShareError::NotFound),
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

    /// The same, and `IsALink` when a link has it.
    fn vacant_of_links(&self, path: &SharePath) -> Result<Slot, ShareError> {
        let slot = self.slot(path, ShareError::AlreadyExists)?;
        if let Some(id) = self.at(&slot)? {
            self.not_a_link(id)?;
            return Err(ShareError::AlreadyExists);
        }
        Ok(slot)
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
        let now = self.now();
        self.last_node += 1;
        let id = self.last_node;
        self.nodes.insert(
            id,
            Node {
                links: 1,
                open: 0,
                created: now,
                modified: now,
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

    /// As a listing says it, which leaves the time of the last read out.
    fn entry(&self, name: ShareName, id: u64) -> Result<Entry, ShareError> {
        let node = self.node(id)?;
        let (kind, size) = match &node.body {
            Body::Dir(_) => (EntryKind::Dir, 0),
            Body::File(file) => (EntryKind::File, len_of(&file.bytes)),
            Body::Link(_) => (EntryKind::Link, 0),
        };
        Ok(Entry {
            name,
            kind,
            size,
            modified: node.modified,
            accessed: None,
            created: Some(node.created),
            read_only: node.read_only,
            identity: Some(identity(id)),
        })
    }

    /// Reads are not kept track of, so the last one is when the file was made.
    fn facts(&self, id: u64) -> Result<FileFacts, ShareError> {
        let node = self.node(id)?;
        Ok(FileFacts {
            size: len_of(&self.file(id)?.bytes),
            modified: node.modified,
            accessed: Some(node.created),
            created: Some(node.created),
            read_only: node.read_only,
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
                if self
                    .walk(above)?
                    .iter()
                    .any(|&at| self.resolve(at) == Ok(id))
                {
                    return Err(ShareError::InUse);
                }
            }
            Body::File(_) | Body::Link(_) => self.nameable(id)?,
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
            self.nameable(taken)?;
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
                let mut tail = tail;
                match file.writer.take() {
                    Some(Writer::Copy { .. }) => tail = 0,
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
        if let Some(wrote) = self.short_next_write.take() {
            let kept = beginning(chunk, wrote);
            self.write(connection, id, offset, kept)?;
            let count = |bytes: &[u8]| u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            return Err(ShareError::ShortWrite {
                sent: count(chunk),
                wrote: count(kept),
            });
        }
        if let Some(error) = self.fail_next_write.take() {
            return Err(error);
        }
        let stored = match &self.drop_plan {
            Some(plan) => chunk.get(..index(plan.bytes)).unwrap_or(chunk),
            None => chunk,
        };
        self.store(id, offset, stored)?;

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

    /// Stores `bytes` at `offset`, or nothing when there is no room for them.
    fn store(&mut self, id: u64, offset: u64, bytes: &[u8]) -> Result<(), ShareError> {
        let end = if bytes.is_empty() {
            0
        } else {
            offset + len_of(bytes)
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
            target.copy_from_slice(bytes);
        }
        self.free -= growth;
        Ok(())
    }

    /// The source of a copy and the slot of its target, checked in the order a server is asked.
    fn copy_ends(&self, from: &SharePath, to: &SharePath) -> Result<(u64, Slot), ShareError> {
        let id = self.not_a_link(self.find(from)?)?;
        self.readable_file(id)?;
        if !self.copies {
            return Err(ShareError::CopyUnsupported);
        }
        Ok((id, self.vacant_of_links(to)?))
    }

    /// Copies the bytes from `at` on, no more than `most`, to the same place in another file.
    /// Returns where they end.
    fn copy_step(
        &mut self,
        connection: u64,
        (source, target): (u64, u64),
        at: u64,
        most: u64,
    ) -> Result<u64, ShareError> {
        let fault = match self.copy_fault.take() {
            Some((nth, fault)) if nth > 1 => {
                self.copy_fault = Some((nth - 1, fault));
                None
            }
            due => due.map(|(_, fault)| fault),
        };
        let lost = match fault {
            Some(CopyFault::Fail(error)) => return Err(error),
            Some(CopyFault::LoseBefore) => {
                self.lose(connection, 0);
                return Err(ShareError::ConnectionLost);
            }
            Some(CopyFault::LoseAfter) => true,
            None => false,
        };
        if !self.copies {
            return Err(ShareError::CopyUnsupported);
        }
        let end = at + most.min(u64::from(self.copy_batch));
        let part = self
            .file(source)?
            .bytes
            .get(index(at)..index(end))
            .ok_or(ShareError::SourceChanged)?
            .to_vec();
        self.store(target, at, &part)?;
        if lost {
            self.lose(connection, 0);
            return Err(ShareError::ConnectionLost);
        }
        Ok(end)
    }

    /// Takes one name of this very file away: `first` when it still has it, or the one it was
    /// moved to. A file that has no name left is gone already.
    fn remove_own(&mut self, id: u64, first: &Slot) -> Result<(), ShareError> {
        if self.node(id)?.read_only {
            return Err(ShareError::ReadOnly);
        }
        let own = if self.at(first).is_ok_and(|at| at == Some(id)) {
            Some((first.dir, first.key.clone()))
        } else {
            self.nodes.iter().find_map(|(&dir, node)| match &node.body {
                Body::Dir(children) => children
                    .iter()
                    .find(|(_, child)| child.node == id)
                    .map(|(key, _)| (dir, key.clone())),
                Body::File(_) | Body::Link(_) => None,
            })
        };
        match own {
            Some((dir, key)) => self.unlink(&Slot {
                dir,
                key,
                name: first.name.clone(),
            }),
            None => Ok(()),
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

    /// One request of a read handle, as the knobs have it.
    fn answer_read(
        &mut self,
        connection: u64,
        id: u64,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ShareError> {
        self.reads += 1;
        let fault = match self.read_fault.take() {
            Some((nth, fault)) if nth > 1 => {
                self.read_fault = Some((nth - 1, fault));
                None
            }
            due => due.map(|(_, fault)| fault),
        };
        match fault {
            Some(ReadFault::Fail(error)) => Err(error),
            Some(ReadFault::Lose) => {
                self.lose(connection, 0);
                Err(ShareError::ConnectionLost)
            }
            Some(ReadFault::Short(bytes)) => self.read(id, offset, len.min(bytes)),
            None => self.read(id, offset, len),
        }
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

    /// Whether the knobs have this write of file data stall, once as much of it is stored as they
    /// say.
    fn stalls_write(&self, node: u64, offset: u64, bytes: &[u8]) -> Result<bool, ShareError> {
        let mut state = self.state()?;
        if bytes.is_empty() {
            return Ok(false);
        }
        let Some(stored) = state.stall_next_write.take() else {
            return Ok(false);
        };
        state.write(self.connection, node, offset, beginning(bytes, stored))?;
        Ok(true)
    }

    fn stalls_flush(&self) -> Result<bool, ShareError> {
        Ok(std::mem::take(&mut self.state()?.stall_next_flush))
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
            protection: Protection::Signed,
            protection_cause: ProtectionCause::NothingMoreAsked,
            sign_in: SignIn::Named,
            max_write: MAX_TRANSFER,
            max_read: MAX_TRANSFER,
            sparse_files: if lock(&self.0.state).sparse {
                SparseFiles::Supported
            } else {
                SparseFiles::Unsupported
            },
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
        let entry = state.entry(name.clone(), state.find(path)?)?;
        Ok(Entry {
            accessed: entry.created,
            ..entry
        })
    }

    async fn list_start(&self, dir: &SharePath) -> Result<ListCursor, ShareError> {
        let mut state = self.0.state()?;
        let id = state.resolve(state.find(dir)?)?;
        match &state.node(id)?.body {
            Body::Dir(_) => {}
            Body::File(_) | Body::Link(_) => return Err(ShareError::NotADirectory),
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
        state.nameable(id)?;
        if state.node(id)?.read_only {
            return Err(ShareError::ReadOnly);
        }
        state.unlink(&slot)
    }

    async fn remove_link(&self, path: &SharePath) -> Result<(), ShareError> {
        self.remove_file(path).await
    }

    async fn remove_empty_dir(&self, path: &SharePath) -> Result<(), ShareError> {
        let mut state = self.0.state()?;
        let slot = state.slot(path, ShareError::AccessDenied)?;
        let id = state.at(&slot)?.ok_or(ShareError::NotFound)?;
        let node = state.node(id)?;
        match &node.body {
            Body::File(_) | Body::Link(_) => return Err(ShareError::NotADirectory),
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
        state.nameable(id)?;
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
        let (id, slot) = state.copy_ends(from, to)?;
        let bytes = state.readable_file(id)?.bytes.clone();
        let size = len_of(&bytes);
        if size > state.free {
            return Err(ShareError::NoRoom);
        }
        state.create(
            slot,
            Body::File(FileBody {
                bytes,
                durable: size,
                ..FileBody::empty()
            }),
        )?;
        state.free -= size;
        Ok(size)
    }

    async fn start_copy(
        &self,
        from: &SharePath,
        to: &SharePath,
    ) -> Result<Box<dyn EngineCopy>, ShareError> {
        let mut state = self.0.state()?;
        let (source, slot) = state.copy_ends(from, to)?;
        let len = len_of(&state.file(source)?.bytes);
        let target = state.create(
            slot.clone(),
            Body::File(FileBody {
                writer: Some(Writer::Copy {
                    connection: self.0.connection,
                }),
                ..FileBody::empty()
            }),
        )?;
        Ok(Box::new(MemoryCopy {
            source: self.0.hold(&mut state, source)?,
            target: self.0.hold(&mut state, target)?,
            slot,
            len,
            copied: 0,
            settled: false,
        }))
    }

    async fn set_modified(&self, path: &SharePath, at: SystemTime) -> Result<(), ShareError> {
        let mut state = self.0.state()?;
        let id = state.find(path)?;
        state.node_mut(id)?.modified = at;
        Ok(())
    }

    async fn set_read_only(&self, path: &SharePath, read_only: bool) -> Result<(), ShareError> {
        let mut state = self.0.state()?;
        let id = state.find(path)?;
        state.node_mut(id)?.read_only = read_only;
        Ok(())
    }

    async fn open_read(&self, path: &SharePath) -> Result<Box<dyn EngineRead>, ShareError> {
        let mut state = self.0.state()?;
        let id = state.not_a_link(state.find(path)?)?;
        let size = len_of(&state.readable_file(id)?.bytes);
        let opened = Opened {
            link: self.0.clone(),
            node: id,
        };
        Ok(Box::new(MemoryRead {
            file: self.0.hold(&mut state, id)?,
            window: Window::new(opened, size),
        }))
    }

    async fn create_exclusive(&self, path: &SharePath) -> Result<Box<dyn EngineWrite>, ShareError> {
        let mut state = self.0.state()?;
        let slot = state.vacant_of_links(path)?;
        let id = state.create(
            slot,
            Body::File(FileBody {
                writer: Some(Writer::Upload {
                    connection: self.0.connection,
                }),
                ..FileBody::empty()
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
            found => state.not_a_link(found?)?,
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
                WorkOpen::Existing | WorkOpen::CreateOrOpen | WorkOpen::Replace => {
                    ShareError::IsADirectory
                }
            },
        )?;
        let there = match state.at(&slot)? {
            Some(id) => Some(state.not_a_link(id)?),
            None => None,
        };
        let id = match (there, mode) {
            (Some(_), WorkOpen::CreateNew) => return Err(ShareError::AlreadyExists),
            (None, WorkOpen::Existing) => return Err(ShareError::NotFound),
            (Some(id), WorkOpen::Existing | WorkOpen::CreateOrOpen | WorkOpen::Replace) => id,
            (None, WorkOpen::CreateNew | WorkOpen::CreateOrOpen | WorkOpen::Replace) => {
                state.create(slot, Body::File(FileBody::empty()))?
            }
        };
        state.idle_file(id)?;
        if state.node(id)?.read_only {
            return Err(ShareError::AccessDenied);
        }
        match mode {
            WorkOpen::Replace if !state.file(id)?.bytes.is_empty() => state.set_len(id, 0)?,
            WorkOpen::Replace
            | WorkOpen::CreateNew
            | WorkOpen::Existing
            | WorkOpen::CreateOrOpen => {}
        }
        let flushed = state.file(id)?.bytes.clone();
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

/// The file of a reader, which its requests do not keep open.
struct Opened {
    link: Link,
    node: u64,
}

impl Ranges for Opened {
    type Room = ();
    type Bytes = Vec<u8>;

    fn alive(&self) -> Result<(), ShareError> {
        self.link.state().map(drop)
    }

    fn largest(&self) -> u32 {
        MAX_TRANSFER
    }

    fn room(&self, _len: u32) -> Option<()> {
        Some(())
    }

    fn read(
        &self,
        offset: u64,
        len: u32,
    ) -> impl Future<Output = Result<Vec<u8>, ShareError>> + Send + 'static {
        let (link, node) = (self.link.clone(), self.node);
        async move {
            // As the real one does, asks again for what a reply left out.
            let mut bytes = Vec::new();
            loop {
                let have = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                let left = len.saturating_sub(have);
                if left == 0 {
                    return Ok(bytes);
                }
                let at = offset.saturating_add(u64::from(have));
                let read = link.state()?.answer_read(link.connection, node, at, left)?;
                if read.is_empty() {
                    return Ok(bytes);
                }
                bytes.extend_from_slice(&read);
            }
        }
    }
}

struct MemoryRead {
    file: Handle,
    window: Window<Opened>,
}

#[async_trait]
impl EngineRead for MemoryRead {
    fn size(&self) -> u64 {
        self.window.size()
    }

    fn set_ahead(&mut self, ahead: ReadAhead) {
        self.window.set_ahead(ahead);
    }

    async fn read_at(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, ShareError> {
        self.window.read_at(offset, len).await
    }

    async fn facts(&mut self) -> Result<FileFacts, ShareError> {
        self.window.forget();
        self.file.link.state()?.facts(self.file.node)
    }

    async fn close(self: Box<Self>) {
        self.window.stop().await;
    }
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

    async fn flush(&mut self) -> Result<(), ShareError> {
        self.check()?;
        if self.file.link.stalls_flush()? {
            std::future::pending::<()>().await;
        }
        let mut state = self.file.link.state()?;
        if let Some(error) = state.fail_next_flush.take() {
            self.failed = Some(error.clone());
            return Err(error);
        }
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
        let link = &self.file.link;
        if link.stalls_write(self.file.node, self.position, chunk)? {
            self.position += len_of(chunk);
            std::future::pending::<()>().await;
        }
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
        self.flush().await?;
        Ok((self.position, Some(identity(self.file.node))))
    }

    fn confirmed(&self) -> u64 {
        self.position
    }

    async fn finish(mut self: Box<Self>) -> Result<u64, ShareError> {
        self.flush().await?;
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

struct MemoryCopy {
    source: Handle,
    target: Handle,
    /// Where the target was created.
    slot: Slot,
    len: u64,
    copied: u64,
    /// Whether the target was kept or removed already.
    settled: bool,
}

impl MemoryCopy {
    fn check(&self, state: &State) -> Result<(), ShareError> {
        if self.copied < self.len {
            return Err(ShareError::CopyIncomplete {
                copied: self.copied,
                len: self.len,
            });
        }
        if len_of(&state.file(self.source.node)?.bytes) != self.len {
            return Err(ShareError::SourceChanged);
        }
        let found = len_of(&state.file(self.target.node)?.bytes);
        if found != self.len {
            return Err(ShareError::VerifyFailed(VerifyFailure::SizeDiffers {
                wrote: self.len,
                found,
            }));
        }
        Ok(())
    }

    fn remove(&mut self) -> CopyAbort {
        self.settled = true;
        match self.target.link.state() {
            Ok(mut state) => match state.remove_own(self.target.node, &self.slot) {
                Ok(()) => CopyAbort::Removed,
                Err(error) => CopyAbort::Kept(error),
            },
            Err(error) => CopyAbort::Unconfirmed(error),
        }
    }
}

impl Drop for MemoryCopy {
    /// Removes the target unless it was settled, and opens it to other writers again.
    fn drop(&mut self) {
        if !self.settled {
            let _ = self.remove();
        }
        let mut state = lock(&self.target.link.state);
        if let Ok(file) = state.file_mut(self.target.node)
            && file.is_written_by(self.target.link.connection)
        {
            file.writer = None;
        }
    }
}

#[async_trait]
impl EngineCopy for MemoryCopy {
    fn len(&self) -> u64 {
        self.len
    }

    fn copied(&self) -> u64 {
        self.copied
    }

    async fn step(&mut self, most: u32) -> Result<(), ShareError> {
        let left = self.len - self.copied;
        if left == 0 {
            return Ok(());
        }
        self.copied = self.target.link.state()?.copy_step(
            self.target.link.connection,
            (self.source.node, self.target.node),
            self.copied,
            left.min(u64::from(most)),
        )?;
        Ok(())
    }

    async fn finish(mut self: Box<Self>) -> Result<u64, ShareError> {
        let checked = self.target.link.state().and_then(|mut state| {
            self.check(&state)?;
            state.file_mut(self.target.node)?.durable = self.len;
            Ok(())
        });
        match checked {
            Ok(()) => {
                self.settled = true;
                Ok(self.len)
            }
            Err(error) => {
                let _ = self.remove();
                Err(error)
            }
        }
    }

    async fn abort(mut self: Box<Self>) -> CopyAbort {
        self.remove()
    }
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
        let Handle { link, node } = &self.file;
        if link.stalls_write(*node, offset, bytes)? {
            std::future::pending::<()>().await;
        }
        link.state()?.write(link.connection, *node, offset, bytes)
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

    async fn facts(&self) -> Result<FileFacts, ShareError> {
        self.file.link.state()?.facts(self.file.node)
    }

    async fn mark_sparse(&self) -> Result<(), ShareError> {
        let mut state = self.file.link.state()?;
        if !state.sparse {
            return Err(ShareError::SparseUnsupported);
        }
        state.file_mut(self.file.node)?.sparse = true;
        Ok(())
    }

    async fn set_read_only(&self, read_only: bool) -> Result<(), ShareError> {
        let mut state = self.file.link.state()?;
        state.node_mut(self.file.node)?.read_only = read_only;
        Ok(())
    }

    async fn reserve(&self, len: u64) -> Result<(), ShareError> {
        let mut state = self.file.link.state()?;
        if let Some(error) = state.fail_next_reserve.take() {
            return Err(error);
        }
        if !state.reserves {
            return Err(ShareError::ReserveUnsupported);
        }
        if len > len_of(&state.file(self.file.node)?.bytes) {
            state.set_len(self.file.node, len)?;
        }
        Ok(())
    }

    async fn flush(&self) -> Result<(), ShareError> {
        if self.file.link.stalls_flush()? {
            std::future::pending::<()>().await;
        }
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

    /// Every call is over at once, or never.
    async fn settle(&self) {}

    async fn close(self: Box<Self>) -> Result<(), ShareError> {
        self.file.link.state().map(|_| ())
    }
}
