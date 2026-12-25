//! Reading a file in order with several requests in flight.
//!
//! A [`Window`] sits between a reader's calls and the requests that answer
//! them. It covers one stretch of the file, from the bytes in hand to the end
//! of the last request.
//!
//! - A call inside the stretch takes what is there and keeps what comes after
//!   it. What it passed over is let go of.
//! - A call that begins at most [`NEAR`] past the last one goes on from there.
//! - Any other call is a jump. It lets go of everything, and asks for exactly
//!   its own bytes.
//!
//! A reader that goes on is read ahead for, by as many bytes as it has used
//! since the jump less those it passed over, and by no more than the limit. So
//! what is read ahead and never used is at most as much as what was used. The
//! one exception is a request that would be shorter than what a single credit
//! pays for: it is made longer, up to that.
//!
//! Requests grow with the run, so that short calls do not become as many short
//! requests. How far to read ahead shrinks to what the caller takes in a span
//! of time, see [`span`](Window::span), when that is less than the limit.
//!
//! Only a call sends requests, and what they brought stays here until a call
//! takes it. Each request is a task of its own, aborted when its bytes are no
//! longer wanted: when they are passed over, on a jump, after a failure, and
//! when the window is dropped.

use std::collections::VecDeque;
use std::future::Future;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::error::ShareError;

/// The least a request for bytes further on asks for: what one credit pays
/// for.
const LEAST: u32 = 64 * 1024;
/// The most requests in flight or waiting to be taken.
const PARTS: usize = 32;
/// The most that a request for bytes further on asks for, unless the calls are
/// longer.
const GROWN: u32 = 1024 * 1024;
/// How far past the last call one may begin and still go on from it. Small
/// next to [`LEAST`], so that a request of that size answers several calls.
const NEAR: u64 = 16 * 1024;
/// How far to read ahead is never cut below this for a caller that takes
/// little.
const FLOOR: u32 = 1024 * 1024;
/// The time that what is read ahead covers, besides [`TRIPS`] round trips.
const COVER: Duration = Duration::from_millis(50);
const TRIPS: u32 = 8;

/// How far a [`ReadHandle`](crate::ReadHandle) reads ahead of its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAhead {
    /// Asks the server for the bytes of each call and no others.
    Exact,
    /// Reads ahead while the calls follow one another through the file, by as
    /// many bytes as were read in a row so far and at most `limit`. A `limit`
    /// over [`MOST`](Self::MOST) is taken as that. After a jump, only the
    /// bytes of each call are asked for until the calls are in order again.
    ///
    /// Calls that pass over a few KiB are in order too, from the third on. A
    /// call for bytes that were already asked for is no jump, however far on
    /// they are.
    ///
    /// A caller that takes less than `limit` in 50 ms and eight round trips has
    /// only that much read ahead for it, and 1 MiB at least. So a high limit
    /// costs memory only where the round trips are long or the reading is fast.
    Sequential {
        /// The most bytes asked for, or come and not yet handed out, past
        /// the end of the last call.
        limit: u32,
    },
}

impl ReadAhead {
    /// The limit of a handle that was opened without choosing: 4 MiB.
    pub const DEFAULT_LIMIT: u32 = 4 * 1024 * 1024;
    /// The largest limit: 16 MiB.
    pub const MOST: u32 = 16 * 1024 * 1024;

    fn limit(self) -> u32 {
        match self {
            Self::Exact => 0,
            Self::Sequential { limit } => limit.min(Self::MOST),
        }
    }
}

impl Default for ReadAhead {
    fn default() -> Self {
        Self::Sequential {
            limit: Self::DEFAULT_LIMIT,
        }
    }
}

/// An open file that answers requests for ranges of it.
pub(crate) trait Ranges: Send + Sync {
    /// Held by a request until it is answered.
    type Room: Send + 'static;
    /// The bytes of one answer, as they came.
    type Bytes: AsRef<[u8]> + Into<Vec<u8>> + Send + 'static;

    /// Refuses a call when the connection is already gone.
    fn alive(&self) -> Result<(), ShareError>;
    /// The most bytes to ask for in one request. Never 0.
    fn largest(&self) -> u32;
    /// Room for one more request of `len` bytes, if there is any now.
    fn room(&self, len: u32) -> Option<Self::Room>;
    /// Up to `len` bytes; fewer only at the end of the file.
    fn read(
        &self,
        offset: u64,
        len: u32,
    ) -> impl Future<Output = Result<Self::Bytes, ShareError>> + Send + 'static;
}

/// One request. Dropping it ends its task, which says how long the answer took.
struct Part<B> {
    len: u32,
    task: JoinHandle<(Result<B, ShareError>, Duration)>,
}

impl<B> Drop for Part<B> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) struct Window<S: Ranges> {
    source: S,
    /// The file's length when it was opened. Nothing past it is asked for.
    size: u64,
    limit: u32,
    /// How far to read ahead at most, for the pace the caller has. No more than
    /// `limit`, and `limit` itself until the pace is known.
    reach: u32,
    /// Where the next byte to hand out is in the file. Never before `base`.
    at: u64,
    /// Where `held` begins in the file, and `parts` when nothing is held.
    base: u64,
    /// Bytes from `base`, in the answers they came in and in the order of the
    /// file. Only the first can begin before `at`. None is empty.
    held: VecDeque<S::Bytes>,
    /// The requests for what follows `held`, in the order of the file.
    parts: VecDeque<Part<S::Bytes>>,
    /// The end of the last part, or of `held` when there is none.
    asked: u64,
    /// Where the last jump went.
    from: u64,
    /// The calls answered since the last jump.
    calls: u32,
    /// The bytes handed out since the last jump, less those that were asked
    /// for and passed over.
    run: u64,
    /// The longest call since the last jump.
    longest: u32,
    /// The file ended early, at `asked`.
    cut: bool,
    /// The shortest any answer has taken.
    trip: Option<Duration>,
    /// Since when `taken` bytes were handed out, and when the last ones were.
    /// None after a jump.
    pace: Option<(Instant, Instant)>,
    taken: u64,
}

impl<S: Ranges> Window<S> {
    pub(crate) fn new(source: S, size: u64) -> Self {
        let limit = ReadAhead::default().limit();
        Self {
            source,
            size,
            limit,
            reach: limit,
            at: 0,
            base: 0,
            held: VecDeque::new(),
            parts: VecDeque::new(),
            asked: 0,
            from: 0,
            calls: 0,
            run: 0,
            longest: 0,
            cut: false,
            trip: None,
            pace: None,
            taken: 0,
        }
    }

    pub(crate) fn source(&self) -> &S {
        &self.source
    }

    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    pub(crate) fn set_ahead(&mut self, ahead: ReadAhead) {
        self.limit = ahead.limit();
        self.reach = self.limit;
    }

    /// Lets go of what was asked for and not handed out.
    pub(crate) fn forget(&mut self) {
        self.parts.clear();
        self.held.clear();
        self.base = self.at;
        self.asked = self.at;
        self.cut = false;
    }

    fn jump(&mut self, to: u64) {
        self.at = to;
        self.from = to;
        self.calls = 0;
        self.run = 0;
        self.longest = 0;
        self.reach = self.limit;
        self.pace = None;
        self.taken = 0;
        self.forget();
    }

    /// Goes to where a call begins, and says whether to read ahead from there.
    fn go_to(&mut self, offset: u64) -> bool {
        let gap = offset.checked_sub(self.at);
        if (self.base..self.asked).contains(&offset) {
            // Passed over, or about to be handed out again: neither is a
            // reason to read further ahead.
            self.run = self.run.saturating_sub(offset.abs_diff(self.at));
            self.at = offset;
            self.let_go();
        } else if gap != Some(0) {
            if self.calls == 0 || self.cut || gap.is_none_or(|gap| gap > NEAR) {
                self.jump(offset);
                return false;
            }
            self.run = self.run.saturating_sub(self.asked - self.at);
            self.at = offset;
            self.forget();
        }
        // Two calls may be close by chance. Three are a habit.
        self.calls > u32::from(gap != Some(0))
    }

    /// Lets go of the answers and the requests that end before `at`.
    fn let_go(&mut self) {
        while let Some(front) = self.held.front() {
            let end = self.base.saturating_add(length(front));
            if end > self.at {
                return;
            }
            self.held.pop_front();
            self.base = end;
        }
        while let Some(front) = self.parts.front() {
            let end = self.base.saturating_add(u64::from(front.len));
            if end > self.at {
                return;
            }
            self.parts.pop_front();
            self.base = end;
        }
    }

    /// Ends every request and waits until none is left running.
    pub(crate) async fn stop(mut self) -> S {
        for part in &self.parts {
            part.task.abort();
        }
        for part in &mut self.parts {
            // Whatever it brought is not wanted.
            let _ = (&mut part.task).await;
        }
        self.source
    }

    fn in_hand(&self) -> usize {
        let held: usize = self.held.iter().map(|bytes| bytes.as_ref().len()).sum();
        held.saturating_sub(self.used())
    }

    /// The bytes of `held` before `at`.
    fn used(&self) -> usize {
        usize::try_from(self.at - self.base).unwrap_or(usize::MAX)
    }

    /// Up to `len` bytes from `offset`; fewer only at the end of the file.
    ///
    /// cancel: safe. The requests stay, and the bytes that came stay in
    /// `held`, until a call for the same offset takes them or one for another
    /// lets go of them.
    pub(crate) async fn read_at(&mut self, offset: u64, len: u32) -> Result<Vec<u8>, ShareError> {
        if let Err(lost) = self.source.alive() {
            self.jump(self.at);
            return Err(lost);
        }
        // Asking no further than the end saves the question that would only
        // find it.
        let left = u32::try_from(self.size.saturating_sub(offset)).unwrap_or(u32::MAX);
        let len = len.min(left);
        if len == 0 {
            return Ok(Vec::new());
        }
        let in_order = self.go_to(offset);
        self.start_the_clock();
        self.longest = self.longest.max(len);
        let wanted = usize::try_from(len).unwrap_or(usize::MAX);
        let goal = offset.saturating_add(u64::from(len));
        while self.in_hand() < wanted && !self.cut {
            self.ask(goal, in_order);
            let Some(part) = self.parts.front_mut() else {
                // Not reached: `ask` leaves a part when bytes are missing.
                return Err(ShareError::Malformed);
            };
            // Only a runtime that is shutting down ends a task that is still
            // wanted.
            let (landed, took) = (&mut part.task)
                .await
                .unwrap_or((Err(ShareError::ConnectionLost), Duration::MAX));
            let asked = part.len;
            self.parts.pop_front();
            match landed {
                Ok(bytes) => {
                    self.trip = Some(self.trip.map_or(took, |trip| trip.min(took)));
                    self.take(bytes, asked);
                }
                Err(error) => {
                    self.jump(offset);
                    return Err(error);
                }
            }
        }
        let bytes = self.hand_out(wanted);
        self.keep_pace(length(&bytes));
        if self.cut {
            if self.in_hand() == 0 {
                self.jump(self.at);
            }
        } else if in_order {
            self.ask(self.at, true);
        }
        Ok(bytes)
    }

    /// Asks for what is missing up to `goal` and, for a reader that goes in
    /// order, for what comes after it.
    fn ask(&mut self, goal: u64, in_order: bool) {
        let largest = self.source.largest().max(1);
        let ahead = if in_order {
            self.run.min(u64::from(self.reach))
        } else {
            0
        };
        let last = goal.saturating_add(ahead);
        while self.parts.len() < PARTS {
            let needed = self.asked < goal;
            let left = self.size.saturating_sub(self.asked);
            let (len, room) = if needed {
                let flying: u64 = self.parts.iter().map(|part| u64::from(part.len)).sum();
                let mut len = at_most(goal - self.asked, largest);
                let full =
                    flying.saturating_add(u64::from(len)) > u64::from(ReadAhead::DEFAULT_LIMIT);
                if full && !self.parts.is_empty() {
                    return;
                }
                if in_order && len < LEAST {
                    // The same credit pays for more. By as much as the reader
                    // has come since the jump, so that this grows from nothing.
                    let more = (goal - self.from).min(u64::from(self.limit));
                    let longer = u64::from(len).saturating_add(more).min(left);
                    len = at_most(longer, LEAST.min(largest));
                }
                (len, self.source.room(len))
            } else {
                // The size of the calls, so that each finds a request of its
                // own, but no less than what one credit pays for and no more
                // than may be asked for at all.
                let usual = self.longest.max(LEAST).min(largest).min(self.limit);
                let grown = usual.max(self.grown().min(largest));
                let mut len = at_most(left, grown);
                if len == 0 || self.asked.saturating_add(u64::from(len)) > last {
                    return;
                }
                let mut room = self.source.room(len);
                // Room comes back a little at a time. Short requests would take
                // it before there is enough for a long one, so they are only
                // for when nothing is on its way.
                if room.is_none() && len > usual && self.parts.is_empty() {
                    len = usual;
                    room = self.source.room(len);
                }
                (len, room)
            };
            // A reader always has one request for what it waits for. Every
            // other one waits for room.
            if room.is_none() && !(needed && self.parts.is_empty()) {
                return;
            }
            let read = self.source.read(self.asked, len);
            let task = tokio::spawn(async move {
                let sent = Instant::now();
                let answered = read.await;
                drop(room);
                (answered, sent.elapsed())
            });
            self.parts.push_back(Part { len, task });
            self.asked = self.asked.saturating_add(u64::from(len));
        }
    }

    /// How long a request for bytes further on may be by now, in whole credits:
    /// a [`PARTS`]th of the run, so that the number of parts never keeps the
    /// window below it, and a quarter of the window, so that there are always
    /// some in flight.
    fn grown(&self) -> u32 {
        let parts = u64::try_from(PARTS).unwrap_or(u64::MAX);
        let len = at_most(self.run / parts, GROWN.min(self.reach / 4));
        len - len % LEAST
    }

    /// Puts the bytes of a request for `asked` behind those in hand.
    fn take(&mut self, bytes: S::Bytes, asked: u32) {
        let len = length(&bytes);
        if len > 0 {
            self.held.push_back(bytes);
        }
        if len < u64::from(asked) {
            // The file was cut since it was opened, and what was asked for
            // after this has no place any more.
            self.cut = true;
            self.parts.clear();
            let held: u64 = self.held.iter().map(length).sum();
            self.asked = self.base.saturating_add(held);
        }
    }

    /// The next `wanted` bytes, or all in hand when they are fewer.
    fn hand_out(&mut self, wanted: usize) -> Vec<u8> {
        let count = self.in_hand().min(wanted);
        let fits = |front: &mut S::Bytes| front.as_ref().len() == count;
        // One answer that is all there is to hand out goes as it came.
        let whole = if self.at == self.base {
            self.held.pop_front_if(fits)
        } else {
            None
        };
        let is_whole = whole.is_some();
        let bytes = whole.map_or_else(|| self.copied(count), Into::into);
        let count = length(&bytes);
        self.at = self.at.saturating_add(count);
        if is_whole {
            self.base = self.at;
        }
        self.let_go();
        if count > 0 {
            self.calls = self.calls.saturating_add(1);
        }
        // Enough for the longest requests. More would keep a reader that
        // begins to pass over most of the file from being noticed.
        let most = u64::from(self.limit).saturating_mul(8);
        self.run = self.run.saturating_add(count).min(most);
        bytes
    }

    /// The next `count` bytes in one piece, which stay in `held`.
    fn copied(&self, count: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(count);
        let mut used = self.used();
        for held in &self.held {
            let left = count - bytes.len();
            if left == 0 {
                break;
            }
            let held = held.as_ref().get(used..).unwrap_or_default();
            bytes.extend_from_slice(held.get(..left).unwrap_or(held));
            used = 0;
        }
        bytes
    }

    /// The time that what is read ahead is to cover: eight round trips and 50
    /// ms. A caller that waits for the network takes one window in each round
    /// trip, so the next one is up to eight times that. The shortest answer
    /// stands for the round trip, since the others waited for one another.
    fn span(&self) -> Duration {
        COVER.saturating_add(self.trip.unwrap_or_default().saturating_mul(TRIPS))
    }

    /// Begins to measure at the first call after a jump, and again after a
    /// pause, which says nothing about the pace before or after it.
    fn start_the_clock(&mut self) {
        let now = Instant::now();
        let paused = |last: Instant| now.duration_since(last) > self.span();
        if self.pace.is_none_or(|(_, last)| paused(last)) {
            self.pace = Some((now, now));
            self.taken = 0;
        }
    }

    /// Once a span has passed, reads ahead by what was taken in one.
    fn keep_pace(&mut self, count: u64) {
        let Some((since, last)) = &mut self.pace else {
            return;
        };
        let now = Instant::now();
        *last = now;
        let passed = now.duration_since(*since);
        self.taken = self.taken.saturating_add(count);
        let span = self.span();
        if passed < span {
            return;
        }
        let in_one = u128::from(self.taken).saturating_mul(span.as_nanos()) / passed.as_nanos();
        self.reach = u32::try_from(in_one)
            .unwrap_or(u32::MAX)
            .max(FLOOR)
            .min(self.limit);
        self.pace = Some((now, now));
        self.taken = 0;
    }
}

fn length(bytes: &impl AsRef<[u8]>) -> u64 {
    u64::try_from(bytes.as_ref().len()).unwrap_or(u64::MAX)
}

fn at_most(left: u64, most: u32) -> u32 {
    u32::try_from(left).unwrap_or(u32::MAX).min(most)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

    use super::*;

    const U: u32 = LEAST;
    const LARGEST: u32 = 4 * U;

    /// A request that waits for the test to answer it.
    struct Question {
        offset: u64,
        len: u32,
        reply: oneshot::Sender<Result<Vec<u8>, ShareError>>,
    }

    impl Question {
        fn asks(&self) -> (u64, u32) {
            (self.offset, self.len)
        }

        fn answer(self) {
            let bytes = content(self.offset, self.len);
            // A request that was let go of hears nothing.
            let _ = self.reply.send(Ok(bytes));
        }

        fn answer_with(self, answer: Result<Vec<u8>, ShareError>) {
            let _ = self.reply.send(answer);
        }
    }

    struct Near {
        asked: mpsc::UnboundedSender<Question>,
        lost: Arc<AtomicBool>,
        room: Arc<Semaphore>,
    }

    impl Ranges for Near {
        type Room = OwnedSemaphorePermit;
        type Bytes = Vec<u8>;

        fn alive(&self) -> Result<(), ShareError> {
            if self.lost.load(Ordering::SeqCst) {
                Err(ShareError::ConnectionLost)
            } else {
                Ok(())
            }
        }

        fn largest(&self) -> u32 {
            LARGEST
        }

        fn room(&self, len: u32) -> Option<OwnedSemaphorePermit> {
            let units = len.div_ceil(U);
            Arc::clone(&self.room).try_acquire_many_owned(units).ok()
        }

        fn read(
            &self,
            offset: u64,
            len: u32,
        ) -> impl Future<Output = Result<Vec<u8>, ShareError>> + Send + 'static {
            let asked = self.asked.clone();
            async move {
                let (reply, answer) = oneshot::channel();
                let question = Question { offset, len, reply };
                asked.send(question).map_err(|_| ShareError::Malformed)?;
                answer.await.map_err(|_| ShareError::Malformed)?
            }
        }
    }

    struct Far {
        asked: mpsc::UnboundedReceiver<Question>,
        lost: Arc<AtomicBool>,
        room: Arc<Semaphore>,
    }

    impl Far {
        async fn next(&mut self) -> Question {
            within(self.asked.recv()).await.expect("a request")
        }

        /// Makes the call, and answers every request until it returns.
        async fn serve(
            &mut self,
            window: &mut Window<Near>,
            offset: u64,
            len: u32,
        ) -> Result<Vec<u8>, ShareError> {
            let mut read = std::pin::pin!(window.read_at(offset, len));
            loop {
                tokio::select! {
                    biased;
                    read = &mut read => return read,
                    question = self.next() => question.answer(),
                }
            }
        }
    }

    /// Fails a test that would otherwise wait for ever.
    async fn within<T>(wait: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(60), wait)
            .await
            .expect("in time")
    }

    fn content(offset: u64, len: u32) -> Vec<u8> {
        (offset..offset + u64::from(len))
            .map(|at| (at % 251) as u8 ^ (at >> 16) as u8)
            .collect()
    }

    fn window(size: u64, ahead: ReadAhead) -> (Window<Near>, Far) {
        let (asked, asks) = mpsc::unbounded_channel();
        let lost = Arc::new(AtomicBool::new(false));
        let room = Arc::new(Semaphore::new(100));
        let near = Near {
            asked,
            lost: Arc::clone(&lost),
            room: Arc::clone(&room),
        };
        let mut window = Window::new(near, size);
        window.set_ahead(ahead);
        let far = Far {
            asked: asks,
            lost,
            room,
        };
        (window, far)
    }

    /// `count` units into the file.
    fn units(count: u64) -> u64 {
        count * u64::from(U)
    }

    /// A window that has read its first unit and holds nothing.
    async fn started(ahead: ReadAhead) -> (Window<Near>, Far) {
        let (mut window, mut far) = window(units(100), ahead);
        let first = far.serve(&mut window, 0, U).await;
        assert_eq!(first, Ok(content(0, U)));
        (window, far)
    }

    #[tokio::test]
    async fn the_first_call_and_one_elsewhere_ask_for_their_own_bytes() {
        let (mut window, mut far) = started(ReadAhead::default()).await;
        assert_eq!((window.parts.len(), window.asked), (0, units(1)));
        for offset in [units(50), 7, units(20) + 3, 7] {
            let read = async {
                let question = far.next().await;
                assert_eq!(question.asks(), (offset, 5000));
                question.answer();
            };
            let (read, ()) =
                within(async { tokio::join!(window.read_at(offset, 5000), read) }).await;
            assert_eq!(read, Ok(content(offset, 5000)));
            assert_eq!((window.parts.len(), window.held.len()), (0, 0));
        }
    }

    #[tokio::test]
    async fn calls_in_order_ask_ahead_for_as_much_as_was_read_up_to_the_limit() {
        let (mut window, mut far) = started(ReadAhead::Sequential { limit: 4 * U }).await;
        for (call, ahead) in (1..=9).zip([2, 3, 4, 4, 4, 4, 4, 4, 4]) {
            let offset = units(call);
            assert_eq!(
                far.serve(&mut window, offset, U).await,
                Ok(content(offset, U))
            );
            assert_eq!(window.parts.len(), ahead, "call {call}");
            assert_eq!(window.asked - window.at, units(ahead as u64));
        }
    }

    #[tokio::test]
    async fn calls_longer_than_the_limit_have_their_first_part_ahead() {
        let (mut window, mut far) = window(units(100), ReadAhead::Sequential { limit: U });
        for call in 0..5 {
            let offset = units(call * 3);
            let read = far.serve(&mut window, offset, 3 * U).await;
            assert!(read == Ok(content(offset, 3 * U)));
            let ahead = u64::from(call > 0);
            assert_eq!(window.asked - window.at, units(ahead), "call {call}");
        }
    }

    #[tokio::test]
    async fn a_whole_file_comes_in_order_and_nothing_past_its_end_is_asked_for() {
        let size = units(40) + 77;
        for len in [U, 3 * U + 5, 1000, 9 * U] {
            let (mut window, mut far) = window(size, ReadAhead::default());
            let mut all = Vec::new();
            loop {
                let read = far.serve(&mut window, all.len() as u64, len).await.unwrap();
                assert!(window.asked <= size);
                if read.is_empty() {
                    break;
                }
                all.extend_from_slice(&read);
            }
            assert!(all == content(0, u32::try_from(size).unwrap()), "{len}");
            assert_eq!((window.parts.len(), window.held.len()), (0, 0));
        }
    }

    #[tokio::test]
    async fn an_answer_a_call_takes_whole_is_handed_over_and_not_copied() {
        let (mut window, mut far) = window(units(100), ReadAhead::Exact);
        let bytes = content(0, U);
        let came = bytes.as_ptr();
        let (read, ()) = within(async {
            tokio::join!(window.read_at(0, U), async {
                far.next().await.answer_with(Ok(bytes));
            })
        })
        .await;
        assert_eq!(read.map(|read| read.as_ptr()), Ok(came));
    }

    #[tokio::test]
    async fn answers_out_of_order_are_handed_out_in_order() {
        let (mut window, mut far) = started(ReadAhead::default()).await;
        let (second, ()) = within(async {
            tokio::join!(window.read_at(units(1), U), async {
                let (needed, next) = (far.next().await, far.next().await);
                assert_eq!(needed.asks(), (units(1), U));
                assert_eq!(next.asks(), (units(2), U));
                next.answer();
                needed.answer();
            })
        })
        .await;
        assert_eq!(second, Ok(content(units(1), U)));
        let third = far.serve(&mut window, units(2), U).await;
        assert_eq!(third, Ok(content(units(2), U)));
    }

    #[tokio::test]
    async fn a_file_that_ends_early_gives_what_there_is_and_is_asked_again() {
        let (mut window, mut far) = started(ReadAhead::default()).await;
        let (second, later) = within(async {
            tokio::join!(window.read_at(units(1), U), async {
                let (needed, next) = (far.next().await, far.next().await);
                needed.answer();
                next.answer_with(Ok(content(units(2), 10)));
                far.next().await
            })
        })
        .await;
        assert_eq!(second, Ok(content(units(1), U)));
        // The rest of the file is gone, and with it what was asked for after.
        assert_eq!(window.read_at(units(2), 4).await, Ok(content(units(2), 4)));
        assert_eq!(
            window.read_at(units(2) + 4, U).await,
            Ok(content(units(2) + 4, 6))
        );
        let mut later = later;
        within(later.reply.closed()).await;
        let (again, ()) = within(async {
            tokio::join!(window.read_at(units(2) + 10, U), async {
                let question = far.next().await;
                assert_eq!(question.asks(), (units(2) + 10, U));
                question.answer_with(Ok(Vec::new()));
            })
        })
        .await;
        assert_eq!(again, Ok(Vec::new()));
        assert_eq!(window.parts.len(), 0);
    }

    #[tokio::test]
    async fn a_failure_ahead_is_the_answer_of_the_call_that_reaches_it_once() {
        let (mut window, mut far) = started(ReadAhead::default()).await;
        let (second, mut later) = within(async {
            tokio::join!(window.read_at(units(1), U), async {
                let (needed, next) = (far.next().await, far.next().await);
                next.answer_with(Err(ShareError::AccessDenied));
                needed.answer();
                far.next().await
            })
        })
        .await;
        assert_eq!(second, Ok(content(units(1), U)));
        assert_eq!(
            window.read_at(units(2), U).await,
            Err(ShareError::AccessDenied)
        );
        within(later.reply.closed()).await;
        let (again, ()) = within(async {
            tokio::join!(window.read_at(units(2), U), async {
                let question = far.next().await;
                assert_eq!(question.asks(), (units(2), U));
                question.answer();
            })
        })
        .await;
        assert_eq!(again, Ok(content(units(2), U)));
        assert_eq!(window.parts.len(), 0);
    }

    #[tokio::test]
    async fn a_dropped_call_loses_and_repeats_nothing() {
        let (mut window, mut far) = started(ReadAhead::Exact).await;
        let len = 2 * LARGEST;
        let last = {
            let mut read = std::pin::pin!(window.read_at(units(1), len));
            let last = tokio::select! {
                biased;
                _ = &mut read => panic!("nothing is answered yet"),
                last = async {
                    far.next().await.answer();
                    far.next().await
                } => last,
            };
            last
        };
        // Dropped with one part answered. Calls that are dropped at once find
        // it, and ask for nothing twice.
        within(async {
            while window.in_hand() == 0 {
                tokio::select! {
                    biased;
                    _ = window.read_at(units(1), len) => panic!("one part is missing"),
                    () = tokio::task::yield_now() => {}
                }
            }
        })
        .await;
        assert_eq!(last.asks(), (units(1) + u64::from(LARGEST), LARGEST));
        last.answer();
        let read = within(window.read_at(units(1), len)).await;
        assert!(read == Ok(content(units(1), len)));
        assert!(far.asked.is_empty());
        let next = far.serve(&mut window, units(1) + u64::from(len), 9).await;
        assert_eq!(next, Ok(content(units(1) + u64::from(len), 9)));
    }

    #[tokio::test]
    async fn requests_end_when_their_bytes_are_not_wanted() {
        for how in 0..4 {
            let (mut window, mut far) = started(ReadAhead::default()).await;
            let (second, mut ahead) = within(async {
                tokio::join!(window.read_at(units(1), U), async {
                    let (needed, ahead) = (far.next().await, far.next().await);
                    needed.answer();
                    ahead
                })
            })
            .await;
            assert_eq!(second, Ok(content(units(1), U)));
            assert!(!ahead.reply.is_closed());
            match how {
                0 => drop(window),
                1 => drop(within(window.stop()).await),
                2 => window.forget(),
                _ => {
                    let read = far.serve(&mut window, units(60), 10).await;
                    assert_eq!(read, Ok(content(units(60), 10)));
                }
            }
            if how == 1 {
                assert!(ahead.reply.is_closed(), "stopping waits for the tasks");
            }
            within(ahead.reply.closed()).await;
            // Whatever held room for a request let go of it.
            let _all = within(far.room.acquire_many(100)).await.unwrap();
        }
    }

    #[tokio::test]
    async fn without_room_a_reader_still_has_its_one_request() {
        let (mut window, mut far) = started(ReadAhead::default()).await;
        let taken = Arc::clone(&far.room).acquire_many_owned(100).await.unwrap();
        for call in 1..4 {
            let read = far.serve(&mut window, units(call), 2 * LARGEST).await;
            assert!(read == Ok(content(units(call), 2 * LARGEST)));
            assert_eq!(window.parts.len(), 0);
        }
        drop(taken);
        let at = window.at;
        assert_eq!(
            far.serve(&mut window, at, U).await,
            Ok(content(at, U)),
            "in order again"
        );
        assert!(!window.parts.is_empty());
    }

    #[tokio::test]
    async fn an_exact_reader_asks_for_nothing_more() {
        let (mut window, mut far) = started(ReadAhead::Exact).await;
        for call in 1..20 {
            let read = far.serve(&mut window, units(call), U).await;
            assert_eq!(read, Ok(content(units(call), U)));
            assert_eq!((window.parts.len(), window.asked), (0, units(call + 1)));
        }
    }

    #[tokio::test]
    async fn calls_of_mixed_lengths_take_less_than_one_request_each() {
        let (mut window, mut far) = window(units(40), ReadAhead::default());
        let (mut at, mut calls, mut requests) = (0, 0, 0);
        while at < units(40) {
            let len = [4, 1000, 16, 30_000][calls % 4];
            let mut read = std::pin::pin!(window.read_at(at, len));
            let bytes = loop {
                tokio::select! {
                    biased;
                    bytes = &mut read => break bytes.unwrap(),
                    question = far.next() => {
                        requests += 1;
                        question.answer();
                    }
                }
            };
            assert!(bytes == content(at, bytes.len() as u32));
            at += bytes.len() as u64;
            calls += 1;
        }
        assert!(requests < calls / 2, "{requests} requests, {calls} calls");
    }

    #[tokio::test]
    async fn a_lost_connection_answers_even_when_bytes_are_in_hand() {
        let (mut window, mut far) = started(ReadAhead::default()).await;
        let second = far.serve(&mut window, units(1), U).await;
        assert_eq!(second, Ok(content(units(1), U)));
        far.lost.store(true, Ordering::SeqCst);
        assert_eq!(
            window.read_at(units(2), U).await,
            Err(ShareError::ConnectionLost)
        );
        assert_eq!((window.parts.len(), window.held.len()), (0, 0));
    }

    /// Reads until the file has moved past the last answer, and says which
    /// requests that took.
    async fn asked_for(
        window: &mut Window<Near>,
        far: &mut Far,
        offset: u64,
        len: u32,
    ) -> Vec<(u64, u32)> {
        let mut asked = Vec::new();
        let read = {
            let mut read = std::pin::pin!(window.read_at(offset, len));
            loop {
                tokio::select! {
                    biased;
                    read = &mut read => break read,
                    question = far.next() => {
                        asked.push(question.asks());
                        question.answer();
                    }
                }
            }
        };
        assert!(read == Ok(content(offset, len)), "{len} from {offset}");
        // What was asked for on the way out.
        let mut waiting: usize = window.parts.len();
        while waiting > 0 && !window.parts.iter().all(|part| part.task.is_finished()) {
            if let Ok(question) = far.asked.try_recv() {
                asked.push(question.asks());
                question.answer();
                waiting -= 1;
            }
            tokio::task::yield_now().await;
        }
        asked
    }

    /// A window whose reader has gone through the first `count` units.
    async fn gone(count: u64, ahead: ReadAhead) -> (Window<Near>, Far) {
        let (mut window, mut far) = window(units(4000), ahead);
        for call in 0..count {
            asked_for(&mut window, &mut far, units(call), U).await;
        }
        (window, far)
    }

    #[tokio::test]
    async fn a_skip_inside_what_was_asked_for_keeps_what_comes_after() {
        let (mut window, mut far) = gone(5, ReadAhead::Sequential { limit: 8 * U }).await;
        // Five are used, and five ahead.
        assert_eq!((window.at, window.asked), (units(5), units(10)));
        let asked = asked_for(&mut window, &mut far, units(8) + 100, 1000).await;
        assert_eq!(asked, []);
        assert_eq!(
            (window.base, window.asked, window.held.len()),
            (units(8), units(10), 1)
        );
        // Three units and a little were passed over for nothing.
        assert_eq!(window.run, units(2) - 100 + 1000);
        // Back a little, inside the answer that is still in use.
        let asked = asked_for(&mut window, &mut far, units(8), 500).await;
        assert_eq!(asked, []);
        // To the byte after the last one that was asked for is one past it.
        let asked = asked_for(&mut window, &mut far, units(10) + NEAR + 1, 10).await;
        assert_eq!(asked, [(units(10) + NEAR + 1, 10)]);
        assert_eq!(
            (window.run, window.held.len(), window.parts.len()),
            (10, 0, 0)
        );
    }

    #[tokio::test]
    async fn a_skip_into_a_request_in_flight_waits_for_it_alone() {
        let (mut window, mut far) = started(ReadAhead::default()).await;
        let (second, mut passed) = within(async {
            tokio::join!(window.read_at(units(1), U), async {
                let (needed, ahead) = (far.next().await, far.next().await);
                needed.answer();
                ahead
            })
        })
        .await;
        assert_eq!(second, Ok(content(units(1), U)));
        let last = far.next().await;
        assert_eq!((passed.asks(), last.asks()), ((units(2), U), (units(3), U)));
        let offset = units(3) + 77;
        let (read, ()) = within(async {
            tokio::join!(window.read_at(offset, 1000), async {
                passed.reply.closed().await;
                last.answer();
            })
        })
        .await;
        assert_eq!(read, Ok(content(offset, 1000)));
    }

    #[tokio::test]
    async fn a_skip_past_the_new_end_of_a_file_finds_nothing() {
        let (mut window, mut far) = started(ReadAhead::default()).await;
        let (second, ()) = within(async {
            tokio::join!(window.read_at(units(1), U), async {
                let (needed, ahead) = (far.next().await, far.next().await);
                needed.answer();
                ahead.answer_with(Ok(content(units(2), 10)));
            })
        })
        .await;
        assert_eq!(second, Ok(content(units(1), U)));
        let read = window.read_at(units(2) + 11, 5).await;
        assert_eq!(read, Ok(Vec::new()));
        // And is asked again.
        let asked = asked_for(&mut window, &mut far, units(2) + 11, 5).await;
        assert_eq!(asked, [(units(2) + 11, 5)]);
    }

    #[tokio::test]
    async fn a_failure_in_flight_is_the_answer_of_a_skip_to_it_and_leaves_no_hole() {
        let (mut window, mut far) = started(ReadAhead::default()).await;
        let (second, ()) = within(async {
            tokio::join!(window.read_at(units(1), U), async {
                let (needed, ahead) = (far.next().await, far.next().await);
                needed.answer();
                ahead.answer_with(Err(ShareError::AccessDenied));
            })
        })
        .await;
        assert_eq!(second, Ok(content(units(1), U)));
        let offset = units(2) + 9;
        assert_eq!(
            window.read_at(offset, 5).await,
            Err(ShareError::AccessDenied)
        );
        let asked = asked_for(&mut window, &mut far, offset, 5).await;
        assert_eq!(asked, [(offset, 5)]);
    }

    #[tokio::test]
    async fn calls_with_short_gaps_share_requests_from_the_third_on() {
        let (mut window, mut far) = window(units(100), ReadAhead::default());
        let mut asked = Vec::new();
        for call in 0..30 {
            asked.push(asked_for(&mut window, &mut far, units(50) + call * 7000, 4000).await);
        }
        let at = units(50);
        assert_eq!(asked[0], [(at, 4000)]);
        assert_eq!(asked[1], [(at + 7000, 4000)]);
        // By as much again as the reader has come.
        assert_eq!(asked[2], [(at + 14_000, 4000 + 18_000)]);
        assert_eq!(asked[3], []);
        let all: Vec<_> = asked.concat();
        assert!(all.len() <= 8, "{all:?}");
        assert!(all.iter().all(|&(_, len)| len <= U));

        // A gap too long, or no read ahead, and each call has its own bytes.
        for (ahead, step) in [
            (ReadAhead::default(), 4000 + NEAR + 1),
            (ReadAhead::Exact, 7000),
        ] {
            let (mut window, mut far) = self::window(units(100), ahead);
            for call in 0..30 {
                let asked = asked_for(&mut window, &mut far, call * step, 4000).await;
                assert_eq!(asked, [(call * step, 4000)]);
            }
        }
    }

    #[tokio::test]
    async fn requests_grow_with_the_run_to_a_quarter_of_the_window() {
        let (mut window, mut far) = window(units(4000), ReadAhead::default());
        let (mut requests, mut last) = (Vec::new(), 0);
        for call in 0..2000 {
            for (offset, len) in asked_for(&mut window, &mut far, units(call), U).await {
                assert_eq!(offset, last, "no gap and nothing twice");
                last = offset + u64::from(len);
                requests.push(len);
            }
            assert!(window.asked - window.at <= u64::from(ReadAhead::DEFAULT_LIMIT));
        }
        // This server takes no more than four units at once.
        assert!(requests.is_sorted());
        assert_eq!(requests.last(), Some(&LARGEST));
        assert!(requests.len() < 620, "{}", requests.len());

        let len = |run, reach| {
            let (mut window, _far) = self::window(units(10), ReadAhead::default());
            (window.run, window.reach) = (run, reach);
            window.grown()
        };
        assert_eq!(len(units(63), 64 * U), U);
        assert_eq!(len(units(64), 64 * U), 2 * U);
        assert_eq!(len(units(64), 6 * U), U);
        assert_eq!(len(units(10_000), 64 * U), GROWN);
        assert_eq!(len(units(10_000), 256 * U), GROWN);
    }

    #[tokio::test]
    async fn a_long_request_waits_for_room_unless_nothing_is_on_its_way() {
        let (mut window, far) = window(units(4000), ReadAhead::default());
        (window.at, window.base, window.asked) = (units(64), units(64), units(64));
        (window.calls, window.run, window.longest) = (1, units(64), U);
        let asks = |window: &Window<Near>| {
            let parts = window.parts.iter().map(|part| part.len);
            parts.collect::<Vec<_>>()
        };
        let taken = Arc::clone(&far.room).acquire_many_owned(98).await;
        window.ask(units(64), true);
        assert_eq!(asks(&window), [2 * U]);
        window.forget();
        let _more = within(Arc::clone(&far.room).acquire_owned()).await;
        window.ask(units(64), true);
        assert_eq!(asks(&window), [U], "better than nothing");
        // The room of two short ones, taken by one.
        drop(taken);
        window.forget();
        let _rest = within(Arc::clone(&far.room).acquire_many_owned(96)).await;
        window.ask(units(64), true);
        assert_eq!(asks(&window), [2 * U], "and no short one with what is left");
    }

    /// The same numbers on every run.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, end: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % end
        }
    }

    #[tokio::test]
    async fn a_reader_with_no_order_has_only_its_own_bytes_asked_for() {
        let size = 1 << 40;
        let (mut window, mut far) = window(size, ReadAhead::default());
        let mut dice = Dice(0x5EED);
        for len in [4096, 5200, U] {
            for _ in 0..500 {
                let offset = dice.below(size - u64::from(U));
                let asked = asked_for(&mut window, &mut far, offset, len).await;
                assert_eq!(asked, [(offset, len)]);
                assert_eq!((window.held.len(), window.parts.len()), (0, 0));
            }
        }
    }

    /// What is held and asked for, which is all the memory a window takes.
    fn covered(window: &Window<Near>) -> u64 {
        let held: u64 = window.held.iter().map(length).sum();
        let parts: u64 = window.parts.iter().map(|part| u64::from(part.len)).sum();
        assert_eq!(window.base + held + parts, window.asked);
        assert!(window.base <= window.at && window.at <= window.asked);
        held + parts
    }

    /// Calls of every kind, answered late, out of order, with failures and
    /// dropped, against a plain copy of the file.
    #[tokio::test]
    async fn any_calls_bring_the_bytes_of_the_file_and_stay_inside_the_limit() {
        let size = units(24) + 1234;
        let file = content(0, u32::try_from(size).unwrap());
        for (seed, limit) in [0, 1000, U, 5 * U, 64 * U]
            .into_iter()
            .cycle()
            .enumerate()
            .take(40)
        {
            let mut dice = Dice(seed as u64 * 7919 + 1);
            let (mut window, mut far) = window(size, ReadAhead::Sequential { limit });
            let mut waiting: Vec<Question> = Vec::new();
            let mut at = 0;
            let (mut failures, mut dropped, mut kept) = (0, 0, 0);
            let mut plain = true;
            for _ in 0..400 {
                if at == size && dice.below(4) > 0 {
                    at = 0;
                }
                let len = [0, 10, 4096, 30_000, U, 3 * U + 5, 6 * U][dice.below(7) as usize];
                let offset = match dice.below(12) {
                    0 => dice.below(size + 100),
                    1 | 2 => at + dice.below(9000),
                    3 => at + dice.below(units(3)),
                    4 => at.saturating_sub(dice.below(9000)),
                    5 => size - dice.below(9000),
                    _ => at,
                };
                let patience = if dice.below(8) == 0 {
                    dice.below(6)
                } else {
                    u64::MAX
                };
                let read = {
                    let mut read = std::pin::pin!(window.read_at(offset, len));
                    let mut turns = 0;
                    within(async {
                        loop {
                            tokio::select! {
                                biased;
                                read = &mut read => break Some(read),
                                () = tokio::task::yield_now() => {}
                            }
                            if turns == patience {
                                break None;
                            }
                            turns += 1;
                            while let Ok(question) = far.asked.try_recv() {
                                waiting.push(question);
                            }
                            if !waiting.is_empty() {
                                let any = dice.below(waiting.len() as u64) as usize;
                                let question = waiting.swap_remove(any);
                                if dice.below(60) == 0 {
                                    question.answer_with(Err(ShareError::AccessDenied));
                                } else {
                                    question.answer();
                                }
                            }
                        }
                    })
                    .await
                };
                // What a dropped call asked for is there past the limit until
                // it is used, and a step back has what was used once more.
                plain &= read.is_some() && offset >= at;
                let start = offset.min(size) as usize;
                let end = (offset + u64::from(len)).min(size) as usize;
                match read {
                    Some(Ok(bytes)) => {
                        assert!(
                            bytes == file[start..end],
                            "{len} from {offset}, seed {seed}"
                        );
                        at = end as u64;
                        if len > 0 && start < end {
                            assert!(!plain || window.asked - window.at <= u64::from(limit));
                            kept += 1;
                        }
                    }
                    Some(Err(error)) => {
                        assert_eq!(error, ShareError::AccessDenied);
                        assert_eq!(covered(&window), 0);
                        failures += 1;
                    }
                    None => dropped += 1,
                }
                let most = u64::from(limit) + u64::from(len) + u64::from(LARGEST);
                // One that was dropped may have been longer.
                let most = most.max(u64::from(limit) + units(6) + u64::from(LARGEST));
                assert!(covered(&window) <= most, "seed {seed}");
                assert!(window.parts.len() <= PARTS);
                plain |= covered(&window) == 0;
            }
            assert!(kept > 150 && dropped > 0, "{kept} {dropped} {failures}");
        }
    }

    /// The start of a file, its end and its start again, then a short read
    /// every few KiB, as a reader makes that looks for the parts of a media
    /// file.
    #[tokio::test]
    async fn a_look_through_a_media_file_takes_few_requests() {
        const HEADERS: u64 = 200;
        let size = units(4000);
        let mut calls = vec![(0, U), (size - units(1), U), (0, U)];
        let mut at = size / 2;
        for header in 0..HEADERS {
            calls.push((at, 4096));
            at += 4096 + 1024 + header * 1237 % 6000;
        }
        let mut totals = Vec::new();
        for ahead in [ReadAhead::Exact, ReadAhead::default()] {
            let (mut window, mut far) = window(size, ahead);
            let mut asked = Vec::new();
            for &(offset, len) in &calls {
                asked.extend(asked_for(&mut window, &mut far, offset, len).await);
            }
            let bytes: u64 = asked.iter().map(|&(_, len)| u64::from(len)).sum();
            totals.push((asked.len(), bytes));
        }
        // Each call was a request of its own when any gap was a jump.
        assert_eq!(totals[0], (203, 3 * units(1) + HEADERS * 4096));
        let (requests, bytes) = totals[1];
        println!("{totals:?}, {} bytes apart", at - size / 2);
        assert!(requests <= 35, "{requests}");
        assert!(
            bytes <= 3 * units(1) + (at - size / 2) + units(1),
            "{bytes}"
        );
    }

    /// A server some way off, on a line that carries so many bytes a second.
    struct Line {
        trip: Duration,
        rate: u64,
        free: Arc<std::sync::Mutex<Instant>>,
        requests: Arc<std::sync::atomic::AtomicU64>,
    }

    impl Line {
        fn takes(&self, len: u32) -> Duration {
            Duration::from_nanos(u64::from(len) * 1_000_000_000 / self.rate)
        }
    }

    impl Ranges for Line {
        type Room = ();
        type Bytes = Vec<u8>;

        fn alive(&self) -> Result<(), ShareError> {
            Ok(())
        }

        fn largest(&self) -> u32 {
            8 * 1024 * 1024
        }

        fn room(&self, _len: u32) -> Option<()> {
            Some(())
        }

        fn read(
            &self,
            _offset: u64,
            len: u32,
        ) -> impl Future<Output = Result<Vec<u8>, ShareError>> + Send + 'static {
            self.requests.fetch_add(1, Ordering::SeqCst);
            let takes = self.takes(len);
            let mut free = self.free.lock().unwrap();
            *free = (*free).max(Instant::now() + self.trip) + takes;
            let there = *free;
            async move {
                tokio::time::sleep_until(there).await;
                Ok(vec![0; len as usize])
            }
        }
    }

    /// Reads for `time` in calls of one unit, each of which the caller spends
    /// `works` on. Returns the bytes a second of the later half, and the window.
    async fn paced(trip: Duration, rate: u64, limit: u32, works: Duration) -> (u64, Window<Line>) {
        let line = Line {
            trip,
            rate,
            free: Arc::new(std::sync::Mutex::new(Instant::now())),
            requests: Arc::default(),
        };
        let mut window = Window::new(line, u64::MAX / 2);
        window.set_ahead(ReadAhead::Sequential { limit });
        let (time, begun) = (Duration::from_secs(4), Instant::now());
        let mut half = None;
        while begun.elapsed() < time {
            assert_eq!(
                window.read_at(window.at, U).await.unwrap().len(),
                U as usize
            );
            assert!(window.asked - window.at <= u64::from(limit));
            if begun.elapsed() > time / 2 && half.is_none() {
                half = Some((window.at, Instant::now()));
            }
            if !works.is_zero() {
                tokio::time::sleep(works).await;
            }
        }
        let (at, since) = half.unwrap();
        let rate = u128::from(window.at - at) * 1_000_000_000 / since.elapsed().as_nanos();
        (rate as u64, window)
    }

    #[tokio::test(start_paused = true)]
    async fn the_window_covers_the_round_trips_there_are() {
        const GIGABIT: u64 = 118_000_000;
        const MIB: u32 = 1024 * 1024;
        let millis = |tenths: u64| Duration::from_micros(tenths * 100);
        // The most that is read ahead in the end, in MiB, and the megabytes a
        // second that come.
        for (tenths, limit, reach, rates) in [
            (2, 4 * MIB, 4..=4, 116..=118),
            (50, 4 * MIB, 4..=4, 116..=118),
            (600, 4 * MIB, 4..=4, 50..=70),
            // Less than the limit is enough nearby, and a far server gets it
            // all.
            (2, 16 * MIB, 5..=8, 116..=118),
            (50, 16 * MIB, 10..=13, 116..=118),
            (600, 16 * MIB, 16..=16, 112..=118),
        ] {
            let (rate, window) = paced(millis(tenths), GIGABIT, limit, Duration::ZERO).await;
            let at = format!("{tenths} tenths of a ms, {limit}: {rate}, {}", window.reach);
            println!("{at}");
            assert!(reach.contains(&(window.reach / MIB)), "{at}");
            assert!(rates.contains(&(rate / 1_000_000)), "{at}");
        }
        // A caller that plays what it reads, 6.5 MB a second, holds little.
        for tenths in [2, 50, 600] {
            let works = Duration::from_millis(10);
            let (rate, window) = paced(millis(tenths), GIGABIT, 16 * MIB, works).await;
            println!("{tenths}: {rate}, {}", window.reach);
            assert!((6_000_000..6_600_000).contains(&rate), "{tenths}: {rate}");
            assert!(window.reach <= 4 * MIB, "{tenths}: {}", window.reach);
            assert!(window.reach >= FLOOR);
        }
    }

    // With the clock stopped, so that no pace is measured.
    #[tokio::test(start_paused = true)]
    async fn no_more_requests_wait_than_there_are_parts() {
        let limit = ReadAhead::MOST;
        let (mut window, mut far) = window(units(100), ReadAhead::Sequential { limit });
        for call in 0..60 {
            let read = far.serve(&mut window, units(call), U).await;
            assert_eq!(read, Ok(content(units(call), U)));
            assert!(window.parts.len() <= PARTS);
        }
        assert_eq!(window.parts.len(), PARTS);
    }
}
