//! Reading a file in order with several requests in flight.
//!
//! A [`Window`] sits between a reader's calls and the requests that answer
//! them. A call for bytes that do not follow the last ones is answered with
//! requests for exactly those bytes. A call that carries on where the last one
//! ended also asks for what comes next, for as many bytes as were already read
//! in a row and never more than the limit. So a reader that stops or jumps has
//! caused at most as much unused reading as it had used.
//!
//! Only a call sends requests, and what they brought stays here until a call
//! takes it. Each request is a task of its own, aborted when its bytes are no
//! longer wanted: on a jump, after a failure, and when the window is dropped.

use std::collections::VecDeque;
use std::future::Future;

use tokio::task::JoinHandle;

use crate::error::ShareError;

/// The least a request for bytes further on asks for: what one credit pays
/// for.
const LEAST: u32 = 64 * 1024;
/// The most requests in flight or waiting to be taken.
const PARTS: usize = 32;

/// How far a [`ReadHandle`](crate::ReadHandle) reads ahead of its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAhead {
    /// Asks the server for the bytes of each call and no others.
    Exact,
    /// Reads ahead while the calls follow one another through the file, by as
    /// many bytes as were read in a row so far and at most `limit`. A `limit`
    /// over [`MOST`](Self::MOST) is taken as that. After a jump, only the
    /// bytes of each call are asked for until the calls are in order again.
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

/// One request. Dropping it ends its task.
struct Part<B> {
    len: u32,
    task: JoinHandle<Result<B, ShareError>>,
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
    /// Where the next byte to hand out is in the file.
    at: u64,
    /// Bytes from `at`, in the answers they came in and in the order of the
    /// file. The first `used` of the first answer are handed out already. None
    /// is empty.
    held: VecDeque<S::Bytes>,
    used: usize,
    /// The requests for what follows `held`, in the order of the file.
    parts: VecDeque<Part<S::Bytes>>,
    /// The end of the last part.
    asked: u64,
    /// The bytes handed out in a row since the last jump.
    run: u64,
    /// The longest call since the last jump.
    longest: u32,
    /// The file ended early, just after `held`.
    cut: bool,
}

impl<S: Ranges> Window<S> {
    pub(crate) fn new(source: S, size: u64) -> Self {
        Self {
            source,
            size,
            limit: ReadAhead::default().limit(),
            at: 0,
            held: VecDeque::new(),
            used: 0,
            parts: VecDeque::new(),
            asked: 0,
            run: 0,
            longest: 0,
            cut: false,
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
    }

    /// Lets go of what was asked for and not handed out.
    pub(crate) fn forget(&mut self) {
        self.parts.clear();
        self.held.clear();
        self.used = 0;
        self.asked = self.at;
        self.cut = false;
    }

    fn jump(&mut self, to: u64) {
        self.at = to;
        self.run = 0;
        self.longest = 0;
        self.forget();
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
        held.saturating_sub(self.used)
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
        if offset != self.at {
            self.jump(offset);
        }
        // Asking no further than the end saves the question that would only
        // find it.
        let left = u32::try_from(self.size.saturating_sub(offset)).unwrap_or(u32::MAX);
        let len = len.min(left);
        if len == 0 {
            return Ok(Vec::new());
        }
        self.longest = self.longest.max(len);
        let wanted = usize::try_from(len).unwrap_or(usize::MAX);
        let goal = offset.saturating_add(u64::from(len));
        let in_order = self.run > 0;
        while self.in_hand() < wanted && !self.cut {
            self.ask(goal, in_order);
            let Some(part) = self.parts.front_mut() else {
                // Not reached: `ask` leaves a part when bytes are missing.
                return Err(ShareError::Malformed);
            };
            // Only a runtime that is shutting down ends a task that is still
            // wanted.
            let landed = (&mut part.task)
                .await
                .unwrap_or(Err(ShareError::ConnectionLost));
            let asked = part.len;
            self.parts.pop_front();
            match landed {
                Ok(bytes) => self.take(bytes, asked),
                Err(error) => {
                    self.jump(offset);
                    return Err(error);
                }
            }
        }
        let bytes = self.hand_out(wanted);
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
            self.run.min(u64::from(self.limit))
        } else {
            0
        };
        let last = goal.saturating_add(ahead);
        while self.parts.len() < PARTS {
            let needed = self.asked < goal;
            let len = if needed {
                let flying: u64 = self.parts.iter().map(|part| u64::from(part.len)).sum();
                let len = at_most(goal - self.asked, largest);
                let full =
                    flying.saturating_add(u64::from(len)) > u64::from(ReadAhead::DEFAULT_LIMIT);
                if full && !self.parts.is_empty() {
                    return;
                }
                len
            } else {
                // The size of the calls, so that each finds a request of its
                // own, but no less than what one credit pays for and no more
                // than may be asked for at all.
                let len = at_most(
                    self.size.saturating_sub(self.asked),
                    self.longest.max(LEAST).min(largest).min(self.limit),
                );
                if len == 0 || self.asked.saturating_add(u64::from(len)) > last {
                    return;
                }
                len
            };
            let room = self.source.room(len);
            // A reader always has one request for what it waits for. Every
            // other one waits for room.
            if room.is_none() && !(needed && self.parts.is_empty()) {
                return;
            }
            let read = self.source.read(self.asked, len);
            let task = tokio::spawn(async move {
                let answered = read.await;
                drop(room);
                answered
            });
            self.parts.push_back(Part { len, task });
            self.asked = self.asked.saturating_add(u64::from(len));
        }
    }

    /// Puts the bytes of a request for `asked` behind those in hand.
    fn take(&mut self, bytes: S::Bytes, asked: u32) {
        let len = bytes.as_ref().len();
        if len < usize::try_from(asked).unwrap_or(usize::MAX) {
            // The file was cut since it was opened, and what was asked for
            // after this has no place any more.
            self.cut = true;
            self.parts.clear();
        }
        if len > 0 {
            self.held.push_back(bytes);
        }
    }

    /// The next `wanted` bytes, or all in hand when they are fewer.
    fn hand_out(&mut self, wanted: usize) -> Vec<u8> {
        let first = self.held.front().map_or(0, |bytes| bytes.as_ref().len());
        // One answer that is all there is to hand out goes as it came.
        let is_all = first == wanted || (first < wanted && self.held.len() == 1);
        let bytes = match self.held.pop_front_if(|_| self.used == 0 && is_all) {
            Some(answer) => answer.into(),
            None => self.copied(self.in_hand().min(wanted)),
        };
        let count = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.at = self.at.saturating_add(count);
        self.run = self.run.saturating_add(count);
        bytes
    }

    /// The next `count` bytes in one piece. Lets go of each answer that is
    /// used up.
    fn copied(&mut self, count: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(count);
        while let Some(front) = self.held.front() {
            let front = front.as_ref();
            let left = count.saturating_sub(bytes.len());
            if left == 0 {
                break;
            }
            let end = self.used.saturating_add(left).min(front.len());
            bytes.extend_from_slice(front.get(self.used..end).unwrap_or_default());
            if end == front.len() {
                self.held.pop_front();
                self.used = 0;
            } else {
                self.used = end;
            }
        }
        bytes
    }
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

        fn room(&self, _len: u32) -> Option<OwnedSemaphorePermit> {
            Arc::clone(&self.room).try_acquire_owned().ok()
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

    #[tokio::test]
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
