//! Messages over the caller's stream: four bytes of header, then the message.

use std::io::IoSlice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use smb2::Error;
use smb2::error::Result;
use smb2::msg::header::Header;
use smb2::msg::session_setup::{SessionFlags, SessionSetupResponse};
use smb2::pack::{ReadCursor, Unpack};
use smb2::transport::{ReceiveProgress, SendProgress, TransportReceive, TransportSend};
use smb2::types::Command;
use smb2::types::status::NtStatus;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::dial::Halves;
#[cfg(test)]
use crate::dial::Stream;

/// The most the header's 24-bit length can say.
const HEADER_LIMIT: u32 = 0x00FF_FFFF;
/// The smallest cap taken. Below it the ordinary replies stop fitting.
const LEAST_CAP: u32 = 1024 * 1024;
/// How much of a message is copied behind its header for a stream that takes
/// one buffer at a time, so that the header is not written alone.
const JOINED: usize = 64 * 1024;
/// About how much of a message is offered to the stream at once.
///
/// The library counts what the stream takes, and gives up on a send when that
/// stops. Windows takes a write whole while its buffer has any room, which
/// would be one step and then a long nothing, so there a message is offered in
/// pieces. Everywhere else a socket takes what it has room for and says how
/// much that was, so offering all that is left moves the count by the same
/// bytes at the same times, with fewer calls.
const PIECE: usize = if cfg!(windows) {
    256 * 1024
} else {
    usize::MAX
};
/// Less than this is never left for a write of its own: it goes out with the
/// piece before it, which is then up to this much larger.
const TAIL: usize = 64 * 1024;
/// How long a header is.
const HEADER: usize = 4;

/// How an encrypted message begins.
const ENCRYPTED: &[u8] = b"\xFDSMB";

/// The cap on a frame, inside what the protocol can carry.
pub(super) fn frame_cap(asked: u32) -> u32 {
    asked.clamp(LEAST_CAP, HEADER_LIMIT)
}

/// Whether the server broke the framing. Once it has, the stream is out of
/// step and is not read again.
#[derive(Clone, Default)]
pub(super) struct FrameFault(Arc<AtomicBool>);

impl FrameFault {
    fn set(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub(super) fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// What the server said about the session when it accepted the sign-in, and
/// whether it encrypts. The library acts on both and does not pass them on.
#[derive(Clone, Default)]
pub(super) struct SessionAnswer(Arc<Seen>);

#[derive(Default)]
struct Seen {
    flags: OnceLock<SessionFlags>,
    encrypted: AtomicBool,
}

impl SessionAnswer {
    /// Looks at each message until the one that accepts the sign-in, and at
    /// the first bytes of those after it.
    fn see(&self, message: &[u8]) {
        if message.starts_with(ENCRYPTED) {
            self.0.encrypted.store(true, Ordering::Release);
        } else if self.0.flags.get().is_none()
            && let Some(flags) = accepted(message)
        {
            // Only the receiver sets it, one message at a time.
            let _ = self.0.flags.set(flags);
        }
    }

    pub(super) fn flags(&self) -> Option<SessionFlags> {
        self.0.flags.get().copied()
    }

    /// Whether any message came encrypted.
    pub(super) fn is_encrypted(&self) -> bool {
        self.0.encrypted.load(Ordering::Acquire)
    }
}

/// The session's flags, when the message accepts a sign-in. Any other message
/// is the library's to judge.
fn accepted(message: &[u8]) -> Option<SessionFlags> {
    let mut cursor = ReadCursor::new(message);
    let header = Header::unpack(&mut cursor).ok()?;
    if header.command != Command::SessionSetup || header.status != NtStatus::SUCCESS {
        return None;
    }
    let answer = SessionSetupResponse::unpack(&mut cursor).ok()?;
    Some(answer.session_flags)
}

pub(super) struct FrameSender {
    stream: Mutex<Box<dyn AsyncWrite + Send + Unpin>>,
    cap: u32,
    /// [`PIECE`], except in tests of what other systems do.
    piece: usize,
    progress: Arc<SendProgress>,
}

pub(super) struct FrameReceiver {
    stream: Mutex<Box<dyn AsyncRead + Send + Unpin>>,
    cap: u32,
    fault: FrameFault,
    answer: SessionAnswer,
    progress: Arc<ReceiveProgress>,
}

/// Says that a message is arriving until it is dropped, however that ends.
struct Arriving<'a>(&'a ReceiveProgress);

impl<'a> Arriving<'a> {
    fn new(progress: &'a ReceiveProgress, len: usize) -> Self {
        progress.begin_frame(len);
        Self(progress)
    }
}

impl Drop for Arriving<'_> {
    fn drop(&mut self) {
        self.0.end_frame();
    }
}

#[cfg(test)]
fn split(
    stream: Box<dyn Stream>,
    cap: u32,
) -> (FrameSender, FrameReceiver, FrameFault, SessionAnswer) {
    over(Halves::of(stream), cap)
}

pub(super) fn over(
    halves: Halves,
    cap: u32,
) -> (FrameSender, FrameReceiver, FrameFault, SessionAnswer) {
    let Halves { read, write } = halves;
    let fault = FrameFault::default();
    let answer = SessionAnswer::default();
    let sender = FrameSender {
        stream: Mutex::new(write),
        cap,
        piece: PIECE,
        progress: Arc::new(SendProgress::new()),
    };
    let receiver = FrameReceiver {
        stream: Mutex::new(read),
        cap,
        fault: fault.clone(),
        answer: answer.clone(),
        progress: Arc::new(ReceiveProgress::new()),
    };
    (sender, receiver, fault, answer)
}

/// The header of a message, or `None` when it is over the cap.
fn header(len: usize, cap: u32) -> Option<[u8; HEADER]> {
    let len = u32::try_from(len).ok().filter(|len| *len <= cap)?;
    let [zero, high, middle, low] = len.to_be_bytes();
    (zero == 0).then_some([0, high, middle, low])
}

/// The length a header gives, or `None` when it is not a message's header or
/// is over the cap.
fn length(header: [u8; HEADER], cap: u32) -> Option<usize> {
    let [kind, high, middle, low] = header;
    if kind != 0 {
        return None;
    }
    let len = u32::from_be_bytes([0, high, middle, low]);
    if len > cap {
        return None;
    }
    usize::try_from(len).ok()
}

/// What of a message to offer next: all of it when `piece` and a tail hold it,
/// and `piece` bytes otherwise. So no write but the last is offered less than
/// `piece`, and the last is offered at least a tail when others came before.
fn next_piece(rest: &[u8], piece: usize) -> &[u8] {
    if rest.len() < piece.saturating_add(TAIL) {
        rest
    } else {
        rest.get(..piece).unwrap_or(rest)
    }
}

impl FrameSender {
    /// Writes a message behind its header, and records what the stream took of
    /// the message as it takes it.
    ///
    /// A call that is dropped or fails can leave part of the message on the
    /// stream, which is no good after that. The library never sends on it
    /// again: only its writer task calls this, and whatever ends a send early
    /// ends the connection.
    async fn write(
        &self,
        stream: &mut (dyn AsyncWrite + Send + Unpin),
        header: [u8; HEADER],
        message: &[u8],
    ) -> Result<()> {
        let vectored = stream.is_write_vectored();
        // What goes out before `rest`: the header, and for a stream that takes
        // one buffer at a time the start of the message as well.
        let (joined, mut rest) = if vectored {
            (Vec::new(), message)
        } else {
            let (start, rest) = message.split_at(message.len().min(JOINED));
            ([&header, start].concat(), rest)
        };
        let mut lead: &[u8] = if vectored { &header } else { &joined };
        // How much of the header has not left yet.
        let mut uncounted = HEADER;
        while !(lead.is_empty() && rest.is_empty()) {
            let piece = next_piece(rest, self.piece);
            let written = if lead.is_empty() {
                stream.write(piece).await
            } else if vectored {
                let both = [IoSlice::new(lead), IoSlice::new(piece)];
                stream.write_vectored(&both).await
            } else {
                stream.write(lead).await
            };
            let taken = written.unwrap_or(0);
            if taken == 0 {
                return Err(Error::Disconnected);
            }
            // A write may end anywhere, inside the header too.
            let of_lead = taken.min(lead.len());
            lead = lead.get(of_lead..).unwrap_or_default();
            rest = rest.get(taken - of_lead..).unwrap_or_default();
            self.progress.record(taken.saturating_sub(uncounted));
            uncounted = uncounted.saturating_sub(taken);
        }
        Ok(())
    }
}

#[async_trait]
impl TransportSend for FrameSender {
    async fn send(&self, data: &[u8]) -> Result<()> {
        // Refused before a byte goes out, so the stream stays in step.
        let header = header(data.len(), self.cap)
            .ok_or_else(|| Error::invalid_data("the request is over the frame cap"))?;
        let mut stream = self.stream.lock().await;
        self.write(&mut **stream, header, data).await?;
        stream.flush().await.map_err(|_| Error::Disconnected)
    }

    fn send_progress(&self) -> Option<Arc<SendProgress>> {
        Some(Arc::clone(&self.progress))
    }
}

#[async_trait]
impl TransportReceive for FrameReceiver {
    async fn receive(&self) -> Result<Vec<u8>> {
        let mut stream = self.stream.lock().await;
        let mut header = [0_u8; HEADER];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|_| Error::Disconnected)?;
        let Some(len) = length(header, self.cap) else {
            self.fault.set();
            return Err(Error::invalid_data(
                "the reply is not a frame within the cap",
            ));
        };
        let _arriving = Arriving::new(&self.progress, len);
        let mut message = Vec::with_capacity(len);
        let mut rest = (&mut *stream).take(u64::try_from(len).unwrap_or(u64::MAX));
        while message.len() < len {
            // Reads into the room set aside, which is never filled first.
            let read = rest.read_buf(&mut message).await.unwrap_or(0);
            if read == 0 {
                return Err(Error::Disconnected);
            }
            self.progress.record(read);
        }
        self.answer.see(&message);
        Ok(message)
    }

    fn receive_progress(&self) -> Option<Arc<ReceiveProgress>> {
        Some(Arc::clone(&self.progress))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::pin::Pin;
    use std::sync::Mutex as StdMutex;
    use std::task::{Context, Poll};

    use tokio::io::ReadBuf;

    use super::*;
    use crate::engine::wire::convert::error;
    use crate::error::ShareError;

    const CAP: u32 = LEAST_CAP;

    /// A framed end and the raw far end of the same stream.
    fn pair() -> (
        FrameSender,
        FrameReceiver,
        FrameFault,
        tokio::io::DuplexStream,
    ) {
        let (near, far) = tokio::io::duplex(4 * LEAST_CAP as usize);
        let (sender, receiver, fault, _) = split(Box::new(near), CAP);
        (sender, receiver, fault, far)
    }

    #[tokio::test]
    async fn messages_of_every_size_arrive_whole() {
        let (near, far) = tokio::io::duplex(1000);
        let (sender, _keep, _, _) = split(Box::new(near), CAP);
        let (_keep, receiver, _, _) = split(Box::new(far), CAP);
        for size in [0, 1, JOINED, JOINED + 1, CAP as usize] {
            let message: Vec<u8> = (0_u8..=250).cycle().take(size).collect();
            let (sent, received) = tokio::join!(sender.send(&message), receiver.receive());
            sent.unwrap();
            assert_eq!(received.unwrap(), message);
        }
    }

    #[tokio::test]
    async fn an_oversize_request_is_refused_before_a_byte_is_sent() {
        let (sender, receiver, _, mut far) = pair();
        let refused = sender.send(&vec![0; CAP as usize + 1]).await.unwrap_err();
        assert_eq!(error(refused), ShareError::Malformed);
        drop((sender, receiver));
        let mut seen = Vec::new();
        far.read_to_end(&mut seen).await.unwrap();
        assert!(seen.is_empty());
    }

    #[tokio::test]
    async fn an_oversize_reply_is_refused_from_its_header() {
        let (_sender, receiver, fault, mut far) = pair();
        far.write_all(&(CAP + 1).to_be_bytes()).await.unwrap();
        let refused = receiver.receive().await.unwrap_err();
        assert_eq!(error(refused), ShareError::Malformed);
        assert!(fault.is_set());
    }

    #[tokio::test]
    async fn a_first_byte_other_than_zero_is_refused() {
        let (_sender, receiver, fault, mut far) = pair();
        far.write_all(&[0x85, 0, 0, 0]).await.unwrap();
        let refused = receiver.receive().await.unwrap_err();
        assert_eq!(error(refused), ShareError::Malformed);
        assert!(fault.is_set());
    }

    #[tokio::test]
    async fn a_stream_that_ends_early_is_a_lost_connection() {
        for part in [&[][..], &[0, 0], &[0, 0, 0, 4], &[0, 0, 0, 4, 1, 2, 3]] {
            let (_sender, receiver, fault, mut far) = pair();
            far.write_all(part).await.unwrap();
            drop(far);
            let lost = receiver.receive().await.unwrap_err();
            assert_eq!(error(lost), ShareError::ConnectionLost);
            assert!(!fault.is_set());
        }
    }

    /// The library waits longer for a message that is still leaving, so what
    /// has left is counted as it goes and not when it is all gone.
    #[tokio::test]
    async fn what_has_left_of_a_message_is_counted_as_it_goes() {
        const PIPE: usize = 1000;
        for size in [JOINED, JOINED + 1] {
            let (near, mut far) = tokio::io::duplex(PIPE);
            let (sender, _receiver, _, _) = split(Box::new(near), CAP);
            let progress = sender.send_progress().unwrap();
            let message = vec![7; size];
            let mut send = sender.send(&message);
            // The stream takes what it has room for, and the rest waits.
            let waits = std::future::poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx).is_pending()));
            assert!(waits.await);
            let left = progress.snapshot().bytes;
            assert_eq!(left, (PIPE - HEADER) as u64, "without the header");
            let mut seen = vec![0; HEADER + size];
            let (sent, read) = tokio::join!(send, far.read_exact(&mut seen));
            sent.unwrap();
            read.unwrap();
            assert_eq!(seen[HEADER..], message);
            assert_eq!(progress.snapshot().bytes, size as u64);
        }
    }

    #[tokio::test]
    async fn what_has_come_of_a_message_is_counted_until_it_ends() {
        for whole in [true, false] {
            let (_sender, receiver, _, mut far) = pair();
            let progress = receiver.receive_progress().unwrap();
            far.write_all(&[0, 0, 0, 4, 1, 2, 3]).await.unwrap();
            {
                let mut receive = receiver.receive();
                let waits =
                    std::future::poll_fn(|cx| Poll::Ready(receive.as_mut().poll(cx).is_pending()));
                assert!(waits.await);
                let frame = progress.snapshot().frame.expect("one is arriving");
                assert_eq!((frame.received, frame.len), (3, 4));
                if whole {
                    far.write_all(&[4]).await.unwrap();
                } else {
                    drop(far);
                }
                let received = receive.await.ok();
                assert_eq!(received, whole.then(|| vec![1, 2, 3, 4]));
            }
            assert!(progress.snapshot().frame.is_none());
        }
    }

    #[tokio::test]
    async fn a_stream_that_is_gone_takes_nothing_and_is_a_lost_connection() {
        for size in [1, JOINED + 1] {
            let (sender, _receiver, _, far) = pair();
            drop(far);
            let lost = sender.send(&vec![0; size]).await.unwrap_err();
            assert_eq!(error(lost), ShareError::ConnectionLost);
        }
    }

    /// What a [`Script`] stream was offered and took.
    #[derive(Default)]
    struct Taken {
        wire: Vec<u8>,
        /// The length of each write offered, and how much of it was taken.
        writes: Vec<(usize, usize)>,
    }

    /// A stream that takes as much of each write as it is told to.
    struct Script {
        taken: Arc<StdMutex<Taken>>,
        /// The most each write takes, in turn. The last one goes on for good.
        most: VecDeque<usize>,
        vectored: bool,
        /// Whether each write is made to wait once first.
        waits: bool,
        waited: bool,
    }

    impl AsyncRead for Script {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Script {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(buf)])
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            assert!(self.vectored || bufs.len() == 1, "one buffer at a time");
            if self.waits {
                self.waited = !self.waited;
                if self.waited {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            }
            let most = if self.most.len() > 1 {
                self.most.pop_front().unwrap()
            } else {
                self.most[0]
            };
            let offered = bufs.iter().map(|buf| buf.len()).sum();
            let count = most.min(offered);
            let mut taken = self.taken.lock().unwrap();
            let mut left = count;
            for buf in bufs {
                let step = left.min(buf.len());
                taken.wire.extend_from_slice(&buf[..step]);
                left -= step;
            }
            taken.writes.push((offered, count));
            Poll::Ready(Ok(count))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    const KIB: usize = 1024;
    /// What is offered at once on Windows, and elsewhere.
    const PIECES: [usize; 2] = [256 * KIB, usize::MAX];

    /// Sends `message` over a scripted stream, checks what arrived and what
    /// was counted, and returns the writes it took.
    async fn sent(
        message: &[u8],
        most: &[usize],
        [vectored, waits]: [bool; 2],
        piece: usize,
    ) -> Vec<(usize, usize)> {
        let taken = Arc::new(StdMutex::new(Taken::default()));
        let stream = Script {
            taken: Arc::clone(&taken),
            most: most.iter().copied().collect(),
            vectored,
            waits,
            waited: false,
        };
        let (mut sender, _receiver, _, _) = split(Box::new(stream), HEADER_LIMIT);
        sender.piece = piece;
        sender.send(message).await.unwrap();
        let taken = std::mem::take(&mut *taken.lock().unwrap());
        let len = u32::try_from(message.len()).unwrap();
        let (header, body) = taken.wire.split_at(HEADER);
        // Compared without printing megabytes when they differ.
        assert_eq!(header, len.to_be_bytes());
        assert!(body == message, "{len} bytes, {most:?}");
        let counted = sender.progress.snapshot().bytes;
        assert_eq!(counted, u64::from(len), "the message without its header");
        taken.writes
    }

    fn message(size: usize) -> Vec<u8> {
        // 251 is prime, so no two places a write can end at look alike.
        (0_u8..=250).cycle().take(size).collect()
    }

    #[tokio::test]
    async fn the_wire_has_the_header_and_the_message_however_writes_end() {
        const SIZES: [usize; 12] = [
            0,
            1,
            JOINED - 1,
            JOINED,
            JOINED + 1,
            256 * KIB - 1,
            256 * KIB,
            256 * KIB + 1,
            256 * KIB + TAIL - 1,
            256 * KIB + TAIL,
            512 * KIB + 112,
            HEADER_LIMIT as usize,
        ];
        // How much each write takes. The first few end inside the header, on
        // its end, and just past it.
        const ENDS: [&[usize]; 8] = [
            &[usize::MAX],
            &[1, usize::MAX],
            &[3, 1, usize::MAX],
            &[2, usize::MAX],
            &[HEADER, usize::MAX],
            &[HEADER + 1, usize::MAX],
            &[JOINED + HEADER, 1, usize::MAX],
            &[128 * KIB + 7],
        ];
        for size in SIZES {
            let message = message(size);
            for most in ENDS {
                for how in [[true, true], [true, false], [false, true], [false, false]] {
                    for piece in PIECES {
                        sent(&message, most, how, piece).await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn a_stream_that_takes_one_byte_at_a_time_gets_every_byte() {
        for size in [0, 1, 1000] {
            for vectored in [true, false] {
                let writes = sent(&message(size), &[1], [vectored, true], PIECE).await;
                assert_eq!(writes.len(), HEADER + size);
            }
        }
    }

    #[tokio::test]
    async fn the_wire_is_the_same_for_any_sizes_and_any_ends() {
        // Fixed, so a failure comes again.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut below = |limit: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % limit as u64).unwrap()
        };
        for _ in 0..500 {
            let kind = below(3);
            let size = below([8, 70 * KIB, 700 * KIB][kind]);
            let mut most: Vec<usize> = (0..below(40))
                .map(|_| {
                    let kind = below(3);
                    1 + below([6, 5000, 300 * KIB][kind])
                })
                .collect();
            most.push(1 + below(400 * KIB) + size / 100);
            let how = [below(2) == 0, below(2) == 0];
            sent(&message(size), &most, how, PIECES[below(2)]).await;
        }
    }

    /// An upload's usual request is 512 KiB and a little. It used to take a
    /// write for the header, two for the data and one for the last few bytes.
    #[tokio::test]
    async fn a_message_takes_no_more_writes_than_it_needs() {
        let upload = 512 * KIB + 112;
        let writes = async |size, vectored, piece| -> Vec<usize> {
            let writes = sent(&message(size), &[usize::MAX], [vectored, false], piece).await;
            writes.into_iter().map(|(_, count)| count).collect()
        };
        let [pieces, whole] = PIECES;
        assert_eq!(writes(upload, true, whole).await, [HEADER + upload]);
        assert_eq!(
            writes(upload, true, pieces).await,
            [HEADER + pieces, upload - pieces]
        );
        assert_eq!(
            writes(upload, false, whole).await,
            [HEADER + JOINED, upload - JOINED]
        );
        for vectored in [true, false] {
            for piece in PIECES {
                for size in [0, 1, JOINED] {
                    assert_eq!(writes(size, vectored, piece).await, [HEADER + size]);
                }
            }
        }
        // No piece is larger than one and a tail, and none is a scrap.
        for size in (0..2000 * KIB).step_by(61 * KIB) {
            let writes = writes(size, true, pieces).await;
            for (at, count) in writes.iter().enumerate() {
                assert!(*count < HEADER + pieces + TAIL);
                assert!(at == 0 || *count >= TAIL, "{size} bytes: {writes:?}");
            }
        }
    }

    /// The library gives a message that is still leaving more time, and tells
    /// by the count. Each write the stream takes moves it, whatever part.
    #[tokio::test]
    async fn the_count_moves_with_every_write_the_stream_takes() {
        const STEP: usize = 100 * KIB;
        let size = 1000 * KIB;
        for vectored in [true, false] {
            for piece in PIECES {
                let (near, mut far) = tokio::io::duplex(STEP);
                let stream = Vectored(near, vectored);
                let (mut sender, _receiver, _, _) = split(Box::new(stream), CAP);
                sender.piece = piece;
                let progress = sender.send_progress().unwrap();
                let message = message(size);
                let mut send = sender.send(&message);
                let mut seen = 0;
                loop {
                    // Until the stream has no more room.
                    let ended =
                        std::future::poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx).is_ready()));
                    let ended = ended.await;
                    let left = (HEADER + size).min(seen + STEP);
                    assert_eq!(progress.snapshot().bytes, (left - HEADER) as u64);
                    if ended {
                        break;
                    }
                    seen += far.read(&mut vec![0; STEP]).await.unwrap();
                }
            }
        }
    }

    /// Another stream that says whether it takes several buffers at once.
    struct Vectored<S>(S, bool);

    impl<S: AsyncRead + Unpin> AsyncRead for Vectored<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Vectored<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
        }

        fn is_write_vectored(&self) -> bool {
            self.1
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[test]
    fn the_cap_stays_inside_what_a_header_can_say() {
        assert_eq!(frame_cap(0), LEAST_CAP);
        assert_eq!(frame_cap(2 * LEAST_CAP), 2 * LEAST_CAP);
        assert_eq!(frame_cap(16 * 1024 * 1024), HEADER_LIMIT);
        assert_eq!(frame_cap(u32::MAX), HEADER_LIMIT);
    }

    /// Why a slow link shows far more writes than messages: each write is
    /// offered all that is left, and the stream says how much of it it took.
    #[tokio::test]
    async fn the_room_in_the_stream_decides_how_many_writes_a_message_takes() {
        const ROOM: usize = 40 * KIB;
        let size = 512 * KIB + 112;
        let writes = sent(&message(size), &[ROOM], [true, true], usize::MAX).await;
        assert_eq!(writes.len(), (HEADER + size).div_ceil(ROOM));
        let mut left = HEADER + size;
        for (offered, taken) in writes {
            assert_eq!((offered, taken), (left, left.min(ROOM)));
            left -= taken;
        }
        assert_eq!(left, 0);
    }

    /// The failure bound of the tests that hold a thread.
    const LONG: std::time::Duration = std::time::Duration::from_secs(60);

    /// Half a stream whose first call holds its thread until it is let go, as
    /// one that copies a lot does.
    struct Held {
        entered: std::sync::mpsc::Sender<()>,
        go: std::sync::mpsc::Receiver<()>,
        held: bool,
    }

    impl Held {
        /// The half, what says that a call is in it, and what lets it go.
        fn new() -> (
            Self,
            std::sync::mpsc::Receiver<()>,
            std::sync::mpsc::Sender<()>,
        ) {
            let (entered, is_in) = std::sync::mpsc::channel();
            let (let_go, go) = std::sync::mpsc::channel();
            let held = Self {
                entered,
                go,
                held: false,
            };
            (held, is_in, let_go)
        }

        fn hold(&mut self) {
            if !std::mem::replace(&mut self.held, true) {
                self.entered.send(()).unwrap();
                self.go.recv_timeout(LONG).expect("the other half is done");
            }
        }
    }

    impl AsyncRead for Held {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.hold();
            // A message of no bytes.
            buf.put_slice(&[0; HEADER]);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Held {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.hold();
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Runs a call to its end on a thread of its own.
    fn alone<T: Send + 'static>(
        call: impl Future<Output = T> + Send + 'static,
    ) -> std::sync::mpsc::Receiver<T> {
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            // Nobody listens any more once the test has failed.
            let _ = done.send(runtime.block_on(call));
        });
        answer
    }

    #[test]
    fn a_read_that_takes_its_time_does_not_hold_up_a_write() {
        let (read, is_in, let_go) = Held::new();
        let halves = Halves {
            read: Box::new(read),
            write: Box::new(tokio::io::sink()),
        };
        let (sender, receiver, _, _) = over(halves, CAP);
        let received = alone(async move { receiver.receive().await });
        is_in.recv_timeout(LONG).expect("the read is under way");
        let sent = alone(async move { sender.send(&message(600 * KIB)).await });
        // The read is still in the stream, and stays until this has ended.
        sent.recv_timeout(LONG).expect("the write ends").unwrap();
        let_go.send(()).unwrap();
        assert!(received.recv_timeout(LONG).unwrap().unwrap().is_empty());
    }

    #[test]
    fn a_write_that_takes_its_time_does_not_hold_up_a_read() {
        let (write, is_in, let_go) = Held::new();
        let halves = Halves {
            read: Box::new(&[0, 0, 0, 3, 1, 2, 3][..]),
            write: Box::new(write),
        };
        let (sender, receiver, _, _) = over(halves, CAP);
        let sent = alone(async move { sender.send(&message(600 * KIB)).await });
        is_in.recv_timeout(LONG).expect("the write is under way");
        let received = alone(async move { receiver.receive().await });
        let message = received.recv_timeout(LONG).expect("the read ends");
        assert_eq!(message.unwrap(), [1, 2, 3]);
        let_go.send(()).unwrap();
        sent.recv_timeout(LONG).unwrap().unwrap();
    }
}
