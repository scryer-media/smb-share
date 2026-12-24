//! Messages over the caller's stream: four bytes of header, then the message.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use smb2::Error;
use smb2::error::Result;
use smb2::msg::header::Header;
use smb2::msg::session_setup::{SessionFlags, SessionSetupResponse};
use smb2::pack::{ReadCursor, Unpack};
use smb2::transport::{TransportReceive, TransportSend};
use smb2::types::Command;
use smb2::types::status::NtStatus;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::dial::Stream;

/// The most the header's 24-bit length can say.
const HEADER_LIMIT: u32 = 0x00FF_FFFF;
/// The smallest cap taken. Below it the ordinary replies stop fitting.
const LEAST_CAP: u32 = 1024 * 1024;
/// Messages up to this size are sent together with their header, so a small
/// request is one packet.
const JOINED: usize = 64 * 1024;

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
    stream: Mutex<WriteHalf<Box<dyn Stream>>>,
    cap: u32,
}

pub(super) struct FrameReceiver {
    stream: Mutex<ReadHalf<Box<dyn Stream>>>,
    cap: u32,
    fault: FrameFault,
    answer: SessionAnswer,
}

pub(super) fn split(
    stream: Box<dyn Stream>,
    cap: u32,
) -> (FrameSender, FrameReceiver, FrameFault, SessionAnswer) {
    let (read, write) = tokio::io::split(stream);
    let fault = FrameFault::default();
    let answer = SessionAnswer::default();
    let sender = FrameSender {
        stream: Mutex::new(write),
        cap,
    };
    let receiver = FrameReceiver {
        stream: Mutex::new(read),
        cap,
        fault: fault.clone(),
        answer: answer.clone(),
    };
    (sender, receiver, fault, answer)
}

/// The header of a message, or `None` when it is over the cap.
fn header(len: usize, cap: u32) -> Option<[u8; 4]> {
    let len = u32::try_from(len).ok().filter(|len| *len <= cap)?;
    let [zero, high, middle, low] = len.to_be_bytes();
    (zero == 0).then_some([0, high, middle, low])
}

/// The length a header gives, or `None` when it is not a message's header or
/// is over the cap.
fn length(header: [u8; 4], cap: u32) -> Option<usize> {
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

#[async_trait]
impl TransportSend for FrameSender {
    async fn send(&self, data: &[u8]) -> Result<()> {
        // Refused before a byte goes out, so the stream stays in step.
        let header = header(data.len(), self.cap)
            .ok_or_else(|| Error::invalid_data("the request is over the frame cap"))?;
        let mut stream = self.stream.lock().await;
        let sent = if data.len() <= JOINED {
            let mut frame = Vec::with_capacity(header.len() + data.len());
            frame.extend_from_slice(&header);
            frame.extend_from_slice(data);
            stream.write_all(&frame).await
        } else {
            match stream.write_all(&header).await {
                Ok(()) => stream.write_all(data).await,
                Err(error) => Err(error),
            }
        };
        sent.map_err(|_| Error::Disconnected)?;
        stream.flush().await.map_err(|_| Error::Disconnected)
    }
}

#[async_trait]
impl TransportReceive for FrameReceiver {
    async fn receive(&self) -> Result<Vec<u8>> {
        let mut stream = self.stream.lock().await;
        let mut header = [0_u8; 4];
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
        let mut message = vec![0_u8; len];
        stream
            .read_exact(&mut message)
            .await
            .map_err(|_| Error::Disconnected)?;
        self.answer.see(&message);
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn the_cap_stays_inside_what_a_header_can_say() {
        assert_eq!(frame_cap(0), LEAST_CAP);
        assert_eq!(frame_cap(2 * LEAST_CAP), 2 * LEAST_CAP);
        assert_eq!(frame_cap(16 * 1024 * 1024), HEADER_LIMIT);
        assert_eq!(frame_cap(u32::MAX), HEADER_LIMIT);
    }
}
