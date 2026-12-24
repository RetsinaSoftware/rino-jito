//! Incremental, bounded reader of the frames the validator sends.
//!
//! It hands out exactly the bytes the current frame still needs, so a read
//! never takes bytes of the next frame (or the file descriptors attached to
//! them). The header is checked with [`parse_header`] before any payload is
//! allocated, and a kind the caller does not expect at this point, or one
//! the validator never sends, is refused right there: what a peer can make
//! the runner allocate is the bounded size of an expected validator frame
//! (a Welcome may carry fields of a later minor, up to its cap).
//!
//! A reader of a live session ([`FrameReader::skipping`]) also skips an
//! optional notice of a kind this build does not know (design 28.7): its
//! payload, at most 4096 bytes, is read into a buffer that is dropped
//! without a look, and the next frame follows.

use mev_api::control::{
    AnyHead, ControlError, FRAME_HEADER_BYTES, FrameHead, FrameKind, Peer, parse_any_header,
    parse_header,
};

/// Why the bytes received are not an acceptable frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The header is not a valid control-frame header.
    Header(ControlError),
    /// A frame only the runner sends.
    WrongSender(FrameKind),
    /// A validator frame that does not belong here (a second Welcome, a
    /// Detach during the handshake, ...).
    Unexpected(FrameKind),
    /// More bytes were reported than were asked for.
    Overrun,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Header(error) => write!(f, "bad header: {error:?}"),
            Self::WrongSender(kind) => write!(f, "{kind:?} is a runner frame"),
            Self::Unexpected(kind) => write!(f, "unexpected {kind:?}"),
            Self::Overrun => write!(f, "read past the frame"),
        }
    }
}

/// One complete frame: its validated header and exactly its payload.
pub type RawFrame = (FrameHead, Vec<u8>);

pub struct FrameReader {
    expected: &'static [FrameKind],
    /// Optional notices of unknown kinds are skipped, not refused.
    skip_optional: bool,
    header: [u8; FRAME_HEADER_BYTES],
    /// Bytes of the current frame received so far, header included.
    have: usize,
    /// Set once the header is complete and accepted: the payload, with the
    /// validated head of a frame to hand out, or none for one to skip.
    body: Option<(Option<FrameHead>, Vec<u8>)>,
    /// When the first byte of the current frame arrived.
    started_ns: Option<u64>,
    /// Optional notices skipped so far.
    skipped: u64,
}

impl FrameReader {
    /// A reader that accepts only `expected` kinds, all sent by the
    /// validator. For the handshake: nothing is skipped.
    pub fn new(expected: &'static [FrameKind]) -> Self {
        Self {
            expected,
            skip_optional: false,
            header: [0; FRAME_HEADER_BYTES],
            have: 0,
            body: None,
            started_ns: None,
            skipped: 0,
        }
    }

    /// [`Self::new`] for a live session: an optional notice of a kind this
    /// build does not know is skipped (design 28.7).
    pub fn skipping(expected: &'static [FrameKind]) -> Self {
        Self {
            skip_optional: true,
            ..Self::new(expected)
        }
    }

    /// Optional notices of unknown kinds skipped so far.
    #[cfg(test)]
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// Whether part of a frame has been received and the rest is pending.
    pub fn in_frame(&self) -> bool {
        self.have != 0
    }

    /// When the first byte of the pending frame arrived.
    pub fn started_ns(&self) -> Option<u64> {
        self.started_ns
    }

    /// Where the next read goes: never more than the current frame still
    /// needs, never empty.
    pub fn buffer(&mut self) -> &mut [u8] {
        match &mut self.body {
            Some((_, payload)) => {
                let at = self.have.saturating_sub(FRAME_HEADER_BYTES);
                payload.get_mut(at..).unwrap_or_default()
            }
            None => self.header.get_mut(self.have..).unwrap_or_default(),
        }
    }

    fn reset(&mut self) {
        self.have = 0;
        self.body = None;
        self.started_ns = None;
    }

    /// Accounts for `n` bytes just read into [`FrameReader::buffer`].
    /// Returns the frame when it is complete; a skipped notice returns
    /// nothing when it is. After an error the reader is
    /// reset; the caller is expected to end the session.
    pub fn advance(&mut self, n: usize, now_ns: u64) -> Result<Option<RawFrame>, FrameError> {
        if n == 0 {
            return Ok(None);
        }
        if n > self.buffer().len() {
            self.reset();
            return Err(FrameError::Overrun);
        }
        if self.have == 0 {
            self.started_ns = Some(now_ns);
        }
        self.have = self.have.saturating_add(n);
        if self.body.is_none() {
            if self.have < FRAME_HEADER_BYTES {
                return Ok(None);
            }
            let (head, payload_len) = match self.accept_header() {
                Ok(accepted) => accepted,
                Err(error) => {
                    self.reset();
                    return Err(error);
                }
            };
            self.body = Some((head, vec![0; payload_len]));
        }
        let total = match &self.body {
            Some((_, payload)) => FRAME_HEADER_BYTES.saturating_add(payload.len()),
            None => return Ok(None),
        };
        if self.have < total {
            return Ok(None);
        }
        let frame = self.body.take();
        self.reset();
        Ok(match frame {
            Some((Some(head), payload)) => Some((head, payload)),
            // A skipped notice: its bytes go unread.
            Some((None, _)) => {
                self.skipped = self.skipped.saturating_add(1);
                None
            }
            None => None,
        })
    }

    /// The head of a frame to hand out, or none for a notice to skip, with
    /// the payload length either announces.
    fn accept_header(&self) -> Result<(Option<FrameHead>, usize), FrameError> {
        let head = if self.skip_optional {
            match parse_any_header(&self.header).map_err(FrameError::Header)? {
                AnyHead::Known(head) => head,
                AnyHead::Skip { payload_len, .. } => return Ok((None, payload_len)),
            }
        } else {
            parse_header(&self.header).map_err(FrameError::Header)?
        };
        let kind = head.kind();
        if kind.sender() != Peer::Validator {
            return Err(FrameError::WrongSender(kind));
        }
        if !self.expected.contains(&kind) {
            return Err(FrameError::Unexpected(kind));
        }
        Ok((Some(head), head.payload_len()))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use {
        super::*,
        mev_api::control::{
            Detach, DetachReason, Frame, Goodbye, MAX_FRAME_BYTES, Reject, RejectCode,
        },
    };

    const SESSION: &[FrameKind] = &[FrameKind::Detach];
    const HANDSHAKE: &[FrameKind] = &[FrameKind::Welcome, FrameKind::Reject];

    fn detach_bytes() -> Vec<u8> {
        let mut out = vec![0; Detach::FRAME_BYTES];
        let len = Detach::new(DetachReason::Replaced)
            .encode_frame(&mut out)
            .unwrap();
        out.truncate(len);
        out
    }

    fn header(total: u32, kind: u32) -> Vec<u8> {
        let mut out = total.to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out
    }

    /// Feeds `bytes` in chunks of at most `chunk`, never more than the
    /// reader asks for.
    fn feed(
        reader: &mut FrameReader,
        mut bytes: &[u8],
        chunk: usize,
    ) -> Vec<Result<Option<RawFrame>, FrameError>> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let buffer = reader.buffer();
            let n = buffer.len().min(chunk).min(bytes.len());
            buffer[..n].copy_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            let step = reader.advance(n, 7);
            let stop = step.is_err();
            out.push(step);
            if stop {
                break;
            }
        }
        out
    }

    #[test]
    fn byte_by_byte_and_whole_frames() {
        for chunk in [1, 3, 8, 64] {
            let mut reader = FrameReader::new(SESSION);
            let mut bytes = detach_bytes();
            bytes.extend(detach_bytes());
            let frames: Vec<_> = feed(&mut reader, &bytes, chunk)
                .into_iter()
                .filter_map(|step| step.unwrap())
                .collect();
            assert_eq!(frames.len(), 2, "chunk {chunk}");
            for (head, payload) in frames {
                let Ok(Frame::Detach(detach)) = Frame::parse_payload(head, &payload) else {
                    panic!("not a Detach");
                };
                assert_eq!(detach.reason(), Some(DetachReason::Replaced));
            }
            assert!(!reader.in_frame());
        }
    }

    #[test]
    fn partial_frame_is_reported_with_its_start() {
        let mut reader = FrameReader::new(SESSION);
        let bytes = detach_bytes();
        let steps = feed(&mut reader, &bytes[..5], 64);
        assert!(steps.iter().all(|step| matches!(step, Ok(None))));
        assert!(reader.in_frame());
        assert_eq!(reader.started_ns(), Some(7));
        // The reader never asks for more than the frame still needs.
        assert_eq!(reader.buffer().len(), 3);
        let steps = feed(&mut reader, &bytes[5..10], 64);
        assert!(steps.iter().all(|step| matches!(step, Ok(None))));
        assert_eq!(reader.buffer().len(), bytes.len() - 10);
    }

    #[test]
    fn bad_headers_are_refused_before_allocation() {
        let cases = [
            (
                header(MAX_FRAME_BYTES + 1, 6),
                FrameError::Header(ControlError::Oversize),
            ),
            (
                header(16, 99),
                FrameError::Header(ControlError::UnknownKind),
            ),
            (header(4, 6), FrameError::Header(ControlError::Length)),
            (header(17, 6), FrameError::Header(ControlError::Length)),
            // A runner frame coming from the validator.
            (header(16, 5), FrameError::WrongSender(FrameKind::Goodbye)),
            (
                header(8 + 32, 4),
                FrameError::WrongSender(FrameKind::Subscribe),
            ),
            // A Hello of the wrong length fails on its length first.
            (header(16, 1), FrameError::Header(ControlError::Length)),
            // A validator frame out of place.
            (header(16, 3), FrameError::Unexpected(FrameKind::Reject)),
            (header(224, 2), FrameError::Unexpected(FrameKind::Welcome)),
        ];
        for (bytes, error) in cases {
            let mut reader = FrameReader::new(SESSION);
            let steps = feed(&mut reader, &bytes, 8);
            assert_eq!(steps.last(), Some(&Err(error)), "{bytes:?}");
            assert!(!reader.in_frame());
        }
        // The handshake accepts Reject but not Detach.
        let mut reject = vec![0; Reject::FRAME_BYTES];
        Reject::new(RejectCode::RateLimit)
            .encode_frame(&mut reject)
            .unwrap();
        let mut reader = FrameReader::new(HANDSHAKE);
        assert!(matches!(
            feed(&mut reader, &reject, 64).last(),
            Some(Ok(Some(_)))
        ));
        let mut reader = FrameReader::new(HANDSHAKE);
        assert_eq!(
            feed(&mut reader, &detach_bytes(), 64).last(),
            Some(&Err(FrameError::Unexpected(FrameKind::Detach)))
        );
        // Goodbye is a runner frame even though it has the Detach size.
        let mut goodbye = vec![0; Goodbye::FRAME_BYTES];
        Goodbye { generation: 1 }
            .encode_frame(&mut goodbye)
            .unwrap();
        let mut reader = FrameReader::new(SESSION);
        assert_eq!(
            feed(&mut reader, &goodbye, 64).last(),
            Some(&Err(FrameError::WrongSender(FrameKind::Goodbye)))
        );
    }

    #[test]
    fn over_reporting_is_an_error() {
        let mut reader = FrameReader::new(SESSION);
        assert_eq!(reader.advance(9, 1), Err(FrameError::Overrun));
        assert!(!reader.in_frame());
        assert_eq!(reader.advance(0, 1), Ok(None));
        assert!(!reader.in_frame());
    }
    /// Design 28.7 rule 3. A reader of a live session skips an optional
    /// notice of a kind it does not know, however it is cut up, and hands
    /// out the frames around it; the handshake reader skips nothing; and
    /// neither skips an unknown kind without the optional bit or a notice
    /// above its cap.
    #[test]
    fn a_live_session_skips_an_unknown_optional_notice_only() {
        use mev_api::control::{MAX_OPTIONAL_PAYLOAD_BYTES, OPTIONAL_KIND_BIT};

        let notice = |payload: usize| {
            let mut bytes = header(payload as u32 + 8, OPTIONAL_KIND_BIT | 0x33);
            bytes.extend(std::iter::repeat_n(0xC7, payload));
            bytes
        };
        for payload in [0, 1, 24, MAX_OPTIONAL_PAYLOAD_BYTES] {
            for chunk in [1, 5, 64, 8192] {
                let mut bytes = detach_bytes();
                bytes.extend(notice(payload));
                bytes.extend(notice(payload));
                bytes.extend(detach_bytes());
                let mut reader = FrameReader::skipping(SESSION);
                let frames: Vec<_> = feed(&mut reader, &bytes, chunk)
                    .into_iter()
                    .filter_map(|step| step.unwrap())
                    .collect();
                assert_eq!(frames.len(), 2, "payload {payload} chunk {chunk}");
                for (head, body) in frames {
                    assert_eq!(head.kind(), FrameKind::Detach);
                    assert!(matches!(
                        Frame::parse_payload(head, &body),
                        Ok(Frame::Detach(_))
                    ));
                }
                assert_eq!(reader.skipped(), 2);
                assert!(!reader.in_frame());
            }
            // The handshake reader refuses the same bytes at the header.
            let mut reader = FrameReader::new(HANDSHAKE);
            assert_eq!(
                feed(&mut reader, &notice(payload), 8).last(),
                Some(&Err(FrameError::Header(ControlError::UnknownKind)))
            );
        }
        let cases = [
            // Above the cap of a notice.
            (
                header(
                    MAX_OPTIONAL_PAYLOAD_BYTES as u32 + 9,
                    OPTIONAL_KIND_BIT | 0x33,
                ),
                FrameError::Header(ControlError::Length),
            ),
            // Unknown and not optional.
            (
                header(16, 0x33),
                FrameError::Header(ControlError::UnknownKind),
            ),
            // A known kind is judged as before, optional reading or not.
            (header(16, 3), FrameError::Unexpected(FrameKind::Reject)),
            (header(16, 5), FrameError::WrongSender(FrameKind::Goodbye)),
            (
                header(152, 7),
                FrameError::WrongSender(FrameKind::ModuleInfo),
            ),
        ];
        for (bytes, error) in cases {
            let mut reader = FrameReader::skipping(SESSION);
            assert_eq!(feed(&mut reader, &bytes, 8).last(), Some(&Err(error)));
            assert_eq!(reader.skipped(), 0);
        }
    }

    /// A Welcome that carries the fields of a later minor is read whole,
    /// up to its cap; above it the header is refused and nothing is
    /// allocated for it.
    #[test]
    fn a_grown_welcome_is_read_up_to_its_cap() {
        use mev_api::control::{MAX_WELCOME_PAYLOAD_BYTES, WELCOME_V1_0_BYTES, Welcome};

        for payload in [
            WELCOME_V1_0_BYTES,
            Welcome::SIZE,
            Welcome::SIZE + 8,
            MAX_WELCOME_PAYLOAD_BYTES,
        ] {
            let mut bytes = header(payload as u32 + 8, 2);
            bytes.extend(std::iter::repeat_n(0, payload));
            let mut reader = FrameReader::new(HANDSHAKE);
            let Some(Ok(Some((head, body)))) = feed(&mut reader, &bytes, 100).pop() else {
                panic!("payload {payload}");
            };
            assert_eq!((head.kind(), body.len()), (FrameKind::Welcome, payload));
        }
        for payload in [
            MAX_WELCOME_PAYLOAD_BYTES + 8,
            WELCOME_V1_0_BYTES - 8,
            Welcome::SIZE + 4,
        ] {
            let mut reader = FrameReader::new(HANDSHAKE);
            assert_eq!(
                feed(&mut reader, &header(payload as u32 + 8, 2), 8).last(),
                Some(&Err(FrameError::Header(ControlError::Length))),
                "payload {payload}"
            );
        }
    }
}
