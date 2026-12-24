//! Control frames, the Subscribe payload, the Welcome layout and the module
//! configuration text (design 15.1, 15.2, 5.5, 7).
//!
//! # Input
//!
//! Byte 0 modulo 3 is the mode:
//!
//! - [`MODE_RAW`]: the rest is one frame, header included (at most
//!   [`MAX_BYTES`] bytes are used);
//! - [`MODE_SEEDED`]: `[mode, index, edits..]`; frame `index % CANONICAL` is
//!   built with the public encoders and edited by [`crate::input::mutate`].
//!   `[mode, index]` alone is the valid frame, so every selector is its own
//!   seed, including a Subscribe with 256 owner programs that a raw input
//!   of libFuzzer's default length cannot hold;
//! - [`MODE_CONFIG`]: the rest is configuration text for
//!   `abi::Config::parse`.
//!
//! Buffers are fixed: no length or count in the input sizes anything.
//!
//! # Checks
//!
//! - `Frame::parse` agrees with `parse_header` followed by
//!   `Frame::parse_payload`; an accepted header is within the bounds of its
//!   kind and of 4 MiB, and a payload of another length is refused;
//! - a frame that parses encodes back to the same bytes; a Hello or
//!   Welcome that states a protocol version this build does not know may
//!   carry bytes behind its layout (design 28.7), and then what this build
//!   knows of it encodes back to the same bytes;
//! - a Subscribe yields exactly the counted keys and its body is what the
//!   ABI's `subscribe` takes;
//! - a Welcome that validates gives a layout that states the same fields,
//!   and building a Welcome from that layout gives the same frame;
//! - configuration entries have a non-empty key and are found by `get`.

use {
    crate::input::{Input, mutate},
    mev_api::{
        abi::{Config, version_major, version_minor},
        control::{
            ControlError, Detach, DetachReason, FRAME_HEADER_BYTES, Frame, FrameKind, Goodbye,
            Hello, MAX_FRAME_BYTES, ModuleInfo, PROTOCOL_MAJOR, PROTOCOL_MINOR, Peer, Reject,
            RejectCode, Welcome, encode_subscribe_frame, parse_header,
        },
        layout::{Layout, LayoutConfig, Limits},
        wire::{SUB_FULL_WRITE_SET, SubscribeHeader, SubscribeView, WireError},
    },
};

/// Most bytes of one frame.
pub const MAX_BYTES: usize = 16 * 1024;
const MAX_CONFIG_BYTES: usize = 4096;

pub const MODE_RAW: u8 = 0;
pub const MODE_SEEDED: u8 = 1;
pub const MODE_CONFIG: u8 = 2;

/// Number of canonical frames; see [`canonical`].
pub const CANONICAL: u8 = 10;

/// What one run saw.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Kind of the frame that parsed.
    pub kind: Option<FrameKind>,
    pub error: Option<ControlError>,
    /// A Welcome parsed and passed `validate`.
    pub welcome_valid: bool,
    /// Keys read out of a Subscribe.
    pub keys: usize,
    /// Entries of a configuration that parsed.
    pub config_entries: Option<usize>,
}

fn brief(result: &Result<Frame<'_>, ControlError>) -> Result<FrameKind, ControlError> {
    match result {
        Ok(frame) => Ok(frame.kind()),
        Err(error) => Err(*error),
    }
}

fn walk(frame: &Frame<'_>, outcome: &mut Outcome) {
    let sender = frame.kind().sender();
    match frame {
        Frame::Hello(hello) => {
            assert_eq!(sender, Peer::Runner);
            let _ = hello.check();
        }
        Frame::Welcome(welcome) => {
            assert_eq!(sender, Peer::Validator);
            assert!(welcome.validator_version_bytes().is_some());
            let Ok(layout) = welcome.validate() else {
                return;
            };
            outcome.welcome_valid = true;
            assert_ne!(welcome.generation, 0);
            assert_eq!(layout.welcome(), welcome.layout());
            assert!(welcome.limits().validate().is_ok());
            if let Some(text) = welcome.validator_version() {
                // The two versions are the sender's; the rest is rebuilt.
                let rebuilt = Welcome::new(
                    welcome.generation,
                    &layout,
                    welcome.identity,
                    text,
                    &welcome.limits(),
                )
                .map(|rebuilt| Welcome {
                    protocol_version: welcome.protocol_version,
                    feed_version: welcome.feed_version,
                    shred_version: welcome.shred_version,
                    deshred_ring_id: welcome.deshred_ring_id,
                    capabilities: welcome.capabilities,
                    ..rebuilt
                });
                assert_eq!(rebuilt, Ok(*welcome));
            }
            // Constant time whatever the ring count says.
            let count = layout.feed_ring_count();
            for ring in [0, count.saturating_sub(1), count, count.saturating_add(1)] {
                let _ = layout.ring_header_offset(ring);
                let _ = layout.ring_tail_offset(ring);
                let _ = layout.ring_data(ring);
            }
        }
        Frame::Reject(reject) => {
            assert_eq!(sender, Peer::Validator);
            assert_eq!(
                reject.reject_code().is_some(),
                (1..=5).contains(&reject.code)
            );
        }
        Frame::Subscribe(subscribe) => {
            assert_eq!(sender, Peer::Runner);
            let header = &subscribe.body.header;
            let (owners, accounts) = (subscribe.body.owner_programs, subscribe.body.accounts);
            assert_eq!(owners.len() as u32, header.num_owner_programs);
            assert_eq!(accounts.len() as u32, header.num_accounts);
            assert!(owners.len() <= 256 && accounts.len() <= 65_536);
            assert!(owners.get(owners.len()).is_none());
            assert!(accounts.get(accounts.len()).is_none());
            let keys = owners.iter().chain(accounts.iter()).count();
            assert_eq!(
                subscribe.body_bytes.len(),
                SubscribeHeader::SIZE + 32 * keys
            );
            assert!(SubscribeView::parse(subscribe.body_bytes).is_ok());
            let _ = (header.full_write_set(), header.want_deshred());
            outcome.keys = keys;
        }
        Frame::Goodbye(_) => assert_eq!(sender, Peer::Runner),
        Frame::Detach(detach) => {
            assert_eq!(sender, Peer::Validator);
            assert_eq!(detach.reason().is_some(), (1..=6).contains(&detach.code));
        }
        Frame::ModuleInfo(info) => {
            assert_eq!(sender, Peer::Runner);
            // A frame that parsed states lengths within its two fields.
            assert!(info.name_bytes().is_some_and(|name| name.len() <= 64));
            assert!(info.version_bytes().is_some_and(|text| text.len() <= 64));
        }
    }
}

fn frame(bytes: &[u8], outcome: &mut Outcome) {
    let parsed = Frame::parse(bytes);
    match bytes.split_first_chunk::<FRAME_HEADER_BYTES>() {
        None => assert_eq!(brief(&parsed), Err(ControlError::Truncated)),
        Some((header, payload)) => match parse_header(header) {
            Err(error) => assert_eq!(brief(&parsed), Err(error)),
            Ok(head) => {
                let (min, max) = head.kind().payload_bounds();
                assert!((min..=max).contains(&head.payload_len()));
                assert!(head.payload_len() + FRAME_HEADER_BYTES <= MAX_FRAME_BYTES as usize);
                assert_eq!(brief(&Frame::parse_payload(head, payload)), brief(&parsed));
                match payload.len().cmp(&head.payload_len()) {
                    core::cmp::Ordering::Less => {
                        assert_eq!(brief(&parsed), Err(ControlError::Truncated));
                    }
                    core::cmp::Ordering::Greater => {
                        assert_eq!(brief(&parsed), Err(ControlError::TrailingBytes));
                    }
                    core::cmp::Ordering::Equal => {
                        assert!(!matches!(
                            brief(&parsed),
                            Err(ControlError::Truncated | ControlError::TrailingBytes)
                        ));
                    }
                }
                if let Ok(kind) = brief(&parsed) {
                    assert_eq!(kind, head.kind());
                }
            }
        },
    }
    match &parsed {
        Ok(frame) => {
            let mut out = [0u8; MAX_BYTES];
            let len = frame.encode(&mut out).expect("a parsed frame encodes");
            let stated = match frame {
                Frame::Hello(hello) => Some(hello.protocol_version),
                Frame::Welcome(welcome) => Some(welcome.protocol_version),
                _ => None,
            };
            let grown = stated.is_some_and(|version| {
                version_major(version) != PROTOCOL_MAJOR || version_minor(version) > PROTOCOL_MINOR
            });
            if grown {
                // Only the total length differs in the header.
                assert!(len <= bytes.len());
                assert_eq!(
                    &out[FRAME_HEADER_BYTES..len],
                    &bytes[FRAME_HEADER_BYTES..len],
                    "frame does not encode back"
                );
            } else {
                assert_eq!(&out[..len], bytes, "frame does not encode back");
            }
            walk(frame, outcome);
            outcome.kind = Some(frame.kind());
        }
        Err(error) => outcome.error = Some(*error),
    }
}

fn config(bytes: &[u8]) -> Option<usize> {
    let config = Config::parse(bytes).ok()?;
    assert_eq!(config.as_str().as_bytes(), bytes);
    let mut entries = 0usize;
    for (key, value) in config.entries() {
        assert!(!key.is_empty() && !key.contains(['=', '\n']) && !value.contains('\n'));
        // `get` scans the text: bounded, so the run stays linear.
        if entries < 64 {
            assert!(config.get(key).is_some());
        }
        entries += 1;
    }
    assert_eq!(
        entries,
        config
            .as_str()
            .split('\n')
            .filter(|line| !line.is_empty())
            .count()
    );
    Some(entries)
}

/// Runs one input. Panics if a check of the module docs fails.
pub fn run(data: &[u8]) -> Outcome {
    let mut input = Input::new(data);
    let mut outcome = Outcome::default();
    let Some(mode) = input.u8() else {
        return outcome;
    };
    match mode % 3 {
        MODE_RAW => {
            let rest = input.rest();
            frame(&rest[..rest.len().min(MAX_BYTES)], &mut outcome);
        }
        MODE_SEEDED => {
            let Some(index) = input.u8() else {
                return outcome;
            };
            let mut seed = [0u8; MAX_BYTES];
            let seed_len = canonical(index, &mut seed).expect("canonical frame encodes");
            let mut buf = [0u8; MAX_BYTES];
            let len = mutate(&mut buf, &seed[..seed_len], &mut input);
            frame(&buf[..len], &mut outcome);
        }
        _ => {
            let rest = input.rest();
            outcome.config_entries = config(&rest[..rest.len().min(MAX_CONFIG_BYTES)]);
        }
    }
    outcome
}

fn welcome(config: &LayoutConfig, version: &str) -> Welcome {
    let layout = Layout::new(config).expect("canonical layout");
    Welcome::new(7, &layout, [3; 32], version, &Limits::default()).expect("canonical welcome")
}

/// Encodes canonical frame `index % CANONICAL` into `out` and returns its
/// length: all seven kinds, two layouts, and Subscribe frames without keys,
/// with a few and with the largest owner-program list.
pub fn canonical(index: u8, out: &mut [u8]) -> Result<usize, WireError> {
    let header = SubscribeHeader {
        sub_version: 5,
        flags: SUB_FULL_WRITE_SET,
        max_account_bytes: 4096,
        ..SubscribeHeader::ZERO
    };
    match index % CANONICAL {
        0 => Hello::new(1234).encode_frame(out),
        1 => welcome(&LayoutConfig::default(), "4.5.0-mev").encode_frame(out),
        2 => {
            let small = LayoutConfig {
                feed_ring_count: 4,
                feed_ring_bytes: 4096,
                inject_ring_bytes: 4096,
                query_ring_bytes: 4096,
            };
            // The version field completely filled: no NUL at all.
            welcome(&small, "0123456789abcdef0123456789abcdef").encode_frame(out)
        }
        3 => Reject::new(RejectCode::RateLimit).encode_frame(out),
        4 => encode_subscribe_frame(out, 7, &header, &[[1; 32]], &[[2; 32], [3; 32]]),
        5 => encode_subscribe_frame(out, 7, &header, &[], &[]),
        6 => encode_subscribe_frame(out, 7, &header, &[[4; 32]; 256], &[[5; 32]; 4]),
        7 => Goodbye { generation: 7 }.encode_frame(out),
        8 => ModuleInfo::new(7, b"mev-placeholder-module", b"4.5.0").encode_frame(out),
        _ => Detach::new(DetachReason::Replaced).encode_frame(out),
    }
}

fn canonical_bytes(index: u8) -> Vec<u8> {
    let mut out = [0u8; MAX_BYTES];
    let len = canonical(index, &mut out).expect("canonical frame encodes");
    out[..len].to_vec()
}

/// Structured seeds: every canonical frame as a seeded and as a raw input,
/// and two configuration texts.
pub fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut seeds = Vec::new();
    for index in 0..CANONICAL {
        seeds.push((format!("seeded_{index}"), vec![MODE_SEEDED, index]));
        let mut raw = vec![MODE_RAW];
        raw.extend_from_slice(&canonical_bytes(index));
        seeds.push((format!("raw_{index}"), raw));
    }
    for (name, text) in [
        ("config", &b"pool=abc\nmax=5\n\npool=d=ef\n"[..]),
        ("config_empty", &b""[..]),
    ] {
        let mut input = vec![MODE_CONFIG];
        input.extend_from_slice(text);
        seeds.push((name.to_string(), input));
    }
    seeds
}

#[cfg(test)]
mod tests {
    use {super::*, crate::input::XorShift};

    const KINDS: [FrameKind; CANONICAL as usize] = [
        FrameKind::Hello,
        FrameKind::Welcome,
        FrameKind::Welcome,
        FrameKind::Reject,
        FrameKind::Subscribe,
        FrameKind::Subscribe,
        FrameKind::Subscribe,
        FrameKind::Goodbye,
        FrameKind::ModuleInfo,
        FrameKind::Detach,
    ];

    fn raw(frame: &[u8]) -> Outcome {
        let mut input = vec![MODE_RAW];
        input.extend_from_slice(frame);
        run(&input)
    }

    #[test]
    fn every_seed_parses() {
        for (index, kind) in (0..CANONICAL).zip(KINDS) {
            let seeded = run(&[MODE_SEEDED, index]);
            assert_eq!((seeded.kind, seeded.error), (Some(kind), None), "{index}");
            assert_eq!(raw(&canonical_bytes(index)), seeded, "{index}");
            assert_eq!(seeded.welcome_valid, kind == FrameKind::Welcome);
        }
        assert_eq!(run(&[MODE_SEEDED, 4]).keys, 3);
        assert_eq!(run(&[MODE_SEEDED, 5]).keys, 0);
        assert_eq!(run(&[MODE_SEEDED, 6]).keys, 260);
    }

    #[test]
    fn cut_and_extended_frames_are_refused() {
        for index in 0..CANONICAL {
            let bytes = canonical_bytes(index);
            for cut in 0..bytes.len() {
                let error = raw(&bytes[..cut]).error;
                assert_eq!(error, Some(ControlError::Truncated), "{index} cut {cut}");
            }
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(raw(&longer).error, Some(ControlError::TrailingBytes));
        }
    }

    #[test]
    fn header_bounds_come_first() {
        let mut header = [0u8; 8];
        header[..4].copy_from_slice(&(MAX_FRAME_BYTES + 1).to_le_bytes());
        header[4..].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(raw(&header).error, Some(ControlError::Oversize));
        header[4..].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(raw(&header).error, Some(ControlError::Oversize));
        header[..4].copy_from_slice(&MAX_FRAME_BYTES.to_le_bytes());
        assert_eq!(raw(&header).error, Some(ControlError::UnknownKind));
        header[4..].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(raw(&header).error, Some(ControlError::Length));
        header[..4].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(raw(&header).error, Some(ControlError::Length));
    }

    #[test]
    fn subscribe_counts_are_checked_against_the_bound_and_the_length() {
        // Frame header 8, generation 8, then the 5.5 header: the two counts
        // are at 32 and 36.
        let mut frame = canonical_bytes(6);
        frame[32..36].copy_from_slice(&257u32.to_le_bytes());
        frame[36..40].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            raw(&frame).error,
            Some(ControlError::Body(WireError::Count))
        );
        // 260 keys follow: one more announced, then one fewer.
        frame[32..36].copy_from_slice(&256u32.to_le_bytes());
        frame[36..40].copy_from_slice(&5u32.to_le_bytes());
        assert_eq!(
            raw(&frame).error,
            Some(ControlError::Body(WireError::Truncated))
        );
        frame[36..40].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            raw(&frame).error,
            Some(ControlError::Body(WireError::TrailingBytes))
        );
    }

    #[test]
    fn welcome_edits_reach_validation() {
        // Payload offsets plus the 8-byte frame header.
        let mut frame = canonical_bytes(1);
        frame[8..16].fill(0);
        let outcome = raw(&frame);
        assert_eq!(
            (outcome.kind, outcome.welcome_valid),
            (Some(FrameKind::Welcome), false)
        );
        let mut frame = canonical_bytes(1);
        frame[8 + 16] ^= 1;
        let outcome = raw(&frame);
        assert_eq!(
            (outcome.kind, outcome.welcome_valid),
            (Some(FrameKind::Welcome), false)
        );
        // A non-NUL byte after the NUL padding began.
        let mut frame = canonical_bytes(1);
        frame[8 + 160 + 31] = b'x';
        assert_eq!(
            raw(&frame).error,
            Some(ControlError::Body(WireError::NonZeroPadding))
        );
    }

    #[test]
    fn config_text() {
        let text = |text: &[u8]| {
            let mut input = vec![MODE_CONFIG];
            input.extend_from_slice(text);
            run(&input).config_entries
        };
        assert_eq!(text(b""), Some(0));
        assert_eq!(text(b"a=1\nb=2\n\na=3"), Some(3));
        assert_eq!(text(b"a==\n"), Some(1));
        assert_eq!(text(b"novalue"), None);
        assert_eq!(text(b"=1"), None);
        assert_eq!(text(&[b'a', b'=', 0xFF]), None);
        for (name, input) in seeds() {
            if name.starts_with("config") {
                assert!(run(&input).config_entries.is_some(), "{name}");
            }
        }
    }

    #[test]
    fn mutated_seeds_keep_the_invariants() {
        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
        let mut parsed = 0u32;
        for (_, input) in seeds() {
            for _ in 0..2000 {
                parsed += u32::from(run(&rng.mutated(&input)).kind.is_some());
            }
        }
        assert!(parsed > 1000, "{parsed}");
    }

    #[test]
    fn seeded_edits_keep_the_invariants() {
        let mut rng = XorShift(0xD1B5_4A32_D192_ED03);
        for _ in 0..40_000 {
            let mut input = [0u8; 40];
            for chunk in input.chunks_mut(8) {
                chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
            }
            input[0] = MODE_SEEDED;
            run(&input[..2 + (rng.next_u64() % 39) as usize]);
        }
    }
}
