#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
// Mirrors the ADR-0009/0014 scoped allow: this crate is index-heavy over
// *fixed-size* frame arrays (const-generic `FRAME_LEN`) and slices derived
// from constants and length checks that have all passed earlier in the
// same control path — the allow carries that in-bounds justification.
#![allow(clippy::indexing_slicing)]
//! Headerless append-only frame log codec (ADR-0013).
//!
//! The log is a sequence of *fixed-size* frames: the frame length is a
//! file-creation constant (const-generic here so tests use small frames;
//! production is the [`Aof4096`] alias), never a stored field. There are
//! **no magic bytes and no public length field** — once the real cipher
//! lands the whole file is one high-entropy blob with no internal
//! structure to fingerprint (ADR-0013 §1).
//!
//! Frame anatomy (`FRAME_LEN = body_len + MAC_LEN`):
//!
//! ```text
//! [ 0 .. body_len )         cipher body: u16 payload length || payload || noise
//! [ body_len .. FRAME_LEN ) MAC (chain-bound, see below)
//! ```
//!
//! The MAC of frame *i* is keyed on the *computed* MAC of frame *i−1*
//! (frame 0 seeds on the file salt directly), so reordering, elision and
//! mid-log corruption are all detected, not just per-frame bit flips
//! (ADR-0013 §3). The payload-length prefix lives *inside* the cipher
//! body: with a real cipher it is never a public field.
//!
//! Recovery semantics (ADR-0013 §3): scan forward, verify the chain, and
//! the first failing frame (or the first frame whose chain input is a
//! failing frame) is typed [`FramingError::CorruptFrame`] /
//! [`FramingError::EpochMismatch`] — honest, not silent (REQ-401). A
//! *trailing partial frame* is the normal power-loss state, not an error:
//! it is reported as [`Recovery::trailing_partial`] and carries zero
//! authenticated bytes.
//!
//! **Placeholder cipher.** Bodies are currently sealed by a deterministic
//! in-tree placeholder MAC ([`Mac`], two-lane FNV) with identity
//! "encryption". It is NOT secure and exists only so framing, chaining and
//! recovery semantics are fully testable now; the XChaCha20-Poly1305
//! vendoring (ADR-0013, ADR-0009 posture) replaces exactly the MAC and the
//! body cipher without touching the frame format or recovery logic.
//!
//! This crate is pure framing over in-memory buffers: durable-persistence
//! mechanics (`fsync` of file + parent directory on rename,
//! compaction-by-copy) are the L2 storage crate's job (ADR-0013 §4–5).
//!
//! All operations are total: typed [`FramingError`], never a panic
//! (pattern REQ-001).

extern crate alloc;

use alloc::vec::Vec;

/// Size of the MAC (128 bits — the Poly1305 tag placeholder).
pub const MAC_LEN: usize = 16;

/// The MAC of one frame; also the chain seed of the *next* frame.
pub type Mac = [u8; MAC_LEN];

/// File-salt length (ADR-0013 §2: one random 32-byte file salt, bound via
/// frame 0's AAD; rotated on epoch bump / snapshot restore).
pub const SALT_LEN: usize = 32;

/// Errors surfaced by the frame codec (typed, total — REQ-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FramingError {
    /// The payload does not fit the frame body (REQ-402: frames are
    /// fixed-size by creation; a write never stretches them).
    #[error("payload of {need} bytes exceeds the {have}-byte frame body")]
    PayloadTooLarge {
        /// Payload length that was offered.
        need: usize,
        /// Usable body capacity in bytes.
        have: usize,
    },
    /// The recovery payload target is too small (bounded, typed).
    #[error("payload target too small: need {need} bytes, have {have}")]
    PayloadTargetTooSmall {
        /// Payload bytes still needing room.
        need: usize,
        /// Target capacity the caller offered.
        have: usize,
    },
    /// The log buffer is not frame-aligned, so an append would splice a
    /// half-written frame (typed, never a panic).
    #[error("log is frame-misaligned: {len} bytes against {frame_len}-byte frames")]
    MisalignedLog {
        /// Current log length in bytes.
        len: usize,
        /// The file-creation frame length.
        frame_len: usize,
    },
    /// Frame 0 failed its MAC. Every frame binds the file salt (the epoch
    /// key material, ADR-0012 ratchet), so a head failure is first a
    /// *key-state* event — wrong epoch-salt or a destroyed head — and the
    /// honest response is fail closed (REQ-405).
    #[error("frame 0 fails verification: wrong epoch-salt or destroyed head")]
    EpochMismatch,
    /// Frame `index` (≥ 1) failed its MAC chain; every later frame is
    /// untrusted (ADR-0013 §3: reorder, elision and mid-log corruption
    /// are all detected — REQ-403).
    #[error("frame {index} fails the MAC chain; its suffix is untrusted")]
    CorruptFrame {
        /// Index of the first failing frame.
        index: usize,
    },
}

/// Successful recovery of one log scan (REQ-401: an honest, total result —
/// the caller learns exactly where the authentic prefix ends).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recovery {
    /// Number of leading frames that verified; appends resume from this
    /// counter (REQ-405: power-loss recovery is exact).
    pub authentic: usize,
    /// Total payload bytes carried by the authentic prefix.
    pub payload_bytes: usize,
    /// A trailing partial frame (torn write / truncate) is present and
    /// carries zero authenticated bytes — the contract treats it as absent.
    pub trailing_partial: bool,
}

/// The production frame shape (ADR-0013 §1's 4 KiB example).
pub type Aof4096 = Framing<4096>;

/// The frame codec for one fixed frame length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Framing<const FRAME_LEN: usize>;

impl<const FRAME_LEN: usize> Framing<FRAME_LEN> {
    const SHAPE_OK: () = assert!(FRAME_LEN >= MAC_LEN + 2, "frame too small for a frame");

    /// A codec instance (all state lives in the frame buffers).
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// The file-creation frame constant in bytes.
    #[must_use]
    pub const fn frame_len(&self) -> usize {
        FRAME_LEN
    }

    /// Usable cipher-body length (frame minus the MAC region).
    #[must_use]
    pub const fn body_len(&self) -> usize {
        FRAME_LEN - MAC_LEN
    }

    /// Maximum payload bytes one frame carries (bounded by the u16
    /// in-body length prefix — the declared length is authenticated data,
    /// so a giant const frame stays honest).
    #[must_use]
    pub const fn max_payload(&self) -> usize {
        // const arithmetic only: trait calls are not const-stable here.
        let cap = FRAME_LEN - MAC_LEN - 2;
        if cap > 65_535 {
            65_535
        } else {
            cap
        }
    }

    /// Seal one payload into `frame` and return the resulting MAC.
    ///
    /// `counter` is the frame index (never reused — REQ-404); `prev_mac`
    /// is the previous frame's MAC (zeros for frame 0, whose MAC then
    /// seeds on the file salt directly). `frame` is fully overwritten: no
    /// byte of the log is attacker-steerable structure.
    ///
    /// # Errors
    ///
    /// [`FramingError::PayloadTooLarge`] when the payload does not fit.
    pub fn seal(
        &self,
        frame: &mut [u8; FRAME_LEN],
        salt: &[u8; SALT_LEN],
        counter: u64,
        prev_mac: &Mac,
        payload: &[u8],
    ) -> Result<Mac, FramingError> {
        let () = Self::SHAPE_OK;
        let body_len = self.body_len();
        if payload.len() > self.max_payload() {
            return Err(FramingError::PayloadTooLarge {
                need: payload.len(),
                have: self.max_payload(),
            });
        }
        let (body, tag) = frame.as_mut_slice().split_at_mut(body_len);
        // Length prefix inside the cipher body — never a public field
        // (ADR-0013 §1). `u16` is the frame domain: FRAME_LEN ≤ 65_536.
        let len_bytes = u16::try_from(payload.len()).unwrap_or(0).to_be_bytes();
        body[0] = len_bytes[0];
        body[1] = len_bytes[1];
        body[2..2 + payload.len()].copy_from_slice(payload);
        // Placeholder noise fill: deterministic zeros. The real cipher
        // fills this with keystream; the format is unchanged.
        for slot in body.iter_mut().skip(2 + payload.len()) {
            *slot = 0;
        }
        let mac = mac_for(prev_mac, salt, counter, body);
        tag.copy_from_slice(&mac);
        Ok(mac)
    }

    /// Verify one frame's MAC chain and return its declared payload
    /// length — the key-scan primitive behind [`Framing::recover`].
    ///
    /// Frame 0 failing is typed [`FramingError::EpochMismatch`] (head /
    /// epoch-key event, fail closed); any later frame failing is typed
    /// [`FramingError::CorruptFrame`].
    ///
    /// # Errors
    ///
    /// See above; verification failure is typed, never a panic (REQ-401).
    pub fn verify(
        &self,
        frame: &[u8; FRAME_LEN],
        salt: &[u8; SALT_LEN],
        counter: u64,
        prev_mac: &Mac,
    ) -> Result<usize, FramingError> {
        let () = Self::SHAPE_OK;
        let expected = mac_for(prev_mac, salt, counter, &frame[..self.body_len()]);
        if !mac_eq(&expected, &frame[self.body_len()..]) {
            return Err(broken_chain(counter));
        }
        // The declared length is inside the authenticated body; the bound
        // check keeps every later payload slice provably total.
        let declared = usize::from(declared_len(frame));
        if declared + 2 > self.body_len() {
            return Err(broken_chain(counter));
        }
        Ok(declared)
    }

    /// Open one frame: verify the chain, then copy the payload out.
    /// Returns the payload length.
    ///
    /// # Errors
    ///
    /// [`FramingError::EpochMismatch`] / [`FramingError::CorruptFrame`]
    /// from [`Framing::verify`], or
    /// [`FramingError::PayloadTargetTooSmall`].
    pub fn open(
        &self,
        frame: &[u8; FRAME_LEN],
        salt: &[u8; SALT_LEN],
        counter: u64,
        prev_mac: &Mac,
        out: &mut [u8],
    ) -> Result<usize, FramingError> {
        let payload_len = self.verify(frame, salt, counter, prev_mac)?;
        if out.len() < payload_len {
            return Err(FramingError::PayloadTargetTooSmall {
                need: payload_len,
                have: out.len(),
            });
        }
        let (target, _) = out.split_at_mut(payload_len);
        target.copy_from_slice(&frame[2..2 + payload_len]);
        Ok(payload_len)
    }

    /// Append one sealed frame to a frame-aligned log buffer, chaining on
    /// the writer's previous MAC. The frame counter is derived from the
    /// log's end, so after a recovery resume it continues from where the
    /// authentic prefix ended — never reused (REQ-404).
    ///
    /// # Errors
    ///
    /// [`FramingError::MisalignedLog`], [`FramingError::PayloadTooLarge`].
    pub fn append(
        &self,
        log: &mut Vec<u8>,
        salt: &[u8; SALT_LEN],
        prev_mac: &mut Option<Mac>,
        payload: &[u8],
    ) -> Result<u64, FramingError> {
        let () = Self::SHAPE_OK;
        if log.len() % FRAME_LEN != 0 {
            return Err(FramingError::MisalignedLog {
                len: log.len(),
                frame_len: FRAME_LEN,
            });
        }
        // usize is target-address-width; it losslessly fits u64 on every
        // realizable address space, but `From` is not defined for usize →
        // u64 (target-dependent), so the saturating fallback keeps the
        // function total (a buffer would be exhausted long before this).
        let counter = u64::try_from(log.len() / FRAME_LEN).unwrap_or(u64::MAX);
        let zeros = [0_u8; MAC_LEN];
        let prev = prev_mac.as_ref().unwrap_or(&zeros);
        let mut frame = [0_u8; FRAME_LEN];
        let mac = self.seal(&mut frame, salt, counter, prev, payload)?;
        log.extend_from_slice(&frame);
        *prev_mac = Some(mac);
        Ok(counter)
    }

    /// Scan forward, verify the chain (REQ-401/REQ-403). Authentic
    /// payloads are copied into `out` in frame order.
    ///
    /// An empty log recovers cleanly to a zero-state [`Recovery`]. A
    /// corrupt frame or destroyed head is a *typed* [`FramingError`] —
    /// the caller decides the recovery policy (fail closed on
    /// [`FramingError::EpochMismatch`], resume-and-truncate on
    /// [`FramingError::CorruptFrame`], whose `index` names the resume
    /// point).
    ///
    /// # Errors
    ///
    /// [`FramingError::EpochMismatch`], [`FramingError::CorruptFrame`],
    /// or [`FramingError::PayloadTargetTooSmall`].
    pub fn recover(
        &self,
        log: &[u8],
        salt: &[u8; SALT_LEN],
        out: &mut [u8],
    ) -> Result<Recovery, FramingError> {
        let () = Self::SHAPE_OK;
        let complete = log.len() / FRAME_LEN;
        let trailing_partial = log.len() % FRAME_LEN != 0;
        let mut chain = [0_u8; MAC_LEN];
        let mut written = 0_usize;
        let mut verified = 0_usize;
        for index in 0..complete {
            let Some(frame): Option<&[u8; FRAME_LEN]> = log
                .get(index * FRAME_LEN..(index + 1) * FRAME_LEN)
                .and_then(|chunk| <&[u8; FRAME_LEN]>::try_from(chunk).ok())
            else {
                // Unreachable by construction (index < complete); the
                // honest fallback is a torn frame report, not a panic.
                return Ok(Recovery {
                    authentic: verified,
                    payload_bytes: written,
                    trailing_partial: true,
                });
            };
            let counter = u64::try_from(index).unwrap_or(u64::MAX);
            let payload_len = self.verify(frame, salt, counter, &chain)?;
            if written + payload_len > out.len() {
                return Err(FramingError::PayloadTargetTooSmall {
                    need: written + payload_len,
                    have: out.len(),
                });
            }
            let (target, _) = out[written..].split_at_mut(payload_len);
            target.copy_from_slice(&frame[2..2 + payload_len]);
            written += payload_len;
            // Frame i's *computed* MAC (equal to its stored tag once
            // verified) is frame i+1's chain seed.
            chain = mac_for(&chain, salt, counter, &frame[..self.body_len()]);
            verified += 1;
        }
        Ok(Recovery {
            authentic: verified,
            payload_bytes: written,
            trailing_partial,
        })
    }
}

impl<const FRAME_LEN: usize> Default for Framing<FRAME_LEN> {
    fn default() -> Self {
        Self::new()
    }
}

/// The typed face of a chain break. Every frame binds the epoch salt, so
/// frame 0 failing is a key-state event ([`FramingError::EpochMismatch`]);
/// a later failure is data corruption at that index.
fn broken_chain(counter: u64) -> FramingError {
    if counter == 0 {
        FramingError::EpochMismatch
    } else {
        FramingError::CorruptFrame {
            index: usize::try_from(counter).unwrap_or(usize::MAX),
        }
    }
}

/// The authenticated u16 payload length of a frame body (ADR-0013 §1:
/// inside the cipher body, never a public field). Only called after the
/// MAC has verified, so the two prefix bytes are in bounds.
fn declared_len<const FRAME_LEN: usize>(frame: &[u8; FRAME_LEN]) -> u16 {
    let body = frame.as_slice();
    let mut len_bytes = [0_u8; 2];
    len_bytes.copy_from_slice(&body[..2]);
    u16::from_be_bytes(len_bytes)
}

/// One FNV-1a lane; `wrapping_*` is the *intent* (a hash mixes, it does
/// not trap), the ADR-0009 posture for hand-rolled primitives.
struct Lane {
    h: u64,
    prime: u64,
}

impl Lane {
    fn mix(&mut self, byte: u8) {
        self.h = (self.h ^ u64::from(byte)).wrapping_mul(self.prime);
    }
}

/// The two-lane FNV MAC: seed is `prev_mac`, mixed data is
/// `salt || counter_be || frame-body`. Placeholder until the
/// XChaCha20-Poly1305 vendoring (ADR-0013), which keeps this signature.
fn mac_for(prev: &Mac, salt: &[u8; SALT_LEN], counter: u64, body: &[u8]) -> Mac {
    let prev_head = prev[..8].try_into().unwrap_or([0; 8]);
    let mut a = Lane {
        h: u64::from_be_bytes(prev_head),
        prime: 0x0000_0100_0000_00b3,
    };
    let prev_tail = prev[8..].try_into().unwrap_or([0; 8]);
    let mut b = Lane {
        h: u64::from_be_bytes(prev_tail),
        prime: 0x0000_0100_0000_00c5,
    };
    let counter_be = counter.to_be_bytes();
    for byte in salt.iter().chain(counter_be.iter()).chain(body.iter()) {
        a.mix(*byte);
        b.mix(*byte);
    }
    let mut mac = [0_u8; MAC_LEN];
    mac[..8].copy_from_slice(&a.h.to_be_bytes());
    mac[8..].copy_from_slice(&b.h.to_be_bytes());
    mac
}

/// Constant-equal MAC comparison (bit-fold; the real Poly1305 keeps the
/// same constant-time contract).
fn mac_eq(a: &Mac, b: &[u8]) -> bool {
    if b.len() != MAC_LEN {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    // Test helpers hard-stop with `expect` (typed panic message); the
    // workspace `clippy::expect_used` denial targets production paths.
    #![allow(clippy::expect_used)]

    use super::*;

    const FRAME: usize = 32;
    const BODY: usize = FRAME - MAC_LEN;

    fn codec() -> Framing<FRAME> {
        Framing::new()
    }

    fn salt() -> [u8; SALT_LEN] {
        let mut s = [0_u8; SALT_LEN];
        for (i, slot) in s.iter_mut().enumerate() {
            *slot = u8::try_from(i * 7 + 1).unwrap_or(0xab);
        }
        s
    }

    /// Write `payloads` as one authentic three-frame log.
    fn log_of(payloads: &[&[u8]]) -> (Vec<u8>, [u8; SALT_LEN]) {
        let codec = codec();
        let s = salt();
        let mut log = Vec::new();
        let mut prev = None;
        for payload in payloads {
            codec
                .append(&mut log, &s, &mut prev, payload)
                .expect("appends");
        }
        (log, s)
    }

    #[test]
    fn seal_open_round_trip() {
        let codec = codec();
        let mut frame = [0xa5_u8; FRAME];
        codec
            .seal(&mut frame, &salt(), 0, &[0_u8; MAC_LEN], b"hi")
            .expect("small payload seals");
        let mut out = [0_u8; 16];
        assert_eq!(
            codec
                .open(&frame, &salt(), 0, &[0_u8; MAC_LEN], &mut out)
                .expect("opens"),
            2
        );
        assert_eq!(&out[..2], b"hi");
        assert!(!frame.iter().all(|b| *b == 0xa5), "frame was rewritten");
        // Noise region is zero-filled by the placeholder cipher.
        assert!(frame[BODY - 2..BODY].iter().all(|b| *b == 0));
    }

    #[test]
    fn oversized_payload_is_typed() {
        let codec = codec();
        let mut frame = [0_u8; FRAME];
        assert_eq!(
            codec.seal(&mut frame, &salt(), 0, &[0_u8; 16], &[0_u8; BODY - 1]),
            Err(FramingError::PayloadTooLarge {
                need: BODY - 1,
                have: BODY - 2,
            })
        );
        let _ = codec
            .seal(&mut frame, &salt(), 0, &[0_u8; 16], &[0_u8; BODY - 2])
            .expect("at-capacity payload seals");
    }

    // REQ-404: identical payloads in sequence produce different MACs — the
    // counter is bound in, so no (chain, counter) state ever repeats.
    #[test]
    fn same_payload_different_counters_differ() {
        let (log, _salt) = log_of(&[b"x", b"x"]);
        assert_eq!(log.len(), 2 * FRAME);
        assert_ne!(&log[BODY..FRAME], &log[BODY + FRAME..2 * FRAME]);
    }

    // REQ-403: elision is detected by the chain, not just bit flips.
    #[test]
    fn elision_is_detected() {
        let (log, s) = log_of(&[b"one", b"two", b"three"]);
        let mut elided = log.clone();
        elided.drain(FRAME..2 * FRAME); // drop frame 1
        let mut out = [0_u8; 16];
        assert_eq!(
            codec().recover(&elided, &s, &mut out),
            Err(FramingError::CorruptFrame { index: 1 })
        );
    }

    // REQ-403: frame reordering is detected — frame 1's content at the
    // wrong chain position fails, the suffix is untrusted.
    #[test]
    fn reorder_is_detected() {
        let (log, s) = log_of(&[b"one", b"two", b"three"]);
        let mut swapped = log.clone();
        // Swap the 32-byte blocks of frames 1 and 2 without slicing
        // expressions (get_mut + split copy).
        let (head, tail) = swapped
            .get_mut(FRAME..(3 * FRAME))
            .expect("frames")
            .split_at_mut(FRAME);
        let (first, second) = (Vec::from(&*head), Vec::from(&*tail));
        head.copy_from_slice(&second);
        tail.copy_from_slice(&first);
        let mut out = [0_u8; 16];
        assert_eq!(
            codec().recover(&swapped, &s, &mut out),
            Err(FramingError::CorruptFrame { index: 1 })
        );
        // The untouched log recovers the full stream.
        let rec = codec().recover(&log, &s, &mut out).expect("authentic log");
        assert_eq!(rec.authentic, 3);
        assert_eq!(&out[..rec.payload_bytes], b"onetwothree");
        assert!(!rec.trailing_partial);
    }

    // REQ-405: wrong epoch-salt / destroyed head is typed EpochMismatch.
    #[test]
    fn wrong_salt_is_epoch_mismatch() {
        let (log, _s) = log_of(&[b"payload"]);
        let mut other_salt = salt();
        other_salt[0] ^= 0xff;
        let mut out = [0_u8; 16];
        assert_eq!(
            codec().recover(&log, &other_salt, &mut out),
            Err(FramingError::EpochMismatch)
        );
        // A byte flip in the head fails the same way (fail closed).
        let mut flipped = log.clone();
        flipped[5] ^= 1;
        assert_eq!(
            codec().recover(&flipped, &salt(), &mut out),
            Err(FramingError::EpochMismatch)
        );
    }

    // Middle-of-log corruption: typed at the first failing frame; the
    // authentic prefix is recoverable by scanning to that index.
    #[test]
    fn mid_log_corruption_is_typed_at_exact_index() {
        let (log, s) = log_of(&[b"aa", b"bb", b"cc"]);
        let mut flipped = log.clone();
        flipped[FRAME + 7] ^= 0x40; // inside frame 1's body
        let mut out = [0_u8; 16];
        assert_eq!(
            codec().recover(&flipped, &s, &mut out),
            Err(FramingError::CorruptFrame { index: 1 })
        );
        // The caller's typed recovery path: handle the error by scanning
        // the verified prefix — resume point is frame 1.
        let (prefix, _) = flipped.split_at(FRAME);
        let rec = codec().recover(prefix, &s, &mut out).expect("prefix scan");
        assert_eq!(rec.authentic, 1);
        assert_eq!(rec.payload_bytes, 2);
        assert_eq!(&out[..2], b"aa");
    }

    // REQ-405 (ADR-0013 §4): truncate the log at **every byte offset** and
    // assert recovery ≡ prefix of the last authentic frame. Truncation
    // never corrupts an intact head, so every cut recovers cleanly.
    #[test]
    fn exhaustive_truncation_recovers_prefix() {
        let payloads: [&[u8]; 3] = [b"alpha", b"beta", b"gamma"];
        let (log, s) = log_of(&payloads);
        // Cumulative payload length per number of complete frames.
        let prefix_lens: [usize; 4] = [0, 5, 9, 14];
        // The joined payload stream, built once from the same payloads so
        // the expectation is ground truth, not a retyped constant.
        let stream: Vec<u8> = payloads.iter().flat_map(|p| p.iter().copied()).collect();
        let mut out = [0_u8; 32];
        for cut in 0..=log.len() {
            let truncated = &log[..cut];
            let frames = cut / FRAME;
            let rec = codec()
                .recover(truncated, &s, &mut out)
                .expect("truncation recovers the authentic prefix");
            assert_eq!(rec.authentic, frames, "cut at {cut}");
            assert_eq!(rec.payload_bytes, prefix_lens[frames], "cut at {cut}");
            assert_eq!(&out[..rec.payload_bytes], &stream[..rec.payload_bytes]);
            assert_eq!(rec.trailing_partial, cut % FRAME != 0, "cut at {cut}");
        }
    }

    #[test]
    fn misaligned_append_is_typed() {
        let codec = codec();
        let mut log = vec![0_u8; FRAME / 2];
        let mut prev = None;
        assert_eq!(
            codec.append(&mut log, &salt(), &mut prev, b"x"),
            Err(FramingError::MisalignedLog {
                len: FRAME / 2,
                frame_len: FRAME,
            })
        );
    }

    #[test]
    fn empty_log_recovers_clean() {
        let rec = codec().recover(&[], &salt(), &mut []).expect("empty log");
        assert_eq!(
            rec,
            Recovery {
                authentic: 0,
                payload_bytes: 0,
                trailing_partial: false,
            }
        );
    }

    #[test]
    fn undersized_recovery_target_is_typed() {
        let (log, s) = log_of(&[&[0_u8; BODY - 2]]);
        let mut out = [0_u8; BODY - 3];
        assert_eq!(
            codec().recover(&log, &s, &mut out),
            Err(FramingError::PayloadTargetTooSmall {
                need: BODY - 2,
                have: BODY - 3,
            })
        );
    }

    #[test]
    fn trailing_torn_frame_is_reported_not_error() {
        let (log, s) = log_of(&[b"alpha"]);
        let mut torn = log.clone();
        torn.extend_from_slice(&[0_u8; FRAME / 2]); // half-written next frame
        let rec = codec()
            .recover(&torn, &s, &mut [0_u8; 8])
            .expect("torn tail is a power-loss normal state");
        assert_eq!(rec.authentic, 1);
        assert!(rec.trailing_partial);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    const FRAME: usize = 24;
    const FRAMES: usize = 3;

    proptest! {
        // REQ-401/REQ-403 (property-sized): any single real byte mutation
        // inside a complete-frame log shifts the typed verdict to exactly
        // that frame's index — head hits hit EpochMismatch, later hits hit
        // CorruptFrame at the same index. Detection never silently passes.
        #[test]
        fn single_mutation_is_typed_at_exact_frame(
            payloads in proptest::collection::vec(
                proptest::collection::vec(proptest::num::u8::ANY, 1..5),
                FRAMES,
            ),
            byte_idx in 0_usize..(FRAMES * FRAME),
            delta in 1_u8..=255_u8,
        ) {
            let codec = Framing::<FRAME>::new();
            let mut salt = [0_u8; SALT_LEN];
            for (i, slot) in salt.iter_mut().enumerate() {
                *slot = u8::try_from(i * 13 + 5).unwrap_or(0);
            }
            let slices: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
            let mut log = Vec::new();
            let mut prev = None;
            for payload in &slices {
                let step = codec.append(&mut log, &salt, &mut prev, payload);
                prop_assert!(step.is_ok(), "append failed: {step:?}");
            }
            // Mutate exactly one byte; a nonzero xor delta guarantees a
            // real change.
            log[byte_idx] ^= delta;

            let frame = byte_idx / FRAME;
            let mut out = [0_u8; FRAMES * FRAME];
            // A real byte change always breaks the touched frame's stored-
            // vs-computed MAC: head hits are EpochMismatch (key-state,
            // fail closed), later hits are CorruptFrame at that index.
            match codec.recover(&log, &salt, &mut out) {
                Err(FramingError::EpochMismatch) => {
                    prop_assert_eq!(frame, 0);
                }
                Err(FramingError::CorruptFrame { index }) => {
                    prop_assert_eq!(index, frame);
                }
                Err(other) => {
                    prop_assert!(false, "unexpected error {other:?}");
                }
                Ok(rec) => {
                    let _ = rec;
                    prop_assert!(false, "mutation was tolerated");
                }
            }
        }
    }
}
