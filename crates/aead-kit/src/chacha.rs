#![allow(clippy::indexing_slicing)]
// Scoped-allow justification (ADR-0009 §2 posture, recorded in ADR-0017 §3):
// this module unpacks word-quads from 4-byte windows whose in-bounds-ness
// rests on `chunks_exact(4)` (zero remainder — the loop can only see
// exactly-sized windows) and indexes the RFC's fixed-size 16-word state.
// The workspace global deny is unchanged; everything else stays denied.

//! `ChaCha20` — the block function (RFC 8439 §2.3) and stream cipher (§2.4).
//!
//! M1 of the ADR-0017 vendoring. Pure arithmetic on the RFC's 16-word
//! state, with one scoped `indexing_slicing` allow at the module top —
//! in-bounds by construction (fixed-size unpacking), justified there.
//!
//! # Constant-time posture (REQ-021)
//!
//! Additions, XORs and fixed rolls only: no secret material flows through
//! control flow, table lookups or variable-time arithmetic (RFC 8439 §4
//! names this exact design point). The one data-dependent path — the
//! block-counter increment — never branches on secret data.
//!
//! # Indices (the RFC's zero-origin vector layout)
//!
//! ```text
//!  0  1  2  3
//!  4  5  6  7
//!  8  9 10 11
//! 12 13 14 15
//! ```
//!
//! Conformance vectors: `tests/vectors.rs` runs RFC 8439 §2.1.1, §2.2.1,
//! §2.3.2, §2.4.2, Appendix A.1 (#1–#5) and A.2 (#1–#3) — they are not
//! optional conformance (ADR-0009 §3 posture, ADR-0017 §4).

/// Key length in bytes (RFC 8439 §2.3: a 256-bit key).
pub const KEY_LEN: usize = 32;
/// Nonce length in bytes (RFC 8439 §2.3: a 96-bit nonce).
pub const NONCE_LEN: usize = 12;
/// Keystream block size in bytes (RFC 8439 §2.3: one block emits 64).
pub const BLOCK_LEN: usize = 64;

/// The four state constants that head every `ChaCha` state ("expand 32-byte
/// k") as four little-endian words — RFC 8439 §2.3.
pub const STATE_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Zeroed full state with only the constants set — the block function's
/// `state = constants | key | counter | nonce` starting point (the RFC
/// 8439 §2.3 `cccc cccc` row plus zeros for key, counter and nonce).
const INITIAL_STATE: [u32; 16] = [
    0x6170_7865,
    0x3320_646e,
    0x7962_2d32,
    0x6b20_6574,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

/// Typed error surface (total operations, pattern REQ-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChaChaError {
    /// The keystream counter passed 2^32 blocks for this (key, nonce)
    /// pair (RFC 8439 §2.8's `P_MAX`, 256 GB). Emitting more than that
    /// reuses keystream — the exact nonce-reuse hazard RFC 8439 §4 forbids
    /// — so the stream refuses *before* any byte is emitted, never wraps.
    #[error("keystream exhausted: past 2^32 blocks for one (key, nonce) pair")]
    CounterExhausted,
}

/// The `ChaCha` quarter round (RFC 8439 §2.1) on four state words.
///
/// ```text
/// a += b; d ^= a; d <<<= 16;
/// c += d; b ^= c; b <<<= 12;
/// a += b; d ^= a; d <<<= 8;
/// c += d; b ^= c; b <<<= 7;
/// ```
///
/// Takes `&mut` word references rather than indices: the caller owns the
/// four words (the RFC's § 2.1.1 shape), so borrow checking stays trivial.
// The RFC's §2.1 pseudocode names the four operands `a`, `b`, `c`, `d`; any
// renaming breaks line-for-line review against the spec (ADR-0009 posture).
#[allow(clippy::many_single_char_names)]
pub fn quarter_round(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
    let (x, y, z, w) = quarter_round_values(*a, *b, *c, *d);
    *a = x;
    *b = y;
    *c = z;
    *d = w;
}

/// The pure value form of the quarter round — the arithmetic cares whether
/// the words are in a state array or four locals, and the value form is
/// what both the reference-backed API and the state array reuse.
#[must_use]
#[allow(clippy::many_single_char_names)] // RFC §2.1 operand names, see above
pub fn quarter_round_values(a: u32, b: u32, c: u32, d: u32) -> (u32, u32, u32, u32) {
    let a = a.wrapping_add(b);
    let d = d ^ a;
    let d = d.rotate_left(16);
    let c = c.wrapping_add(d);
    let b = b ^ c;
    let b = b.rotate_left(12);
    let a = a.wrapping_add(b);
    let d = d ^ a;
    let d = d.rotate_left(8);
    let c = c.wrapping_add(d);
    let b = b ^ c;
    let b = b.rotate_left(7);
    (a, b, c, d)
}

/// One quarter round at fixed state positions (the RFC's QUARTERROUND(x, y,
/// z, w) — indices are compile-time constants at every call site, so the
/// accesses stay provably in-bounds and borrowable (each is a separate
/// statement; four disjoint `&mut s[i]` in one call is not borrowable).
#[allow(clippy::many_single_char_names)] // the RFC's a, b, c, d words
macro_rules! quarter_at {
    ($s:expr, $a:literal, $b:literal, $c:literal, $d:literal) => {{
        let (a, b, c, d) = ($s[$a], $s[$b], $s[$c], $s[$d]);
        let (a, b, c, d) = quarter_round_values(a, b, c, d);
        $s[$a] = a;
        $s[$b] = b;
        $s[$c] = c;
        $s[$d] = d;
    }};
}

/// One double round (RFC 8439 §2.3: one column round + one diagonal
/// round = the eight quarter rounds in the RFC's fixed schedule).
///
/// Crate-visible for [`hchacha20`](super::xchacha::hchacha20): `HChaCha20`
/// runs the same 20 rounds over a differently-laid-out state (M4,
/// draft-irtf-cfrg-xchacha §2.2).
pub(crate) fn double_round(s: &mut [u32; 16]) {
    // Column rounds.
    quarter_at!(s, 0, 4, 8, 12);
    quarter_at!(s, 1, 5, 9, 13);
    quarter_at!(s, 2, 6, 10, 14);
    quarter_at!(s, 3, 7, 11, 15);
    // Diagonal rounds.
    quarter_at!(s, 0, 5, 10, 15);
    quarter_at!(s, 1, 6, 11, 12);
    quarter_at!(s, 2, 7, 8, 13);
    quarter_at!(s, 3, 4, 9, 14);
}

/// The `ChaCha20` block function (RFC 8439 §2.3.1 pseudocode, exactly):
///
/// ```text
/// state = constants | key | counter | nonce
/// initial_state = state
/// 10 × inner_block(state)
/// state += initial_state
/// return serialize(state)
/// ```
///
/// Words are little-endian on the wire (`serialize` in the RFC).
#[must_use]
pub fn chacha20_block(
    key: &[u8; KEY_LEN],
    counter: u32,
    nonce: &[u8; NONCE_LEN],
) -> [u8; BLOCK_LEN] {
    let mut state: [u32; 16] = INITIAL_STATE;
    for (word, four) in state.iter_mut().skip(4).zip(key.chunks_exact(4)) {
        *word = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
    }
    state[12] = counter;
    for (word, four) in state.iter_mut().skip(13).zip(nonce.chunks_exact(4)) {
        *word = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
    }

    let initial = state;
    for _ in 0..10 {
        double_round(&mut state);
    }
    for (word, init) in state.iter_mut().zip(initial) {
        *word = word.wrapping_add(init);
    }

    let mut out = [0_u8; BLOCK_LEN];
    for (four, word) in out.chunks_exact_mut(4).zip(state) {
        four.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// The `ChaCha20` encryption function in place (RFC 8439 §2.4.1): the
/// keystream of block counter `counter`, `counter + 1`, … `XORed` over
/// successive 64-byte chunks; the short tail uses its keystream prefix
/// and the rest is discarded. Decryption is the same operation (the
/// cipher is XOR) — `encrypt` twice is the identity (tested, REQ-020).
///
/// Any input length is accepted; emptiness is a no-op `Ok(())`.
///
/// # Errors
///
/// [`ChaChaError::CounterExhausted`] when extending past 2^32 blocks
/// under one (key, nonce) — checked *before* the overflowing block is
/// emitted, so a refusal never leaks keystream reuse (REQ-021).
///
/// # Panics
///
/// Never: no panicking paths, no silent degradation (REQ-021).
pub fn encrypt_in_place(
    key: &[u8; KEY_LEN],
    counter: u32,
    nonce: &[u8; NONCE_LEN],
    data: &mut [u8],
) -> Result<(), ChaChaError> {
    // Exhaustion gate FIRST (fail before any byte is emitted): the last
    // block this call would need is `counter + blocks - 1`, and it must
    // stay inside the RFC's 2^32-block space (§2.8's P_MAX — one block
    // further is keystream reuse, the nonce-reuse hazard §4 forbids).
    let blocks = u64::try_from(data.len() / BLOCK_LEN)
        .ok()
        .and_then(|full| {
            if data.len() % BLOCK_LEN == 0 {
                Some(full)
            } else {
                full.checked_add(1)
            }
        })
        .ok_or(ChaChaError::CounterExhausted)?;
    let last = u64::from(counter)
        .checked_add(blocks.saturating_sub(1))
        .ok_or(ChaChaError::CounterExhausted)?;
    if last > u64::from(u32::MAX) {
        return Err(ChaChaError::CounterExhausted);
    }

    let mut counter = counter;
    // `chunks_mut` yields the ≤64-byte tail as the final chunk, so the
    // keystream prefix is the whole tail's cipher — the counter advances
    // only while another chunk follows, never past the last emitted block
    // (the gate above proves no block reaches 2^32, so no increment here
    // can overflow: single-block calls do not advance at all).
    let mut chunks = data.chunks_mut(BLOCK_LEN);
    while let Some(chunk) = chunks.next() {
        let keystream = chacha20_block(key, counter, nonce);
        for (byte, ks) in chunk.iter_mut().zip(keystream) {
            *byte ^= ks;
        }
        if chunks.len() > 0 {
            counter += 1;
        }
    }
    Ok(())
}
