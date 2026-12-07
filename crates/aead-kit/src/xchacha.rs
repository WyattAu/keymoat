#![allow(clippy::indexing_slicing)]
// Scoped-allow justification (ADR-0009 §2 posture, recorded in ADR-0017 §3):
// this module unpacks word-quads from 4-byte windows whose in-bounds-ness
// rests on `chunks_exact(4)` (zero remainder) and builds the 12-byte
// sub-nonce from fixed 4-byte halves. The workspace global deny is
// unchanged; everything else stays denied.

//! `HChaCha20`, `XChaCha20` and `AEAD_XChaCha20_Poly1305`
//! (draft-irtf-cfrg-xchacha-03 §2).
//!
//! M4 of the ADR-0017 vendoring. The 192-bit nonce buys random-nonce
//! safety (≈2^96 messages to a 50% collision, §2.1): `HChaCha20` turns the
//! key and the nonce's first 16 bytes into a subkey, and the remainder
//! (`00 00 00 00 || nonce[16..24]`) feeds the M1/M3 constructions unchanged.
//! The draft is expired but is the de-facto spec (`libsodium`, `WireGuard`,
//! Go `x/crypto`) — the layer pins its vectors, not its status.
//!
//! # The `HChaCha20` difference (the classic implementation bug)
//!
//! Same state layout as `ChaCha20` except the last row is the 128-bit
//! nonce (no counter), the same 20 rounds — and then **no feed-forward**:
//! the output is rows 0–3 and 12–15 of the final state, *not*
//! `state + initial` as in [`chacha20_block`](super::chacha::chacha20_block).
//! Adding the initial state here (or emitting the middle rows) silently
//! derives a different subkey for every message; the §2.2.1 vector pins
//! the exact output rows (REQ-020).
//!
//! # Nonce halves are domain-separated by position, not by value
//!
//! Reusing the last 8 nonce bytes under a different first 16 re-derives a
//! fresh subkey (and vice versa) — the draft's §2.1 argument — so either
//! half alone carries no reuse hazard. The misuse tests pin both halves.
//!
//! # Constant-time posture (REQ-021, ADR-0017 §3)
//!
//! Same arithmetic as the M1 rounds (additions, XORs, fixed rolls) plus
//! the M3 comparison: no secret material flows through control flow,
//! table lookups or variable-time operations.
//!
//! Conformance vectors: `tests/vectors.rs` runs draft §2.2.1 (`HChaCha20`),
//! A.1 (`AEAD_XChaCha20_Poly1305`), A.2.1/A.2.2 (`XChaCha20`, counters 0
//! and 1) — they are not optional conformance (ADR-0009 §3 posture,
//! ADR-0017 §4).

use super::aead::{aead_decrypt_in_place, aead_encrypt_in_place, AeadError};
use super::chacha::{
    double_round, encrypt_in_place, ChaChaError, KEY_LEN, NONCE_LEN, STATE_CONSTANTS,
};
use super::poly1305::TAG_LEN;

/// `HChaCha20` nonce length in bytes (draft §2.2: the 128-bit first half
/// of the extended nonce — the "counter replaced by nonce" row).
pub const HNONCE_LEN: usize = 16;
/// `XChaCha20` nonce length in bytes (draft §2: a 192-bit nonce).
pub const XNONCE_LEN: usize = 24;

/// `HChaCha20` (draft §2.2): the key and the 128-bit nonce laid out as
/// `constants | key | nonce` (no counter), 20 rounds, then rows 0–3 and
/// 12–15 serialized little-endian — with no feed-forward add, unlike
/// [`chacha20_block`](super::chacha::chacha20_block).
///
/// Total function: any key and any 128-bit nonce produce a 256-bit subkey.
#[must_use]
pub fn hchacha20(key: &[u8; KEY_LEN], nonce: &[u8; HNONCE_LEN]) -> [u8; KEY_LEN] {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&STATE_CONSTANTS);
    for (word, four) in state.iter_mut().skip(4).zip(key.chunks_exact(4)) {
        *word = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
    }
    // The last row is the whole 128-bit nonce: bytes 0–3 of the nonce
    // land where `ChaCha20` keeps the block counter (draft §2.2 figure).
    for (word, four) in state.iter_mut().skip(12).zip(nonce.chunks_exact(4)) {
        *word = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
    }

    for _ in 0..10 {
        double_round(&mut state);
    }

    // Rows 0 and 3 only — the middle rows are discarded by definition
    // (§3.1: the output indices are the public inputs, constant + nonce).
    // Mutation note (MUTATION.md): swapping an output word with a middle
    // row is killed by the §2.2.1 vector (every output word is pinned);
    // `+` on the serialize (feed-forward) breaks the subkey likewise.
    let mut subkey = [0u8; KEY_LEN];
    for (four, word) in subkey.chunks_exact_mut(4).zip([
        state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15],
    ]) {
        four.copy_from_slice(&word.to_le_bytes());
    }
    subkey
}

/// Split the 192-bit nonce (draft §2.3.1): the first 16 bytes feed
/// [`hchacha20`], the last 8 become the `ChaCha20` nonce's tail behind
/// four `NUL` bytes (the RFC 8439 12-byte shape).
fn split_nonce(xnonce: &[u8; XNONCE_LEN]) -> ([u8; HNONCE_LEN], [u8; NONCE_LEN]) {
    let mut hnonce = [0u8; HNONCE_LEN];
    hnonce.copy_from_slice(&xnonce[..HNONCE_LEN]);
    let mut subnonce = [0u8; NONCE_LEN];
    subnonce[4..].copy_from_slice(&xnonce[HNONCE_LEN..]);
    (hnonce, subnonce)
}

/// The `XChaCha20` stream cipher in place (draft §2.3.1): subkey via
/// [`hchacha20`], then the M1 cipher from block counter `counter`.
/// Decryption is the same operation (XOR) — encrypt twice is the identity
/// (tested, REQ-020).
///
/// # Errors
///
/// [`ChaChaError::CounterExhausted`] past 2^32 blocks under one
/// (key, nonce) — the M1 gate, before any byte is emitted (REQ-021).
///
/// # Panics
///
/// Never: no panicking paths, no silent degradation (REQ-021).
pub fn xchacha20_encrypt_in_place(
    key: &[u8; KEY_LEN],
    counter: u32,
    xnonce: &[u8; XNONCE_LEN],
    data: &mut [u8],
) -> Result<(), ChaChaError> {
    let (hnonce, subnonce) = split_nonce(xnonce);
    let subkey = hchacha20(key, &hnonce);
    encrypt_in_place(&subkey, counter, &subnonce, data)
}

/// The `AEAD_XChaCha20_Poly1305` encryption function (draft §2):
/// subkey via [`hchacha20`], then the M3 AEAD from counter one. Returns
/// the 16-byte tag over the AAD and the ciphertext.
///
/// # Errors
///
/// [`AeadError::CounterExhausted`] past `P_MAX` under this nonce — the M1
/// gate, before any byte is emitted (REQ-021); [`AeadError`] otherwise
/// only arises on the decrypt path.
///
/// # Panics
///
/// Never: no panicking paths, no silent degradation (REQ-021).
pub fn xchacha20_aead_encrypt_in_place(
    key: &[u8; KEY_LEN],
    xnonce: &[u8; XNONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
) -> Result<[u8; TAG_LEN], AeadError> {
    let (hnonce, subnonce) = split_nonce(xnonce);
    let subkey = hchacha20(key, &hnonce);
    aead_encrypt_in_place(&subkey, &subnonce, aad, data)
}

/// The `AEAD_XChaCha20_Poly1305` decryption function: recompute the tag
/// and compare in constant time (M3), decrypting only on a match. A
/// mismatch is [`AeadError::AuthenticationFailed`] with `data` untouched.
///
/// # Errors
///
/// [`AeadError::AuthenticationFailed`] on any tag mismatch (wrong key,
/// nonce, AAD, ciphertext or tag — all pinned by tests);
/// [`AeadError::CounterExhausted`] only past `P_MAX`, as in encryption.
///
/// # Panics
///
/// Never: no panicking paths, no silent degradation (REQ-021).
pub fn xchacha20_aead_decrypt_in_place(
    key: &[u8; KEY_LEN],
    xnonce: &[u8; XNONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AeadError> {
    let (hnonce, subnonce) = split_nonce(xnonce);
    let subkey = hchacha20(key, &hnonce);
    aead_decrypt_in_place(&subkey, &subnonce, aad, data, tag)
}
