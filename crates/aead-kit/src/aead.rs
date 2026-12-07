#![allow(clippy::indexing_slicing)]
// Scoped-allow justification (ADR-0009 §2 posture, recorded in ADR-0017 §3):
// this module slices a fixed 16-byte zero pad (`&ZEROS[..pad]`, where
// `pad < 16` by remainder construction) and fixed 8-byte halves of the
// length block. The workspace global deny is unchanged; everything else
// stays denied.

//! `ChaCha20-Poly1305` AEAD — the composition (RFC 8439 §2.8).
//!
//! M3 of the ADR-0017 vendoring, built from the M1 stream cipher and the
//! M2 authenticator exactly as the RFC's §2.8.1 pseudocode composes them:
//! the one-time key comes from [`poly1305_key_gen`]
//! (counter zero), the body is encrypted with counter one, and the tag
//! covers `aad || pad16(aad) || ciphertext || pad16(ciphertext) ||
//! le64(aad_len) || le64(ct_len)` — assembled here as segments through
//! `poly1305_mac_parts`, never
//! materialized whole beside the key schedule.
//!
//! # Nonce shape (RFC 8439 §2.8.1)
//!
//! The RFC composes the 96-bit nonce as `constant | iv` (32-bit fixed
//! sender id, then 64-bit IV). That split is the caller's protocol
//! decision; this layer takes the composed 12 bytes ([`NONCE_LEN`]).
//!
//! # Decrypt order (RFC 8439 Appendix A.5)
//!
//! "We will check the tag and then (assuming that it validates) decrypt
//! the ciphertext." Verify-before-decrypt is also the safer API shape: a
//! failed [`aead_decrypt_in_place`] returns [`AeadError::AuthenticationFailed`]
//! with the caller's buffer bit-identical (tested), so unauthenticated
//! bytes are never mistaken for plaintext.
//!
//! # Constant-time posture (REQ-021, ADR-0017 §3)
//!
//! The tag comparison accumulates `XOR` differences under `OR` and tests
//! the accumulator once — no early exit, no secret-dependent branch. The
//! `0x01`-byte tail rule inherits the M2 length-only data dependence
//! (message length is not secret in these protocols).
//!
//! Conformance vectors: `tests/vectors.rs` runs RFC 8439 §2.8.2 (encrypt)
//! and Appendix A.5 (decrypt) — they are not optional conformance
//! (ADR-0009 §3 posture, ADR-0017 §4).

use super::chacha::{encrypt_in_place, ChaChaError, KEY_LEN, NONCE_LEN};
use super::poly1305::{poly1305_key_gen, poly1305_mac_parts, TAG_LEN};

/// Pad length for one `pad16` run (RFC 8439 §2.8.1): zero when the input
/// is already block-aligned, else the bytes to the next boundary.
fn pad_len(len: usize) -> usize {
    (16 - len % 16) % 16
}

/// Typed error surface (total operations, pattern REQ-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AeadError {
    /// The plaintext needs more than 2^32 − 1 keystream blocks from
    /// counter one — past RFC 8439 §2.8's `P_MAX` (256 GB). The refusal
    /// inherits the M1 gate: it fires *before* any byte is emitted, so a
    /// refusal never leaks keystream reuse (REQ-021). Only reachable past
    /// 256 GiB in one call, hence not CI-exercisable; the variant keeps
    /// the API total rather than truncating the length type.
    #[error("plaintext past P_MAX: more than 2^32 - 1 blocks from counter one")]
    CounterExhausted,
    /// Tag mismatch: the ciphertext, the AAD, the key or the nonce is not
    /// what the tag was computed over. The buffer is untouched — no bytes
    /// were decrypted (tested).
    #[error("authentication failed: tag mismatch, buffer untouched")]
    AuthenticationFailed,
}

impl From<ChaChaError> for AeadError {
    fn from(_: ChaChaError) -> Self {
        // `ChaChaError` has exactly one variant — the counter gate — so
        // this mapping is total by construction, not a catch-all.
        Self::CounterExhausted
    }
}

/// Constant-time tag equality: `OR`-accumulated `XOR` differences, tested
/// once. Mutation note (MUTATION.md): the `| → ^` mutant is observable —
/// two differences with the same `XOR` value cancel under `^` but stick
/// under `|` — and the double-tamper test pins exactly that (`tag[0]` and
/// `tag[1]` flipped by the same bit). `== → !=` on the return is killed
/// by every valid-decrypt test.
fn tags_equal(a: &[u8; TAG_LEN], b: &[u8; TAG_LEN]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// The §2.8.1 MAC input as authenticator segments: `aad`, its `pad16`,
/// the ciphertext, its `pad16`, then the 16-byte length block
/// (`le64(aad_len) || le64(ct_len)`). Empty pads are no-op segments —
/// the buffered driver skips them without branching on secrets.
fn mac_segments<'a>(
    aad: &'a [u8],
    ciphertext: &'a [u8],
    lengths: &'a [u8; 16],
    pad_aad: &'a [u8],
    pad_ct: &'a [u8],
) -> [&'a [u8]; 5] {
    [aad, pad_aad, ciphertext, pad_ct, lengths]
}

/// The `ChaCha20-Poly1305` encryption function (RFC 8439 §2.8.1): encrypt
/// `data` in place with counter one, return the 16-byte tag over the AAD
/// and the ciphertext. Decryption is [`aead_decrypt_in_place`] with the
/// returned tag — encrypt-then-decrypt is the identity (tested, REQ-020).
///
/// # Errors
///
/// [`AeadError::CounterExhausted`] when the plaintext runs past `P_MAX`
/// under this nonce — checked by the M1 gate *before* any byte is
/// emitted, so a refusal never leaks keystream reuse (REQ-021).
///
/// # Panics
///
/// Never: no panicking paths, no silent degradation (REQ-021).
pub fn aead_encrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
) -> Result<[u8; TAG_LEN], AeadError> {
    // Counter zero is spent on the one-time key, counter one starts the
    // body — the RFC's exact split. The `?` below is the P_MAX gate: with
    // counter one it fires exactly past (2^32 − 1) · 64 bytes = P_MAX.
    let otk = poly1305_key_gen(key, nonce);
    encrypt_in_place(key, 1, nonce, data)?;
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(data.len() as u64).to_le_bytes());
    let zeros = [0u8; 16];
    let segments = mac_segments(
        aad,
        data,
        &lengths,
        &zeros[..pad_len(aad.len())],
        &zeros[..pad_len(data.len())],
    );
    Ok(poly1305_mac_parts(&segments, &otk))
}

/// The `ChaCha20-Poly1305` decryption function (RFC 8439 Appendix A.5
/// order): recompute the tag over the AAD and the ciphertext and compare
/// in constant time; only on a match decrypt `data` in place. A mismatch
/// is [`AeadError::AuthenticationFailed`] with `data` untouched.
///
/// # Errors
///
/// [`AeadError::AuthenticationFailed`] on any tag mismatch (wrong key,
/// nonce, AAD, ciphertext or tag — all five are pinned by tests);
/// [`AeadError::CounterExhausted`] only past `P_MAX`, as in encryption.
///
/// # Panics
///
/// Never: no panicking paths, no silent degradation (REQ-021).
pub fn aead_decrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AeadError> {
    let otk = poly1305_key_gen(key, nonce);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(data.len() as u64).to_le_bytes());
    let zeros = [0u8; 16];
    let segments = mac_segments(
        aad,
        data,
        &lengths,
        &zeros[..pad_len(aad.len())],
        &zeros[..pad_len(data.len())],
    );
    // Verify first (A.5 order): the buffer is still ciphertext here, so a
    // refusal cannot leak or leave behind partial plaintext.
    if !tags_equal(&poly1305_mac_parts(&segments, &otk), tag) {
        return Err(AeadError::AuthenticationFailed);
    }
    // Same (counter, length) the encryption gate already admitted, so
    // this `?` is unreachable in a verify-then-decrypt of our own output —
    // kept total rather than unwrapped (REQ-021).
    encrypt_in_place(key, 1, nonce, data)?;
    Ok(())
}
