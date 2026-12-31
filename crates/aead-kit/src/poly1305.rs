#![allow(clippy::indexing_slicing)]
// Scoped-allow justification (ADR-0009 §2 posture, recorded in ADR-0017 §3):
// this module unpacks `u64` limbs from 8-byte windows whose in-bounds-ness
// rests on `chunks_exact(8)` (zero remainder) and fixed 16/32-byte key
// slices, and serializes the tag through `copy_from_slice` into a
// fixed-size array. The workspace global deny is unchanged.

//! `Poly1305` — the one-time authenticator (RFC 8439 §2.5) and the
//! `ChaCha20`-based one-time-key derivation (§2.6).
//!
//! M2 of the ADR-0017 vendoring. A faithful Rust port of the public-domain
//! `poly1305-donna-64` (after D. J. Bernstein) — the 64-bit limb family the
//! ADR prescribes — restructured as one-shot total functions. The
//! `init`/`update`/`finish` streaming driver is inlined as a buffered loop
//! (`poly1305_mac_parts`, the multi-segment form M3's AEAD builds on);
//! the limb arithmetic below is untouched by the buffering above it.
//!
//! # One-time-key discipline (RFC 8439 §2.5, §2.6)
//!
//! The `(r, s)` pair MUST be unpredictable for every invocation —
//! reuse across two messages is the catastrophic failure mode, not a
//! gradual one. Callers either generate the pair fresh per message or
//! derive it via [`poly1305_key_gen`] (counter-zero `ChaCha20` block),
//! never a counter, and never a constant. `r` is clamped on load (the
//! §2.5 byte masks, expressed on the 44/42-bit limbs); `s` is used whole.
//!
//! # Constant-time posture (REQ-021, ADR-0017 §3)
//!
//! Wrapping `u64`/`u128` arithmetic only: no secret material flows through
//! control flow (the final `h − p` select is a branch-free bitmask, as in
//! `donna-64`), table lookups, or variable-time operations. The only
//! data-dependent path is the message-length tail split, and message
//! length is not secret in these protocols.
//!
//! Conformance vectors: `tests/vectors.rs` runs RFC 8439 §2.5.2, §2.6.2
//! and Appendix A.3 (#1–#11) — they are not optional conformance (ADR-0009
//! §3 posture, ADR-0017 §4). The A.3 edge cases (#5–#11) specifically
//! punish partial-reduction implementations; this port fully reduces.

use super::chacha::{chacha20_block, KEY_LEN, NONCE_LEN};

/// One-time-key length in bytes (RFC 8439 §2.5: 256 bits — 128-bit `r`
/// followed by 128-bit `s`).
pub const ONETIME_KEY_LEN: usize = 32;
/// Tag length in bytes (RFC 8439 §2.5: a 128-bit tag).
pub const TAG_LEN: usize = 16;

/// `donna-64` limb widths: `h0`/`h1` carry 44 bits, `h2` carries 42 (plus
/// the 2^128 `hibit` while absorbing).
const MASK44: u64 = 0x0fff_ffff_ffff;
const MASK42: u64 = 0x03ff_ffff_ffff;

/// Low 64 bits of a 128-bit partial product (the `LO` of `donna-64`):
/// truncation is the defined operation here — the limb above is carried
/// separately — not an accidental narrowing.
#[allow(clippy::cast_possible_truncation)]
fn lo(d: u128) -> u64 {
    d as u64
}

/// Load eight bytes as a little-endian `u64` (the `U8TO64` of `donna-64`).
fn load64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// One absorb step (the `donna-64` block loop body for a single 16-byte
/// block): `h = ((h + block) * r) mod p`, partially reduced. `hibit` is
/// `1 << 40` for full blocks (the 2^128 bit) and zero for the padded tail,
/// which already carries its 2^(8·len) bit as the `0x01` byte.
///
/// Limb names follow `donna-64` exactly so the port stays line-diffable
/// against the public-domain source.
///
/// Mutation-equivalence note (MUTATION.md): both `|` below compose bit
/// ranges that are disjoint for every input — `(t0 >> 44)` keeps bits
/// 0–19 while `(t1 << 20)` keeps bits 20–63, and `(t1 >> 24)` keeps bits
/// 0–39 while `hibit` is `0` or bit 40 — so the `| → ^` mutants there
/// change nothing observable.
#[allow(clippy::many_single_char_names)]
fn absorb(h: &mut [u64; 3], r: &[u64; 3], s1: u64, s2: u64, t0: u64, t1: u64, hibit: u64) {
    h[0] = h[0].wrapping_add(t0 & MASK44);
    h[1] = h[1].wrapping_add(((t0 >> 44) | (t1 << 20)) & MASK44);
    h[2] = h[2].wrapping_add(((t1 >> 24) & MASK42) | hibit);

    let (h0, h1, h2) = (u128::from(h[0]), u128::from(h[1]), u128::from(h[2]));
    let (r0, r1, r2) = (u128::from(r[0]), u128::from(r[1]), u128::from(r[2]));
    let (s1, s2) = (u128::from(s1), u128::from(s2));
    let d0 = h0 * r0 + h1 * s2 + h2 * s1;
    let mut d1 = h0 * r1 + h1 * r0 + h2 * s2;
    let mut d2 = h0 * r2 + h1 * r1 + h2 * r0;

    let mut c = lo(d0 >> 44);
    h[0] = lo(d0) & MASK44;
    d1 += u128::from(c);
    c = lo(d1 >> 44);
    h[1] = lo(d1) & MASK44;
    d2 += u128::from(c);
    c = lo(d2 >> 42);
    h[2] = lo(d2) & MASK42;
    h[0] = h[0].wrapping_add(c.wrapping_mul(5));
    c = h[0] >> 44;
    h[0] &= MASK44;
    h[1] = h[1].wrapping_add(c);
}

/// Full carry, conditional `h − p`, `s` addition and 128-bit little-endian
/// serialization (the `donna-64` finish path).
///
/// Mutation-equivalence note (MUTATION.md): every `|` below composes
/// disjoint ranges — the select pairs `(h & nmask) | g` split on
/// complementary masks by construction, `(s0 >> 44) | (s1 << 20)` is the
/// same disjoint shape as in [`absorb`], and `lo`'s `h0 | (h1 << 44)`
/// never overlaps (`h0` is masked to 44 bits). The `hi` composition is
/// disjoint in every reachable state: overlap needs `h1 = 2^44` with `h2`
/// odd, and that state would already mis-serialize in `donna-64` itself
/// (bit 24 would read `1` with no carry out), contradicting its
/// established correctness — so the `| → ^` mutants here are unobservable.
#[allow(clippy::many_single_char_names)]
fn freeze(h: &[u64; 3], s0: u64, s1: u64) -> [u8; TAG_LEN] {
    let (mut h0, mut h1, mut h2) = (h[0], h[1], h[2]);
    let mut c = h1 >> 44;
    h1 &= MASK44;
    h2 = h2.wrapping_add(c);
    c = h2 >> 42;
    h2 &= MASK42;
    h0 = h0.wrapping_add(c.wrapping_mul(5));
    c = h0 >> 44;
    h0 &= MASK44;
    h1 = h1.wrapping_add(c);
    c = h1 >> 44;
    h1 &= MASK44;
    h2 = h2.wrapping_add(c);
    c = h2 >> 42;
    h2 &= MASK42;
    h0 = h0.wrapping_add(c.wrapping_mul(5));
    c = h0 >> 44;
    h0 &= MASK44;
    h1 = h1.wrapping_add(c);

    // `h + -p`: borrows out of `g2`'s top bit iff `h < p`.
    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 44;
    g0 &= MASK44;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 44;
    g1 &= MASK44;
    let mut g2 = h2.wrapping_add(c).wrapping_sub(1 << 42);

    // Branch-free select: all-ones mask iff `h >= p` (no borrow).
    let mask = (g2 >> 63).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;

    // `h = h + s`, then the low 128 bits go on the wire little-endian.
    h0 = h0.wrapping_add(s0 & MASK44);
    c = h0 >> 44;
    h0 &= MASK44;
    h1 = h1.wrapping_add((((s0 >> 44) | (s1 << 20)) & MASK44).wrapping_add(c));
    c = h1 >> 44;
    h1 &= MASK44;
    h2 = h2.wrapping_add(((s1 >> 24) & MASK42).wrapping_add(c));
    h2 &= MASK42;

    let lo = h0 | (h1 << 44);
    let hi = (h1 >> 20) | (h2 << 24);
    let mut tag = [0u8; TAG_LEN];
    tag[0..8].copy_from_slice(&lo.to_le_bytes());
    tag[8..16].copy_from_slice(&hi.to_le_bytes());
    tag
}

/// The `Poly1305` one-time authenticator (RFC 8439 §2.5): `MAC` the
/// message under the 32-byte one-time `(r, s)` key. The `A.3` edge cases
/// (#5–#11) pin full reduction of the accumulator — `donna-64`'s partial
/// reduction is completed here before `s` is added.
#[must_use]
pub fn poly1305_mac(msg: &[u8], key: &[u8; ONETIME_KEY_LEN]) -> [u8; TAG_LEN] {
    poly1305_mac_parts(&[msg], key)
}

/// Multi-segment variant of [`poly1305_mac`], crate-visible for the AEAD
/// layer: authenticates the concatenation of `parts` without ever
/// materializing it — the M3 MAC spans `aad || pad || ciphertext ||
/// pad || lengths`, which must not sit whole in memory beside the key
/// schedule. Output-identical to [`poly1305_mac`] over the concatenated
/// bytes: the §2.5 rule is positional (full 16-byte units always take
/// the 2^128 `hibit`; only a short final tail takes the `0x01` byte),
/// so segment boundaries are invisible to the sum.
pub(crate) fn poly1305_mac_parts(parts: &[&[u8]], key: &[u8; ONETIME_KEY_LEN]) -> [u8; TAG_LEN] {
    // The §2.5 byte clamp (`r[3,7,11,15] &= 15`, `r[4,8,12] &= 252`)
    // expressed on the `donna-64` limbs. Mutation-equivalence note
    // (MUTATION.md): `(t0 >> 44) | (t1 << 20)` composes bits 0–19 with
    // bits 20–63 — disjoint for every key — so the `| → ^` mutant is
    // unobservable.
    let t0 = load64(&key[0..8]);
    let t1 = load64(&key[8..16]);
    let r = [
        t0 & 0x0ffc_0fff_ffff,
        ((t0 >> 44) | (t1 << 20)) & 0x0fff_ffc0_ffff,
        (t1 >> 24) & 0x000f_ffff_fc0f,
    ];
    let s0 = load64(&key[16..24]);
    let s1 = load64(&key[24..32]);

    let mut h = [0u64; 3];
    let r1_times_5 = r[1].wrapping_mul(5 << 2);
    let r2_times_5 = r[2].wrapping_mul(5 << 2);

    // Single buffered path (the streaming driver the M2 docs defer to M3):
    // whole blocks absorb with the 2^128 `hibit`; at most 15 bytes wait in
    // `pending` for the next segment. Segment boundaries are invisible to
    // the sum — the §2.5 rule is positional — so this equals [`poly1305_mac`]
    // over the concatenation.
    //
    // Mutation-equivalence note (MUTATION.md): `> → >=` on the branch
    // below is unobservable — with `pending_len == 0`, `need` is 16 and
    // the fill either absorbs the first block immediately (identical to
    // the direct path) or buffers a short rest exactly as the tail logic
    // would. `need` itself is pinned by
    // `parts_equal_mac_over_concatenation_for_adversarial_splits`: `- → +`
    // overflows the 16-byte buffer whenever a longer segment follows a
    // partial one, so the test's long-second-segment cases kill it.
    let mut pending = [0u8; 16];
    let mut pending_len: usize = 0;
    for part in parts {
        let mut rest = *part;
        if pending_len > 0 {
            let need = 16 - pending_len;
            let take = need.min(rest.len());
            let (head, tail) = rest.split_at(take);
            pending[pending_len..pending_len + take].copy_from_slice(head);
            pending_len += take;
            rest = tail;
            if pending_len == 16 {
                absorb(
                    &mut h,
                    &r,
                    r1_times_5,
                    r2_times_5,
                    load64(&pending[0..8]),
                    load64(&pending[8..16]),
                    1 << 40,
                );
                pending_len = 0;
            }
        }
        let mut blocks = rest.chunks_exact(16);
        for block in &mut blocks {
            absorb(
                &mut h,
                &r,
                r1_times_5,
                r2_times_5,
                load64(&block[0..8]),
                load64(&block[8..16]),
                1 << 40,
            );
        }
        // The remainder is shorter than 16 by construction, so it always
        // fits the buffer; a later segment may still complete the block.
        let tail = blocks.remainder();
        if !tail.is_empty() {
            pending[..tail.len()].copy_from_slice(tail);
            pending_len = tail.len();
        }
    }
    if pending_len > 0 {
        pending[pending_len] = 1;
        for byte in &mut pending[pending_len + 1..] {
            *byte = 0;
        }
        absorb(
            &mut h,
            &r,
            r1_times_5,
            r2_times_5,
            load64(&pending[0..8]),
            load64(&pending[8..16]),
            0,
        );
    }
    freeze(&h, s0, s1)
}

/// Derive the one-time `Poly1305` key from a session key (RFC 8439 §2.6.1):
/// the first 256 bits of the `ChaCha20` block function at counter zero.
/// The session key is the same 256-bit key the cipher uses, so the
/// [`chacha`](super::chacha) length constants apply.
#[must_use]
pub fn poly1305_key_gen(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> [u8; ONETIME_KEY_LEN] {
    let block = chacha20_block(key, 0, nonce);
    let mut out = [0u8; ONETIME_KEY_LEN];
    out.copy_from_slice(&block[..ONETIME_KEY_LEN]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Segmentation invariance: the AEAD layer feeds [`poly1305_mac_parts`]
    /// a fixed 5-segment shape (`aad || pad || ct || pad || lengths`), so
    /// only a direct unit test can pin the buffering against adversarial
    /// splits — including a long segment after a partial one, where the
    /// `- → +` mutant on `need` overflows the buffer (test fails) instead
    /// of absorbing (test passes). Every split point is exercised so no
    /// off-by-one in the fill/tail handoff can hide between cases.
    #[test]
    fn parts_equal_mac_over_concatenation_for_adversarial_splits() {
        let key = [0x42u8; ONETIME_KEY_LEN];
        for len in [0, 1, 15, 16, 17, 31, 32, 33, 48, 100] {
            // The mod-256 fold of `as u8` is the deterministic byte
            // pattern itself (max i*31+7 = 3076); any "fix" would change
            // the test data, not just the lint surface.
            #[allow(clippy::cast_possible_truncation)]
            let msg: Vec<u8> = (0..len).map(|i: usize| (i * 31 + 7) as u8).collect();
            let want = poly1305_mac(&msg, &key);
            for split in 0..=len {
                let (a, b) = msg.split_at(split);
                assert_eq!(
                    poly1305_mac_parts(&[a, b], &key),
                    want,
                    "split at {split} of {len}"
                );
                let (c, d) = b.split_at(b.len() / 2);
                assert_eq!(
                    poly1305_mac_parts(&[a, c, d], &key),
                    want,
                    "three-way split at {split} of {len}"
                );
            }
        }
    }
}
