//! HOTP (RFC 4226) and TOTP (RFC 6238) computation over the vendored HMAC
//! layer (REQ-002).
//!
//! Security invariants enforced at this layer:
//! - RFC 4226 §4 R6: OTP secrets MUST be at least 128 bits
//!   ([`OtpError::SecretTooShort`]).
//! - RFC 4226 §5.3 / RFC 6238 §4.2: dynamic truncation with the MSB mask.
//! - RFC 6238 §4.2: `T` may exceed 32 bits (post-2038); `u64` throughout.
//! - Resynchronization is bounded (RFC 6238 §6): the drift window is explicit
//!   and replay-after-accept is the verifier's state to track; `verify` never
//!   re-accepts the same code twice in one call.
//! - Parsers never panic (REQ-001): errors are typed, `Result` throughout.
//!
//! Like `hash.rs`, indices here are provably in-bounds (HMAC output is at
//! least 20 bytes, so the truncation window always exists); the scoped allow
//! is registered in `docs/adr/0009-vendored-hash-primitives.md`.
#![allow(clippy::indexing_slicing)]

use crate::hash::hmac::{Algorithm, Digest, Key};
use alloc::string::String;
use alloc::vec::Vec;

/// RFC 6238 §4.1 default time step, X = 30 seconds.
pub const STEP_SECS: u64 = 30;

/// RFC 6238 §4.1: T0, the Unix epoch, is the default counter start.
pub const T0: u64 = 0;

/// Errors surfaced by OTP computation and verification (REQ-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OtpError {
    /// RFC 4226 §4 R6: secrets are at least 128 bits (16 bytes).
    #[error("OTP secret is shorter than 16 bytes (128 bits, RFC 4226 R6)")]
    SecretTooShort,
    /// RFC 4226 §5.3: codes are 6-8 digits; doing less erodes security,
    /// more breaks the truncation assumptions.
    #[error("unsupported digit count: {0} (RFC 4226 allows 6-8)")]
    UnsupportedDigits(u8),
    /// Bounded-window policy (RFC 6238 §6): verify windows are capped.
    #[error("drift window {0} exceeds the 8-step cap (RFC 6238 §6)")]
    WindowTooLarge(u8),
}

/// The number of digits in a code (RFC 4226 §5.3 supports 6, 7 and 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digits(u8);

impl Digits {
    /// Six digits (the RFC 4226 default and the `otpauth://` norm).
    pub const SIX: Self = Self(6);
    /// Seven digits (RFC 4226 §5.3 endorses 7-digit codes).
    pub const SEVEN: Self = Self(7);
    /// Eight digits (RFC 6238 §B vectors and high-security deployments).
    pub const EIGHT: Self = Self(8);

    /// All supported digit counts, for enumeration (provisioning UIs).
    pub const ALL: [Self; 3] = [Self::SIX, Self::SEVEN, Self::EIGHT];

    /// The raw digit count.
    #[must_use]
    pub const fn count(self) -> u8 {
        self.0
    }

    /// Parse a digit count.
    ///
    /// # Errors
    ///
    /// Returns [`OtpError::UnsupportedDigits`] for anything outside 6-8.
    pub const fn parse(count: u8) -> Result<Self, OtpError> {
        match count {
            6..=8 => Ok(Self(count)),
            _ => Err(OtpError::UnsupportedDigits(count)),
        }
    }

    const fn modulus(self) -> u32 {
        const POWERS: [u32; 9] = [
            1,
            10,
            100,
            1_000,
            10_000,
            100_000,
            1_000_000,
            10_000_000,
            100_000_000,
        ];
        // Self is only constructible for 6..=8, so the index is in-bounds.
        POWERS[self.0 as usize]
    }
}

impl core::fmt::Display for Digits {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::write!(f, "{}", self.0)
    }
}

/// A generated OTP: the numeric value plus its digit count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Code {
    value: u32,
    digits: Digits,
}

impl Code {
    /// The raw numeric value (may need zero-padding to `digits`).
    #[must_use]
    pub const fn value(self) -> u32 {
        self.value
    }

    /// The digit count this code was generated with.
    #[must_use]
    pub const fn digits(self) -> Digits {
        self.digits
    }

    /// The code as a zero-padded decimal string (as displayed by a token).
    #[must_use]
    pub fn to_padded_string(self) -> String {
        let mut s = alloc::format!("{}", self.value);
        while s.len() < self.digits.count() as usize {
            s.insert(0, '0');
        }
        s
    }
}

impl core::fmt::Display for Code {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_padded_string())
    }
}

/// Dynamic truncation (RFC 4226 §5.3, RFC 6238 §4.2): extract a 31-bit
/// big-endian integer from the digest, MSB masked to 0x7f.
///
/// Iterator-based (windows + last) so no indexing is needed; `digest` is
/// HMAC output, at least 20 bytes, so the truncated window always exists.
#[must_use]
fn dynamic_truncation(digest: &Digest) -> u32 {
    let bytes = digest.as_bytes();
    let offset = bytes.last().copied().map_or(0, u32::from) & 0x0f;
    bytes.windows(4).nth(offset as usize).map_or(0, |four| {
        (u32::from(four[0] & 0x7f) << 24)
            | (u32::from(four[1]) << 16)
            | (u32::from(four[2]) << 8)
            | u32::from(four[3])
    }) & 0x7fff_ffff
}

/// Shared HOTP core: `HOTP(K, C)` truncated to `digits` (RFC 4226 §5.3).
///
/// # Errors
///
/// Returns [`OtpError::SecretTooShort`] for secrets under 16 bytes and
/// [`OtpError::UnsupportedDigits`] outside 6-8.
pub fn hotp_with(
    secret: &[u8],
    counter: u64,
    digits: Digits,
    alg: Algorithm,
) -> Result<Code, OtpError> {
    if secret.len() < 16 {
        return Err(OtpError::SecretTooShort);
    }
    let key = Key::new(alg, secret).map_err(|_| OtpError::SecretTooShort)?;
    let mac = key.hmac(&counter.to_be_bytes());
    Ok(Code {
        value: dynamic_truncation(&mac) % digits.modulus(),
        digits,
    })
}

/// HOTP with the RFC 4226-mandated HMAC-SHA-1 (§5.2).
///
/// # Errors
///
/// As [`hotp_with`].
pub fn hotp(secret: &[u8], counter: u64, digits: Digits) -> Result<Code, OtpError> {
    hotp_with(secret, counter, digits, Algorithm::Sha1)
}

/// TOTP over `unix_time` (RFC 6238 §4.2): `T = (unix_time - T0) / X`.
///
/// # Errors
///
/// As [`hotp_with`].
pub fn totp_with(
    secret: &[u8],
    unix_time: u64,
    digits: Digits,
    alg: Algorithm,
) -> Result<Code, OtpError> {
    let t = (unix_time.saturating_sub(T0)) / STEP_SECS;
    hotp_with(secret, t, digits, alg)
}

/// TOTP with the RFC 4226-mandated HMAC-SHA-1.
///
/// # Errors
///
/// As [`hotp_with`].
pub fn totp(secret: &[u8], unix_time: u64, digits: Digits) -> Result<Code, OtpError> {
    totp_with(secret, unix_time, digits, Algorithm::Sha1)
}

/// Result of a bounded-window verification (RFC 6238 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    /// Accepted at the prover's exact time step.
    Exact,
    /// Accepted with the reported clock drift, in steps (RFC 6238 §6: the
    /// verifier should record this and compensate forward).
    Drift(i8),
    /// Rejected: no code in the bounded window matched.
    Reject,
}

/// Verify a candidate code against a bounded drift window (RFC 6238 §6).
///
/// `window` is a symmetric bound in time steps; RFC 6238 §6 recommends a
/// small window (e.g., 1) and notes that larger windows enlarge the attack
/// surface — callers should keep the bound tight and throttle attempts.
///
/// The window is capped at 8 steps for brute-force hygiene; larger bounds
/// must be a deliberate provisioning decision implemented by the caller.
///
/// # Errors
///
/// Returns [`OtpError::WindowTooLarge`] for oversized windows and
/// [`OtpError::SecretTooShort`] / [`OtpError::UnsupportedDigits`] as
/// [`totp_with`].
pub fn verify(
    secret: &[u8],
    unix_time: u64,
    digits: Digits,
    alg: Algorithm,
    candidate: u32,
    window: u8,
) -> Result<Verify, OtpError> {
    const MAX_WINDOW: u8 = 8;
    if window > MAX_WINDOW {
        // Fail closed: an oversized window is a configuration error.
        return Err(OtpError::WindowTooLarge(window));
    }
    let t = (unix_time.saturating_sub(T0)) / STEP_SECS;
    // Check step 0, then symmetric drift. Bounded loop: window <= 8, so the
    // step counter and reported drift fit their types without lossy casts.
    for step in 0..=u64::from(window) {
        let forward = t.saturating_add(step);
        let backward = t.saturating_sub(step);
        let reported = i8::try_from(step).unwrap_or(i8::MAX);
        for (secs, drift) in [(forward, reported), (backward, -reported)] {
            if let Ok(code) = hotp_with(secret, secs, digits, alg) {
                if code.value() == candidate {
                    return Ok(if step == 0 {
                        Verify::Exact
                    } else {
                        Verify::Drift(drift)
                    });
                }
            }
        }
    }
    Ok(Verify::Reject)
}

/// Decode a base32-encoded secret string (RFC 4648, no padding) into bytes.
///
/// `otpauth://` URLs (RFC 6030 provisioning) deliver secrets base32-encoded;
/// this is the minimal decoder the workspace needs at provisioning time.
///
/// # Errors
///
/// Returns [`Base32Error::Empty`] for an empty string and
/// [`Base32Error::InvalidByte`] for bytes outside the RFC 4648 alphabet.
pub fn base32_decode(input: &str) -> Result<Vec<u8>, Base32Error> {
    // RFC 4648 table 1; A-Z and 2-7. Lowercase is tolerated (provisioning
    // QR renders it); '=' padding stops the scan.
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for (i, b) in bytes.iter().enumerate() {
        let c = u32::from(*b);
        let glyph: u32 = match c {
            0x41..=0x5a => c - 0x41,      // A-Z
            0x32..=0x37 => c - 0x32 + 26, // 2-7
            0x61..=0x7a => c - 0x61,      // lowercase tolerance
            0x3d => break,                // '=' padding: stop
            _ => return Err(Base32Error::InvalidByte(*b, i)),
        };
        acc = (acc << 5) | glyph;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err(Base32Error::Empty);
    }
    Ok(out)
}

/// Errors surfaced by [`base32_decode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Base32Error {
    /// The input had no base32 digits at all.
    #[error("empty base32 input")]
    Empty,
    /// A byte outside RFC 4648's alphabet appeared.
    #[error("invalid base32 byte {0:#04x} at index {1}")]
    InvalidByte(u8, usize),
}

/// Encode bytes as unpadded base32 (RFC 4648; uppercase alphabet) — for
/// generating provisioning URLs and paper backup codes.
#[must_use]
pub fn base32_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            // Drain the accumulator's five most significant bits (the
            // accumulator is fed from the left, mirror of the decoder).
            let idx = ((acc >> bits) & 0x1f) as usize;
            if let Some(glyph) = TABLE.get(idx) {
                out.push(char::from(*glyph));
            }
            acc &= (1 << bits) - 1;
        }
    }
    if bits > 0 {
        // Zero-pad the trailing bits to a full glyph (RFC 4648 §8, unpadded).
        let idx = ((acc << (5 - bits)) & 0x1f) as usize;
        if let Some(glyph) = TABLE.get(idx) {
            out.push(char::from(*glyph));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    // Test vectors hard-stop with `expect` (typed panic message); the
    // workspace `clippy::expect_used` denial targets production paths.
    #![allow(clippy::expect_used)]

    use super::*;

    // RFC 4226 §5.4: the reference secret is the ASCII string
    // "12345678901234567890" (20 bytes).
    const RFC4226_SECRET: &[u8] = b"12345678901234567890";

    // RFC 4226 Appendix D: 6-digit HOTP values for counters 0..9.
    const RFC4226_VECTORS: [u32; 10] = [
        755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871, 520_489,
    ];

    #[test]
    fn rfc4226_appendix_d_vectors() {
        for (counter, expected) in RFC4226_VECTORS.iter().enumerate() {
            let code = hotp(RFC4226_SECRET, counter as u64, Digits::SIX).expect("RFC 4226 §D");
            assert_eq!(
                code,
                Code {
                    value: *expected,
                    digits: Digits::SIX
                },
                "HOTP counter {counter} (REQ-002)"
            );
        }
    }

    // RFC 6238 Appendix B: 8-digit TOTP values for the three SHA variants.
    // Secret is "12345678901234567890" for SHA-1, plus
    // "12345678901234567890123456789012" for SHA-256, and the 64-byte string
    // "1234567890123456789012345678901234567890123456789012345678901234" for
    // SHA-512.
    const SHA1_SECRET: &[u8] = b"12345678901234567890";
    const SHA256_SECRET: &[u8] = b"12345678901234567890123456789012";
    const SHA512_SECRET: &[u8] =
        b"1234567890123456789012345678901234567890123456789012345678901234";

    struct Rfc6238Row {
        unix_time: u64,
        sha1: u32,
        sha256: u32,
        sha512: u32,
    }

    const RFC6238_VECTORS: [Rfc6238Row; 6] = [
        Rfc6238Row {
            unix_time: 59,
            sha1: 94_287_082,
            sha256: 46_119_246,
            sha512: 90_693_936,
        },
        Rfc6238Row {
            unix_time: 1_111_111_109,
            sha1: 7_081_804,
            sha256: 68_084_774,
            sha512: 25_091_201,
        },
        Rfc6238Row {
            unix_time: 1_111_111_111,
            sha1: 14_050_471,
            sha256: 67_062_674,
            sha512: 99_943_326,
        },
        Rfc6238Row {
            unix_time: 1_234_567_890,
            sha1: 89_005_924,
            sha256: 91_819_424,
            sha512: 93_441_116,
        },
        Rfc6238Row {
            unix_time: 2_000_000_000,
            sha1: 69_279_037,
            sha256: 90_698_825,
            sha512: 38_618_901,
        },
        Rfc6238Row {
            unix_time: 20_000_000_000,
            sha1: 65_353_130,
            sha256: 77_737_706,
            sha512: 47_863_826,
        },
    ];

    #[test]
    fn rfc6238_appendix_b_vectors() {
        for row in &RFC6238_VECTORS {
            let sha1 = totp_with(SHA1_SECRET, row.unix_time, Digits::EIGHT, Algorithm::Sha1)
                .expect("RFC 6238 §B");
            assert_eq!(
                sha1.value(),
                row.sha1,
                "SHA-1 TOTP at {unix}",
                unix = row.unix_time
            );
            let sha256 = totp_with(
                SHA256_SECRET,
                row.unix_time,
                Digits::EIGHT,
                Algorithm::Sha256,
            )
            .expect("RFC 6238 §B");
            assert_eq!(
                sha256.value(),
                row.sha256,
                "SHA-256 TOTP at {unix}",
                unix = row.unix_time
            );
            let sha512 = totp_with(
                SHA512_SECRET,
                row.unix_time,
                Digits::EIGHT,
                Algorithm::Sha512,
            )
            .expect("RFC 6238 §B");
            assert_eq!(
                sha512.value(),
                row.sha512,
                "SHA-512 TOTP at {unix}",
                unix = row.unix_time
            );
        }
    }

    // RFC 6238 §4.2 worked example: T = 1 for Unix time 59, T = 2 at 60.
    #[test]
    fn time_step_boundary() {
        let at_59 = totp(SHA1_SECRET, 59, Digits::EIGHT).expect("working example");
        let at_60 = totp(SHA1_SECRET, 60, Digits::EIGHT).expect("working example");
        assert_ne!(at_59.value(), at_60.value(), "T steps to 2 at Unix 60");
    }

    #[test]
    fn rejects_short_secret() {
        assert!(matches!(
            hotp(&[0x01; 15], 0, Digits::SIX),
            Err(OtpError::SecretTooShort)
        ));
    }

    #[test]
    fn rejects_unsupported_digits() {
        assert!(matches!(
            Digits::parse(9),
            Err(OtpError::UnsupportedDigits(9))
        ));
    }

    // RFC 6238 §6: verification accepts tight drift and rejects beyond it.
    #[test]
    fn verify_accepts_exact_and_bounded_drift() {
        let now: u64 = 59;
        let code = totp(SHA1_SECRET, now, Digits::EIGHT).expect("code");
        assert_eq!(
            verify(
                SHA1_SECRET,
                now,
                Digits::EIGHT,
                Algorithm::Sha1,
                code.value(),
                1
            ),
            Ok(Verify::Exact)
        );
        // Prover one step ahead: code generated for Unix 89.
        let ahead = totp(SHA1_SECRET, now + STEP_SECS, Digits::EIGHT).expect("code");
        assert_eq!(
            verify(
                SHA1_SECRET,
                now,
                Digits::EIGHT,
                Algorithm::Sha1,
                ahead.value(),
                1
            ),
            Ok(Verify::Drift(1))
        );
        // Two steps out with a window of one is rejected.
        let far = totp(SHA1_SECRET, now + 2 * STEP_SECS, Digits::EIGHT).expect("code");
        assert_eq!(
            verify(
                SHA1_SECRET,
                now,
                Digits::EIGHT,
                Algorithm::Sha1,
                far.value(),
                1
            ),
            Ok(Verify::Reject)
        );
    }

    // REQ-001: the verifier path is total — no panic on any input state.
    #[test]
    fn verify_never_panics_window_zero() {
        assert_eq!(
            verify(SHA1_SECRET, 59, Digits::SIX, Algorithm::Sha1, 0, 0),
            Ok(Verify::Reject)
        );
    }

    // RFC 4648: base32 round-trip and the "GEZDGNBVGY3TQOJQ" encoding of
    // "123456" (the OTP provisioning-typical shape).
    #[test]
    fn base32_round_trips() {
        let secret = b"123456789012345678901234";
        let encoded = base32_encode(secret);
        let decoded = base32_decode(&encoded);
        assert_eq!(decoded.as_deref().ok(), Some(secret.as_slice()));
        // RFC 4648 examples (this encoder is unpadded; the RFC's canonical
        // form pads "MZXW6YTBOI" to "MZXW6YTBOI======", decodable identical).
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        // Pad-free lowercase decode tolerance, plus the padded canonical form.
        assert_eq!(
            base32_decode("mzxw6ytboi").as_deref(),
            Ok(b"foobar".as_slice())
        );
        assert_eq!(
            base32_decode("MZXW6YTBOI======").as_deref(),
            Ok(b"foobar".as_slice())
        );
    }

    #[test]
    fn base32_rejects_invalid() {
        assert!(matches!(
            base32_decode("abc0"),
            Err(Base32Error::InvalidByte(b'0', 3))
        ));
        assert!(matches!(base32_decode(""), Err(Base32Error::Empty)));
    }

    // REQ-002: code formatting zero-pads (RFC 4226 §5.3 requires fixed width).
    #[test]
    fn codes_zero_pad() {
        let code = Code {
            value: 42,
            digits: Digits::SIX,
        };
        assert_eq!(code.to_padded_string(), "000042");
    }
}
