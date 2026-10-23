#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
// ADR-0014 posture (mirrors ADR-0009's scoped allow): this crate is an
// index-heavy, provably-bounded FSM over `&[u8]` — every index used is
// derived from a length check passed earlier in the same control path, so
// an allow with the in-bounds justification beats contorted subtraction.
#![allow(clippy::indexing_slicing)]
//!
//! Zero-copy `otpauth://totp/` URI parsing.
//!
//! The parser is a bounded loop over `&[u8]` with **no allocations and no
//! borrowed-slice lifetime pinning**: every field is reported as an
//! [`OffsetSpan`] — a `(start, len)` pair into the caller-owned input — so
//! the decoded secret can land directly in the caller's secured target
//! buffer while the raw, untrusted QR text may be wiped right after.
//!
//! Totality (pattern REQ-001): every invalid input is a typed
//! [`ParseError`] / [`Base32Error`], never a panic.

/// Errors from URI parsing (typed, total — REQ-001/REQ-012).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Input exceeded the bounded-credential cap (REQ-013).
    #[error("input exceeds the 8192-byte cap")]
    InputTooLong,
    /// The scheme is not exactly `otpauth://totp/` (case-sensitive strict).
    #[error("scheme must be exactly otpauth://totp/")]
    BadScheme,
    /// A `%` was not followed by two hexadecimal digits in a parsed field.
    #[error("a percent escape was not followed by two hex digits")]
    UnpairedPercent,
    /// A known query parameter appeared twice.
    #[error("a query parameter was repeated")]
    DuplicateParameter,
    /// The mandatory `secret` parameter is absent or empty.
    #[error("required secret parameter is absent")]
    MissingSecret,
    /// `digits` is not 6, 7 or 8.
    #[error("digits must be 6, 7 or 8")]
    BadDigits,
    /// `period` is outside 1..=120 seconds (RFC 6030 default is 30).
    #[error("period must be within 1..=120 seconds")]
    BadPeriod,
    /// `algorithm` is not SHA1, SHA256 or SHA512 (case-insensitive).
    #[error("algorithm must be SHA1, SHA256 or SHA512")]
    BadAlgorithm,
    /// The path label is empty.
    #[error("account label is empty")]
    EmptyAccount,
    /// A parsed field contains an ASCII control byte (label hygiene).
    #[error("control byte in field")]
    ControlByte,
    /// The caller-provided scratch buffer is too small (REQ-013).
    #[error("scratch buffer too small: need {need} bytes, have {have}")]
    ScratchTooSmall {
        /// Number of bytes the decoded field needs.
        need: usize,
        /// Number of bytes the scratch buffer offered.
        have: usize,
    },
}

/// Errors from in-place base32 decoding (typed, total — REQ-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Base32Error {
    /// The target buffer is too small (REQ-013: bounded, typed).
    #[error("target buffer too small: need {need} bytes, have {have}")]
    ScratchTooSmall {
        /// Number of bytes the decoded secret needs.
        need: usize,
        /// Number of bytes the target buffer offered.
        have: usize,
    },
    /// A byte outside the base32 alphabet (RFC 4648; padding `=` included).
    #[error("non-alphabet byte {1:#04x} at position {0}")]
    InvalidByte(usize, u8),
    /// A group length that does not decode (RFC 4648 groups: 8, 2, 4, 5, 7).
    #[error("base32 length not decodable")]
    BadLength,
}

/// The hash algorithm reported by an `algorithm=` parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpAlgorithm {
    /// `SHA1` (the mainstream default).
    Sha1,
    /// `SHA256`.
    Sha256,
    /// `SHA512`.
    Sha512,
}

/// A `(start, len)` window into the caller-owned input slice (ADR-0014:
/// offsets, not borrowed handles — nothing pins the untrusted QR text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffsetSpan {
    /// Start offset in bytes.
    pub start: usize,
    /// Length in bytes.
    pub len: usize,
}

impl OffsetSpan {
    /// Borrow the window out of the whole input, or `None` when out of
    /// bounds (cannot happen for a span produced by [`parse`], but the
    /// accessor is total anyway).
    #[must_use]
    pub fn slice<'a>(&self, input: &'a [u8]) -> Option<&'a [u8]> {
        input.get(self.start..self.start.saturating_add(self.len))
    }
}

/// A parsed `otpauth://totp/` URI: typed parameters plus offset spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawOtpAuthUri {
    /// Hash algorithm (RFC 6030 default: SHA1).
    pub algorithm: OtpAlgorithm,
    /// Digit count 6..=8 (default 6).
    pub digits: u8,
    /// Period in seconds 1..=120 (default 30).
    pub period: u32,
    /// The base32 `secret=` value span (still encoded here).
    pub secret: OffsetSpan,
    /// The path label span (percent-encoding left intact).
    pub account: OffsetSpan,
    /// The `issuer=` value span, when present.
    pub issuer: Option<OffsetSpan>,
}

/// Scheme prefix, case-sensitive strict (RFC 6030 canonical form).
const SCHEME: &[u8] = b"otpauth://totp/";

/// Total input cap (REQ-013): anything longer is infrastructure-glitch
/// input, not a credential.
pub const MAX_INPUT_LEN: usize = 8_192;

/// Per-field cap for parsed parameter values.
pub const MAX_FIELD_LEN: usize = 512;

/// Period ceiling (RFC 6238 allows 60 s; the cap keeps the value parsing
/// plane total).
pub const MAX_PERIOD_SECS: u32 = 120;

/// RFC 6030 default period when the parameter is absent.
pub const DEFAULT_PERIOD_SECS: u32 = 30;

/// Parse a `totp` URI into typed parameters and offset spans. Zero
/// allocations by construction (ADR-0014 REQ-011).
///
/// # Errors
///
/// Typed [`ParseError`] for every malformed input; never panics.
pub fn parse(input: &[u8]) -> Result<RawOtpAuthUri, ParseError> {
    if input.len() > MAX_INPUT_LEN {
        return Err(ParseError::InputTooLong);
    }
    if prefix_mismatch(input, SCHEME) {
        return Err(ParseError::BadScheme);
    }
    // Scheme is a constant prefix: rest is provably within bounds. All
    // offsets below are *rest-relative*; span starts are converted back to
    // absolute input coordinates (+ SCHEME.len()) where they are stored.
    let rest = &input[SCHEME.len()..];
    if rest.is_empty() {
        return Err(ParseError::EmptyAccount);
    }
    let qpos = rest.iter().position(|&b| b == b'?');
    let account_rel_len = qpos.unwrap_or(rest.len());
    if account_rel_len == 0 {
        return Err(ParseError::EmptyAccount);
    }
    let account_bytes = &rest[..account_rel_len];
    validate_percent(account_bytes)?;
    validate_control_bytes(account_bytes)?;

    let mut secret: Option<OffsetSpan> = None;
    let mut issuer: Option<OffsetSpan> = None;
    let mut algorithm = Option::<OtpAlgorithm>::None;
    let mut digits = Option::<u8>::None;
    let mut period = Option::<u32>::None;

    if let Some(qpos) = qpos {
        let mut pos = qpos + 1;
        let end = rest.len();
        while pos < end {
            let param_len = rest[pos..end]
                .iter()
                .position(|&b| b == b'&')
                .unwrap_or(end - pos);
            let param = &rest[pos..pos + param_len];
            apply_param(
                param,
                pos + SCHEME.len(),
                &mut secret,
                &mut issuer,
                &mut algorithm,
                &mut digits,
                &mut period,
            )?;
            pos += param_len + 1; // skip the separator (runs past `end` last)
        }
    }

    let secret = secret
        .filter(|span| span.len != 0)
        .ok_or(ParseError::MissingSecret)?;
    Ok(RawOtpAuthUri {
        algorithm: algorithm.unwrap_or(OtpAlgorithm::Sha1),
        digits: digits.unwrap_or(6),
        period: period.unwrap_or(DEFAULT_PERIOD_SECS),
        secret,
        account: OffsetSpan {
            start: SCHEME.len(),
            len: account_rel_len,
        },
        issuer,
    })
}

/// Case-sensitive scheme check without allocation.
#[must_use]
pub fn prefix_mismatch(input: &[u8], prefix: &[u8]) -> bool {
    input.get(..prefix.len()).is_none_or(|head| head != prefix)
}

/// Apply one `key=value` parameter to the accumulating slots. Absolute
/// offset base keeps stored spans in whole-input coordinates.
#[allow(clippy::too_many_arguments)] // single fold helper over 5 slots
fn apply_param(
    param: &[u8],
    param_start: usize,
    secret: &mut Option<OffsetSpan>,
    issuer: &mut Option<OffsetSpan>,
    algorithm: &mut Option<OtpAlgorithm>,
    digits: &mut Option<u8>,
    period: &mut Option<u32>,
) -> Result<(), ParseError> {
    let Some(eq) = param.iter().position(|&b| b == b'=') else {
        // Bare parameter (no value): foreign keys are ignored, known keys
        // with an empty value surface as absent/missing below.
        return Ok(());
    };
    let key = &param[..eq];
    let raw_value = &param[eq + 1..];
    if raw_value.len() > MAX_FIELD_LEN {
        return Err(ParseError::InputTooLong);
    }
    let value_span = OffsetSpan {
        start: param_start + eq + 1,
        len: raw_value.len(),
    };
    match key {
        b"secret" => {
            if secret.replace(value_span).is_some() {
                return Err(ParseError::DuplicateParameter);
            }
        }
        b"issuer" => {
            validate_percent(raw_value)?;
            if issuer.replace(value_span).is_some() {
                return Err(ParseError::DuplicateParameter);
            }
        }
        b"digits" => {
            if digits.replace(parse_digits(raw_value)?).is_some() {
                return Err(ParseError::DuplicateParameter);
            }
        }
        b"period" => {
            if period.replace(parse_period(raw_value)?).is_some() {
                return Err(ParseError::DuplicateParameter);
            }
        }
        b"algorithm" if algorithm.replace(parse_algorithm(raw_value)?).is_some() => {
            return Err(ParseError::DuplicateParameter);
        }
        // Unknown parameters are ignored (import tolerance; documented).
        _ => {}
    }
    Ok(())
}

fn validate_percent(field: &[u8]) -> Result<(), ParseError> {
    let mut pos = 0;
    while pos < field.len() {
        if field[pos] != b'%' {
            pos += 1;
            continue;
        }
        let hi = field.get(pos + 1).copied();
        let lo = field.get(pos + 2).copied();
        if !(hex_digit(hi) && hex_digit(lo)) {
            return Err(ParseError::UnpairedPercent);
        }
        pos += 3;
    }
    Ok(())
}

fn hex_digit(b: Option<u8>) -> bool {
    b.is_some_and(|c| c.is_ascii_hexdigit())
}

fn validate_control_bytes(field: &[u8]) -> Result<(), ParseError> {
    for &b in field {
        if b < 0x20 || b == 0x7f {
            return Err(ParseError::ControlByte);
        }
    }
    Ok(())
}

fn parse_digits(raw: &[u8]) -> Result<u8, ParseError> {
    match raw {
        b"6" => Ok(6),
        b"7" => Ok(7),
        b"8" => Ok(8),
        _ => Err(ParseError::BadDigits),
    }
}

fn parse_period(raw: &[u8]) -> Result<u32, ParseError> {
    if raw.is_empty() || raw.len() > 3 {
        return Err(ParseError::BadPeriod);
    }
    let mut value: u32 = 0;
    for &b in raw {
        let Some(d) = u32::from(b)
            .checked_sub(u32::from(b'0'))
            .filter(|d| *d < 10)
        else {
            return Err(ParseError::BadPeriod);
        };
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(ParseError::BadPeriod)?;
    }
    if value == 0 || value > MAX_PERIOD_SECS {
        return Err(ParseError::BadPeriod);
    }
    Ok(value)
}

fn parse_algorithm(raw: &[u8]) -> Result<OtpAlgorithm, ParseError> {
    // Case-insensitive compare without a folded copy.
    let matches = |expect: &[u8]| {
        raw.len() == expect.len()
            && raw
                .iter()
                .zip(expect)
                .all(|(a, b)| a.to_ascii_uppercase() == *b)
    };
    if matches(b"SHA1") {
        return Ok(OtpAlgorithm::Sha1);
    }
    if matches(b"SHA256") {
        return Ok(OtpAlgorithm::Sha256);
    }
    if matches(b"SHA512") {
        return Ok(OtpAlgorithm::Sha512);
    }
    Err(ParseError::BadAlgorithm)
}

/// Decoded length of a percent-encoded field *after validating every
/// escape* (`%XX` shrinks to one byte; plain bytes are one).
///
/// # Errors
///
/// Returns [`ParseError::UnpairedPercent`] for malformed escapes.
pub fn percent_decode_len(field: &[u8]) -> Result<usize, ParseError> {
    let mut need = 0;
    let mut pos = 0;
    while pos < field.len() {
        if field[pos] != b'%' {
            pos += 1;
            need += 1;
            continue;
        }
        if !(hex_digit(field.get(pos + 1).copied()) && hex_digit(field.get(pos + 2).copied())) {
            return Err(ParseError::UnpairedPercent);
        }
        pos += 3;
        need += 1;
    }
    Ok(need)
}

/// Percent-decode a field into the caller's scratch buffer (ADR-0014:
/// bounded, typed, no allocation).
///
/// # Errors
///
/// Returns [`ParseError::UnpairedPercent`] for malformed escapes and
/// [`ParseError::ScratchTooSmall`] when the scratch is too small.
pub fn percent_decode_into(field: &[u8], out: &mut [u8]) -> Result<usize, ParseError> {
    let need = percent_decode_len(field)?;
    if out.len() < need {
        return Err(ParseError::ScratchTooSmall {
            need,
            have: out.len(),
        });
    }
    let (target, _) = out.split_at_mut(need);
    let mut written = 0_usize;
    let mut pos = 0_usize;
    while pos < field.len() {
        if field[pos] != b'%' {
            target[written] = field[pos];
            written += 1;
            pos += 1;
            continue;
        }
        // Validation above guarantees both nibbles exist; the typed
        // fallback keeps the function total rather than trusting it.
        let hi = nibble(field.get(pos + 1).copied().unwrap_or(b'?'));
        let lo = nibble(field.get(pos + 2).copied().unwrap_or(b'?'));
        let (Some(h), Some(l)) = (hi, lo) else {
            return Err(ParseError::UnpairedPercent);
        };
        target[written] = h * 16 + l;
        written += 1;
        pos += 3;
    }
    Ok(written)
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Number of bytes a base32 stream decodes into (only RFC 4648 group sizes
/// 8 / 2 / 4 / 5 / 7 are decodable).
#[must_use]
pub fn base32_decode_len(b32: &[u8]) -> Option<usize> {
    let chunks = b32.len() / 8;
    let tail = match b32.len() % 8 {
        0 => 0,
        2 => 1,
        4 => 2,
        5 => 3,
        7 => 4,
        _ => return None,
    };
    Some(chunks * 5 + tail)
}

/// Decode an unpadded base32 stream (RFC 4648; lowercase tolerated, `=`
/// padding rejected) straight into the caller's target buffer (ADR-0014:
/// the decoded secret lands where it is consumed — an arena slot — never
/// in a fresh allocation).
///
/// # Errors
///
/// Typed [`Base32Error`] for bad lengths, non-alphabet bytes and
/// undersized targets.
pub fn base32_decode_into(b32: &[u8], out: &mut [u8]) -> Result<usize, Base32Error> {
    let Some(need) = base32_decode_len(b32) else {
        return Err(Base32Error::BadLength);
    };
    if out.len() < need {
        return Err(Base32Error::ScratchTooSmall {
            need,
            have: out.len(),
        });
    }
    let (target, _) = out.split_at_mut(need);
    let mut written = 0_usize;
    let mut acc: u64 = 0;
    let mut acc_bits: u32 = 0;
    for (pos, &b) in b32.iter().enumerate() {
        let value = match b {
            b'A'..=b'Z' => u64::from(b - b'A'),
            b'a'..=b'z' => u64::from(b - b'a'),
            b'2'..=b'7' => u64::from(b - b'2' + 26),
            _ => return Err(Base32Error::InvalidByte(pos, b)),
        };
        // At most one 8-char group is buffered: `acc` never exceeds 2^40.
        acc = (acc << 5) | value;
        acc_bits += 5;
        if acc_bits == 40 {
            while acc_bits >= 8 {
                acc_bits -= 8;
                // Masked to ≤ u8::MAX; to_le_bytes destructure keeps the
                // cast-free posture (no `as` narrowing).
                let [out_byte, ..] = ((acc >> acc_bits) & 0xff).to_le_bytes();
                target[written] = out_byte;
                written += 1;
            }
            acc = 0;
            acc_bits = 0;
        }
    }
    // Remaining whole bytes from the final partial group (2/4/5/7 tails).
    while acc_bits >= 8 {
        acc_bits -= 8;
        let [out_byte, ..] = ((acc >> acc_bits) & 0xff).to_le_bytes();
        target[written] = out_byte;
        written += 1;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Canonical import URI: typed params + RFC 4648 vector secret decode
    // straight into a fixed target (REQ-011/REQ-014 semantics in one shot).
    #[test]
    fn parses_canonical_uri_and_decodes_secret() {
        let uri: &[u8] = b"otpauth://totp/Example%3Aalice%40site?secret=JBSWY3DPEHPK3PXP\
&issuer=Example&digits=8&period=60&algorithm=sha256";
        let parsed = parse(uri).expect("canonical URI parses");
        assert_eq!(parsed.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 60);

        // The account label percent-decodes into a bounded scratch.
        let account = parsed.account.slice(uri).expect("span in bounds");
        let mut scratch = [0_u8; 32];
        let n = percent_decode_into(account, &mut scratch).expect("decode");
        assert_eq!(&scratch[..n], b"Example:alice@site", "percent decode");

        // The secret decodes directly into a (simulated) arena slot.
        let secret = parsed.secret.slice(uri).expect("span in bounds");
        let mut slot = [0_u8; 32];
        let n = base32_decode_into(secret, &mut slot).expect("decode");
        assert_eq!(n, 10);
        assert_eq!(
            &slot[..n],
            &[0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef]
        );

        // Issuer span round-trips to the plain issuer name.
        let issuer = parsed
            .issuer
            .expect("issuer present")
            .slice(uri)
            .expect("span");
        let n = percent_decode_into(issuer, &mut scratch).expect("decode");
        assert_eq!(&scratch[..n], b"Example");
    }

    // RFC 6030 defaults when parameters are absent.
    #[test]
    fn defaults_apply_when_parameters_absent() {
        let parsed =
            parse(b"otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP").expect("minimal URI parses");
        assert_eq!(parsed.algorithm, OtpAlgorithm::Sha1);
        assert_eq!(parsed.digits, 6);
        assert_eq!(parsed.period, DEFAULT_PERIOD_SECS);
        assert!(parsed.issuer.is_none());
    }

    #[test]
    fn rejects_malformed_uris() {
        let cases: [(&[u8], ParseError); 10] = [
            (b"https://example.com", ParseError::BadScheme),
            (
                b"OTPAuth://totp/a?secret=JBSWY3DPEHPK3PXP",
                ParseError::BadScheme,
            ),
            (b"otpauth://totp/", ParseError::EmptyAccount),
            (b"otpauth://totp/a?issuer=Ex", ParseError::MissingSecret),
            (
                b"otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
                ParseError::DuplicateParameter,
            ),
            (
                b"otpauth://totp/a?digits=9&secret=JBSWY3DPEHPK3PXP",
                ParseError::BadDigits,
            ),
            (
                b"otpauth://totp/a?period=0&secret=JBSWY3DPEHPK3PXP",
                ParseError::BadPeriod,
            ),
            (
                b"otpauth://totp/a?period=121&secret=JBSWY3DPEHPK3PXP",
                ParseError::BadPeriod,
            ),
            (
                b"otpauth://totp/a?algorithm=SHA3&secret=JBSWY3DPEHPK3PXP",
                ParseError::BadAlgorithm,
            ),
            (
                b"otpauth://totp/alice%?secret=JBSWY3DPEHPK3PXP",
                ParseError::UnpairedPercent,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(parse(input), Err(expected), "{input:?}");
        }
    }

    // Percent hygiene: lowercase hex escapes decode; unknown parameters
    // are ignored; a bare parameter is tolerated.
    #[test]
    fn lowercase_escapes_and_unknown_params() {
        let uri: &[u8] = b"otpauth://totp/alice%3arob?secret=JBSWY3DPEHPK3PXP&u=1&x";
        let parsed = parse(uri).expect("unknown params ignored");
        let mut scratch = [0_u8; 16];
        let account = parsed.account.slice(uri).expect("span bounds");
        let n = percent_decode_into(account, &mut scratch).expect("decode");
        assert_eq!(&scratch[..n], b"alice:rob");
    }

    // Control bytes in the label are rejected (label hygiene).
    #[test]
    fn rejects_control_bytes_in_label() {
        let input = b"otpauth://totp/a\x01?secret=JBSWY3DPEHPK3PXP";
        assert_eq!(parse(input), Err(ParseError::ControlByte));
    }

    // RFC 4648 conformance for base32_decode_into (pad-free groups).
    #[test]
    fn base32_rfc4648_vectors() {
        let cases: [(&[u8], &[u8]); 7] = [
            (b"MY", b"f"),
            (b"MZXQ", b"fo"),
            (b"MZXW6", b"foo"),
            (b"MZXW6YQ", b"foob"),
            (b"MZXW6YTB", b"fooba"),
            (b"MZXW6YTBOI", b"foobar"),
            (
                b"JBSWY3DPEHPK3PXP",
                &[0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef],
            ),
        ];
        for (encoded, expected) in cases {
            let mut out = [0_u8; 16];
            let n = base32_decode_into(encoded, &mut out).expect("decode");
            assert_eq!(&out[..n], expected, "{encoded:?}");
        }
        // Lowercase tolerance (same posture as totp-kit's decoder).
        let mut out = [0_u8; 8];
        let n = base32_decode_into(b"mzxw6ytboi", &mut out).expect("decode");
        assert_eq!(&out[..n], b"foobar");
    }

    // Typed decode failures: non-alphabet, padding, undersized targets and
    // undecodable lengths — all Err, none panic (REQ-001).
    #[test]
    fn base32_typed_failures() {
        let mut out = [0_u8; 8];
        assert_eq!(
            base32_decode_into(b"mzxw6ytbo", &mut out),
            Err(Base32Error::BadLength)
        );
        assert_eq!(
            base32_decode_into(b"mzxw6ytbo=", &mut out),
            Err(Base32Error::InvalidByte(9, b'='))
        );
        assert_eq!(
            base32_decode_into(b"MZXW6YTB01", &mut out),
            Err(Base32Error::InvalidByte(8, b'0'))
        );
        let mut small = [0_u8; 9];
        assert_eq!(
            base32_decode_into(b"JBSWY3DPEHPK3PXP", &mut small),
            Err(Base32Error::ScratchTooSmall { need: 10, have: 9 })
        );
    }

    // Scratch caps are typed for percent decoding too (REQ-013).
    #[test]
    fn percent_scratch_cap_is_typed() {
        let field: &[u8] = b"Example%3Aalice%40site";
        let mut small = [0_u8; 9];
        assert_eq!(
            percent_decode_into(field, &mut small),
            Err(ParseError::ScratchTooSmall { need: 18, have: 9 })
        );
    }

    // Overlong inputs hit the total-input cap (REQ-013).
    #[test]
    fn input_cap_enforced() {
        let mut over = Vec::new();
        over.extend_from_slice(b"otpauth://totp/");
        over.resize(MAX_INPUT_LEN + 1, b'a');
        assert_eq!(parse(&over), Err(ParseError::InputTooLong));
        // At the cap exactly: a semantic error (missing secret here), but
        // never a cap-level rejection.
        let mut at_cap = over.clone();
        while at_cap.len() > MAX_INPUT_LEN {
            let _ = at_cap.pop();
        }
        assert_ne!(parse(&at_cap), Err(ParseError::InputTooLong));
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // REQ-001 (property): parse is total — arbitrary bytes never panic,
        // and every span of a successful parse stays in bounds.
        #[test]
        fn parse_never_panics_and_spans_in_bounds(
            input in proptest::collection::vec(any::<u8>(), 0..=128),
        ) {
            if let Ok(parsed) = parse(&input) {
                prop_assert!(parsed.account.slice(&input).is_some());
                prop_assert!(parsed.secret.slice(&input).is_some());
                if let Some(issuer) = parsed.issuer {
                    prop_assert!(issuer.slice(&input).is_some());
                }
            }
        }
    }
}
