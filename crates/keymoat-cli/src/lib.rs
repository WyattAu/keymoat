//! CLI logic: decode a hex-encoded secret and produce the current TOTP line.
//! Kept in `lib.rs` so the logic is unit-testable (and coverage counts it).

use totp_kit::otp::{Digits, OtpError};

/// ADR-0015 §3 startup-environment gate skeleton (Linux daemon posture;
/// on other targets [`posture::report_and_exit`] declines with a typed
/// exit — the gate is a Linux daemon decision, nothing else reports it).
#[cfg(target_os = "linux")]
pub mod posture;

#[cfg(not(target_os = "linux"))]
pub mod posture {
    /// The daemon posture is Linux-only; other targets decline loudly.
    pub fn report_and_exit() -> ! {
        eprintln!("startup-posture: not assessed on this platform (Linux daemon posture)");
        std::process::exit(1);
    }
}

/// Errors surfaced by the CLI logic (REQ-001: never panics, typed errors).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CliError {
    /// The secret was not valid hex.
    #[error("invalid hex secret: byte {1:#04x} at index {0}")]
    InvalidHex(usize, u8),
    /// The secret length was odd.
    #[error("hex secret must contain an even number of digits")]
    OddLength,
    /// The fixed-width display width is out of range.
    #[error(transparent)]
    Otp(#[from] OtpError),
}

/// Decode an ASCII hex string into bytes.
///
/// # Errors
///
/// Returns [`CliError::OddLength`] for an odd digit count and
/// [`CliError::InvalidHex`] for non-hex bytes.
pub fn hex_decode(input: &str) -> Result<Vec<u8>, CliError> {
    if input.len() % 2 == 1 {
        return Err(CliError::OddLength);
    }
    let mut out = Vec::new();
    let mut pairs = input.as_bytes().chunks_exact(2);
    for (pair_number, pair) in pairs.by_ref().enumerate() {
        // `chunks_exact(2)` yields only full pairs; the slice pattern makes
        // that clear without any indexing.
        if let [hi_raw, lo_raw] = pair {
            let hi = hex_val(*hi_raw, pair_number * 2)?;
            let lo = hex_val(*lo_raw, pair_number * 2 + 1)?;
            out.push((hi << 4) | lo);
        }
    }
    if out.is_empty() {
        return Err(CliError::OddLength);
    }
    Ok(out)
}

fn hex_val(b: u8, idx: usize) -> Result<u8, CliError> {
    match b {
        c if c.is_ascii_digit() => Ok(c - b'0'),
        c if (b'a'..=b'f').contains(&c) => Ok(c - b'a' + 10),
        c if (b'A'..=b'F').contains(&c) => Ok(c - b'A' + 10),
        other => Err(CliError::InvalidHex(idx, other)),
    }
}

/// Compute the TOTP line for a secret at an explicit Unix time. The binary
/// front-end passes the wall clock; tests pass fixed times.
///
/// The cryptographic hot path (the `totp` call) runs with the arena's
/// allocator-abort latch armed (ADR-0011 §4): `keymoat-cli`'s binary
/// installs [`secmem_kit::arena::LatchedAllocator`] as its global
/// allocator, so any allocation inside the armed window aborts the
/// process — the integration tests therefore prove the hot path is
/// allocation-free every time they run. Under `cargo test` on this crate
/// the arming is inert (the test binary keeps the `System` allocator and
/// its harness threads keep allocating freely). The latch is released on
/// both the success and the error path: the CLI is the tooling profile and
/// prints afterwards, while the daemon never un-latches.
///
/// # Errors
///
/// Returns [`CliError::InvalidHex`] / [`CliError::OddLength`] on bad input and
/// [`CliError::Otp`] for RFC 4226 R6 (short secret) or bad digit counts.
pub fn run(secret_hex: &str, unix_time: u64, digit_count: u8) -> Result<String, CliError> {
    let secret = hex_decode(secret_hex)?;
    let digits = Digits::parse(digit_count)?;
    // ADR-0011 §4: the latch exists only on Linux (the arena seam is
    // `cfg(target_os = "linux")`); other platforms run the hot path
    // un-latched on the `System` allocator.
    #[cfg(target_os = "linux")]
    secmem_kit::arena::latch();
    let code = match totp_kit::otp::totp(&secret, unix_time, digits) {
        Ok(code) => code,
        Err(err) => {
            disarm();
            return Err(CliError::Otp(err));
        }
    };
    disarm();
    // Out of the armed window: output rendering is ordinary tooling
    // allocation and may allocate freely.
    Ok(format!("keymoat: {code}"))
}

/// Release the allocator latch (ADR-0011 §4: only the tooling profile
/// disarms; the daemon never does). No-op off Linux: the latch never
/// armed there.
#[cfg(target_os = "linux")]
fn disarm() {
    use core::sync::atomic::Ordering::SeqCst;
    secmem_kit::arena::LATCHED.store(false, SeqCst);
}

#[cfg(not(target_os = "linux"))]
fn disarm() {}

#[cfg(test)]
mod tests {
    use super::run;

    // RFC 6238 §B SHA-1 vector at Unix 59 — cross-checks the CLI path with
    // the crate's own verified vector (REQ-002).
    #[test]
    fn rfc6238_through_cli() {
        // "12345678901234567890" hex-encoded.
        let hexed = "3132333435363738393031323334353637383930";
        assert_eq!(run(hexed, 59, 8).as_deref(), Ok("keymoat: 94287082"));
    }

    #[test]
    fn rejects_bad_hex() {
        assert!(super::hex_decode("zz").is_err());
        assert!(matches!(
            super::hex_decode("abc"),
            Err(super::CliError::OddLength)
        ));
    }

    #[test]
    fn rejects_short_secret() {
        let hexed = "313233343536373839";
        assert!(matches!(run(hexed, 59, 6), Err(super::CliError::Otp(_))));
    }
}
