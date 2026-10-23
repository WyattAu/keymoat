#![no_main]
//! Estate invariant: a parser either accepts or returns Err — never panics,
//! never aborts (THREAT-MODEL T1 / REQ-001).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(secret) = totp_kit::otp::base32_decode(s) {
            // Base32-decoded provisioning payloads must also parse and
            // compute without panicking (REQ-001).
            let _ = totp_kit::otp::totp(&secret, 59, totp_kit::otp::Digits::SIX);
        }
        let _ = totp_kit::text::PubId::parse(s);
    }
});
