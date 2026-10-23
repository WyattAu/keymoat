//! HOTP (RFC 4226) and TOTP (RFC 6238) primitives for the Keymoat workspace.
//!
//! L0 pattern: zero runtime workspace dependencies, `no_std`-capable via the
//! default-on `std` feature, requirement-tagged tests (see REQUIREMENTS.md).
//! The hash layer (`hash`) vendors minimal SHA-1/SHA-256/SHA-512 + HMAC so the
//! crate stays dependency-free; the RFC 4226 §D and RFC 6238 §B test vectors
//! verify the whole stack end to end.

extern crate alloc;

pub mod hash;
pub mod otp;
pub mod text;
