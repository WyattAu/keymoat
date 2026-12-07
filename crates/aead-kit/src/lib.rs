//! Vendored symmetric primitives for the Keymoat workspace (ADR-0017).
//!
//! L0 pattern: zero runtime dependencies, `no_std`-capable via the
//! default-on `std` feature, `forbid(unsafe_code)` (no workspace allow),
//! requirement-tagged tests (see `REQUIREMENTS.md`) — the ADR-0009 posture
//! for the symmetric family, in its own crate because three consumers
//! share it (`aof-kit`, `secmem-kit`, `keymoat-daemon`).
//!
//! Conformance is the design: RFC 8439 (and, for the `XChaCha` layer,
//! `draft-irtf-cfrg-xchacha`) test vectors verify the stack end to end and
//! are NOT optional conformance — any change to a vendored primitive file
//! re-runs them (ADR-0009 §3 consequence, repeated).
//!
//! Milestones (ADR-0017): `M1` is the `ChaCha20` block function + stream
//! cipher ([`chacha::chacha20_block`], [`chacha::encrypt_in_place`]) with
//! the §2.3.2 / §2.4.2 / `A.1` / `A.2` vectors; `M2` is the `Poly1305`
//! authenticator ([`poly1305::poly1305_mac`], [`poly1305::poly1305_key_gen`])
//! with the §2.5.2 / §2.6.2 / `A.3` vectors; `M3` is the
//! `ChaCha20-Poly1305` AEAD ([`aead::aead_encrypt_in_place`],
//! [`aead::aead_decrypt_in_place`]) with the §2.8.2 / `A.5` vectors; `M4`
//! is `HChaCha20` + `XChaCha20-Poly1305` ([`xchacha::hchacha20`],
//! [`xchacha::xchacha20_encrypt_in_place`],
//! [`xchacha::xchacha20_aead_encrypt_in_place`],
//! [`xchacha::xchacha20_aead_decrypt_in_place`]) with the
//! draft-irtf-cfrg-xchacha §2.2.1 / `A.1` / `A.2` vectors.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

pub mod aead;
pub mod chacha;
pub mod poly1305;
pub mod xchacha;
