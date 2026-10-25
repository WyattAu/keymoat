// The workspace denies `unsafe_code`; `forbid` cannot be scoped, so it is
// relaxed to `deny` here and re-allowed in exactly ONE module: `keyring`
// (ADR-0010 §4 records the keyring seam). Every other module has zero
// unsafe — the deny above plus the scoped allow keep that greppable.
#![deny(unsafe_code)]
//! The Keymoat daemon layer (L2 pattern: crate over the L0 kits).
//!
//! Three mechanisms, one per ADR:
//!
//! - [`state`] — the durable vault state log: fixed-size headerless
//!   frames over `aof-kit`, appended with `fsync` (size-changing AOF
//!   appends, ADR-0013 §4), compacted only by copy → `fsync` → `rename`
//!   → parent-directory `fsync` (ADR-0013 §5). REQ-502/503.
//! - [`vault`] — decrypt-on-use (ADR-0010 §5): a TOTP seed lives
//!   ciphertext in the `SecArena` under a key derived from the parked VMK;
//!   plaintext exists only inside the armed HMAC window and is re-wiped
//!   (REQ-500). The cipher/KDF primitives are the honest hand-rolled
//!   placeholder posture (ADR-0009 family, same as aof-kit's frame MAC
//!   and secmem-kit's slot tags): the XChaCha20-Poly1305 vendoring
//!   swaps exactly the primitive, not the API shape.
//! - [`keyring`] (Linux only) — the unlocked VMK parks in the kernel
//!   keyring with an enforced TTL (ADR-0010 §4, REQ-501).
//! - [`runtime`] (Linux only) — the composition lifecycle (REQ-504/505):
//!   create parks the VMK and roots a fresh state log; provision seals
//!   a seed in the vault and appends its ciphertext record; code-for
//!   computes inside the armed window; restore rehydrates the VMK,
//!   replays the authentic prefix, and reproduces the same codes;
//!   compaction rides the state layer's full-copy rename.
//!
//! Every operation is typed and total (pattern REQ-001): no panics, no
//! silently degraded modes.
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
pub mod state;

#[cfg(all(target_os = "linux", feature = "std"))]
pub mod vault;

#[cfg(all(target_os = "linux", feature = "std"))]
pub mod keyring;

#[cfg(all(target_os = "linux", feature = "std"))]
pub mod runtime;
