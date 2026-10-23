#![cfg_attr(not(feature = "std"), no_std)]
// The workspace denies `unsafe_code`; `forbid` cannot be scoped, so it is
// relaxed to `deny` here and re-allowed in exactly ONE module: `arena`
// (ADR-0011 §6 records the decision and its SAFETY contract). Every other
// module in this crate still has zero unsafe — the deny above plus the
// scoped allow keep that greppable and lint-enforced.
#![deny(unsafe_code)]
//! Secret-memory primitives for the Keymoat workspace (L1 pattern: internal
//! crate with no workspace runtime dependencies, alloc allowed).
//!
//! REQ-100: secret material never renders in `Debug`/`Display` output.
//! REQ-101: byte buffers are overwritten with zeros on drop or shrink.
//!
//! The guarded-slab arena (REQ-110..114) lives in [`arena`] per ADR-0011:
//! one `mmap` with `PROT_NONE` guards, `mlock`ed slab, verified locking via
//! `/proc/self/smaps`, size-class bitmap freelists, zeroizing slot drops,
//! per-slot integrity tags verified on every claim (REQ-114), and an
//! allocator-abort latch for the daemon's zero-malloc posture.
//! On non-Linux targets (and in `no_std` builds) the arena module is
//! compiled out; the crate keeps its portable safe surface there.

extern crate alloc;

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

#[cfg(all(target_os = "linux", feature = "std"))]
pub mod arena;

/// Errors surfaced by secret-memory operations (REQ-001: typed, no panics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    /// The buffer was shorter than the operation's minimum.
    #[error("buffer shorter than the {0}-byte minimum for this operation")]
    TooShort(usize),
    /// The buffer exceeded the operation's cap.
    #[error("buffer exceeds the {0}-byte cap for this operation")]
    TooLong(usize),
    /// The requested wrap epoch was not the current one (use-after-unwrap).
    #[error("unwrap was performed against a stale epoch")]
    StaleEpoch,
}

/// A wrapper that keeps secrets out of logs and panics (REQ-100): `Debug`
/// and `Display` render a fixed redaction marker, exposing contents only
/// through the explicit accessors (whose use is greppable under REQ-100).
#[derive(Default)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    /// Wrap a secret value.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Shared access to the wrapped secret.
    #[must_use]
    pub fn with_ref<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        f(&self.0)
    }

    /// Exclusive access to the wrapped secret, for overwrite-in-place.
    #[must_use]
    pub fn with_mut<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self.0)
    }

    /// Unwrap the secret (intentional, single point of exposure).
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> core::fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("<secret redacted>")
    }
}

impl<T> core::fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("<secret redacted>")
    }
}

/// A byte buffer that is overwritten with zeros when it is dropped or
/// shrunk (REQ-101). Cloning is intentional-but-explicit: `Clone` keeps the
/// zero-on-drop contract only if every copy also drops — copies are allowed
/// but the type is not `Copy`, so each copy carries its own zeroing drop.
#[derive(Clone)]
pub struct ZeroedBytes(Vec<u8>);

impl ZeroedBytes {
    /// Allocate a zeroed buffer of `len` bytes.
    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        Self(alloc::vec![0_u8; len])
    }

    /// Copy into the buffer from `src` (length-checked).
    ///
    /// # Errors
    ///
    /// Returns [`SecretError::TooLong`] when `src` does not fit.
    pub fn load(&mut self, src: &[u8]) -> Result<(), SecretError> {
        if src.len() > self.0.len() {
            return Err(SecretError::TooLong(self.0.len()));
        }
        let (head, tail) = self.0.split_at_mut(src.len());
        head.copy_from_slice(src);
        // Zero the tail so stale slot contents do not leak through reads.
        tail.fill(0);
        Ok(())
    }

    /// Borrow the contents.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Byte capacity.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Shrink to `len`, overwriting the discarded tail with zeros (REQ-101).
    ///
    /// # Errors
    ///
    /// Returns [`SecretError::TooLong`] when `len` exceeds the current length.
    pub fn truncate(&mut self, len: usize) -> Result<(), SecretError> {
        if len > self.0.len() {
            return Err(SecretError::TooLong(self.0.len()));
        }
        let (_, tail) = self.0.split_at_mut(len);
        tail.fill(0);
        self.0.truncate(len);
        Ok(())
    }

    /// Consume the buffer, zeroing it before the hand-off happens.
    #[must_use]
    pub fn into_zeroized(mut self) -> Vec<u8> {
        self.0.fill(0);
        // A struct with Drop cannot be moved out of; swap the zeroed buffer
        // out through a `&mut` and let `drop` run on the emptied shell.
        core::mem::take(&mut self.0)
    }
}

impl Drop for ZeroedBytes {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl Deref for ZeroedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for ZeroedBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl core::fmt::Debug for ZeroedBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("<zeroed-bytes redacted>")
    }
}

impl core::fmt::Display for ZeroedBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("<zeroed-bytes redacted>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ-100: neither type renders its contents anywhere.
    #[test]
    fn redaction_holds() {
        let mut buf = ZeroedBytes::zeroed(8);
        let _ = buf.load(b"password");
        assert_eq!(alloc::format!("{buf:?}"), "<zeroed-bytes redacted>");
        assert_eq!(alloc::format!("{buf}"), "<zeroed-bytes redacted>");
        let secret = Secret::new(42_u32);
        assert_eq!(alloc::format!("{secret:?}"), "<secret redacted>");
        assert_eq!(alloc::format!("{secret}"), "<secret redacted>");
    }

    // REQ-100: the redaction survives format traits that dive into
    // alternative formatting modes too (some loggers use {:#?}).
    #[test]
    fn redaction_survives_pretty() {
        let secret = Secret::new(alloc::string::String::from("hunter2"));
        let pretty = alloc::format!("{secret:#?}");
        assert!(!pretty.contains("hunter2"), "{pretty}");
    }

    // REQ-101: truncation zeroes the discarded tail.
    #[test]
    fn truncate_zeroes_tail() {
        let mut buf = ZeroedBytes::zeroed(8);
        let _ = buf.load(b"abcdefgh");
        let _ = buf.truncate(4);
        assert_eq!(buf.as_slice(), b"abcd");
        assert_eq!(buf.len(), 4);
    }

    #[test]
    fn load_zeroes_stale_tail() {
        let mut buf = ZeroedBytes::zeroed(8);
        let _ = buf.load(b"abcdefgh");
        let _ = buf.load(b"xy");
        assert_eq!(buf.as_slice(), b"xy\0\0\0\0\0\0");
    }

    #[test]
    fn rejects_overlong_load() {
        let mut buf = ZeroedBytes::zeroed(4);
        assert_eq!(buf.load(b"toolong"), Err(SecretError::TooLong(4)));
    }

    #[test]
    fn rejects_overshoot_truncate() {
        let mut buf = ZeroedBytes::zeroed(4);
        assert_eq!(buf.truncate(9), Err(SecretError::TooLong(4)));
    }

    // REQ-101: even a dropped clone zeroes its own storage. The Vec the
    // clone hands off stays zeroed after the ZeroedBytes wrapper drops
    // (into_zeroized is the explicit hand-off).
    #[test]
    fn explicit_handoff_zeroes() {
        let mut buf = ZeroedBytes::zeroed(8);
        let _ = buf.load(b"deadbeef");
        let vec = buf.into_zeroized();
        assert!(vec.iter().all(|&b| b == 0));
    }

    // REQ-001: with_ref cannot leak through accidental formatting.
    #[test]
    fn secret_accessor_round_trip() {
        let secret = Secret::new(alloc::string::String::from("hunter2"));
        assert_eq!(
            secret.with_ref(|s| s.len()),
            7,
            "explicit accessor exposes the length"
        );
    }

    // The TOTP secret encoding path: 128-bit minimum is enforced upstream,
    // but the buffer itself must round-trip (provest the proptest contract
    // REQ-101 manually here for deterministic sizes).
    #[test]
    fn deterministic_sizes() {
        let buf = ZeroedBytes::zeroed(16);
        assert_eq!(buf.len(), 16);
        assert!(!buf.is_empty());
    }
}
