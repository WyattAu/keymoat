//! Decrypt-on-use over the `SecArena` (ADR-0010 §5, REQ-500).
//!
//! A TOTP seed lives **ciphertext** inside a guard-protected, mlocked
//! arena slot, wrapped under a key derived from the parked VMK.
//! Plaintext exists only inside the armed HMAC microsecond window: a
//! scratch arena slot is decrypted into, the TOTP is computed, the
//! scratch is dropped (zeroized + re-sealed) and the stack is washed —
//! everything inside the allocator latch, so a stray allocation inside
//! the window aborts instead of leaking (the abort fires where the
//! `LatchedAllocator` is installed as the global allocator — `keymoat-cli`,
//! which re-proves the posture in its own integration tests).
//!
//! # Placeholder-cipher honesty
//!
//! The wrap primitive is the hand-rolled two-lane FNV keystream (the
//! ADR-0009 placeholder posture, same family as secmem-kit's slot tags
//! and aof-kit's frame chain). It exists so the **protocol shape** —
//! install → park ciphertext → decrypt-in-window → wipe — is fully
//! exercised and tested today. It is NOT a cryptographic cipher, and the
//! XChaCha20-Poly1305 vendoring replaces exactly [`keystream16`] /
//! [`slot_key_from`] without touching any API shape (REQ-500 posture).
//!
//! A second placeholder: per-record ordinals are vault-relative (the
//! daemon's persistable epochs arrive with the durable-state layer's
//! integration). Two vaults sharing one VMK *within one process* would
//! derive equal wrap keys for equal ordinals — a real shape the keyed
//! vendoring will absorb; a Linux daemon process runs one vault per VMK.
//!
//! # Arena-slot lifecycle (REQ-114 protocols)
//!
//! - `install`: alloc → write ciphertext → [`ArenaSlot::seal`].
//! - `code_at`: alloc scratch (claim re-verifies the pristine tag) →
//!   explicit `verify` → decrypt in → [`ArenaSlot::seal`] → HMAC inside
//!   the armed latch → drop (zeroize + re-seal, the slot returns to the
//!   freelist) → [`stack_wash`].
//! - Slot exhaustion, integrity mismatch and OTP faults are typed —
//!   never panics, never silent fallbacks (pattern REQ-001).

use secmem_kit::arena::{is_latched, latch, stack_wash, Arena, ArenaError, ArenaSlot, SlotClass};
use secmem_kit::Secret;
use thiserror::Error;
use totp_kit::hash::hmac::Algorithm;
use totp_kit::otp::totp_with;
use totp_kit::otp::{Code, Digits, OtpError};

/// RFC 4226 §4's minimum secret length — the OTP layer enforces it too;
/// the vault refuses earlier, before any slot is spent.
pub const SEED_MIN: usize = 16;

/// One class-`Bytes64` slot holds up to this many seed bytes. The record
/// shape is `seed_len` bytes of ciphertext followed by the slot's
/// untouched pristine residue — length is trusted bookkeeping (held in
/// the vault record), not a stored field.
pub const SEED_MAX: usize = 63;

/// Identifier of one sealed seed inside a vault (a stable index into
/// that vault's sealed-slot set for its whole lifetime).
pub type SeedId = usize;

/// Keystream block the FNV lane mix yields (16 bytes per invocation —
/// two `u64` lanes; the `XChaCha` replacement widens the block, not the
/// record shapes).
const STREAM_BLOCK: usize = 16;

/// Domain-split tags: the wrap-key pair and the keystream mix are
/// distinct mixes over the master so a value in one domain is not a
/// value in another (placeholder-posture domain separation).
const DOMAIN_KEY_A: u64 = 0x0A0A_0000_0000_0001;
const DOMAIN_KEY_B: u64 = 0x0A0A_0000_0000_0002;
const DOMAIN_STREAM: u64 = 0x0A0A_0000_0000_0003;

/// Errors surfaced by the vault (REQ-500: typed, no silent fallback).
#[derive(Debug, Error)]
pub enum VaultError {
    /// The arena refused an operation (exhaustion, integrity, lock
    /// verification).
    #[error(transparent)]
    Arena(#[from] ArenaError),
    /// The OTP layer refused (unsupported digits, short secret).
    #[error(transparent)]
    Otp(#[from] OtpError),
    /// Seeds below the RFC 4226 §4 minimum — refused before any slot is
    /// spent.
    #[error("seed of {need} bytes is below the {min}-byte minimum")]
    SeedTooShort {
        /// Offered seed length, bytes.
        need: usize,
        /// The minimum (`SEED_MIN`).
        min: usize,
    },
    /// Seeds above the class-64 capacity — refused before any slot is
    /// spent.
    #[error("seed of {need} bytes exceeds the {max}-byte capacity")]
    SeedTooLong {
        /// Offered seed length, bytes.
        need: usize,
        /// The class capacity (`SEED_MAX`).
        max: usize,
    },
    /// The named seed does not exist (a vault never wraps indices).
    #[error("no sealed seed at index {0}")]
    NoSuchSeed(SeedId),
    /// The window cannot arm: the allocator latch is already armed by an
    /// outer owner. Arming again would disarm *their* window — refused.
    #[error("window cannot arm: the allocator latch is already armed")]
    WindowAlreadyArmed,
    /// A trusted-bookkeeping invariant was violated in a tested-
    /// impossible way; fail closed rather than guess.
    #[error("sealed record is shape-corrupt: {0}")]
    SlotShape(&'static str),
}

/// A sealed seed record; the slot is owned RAII — its drop zeroizes and
/// re-seals when the vault dies, so claimed slots never recycle beneath
/// the ciphertext (the freelist cannot hand out a claimed slot).
struct Sealed<'a> {
    /// The ciphertext slot.
    slot: ArenaSlot<'a>,
    /// Byte length of the sealed seed (≤ class-64 slot length).
    seed_len: u8,
    /// Install ordinal: binds the per-record wrap key; never reused in
    /// this vault's lifetime.
    ordinal: u64,
}

/// A decrypt-on-use vault over one arena.
pub struct SeedVault<'a> {
    arena: &'a Arena,
    /// The keyed wrap root (the VMK or a VMK-derived subtree — the
    /// caller chooses the ADR-0010 hierarchy node). Held in [`Secret`]
    /// so no Debug/Display path can ever render it (REQ-100).
    master: Secret<[u8; 32]>,
    slots: Vec<Sealed<'a>>,
}

impl<'a> SeedVault<'a> {
    /// Open a vault over `arena`, wrapping seeds under `master` (an
    /// ADR-0010 hierarchy node).
    #[must_use]
    pub fn new(arena: &'a Arena, master: [u8; 32]) -> Self {
        Self {
            arena,
            master: Secret::new(master),
            slots: Vec::new(),
        }
    }

    /// How many seeds are sealed.
    #[must_use]
    pub fn sealed(&self) -> usize {
        self.slots.len()
    }

    /// The stored ciphertext of a seed — an authoritative slice, safe to
    /// expose (it is the *ciphertext*, never the seed).
    ///
    /// # Errors
    ///
    /// [`VaultError::NoSuchSeed`] for an index never installed;
    /// [`VaultError::SlotShape`] for a bookkeeping violation.
    pub fn ciphertext(&self, id: SeedId) -> Result<&[u8], VaultError> {
        let Some(record) = self.slots.get(id) else {
            return Err(VaultError::NoSuchSeed(id));
        };
        match record.slot.as_slice().get(..usize::from(record.seed_len)) {
            Some(bytes) => Ok(bytes),
            None => Err(VaultError::SlotShape("sealed length")),
        }
    }

    /// Seal a seed into a fresh class-64 slot (ciphertext at rest).
    ///
    /// # Errors
    ///
    /// Length caps are typed before any syscall; arena exhaustion and
    /// integrity faults surface typed (`ArenaError`).
    pub fn install(&mut self, seed: &[u8]) -> Result<SeedId, VaultError> {
        if seed.len() < SEED_MIN {
            return Err(VaultError::SeedTooShort {
                need: seed.len(),
                min: SEED_MIN,
            });
        }
        if seed.len() > SEED_MAX {
            return Err(VaultError::SeedTooLong {
                need: seed.len(),
                max: SEED_MAX,
            });
        }
        // Copy the `&'a Arena` out (not a reborrow) so the slot can be
        // owned for longer than this method's borrow of `self`.
        let arena: &'a Arena = self.arena;
        let mut slot = arena.alloc(SlotClass::Bytes64)?;
        let ordinal = u64::try_from(self.slots.len()).unwrap_or(u64::MAX);
        let key = self.master.with_ref(|m| slot_key_from(m, ordinal));

        // Stage the ciphertext on the stack (it is ciphertext, not a
        // secret), then hand the first `seed.len()` bytes to the slot in
        // one pass; the slot's residue stays pristine zero.
        let mut shadow = [0_u8; SEED_MAX];
        for (i, (tgt, src)) in shadow.iter_mut().zip(seed.iter()).enumerate() {
            *tgt = *src ^ keystream_byte(&key, ordinal, i);
        }
        for (tgt, src) in slot
            .as_mut_slice()
            .iter_mut()
            .zip(shadow.iter())
            .take(seed.len())
        {
            *tgt = *src;
        }
        let seeded_len =
            u8::try_from(seed.len()).map_err(|_| VaultError::SlotShape("seed length"))?;
        slot.seal();
        let id = self.slots.len();
        self.slots.push(Sealed {
            slot,
            seed_len: seeded_len,
            ordinal,
        });
        Ok(id)
    }

    /// Re-seal a stored ciphertext verbatim into a fresh slot (the
    /// recovery path, REQ-505). Where [`install`] takes plaintext, this
    /// takes the exact ciphertext the previous process sealed — in as-is
    /// under the next ordinal, no re-encryption — so the persisted
    /// decrypt-on-use record reproduces the same wrap-key lineage and
    /// the same codes. The caller asserts the record's authenticity at
    /// its own layer (the runtime tags records under the master before
    /// replaying them here); this method guarantees the vault-layer
    /// shape: bounds typed before any slot is spent, arena faults typed
    /// after, nothing silently re-wrapped.
    ///
    /// # Errors
    ///
    /// The same typed [`VaultError`] identity as [`install`].
    pub fn restore(&mut self, ciphertext: &[u8]) -> Result<SeedId, VaultError> {
        if ciphertext.len() < SEED_MIN {
            return Err(VaultError::SeedTooShort {
                need: ciphertext.len(),
                min: SEED_MIN,
            });
        }
        if ciphertext.len() > SEED_MAX {
            return Err(VaultError::SeedTooLong {
                need: ciphertext.len(),
                max: SEED_MAX,
            });
        }
        // Copy the `&'a Arena` out (not a reborrow) so the slot can be
        // owned for longer than this method's borrow of `self`.
        let arena: &'a Arena = self.arena;
        let mut slot = arena.alloc(SlotClass::Bytes64)?;
        let ordinal = u64::try_from(self.slots.len()).unwrap_or(u64::MAX);
        for (tgt, src) in slot.as_mut_slice().iter_mut().zip(ciphertext.iter()) {
            *tgt = *src;
        }
        // The ciphertext length equals the sealed length by construction
        // (one class-64 slot holds SEED_MAX bytes); the try_from keeps
        // the conversion total rather than trading a panic for a shape.
        let seeded_len =
            u8::try_from(ciphertext.len()).map_err(|_| VaultError::SlotShape("seed length"))?;
        slot.seal();
        let id = self.slots.len();
        self.slots.push(Sealed {
            slot,
            seed_len: seeded_len,
            ordinal,
        });
        Ok(id)
    }

    /// Compute a TOTP for a sealed seed — decrypt-on-use, ADR-0010 §5.
    ///
    /// The window: scratch claim (claim-time tag verify) → explicit
    /// verify → decrypt → seal → arm latch → HMAC → drop scratch
    /// (zeroize + re-seal) → disarm → [`stack_wash`]. Both outcomes
    /// disarm; every inner step is allocation-free, and inside a binary
    /// whose global allocator is the `LatchedAllocator` any allocation
    /// aborts instead of leaking.
    ///
    /// # Errors
    ///
    /// Typed [`VaultError`]: already-armed latch (`WindowAlreadyArmed`),
    /// arena faults, OTP faults — no silent fallback on any path.
    pub fn code_at(
        &self,
        id: SeedId,
        alg: Algorithm,
        unix_time: u64,
        digits: Digits,
    ) -> Result<Code, VaultError> {
        if is_latched() {
            return Err(VaultError::WindowAlreadyArmed);
        }
        let Some(record) = self.slots.get(id) else {
            return Err(VaultError::NoSuchSeed(id));
        };
        let len = usize::from(record.seed_len);
        let ordinal = record.ordinal;
        let Some(cipher) = record.slot.as_slice().get(..len) else {
            return Err(VaultError::SlotShape("sealed length"));
        };

        // Claim-time tag verify (REQ-114) already ran inside `alloc`;
        // the explicit verify is the protocol's second edge ("verify
        // before trusting").
        let mut scratch = self.arena.alloc(SlotClass::Bytes64)?;
        scratch.verify()?;
        let key = self.master.with_ref(|m| slot_key_from(m, ordinal));
        for (i, (tgt, src)) in scratch
            .as_mut_slice()
            .iter_mut()
            .zip(cipher.iter())
            .enumerate()
        {
            *tgt = *src ^ keystream_byte(&key, ordinal, i);
        }
        scratch.seal();

        // The armed window begins: exactly the HMAC call and the
        // zeroizing scratch drop, both allocation-free.
        latch();
        let plain = scratch.as_slice().get(..len);
        let code = match plain {
            Some(secret) => totp_with(secret, unix_time, digits, alg),
            None => Err(OtpError::SecretTooShort),
        };
        drop(scratch);
        disarm();
        stack_wash();

        code.map_err(VaultError::Otp)
    }
}

/// Release the allocator latch (ADR-0011 §4: the vault owns its window
/// and arms *and* disarms it on every path; refusals happen before the
/// window, so they never touch an outer owner's arm).
fn disarm() {
    secmem_kit::arena::LATCHED.store(false, core::sync::atomic::Ordering::SeqCst);
}

/// One FNV-1a lane (the aof-kit `mac_for` family; `wrapping_*` is the
/// intent — a hash mixes, it does not trap).
struct Lane {
    h: u64,
    prime: u64,
}

impl Lane {
    const fn new(seed: u64, prime: u64) -> Self {
        Self { h: seed, prime }
    }

    fn mix(&mut self, byte: u8) {
        self.h = (self.h ^ u64::from(byte)).wrapping_mul(self.prime);
    }
}

/// The 16-byte mix: two lanes seeded apart, mixed over `parts` — the
/// return shape of the placeholder keystream segment. The runtime's
/// record tags reuse this exact mix (same posture, distinct domain
/// constants) so the placeholder family stays one public seam wide.
pub(crate) fn mix16(tag: u64, parts: &[&[u8]]) -> [u8; 16] {
    let mut a = Lane::new(tag ^ 0xA5A5_C0DE_0000_0001, 0x0000_0100_0000_00B3);
    let mut b = Lane::new(tag ^ 0x0F0F_1D1D_5A5A_0002, 0x0000_0100_0000_00C5);
    for part in parts {
        for byte in *part {
            a.mix(*byte);
            b.mix(*byte);
        }
    }
    let mut out = [0_u8; 16];
    if let Some(span) = out.get_mut(..8) {
        span.copy_from_slice(&a.h.to_be_bytes());
    }
    if let Some(span) = out.get_mut(8..) {
        span.copy_from_slice(&b.h.to_be_bytes());
    }
    out
}

/// The per-record wrap key: two domain-distinct mixes over the master
/// and the record ordinal (the pair the keyed primitive replaces).
fn slot_key_from(master: &[u8; 32], ordinal: u64) -> [u8; 32] {
    let ordinal_be = ordinal.to_be_bytes();
    let low = mix16(DOMAIN_KEY_A ^ ordinal, &[master, &ordinal_be]);
    let high = mix16(DOMAIN_KEY_B ^ ordinal, &[master, &ordinal_be]);
    let mut key = [0_u8; 32];
    if let Some(span) = key.get_mut(..16) {
        span.copy_from_slice(&low);
    }
    if let Some(span) = key.get_mut(16..) {
        span.copy_from_slice(&high);
    }
    key
}

/// One keystream segment: mix over (key, ordinal, block number) with the
/// stream-domain tag.
fn keystream16(key: &[u8; 32], ordinal: u64, block: u64) -> [u8; 16] {
    let ordinal_be = ordinal.to_be_bytes();
    let block_be = block.to_be_bytes();
    mix16(DOMAIN_STREAM ^ block, &[key, &ordinal_be, &block_be])
}

/// The keystream byte for ciphertext index `i` (block = `i / 16`). The
/// block is recomputed per byte — microsecond-window tolerable, and the
/// keyed replacement drives the same function shape.
fn keystream_byte(key: &[u8; 32], ordinal: u64, index: usize) -> u8 {
    let block = u64::try_from(index / STREAM_BLOCK).unwrap_or(u64::MAX);
    let stream = keystream16(key, ordinal, block);
    // Unreachable-zero: `index % 16` is inside the 16-byte segment by
    // construction; the fallback keeps the function total rather than
    // ever trading a panic for a certain shape.
    stream.get(index % STREAM_BLOCK).copied().unwrap_or(0)
}
#[cfg(test)]
mod tests {
    use super::{disarm, SeedVault, VaultError, SEED_MAX, SEED_MIN};
    use secmem_kit::arena::{is_latched, latch, Arena, ArenaConfig, ArenaError, SlotClass};
    use totp_kit::hash::hmac::Algorithm;
    use totp_kit::otp::{totp_with, Digits};

    /// One `Arena` per test process: `PR_SET_DUMPABLE, 0` closes procfs
    /// after a successful init (REQ-112 ordering), so a second init
    /// would fail spuriously. Hosts denying the arena syscalls skip,
    /// exactly like secmem-kit's own suite — the tests here assert our
    /// logic, and the bounds/typed-error paths are host-independent.
    fn arena() -> Option<&'static Arena> {
        static ARENA: std::sync::OnceLock<Result<Arena, ArenaError>> = std::sync::OnceLock::new();
        let result = ARENA.get_or_init(|| Arena::init(ArenaConfig::new()));
        match result {
            Ok(arena_ref) => Some(arena_ref),
            Err(err) => {
                eprintln!("vault test skipped (host denied the arena syscalls): {err}");
                None
            }
        }
    }

    fn seed(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| u8::try_from(i * 3 + 1).unwrap_or(0x33))
            .collect()
    }

    fn master() -> [u8; 32] {
        let mut key = [7_u8; 32];
        key[28..].copy_from_slice(&[0x54, 0x18, 0x02, 0x99]);
        key
    }

    /// Serialize the vault tests across the vault's shared process-global
    /// surface: the one static arena and the allocator latch `code_at`
    /// arms (both live at process scope). Nastier in single-process
    /// harnesses — coverage runs plain `cargo test`, where the tests are
    /// threads — while nextest isolates every test into its own process
    /// and the lock is uncontended there. (Same posture as secmem-kit's
    /// arena-suite claim lock.) Every test takes the guard: the arena is
    /// shared even where the latch is untouched.
    fn surface_lock() -> std::sync::MutexGuard<'static, ()> {
        static SURFACE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        SURFACE.lock().expect("vault test surface lock poisoned")
    }

    #[test]
    fn req500_bounds_are_typed_before_any_slot_is_spent() {
        let _surface = surface_lock();
        let Some(arena_ref) = arena() else { return };
        let mut vault = SeedVault::new(arena_ref, master());
        let short = seed(SEED_MIN - 1);
        let long = seed(SEED_MAX + 1);
        match vault.install(&short) {
            Err(VaultError::SeedTooShort { need, .. }) => assert_eq!(need, SEED_MIN - 1),
            other => panic!("expected SeedTooShort, got {other:?}"),
        }
        match vault.install(&long) {
            Err(VaultError::SeedTooLong { need, .. }) => assert_eq!(need, SEED_MAX + 1),
            other => panic!("expected SeedTooLong, got {other:?}"),
        }
        assert_eq!(vault.sealed(), 0, "a refused seed spent nothing");
    }

    #[test]
    fn req500_seed_is_ciphertext_at_rest_and_exact_in_window() {
        let _surface = surface_lock();
        let Some(arena_ref) = arena() else { return };
        let mut vault = SeedVault::new(arena_ref, master());
        let seed_bytes = seed(32);
        let id = match vault.install(&seed_bytes) {
            Ok(id) => id,
            Err(err) => panic!("install failed: {err:?}"),
        };
        assert_eq!(id, 0);
        assert_eq!(vault.sealed(), 1);

        // At rest: what the arena holds is not the seed.
        let stored = match vault.ciphertext(id) {
            Ok(bytes) => bytes.to_vec(),
            Err(err) => panic!("ciphertext read failed: {err:?}"),
        };
        assert_ne!(stored.as_slice(), seed_bytes.as_slice());

        // Inside the window: the returned code equals a direct TOTP
        // over the seed (the decrypt round-trip is exact).
        let code = match vault.code_at(id, Algorithm::Sha1, 12_345, Digits::SIX) {
            Ok(code_value) => code_value,
            Err(err) => panic!("code_at failed: {err:?}"),
        };
        let expected = match totp_with(&seed_bytes, 12_345, Digits::SIX, Algorithm::Sha1) {
            Ok(expected_value) => expected_value,
            Err(err) => panic!("direct totp failed: {err}"),
        };
        assert_eq!(code, expected);

        // The window disarmed on success (both-outcomes contract).
        assert!(!is_latched(), "window must disarm on every outcome");

        // At rest again: nothing changed outside the window.
        match vault.ciphertext(id) {
            Ok(bytes) => {
                assert_eq!(bytes, stored.as_slice(), "the parked ciphertext is stable");
            }
            Err(err) => panic!("ciphertext re-read failed: {err:?}"),
        }
    }

    #[test]
    fn req500_window_already_armed_is_typed_and_leaves_the_outer_owner_intact() {
        let _surface = surface_lock();
        let Some(arena_ref) = arena() else { return };
        let mut vault = SeedVault::new(arena_ref, master());
        let seed_bytes = seed(32);
        let id = match vault.install(&seed_bytes) {
            Ok(id_value) => id_value,
            Err(err) => panic!("install failed: {err:?}"),
        };

        latch(); // an outer owner arms the latch
        let outcome = vault.code_at(id, Algorithm::Sha1, 12_345, Digits::SIX);
        assert!(matches!(outcome, Err(VaultError::WindowAlreadyArmed)));
        // A refusal happens before the vault ever arms, so it must NOT
        // disturb the outer owner's window (own-your-latch semantics).
        assert!(is_latched(), "a vault refusal never disarms an outer owner");
        disarm(); // test cleanup: release the outer owner's window
        assert!(!is_latched(), "the disarm parity must hold");
    }

    #[test]
    fn req500_no_such_seed_is_typed() {
        let _surface = surface_lock();
        let Some(arena_ref) = arena() else { return };
        let vault = SeedVault::new(arena_ref, master());
        assert!(matches!(
            vault.code_at(77, Algorithm::Sha1, 12_345, Digits::SIX),
            Err(VaultError::NoSuchSeed(77))
        ));
        assert!(matches!(
            vault.ciphertext(77),
            Err(VaultError::NoSuchSeed(77))
        ));
    }

    #[test]
    fn req500_exhaustion_is_typed_no_capacity() {
        let _surface = surface_lock();
        let Some(arena_ref) = arena() else { return };
        let mut vault = SeedVault::new(arena_ref, master());
        let seed_bytes = seed(32);
        let mut exhausted = false;
        // Well past any real capacity; the typed NoCapacity must arrive
        // exactly once the class-64 freelist is out — never a grow, a
        // wrap, or a panic (REQ-111 keeps classes fixed).
        for _ in 0..4096 {
            match vault.install(&seed_bytes) {
                Ok(_) => continue,
                Err(VaultError::Arena(ArenaError::NoCapacity {
                    class: SlotClass::Bytes64,
                    ..
                })) => {
                    exhausted = true;
                    break;
                }
                Err(other) => panic!("expected NoCapacity, got {other:?}"),
            }
        }
        assert!(exhausted, "class-64 exhaustion never typed on this host");
    }

    #[test]
    fn req500_restore_round_trips_the_exact_code() {
        let _surface = surface_lock();
        let Some(arena_ref) = arena() else { return };
        let seed_bytes = seed(32);
        // First process: install, capture the sealed ciphertext.
        let stored = {
            let mut vault = SeedVault::new(arena_ref, master());
            let id = match vault.install(&seed_bytes) {
                Ok(id_value) => id_value,
                Err(err) => panic!("install failed: {err:?}"),
            };
            match vault.ciphertext(id) {
                Ok(bytes) => bytes.to_vec(),
                Err(err) => panic!("ciphertext read failed: {err:?}"),
            }
        };
        // Recovery process: re-seal the stored ciphertext under the same
        // master; the decrypt-on-use window must yield the exact code.
        let mut restored = SeedVault::new(arena_ref, master());
        let id = match restored.restore(&stored) {
            Ok(id_value) => id_value,
            Err(err) => panic!("restore failed: {err:?}"),
        };
        assert_eq!(id, 0, "restore assigns the next ordinal");
        let code = match restored.code_at(id, Algorithm::Sha1, 12_345, Digits::SIX) {
            Ok(code_value) => code_value,
            Err(err) => panic!("code_at failed: {err:?}"),
        };
        let expected = match totp_with(&seed_bytes, 12_345, Digits::SIX, Algorithm::Sha1) {
            Ok(expected_value) => expected_value,
            Err(err) => panic!("direct totp failed: {err}"),
        };
        assert_eq!(code, expected, "restart must reproduce the exact code");
        assert!(!is_latched(), "window must disarm on every outcome");
    }

    #[test]
    fn req500_restore_bounds_match_install_before_any_slot_is_spent() {
        let _surface = surface_lock();
        let Some(arena_ref) = arena() else { return };
        let mut vault = SeedVault::new(arena_ref, master());
        match vault.restore(&seed(SEED_MIN - 1)) {
            Err(VaultError::SeedTooShort { need, .. }) => assert_eq!(need, SEED_MIN - 1),
            other => panic!("expected SeedTooShort, got {other:?}"),
        }
        match vault.restore(&seed(SEED_MAX + 1)) {
            Err(VaultError::SeedTooLong { need, .. }) => assert_eq!(need, SEED_MAX + 1),
            other => panic!("expected SeedTooLong, got {other:?}"),
        }
        assert_eq!(vault.sealed(), 0, "a refused restore spent nothing");
    }
}
