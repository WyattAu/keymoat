//! The daemon runtime: the composition layer (REQ-505).
//!
//! Three mechanisms compose here into one typed lifecycle:
//!
//! - **Create** ([`Runtime::create`]): the unlocked VMK parks
//!   kernel-side ([`keyring::park`], ADR-0010 §4, REQ-501), a fresh
//!   fixed-shape state log takes root (REQ-502), and the runtime is
//!   ready to seal seeds. A park shadowed by a later state failure is
//!   unwound best-effort — never an unrevoked orphan TTL key (the same
//!   posture [`keyring::park`] applies inside its own call).
//! - **Restart** ([`Runtime::restore`]): unpark (rehydration only — the
//!   bytes return inside a zeroizing buffer), open the log, replay the
//!   authentic prefix, and re-seal each persisted record into the
//!   [`SeedVault`] ([`SeedVault::restore`]). Every record is tagged
//!   under the master at write time; a replayed record whose tag does
//!   not reproduce under the unparked VMK is typed
//!   ([`RuntimeError::ForeignRecord`]) — a foreign or tampered record
//!   never silently becomes codes. A torn tail is carried absent by the
//!   state layer (REQ-401's honest total scan), so a killed daemon
//!   resumes from exactly the authentic prefix.
//! - **Operation**: [`Runtime::provision`] appends a record that
//!   carries *ciphertext only*, [`Runtime::code_for`] computes inside
//!   the armed arena window ([`SeedVault::code_at`], REQ-500),
//!   [`Runtime::compact`] is the state layer's full-copy rename
//!   ([`StateLog::compact`], REQ-503), and [`Runtime::revoke`] destroys
//!   the parked VMK kernel-side. There is no plaintext path into the
//!   state log and none out of it.
//!
//! Ordinal semantics: a record's vault ordinal is its position in the
//! log's authentic prefix. Restart re-installs in log order, so the
//! per-record wrap keys (`vault`'s placeholder posture) reproduce
//! exactly and the same codes come out; compaction re-emits payloads
//! verbatim into a fresh log (REQ-503) while preserving order, so
//! ordinals and tags survive the copy untouched. A provision whose log
//! append fails is self-healing across restart: the vault-side seed is
//! never durable, the authentic prefix is the single source of truth.
//!
//! Every operation is typed ([`RuntimeError`]) and total (REQ-504).

use std::path::Path;

use aof_kit::SALT_LEN;
use secmem_kit::arena::Arena;
use secmem_kit::Secret;
use thiserror::Error;
use totp_kit::hash::hmac::Algorithm;
use totp_kit::otp::{Code, Digits};

use crate::keyring::{self, KeyringError, Parked};
use crate::state::{StateError, StateLog};
use crate::vault::{self, SeedId, SeedVault, VaultError};

/// The VMK width in bytes (ADR-0010's hierarchy nodes are 256-bit keys;
/// [`SeedVault`]'s master is this width too).
pub const VMK_LEN: usize = 32;

/// A record's tag length (one [`vault::mix16`] block — the placeholder
/// MAC posture, mirroring aof-kit's 16-byte frame tags).
const RECORD_TAG: usize = 16;

/// Record header: one length byte in front of the tag. Layout:
/// `[seed_len: u8][tag: 16][ciphertext: seed_len]` — no trailing slack:
/// a replayed record must parse exactly, never "approximately".
const RECORD_HEADER: usize = 1 + RECORD_TAG;

/// The record-tag mix domain (distinct from `vault`'s wrap-key and
/// keystream domains — a record tag is never a wrap key).
const RECORD_TAG_DOMAIN: u64 = 0x0A0A_0000_0000_0004;

/// Errors surfaced by the runtime (typed, total — REQ-504; every
/// layer's error passes through with its exact identity).
#[derive(Debug, Error)]
pub enum RuntimeError {
    /// A kernel keyring refusal (park, unpark, revoke — REQ-501).
    #[error(transparent)]
    Keyring(#[from] KeyringError),
    /// A state-log refusal or fault (create, open, append, replay,
    /// compact — REQ-502/503).
    #[error(transparent)]
    State(#[from] StateError),
    /// A vault refusal or fault (bounds, exhaustion, window, shape).
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// The unlocked master is not a fixed-width ADR-0010 node. Checked
    /// before the state layer is touched (create) and immediately at
    /// rehydration (restore) — a wrong-width key never spins up.
    #[error("unlocked master is {got} bytes, expected a {}-byte node", VMK_LEN)]
    MasterLength {
        /// Length that was unlocked or handed in, bytes.
        got: usize,
    },
    /// A replayed record did not parse exactly (truncation, a length
    /// byte disagreeing with the payload, trailing slack). The authentic
    /// frame prefix proved only *frame* integrity; the record layer adds
    /// its own shape verdict, typed.
    #[error("state record {ordinal} does not parse: {why}")]
    RecordShape {
        /// The record's position in the authentic prefix.
        ordinal: usize,
        /// What the parser found instead of the record shape.
        why: &'static str,
    },
    /// A replayed record's tag does not reproduce under the unparked
    /// master — a foreign VMK's record or a record the frame layer
    /// accepted from elsewhere. Fail closed: nothing is re-sealed.
    #[error("state record {ordinal} carries a foreign record tag")]
    ForeignRecord {
        /// The record's position in the authentic prefix.
        ordinal: usize,
    },
}

/// A record parsed out of the replayed authentic prefix.
fn record_decode(record: &[u8]) -> Option<(u8, [u8; RECORD_TAG], &[u8])> {
    let seed_len = *record.first()?;
    let tag_span = record.get(1..RECORD_HEADER)?;
    let mut tag = [0_u8; RECORD_TAG];
    tag.copy_from_slice(tag_span);
    let ciphertext = record.get(RECORD_HEADER..)?;
    if ciphertext.len() != usize::from(seed_len)
        || record.len() != RECORD_HEADER + usize::from(seed_len)
    {
        return None;
    }
    Some((seed_len, tag, ciphertext))
}

/// Encode one record: the length header and the tagged (length,
/// ciphertext) pair. The same mix family computes the tags and the
/// vault's wrap keys, but every participant uses a distinct domain
/// constant — a value in one role is not reusable in another (the
/// placeholder-posture domain separation).
fn record_encode(master: &[u8; 32], ordinal: u64, seed_len: u8, ciphertext: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(RECORD_HEADER + ciphertext.len());
    record.push(seed_len);
    record.extend_from_slice(&record_tag(master, ordinal, seed_len, ciphertext));
    record.extend_from_slice(ciphertext);
    record
}

/// A decrypt-on-use vault wrapped in its durable lease: the parked VMK
/// is the daemon's lease (knowledge, not secret bytes), the vault holds
/// the sealed seeds, the log holds the records.
pub struct Runtime<'a> {
    vault: SeedVault<'a>,
    log: StateLog,
    /// The unparked master, held in [`Secret`] so no Debug/Display path
    /// can ever render it (REQ-100) — the same width [`SeedVault`]
    /// wraps records under.
    master: Secret<[u8; 32]>,
    lease: Parked,
}

impl<'a> Runtime<'a> {
    /// Create the runtime: park `vmk` kernel-side under `ttl_secs`
    /// (ADR-0010 §4), then take root as a fresh state file.
    ///
    /// The caller provides `salt` (the daemon derives it from its OS
    /// entropy source; typed tests pin constants) and `max_frames` (the
    /// state layer owns the shape properties and bounds). Provisioning
    /// follows with [`Runtime::provision`].
    ///
    /// # Errors
    ///
    /// Typed [`RuntimeError`]: a short/long master is refused before
    /// any kernel or file event ([`RuntimeError::MasterLength`]); a
    /// parking or state failure afterwards is `Keyring`/`State`. A park
    /// shadowed by a state failure is revoked best-effort before the
    /// error returns — never an orphan TTL key (REQ-501 unwinding).
    pub fn create(
        arena: &'a Arena,
        vmk: &[u8],
        ttl_secs: u32,
        path: &Path,
        salt: [u8; SALT_LEN],
        max_frames: usize,
    ) -> Result<Self, RuntimeError> {
        if vmk.len() != VMK_LEN {
            return Err(RuntimeError::MasterLength { got: vmk.len() });
        }
        let lease = keyring::park(vmk, ttl_secs)?;
        match Self::create_beyond(arena, vmk, path, salt, max_frames, lease) {
            Ok(runtime) => Ok(runtime),
            Err(err) => {
                // Best-effort unwind: the state layer refused, so the
                // parked key must not survive its own failed boot
                // (REQ-501's no-orphan posture).
                let _ = keyring::revoke(lease);
                Err(err)
            }
        }
    }

    fn create_beyond(
        arena: &'a Arena,
        vmk: &[u8],
        path: &Path,
        salt: [u8; SALT_LEN],
        max_frames: usize,
        lease: Parked,
    ) -> Result<Self, RuntimeError> {
        let log = StateLog::create(path, salt, max_frames)?;
        let mut master = [0_u8; VMK_LEN];
        master.copy_from_slice(vmk);
        Ok(Self {
            vault: SeedVault::new(arena, master),
            log,
            master: Secret::new(master),
            lease,
        })
    }

    /// Restore the runtime: unpark the VMK (a zeroizing rehydration),
    /// open the log under the declared shape intent, replay the
    /// authentic prefix, re-seal every record.
    ///
    /// `max_frames` is the caller's frame-budget config — the same
    /// constant [`Runtime::create`] took, and the recovery's ground
    /// truth: a crash-shrunken log re-extends to it (ADR-0013 §3,
    /// REQ-502), a log holding more frames than the intent is a typed
    /// refusal ([`crate::state::StateError::ShapeIntent`]).
    ///
    /// Ordinals are the records' positions in the authentic prefix, so
    /// the per-record wrap keys reproduce exactly and the same codes
    /// come out.
    ///
    /// # Errors
    ///
    /// Typed [`RuntimeError`] on every path: keyring rehydration
    /// (`Keyring`), master width ([`RuntimeError::MasterLength`]), log
    /// open/replay or a shape-intent mismatch (`State`), record shape
    /// ([`RuntimeError::RecordShape`]),
    /// a foreign record tag ([`RuntimeError::ForeignRecord`]) and
    /// per-record vault faults (`Vault`). The runtime is discarded on
    /// any failure — nothing half-restored is ever returned.
    pub fn restore(
        arena: &'a Arena,
        lease: Parked,
        path: &Path,
        max_frames: usize,
    ) -> Result<Self, RuntimeError> {
        let unparked = keyring::unpark(lease)?;
        if unparked.len() != VMK_LEN {
            return Err(RuntimeError::MasterLength {
                got: unparked.len(),
            });
        }
        let mut master = [0_u8; VMK_LEN];
        master.copy_from_slice(unparked.as_slice());
        drop(unparked);

        let log = StateLog::open_shaped(path, max_frames)?;

        // Boot path: replay the payloads into a bounded collector
        // (ciphertext only — the state layer re-verifies every frame on
        // the read path), then re-seal each record in order. Startup
        // scale, not the hot path.
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        log.replay(|payload| {
            payloads.push(payload.to_vec());
            Ok(())
        })?;

        let mut vault = SeedVault::new(arena, master);
        for (ordinal, payload) in payloads.iter().enumerate() {
            let ordinal_u64 = u64::try_from(ordinal).unwrap_or(u64::MAX);
            let Some((seed_len, tag, ciphertext)) = record_decode(payload) else {
                return Err(RuntimeError::RecordShape {
                    ordinal,
                    why: "record must parse exactly",
                });
            };
            let expected = record_tag(&master, ordinal_u64, seed_len, ciphertext);
            if expected != tag {
                return Err(RuntimeError::ForeignRecord { ordinal });
            }
            vault.restore(ciphertext)?;
        }

        Ok(Self {
            vault,
            log,
            master: Secret::new(master),
            lease,
        })
    }

    /// How many seeds the authentic prefix sealed (vault and log agree
    /// by construction of [`restore`]).
    #[must_use]
    pub fn sealed(&self) -> usize {
        self.vault.sealed()
    }

    /// The parked-key lease (knowledge for the caller's own
    /// bookkeeping — e.g. to revoke after a crash; the key bytes live
    /// kernel-side and never travel through this handle).
    #[must_use]
    pub fn lease(&self) -> Parked {
        self.lease
    }

    /// Seal a seed into the vault and persist its record. The record
    /// carries ciphertext and tag only — the seed itself exists
    /// plaintext transiently inside [`SeedVault::install`]'s own
    /// envelope, never in any runtime-path buffer (REQ-500/100).
    ///
    /// A provision whose append fails is self-healing: the vault-side
    /// slot is never durable and restart re-derives state from the
    /// authentic prefix alone.
    ///
    /// # Errors
    ///
    /// Typed [`RuntimeError`] (vault bounds / arena faults from
    /// install; state append faults — including [`StateError::Full`],
    /// the typed cue to compact first).
    pub fn provision(&mut self, seed: &[u8]) -> Result<SeedId, RuntimeError> {
        let id = self.vault.install(seed)?;
        let ordinal = u64::try_from(id).unwrap_or(u64::MAX);
        // The record is everything ciphertext: the length header, the
        // tag over (master, ordinal, length, ciphertext) — computed
        // inside the master's [`Secret`] so the key never leaves it —
        // and the ciphertext itself, whose sealed-length read is the
        // vault's own bookkeeping edge.
        let seed_len = {
            let ciphertext = self.vault.ciphertext(id)?;
            u8::try_from(ciphertext.len()).map_err(|_| VaultError::SlotShape("seed length"))?
        };
        let ciphertext = self.vault.ciphertext(id)?.to_vec();
        let record = self
            .master
            .with_ref(|master| record_encode(master, ordinal, seed_len, &ciphertext));
        self.log.append(&record)?;
        Ok(id)
    }

    /// Compute a TOTP for a provisioned seed — the armed arena window
    /// via [`SeedVault::code_at`] (REQ-500); the runtime adds no
    /// surfaces of its own to the window.
    ///
    /// # Errors
    ///
    /// Typed [`RuntimeError`] (see [`SeedVault::code_at`]).
    pub fn code_for(
        &self,
        id: SeedId,
        alg: Algorithm,
        unix_time: u64,
        digits: Digits,
    ) -> Result<Code, RuntimeError> {
        let code = self.vault.code_at(id, alg, unix_time, digits)?;
        Ok(code)
    }

    /// Compaction passthrough: the state layer's full-copy rename
    /// (REQ-503) with the runtime's payload order preserved, so the
    /// restart contract (ordinals + tags) survives unchanged.
    ///
    /// # Errors
    ///
    /// Typed [`RuntimeError`] (`State`; see [`StateLog::compact`]).
    pub fn compact(&mut self, temp: &Path, new_salt: [u8; SALT_LEN]) -> Result<(), RuntimeError> {
        self.log.compact(temp, new_salt)?;
        Ok(())
    }

    /// Destroy the parked VMK kernel-side. The serial is dead after
    /// this: a later unpark is a typed kernel refusal (ENOKEY), never
    /// the bytes again. Consumes the runtime — the lease ends with it.
    ///
    /// # Errors
    ///
    /// Typed [`RuntimeError`] (`Keyring`) on kernel refusal; the
    /// caller still owns the state file and vault (they may restore
    /// against a fresh park).
    pub fn revoke(self) -> Result<(), RuntimeError> {
        keyring::revoke(self.lease)?;
        Ok(())
    }
}

/// The record tag: mix the master, the record ordinal, the length
/// header and the ciphertext into one 16-byte tag under the runtime's
/// record domain. Same mix family as the vault's wrap keys — distinct
/// domain constant, distinct role.
fn record_tag(
    master: &[u8; 32],
    ordinal: u64,
    seed_len: u8,
    ciphertext: &[u8],
) -> [u8; RECORD_TAG] {
    let ordinal_be = ordinal.to_be_bytes();
    let head = [seed_len];
    let mut tag = [0_u8; RECORD_TAG];
    let mixed = vault::mix16(
        RECORD_TAG_DOMAIN ^ ordinal,
        &[master, &ordinal_be, &head, ciphertext],
    );
    tag.copy_from_slice(&mixed);
    tag
}

#[cfg(test)]
mod tests {
    use super::{record_decode, record_encode, RECORD_HEADER};

    fn master(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn ciphertext(n: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_add(n)).collect()
    }

    /// Encode → decode must reproduce (length, tag, ciphertext) and the
    /// exact byte span, and the tag must bind the ordinal (the restart
    /// contract: same position, same tag — one apart, never equal).
    #[test]
    fn records_round_trip_and_bind_the_ordinal() {
        let ct = ciphertext(7, 24);
        let record = record_encode(&master(1), 3, 24, &ct);
        let decoded = record_decode(&record)
            .map_or_else(|| panic!("the encoded record refused to decode"), |t| t);
        let (seed_len, tag, decoded_ct) = decoded;
        assert_eq!(seed_len, 24);
        assert_eq!(decoded_ct, ct.as_slice());
        let again = record_encode(&master(1), 3, 24, &ct);
        assert_eq!(record, again, "encode must be deterministic");

        let elsewhere = record_encode(&master(1), 4, 24, &ct);
        let (_, other_tag, _) = record_decode(&elsewhere).map_or_else(
            || panic!("the ordinal-shifted record refused to decode"),
            |t| t,
        );
        assert_ne!(tag, other_tag, "the tag must bind the ordinal");
    }

    /// Everything that is not exactly `[len][tag][ciphertext-with-len]`
    /// refuses to decode — truncated records, disagreeing length bytes,
    /// trailing slack, outright garbage shape.
    #[test]
    fn records_misshape_refuse_to_decode() {
        let ct = ciphertext(7, 24);
        let record = record_encode(&master(1), 0, 24, &ct);
        assert!(
            record.len() > RECORD_HEADER,
            "a well-formed record has a body"
        );

        // Truncations: past the header and past the body.
        for cut in 1..record.len() {
            assert!(
                record_decode(&record[..cut]).is_none(),
                "truncation at {cut} decoded"
            );
        }

        // A length byte disagreeing with the payload: flip the length.
        let mut stretch = record.clone();
        stretch[0] = 25;
        assert!(
            record_decode(&stretch).is_none(),
            "disagreeing length decoded"
        );

        // Trailing slack: a perfectly good record with one stray byte.
        let mut slack = record.clone();
        slack.push(0);
        assert!(record_decode(&slack).is_none(), "trailing slack decoded");

        // Foreign master: shape parses, tag will not reproduce at restore.
        let foreign = record_encode(&master(2), 0, 24, &ct);
        assert_ne!(record, foreign, "the tag must bind the master");
    }
}
