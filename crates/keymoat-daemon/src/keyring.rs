// ADR-0010 §4: this module is the workspace's second sanctioned `unsafe`
// seam (the first is secmem-kit's `arena`, ADR-0011 §6). Exactly one FFI
// boundary — the Linux kernel keyring syscalls `add_key` / `keyctl` —
// compiled only on Linux with `std`. Every unsafe item carries a SAFETY
// contract; every invariant that could be enforced without unsafe is
// enforced without it (length caps, TTL bounds, zeroizing buffers).
//
// SAFETY CONTRACT (module-wide):
// - The two `unsafe extern` items below are the linux/keyctl.h syscall
//   wrappers; they are the ONLY unsafe items in the module, and the two
//   `unsafe` call sites (`add_key`, `keyctl`) are their only users.
// - Payload pointers handed to `add_key` point at caller-owned slices
//   whose length is passed as `plen` in the same call. `keyctl` receives
//   either NULL/0 (size query) or a pointer into an owned zero-init Vec
//   whose length is paired in the same call.
// - Key serials cross in their ABI width (`key_serial_t` is `int`);
//   every long/int crossing is range-checked and out-of-ABI values are
//   typed ([`KeyringError::Abi`]), never silently truncated.

//! Linux kernel keyring parking of unlocked key material (ADR-0010 §4).
//!
//! REQ-501: unlocked key material (the VMK, or a key derived from it)
//! parks in the *process* keyring with a kernel-enforced TTL, so another
//! process under the same UID cannot read it and revocation is a kernel
//! property, not a daemon promise. Unpark is rehydration only: the bytes
//! come back inside a zeroizing buffer (a bounded, typed
//! [`secmem_kit::ZeroedBytes`]), never through a print/log path.
//!
//! Non-Linux targets compile this module out entirely — there is no
//! emulated "in-process keyring": on SEP/Keystore platforms the bytes
//! never leave the hardware root, and anything weaker is a *degraded
//! mode* that must be flagged at startup (ADR-0010 §4), never silently
//! substituted.
//!
//! Every failure is a typed [`KeyringError`] — a refused park/unpark is
//! a startup event the daemon surfaces honestly, not a TODO.

#![allow(unsafe_code)]

use std::io;
use std::os::raw::{c_char, c_int, c_long, c_ulong, c_void};

use secmem_kit::ZeroedBytes;
use thiserror::Error;

/// Hard cap on a parked payload (the VMK is 32 bytes; the cap keeps every
/// length conversion total and the rehydration buffer bounded).
pub const MAX_PARKED: usize = 64;

/// TTL bound in seconds (the `keyctl_set_timeout` unit). The daemon
/// renews its parks on a lease schedule; a larger raw TTL is a
/// deliberate configuration decision surfaced as a typed rejection, not
/// a silent default.
pub const MAX_TTL_SECS: u32 = 65_536;

/// The kernel "user" key type the parking uses (NUL-terminated, as
/// `add_key(2)` reads its type string).
const KEY_TYPE: &[u8] = b"user\0";

/// A neutral, stable descriptor: `/proc/keys` exposes descriptions to
/// the key's owner — existence only, never the payload (the contents
/// stay out of every surface, REQ-100/REQ-101 posture).
const DESC: &[u8] = b"kv\0";

/// Kernel keyring ABI constants (`linux/keyctl.h`), declared locally so
/// the syscall seam is self-contained: the crate binds `libc` numbers
/// only (syscall door) and never links the paneled `add_key`/`keyctl`
/// wrappers.
mod abi {
    use std::os::raw::c_int;

    /// `key_serial_t` (kernel: `int`).
    pub type Serial = i32;

    /// Special keyring id: the *process* keyring (ADR-0010 §4 chooses
    /// process scope, not user scope, so a sibling process under the
    /// same UID still cannot reach the parked bytes).
    pub const KEY_SPEC_PROCESS_KEYRING: c_int = -1;

    /// `keyctl(2)` op: read a key's payload (a NULL/0 call returns the
    /// size without transferring).
    pub const KEYCTL_READ: c_int = 11;
    /// `keyctl(2)` op: revoke (remove from every keyring).
    pub const KEYCTL_REVOKE: c_int = 3;
    /// `keyctl(2)` op: set a TTL in seconds.
    pub const KEYCTL_SET_TIMEOUT: c_int = 15;
}

// The two shims below are the module SAFETY contract's only unsafe items
// (linux/keyctl.h prototypes: `key_serial_t` is `int`, the fin args are
// native-width, `plen` is `size_t`). They go through the kernel's raw
// `syscall` door with the workspace `libc` numbers — not glibc's optional
// `add_key`/`keyctl` wrappers (some libc builds ship none); the syscall
// numbers are the one stable seam on both glibc and musl. No other unsafe
// item exists in the module.
/// `add_key(2)`: instantiate `plen` payload bytes in `keyring`.
///
/// # Safety
///
/// Caller contracts mirror `linux/keyctl.h`: NUL-terminated strings,
/// `plen` bytes readable at `payload`, and a valid keyring id.
unsafe fn add_key(
    keytype: *const c_char,
    description: *const c_char,
    payload: *const c_void,
    plen: usize,
    keyring: c_int,
) -> c_long {
    // SAFETY: raw syscall door; the argument order is the documented ABI
    // the module's SAFETY contract validates, widened to `c_long` slots
    // (variadic slots carry ints in their low bits only, so a negative
    // keyring id would otherwise arrive with garbage high bits).
    unsafe {
        libc::syscall(
            libc::SYS_add_key,
            keytype,
            description,
            payload,
            plen,
            c_long::from(keyring),
        )
    }
}

/// `keyctl(2)` fixed-arity operation interface.
///
/// # Safety
///
/// Caller contracts mirror `linux/keyctl.h` for `cmd`'s argument shape.
unsafe fn keyctl(cmd: c_int, arg2: c_ulong, arg3: c_ulong, arg4: c_ulong, arg5: c_ulong) -> i64 {
    // SAFETY: raw syscall door; `cmd` is ABI-validated above, the fin
    // args are native-width, and the widenings keep every variadic slot
    // a full `long` as `syscall(2)` reads them.
    unsafe { libc::syscall(libc::SYS_keyctl, c_long::from(cmd), arg2, arg3, arg4, arg5) }
}

/// Errors surfaced by keyring parking (REQ-501: typed, total, no silent
/// degradation; `errno` fields are the raw syscall errno).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyringError {
    /// A keyring syscall failed; `op` names which call, `errno` the
    /// kernel's verdict (e.g. `ENOKEY` after TTL expiry).
    #[error("kernel keyring call {op} failed: errno {errno}")]
    Kernel {
        /// Which syscall refused (`add_key`, `keyctl_read`, ...).
        op: &'static str,
        /// Raw errno from the failed call.
        errno: i32,
    },
    /// The offered payload exceeds the parking cap.
    #[error("payload of {need} bytes exceeds the {cap}-byte parking cap")]
    PayloadTooLarge {
        /// Payload length that was offered.
        need: usize,
        /// [`MAX_PARKED`], the cap itself.
        cap: usize,
    },
    /// A zero TTL would park the key forever (never expires) — a
    /// deliberate posture change must be a decision, not a default.
    #[error("a zero TTL parks the key forever; refusing")]
    ZeroTtl,
    /// The offered TTL exceeds the renewal-friendly cap.
    #[error("TTL of {offer} s exceeds the {}-second cap", MAX_TTL_SECS)]
    TtlTooLong {
        /// TTL that was offered, in seconds.
        offer: u32,
    },
    /// The kernel reported a payload size outside the parking cap, or a
    /// read disagrees with the peeked size — fail closed; parked bytes
    /// are never trusted partially.
    #[error("parked key reports a {reported}-byte payload, outside the cap")]
    SizeRevision {
        /// Size the kernel reported or transferred, in bytes.
        reported: usize,
    },
    /// The kernel answered outside its ABI width — an impossible value.
    #[error("kernel answered an out-of-ABI-width value for {0}")]
    Abi(&'static str),
    /// An empty payload proves nothing to park — refused.
    #[error("cannot park an empty payload")]
    EmptyPayload,
}

/// A parked key: one kernel key serial. Holding it is the daemon's
/// lease, not a secret (the serial is knowledge, not the key bytes; the
/// bytes live kernel-side under the TTL, ADR-0010 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parked {
    serial: abi::Serial,
}

#[cfg(test)]
impl Parked {
    /// A never-minted handle for typed-failure tests only.
    const fn invalid() -> Self {
        Self { serial: -2 }
    }
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// The serial, widened for `keyctl`'s native-width args (non-negative by
/// construction; a bogus test serial degrades to `c_ulong::MAX`, which
/// the kernel rejects with a typed errno).
fn wide(serial: abi::Serial) -> c_ulong {
    let u = u32::try_from(serial).unwrap_or(u32::MAX);
    c_ulong::try_from(u64::from(u)).unwrap_or(c_ulong::MAX)
}

/// Park `payload` in the process keyring with a kernel-enforced
/// `ttl_secs`. Returns the [`Parked`] lease.
///
/// # Errors
///
/// Typed [`KeyringError`] — cap violations before any syscall, kernel
/// refusals after them. A failed TTL set leaves no reachable key: the
/// just-added key is revoked best-effort before the error is returned
/// (an unexpired orphan key is exactly what REQ-501 forbids), and a
/// failed revoke surfaces both events in one typed error.
pub fn park(payload: &[u8], ttl_secs: u32) -> Result<Parked, KeyringError> {
    if payload.is_empty() {
        return Err(KeyringError::EmptyPayload);
    }
    if payload.len() > MAX_PARKED {
        return Err(KeyringError::PayloadTooLarge {
            need: payload.len(),
            cap: MAX_PARKED,
        });
    }
    if ttl_secs == 0 {
        return Err(KeyringError::ZeroTtl);
    }
    if ttl_secs > MAX_TTL_SECS {
        return Err(KeyringError::TtlTooLong { offer: ttl_secs });
    }

    // SAFETY: `KEY_TYPE`/`DESC` are NUL-terminated literals outliving the
    // call; `payload` is a caller-owned slice of exactly `payload.len()`
    // bytes, handed in as both pointer and length; the keyring id is the
    // ABI constant. The type string is the kernel "user" key type.
    let added = unsafe {
        add_key(
            KEY_TYPE.as_ptr().cast::<c_char>(),
            DESC.as_ptr().cast::<c_char>(),
            payload.as_ptr().cast::<c_void>(),
            payload.len(),
            abi::KEY_SPEC_PROCESS_KEYRING,
        )
    };
    if added < 0 {
        return Err(KeyringError::Kernel {
            op: "add_key",
            errno: last_errno(),
        });
    }
    let serial = i32::try_from(added).map_err(|_| KeyringError::Abi("add_key"))?;

    // SAFETY: `serial` is the kernel-issued serial from the successful
    // `add_key` above; args encode the ABI-validated TTL.
    let ttl = c_ulong::try_from(u64::from(ttl_secs)).unwrap_or(c_ulong::MAX);
    let set = unsafe { keyctl(abi::KEYCTL_SET_TIMEOUT, wide(serial), ttl, 0, 0) };
    if set < 0 {
        let ttl_errno = last_errno();
        // Best-effort unwind (see the doc comment).
        // SAFETY: same serial contract as above; REVOKE takes no args.
        let revoked = unsafe { keyctl(abi::KEYCTL_REVOKE, wide(serial), 0, 0, 0) };
        if revoked < 0 {
            let revoke_errno = last_errno();
            return Err(KeyringError::Kernel {
                op: "keyctl_set_timeout+revoke",
                errno: revoke_errno,
            });
        }
        return Err(KeyringError::Kernel {
            op: "keyctl_set_timeout",
            errno: ttl_errno,
        });
    }
    Ok(Parked { serial })
}

/// Read the parked bytes back into a zeroizing buffer (rehydration).
///
/// # Errors
///
/// Typed [`KeyringError`]; size/refusal mismatches fail closed — the
/// returned buffer is never populated partially, and the transient
/// read buffer is cleared on every path before drop.
pub fn unpark(parked: Parked) -> Result<ZeroedBytes, KeyringError> {
    // SAFETY: the serial is a handle this module minted; NULL/0 args
    // encode the documented size-query form of KEYCTL_READ.
    let peeked = unsafe { keyctl(abi::KEYCTL_READ, wide(parked.serial), 0, 0, 0) };
    if peeked < 0 {
        return Err(KeyringError::Kernel {
            op: "keyctl_read(size)",
            errno: last_errno(),
        });
    }
    let size = usize::try_from(peeked).map_err(|_| KeyringError::Abi("keyctl_read(size)"))?;
    if size == 0 || size > MAX_PARKED {
        return Err(KeyringError::SizeRevision { reported: size });
    }

    // Startup-scale rehydration: one bounded zero-init transient, then
    // the bytes move into the zeroizing buffer and the transient is
    // cleared on every path. The hot path never calls this — decrypt-
    // on-use happens inside the arena (REQ-500); this transfer is not
    // batched either.
    let mut raw = vec![0_u8; size];
    // SAFETY: `raw` is an owned Vec of exactly `size` bytes; pointer and
    // length are paired in the same call.
    let read = unsafe {
        keyctl(
            abi::KEYCTL_READ,
            wide(parked.serial),
            raw.as_mut_ptr() as c_ulong,
            c_ulong::try_from(size).unwrap_or(c_ulong::MAX),
            0,
        )
    };
    let moved = if read < 0 {
        Err(KeyringError::Kernel {
            op: "keyctl_read",
            errno: last_errno(),
        })
    } else {
        match usize::try_from(read) {
            Err(_) => Err(KeyringError::Abi("keyctl_read")),
            Ok(got) if got != size => Err(KeyringError::SizeRevision { reported: got }),
            Ok(_) => {
                let mut parked_bytes = ZeroedBytes::zeroed(size);
                match parked_bytes.load(&raw) {
                    Ok(()) => Ok(parked_bytes),
                    Err(_) => Err(KeyringError::Abi("ZeroedBytes::load")),
                }
            }
        }
    };
    // Clear the transient either way; the fence is the compiler-facing
    // counterweight (the cryptographic scrub stays in secmem-kit's arena
    // contract; this startup path needs one honest best-effort clear).
    raw.fill(0);
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    moved
}

/// Destroy the parked key (kernel side). On revocation the serial is
/// dead: a later [`unpark`] is a typed kernel refusal (ENOKEY), never
/// the bytes again.
///
/// # Errors
///
/// Typed [`KeyringError`] on kernel refusal.
pub fn revoke(parked: Parked) -> Result<(), KeyringError> {
    // SAFETY: serial minted by this module's `park`; REVOKE takes no
    // further args.
    let revoked = unsafe { keyctl(abi::KEYCTL_REVOKE, wide(parked.serial), 0, 0, 0) };
    if revoked < 0 {
        return Err(KeyringError::Kernel {
            op: "keyctl_revoke",
            errno: last_errno(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{unpark, KeyringError, Parked, MAX_PARKED, MAX_TTL_SECS};

    fn payload() -> Vec<u8> {
        let mut key = vec![0_u8; 32];
        for (i, slot) in key.iter_mut().enumerate() {
            *slot = u8::try_from(i * 5 + 3).unwrap_or(0x2a);
        }
        key
    }

    /// Hosts that harden against the keyring syscalls (EPERM seccomp
    /// maps, nosyscall builds) skip the way the arena's syscall-dependent
    /// tests do — the suite asserts *our* logic; typed failure paths are
    /// independent of the kernel's verdicts.
    fn host_denied(err: &KeyringError) -> bool {
        matches!(err, KeyringError::Kernel { errno, .. } if matches!(errno, 38 | 1 | 95))
    }

    #[test]
    fn park_unpark_round_trip_with_ttl() {
        let key_bytes = payload();
        let parked = match super::park(&key_bytes, 60) {
            Ok(p) => p,
            Err(err) if host_denied(&err) => {
                eprintln!("keyring test skipped (host denied the keyring syscalls): {err:?}");
                return;
            }
            Err(err) => panic!("park failed: {err:?}"),
        };
        match unpark(parked) {
            Ok(got) => assert_eq!(got.as_slice(), key_bytes.as_slice()),
            Err(err) if host_denied(&err) => {
                eprintln!("keyring test skipped (host denied the keyring syscalls): {err:?}");
            }
            Err(err) => panic!("unpark failed: {err:?}"),
        }

        // After revoke, an unpark is typed (ENOKEY), never the bytes.
        match super::revoke(parked) {
            Ok(()) => {}
            Err(err) if host_denied(&err) => {
                eprintln!("keyring test skipped (host denied the keyring syscalls): {err:?}");
                return;
            }
            Err(err) => panic!("revoke failed: {err:?}"),
        }
        match unpark(parked) {
            Err(KeyringError::Kernel { .. }) => {}
            Ok(bytes) => panic!("revoked key still readable: {bytes:?}"),
            Err(err) if host_denied(&err) => {
                eprintln!("keyring test skipped (host denied the keyring syscalls): {err:?}");
            }
            Err(err) => panic!("expected typed ENOKEY after revoke, got {err:?}"),
        }
    }

    #[test]
    fn expired_ttl_unpark_is_typed() {
        let key_bytes = payload();
        // TTL 1 s + a generous sleep keeps expiry deterministic on slow
        // shared runners without paying a long test.
        let parked = match super::park(&key_bytes, 1) {
            Ok(p) => p,
            Err(err) if host_denied(&err) => {
                eprintln!("keyring test skipped (host denied the keyring syscalls): {err:?}");
                return;
            }
            Err(err) => panic!("park failed: {err:?}"),
        };
        std::thread::sleep(std::time::Duration::from_millis(2_500));
        match unpark(parked) {
            Err(KeyringError::Kernel { .. }) => {}
            Ok(bytes) => panic!("expired key still readable: {bytes:?}"),
            Err(err) if host_denied(&err) => {
                eprintln!("keyring test skipped (host denied the keyring syscalls): {err:?}");
            }
            Err(err) => panic!("expected typed TTL expiry, got {err:?}"),
        }
    }

    #[test]
    fn cap_and_ttl_violations_are_typed_before_any_syscall() {
        assert_eq!(super::park(&payload(), 0), Err(KeyringError::ZeroTtl));
        assert!(u32::MAX > MAX_TTL_SECS);
        assert_eq!(
            super::park(&payload(), u32::MAX),
            Err(KeyringError::TtlTooLong { offer: u32::MAX })
        );
        let big = vec![7_u8; MAX_PARKED + 1];
        assert_eq!(
            super::park(&big, 60),
            Err(KeyringError::PayloadTooLarge {
                need: MAX_PARKED + 1,
                cap: MAX_PARKED,
            })
        );
        assert_eq!(
            super::park(&[] as &[u8], 60),
            Err(KeyringError::EmptyPayload)
        );
        // A never-minted serial is a lease value only: reading/re-voking
        // it is a typed kernel refusal, never parked bytes.
        let bogus = Parked::invalid();
        assert!(matches!(
            unpark(bogus),
            Err(KeyringError::Kernel { .. } | KeyringError::SizeRevision { .. })
        ));
        assert!(matches!(
            super::revoke(bogus),
            Err(KeyringError::Kernel { .. })
        ));
    }
}
