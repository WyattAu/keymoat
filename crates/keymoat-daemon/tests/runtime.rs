//! The runtime composition, end to end (REQ-505): one parked master,
//! one state log, one arena — provision, restart, and the typed
//! refusal paths. Each test is its own nextest process, so it owns the
//! workspace's once-per-process [`Arena::init`] (ADR-0011); hosts that
//! allow the arena but deny the keyring syscalls skip exactly the way
//! the arena and keyring suites do — the tests assert our logic, and
//! the typed refusal paths that fire before any syscall are
//! host-independent.

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aof_kit::SALT_LEN;
use keymoat_daemon::keyring::{self, KeyringError};
use keymoat_daemon::runtime::{Runtime, RuntimeError};
use keymoat_daemon::state::StateLog;
use secmem_kit::arena::{Arena, ArenaConfig, ArenaError};
use totp_kit::hash::hmac::Algorithm;
use totp_kit::otp::totp_with;
use totp_kit::otp::Digits;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "keymoat-runtime-{}-{}-{}",
        name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |dur| dur.as_nanos())
    ))
}

fn arena() -> Option<&'static Arena> {
    static ARENA: std::sync::OnceLock<Result<Arena, ArenaError>> = std::sync::OnceLock::new();
    let result = ARENA.get_or_init(|| Arena::init(ArenaConfig::new()));
    match result {
        Ok(arena_ref) => Some(arena_ref),
        Err(err) => {
            eprintln!("runtime test skipped (host denied the arena syscalls): {err}");
            None
        }
    }
}

fn master(n: u8) -> [u8; VMK_WID] {
    [n; VMK_WID]
}

fn master_short(n: u8) -> Vec<u8> {
    (0..31).map(|i| (i as u8).wrapping_add(n)).collect()
}

fn salt(n: u8) -> [u8; 32] {
    [n; 32]
}

/// A 16-byte-minimum and a 32-byte seed (the exact provision shapes).
fn seed(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from(i * 5 + 11).unwrap_or(0x3d))
        .collect()
}

/// The raw errno set that means "this host forbids the keyring
/// syscalls" (same shape as the keyring suite's skip classification).
fn keyring_denied(err: &KeyringError) -> bool {
    matches!(err, KeyringError::Kernel { errno, .. } if matches!(errno, 38 | 1 | 95))
}

/// A `RuntimeError` whose live kernel event was denied on this host —
/// the skip verdict for every runtime call.
fn runtime_denied(err: &RuntimeError) -> bool {
    matches!(err, RuntimeError::Keyring(k) if keyring_denied(k))
}

const VMK_WID: usize = keymoat_daemon::runtime::VMK_LEN;

/// The full lifecycle: create parks the VMK and roots the log,
/// provision seals and appends, restore rehydrates and reproduces the
/// exact codes, revoke kills the lease kernel-side.
#[test]
fn req505_provision_restarts_into_the_same_codes() {
    let Some(arena_ref) = arena() else { return };
    let path = temp_path("provision-restart");
    let vmk = master(0x2A);

    let (lease, short_seed, long_seed) = {
        let mut runtime = match Runtime::create(arena_ref, &vmk, 60, &path, salt(1), 16) {
            Ok(runtime) => runtime,
            Err(err) if runtime_denied(&err) => {
                eprintln!("runtime test skipped (host denied the keyring syscalls): {err}");
                return;
            }
            Err(err) => panic!("create failed: {err}"),
        };
        let short = seed(16);
        let long = seed(32);
        let _ = match runtime.provision(&short) {
            Ok(id) => assert_eq!(id, 0),
            Err(err) => panic!("provision(short) failed: {err}"),
        };
        let _ = match runtime.provision(&long) {
            Ok(id) => assert_eq!(id, 1),
            Err(err) => panic!("provision(long) failed: {err}"),
        };
        assert_eq!(runtime.sealed(), 2, "both seeds sealed and appended");
        let lease = runtime.lease();
        drop(runtime);
        (lease, short, long)
    };

    // Restart: unpark, replay, re-seal, reproduce the codes.
    let restored = match Runtime::restore(arena_ref, lease, &path, 16) {
        Ok(restored) => restored,
        Err(err) => panic!("restore failed: {err}"),
    };
    assert_eq!(
        restored.sealed(),
        2,
        "restart re-seals the authentic prefix"
    );
    for (id, seed_bytes) in [(0, short_seed.as_slice()), (1, long_seed.as_slice())] {
        let code = match restored.code_for(id, Algorithm::Sha1, 12_345, Digits::SIX) {
            Ok(code_value) => code_value,
            Err(err) => panic!("code_for({id}) failed after restart: {err}"),
        };
        let expected = match totp_with(seed_bytes, 12_345, Digits::SIX, Algorithm::Sha1) {
            Ok(expected_value) => expected_value,
            Err(err) => panic!("direct totp({id}) failed: {err}"),
        };
        assert_eq!(code, expected, "restart must reproduce the exact code");
    }

    // The lease ends owned, not leaked: revoke is the shutdown event.
    match restored.revoke() {
        Ok(()) => {}
        Err(err) if runtime_denied(&err) => {
            eprintln!("revoke dropped (host denied the keyring syscalls): {err}");
        }
        Err(err) => panic!("revoke failed: {err}"),
    }
    let _ = std::fs::remove_file(&path);
}

/// A foreign master never becomes codes: the record tags are keyed by
/// the master and the record ordinal, so restoring against the wrong
/// VMK is a typed refusal at that record — nothing half-restored
/// escapes ([`RuntimeError::ForeignRecord`]).
#[test]
fn req505_foreign_record_tag_is_typed() {
    let Some(arena_ref) = arena() else { return };
    let path = temp_path("foreign-record");
    let vmk_foreign = master(0x5C);

    // Produce a log under one master (the loop may be skipped entirely
    // on a denying host — the restore assertion is unreachable there).
    let provisioned = {
        let mut runtime = match Runtime::create(arena_ref, &master(0x2A), 60, &path, salt(2), 16) {
            Ok(runtime) => runtime,
            Err(err) if runtime_denied(&err) => {
                eprintln!("runtime test skipped (host denied the keyring syscalls): {err}");
                return;
            }
            Err(err) => panic!("create failed: {err}"),
        };
        let _ = runtime
            .provision(&seed(32))
            .map_err(|err| panic!("provision failed: {err}"));
        runtime
    };

    // A foreign master's park: same file, different key.
    let foreign_lease = match keyring::park(&vmk_foreign, 60) {
        Ok(lease) => lease,
        Err(err) if keyring_denied(&err) => {
            eprintln!("runtime test skipped (host denied the keyring syscalls): {err}");
            return;
        }
        Err(err) => panic!("foreign park failed: {err}"),
    };
    match Runtime::restore(arena_ref, foreign_lease, &path, 16) {
        Err(RuntimeError::ForeignRecord { ordinal: 0 }) => {
            assert_eq!(provisioned.sealed(), 1);
        }
        Err(other) => panic!("expected ForeignRecord at 0, got {other:?}"),
        Ok(runtime) => {
            let _ = runtime;
            panic!("a foreign master spun the runtime up");
        }
    }
    let _ = keyring::revoke(foreign_lease);
    let _ = std::fs::remove_file(&path);
}

/// The width gate is the *first* event both ways: a wrong-width master
/// is refused before any kernel or file syscalls (create), and after
/// rehydration (restore).
#[test]
fn req505_wrong_width_master_is_refused_before_any_event() {
    let Some(arena_ref) = arena() else { return };
    let path = temp_path("master-width");
    match Runtime::create(arena_ref, &master_short(0x2A), 60, &path, salt(3), 16) {
        Err(RuntimeError::MasterLength { got: 31 }) => {
            assert!(
                !std::path::Path::exists(&path),
                "the log must not take root"
            );
        }
        Err(other) => panic!("expected MasterLength, got {other:?}"),
        Ok(runtime) => {
            let _ = runtime;
            panic!("a wrong-width master spun the runtime up");
        }
    }
    let _ = std::fs::remove_file(&path);
}

/// A state refusal surfaces with its exact layer identity — and a park
/// shadowed by it is unwound best-effort (the lease is revoked before
/// the error returns; the unobservable keyring side of that unwind
/// belongs to the keyring suite's own kernel claims).
#[test]
fn req505_state_refusal_surfaces_typed_through_create() {
    let Some(arena_ref) = arena() else { return };
    // A path whose parents do not exist: the state layer must refuse.
    let bad_path = temp_path("state-refusal").join("unrootable");
    match Runtime::create(arena_ref, &master(0x2A), 60, &bad_path, salt(4), 16) {
        Err(RuntimeError::State(_)) => {
            assert!(!std::path::Path::exists(&bad_path), "nothing took root");
        }
        Err(err) if runtime_denied(&err) => {
            eprintln!("runtime test skipped (host denied the keyring syscalls): {err}");
        }
        Err(other) => panic!("expected State through RuntimeError, got {other:?}"),
        Ok(runtime) => {
            let _ = runtime;
            panic!("a failed state creation spun the runtime up");
        }
    }
}

/// Vault refusals pass through the runtime with their exact identity:
/// a short seed is refused before any slot or frame is spent, leaving
/// the log exactly the shape it was (no record, no ordinal burned).
#[test]
fn req505_provision_refusals_pass_through_typed() {
    let Some(arena_ref) = arena() else { return };
    let path = temp_path("provision-refusal");
    let mut runtime = match Runtime::create(arena_ref, &master(0x2A), 60, &path, salt(5), 16) {
        Ok(runtime) => runtime,
        Err(err) if runtime_denied(&err) => {
            eprintln!("runtime test skipped (host denied the keyring syscalls): {err}");
            return;
        }
        Err(err) => panic!("create failed: {err}"),
    };
    let short = seed(15);
    match runtime.provision(&short) {
        Err(RuntimeError::Vault(keymoat_daemon::vault::VaultError::SeedTooShort {
            need: 15,
            ..
        })) => {}
        Err(other) => panic!("expected SeedTooShort through RuntimeError, got {other:?}"),
        Ok(id) => panic!("a short provision sealed as {id}"),
    }
    assert_eq!(runtime.sealed(), 0, "a refused provision spent nothing");
    match runtime.revoke() {
        Ok(()) => {}
        Err(err) if runtime_denied(&err) => {}
        Err(err) => panic!("revoke failed: {err}"),
    }
    let _ = std::fs::remove_file(&path);
}

/// Crash surgery: `set_len` to a mid-frame offset (the shrunken shape a
/// kernel leaves when the kill fires before the in-flight frame's
/// bytes reached stable storage).
fn shrink(path: &Path, to: u64) {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|err| panic!("surgery open failed: {err}"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    let _ = file
        .set_len(to)
        .map_err(|err| panic!("surgery shrink failed: {err}"))
        .unwrap_or_else(|e| panic!("{e:?}"));
}

/// Crash surgery: garbage bytes at an offset (the torn shape a kernel
/// leaves when the kill fires mid-write — partial frame bytes hit the
/// disk while the chain cannot authenticate them).
fn scrawl(path: &Path, offset: u64, count: usize) {
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|err| panic!("surgery open failed: {err}"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    let _ = file
        .seek(SeekFrom::Start(offset))
        .map_err(|err| panic!("surgery seek failed: {err}"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    let garbage = vec![0xEE_u8; count];
    let _ = file
        .write_all(&garbage)
        .map_err(|err| panic!("surgery write failed: {err}"))
        .unwrap_or_else(|e| panic!("{e:?}"));
}

/// A SIGKILL around the state log: the runtime must recover to the
/// authentic prefix through the full composition, the torn frame
/// region must be reclaimed by the next provision (no counter burned,
/// ordinals re-aligned), and a further restart must still reproduce
/// the codes. The file layer proves this exhaustively over every byte
/// offset (state.rs); the composition's claim rides on top of a
/// representative set of the exact shapes the kernel leaves behind.
#[test]
fn req505_crash_shaped_tails_restore_to_the_authentic_prefix() {
    let Some(arena_ref) = arena() else { return };
    let path = temp_path("crash-tails");
    let vmk = master(0x2A);
    let frame = 4096_usize; // the ADR-0013 §1 production frame shape

    // Geometry probe: if the production shape ever moves, the offsets
    // below must follow this verdict, not stale constants.
    let probe_path = temp_path("geometry-probe");
    let _ = std::fs::remove_file(&probe_path);
    let _probe = StateLog::create(&probe_path, salt(0), 16)
        .map_err(|err| panic!("geometry probe failed: {err}"))
        .unwrap_or_else(|e| panic!("{e:?}"));
    drop(_probe);
    let shaped = u64::try_from(SALT_LEN + 16 * frame).unwrap_or(u64::MAX);
    assert_eq!(
        std::fs::metadata(&probe_path).map_or(0, |md| md.len()),
        shaped,
        "ADR-0013 §1 geometry moved — realign the crash offsets"
    );
    let _ = std::fs::remove_file(&probe_path);

    enum Damage {
        None,
        Shrink(u64),
        Scrawl(u64),
    }

    // (label, seeds provisioned, damage shape, expected prefix length)
    for (label, provisions, damage, expected) in [
        ("pristine control", 3, Damage::None, 3),
        (
            "SIGKILL mid-gamma frame, crash shrink",
            3,
            Damage::Shrink(u64::try_from(SALT_LEN + 2 * frame + 100).unwrap_or(u64::MAX)),
            2,
        ),
        (
            "SIGKILL mid-gamma frame, in-flight garbage",
            3,
            Damage::Scrawl(u64::try_from(SALT_LEN + 2 * frame + 8).unwrap_or(u64::MAX)),
            2,
        ),
        (
            "SIGKILL mid-write, absent-region garbage",
            2,
            Damage::Scrawl(u64::try_from(SALT_LEN + 2 * frame + 8).unwrap_or(u64::MAX)),
            2,
        ),
    ] {
        // Fresh log per case: the surgery mutates destructively.
        let _ = std::fs::remove_file(&path);
        let short = seed(16);
        let long = seed(32);
        let lease = {
            let mut runtime = match Runtime::create(arena_ref, &vmk, 60, &path, salt(6), 16) {
                Ok(runtime) => runtime,
                Err(err) if runtime_denied(&err) => {
                    eprintln!("runtime test skipped (host denied the keyring syscalls): {err}");
                    return;
                }
                Err(err) => panic!("create ({label}) failed: {err}"),
            };
            match runtime.provision(&short) {
                Ok(0) => {}
                Ok(other) => panic!("({label}) ordinal 0 drifted to {other}"),
                Err(err) => panic!("provision 0 ({label}) failed: {err}"),
            }
            match runtime.provision(&long) {
                Ok(1) => {}
                Ok(other) => panic!("({label}) ordinal 1 drifted to {other}"),
                Err(err) => panic!("provision 1 ({label}) failed: {err}"),
            }
            if provisions == 3 {
                match runtime.provision(&seed(24)) {
                    Ok(2) => {}
                    Ok(other) => panic!("({label}) ordinal 2 drifted to {other}"),
                    Err(err) => panic!("provision 2 ({label}) failed: {err}"),
                }
            }
            let lease = runtime.lease();
            drop(runtime);
            lease
        };

        // The kernel's hand: apply exactly the crash shape.
        if let Damage::Shrink(end) = damage {
            shrink(&path, end);
        }
        if let Damage::Scrawl(offset) = damage {
            scrawl(&path, offset, 64);
        }

        // Restart: the authentic prefix only.
        let mut runtime = match Runtime::restore(arena_ref, lease, &path, 16) {
            Ok(runtime) => runtime,
            Err(err) => panic!("restore ({label}) failed: {err}"),
        };
        assert_eq!(
            runtime.sealed(),
            expected,
            "{label}: the authentic prefix drifted"
        );
        for (id, seed_bytes) in [(0, short.as_slice()), (1, long.as_slice())] {
            let code = match runtime.code_for(id, Algorithm::Sha1, 12_345, Digits::SIX) {
                Ok(code_value) => code_value,
                Err(err) => panic!("code_for({id}) ({label}) failed: {err}"),
            };
            let direct = match totp_with(seed_bytes, 12_345, Digits::SIX, Algorithm::Sha1) {
                Ok(direct_value) => direct_value,
                Err(err) => panic!("direct totp ({label}) failed: {err}"),
            };
            assert_eq!(code, direct, "{label}: id {id} drifted");
        }

        // The resumed runtime takes the next ordinal in line — the
        // torn or shrunken slot is rewritten, never burned.
        let delta = seed(24);
        let next = match runtime.provision(&delta) {
            Ok(next_value) => next_value,
            Err(err) => panic!("resumed provision ({label}) failed: {err}"),
        };
        assert_eq!(
            next, expected,
            "{label}: the ordinal must resume from the prefix"
        );
        drop(runtime);
        let again = match Runtime::restore(arena_ref, lease, &path, 16) {
            Ok(again) => again,
            Err(err) => panic!("final restore ({label}) failed: {err}"),
        };
        assert_eq!(
            again.sealed(),
            expected + 1,
            "{label}: the resumed record must persist"
        );
        let code = match again.code_for(next, Algorithm::Sha1, 12_345, Digits::SIX) {
            Ok(code_value) => code_value,
            Err(err) => panic!("resumed code_for ({label}) failed: {err}"),
        };
        let direct = match totp_with(delta.as_slice(), 12_345, Digits::SIX, Algorithm::Sha1) {
            Ok(direct_value) => direct_value,
            Err(err) => panic!("direct totp ({label}) failed: {err}"),
        };
        assert_eq!(code, direct, "{label}: the resumed record drifted");

        // The lease ends owned: one serial parked, one revoke.
        match again.revoke() {
            Ok(()) => {}
            Err(err) if runtime_denied(&err) => {}
            Err(err) => panic!("revoke ({label}) failed: {err}"),
        }
    }
    let _ = std::fs::remove_file(&path);
}
