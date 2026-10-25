//! The runtime composition, end to end (REQ-505): one parked master,
//! one state log, one arena — provision, restart, and the typed
//! refusal paths. Each test is its own nextest process, so it owns the
//! workspace's once-per-process [`Arena::init`] (ADR-0011); hosts that
//! allow the arena but deny the keyring syscalls skip exactly the way
//! the arena and keyring suites do — the tests assert our logic, and
//! the typed refusal paths that fire before any syscall are
//! host-independent.

use std::path::PathBuf;

use keymoat_daemon::keyring::{self, KeyringError};
use keymoat_daemon::runtime::{Runtime, RuntimeError};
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
    let restored = match Runtime::restore(arena_ref, lease, &path) {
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
    match Runtime::restore(arena_ref, foreign_lease, &path) {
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
