//! Integration test: spawns the real binary (`CARGO_BIN_EXE_*`) so `main`
//! itself is exercised — the coverage gate counts it. Every run also
//! re-proves ADR-0011 §4's zero-malloc claim transitively: the binary's
//! global allocator aborts on any allocation inside the armed latch window,
//! so a success exit code means the TOTP hot path never allocated.

use std::process::Command;

/// RFC 6238 §B SHA-1 vector at Unix 59: "12345678901234567890" hex-encoded.
const RFC6238_SECRET_HEX: &str = "3132333435363738393031323334353637383930";

#[test]
fn prints_rfc6238_vector() {
    let out = Command::new(env!("CARGO_BIN_EXE_keymoat-cli"))
        .args(["--digits", "8", "--unix-time", "59", RFC6238_SECRET_HEX])
        .output();
    assert!(out.is_ok(), "binary runs: {out:?}");
    let Ok(out) = out else { return };
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), "keymoat: 94287082");
}

#[test]
fn rejects_short_secret() {
    let out = Command::new(env!("CARGO_BIN_EXE_keymoat-cli"))
        .arg("313233343536373839")
        .output();
    assert!(out.is_ok(), "binary runs: {out:?}");
    let Ok(out) = out else { return };
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("shorter than 16"));
}

// ADR-0015 §3 skeleton surface: the posture report is a real binary output.
// The dynamic host-native build reports its own interpreter (AT_BASE) and
// AT_SECURE; both facts must render no matter what they evaluate to.
#[test]
#[cfg(target_os = "linux")]
fn startup_posture_report_renders_the_gate_facts() {
    let out = Command::new(env!("CARGO_BIN_EXE_keymoat-cli"))
        .arg("--startup-posture")
        .output();
    assert!(out.is_ok(), "binary runs: {out:?}");
    let Ok(out) = out else { return };
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("startup-posture"), "{stdout}");
    assert!(stdout.contains("AT_SECURE="), "{stdout}");
}
