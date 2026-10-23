//! Integration test: spawns the real binary (`CARGO_BIN_EXE_*`) so `main`
//! itself is exercised — the coverage gate counts it.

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
