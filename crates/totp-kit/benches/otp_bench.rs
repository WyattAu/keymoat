//! Criterion bench — wired to the shared CI's bench-regression input
//! (latency-relevant crates keep committed budgets).
//!
//! The `criterion` macros generate undocumented items, so `missing_docs` is
//! waived for this file only (estate lints stay strict everywhere else).
#![allow(missing_docs)]

use criterion::{criterion_group, criterion_main, Criterion};
use totp_kit::otp::{hotp, Digits};

/// Bench the RFC 4226 hot path: HMAC-SHA-1 + dynamic truncation per code.
/// This is the latency budget that matters for the Keymoat daemon's
/// unlock-and-verify tick.
fn bench_hotp(c: &mut Criterion) {
    let secret = [0x31_u8; 32];
    c.bench_function("hotp secret+counter", |b| {
        b.iter(|| hotp(&secret, 42, Digits::SIX));
    });
}

criterion_group!(benches, bench_hotp);
criterion_main!(benches);
