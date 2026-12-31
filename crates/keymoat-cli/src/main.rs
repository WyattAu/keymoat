//! Example CLI: print the current TOTP for a hex-encoded secret.
//! Demonstrates the workspace pattern — binaries compose on crates, and the
//! logic lives in `lib.rs` so it stays testable.
//!
//! The binary also carries the ADR-0011 §4 / ADR-0015 §2 posture:
//! [`secmem_kit::arena::LatchedAllocator`] is the global allocator (any
//! allocation while the arena latch is armed aborts the process), and the
//! `--startup-posture` flag exercises the ADR-0015 §3 environment-gate
//! skeleton.

use clap::Parser;
use std::time::{SystemTime, UNIX_EPOCH};

/// The allocator-abort latch allocator (ADR-0011 §4): allocations before
/// the latch arms forward to `System`; any allocation while the latch is
/// armed aborts the process — the portable zero-malloc gate, transitive
/// once the release profile statically links (ADR-0015 §2). `lib.rs` arms
/// the latch around exactly the TOTP hot call, so every run of this binary
/// re-proves the hot path is allocation-free.
///
/// Linux-only (ADR-0011: the arena seam is `cfg(target_os = "linux")`);
/// other platforms keep the `System` allocator and run un-latched.
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL_ALLOCATOR: secmem_kit::arena::LatchedAllocator = secmem_kit::arena::LatchedAllocator;

/// Print the current TOTP for a hex-encoded secret (RFC 6238).
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// The secret, hex-encoded (at least 32 hex digits = 128 bits, RFC 4226 R6).
    /// Not required when `--startup-posture` is used.
    #[arg(required_unless_present = "startup_posture")]
    secret: Option<String>,
    /// Digits in the code (6-8; RFC 4226 §5.3).
    #[arg(long, default_value = "6")]
    digits: u8,
    /// Override the Unix time (for testing / cross-checking vectors).
    #[arg(long)]
    unix_time: Option<u64>,
    /// Print the startup environment posture (ADR-0015 §3 skeleton) and exit.
    #[arg(long)]
    startup_posture: bool,
}

fn main() {
    let args = Args::parse();
    if args.startup_posture {
        // ADR-0015 §3 skeleton surface: report the posture and exit; the
        // daemon-grade hard gate stays unexercised in the tooling profile.
        keymoat_cli::posture::report_and_exit();
    }
    let Some(secret) = args.secret else {
        // Reachable only if the clap `required_unless_present` chain is
        // edited away later: a typed exit, never a panic (REQ-001).
        eprintln!("error: a secret argument is required without --startup-posture");
        std::process::exit(2);
    };
    let unix_time = args.unix_time.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    match keymoat_cli::run(&secret, unix_time, args.digits) {
        Ok(line) => println!("{line}"),
        Err(line) => {
            eprintln!("{line}");
            std::process::exit(1);
        }
    }
}
