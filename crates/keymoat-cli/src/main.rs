//! Example CLI: print the current TOTP for a hex-encoded secret.
//! Demonstrates the workspace pattern — binaries compose on crates, and the
//! logic lives in `lib.rs` so it stays testable.

use clap::Parser;
use std::time::{SystemTime, UNIX_EPOCH};

/// Print the current TOTP for a hex-encoded secret (RFC 6238).
#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// The secret, hex-encoded (at least 32 hex digits = 128 bits, RFC 4226 R6).
    secret: String,
    /// Digits in the code (6-8; RFC 4226 §5.3).
    #[arg(long, default_value = "6")]
    digits: u8,
    /// Override the Unix time (for testing / cross-checking vectors).
    #[arg(long)]
    unix_time: Option<u64>,
}

fn main() {
    let args = Args::parse();
    let unix_time = args.unix_time.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    match keymoat_cli::run(&args.secret, unix_time, args.digits) {
        Ok(line) => println!("{line}"),
        Err(line) => {
            eprintln!("{line}");
            std::process::exit(1);
        }
    }
}
