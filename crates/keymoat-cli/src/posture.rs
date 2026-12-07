//! ADR-0015 §3 skeleton: the startup environment gate for the future
//! static-Musl daemon binary, exercisable from the CLI today.
//!
//! The daemon-grade posture is: **no dynamic interpreter** (`AT_BASE`
//! absent — true only for a statically linked binary) and **unprivileged
//! execution** (`AT_SECURE == 0`). The CLI is the host-native tooling
//! profile (ADR-0015: "the daemon binary is the canonical artifact; the
//! CLI keeps the host-native profile for tooling ergonomics"), so the CLI
//! *reports* the posture (`--startup-posture`) instead of enforcing it —
//! its dynamically linked build carries an interpreter by design.
//! [`StartupPosture::daemon_gate`] is the typed enforcement the future
//! `keymoat-daemon` binary calls at startup: a mismatch is a hard, typed
//! startup failure with a logged reason — never a soft warning retained
//! across restarts.
//!
//! The parse side follows the crate's REQ-001 posture: a total function
//! over the auxv bytes, typed errors, no panics, no indexing.

use std::io;

/// Auxv tag: base address of the dynamic interpreter/loading agent.
const AT_BASE: u64 = 7;
/// Auxv tag: secure-execution mode (setuid/setgid kernel flag).
const AT_SECURE: u64 = 23;
/// Auxv tag: system page size.
const AT_PAGESZ: u64 = 6;

/// One auxv entry: tag + value, the process's native `u64` width.
const ENTRY_LEN: usize = 16;

/// What the process environment told us at startup (ADR-0015 §3 evidence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupPosture {
    /// Base address of the dynamic interpreter — present iff one was
    /// loaded. A statically linked (Musl) binary has `None` here.
    pub interpreter_base: Option<u64>,
    /// Secure-execution flag: `1` when the kernel started a privileged
    /// exec (setuid/setgid); the vault daemon runs unprivileged (`0`).
    pub at_secure: u64,
    /// Kernel page size in bytes, when reported.
    pub page_size: Option<u64>,
}

impl core::fmt::Display for StartupPosture {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.interpreter_base {
            Some(base) => write!(f, "startup-posture: dynamic (AT_BASE={base:#x})")?,
            None => write!(f, "startup-posture: static (no AT_BASE)")?,
        }
        write!(f, ", AT_SECURE={}", self.at_secure)?;
        match self.page_size {
            Some(page_size) => write!(f, ", pagesz={page_size}"),
            None => write!(f, ", pagesz=unknown"),
        }
    }
}

/// Typed failures of the daemon-grade startup gate (ADR-0015 §3: a hard,
/// typed startup failure — gracefully downgrading is forbidden).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StartupError {
    /// An interpreter was loaded: `AT_BASE` is set. Only the static-Musl
    /// daemon posture forbids one (`LD_PRELOAD`/`LD_AUDIT` die with no
    /// `PT_INTERP`); the host-native CLI intentionally fails this check.
    #[error(
        "dynamic interpreter loaded (AT_BASE = {0:#x}); \
         the static-Musl daemon posture forbids one"
    )]
    InterpreterLoaded(u64),
    /// The kernel started this exec privileged (`AT_SECURE != 0`).
    #[error("process started privileged (AT_SECURE = {0})")]
    Privileged(u64),
}

impl StartupPosture {
    /// The ADR-0015 §3 hard gate for the daemon binary: no interpreter
    /// loaded, unprivileged start. The CLI never calls this at runtime;
    /// it belongs to the future `keymoat-daemon` startup sequence.
    ///
    /// # Errors
    ///
    /// [`StartupError::InterpreterLoaded`] when an interpreter was loaded
    /// and [`StartupError::Privileged`] when the exec was privileged.
    pub fn daemon_gate(&self) -> Result<(), StartupError> {
        if let Some(base) = self.interpreter_base {
            return Err(StartupError::InterpreterLoaded(base));
        }
        if self.at_secure != 0 {
            return Err(StartupError::Privileged(self.at_secure));
        }
        Ok(())
    }
}

/// Read `/proc/self/auxv` and interpret the entries this gate cares about.
///
/// # Errors
///
/// [`io::Error`] when procfs is unreadable or the auxv stream is malformed
/// (not a whole number of tag/value pairs) — a total parser, never a guess.
pub fn assess() -> Result<StartupPosture, io::Error> {
    let bytes = std::fs::read("/proc/self/auxv")?;
    parse_auxv(&bytes)
}

/// Parse auxv bytes into a [`StartupPosture`]. Entries are native-width
/// `(tag, value)` pairs terminated by `AT_NULL`; a truncated tail is a
/// typed error, not a guess (REQ-001 posture).
///
/// # Errors
///
/// [`io::Error`] of kind `InvalidData` on a malformed stream.
fn parse_auxv(bytes: &[u8]) -> Result<StartupPosture, io::Error> {
    if bytes.len() % ENTRY_LEN != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "auxv stream is not a whole number of tag/value pairs",
        ));
    }
    let mut posture = StartupPosture {
        interpreter_base: None,
        at_secure: 0,
        page_size: None,
    };
    for entry in bytes.chunks_exact(ENTRY_LEN) {
        let tag = native_u64(entry, 0)?;
        let value = native_u64(entry, 8)?;
        match tag {
            0 => break, // AT_NULL terminates the vector.
            AT_BASE => posture.interpreter_base = Some(value),
            AT_SECURE => posture.at_secure = value,
            AT_PAGESZ => posture.page_size = Some(value),
            _ => {}
        }
    }
    Ok(posture)
}

/// Read a native-endian `u64` at `offset` inside one auxv entry.
///
/// # Errors
///
/// [`io::Error`] of kind `InvalidData` when the offset is out of range
/// (unreachable for `chunks_exact(ENTRY_LEN)` output, but the type system
/// carries the bound rather than an indexing panic).
fn native_u64(entry: &[u8], offset: usize) -> Result<u64, io::Error> {
    let bytes = entry.get(offset..offset + 8).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "auxv entry shorter than 16 bytes",
        )
    })?;
    let array = <[u8; 8]>::try_from(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "auxv field shorter than 8 bytes",
        )
    })?;
    Ok(u64::from_ne_bytes(array))
}

/// Print the posture report and exit — the `--startup-posture` surface.
/// A malformed/unreadable auxv exits `1` with the typed reason on stderr;
/// a healthy read exits `0` after printing one line to stdout.
pub fn report_and_exit() -> ! {
    match assess() {
        Ok(posture) => {
            println!("{posture}");
            std::process::exit(0);
        }
        Err(err) => {
            eprintln!("startup-posture: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    // Test helpers hard-stop with `expect` (typed panic message); the
    // workspace `clippy::expect_used` denial targets production paths.
    #![allow(clippy::expect_used)]

    use super::{parse_auxv, StartupError, StartupPosture};

    /// Serialize `(tag, value)` pairs into auxv bytes.
    fn auxv(entries: &[(u64, u64)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (tag, value) in entries {
            bytes.extend_from_slice(&tag.to_ne_bytes());
            bytes.extend_from_slice(&value.to_ne_bytes());
        }
        bytes
    }

    #[test]
    fn parses_pagesz_base_and_secure() {
        let bytes = auxv(&[(6, 4096), (23, 0), (7, 0x7f00_0000), (0, 0), (99, 1)]);
        let posture = parse_auxv(&bytes).expect("healthy auxv");
        assert_eq!(
            posture,
            StartupPosture {
                interpreter_base: Some(0x7f00_0000),
                at_secure: 0,
                page_size: Some(4096)
            }
        );
    }

    #[test]
    fn truncated_tail_is_typed_not_guessed() {
        let mut bytes = auxv(&[(6, 4096), (0, 0)]);
        bytes.pop(); // odd byte count: not a whole number of entries
        assert!(parse_auxv(&bytes).is_err());
    }

    #[test]
    fn empty_auxv_reports_all_absent() {
        let posture = parse_auxv(&[]).expect("empty auxv is well-formed");
        assert_eq!(
            posture,
            StartupPosture {
                interpreter_base: None,
                at_secure: 0,
                page_size: None
            }
        );
        // The gate passes an empty auxv: no positive evidence of either
        // violation. (A real process always carries an AT_NULL.)
        assert!(posture.daemon_gate().is_ok());
    }

    #[test]
    fn gate_rejects_interpreter_and_privilege() {
        let dynamic = StartupPosture {
            interpreter_base: Some(0x7f00_0000),
            at_secure: 0,
            page_size: Some(4096),
        };
        assert!(matches!(
            dynamic.daemon_gate(),
            Err(StartupError::InterpreterLoaded(0x7f00_0000))
        ));
        let privileged = StartupPosture {
            interpreter_base: None,
            at_secure: 1,
            page_size: Some(4096),
        };
        assert_eq!(privileged.daemon_gate(), Err(StartupError::Privileged(1)));
        // The static, unprivileged posture is the daemon-grade pass.
        let static_unprivileged = StartupPosture {
            interpreter_base: None,
            at_secure: 0,
            page_size: Some(4096),
        };
        assert_eq!(static_unprivileged.daemon_gate(), Ok(()));
    }

    #[test]
    fn display_names_the_posture_without_leaking_values() {
        let base = StartupPosture {
            interpreter_base: Some(0x7f00_0000),
            at_secure: 0,
            page_size: Some(4096),
        };
        let rendered = format!("{base}");
        assert!(
            rendered.contains("startup-posture: dynamic (AT_BASE=0x7f000000)"),
            "{rendered}"
        );
        assert!(rendered.contains("AT_SECURE=0"), "{rendered}");
        assert!(rendered.contains("pagesz=4096"), "{rendered}");
        let none = StartupPosture {
            interpreter_base: None,
            at_secure: 0,
            page_size: None,
        };
        let rendered = format!("{none}");
        assert!(
            rendered.contains("startup-posture: static (no AT_BASE)"),
            "{rendered}"
        );
        assert!(rendered.contains("pagesz=unknown"), "{rendered}");
    }
}
