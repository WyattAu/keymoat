# 0015 — Release profile: static Musl, panic=abort, and honest side-channel posture

Date: 2026-10-23
Status: Accepted (build/profile changes; code-level microarch items land per
crate as feature-gated targets)

## Context

Threat model review escalated to pre-execution and microarchitectural
vectors (dynamic-linker hijack, panic unwinding leakage, RAPL/DMA, TME).
Not all of these live inside Rust source; several are build- and
host-posture decisions the repo can and should own explicitly, because
"hardening that isn't in the build" is not hardening.

## Decision

1. **Release profile** in the workspace `Cargo.toml`:
   `panic = "abort"`, `lto = "fat"`, `codegen-units = 1`,
   `overflow-checks = true`, `strip = "symbols"`. Universally: a panic in
   the daemon aborts (`SIGABRT`) instead of unwinding formatted secrets
   through landing pads; overflow checks survive release because a
   wrapped integer is a correctness bug in a secrets vault, not a
   performance trade.
2. **Static Musl for the Linux daemon**:
   `RUSTFLAGS="-C target-feature=+crt-static"` +
   `x86_64-unknown-linux-musl` — no `PT_INTERP`, no `ld.so`, so
   `LD_PRELOAD`/`LD_AUDIT`/`GLIBC_TUNABLES` die before main runs. This is
   what makes ADR-0011's allocator-latch the *portable* zero-malloc gate.
3. **Startup environment gate (Linux only, daemon binary)**: verify no
   interpreter was loaded (`/proc/self/auxv` lacks `AT_BASE` under the
   static profile) and `AT_SECURE` policy is as expected; mismatch is a
   hard, typed startup failure with a logged reason — never a soft
   warning retained across restarts. `prctl(PR_SET_DUMPABLE, 0)` remains
   in-place (set immediately after ambient gates are trusted).
4. **Speculation-barrier posture (stated honestly, per ADR-0011 §5)**:
   `lfence`/`isb` are permitted *only* at data-dependent lookup boundaries
   with an in-bounds justification, because they are not a general
   side-channel shield: SMT co-tenants (PortSmash-class), Downfall-class
   gather leaks and DMA are mitigated by platform posture, not by
   branch-fencing. In-repo microarch checks:
   - dynamic truncation avoids secret-indexed loads that could speculate
     out of bounds (this is already index-bounds-typed in totp-kit);
   - crypto entry points `#[inline(never)]` + `black_box` on secret
     indices;
   - the *host-posture* items (IOMMU enabled in `/sys/kernel/iommu_groups`,
     RAPL exposure under `/sys/class/powercap`, CPU-side memory encryption
     flags) are **startup posture checks** that surface a typed degraded
     posture — they cannot be "fixed in code" and they never silently
     lower the trust level.
5. **PQ transport direction, not yet code**: the sync handshake grows a
   hybrid KEM (`X25519 ∥ ML-KEM-768`, FIPS 203) and moves replay-proofing
   to an IK/psk pattern with monotonic session counters + the ADR-0013
   replay-window. Implemented as its own crypto ADR once vendoring
   ML-KEM-768 (RFC vector suite) is scoped — recorded here so the
   direction is not lost when the Noise layer's design freezes.

## Consequences

- `make repro` byte-identical builds stay meaningful under `codegen-units
  = 1 + lto = fat` (slower to build, still deterministic).
- The daemon binary is the canonical artifact; the CLI keeps the
  host-native profile for tooling ergonomics.
