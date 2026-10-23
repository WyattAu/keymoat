# 0011 — SecArena: one guarded slab, verified locking, allocator-abort latch

Date: 2026-10-23
Status: Accepted (design; this is the sanctioned `unsafe` surface laid out by
REQUIREMENTS REQ-110..113 — it supersedes the zero-unsafe secmem-kit skeleton
for exactly one module)

## Context

Per-secret guard pages fragment VA space and make stale-frame hygiene hard
to reason about. The target design: one contiguous mapping, PROT_NONE guards
on both ends, central slab `mlock`ed, `MADV_DONTDUMP | MADV_DONTFORK`, done
in one place so a single audit covers all unsafety. The pasted spec carries
three correctness bugs that must not survive into the implementation.

## Decision

1. **Layout**: one `mmap`: `[PROT_NONE guard] [slab] [PROT_NONE guard]`;
   slab is `mlock`ed, `MAP_POPULATE`, `madvise(MADV_DONTDUMP)`,
   `madvise(MADV_DONTFORK)`; `prctl(PR_SET_DUMPABLE, 0)` at init.
   `nofork` matters because a CoW child inherits decrypted secrets even when
   every other flag holds. `DONTFORK` is the cheap and total answer to the
   fork()-hazard — it applies to every libc/runtime-registrar and
   crash-reporter the process may accidentally spawn.
2. **Size classes, not one 64-byte grid.** The "64-byte slots everywhere"
   shape is *wrong*: HMAC-SHA-512 needs a 128-byte block workspace, a 64-byte
   pad output, and pinning constants — a 64-byte granularity forces every
   non-trivial op to fragment into dozens of slots or to spill. Classes are
   **64 / 256 / 1024 / 8192 bytes** with per-class bitmapped freelists
   (`u64::trailing_zeros` for O(1) scan — portable, no asm needed). No
   variable-size allocations from the arena, ever.
3. **Verified locking.** `mlock()` is all-or-nothing per call, but the
   *effective* posture degrades silently over process lifetime under
   RLIMIT_MEMLOCK drift and per-VMA policy interactions. Arena init
   therefore walks `/proc/self/smaps` and asserts every page of the arena
   VMA is in the `Locked` set; anything less is a typed startup failure.
   No silent "best effort" degraded mode — the user is told the truth
   rather than asked to trust a flag.
4. **Allocator-abort latch instead of the LD_PRELOAD test.** The
   zero-malloc verification in the spec only works for dynamically linked
   binaries and is easy to fake. The portable equivalent: a
   `#[global_allocator]` that `abort()`s on any allocation after
   `arena_latch()` — the cryptographic hot path is then *provably*
   non-allocating inside the process, exercised directly by the test
   suite (no LD_PRELOAD harness needed) and transitively true once the
   release profile statically links (ADR-0015).
5. **Scrub discipline, done once and honestly.** `_mm256_zeroupper` does
   *not* clear secrets — the upper YMM lanes are architectural state that
   the vector register allocator may have held secrets in, but scrubbing
   them specifically is a microarchitecture detail, not a contract. The
   contract is: every secret-consuming op ends with a
   fence-guarded volatile zeroize of the arena slots it read (Drop-linked),
   its hot functions are `#[inline(never)]` + `core::hint::black_box` on
   secret indices so LLVM cannot delete zeroizations as dead stores, and
   the stack wash (64 × `u64` volatile-zeroed frame block + `compiler_fence`)
   is reused across all callers rather than reimplemented per call.
   * lfence policy: only at data-dependent index boundaries where an
     in-crate speculative load could cross the truncation offset — it is
     not a blanket magic ward, and it does not defend against SMT
     co-tenant attacks (pinning/no-SMT are platform posture, not in-code).
6. **Scoped `unsafe`**: allowed *only* under `secmem-kit::arena`, one
   module, one FFI boundary (mmap/mlock/madvise/prctl via `libc`), each
   item carrying a SAFETY comment; every other crate keeps
   `#![forbid(unsafe_code)]`. Tests run the Linux path in CI; the
   macOS/Windows ports are feature-gated follow-ups.
7. **Rowhammer posture**: per-slot BLAKE3/MAC check covers what the
   arena actually holds; process abort on MAC mismatch (fail-fast, per
   REQ-001) beats "trust the guard pages".

## Consequences

- `secmem-kit` gains a `libc`-bound `arena` module and the crate drops
  `forbid(unsafe_code)` for that path (an ADR — this one — records it).
- Everything else secmem-kit offers (ZeroedBytes, Secret<T>, redaction)
  stays zero-unsafe and keeps its current tests.
