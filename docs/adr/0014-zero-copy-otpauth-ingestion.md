# 0014 — Zero-copy `otpauth://` ingestion (offsets, not borrowed strings)

Date: 2026-10-23
Status: Accepted (`otpauth-kit` L0 lands after hlc-kit)

## Context

Bulk import of thousands of accounts through regex/string-y parsers
allocates per field, per decode, per trim — measurable on import and, more
importantly, indirect: it forces the *parsed secret* to exist as heap state
before ever reaching the arena. The zero-copy FSM direction is right; the
pasted API sketch misses the step that makes it safe.

## Decision

1. **`otpauth-kit` returns offsets, not `&'a [u8]` handles.** The parser
   yields `{ algorithm, digits, period, secret: OffsetSpan, account:
   OffsetSpan, issuer: Option<OffsetSpan> }` where `OffsetSpan` is
   `(start, len)` into the *caller-owned input slice*. Reasons:
   - borrowed-slice fields pin the raw QR / URI bytes (untrusted,
     image-decoded) in memory for as long as the parsed value lives;
   - offsets let the decode step be placed exactly where the secret is
     needed: **base32 decode runs straight into a SecArena slot**
     (ADR-0011), and the input region is wiped right after.
   URI-scheme check, percent-decoding of `account`/`issuer`, and value
   validation (digits 6-8, period 1-120, algorithm enum: REQ-001/REQ-003
   posture) are all allocation-free over `&[u8]` with a byte-table FSM.
   Percent-decoding needs scratch — it decodes into a caller-provided
   scratch block bounded by a typed cap, never into a fresh allocation.
2. **Bounds everywhere.** Total input length cap, per-field length cap
   (echoed from paper-kit's MAX-cnstance pattern), no recursion (the FSM
   is a loop), typed `ParseError` for every rejection — the whole parser
   is a total function per REQ-001, fuzzed (`fuzz/` target added) and
   proptested for "never panics, no more than first-error reported".
3. **Base32 stays scalar.** SIMD (`_mm256_shuffle_epi8` shuffle-lut
   base32) is a *bench-driven follow-up* only, gated on
   `scripts/bench-budget.sh` showing the decode as latency-relevant — the
   workspace first says portable scalar + committed budget (ADR-0009
   posture). The ingest path's real cost is QR image decode anyway.
4. **Sandboxed ingestion boundary (process topology).** QR *image*
   decoding is the memory-corruption-bearing stage and lives in an
   untrusted subprocess (seccomp: no fs, no net) per the architecture
   blueprint; `otpauth-kit` consumes its decoded byte output only. The
   daemon never parses pixels in-process. This is the process-level
   follow-up to the workspace's single-binary phase; the IPC shape is an
   L3 concern and gets its own ADR when the service crate exists.
5. **Secret-short policy quoting**: RFC 4226 §R6 (≥ 128-bit) is enforced
   at the OTP layer as today (REQ-003); `otpauth-kit` does not decide
   policy, it reports what it parsed.

## Consequences

- Zero allocations in parse; two bounded copies in the full pipeline
  (input → human-readable scratch, secret → arena slot), both into
  existing arena regions.
- Imports of 10 k accounts are bounded by base32 decode speed alone —
  no allocator participation (verifiable via ADR-0011's latch in tests).
