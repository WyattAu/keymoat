# 0009 — Vendored hash primitives and a scoped indexing allow

Date: 2026-10-22
Status: Accepted

## Context

`totp-kit` is the L0 leaf: no_std-capable, zero runtime dependencies by
pattern. TOTP (RFC 6238 §4.2) requires HMAC over SHA-1 — plus SHA-256/SHA-512
for the newer variants — and SHA-1 is not optional: every imported
`otpauth://` secret from Google, GitHub and the mainstream authenticator
services provisions the SHA-1 variant. `cryptkit` (the estate's crypto
primitive crate) implements HMAC-SHA-256 but not SHA-1, and adding a hashing
dependency (`sha1`/`sha2`/`hmac` crates) to the L0 leaf breaks both the
zero-runtime-dependency pattern and the posture that a review can certify
the whole crate without opening a third-party sha-* source tree.

Separately, the workspace denies `clippy::indexing_slicing` globally.
Hash compression and dynamic truncation are index-heavy by nature; rewriting
them purely with iterators was done where reasonable (e.g. truncation uses
`last()` + `windows(4)`), but the message schedules legitimately index
provably-in-bounds fixed-size arrays.

## Decision

1. **Vendor** SHA-1/SHA-256/SHA-512 + HMAC (RFC 2104) directly into
   `totp-kit::hash` — ~450 lines, no dependencies, `#![forbid(unsafe_code)]`
   holds, and the RFC vectors (§D for HOTP, §B for TOTP) verify the entire
   stack end to end so there is no unsupervised crypto surface.
2. **Scoped allow**: `hash.rs` and `otp.rs` carry a module-level
   `#![allow(clippy::indexing_slicing)]` with the in-bounds justification;
   the workspace-level deny is unchanged and everything else stays denied.
3. **Key-length policy lives at the OTP layer** ([`otp::hotp_with`] enforces
   RFC 4226 §4 R6 ≥ 128 bits) while `hmac::Key` implements RFC 2104 exactly
   (any non-empty key), so the RFC 2202/4231 vectors remain testable.

## Consequences

- Net-new crypto code in-tree · accepted because it is pin-verified against
  authoritative vectors and stays under `forbid(unsafe_code)`.
- Any change to `hash.rs` must re-run the RFC vector tests (they are not
  optional conformance).
- If a future estate crate needs production-grade, side-channel-hardened
  SHA, that crate swaps to a vetted implementation with an ADR superseding
  this one — the vector tests move with it.
