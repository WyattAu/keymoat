# 0017 — Vendored AEAD as its own L0 crate (`aead-kit`) + dependency amendment

Date: 2026-10-26
Status: Accepted — Phase 1 of the vendoring roadmap starts now; M1 (ChaCha20
block + stream, RFC 8439 §2.3.2/§2.4.2/A.1/A.2 vectors) lands with this ADR.

## Context

Three callers share one not-yet-existing primitive: the AOF frame chain
(`aof-kit`, ADR-0013 §2), the arena slot integrity tags (secmem-kit, the
in-tree descendant of ADR-0009's placeholder FNV mix), and the vault wrap
layer (`keymoat-daemon::vault`, REQ-500's `keystream16`). All three
currently use deterministic in-tree placeholders that are openly labelled
NOT cryptographic and stay that way only until XChaCha20-Poly1305 is
vendored — the same posture ADR-0009 applied to SHA/HMAC.

ADR-0009 solved placement for the hash family by vendoring *inside*
`totp-kit`, because totp-kit was then the only consumer. It explicitly
could not extend to a second consumer family: adding a hashing dependency
to the L0 leaf was rejected when the estate crate (`cryptkit`) was the
alternative. The cipher vendoring breaks that assumption the other way:
it is consumed by three crates, none of which is the "home" of the
primitive. Vendoring per consumer means three divergent copies of the
same source — which for crypto is not a redundancy win, it is a
fingerprint-divergence hazard: any future review or audit finds an
unanswered question about *which* copy is authoritative.

## Decision

1. **One vendored crate: `crates/aead-kit`.** XChaCha20-Poly1305 (and its
   parts: ChaCha20, Poly1305, HChaCha20) live there — in-tree, zero
   dependencies, `#![forbid(unsafe_code)]`, one source of truth for the
   primitive, mirroring how ADR-0009 kept a single `hash.rs`. Consumers
   depend on the kit, never on the *source text*.
2. **Dependency amendment to ADR-0001's layout principle.** "No runtime
   dependencies between kits" narrows: *crypto-primitive kits are the
   exception*. `aof-kit`, `secmem-kit` and `keymoat-daemon` take a
   dependency on `aead-kit` (L0→L0, still no *logic* spread — the kits
   keep their own API shapes, the primitive is opaque). `totp-kit` is
   untouched: its vendored hash family stays where it is (ADR-0009 does
   not move); a later consolidation ADR may re-home `hash` behind this
   crate, but not in the vendoring change itself.
3. **Crate posture (inherited, then tightened where crypto demands):**
   - `no_std`-capable (`std` default feature, items gated whole —
     ADR-0003 pattern), `forbid(unsafe_code)`, typed errors total on
     every path (pattern REQ-001).
   - Constant-time discipline: no data-dependent branches on secret
     material (the AEAD tag comparison is constant-time; Poly1305 and
     ChaCha20 carry no secrets through control flow).
   - Scoped `clippy::indexing_slicing` allow per module with an
     in-bounds justification (ADR-0009 §2 pattern); the workspace deny
     is unchanged.
   - Mutation gate and bench gate include the crate from the first tag.
4. **Conformance vectors are non-optional tests, not documentation:**
   RFC 8439 (§2.1/§2.2 quarter-rounds, §2.3.2 block, §2.4.2 stream,
   §2.5.2/§2.6.2 Poly1305 and key gen, §2.8.2 AEAD, Appendix A edge
   vectors — zero keys, counter and nonce carry, Poly1305 §A.3 edge
   cases #1–#11) and draft-irtf-cfrg-xchacha §A.3 for the HChaCha20 /
   XChaCha20 layer. Any change to a vendored primitive file re-runs the
   vectors (ADR-0009 consequence, repeated verbatim).

## Milestones (the vendoring sequence)

| # | Milestone | Vector classes |
|---|-----------|----------------|
| M1 | ChaCha20 block fn + stream cipher | RFC 8439 §2.3.2, §2.4.2, A.1, A.2 |
| M2 | Poly1305 (RFC 2104-style limb discipline, 64-bit) | §2.5.2, §2.6.2, A.3 #1–#11 |
| M3 | ChaCha20-Poly1305 AEAD (AAD included) | §2.8.2, A.5 |
| M4 | HChaCha20 + XChaCha20-Poly1305 | draft-irtf-cfrg-xchacha §A.3 |
| M5 | Wiring: `keystream16` (vault), frame cipher (aof-kit), slot tags (secmem-kit); ADR-0019's domain split lands here; placeholder-honesty doc sections deleted; bench + mutation re-run | the consumers' own gates |

M5 is the *only* milestone that touches consumer APIs, and it lands the
per-vault/epoch wrap-key binding designed in ADR-0019 — written before M5
touches code.

## Consequences

- The layout principle gains one documented exception; the graph stays
  acyclic and flat (aead-kit depends on nothing).
- `fnv` / placeholder exemptions in `supply-chain/config.toml` and the
  MUTATION.md "accepted classes" list become deletable artifacts at M5.
- A review of the estate's symmetric primitives reads one crate file —
  the same certifiability posture ADR-0009 bought for hashing.
