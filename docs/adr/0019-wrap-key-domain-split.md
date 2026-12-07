# 0019 — Wrap-key domain split: per-vault/epoch binding for ordinals

Date: 2026-10-26
Status: Accepted, designed now, lands at the vendoring M5 wiring (ADR-0017)
— written before M5 touches code so the crypto change carries the domain
fix in one sweep rather than forcing a format change retroactively.

## Context

`vault.rs` currently derives every record's wrap key from
`(VMK-derived wrap master, vault-relative ordinal)` and is open about the
hazard in its placeholder-honesty section: two vaults sharing one VMK
*within one process* derive equal wrap keys for equal ordinals. That is
safe only under the one-vault-per-VMK reading ADR-0018 §1 pins —
but the roadmap keeps **multi-device on the map** intentionally: the
merge-stack (`orset-kit` + `hlc-kit` + epoch stamps, ADR-0012) carries
records between hosts. The moment an OR-Set merge transports records, the
"ordinal" in a record's identity is *some other replica's* vault-relative
position, and the silent assumption — one ordinal namespace per VMK — is
gone. Keystream divergence is not the failure mode here (the cipher is
nonce-separated per frame); the failure mode is *wrap-key collision*:
two distinct plaintext records under two distinct vaults deriving the
same wrap key from the same master, which collapses to the canonical
related-key failure for keystream-style wrapping.

## Decision

1. **The wrap-key derivation binds a triple, not an ordinal:**
   `(wrap_master, domain_nonce, epoch, ordinal) → record_key`.
   Concretely: HMAC-SHA256 (the ADR-0009 vendored hash, `totp-kit::hash`)
   where the *message* is `domain_tag || vault_nonce (32 B) || epoch: u64
   (LE) || ordinal: u64 (LE)` and the *key* is the VMK-derived wrap
   master. The first 32 output bytes are the record's wrap key.
2. **`vault_nonce` is per-vault random (32 bytes)**, generated at vault
   creation, stored in the cipher-protected record *header material*
   (the frame-0 AAD slot of the state log already reserves exactly this:
   ADR-0013 §2's file salt is per-log; the vault nonce is per-vault and
   rides alongside it). Two vaults under one master now differ in the
   first derivation input byte-scale, and no merged record can be
   replayed into the wrong vault: a foreign nonce fails authenticated
   unwrap — typed, never silent (pattern REQ-501 posture).
3. **`epoch` is the ADR-0012 epoch counter, bound into the derivation and
   into the record tag.** Cross-device merge stamps: a record arriving
   with a lower epoch than the local vault's epoch is quarantined
   read-only (ADR-0012 §B's epoch partition semantics, applied to
   content) — decrypting a stale-epoch record is a typed refusal, not a
   best-effort unwrap. Epoch ratchet and renormalization stay ADR-0012's
   mechanics; this ADR only binds them into the key domain.
4. **Ordinal stability promise is preserved and narrowed:** ordinals
   remain "positions in the authentic prefix" (REQ-505) *per vault*;
   record identity across devices is `(vault_nonce-derived vault_id,
   epoch, record HLC stamp)` — the ordinal is an access convenience, not
   an identity. Merge consumers (`orset-kit` tags + `hlc-kit` stamps)
   already carry the identity half; this ADR makes the vault respect it.
5. **Rotation semantics:** epoch rotation (ADR-0012 §B) re-derives every
   record key under `(master, nonce, epoch+1, ordinal)` during the
   existing compaction re-wrap pass — one compaction, one re-key, one
   fsync'd rename (ADR-0013 §5); the nonce does not change with epochs
   (vault identity is stable across epochs by design; otherwise a merged
   record could never find its home vault).
6. **M5 wiring order:** land the derivation triple in `vault.rs` together
   with the cipher swap — placeholder FNV → vendored XChaCha20-Poly1305
   and vault-relative ordinal → bound triple in the same commit series,
   vector-gated by ADR-0017's milestone table. The `keystream16` /
   `slot_key_from` doc sections and the "runs one vault per VMK"
   hatch-note are deleted in that sweep.

## Consequences

- Multi-device record transport no longer rides on a shared assumption —
  the connection is explicit in the key material and verified at unwrap.
- A previously-invisible cross-vault key-equality class becomes
  cryptographically impossible under a fixed master; rotation costs
  nothing new (it reuses the epoch machinery).
- The placeholder-honesty note in `vault.rs` shrinks to zero open items
  at M5: cipher + domain split are the two named gaps, resolved together.
