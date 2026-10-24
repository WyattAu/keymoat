# 0013 — Storage engine: headerless append-only frame log (AOF)

Date: 2026-10-23
Status: Accepted, in force — the framing codec is the `aof-kit` L0 crate,
and §4/§5's durability and compaction mechanics are implemented as the
durable state log in `keymoat-daemon` (REQ-502/503); the XChaCha20-Poly1305
vendoring (§2) stays on the ADR-0009 path.

## Context

SQLite + SQLCipher mixes page-level re-encryption, allocator
non-determinism and rollback-journal plaintext leakage into a vault that
must be re-keyed on every device revocation (ADR-0012). AOF is the right
shape — but the two hardening documents contradict each other on the most
forensically loaded byte of the format: doc-2 mandates a `"VGUA"` magic
header, doc-3 mandates *zero* magic bytes so that vault files are
indistinguishable from `/dev/urandom` output.

## Decision

Doc-3 wins: **no magic bytes, no public length field**.

1. **Fixed-size frames.** The frame length is a file creation constant
   (e.g. 4 KiB), never a field. Monitoring length leaks in the clear is
   exactly what the size-steganography analysis calls out; fixed frames
   with random-noise padding at vault creation make the whole file
   (allocated to its maximum size up-front) one high-entropy blob with
   no internal structure to recognize. Signature-scanning forensics gets
   nothing; a decrypted decoy cannot be falsified by size.
2. **Counter nonces + one random file salt.** Each frame's nonce is
   `file_salt (32 B, stored once in frame 0's AAD) || frame_counter (u64)`.
   Nonce randomness per frame is *wrong* here: it collides on VM-snapshot
   restore and burns the Poly1305 authenticator. With counter nonces:
   - snapshot restore can only re-emit identical (key, nonce, plaintext)
     triples — no cryptographic reuse hazard;
   - a `vmgenid` watch (Linux) or epoch bump (ADR-0012) rotates the file
     salt on detected restore, re-randomizing forward writes.
   Cipher: XChaCha20-Poly1305, vendored with its published conformance
   vectors, `forbid(unsafe_code)` — same posture as ADR-0009's hashes.
3. **Rolling AAD chain.** Frame *i* authenticates frame *i−1*'s MAC
   inside its AAD, so reordering, elision and mid-log corruption are all
   detected, not just per-frame bit flips. Recovery drops exactly the
   suffix of frames that fail their MACs and resumes appends from the
   last authentic frame — an honest, total parser (REQ-001 posture) with
   typed `CorruptFrame / EpochMismatch` results, not silent tolerance.
4. **Durability semantics (the spec skips two things).**
   - Appends change the inode size ⇒ `fdatasync()` is insufficient on
     Linux in general: append-path uses `fsync()` (file), and the
     *containing directory* is `fsync`ed too after every `rename`.
   - Power-loss test: the unit suite truncates the log at **every byte
     offset** and asserts recovery ≡ prefix of last authentic frame; the
     daemon-level `SIGKILL`-mid-write test is a Linux integration
     follow-up, equivalent-by-construction to the exhaustive truncation
     enumeration.
5. **Compaction is a full copy, never in-place.** Compacted output goes to
   a fixed-size temp file written and `fsync`ed, then `rename()`ed over
   the live log, then parent dir `fsync`ed. Old physical flash pages
   (wear-leveling ghosts) contain only ciphertext that the *current*
   epoch key renders inert — the "secure unlink" of doc-2 is therefore
   not promised at the flash layer; the cryptographic-shredding property
   comes from deleting the epoch key in the hardware slot (ADR-0010/0012).

## Consequences

- `aof-kit` ships framing + typed recovery first, with a deterministic
  dummy cipher for property tests; the XChaCha20-Poly1305 vendoring lands
  with its OWNERS ADR trace and NIST/RFC 8439 vector tests, same pattern
  as ADR-0009.
- The log's read model is "scan forward, verify chain" — O(frames), no
  index; compaction bounds scan cost.
