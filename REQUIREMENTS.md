# Requirements — Keymoat

Numbered, testable requirements. Every requirement maps to at least one named
test/script check; every security-relevant check cites at least one
requirement. Doc comments on the implementing item carry `REQ-NNN` tags.

## Toolchain (inherited from OmniRust-template, unchanged)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-T-001 | `make ci` runs the same scripts CI runs; no CI-only steps | MUST |
| REQ-T-002 | Fresh clone → green `make ci` inside the devcontainer with zero manual steps | MUST |
| REQ-T-003 | Both devcontainer flavors (image, nix) build and reach green CI | MUST |
| REQ-T-004 | Monorepo layout demonstrates one internal dependency between packages | MUST |
| REQ-T-005 | CI workflows run with least-privilege `permissions:` blocks | MUST |

## Crypto (totp-kit, L0)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-001 | OTP and base32 paths reject invalid input with typed `Err`, never panic | MUST |
| REQ-002 | HOTP/TOTP match the RFC 4226 §D and RFC 6238 §B test vectors (all three SHA variants) | MUST |
| REQ-003 | Secrets shorter than 128 bits are rejected at the OTP layer (RFC 4226 §4 R6) | MUST |
| REQ-004 | `T` is `u64`; no 32-bit counter truncation (RFC 6238 §4.2, post-2038) | MUST |
| REQ-005 | Verification drift windows are bounded and oversized windows fail closed (RFC 6238 §6) | MUST |
| REQ-006 | The crate is `no_std`-checkable; `std` is a default-on feature, never silently required | SHOULD |

## Provisioning (base32, RFC 4648/6030)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-010 | Base32 decode/encode round-trips and rejects non-alphabet bytes | MUST |

## Ingestion (otpauth-kit, L0 — ADR-0014)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-011 | URI parsing is zero-allocation and reports fields as offset spans into the caller-owned input, never borrowed handles | MUST |
| REQ-012 | Every malformed URI is a typed `ParseError`; the parser is a total function | MUST |
| REQ-013 | Input/field/scratch/buffer caps are enforced with typed `*:TooSmall`/`TooLong` errors | MUST |
| REQ-014 | Base32 decodes straight into a caller-provided target (arena slot), never a fresh allocation | MUST |

## Secret surface (secmem-kit, L0 — the portable, zero-unsafe part)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-100 | Secret wrappers never render contents through `Debug`, `Display`, or pretty-printing | MUST |
| REQ-101 | Byte buffers are zeroed on drop and on truncation/shrink; explicit hand-off zeroes before the move | MUST |

## Secret memory (secmem-kit, L0 — ADR-0011)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-110 | Secrets live in one guarded slab: `[guard: PROT_NONE][slab: RW, mlocked][guard: PROT_NONE]`, faulted in page-by-page, `MADV_DONTDUMP | MADV_DONTFORK`, `prctl(PR_SET_DUMPABLE, 0)` | MUST |
| REQ-111 | Allocations come only in fixed classes 64/256/1024/8192 via atomic bitmap freelists; exhaustion is a typed `NoCapacity` — no grow, no variable-size allocation | MUST |
| REQ-112 | Init kernel-verifies the locking from `/proc/self/smaps` (or `lo` flag) *before* zeroing dumpable; anything less is a typed startup failure, never a degraded mode | MUST |
| REQ-113 | Slot bytes are volatile-zeroed with a compiler fence on drop and on explicit zeroize; `stack_wash` scrubs the stack; the latch makes any post-latch allocation abort | MUST |
| REQ-114 | Every slot's bytes carry an integrity tag: init seals the pristine all-zero state, drop re-seals it, and every claim re-verifies the parked window; a mismatch is a typed fail-fast error and the slot is poisoned out of its freelist; in-use checking is explicit (`seal` after filling secrets, `verify` before trusting them) | MUST |

## Paper backup (paper-kit, L0)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-201 | Backup chunking and recovery are total and bounded: framed chunks reassemble to the original bytes, and every malformed, corrupt, duplicated, incomplete or oversized input is a typed `PaperError` — never a panic | MUST |

## Reconciliation CRDT (orset-kit, L0)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-200 | OR-Set merge is commutative, associative and idempotent — replicas that applied the same op multiset in any order converge after merging both ways | MUST |
| REQ-202 | Removal tombstones only the add-tags the remover had observed; a concurrent add wins (add-wins OR-Set) | MUST |
| REQ-203 | Tags are `(actor, counter)` pairs and per-replica counters are never reused, across adds and merges | MUST |

## Consistency (hlc-kit, L0 — ADR-0012)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-301 | `(l, c)` never regresses and same-tick overflow is a typed error with state untouched | MUST |
| REQ-302 | A peer stamping beyond `MAX_SKEW_MS` is rejected, quarantined, and leaves state bit-identical; quarantine never auto-clears | MUST |

## Symmetric crypto (aead-kit, L0 — ADR-0017)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-020 | The vendored symmetric family matches its vectors: ChaCha20 (§2.3.2, §2.4.2, A.1, A.2), Poly1305 (§2.5.2, §2.6.2, A.3), ChaCha20-Poly1305 AEAD (§2.8.2, A.5), HChaCha20/XChaCha20/XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha §2.2.1, A.1, A.2); the ciphers are self-inverse (encrypt twice ≡ identity) | MUST |
| REQ-021 | Vendored paths refuse past 2^32 keystream blocks with a typed error *before* any reused block is emitted, never panic, and use no variable-time arithmetic on secret material; element access is fixed indices over fixed-size arrays — no `indexing_slicing` allow in M1 | MUST |
| REQ-022 | The crate is `no_std`-checkable with `std` a default-on feature (ADR-0003 pattern) | SHOULD |

## Storage framing (aof-kit, L0 — ADR-0013)

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-401 | Recovery is an honest, total scan: typed `CorruptFrame`/`EpochMismatch`, power-loss torn tails reported (`trailing_partial`), never silently tolerated | MUST |
| REQ-402 | Frames are fixed-size by creation; no magic bytes, no public length field | MUST |
| REQ-403 | Reordering, elision and mid-log corruption are detected by the MAC chain, not just per-frame bit flips | MUST |
| REQ-404 | Frame counters are derived from the log's resume point and never reused | MUST |
| REQ-405 | Truncation at every byte offset recovers to the authentic prefix (≡ frame-aligned recovery) | MUST |

## Vault daemon layer (keymoat-daemon, L2 — ADR-0010/0013), Linux

| ID | Requirement | Priority |
|----|-------------|----------|
| REQ-500 | A TOTP seed lives ciphertext in the SecArena under a VMK-derived wrap key; plaintext exists only inside the armed HMAC window, is wiped on every path, and every vault refusal (bounds, exhaustion, already-armed window, absent seed) is typed before or after — never a silent fallback | MUST |
| REQ-501 | The unlocked VMK parks in the Linux kernel keyring (`user` type, TTL-enforced revocation); every keyring refusal is typed with the raw errno; TTL expiry, caps and ABI-width revisions fail closed | MUST |
| REQ-502 | The durable vault state log is an AOF of fixed 4 KiB MAC-chained frames over a preallocated shape (no magic bytes, no size leakage); every append fsyncs; torn tails carry as absent and their counters are rewritten, never burned; unwritten regions read as zeros and are not corruption events; a crash-shrunken (or previously smaller) shape recovers to the caller's declared intent (`open_shaped` — re-extended with zeros, never grown past), and a file larger than the intent is a typed shape refusal, never a truncation of authentic frames | MUST |
| REQ-503 | Compaction is a full copy into a fresh fixed-shape temp file under a new epoch salt, fsynced, `rename`d over the live log, then the parent directory fsynced; a leftover temp path is typed and the live log is never touched | MUST |
| REQ-504 | Every daemon-layer operation (state log and runtime composition) is typed and total: no panic, no silent degradation, no half-torn state left looking real | MUST |
| REQ-505 | The runtime composes the three layers: create parks the VMK kernel-side before the state log takes root (a park shadowed by a state failure is unwound — never an unrevoked orphan TTL key); restore rehydrates the VMK, replays the authentic prefix, re-seals every record, refuses wrong-width masters and foreign record tags typed, and reproduces the same codes; record ordinals are positions in the authentic prefix, stable across restart and compaction; records carry ciphertext only | MUST |

## Traceability Matrix

| Requirement | Check (script, test) | Property class |
|-------------|----------------------|----------------|
| REQ-T-001 | `make ci` == `.github/workflows/ci.yml` step list | structural |
| REQ-T-005 | grep gate in `scripts/check-contract.sh` | structural |
| REQ-001 | proptest `parse_never_panics`, fuzz target `parse_pub_id` | property |
| REQ-002 | `rfc4226_appendix_d_vectors`, `rfc6238_appendix_b_vectors` | conformance |
| REQ-003 | `rejects_short_secret` (otp + cli) | unit |
| REQ-004 | `rfc6238_appendix_b_vectors` (row at T = 20 000 000 000) | conformance |
| REQ-005 | `verify_accepts_exact_and_bounded_drift`, `window` cap | unit |
| REQ-006 | `no-default-features` CI leg; `#![cfg_attr(not(feature = "std"), no_std)]` | structural |
| REQ-010 | `base32_round_trips`, `base32_rejects_invalid` | unit + property (fuzz) |
| REQ-011 | proptest `parse_never_panics_and_spans_in_bounds` (otpauth-kit) | property |
| REQ-012 | `rejects_malformed_uris` (otpauth-kit: every error variant exercised) | unit |
| REQ-013 | `percent_scratch_cap_is_typed`, `undersized_recovery_target_is_typed` | unit |
| REQ-014 | `base32_rfc4648_vectors` (RFC 4648 strings; decode into caller target) | conformance |
| REQ-110 | `req112_verified_locking_layout_and_initial_capacity` (guards + locking re-verified from procfs after init), `debug_impls_never_render_slot_contents` | unit |
| REQ-111 | `req111_exhaustion_is_typed_and_total`, `class_fitting_lengths_and_indices`, `stress_alloc_free_roundtrip_multithread` | unit |
| REQ-112 | `req112_verified_locking_layout_and_initial_capacity` (assert before + after init; runs *pre*-dumpable-zero by construction) | unit (kernel-verified) |
| REQ-113 | `req113_drop_zeroizes_recycled_slots`, `explicit_zeroize_wipes_before_further_use`, `latch_toggle_and_armed_hot_path`, `stack_wash_smoke` | unit |
| REQ-114 | `req114_pristine_seal_and_verify_roundtrip`, `req114_parked_bitflip_is_typed_and_poisons_the_slot` | unit |
| REQ-100 | `redaction_holds`, `redaction_survives_pretty`, `debug_impls_never_render_slot_contents` | unit |
| REQ-101 | `truncate_zeroes_tail`, `load_zeroes_stale_tail`, `explicit_handoff_zeroes` | unit |
| REQ-201 | `frames_recover_round_trip`, `crc_errors_are_typed`, `missing_chunk_is_detected`, `duplicate_chunk_is_detected`, `crc32_reference` | unit |
| REQ-200 | `converges_after_offline_adds`, proptest `converges_under_any_order` | unit + property |
| REQ-202 | `remove_tombstones_only_observed` | unit |
| REQ-203 | `tags_are_globally_unique_per_replica` | unit |
| REQ-301 | `clock_never_regresses_physically`, `counter_overflow_is_typed`, proptest `monotonic_under_any_interleaving` | unit + property |
| REQ-302 | `future_stamp_is_quarantined_without_state_change`, proptest `every_future_stamp_is_quarantined` | unit + property |
| REQ-020 | `rfc8439_quarter_round_vector`, `rfc8439_quarter_round_on_state`, `rfc8439_block_function_vector`, `rfc8439_appendix_a_block_vectors`, `rfc8439_stream_cipher_sunscreen`, `rfc8439_appendix_a_stream_vectors`, proptest `encrypt_in_place_is_involutive`, `rfc8439_poly1305_example_vector`, `rfc8439_poly1305_key_gen_vector`, `rfc8439_appendix_a_poly1305_vectors`, proptests `empty_message_authenticates_to_s`, `zero_r_authenticates_to_s_for_any_message`, `rfc8439_2_8_2_aead_encrypt`, `rfc8439_a5_aead_decrypt`, `aead_tampering_is_typed_and_leaves_buffer_untouched`, `aead_empty_message_roundtrip`, proptest `aead_encrypt_decrypt_roundtrip`, unit `parts_equal_mac_over_concatenation_for_adversarial_splits`, `draft_hchacha20_vector`, `draft_a1_xchacha20poly1305_aead`, `draft_a2_xchacha20_counter0`, `draft_a2_xchacha20_counter1`, `xchacha_tampering_is_typed_and_leaves_buffer_untouched`, `xchacha_subkey_halves_are_independent`, proptests `xchacha20_aead_encrypt_decrypt_roundtrip`, `xchacha20_stream_encrypt_decrypt_roundtrip` (aead-kit) | conformance + property |
| REQ-021 | `counter_exhaustion_is_typed_before_any_reused_keystream`; fixed indices, no slicing allow, `forbid(unsafe_code)` (aead-kit) | unit + structural |
| REQ-022 | `no-default-features` CI leg; `#![cfg_attr(not(feature = "std"), no_std)]` (aead-kit) | structural |
| REQ-401 | `mid_log_corruption_is_typed_at_exact_index`, `trailing_torn_frame_is_reported_not_error`, proptest `single_mutation_is_typed_at_exact_frame` | unit + property |
| REQ-402 | `oversized_payload_is_typed`; `no magic`/no-field is structural (fixed const frame, u16 length inside the authenticated body) | unit + structural |
| REQ-403 | `elision_is_detected`, `reorder_is_detected`, `wrong_salt_is_epoch_mismatch` | unit |
| REQ-404 | `same_payload_different_counters_differ` | unit |
| REQ-405 | `exhaustive_truncation_recovers_prefix` (ADR-0013 §4 power-loss enumeration) | exhaustive |
| REQ-500 | `req500_seed_is_ciphertext_at_rest_and_exact_in_window`, `req500_bounds_are_typed_before_any_slot_is_spent`, `req500_no_such_seed_is_typed`, `req500_exhaustion_is_typed_no_capacity`, `req500_window_already_armed_is_typed_and_leaves_the_outer_owner_intact` | unit |
| REQ-501 | keyring: `park_unpark_round_trip_with_ttl`, `expired_ttl_unpark_is_typed`, `cap_and_ttl_violations_are_typed_before_any_syscall` | unit (kernel) |
| REQ-502 | state: `req502_create_append_reopen_recovers_exactly_and_counters_resume`, `req502_torn_tail_is_carried_absent_and_its_counter_is_overwritten_not_burned`, `req502_mid_log_corruption_is_typed_at_exact_index`, `req502_not_initialized_and_bounds_and_full_are_typed`, `req502_shrunken_shape_recovers_to_the_intent_and_mismatch_is_typed`, `req503_exhaustive_truncation_recovers_the_authentic_prefix` (ADR-0013 §4 file-layer enumeration) | unit + exhaustive |
| REQ-503 | state: `req503_compaction_is_a_full_copy_all_or_nothing_with_a_dir_fsync`, `req503_temp_exists_is_typed_and_live_log_is_untouched` | unit |
| REQ-504 | state: every `StateError` variant exercised (`req502_*` failure suite); runtime: `RuntimeError` transparency + exact-record decode (`records_round_trip_and_bind_the_ordinal`, `records_misshape_refuse_to_decode`) | unit |
| REQ-505 | runtime (integration, own process): `req505_provision_restarts_into_the_same_codes`, `req505_foreign_record_tag_is_typed`, `req505_wrong_width_master_is_refused_before_any_event`, `req505_state_refusal_surfaces_typed_through_create`, `req505_provision_refusals_pass_through_typed`, `req505_crash_shaped_tails_restore_to_the_authentic_prefix` | integration (keyring + arena) |
