# 0010 — Hardware-anchored key hierarchy (VMK / DEK, threshold-wrapped)

Date: 2026-10-23
Status: Accepted, in force — the Linux half landed as the `keymoat-daemon`
L2 layer: kernel-keyring parking (§4) and decrypt-on-use over the SecArena
(§5) are implemented and tested; the platform-share wrapping (macOS/Android
§3 policies) and the epoch-rotation wiring (ADR-0012) remain open work.

## Context

Single-password encryption couples two unrelated things: how badly a breach
hurts (one KDF slows offline attack, but once broken everything is readable)
and how slow authentication is on every device (one global Argon2id cost is
wrong on both a phone and a workstation). A cross-platform attack surface
also needs hardware-backed roots-of-trust that are *not* the same API on
Linux, macOS and Android. Rejected: putting the password KDF in the vault
hot path ( Argon2 on every TOTP tick is unacceptable latency), and tenanting
vault-encryption to the platform key store alone (vault dies with the OS).

## Decision

1. **VMK**: 32 bytes from the OS CSPRNG, created once per vault. It changes
   only through epoch rotation (ADR-0012); never through user edits.
2. **Threshold-wrapped, not either-or.** The wrapper key material is split
   t-of-n (Shamir over a wrap secret, n = enrolled devices + n = password):
   DEK share₁ = Argon2id(password, per-device tuned cost) — the "something
   you know" share; DEK share₂ = platform hardware root — TPi2-sealed
   slot (Linux), SEP-wrapped AES key (macOS), StrongBox Keystore with
   biometric-bound authorization (Android). Consequence of the policy: the
   password alone never decrypts, the stolen laptop alone never unlocks, and
   losing the platform key does not brick the vault.
3. **Corrected platform policies** (the naive spec is wrong here):
   - macOS: `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + biometry-gated
     unwrap with `LAContext` — *not* `AfterFirstUnlock`, which silently
     satisfies the wrong threat (background, unlocked-at-reboot access).
   - Android: StrongBox + `setUserAuthenticationRequired(true)` +
     `setInvalidatedByBiometricEnrollment(true)`; "timeouts" are enforced as
     short-lived session keys, since Keymaster validity is granted, not
     timed.
   - Linux: TPM2 PCR-sealed share. PCR policies break on every firmware /
     kernel update; the degradation path (seal to a measurable PCR-set only,
     re-enroll on OS updates) is a documented, logged event — never a
     silent fall-through to password-only.
4. **RAM posture for the VMK**: on Linux, store the unlocked VMK in the
   kernel keyring (`add_key` type `user`, 32 bytes, `keyctl_set_timeout`)
   so another process under the same UID cannot read it and revocation is
   kernel-enforced; on SEP/Keystore platforms the VMK never leaves the
   hardware root. In-process VMK memory is a *degraded* mode, explicitly
   flagged at startup (ADR-0011 arena, IOMMU/drive evidence surfaced).
5. **Decrypt-on-use, not AES-SIV-at-rest-in-RAM**: TOTP seeds live encrypted
   inside the SecArena (ADR-0011) under keys derived from the VMK; a slot is
   decrypted only during the HMAC microsecond window and re-wiped. The
   release-gate re-encryption of the whole arena is sub-microsecond, so this
   adds no perceptual latency; it replaces the "encrypt-at-rest-in-RAM"
   proposal with strictly less persistent plaintext (one slot during one
   HMAC, not the entire vault during an idle window).

## Consequences

- Every TOTP computation is preceded by one 32-byte AEAD decrypt — bounded,
  constant-time measurement, µs-class.
- Device loss = re-wrap of the VMK to remaining shares (epoch-lift, not
  cryptographic shredding of content — the content is not re-encrypted at
  VMK rotation; the recvocation semantics are ADR-0012).
- The Argon2id tuning factor is recorded per-share at *enrollment* into the
  share metadata, so the cost estimate only needs re-tuning when the user
  changes their password (or an epoch re-wraps).
