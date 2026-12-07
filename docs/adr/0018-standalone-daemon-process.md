# 0018 — Keymoat as a standalone daemon process

Date: 2026-10-26
Status: Accepted, in force for the Phase 2 build-out — the L2 *library*
layers are landed (ADR-0010 §4–§5 as `keymoat-daemon`, ADR-0013 §4–§5 as
the durable state log, REQ-500–505); this ADR decides the *process* that
hosts them and the surface sibling estate apps consume.

## Context

Today the vault runtime exists only inside process libraries: `keymoat-cli`
proves the posture in its own integration tests, and REQ-505's runtime
restart tests spawn the daemon layer within the process. The roadmap fork
locks the target shape: a **standalone daemon process**, so the VMK is
parked in the kernel keyring once and every sibling app (sidebar, browser
extension bridge, provisioning) talks to it instead of each loading its
own copy of the (mlocked, guarded) arena. Library-only posture also means
every consumer keeps a kernel keyring session and an arena mapping per
process — exactly the RAM-footprint the ADR-0011 posture argues against.

## Decision

### Process shape

1. **One process = one vault = one VMK.** The daemon refuses to host two
   vaults in one process (typed refusal). This is what sits on the honest
   shoulder-note in `vault.rs` ("a Linux daemon process runs one vault
   per VMK") until ADR-0019's domain split makes multi-vault *safe* — and
   even then, separate processes stay the operational default because
   crash blast-radius and revocation TTLs are per-process properties.
2. **Composition crate: `crates/keymoat-d`** (binary `keymoat-d`), the
   Omni "service = composition crate" pattern. It owns process concerns
   the library layer must not: supervisor signals, socket lifecycle,
   idle policy, exit codes. `keymoat-daemon` stays the library of
   *mechanisms*; nothing moves out of it.
3. **IPC: a Unix domain socket, packet-length framed.** Same-UID control
   (SO_PEERCRED check on accept; mismatch = typed refusal = no response
   content), socket in a 0700 directory owned by the running user, one
   client served at a time (serialized; vault operations are already
   µs-class). No TCP, no localhost escape hatch: the AOF/arena posture
   loses meaning over a network surface. The *wire format* (framing
   details, request encoding) is the follow-up IPC ADR's question; this
   ADR fixes that the channel exists, is local-only, and is
   credential-checked.
4. **Surface (per-verb, all decoded through the L2 runtime's typed
   errors):** `create` (provision: park VMK before the state log takes
   root — REQ-505's ordering is now cross-process visible), `unlock`
   (restore: rehydrate VMK, verify, re-seal records), `install`,
   `code_at`, `list`, `lock` (seal + unpark = the daemon's "vault
   closed"), `shutdown`.

### Signals and exit semantics

5. **SIGTERM / SIGINT = graceful lock, not a kill:** refuse new
   requests, complete any in-flight `code_at` (arm-window literals finish;
   no half-HMAC'd secret outlives the shutdown path), seal the arena,
   unpark the VMK (the revocation the keyring TTL would otherwise expire
   asynchronously), fsync the state log, exit 0.
6. **A second SIGTERM inside the drain window = immediate unwinding**
   (no graceful path is better than a stalled one); **SIGKILL needs
   nothing done** — the kernel keyring TTL (REQ-501) is the crash
   revocation, which is the distinction the crash suite already encodes
   on the SIGKILL side. SIGHUP is a typed refusal, not a reload — config
   brittleness is not part of the vault's attack surface.
7. **Idle policy:** after an idle window with the vault open, the daemon
   seals the arena and lets the VMK TTL lapse (rearm on next use: the
   restore path re-parks on request). The idle window is config, logged
   at startup — silence is not a policy, an announced timeout is.
8. **vmgenid watch:** a `/sys/devices/virtual/misc/vmgenid` change (Linux;
   VM snapshot restore detection) triggers the ADR-0013 §2 epoch-salt
   rotation on the open state log — the wiring that turns the file-salt
   rotation from a design sentence into a daemon behavior.

### Runtime-level closure tests (the Phase 2 test budget)

9. **Full-cycle test**: provision → install N seeds → signal-graceful
   shutdown → restart → unlock → reproduce identical codes → rotate
   epoch at vmgenid change → remain identical. Currently REQ-505 covers
   this *within* one process; the daemon cycle re-proves it across a
   process boundary with a real socket in between.

## Consequences

- The estate gets one RAM resident instead of N; the keyring fence and
  the arena posture get one owner.
- `keymoat-cli` remains the demo binary (unchanged), not the daemon.
- Phase 3 integration consumes exactly verbs 4 — the IPC ADR then pins
  the wire frame; nothing in `keymoat-daemon` changes to host a process.
- New REQ tags land with the daemon crate (REQ-510+): process-signal
  semantics (5/6), same-UID-only socket (3), idle rearm (7), vmgenid
  rotation (8), cross-process full cycle (9).
