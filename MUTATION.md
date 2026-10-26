# MUTATION.md — mutation-testing policy

The merge gate proves the suite *passes*; mutation testing proves the
suite *can fail*. A secret-keeping daemon whose tests would still pass
after a condition slips or an assert weakens is a lie with a green badge,
so the mutation run is this repo's audit of its own net.

## Cadence and status

- `make mutants` (`scripts/mutants.sh` → `cargo mutants --all-features`)
  runs the whole workspace. CI runs it **weekly** (Saturdays 03:00 UTC,
  `.github/workflows/mutation.yml`), **informational**:
  `continue-on-error`, artifacts uploaded as `mutants-out/`.
- The run **graduates to a blocking gate** (a `ci` step, mirrored by the
  estate workflow) only after **4 consecutive weekly runs with zero
  non-equivalent survivors**. Until then a rising survivor count is a
  trend to investigate, not a turn-off alarm for other work.
- For development triage, scoped runs are the affordable shape:
  `./scripts/mutants.sh -p <crate>` re-tests one crate's mutants instead
  of the whole workspace.

## Surviving vs. caught

- A mutant is **caught** when any test run (unit, integration, doc,
  property, fuzz build) fails with the mutant in place.
- A mutant is a **survivor** when everything still passes. Survivors are
  triaged into two classes, explicitly and per-SHA:
  - **to kill** — a boundary, an ordering, a typed refusal, a guard the
    code claims matters. Fix is a *test* that pins the exact behavior
    (see `bcbe184`: exact `MAX_FRAMES` cap, exact-frame-body payload,
    floor-division boundary). Weakening what the mutant mutated, adding
    `#[cfg_attr(test, allow(clippy…))]` no-ops for the line, or deleting
    assertions are not fixes.
  - **accepted equivalent** — the mutant changes nothing observable, or
    guards code that is unreachable by documented design (e.g. the
    state log's defensive `set_len` growth block; the placeholder-cipher
    mix constants that RENAME with vendoring). Acceptance lives here or
    in the inline comment that explains the unreachability; never in
    silence.
- Survivors in code *touched by a change* are **merge blockers for that
  change** regardless of the weekly cadence: triage them before the
  change merges, exactly like any red gate.

## Current ledger

Tracked in the weekly runs' `missed.txt` (artifact) — the standing
accepted classes as of 2026-10: placeholder FNV mix constants
(`record_tag`, `mix16`, `slot_key_from`, `keystream16` — superseded by
the vendored cipher, ADR-0009/0013), keyring ABI-width parse widths
(covered more precisely by the typed high-level refusals), and the
defensively-dead, comment-documented growth block in
`StateLog::append`.

## Honesty rules

- No timeouts-as-passes laundering: a timeout mutant is re-run or
  recorded as unviable, never as caught.
- The ledger is not edited by hand; it is the raw artifact the workflow
  uploaded.
- When a survivor's acceptance relies on an *equivalence argument*
  (mutant is unobservable), write the argument in the comment that cites
  it — the comment is the review artifact, not the reviewer's memory.
