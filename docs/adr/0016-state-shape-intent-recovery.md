# 0016 — State-log shape recovery by declared intent

Date: 2026-10-26
Status: Accepted, in force — implemented as `StateLog::open_shaped` and
the `max_frames` parameter on `Runtime::restore` (`keymoat-daemon`,
REQ-502); it supersedes the crash-shrink sentence in ADR-0013's recovery
posture where the two disagree.

## Context

ADR-0013 §1 fixes the state log's byte shape at creation
(`SALT + max_frames × FRAME_LEN`, preallocated once): the file size is a
broadcast constant, not a length field. That leaves the log with no
internal record of its intended shape — which is by design (§2's no
headers, `/dev/urandom` indistinguishable).

The composition crash test then exposed the seam that design hides: a
kill can shink the file (an in-flight `set_len` region, or an fs-level
truncation), and open's honest recovery derives the frame space from the
*surviving* length — which under a "grow back exactly at append" promise
could never even fire: the `Full` guard over the recomputed frame space
types the log full before the growth block runs. Worse, the only typed
escape (`Full → compact`) re-creates the log at the *shrunken* frame
count, so a one-off crash-downgrade would permanently decay the
operator's shape every compaction cycle.

Recovering bytes is neither the problem not the fix: truncation-sweep
recovery already proves the authentic prefix stands (ADR-0013 §4,
REQ-502). The missing piece is *ground truth for the frame budget*, and
the daemon genuinely holds one: `max_frames` is an operator config
constant that already parametrizes `create`.

## Decision

1. **The operator config is the shape's ground truth, never the damaged
   file length.** `StateLog::open_shaped(path, max_frames)` opens the log
   with the caller's declared frame budget — the same constant `create`
   took, carried by `Runtime::restore` with the same parameter.
2. **A file below the intent re-extends with zeros.** The absent region's
   semantics are unchanged (zeros are the never-written shape, not a
   corruption event — ADR-0013 §3), the authentic prefix is untouched,
   and no fsync is spent on the extension: every append fsyncs its own
   frame's body, and a crash before one simply re-runs this recovery at
   the next open (§3's "recovery is at open, never sloppily late").
   Re-extending an *undamaged* smaller file under a bigger intent is the
   same read of the same contract — the caller decided.
3. **A file above the intent is a typed shape refusal** — mistaken config
   direction (a smaller intent than the log holds) would need to hide or
   truncate authentic frames behind the recovery; instead
   `StateError::ShapeIntent` surfaces the disagreement and the bytes stay
   untouched. Plain `StateLog::open` keeps deriving the frame space from
   the file's own length (compaction's re-adoption), so shell-level
   callers who *want* the damaged-length semantics still have it.
4. **Appends never guess the shape.** The defensive growth block in
   `append` stays (a length drift becomes a `set_len`, never a torn
   mid-file write) but is unreachable in every declared-intent flow —
   `open_shaped` re-extends before any counter can reach past the shape.

## Consequences

- A crash-shrunken log no longer wedges the daemon at `Full` and never
  decays its shape through a `Full → compact` cycle; provisioning
  resumes against the full frame space.
- A wrong *operator config* (smaller intent than the file) is an
  immediate typed failure at restore instead of a silent hiding of
  frames or an unrequested truncation.
- The SIGKILL-mid-write crash composition (ADR-0013 §4's daemon-level
  follow-up) can now actually assert its recovery: authentic prefix,
  ordinal alignment, identical codes — and further provisioning.

</think>ADR-0016 written. Adding it to the trace in REQUIREMENTS? The repo's traz requirements table doesn't list ADRs; AGENTS.md only says decisions get ADRs. Check whether other ADRs are referenced anywhere that I should mirror — plain commit is enough; make ci to validate nothing broke (docs are inert but keep the merge discipline), then commit.<tool_call>run_terminal_command<arg_key>command</arg_key><arg_value>cd github.com/WyattAu/keymoat && git add docs/adr/0016-state-shape-intent-recovery.md && git commit -m "$(cat <<'EOF'
docs(adr): ADR-0016 — state-log shape recovery by declared intent

The open_shaped contract deserved its own record: the operator config is
the frame budget's ground truth (crash-shrunken files re-extend with
zeros, files beyond the intent refuse typed), closing the gap where
ADR-0013's "grow back exactly" promise could never fire past the Full
guard and compacting from a shrunken open would decay the shape
permanently. Supersedes just that sentence; everything else in 0013
stands.

Generated with Codebuff 🤖
Co-Authored-By: Codebuff <noreply@codebuff.com>
EOF
)"