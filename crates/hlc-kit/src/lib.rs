#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
//! Bounded Hybrid Logical Clock (ADR-0012) — a Lamport/HLC whose *receive*
//! path rejects peers that stamp future timestamps beyond a drift bound,
//! quarantining them so a poisoned peer cannot freeze the CRDT.
//!
//! Timestamps are the HLC tuple `(l, c)`: a physical-clock snapshot `l` in
//! milliseconds plus a same-tick logical counter `c`. All operations are
//! total: overflow and skew surface as typed errors, never panics (pattern
//! REQ-001), and the `(l, c)` state never regresses (REQ-301).

extern crate alloc;

use alloc::collections::BTreeSet;

/// Maximum tolerated peer drift: a peer whose physical claim lands more than
/// this far in the future is quarantined (ADR-0012: fail closed).
pub const MAX_SKEW_MS: u64 = 60_000;

/// Errors surfaced by bounded-HLC operations (typed; never panics, REQ-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClockError {
    /// The peer stamped a time beyond [`MAX_SKEW_MS`] into the future; the
    /// peer must be treated as quarantined by the caller (REQ-302).
    #[error("peer stamped {peer_l} ms, more than the {allowed_ms} ms skew bound")]
    FutureStamp {
        /// The peer's claimed physical reading (ms).
        peer_l: u64,
        /// The tolerated skew bound (ms) that was exceeded.
        allowed_ms: u64,
    },
    /// The same-tick counter reached its cap; state stays unchanged (a wrap
    /// would break monotonicity, REQ-301).
    #[error("same-tick counter overflow at {l} ms")]
    CounterOverflow {
        /// The physical tick at which the counter filled.
        l: u64,
    },
    /// The peer is currently quarantined; every frame it presents is
    /// rejected without merging (REQ-302: no auto-unquarantine).
    #[error("peer {0} is quarantined")]
    Quarantined(u32),
}

/// The HLC tuple: physical snapshot in milliseconds plus a logical counter
/// for operations within the same physical tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hlc {
    /// Physical clock snapshot (ms).
    pub l: u64,
    /// Same-tick logical counter.
    pub c: u32,
}

impl Hlc {
    /// The initial clock state.
    #[must_use]
    pub const fn new() -> Self {
        Self { l: 0, c: 0 }
    }
}

impl Default for Hlc {
    fn default() -> Self {
        Self::new()
    }
}

/// Apply the HLC receive equation to `(l, c)` for one peer frame and one
/// physical reading — the pure merge step, shared by [`ClusterClock`]
/// (ADR-0012 §A.2: the tie case is spelled out so concurrent same-tick
/// commits are not under-counted).
///
/// # Errors
///
/// Returns [`ClockError::CounterOverflow`] when the same-tick counter would
/// wrap; `state` is left untouched in that case.
pub fn merge(state: &mut Hlc, pt: u64, peer: Hlc) -> Result<Hlc, ClockError> {
    let l_new = state.l.max(pt).max(peer.l);
    let c_new: u32 = if l_new > state.l.max(peer.l) {
        // Physical local clock is strictly the greatest: fresh tick, the
        // counter resets to zero (Kulkarni HLC; ADR-0012 §A.2).
        0
    } else {
        let carry = if l_new == state.l && l_new == peer.l {
            // Tie on both sides: carry the greater counter forward.
            state.c.max(peer.c)
        } else if l_new == peer.l {
            peer.c
        } else {
            // `l_new == state.l`, peer behind: local counter advances.
            state.c
        };
        carry
            .checked_add(1)
            .ok_or(ClockError::CounterOverflow { l: l_new })?
    };
    *state = Hlc { l: l_new, c: c_new };
    Ok(*state)
}

/// One replica's bounded HLC with its quarantine ledger. `(l, c)` never
/// regresses; a quarantined peer is rejected *without even evaluating* its
/// frames (REQ-302).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterClock {
    state: Hlc,
    quarantined: BTreeSet<u32>,
}

impl ClusterClock {
    /// Fresh clock at the zero epoch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Hlc::new(),
            quarantined: BTreeSet::new(),
        }
    }

    /// Current `(l, c)` snapshot — the value that must be persisted
    /// atomically with every emitted operation (REQ-301).
    #[must_use]
    pub fn snapshot(&self) -> Hlc {
        self.state
    }

    /// Restore a persisted snapshot (must not regress the current state;
    /// `Ord` on `Hlc` makes the caller's persistence contract checkable).
    ///
    /// Restoring an *older or equal[^1]* snapshot with a newer physical
    /// clock simply advances `l` on the next [`propose`][2]; that is the
    /// normal restart path, and the proptest suite holds it monotonic.
    ///
    /// [^1]: equal only resets nothing; a *strictly newer* local snapshot
    /// over a *regressed* `pt` is preserved by the `max` in [`merge`] too.
    ///
    /// [2]: [`ClusterClock::propose`]
    #[must_use]
    pub fn restored(state: Hlc) -> Self {
        Self {
            state,
            quarantined: BTreeSet::new(),
        }
    }

    /// Stamp a local operation. Overflow is a typed error with the state
    /// untouched (REQ-301: no wrap).
    ///
    /// # Errors
    ///
    /// Returns [`ClockError::CounterOverflow`] past the same-tick cap.
    pub fn propose(&mut self, pt: u64) -> Result<Hlc, ClockError> {
        if pt > self.state.l {
            self.state = Hlc { l: pt, c: 0 };
        } else {
            let c = self
                .state
                .c
                .checked_add(1)
                .ok_or(ClockError::CounterOverflow { l: self.state.l })?;
            self.state = Hlc { l: self.state.l, c };
        }
        Ok(self.state)
    }

    /// Merge one peer frame. A peer stamping beyond [`MAX_SKEW_MS`] into
    /// the future is rejected *and quarantined* (ADR-0012: poisoning
    /// bounded, fail closed); already-quarantined peers never merge
    /// (REQ-302). On success the new state equals what [`merge`] would
    /// produce — never a regression (REQ-301).
    ///
    /// # Errors
    ///
    /// Returns [`ClockError::FutureStamp`] / [`ClockError::Quarantined`]
    /// for poisoned or already-quarantined peers, and
    /// [`ClockError::CounterOverflow`] when the same-tick counter fills.
    pub fn receive(&mut self, peer_id: u32, peer: Hlc, pt: u64) -> Result<Hlc, ClockError> {
        if self.quarantined.contains(&peer_id) {
            return Err(ClockError::Quarantined(peer_id));
        }
        if peer.l > pt.saturating_add(MAX_SKEW_MS) {
            let _ = self.quarantined.insert(peer_id);
            return Err(ClockError::FutureStamp {
                peer_l: peer.l,
                allowed_ms: MAX_SKEW_MS,
            });
        }
        merge(&mut self.state, pt, peer)
    }

    /// Whether a peer is in the quarantine ledger.
    #[must_use]
    pub fn is_quarantined(&self, peer_id: u32) -> bool {
        self.quarantined.contains(&peer_id)
    }
}

impl Default for ClusterClock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ-302 / ADR-0012: injected skew of `now + 1 year` is rejected and
    // the state is bit-identical afterwards.
    #[test]
    fn future_stamp_is_quarantined_without_state_change() {
        let mut clock = ClusterClock::new();
        let before = clock.snapshot();
        let poison = Hlc {
            l: before.l + 365 * 24 * 3_600_000,
            c: 0,
        };
        assert_eq!(
            clock.receive(7, poison, before.l),
            Err(ClockError::FutureStamp {
                peer_l: poison.l,
                allowed_ms: MAX_SKEW_MS,
            })
        );
        assert_eq!(clock.snapshot(), before, "zero state alteration");
        assert!(clock.is_quarantined(7));
        // Even a perfectly bounded frame afterwards is rejected: quarantine
        // is sticky (REQ-302: no auto-unquarantine).
        assert_eq!(
            clock.receive(7, Hlc { l: before.l, c: 0 }, before.l),
            Err(ClockError::Quarantined(7))
        );
    }

    // receive-equation case table (ADR-0012 §A.2).
    #[test]
    fn receive_equation_case_table() {
        // Peer strictly newest: adopt (l_peer, c_peer + 1).
        let mut s = Hlc { l: 1_000, c: 3 };
        let out = merge(&mut s, 900, Hlc { l: 4_000, c: 6 }).expect("merge");
        assert_eq!(out, Hlc { l: 4_000, c: 7 });

        // Local physical strictly newest: fresh tick, counter zero.
        let mut s = Hlc { l: 1_000, c: 3 };
        let out = merge(&mut s, 5_000, Hlc { l: 4_000, c: 6 }).expect("merge");
        assert_eq!(out, Hlc { l: 5_000, c: 0 });

        // Tie (state.l == peer.l): max counter + 1.
        let mut s = Hlc { l: 2_000, c: 3 };
        let out = merge(&mut s, 1_000, Hlc { l: 2_000, c: 6 }).expect("merge");
        assert_eq!(out, Hlc { l: 2_000, c: 7 });

        // Local snapshot newest but peer within the same tick: c + 1.
        let mut s = Hlc { l: 4_000, c: 3 };
        let out = merge(&mut s, 3_000, Hlc { l: 2_000, c: 9 }).expect("merge");
        assert_eq!(out, Hlc { l: 4_000, c: 4 });
    }

    // REQ-301: the clock never regresses across propose/receive pairs, and
    // a regressed physical reading cannot pull `l` backwards.
    #[test]
    fn clock_never_regresses_physically() {
        let mut clock = ClusterClock::restored(Hlc { l: 9_000, c: 4 });
        clock.propose(1_000).expect("propose");
        assert_eq!(clock.snapshot(), Hlc { l: 9_000, c: 5 });
    }

    // Same-tick overflow is typed, not a wrap (REQ-301).
    #[test]
    fn counter_overflow_is_typed() {
        let mut clock = ClusterClock::restored(Hlc { l: 1, c: u32::MAX });
        assert_eq!(clock.propose(1), Err(ClockError::CounterOverflow { l: 1 }));
        assert_eq!(clock.snapshot(), Hlc { l: 1, c: u32::MAX });
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    /// A peer whose stamp is drawn within the skew bound of the physical
    /// reading, so the receive succeeds and only invariants are exercised.
    fn bounded_peer(pt: u64, future_ms: u64, peer_c: u32) -> Hlc {
        Hlc {
            l: pt.saturating_add(future_ms % (MAX_SKEW_MS + 1)),
            c: peer_c,
        }
    }

    proptest! {
        // REQ-301 (property-shaped): any interleaving of propose/receive
        // with skew-bounded peers leaves (l, c) strictly monotonically
        // non-decreasing in the HLC total order.
        #[test]
        fn monotonic_under_any_interleaving(
            ops in proptest::collection::vec(
                (0_u64..1_000_000_000, 0_u64..=MAX_SKEW_MS, 0_u32..1_000),
                1..24,
            ),
            props in 0_u32..8,
        ) {
            let mut clock = ClusterClock::new();
            for (i, &(pt, offset, peer_c)) in ops.iter().enumerate() {
                let before = clock.snapshot();
                if i % 3 == 0 {
                    let after = clock.propose(pt).expect("propose");
                    prop_assert!(after > before);
                } else {
                    let after = clock
                        .receive(
                            props,
                            bounded_peer(pt, offset, peer_c),
                            pt,
                        )
                        .expect("bounded receive merges");
                    prop_assert!(after > before, "HLC order after receive (REQ-301)");
                }
            }
            prop_assert!(!clock.is_quarantined(props));
        }

        // The skew attack, property-sized: *every* future stamp beyond the
        // bound is rejected, quarantines the peer, and leaves the state
        // bit-identical (REQ-302).
        #[test]
        fn every_future_stamp_is_quarantined(
            pt in 0_u64..1_000_000_000,
            overshoot in 1_u64..1_000_000_000,
        ) {
            let mut clock = ClusterClock::new();
            let before = clock.snapshot();
            let poison = Hlc { l: pt.saturating_add(MAX_SKEW_MS + overshoot), c: 0 };
            prop_assert!(clock.receive(1, poison, pt).is_err());
            prop_assert_eq!(clock.snapshot(), before);
            prop_assert!(clock.is_quarantined(1));
        }
    }
}
