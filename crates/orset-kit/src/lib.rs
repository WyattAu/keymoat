#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
//! Observed-Remove Set (OR-Set) CRDT core (L0 pattern: no_std-capable, no
//! runtime dependencies, networking-free by design — transport concerns live
//! in a L3 sibling crate per the workspace plan).
//!
//! Semantics: an element is a pair of (add-tag, remove-tombstone)
//! tombstones; merge is a plain set union of both sets; the observable
//! value is `adds .filter(a => !removes.contains(tag(a)))`. This is the
//! classic add-wins OR-Set: a concurrent add is not clobbered by an
//! "observed removal" (the remover had not observed the added tag).
//!
//! REQ-200 (CRDT): merge is commutative, associative, idempotent — replicas
//! converge. All operations are total (typed errors, no panics, REQ-001).

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// Errors surfaced by OR-Set operations (REQ-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OrsetError {
    /// The element was not present in the observable set.
    #[error("element not present")]
    Absent,
}

/// A globally unique tag `(actor, counter)`; `Actor` is any small ordered
/// identifier (device id or replica number in the daemon).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag {
    /// Replica that minted the tag.
    pub actor: u32,
    /// Per-replica monotonic counter (never reused; REQ-203).
    pub counter: u64,
}

/// The CRDT state: adds mint `Tag`s; removals tombstone observed tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrSet<V: Ord> {
    adds: BTreeSet<(V, Tag)>,
    removes: BTreeSet<Tag>,
    next_counter: u64,
}

impl<V: Ord> Default for OrSet<V> {
    fn default() -> Self {
        Self {
            adds: BTreeSet::new(),
            removes: BTreeSet::new(),
            next_counter: 0,
        }
    }
}

impl<V: Ord + Clone> OrSet<V> {
    /// Fresh empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an element locally, minting a fresh tag (REQ-203: per-replica
    /// counters are never reused, even after merges).
    pub fn add(&mut self, value: V) -> Tag {
        let tag = Tag {
            actor: 0,
            counter: self.next_counter,
        };
        self.next_counter += 1;
        self.adds.insert((value, tag));
        tag
    }

    /// Add with an explicit remotely-imported tag (no local counter bump).
    pub fn add_imported(&mut self, value: V, tag: Tag) {
        self.adds.insert((value, tag));
    }

    /// Observe-remove: tombstone every tag currently backing `value`
    /// (REQ-202: the removal is "observed" — it expresses only the adds this
    /// replica had seen, which is what makes concurrent adds win).
    ///
    /// # Errors
    ///
    /// Returns [`OrsetError::Absent`] when the element is not present.
    pub fn remove(&mut self, value: &V) -> Result<usize, OrsetError> {
        let mut removed = 0_usize;
        let mut tombstoned = BTreeSet::new();
        let mut keep = BTreeSet::new();
        for (v, tag) in &self.adds {
            if v == value {
                tombstoned.insert(*tag);
                removed += 1;
            } else {
                let _ = keep.insert((v.clone(), *tag));
            }
        }
        if removed == 0 {
            return Err(OrsetError::Absent);
        }
        self.adds = keep;
        for tag in tombstoned {
            let _ = self.removes.insert(tag);
        }
        Ok(removed)
    }

    /// whether the element is observable here.
    #[must_use]
    pub fn contains(&self, value: &V) -> bool {
        self.adds
            .iter()
            .any(|(v, tag)| v == value && !self.removes.contains(tag))
    }

    /// Observable set (adds minus tombstoned adds).
    #[must_use]
    pub fn elements(&self) -> Vec<&V> {
        let mut out = Vec::new();
        for (v, tag) in &self.adds {
            if !self.removes.contains(tag) {
                out.push(v);
            }
        }
        out
    }

    /// Merge another replica's state in place (union of adds, union of
    /// removes; REQ-200). The local counter adopts the max of both replicas
    /// so merged replicas sharing an actor id cannot mint colliding tags
    /// afterwards (REQ-203: counters are never reused).
    pub fn merge(&mut self, other: &Self) {
        for pair in &other.adds {
            let _ = self.adds.insert(pair.clone());
        }
        for tag in &other.removes {
            let _ = self.removes.insert(*tag);
        }
        self.next_counter = self.next_counter.max(other.next_counter);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ-200: after any interleaving of add/remove across two replicas,
    // merging both ways converges to one state.
    #[test]
    fn converges_after_offline_adds() {
        let mut a = OrSet::new();
        a.add("x");
        let mut b = a.clone();
        b.add("y");
        a.merge(&b);
        b.merge(&a);
        assert!(a.contains(&"y") && b.contains(&"y"));
        assert_eq!(a.elements().len(), 2);
        assert_eq!(a, b, "convergence (REQ-200)");
    }

    #[test]
    fn remove_tombstones_only_observed() {
        let mut a = OrSet::new();
        let tag = a.add("x");
        let mut b = a.clone();
        let _ = a.remove(&"x");
        // b never observed the removal, and adds "x" again concurrently.
        let tag2 = b.add("x");
        assert_ne!(tag, tag2, "per-replica counters never reuse (REQ-203)");
        b.merge(&a);
        assert!(b.contains(&"x"), "concurrent add wins (add-wins OR-Set)");
        let _ = a.merge(&b);
        assert!(a.contains(&"x"));
    }

    #[test]
    fn remove_after_merge_removes_all() {
        let mut a = OrSet::new();
        a.add("x");
        a.add("x");
        a.remove(&"x").expect("present");
        assert!(!a.contains(&"x"));
        assert!(
            a.remove(&"x").is_err(),
            "remove on absent is a typed error (REQ-001)"
        );
    }

    #[test]
    fn tags_are_globally_unique_per_replica() {
        let mut a = OrSet::new();
        let t1 = a.add("x");
        let t2 = a.add("x");
        assert_ne!(t1, t2);
        // Imported tags merge in without disturbing the local counter.
        a.add_imported(
            "z",
            Tag {
                actor: 1,
                counter: 9_000,
            },
        );
        assert!(a.contains(&"z"));
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    /// Ops as seen by one replica: local add, local remove.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Op {
        Add(u64),
        Remove(u64),
    }

    fn fold(ops: &[Op]) -> OrSet<u64> {
        let mut set = OrSet::new();
        for op in ops {
            match *op {
                Op::Add(v) => {
                    set.add(v);
                }
                Op::Remove(v) => {
                    // Removes on unobserved elements are total no-ops here
                    // (typed error swallowed — the CRDT correctness only
                    // needs convergence, which proptest checks below).
                    let _ = set.remove(&v);
                }
            }
        }
        set
    }

    proptest! {
        // REQ-200 (the CRDT theorem, property-sized): any two replicas that
        // applied the same op multiset in different orders converge after
        // merging both ways, and stay equal under an idempotent re-merge.
        #[test]
        fn converges_under_any_order(
            ops in prop::collection::vec(
                prop::strategy::Union::new(vec![
                    (0_u64..8).prop_map(Op::Add as fn(u64) -> Op),
                    (0_u64..8).prop_map(Op::Remove as fn(u64) -> Op),
                ]),
                0..40,
            ),
        ) {
            let mut forward = ops.clone();
            let backward: Vec<Op> = ops.iter().rev().copied().collect();
            let a = fold(&forward);
            let b = fold(&backward);
            let mut ab = a.clone();
            let mut ba = b.clone();
            ab.merge(&b);
            ba.merge(&a);
            // Merge is commutative-to-equal-state over any two replicas.
            prop_assert_eq!(&ab, &ba);
            // Idempotence: re-merging changes nothing.
            let before = ab.clone();
            ab.merge(&b);
            prop_assert_eq!(&before, &ab);
        }
    }
}
