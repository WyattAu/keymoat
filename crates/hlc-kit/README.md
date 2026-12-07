# hlc-kit

Bounded Hybrid Logical Clock for Rust — a Lamport/HLC whose **receive path
rejects peers that stamp future timestamps beyond a drift bound**, quarantining
them so a poisoned peer cannot freeze the rest of the cluster.

Part of the [keymoat](https://github.com/WyattAu/keymoat) secrets-and-distributed-state family.

## Design

- Timestamps are the HLC tuple `(l, c)`: a physical-clock snapshot `l` in
  milliseconds plus a same-tick logical counter `c`.
- **Drift-bounded receive**: `ClusterClock::receive` quarantines peers whose
  stamps exceed the configured drift bound instead of letting them drag the
  whole cluster's clock forward (`is_quarantined` reports them).
- **Total operations**: overflow and skew surface as typed errors
  (`ClockError`), never panics.
- **Monotonic state**: the `(l, c)` state never regresses.

## Example

```rust
use hlc_kit::{ClusterClock, Hlc};

let mut clock = ClusterClock::new();

// Local events: propose advances the clock from the physical snapshot.
let stamp = clock.propose(1_700_000_000_000).unwrap();

// Peer updates: receive merges a peer stamp; a poisoned (too-far-future)
// peer is quarantined instead of corrupting the cluster clock.
match clock.receive(7, peer_stamp, 1_700_000_000_050) {
    Ok(merged) => { /* use merged */ }
    Err(e) => { /* typed error: skew, overflow, or quarantine */ }
}
assert!(!clock.is_quarantined(1));
```

## Status

First public release; API may evolve before 1.0. Part of the WyattAu estate's
`-kit` leaf family: documented, linted (`no unsafe`, no panics), CI-tested.

License: Apache-2.0.
