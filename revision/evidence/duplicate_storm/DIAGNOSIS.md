# duplicate_storm flakiness: diagnosis (2026-11-20)

Test: `crates/net/tests/duplicate_storm.rs::duplicate_announce_storm_is_ignored`.
Baseline failure (audit run, 1 of 3): `Error: deadline has elapsed` at 1.25 s,
right after both `gossipsub SUBSCRIBED` events (revision/audit-harness/test_default.log).

## Cause (test machinery, not product behaviour)

The settle step required 10 `tick_both` calls inside `timeout(1 s)`.
Each `tick_both` waits for two swarm events, and `Node::poll_once` blocks on
`swarm.select_next_some()` until the next event. The swarm is idle at that
point, so events arrive only on the gossipsub heartbeat (200 ms per node,
`crates/net/src/gossip.rs`). Ten ticks therefore take about 1 s.

Instrumented copy of the test (temporary file, deleted afterwards), 6 runs
(`diag_timing.txt`): ten settle ticks took 872, 874, 976, 977, 1025 and
1029 ms. Two of six runs exceeded the 1 s deadline. Each tick took about
102 ms. All six runs passed the later assertions (publish accepted, duplicate
storm ignored, B fetched the single op).

## Fix

The settle step now drives both swarms for a fixed 600 ms window and accepts
a quiet swarm (each 100 ms slice may end without an event). It no longer
requires a number of events per unit of time. All later steps still wait for
explicit conditions. No timeout was raised for a product condition, the test
is not ignored, and no retry was added.

Confirmation only (`after_fix_runs.txt`): 10 of 10 runs passed.
