# ECAC walkthrough: Algorithm 2 on the two-issuer maintenance trace

**Status: walkthrough derived from the specification.** Nothing here executes
ECAC. The source is Jacob and Hartenstein, "To the Best of Knowledge and
Belief: On Eventually Consistent Access Control", CODASPY '25, pp. 107–118,
doi:10.1145/3714393.3726520 (`jacob2024eventuallyac` in `paper/equack.bib`).
Page numbers below are the printed proceedings pages. The trace is
`crates/cli/tests/fixtures/jisa_maintenance/trace.json`.

`enumerate_algorithm2.py` checks the derivation mechanically. It transcribes
Algorithm 2 with the readings of Section 2 and enumerates every input the
trace leaves open. It is a check of this walkthrough, not an ECAC
implementation. Run it with:

    python3 -I revision_jisa/comparison/ecac/enumerate_algorithm2.py crates/cli/tests/fixtures/jisa_maintenance/trace.json

## 1. Passages used

- **P1** (p. 109, Sec. 2): "Authorization is checked before storing and before
  executing an event, on different bases: An event is only stored if it is
  authorized by the state derived from executing the immutable set of its
  predecessors. An event is only executed, i.e., its encapsulated state change
  is only applied, if the event is authorized by the state derived from
  totally ordering all events of the current chronicle."
- **P2** (p. 109, Sec. 2, LeABAC): "For an event e to be authorized, its creator
  subject e.sbj must be authorized for a level greater or equal than its type
  of action e.act. Sending an event also requires a subject's group membership
  attribute to be mbr:IN. Additionally, in case the event changes
  authorizations, it must either grant authorization to its object for a level
  less or equal than the subject's level, or revoke authorization for a level
  that is less than the subject's level. Also, subjects can only perform
  actions on objects that have a lower level than themselves."
- **P3** (p. 112, Sec. 4.2): "Authorization events can grant an authorization
  for causally succeeding events, or revoke an authorization in causally
  succeeding as well as causally concurrent events."
- **P4** (p. 113, Sec. 4.2): "On event execution, topologically unauthorized
  events must be ignored, but kept in case the become (re-)authorized later."
  and "Execution Authorization: Executed events are authorized by their
  topological past, i.e., topologically unauthorized events in T_s have no
  effect on the app state set x(T_s)."
- **P5** (p. 118, Appendix, Algorithm 2): T(E) "takes the set of causally
  earliest, yet unsorted events first, fulfilling causal consistency, to then
  take the lexicographically earliest event". On <_L: "As first criterion, the
  lexicographic order prioritizes authorization events, i.e., e1 is before e2
  if e1 is an authorization event but e2 is not. This criterion ensures that
  authorization revocations are executed before concurrent non-authorization
  events, in order to prevent revocation evasion. The next criterion looks at
  the permission level of the subjects of e1 and e2. Events of higher-level
  subjects are executed first [...] The final criterion is based on the
  recursive hash value of the events, the event with the lower hash value is
  topologically earlier." x(T): an authorized event with an object replaces
  the previous event with the same action and object; one without an object
  is added to the app state.
- **P6** (pp. 114–115, Sec. 5.2 and Fig. 6c): "We assume that the lexicographic
  order L prioritizes authorization events, i.e., a2 ≤L c2. Then the
  revocation a2 is topologically earlier, and revokes topological
  authorization of c2." and "revocations may act against causally concurrent
  events on execution: assuming a2 ≤L b′1, event b′1 does not pass topological
  authorization, and is not executed."

## 2. Readings where the pseudo-code and the prose differ

1. The first line of <_L is printed as `p ← e1 ∈ E_z ∧ ¬e2 ∉ E_z` (a double
   negation). We follow the prose: e1 precedes e2 if e1 is an authorization
   event and e2 is not.
2. The level criterion is printed as `p ← lvl(e1.sbj) < lvl(e2.sbj)` (lower
   level first); the prose says higher-level subjects go first. The script
   enumerates both readings.
3. The hash criterion is printed as `p ← h_r(e1) > h_r(e2)`; the prose says
   the lower hash goes first. The direction does not matter here because the
   script enumerates every hash order.

## 3. Projection of the trace

- A genesis event CFG by the operator sets the initial app state: the operator
  and the manufacturer are IN; lvl(mbr) = 50 as in Fig. 3; writes need level 0;
  both engineers have level 0. EQuack's configuration has no permission levels,
  so the script uses three assignments for (operator, manufacturer): (100, 100),
  (100, 75) and (75, 100).
- GRANT -> `mbr IN` with the subject as object; REVOKE -> `mbr OUT`; a write is
  a non-authorization event without an object.
- An event's predecessors are the maximal projected events in its causal past
  (CFG if there is none). This preserves reachability among projected events.
- TRUST and CRED events have no counterpart. G1 and G3 both become
  `mbr IN engineer`; the credential they cite is not represented.

Every projected event is causally authorized (the storage check of P1); the
script checks this for each history and variant.

## 4. Additions needed to represent the setting

- **E1, grant without revoke.** LeABAC has one `mbr` action for IN and OUT
  (P2), so a manufacturer able to add the engineer can also remove the
  engineer. The rights in Figure 2 of the paper need an added rule. No event in
  the trace exercises it.
- **E2, issuer evidence.** ECAC has no external issuers, credentials or status
  lists. An issuer's withdrawal needs an added rule, and P3 lets a revocation
  act only on causally succeeding and concurrent events, not on writes it has
  seen.
- **E3, records of earlier decisions.** ECAC's audit log records each event
  with "the decision and basis for decision-making" (p. 110, Fig. 4c): the
  event and the predecessors on which it was stored. Execution decisions are
  recomputed from the log by Algorithm 2. The source defines no record that
  names the event set an earlier execution decision was made on. Telling a
  record made on other evidence from one that disagrees with the same
  evidence therefore needs an added record. The log keeps every event, so an
  earlier event set can be replayed if it is known.

## 5. Derivation per history

EQuack results are from `jisa_maintenance` (executed, every write in 18
insertion orders per history). ECAC results are derived here and checked by
the script (counts are over hash orders).

**Common events.** G1 and Gc are placed first among their successors (first
criterion); every write executes with its author IN. ECAC: W1, W2 and Wc
executed. EQuack: all APPLY. Agreement.

**Withdrawal (common + R1).** R1's predecessor is W1, so T(E) can place R1
only after W1 (P5). W1 and W2 become causally minimal together, after G1.
Both are non-authorization events of the same subject, so the hash decides.
- If W1 comes first, R1 becomes minimal while W2 is unplaced and precedes it by
  the first criterion; when W2 executes, the engineer is OUT, so W2 is ignored
  (P4, P6).
- If W2 comes first, W2 executes before R1 and stays in the app state. R1
  replaces only the earlier `mbr` event for the engineer (P5).

ECAC: W2 executed iff W2 precedes W1 in hash order (18 of 36 hash orders, in
every level variant); W1 and Wc executed. EQuack: W2 SKIP (revoked_cred) in
every insertion order. Agreement only for the hash orders that place W1 first.

**Informed re-grant (common + R1 + G3 + W4).** G3 has seen R1. Once R1 is
placed, G3 is causally minimal together with W2 (if unplaced) and precedes it
by the first criterion. W2 then executes with the engineer IN, because the
execution check uses the topological past (P4), not the causal past. If W2
precedes W1 it executes before R1, as above. ECAC: W2 executed in all 576
hash orders; W1, W4 and Wc executed. EQuack: W2 SKIP, because a grant covers
only writes that have seen it. This is a behavioral difference on equivalent
inputs: the causal structure is the same, and E1–E3 are not exercised.
P3 states that a grant acts on causally succeeding events. Algorithm 2 also
lets a grant placed earlier in the execution order authorize a concurrent
write.

**Concurrent re-grant (common + R1 + G2 + W3).** R1 and G2 both have W1 as
predecessor and are both authorization events, so the subject's level and
then the hash order them. The later of the two sets the engineer's membership
when W3 executes (and W2, if it is unplaced).

| Levels (operator, manufacturer) | Level criterion | W3 executed | W2 executed |
|---|---|---|---|
| (100, 100) | either reading | iff R1 precedes G2 in hash order (288/576) | iff W2 precedes W1 or R1 precedes G2 (432/576) |
| (100, 75) | higher first (prose) | 576/576 | 576/576 |
| (100, 75) | lower first (pseudo-code) | 0/576 | iff W2 precedes W1 (288/576) |
| (75, 100) | higher first (prose) | 0/576 | iff W2 precedes W1 (288/576) |
| (75, 100) | lower first (pseudo-code) | 576/576 | 576/576 |

EQuack: W2 and W3 SKIP (revoked_cred) in every insertion order. In ECAC the
outcome depends on the permission levels, on the reading of the level
criterion and on hashes. Under the prose reading, with the operator above the
manufacturer, the concurrent re-grant reopens access in every hash order.

**Both re-grants, as in Figure 7 of the paper (common + R1 + G2 + W3 + G3 + W4;
`figure6` in the files).** G3 always follows R1 and
restores IN before any unplaced write. ECAC: W1, W2, W3, W4 and Wc executed in
all 14,400 hash orders and in every variant. EQuack: W2 and W3 SKIP; W1, W4
and Wc APPLY.

**Issuer status (common + SL-M2).** ECAC has no input for it (E2); the result
is unspecified. The closest native event would be an `mbr OUT` of the
engineer that has seen W1, W2 and Wc. It would not be an equivalent input,
because the manufacturer holds no revoke right. It would also not act on W1
and W2, which are its predecessors and execute before it (P3, P5).

**Verification after the evidence changes.** The issuer status change itself
has no ECAC input (E2). For evidence that ECAC does represent, such as R1, the
audit log keeps every event and the basis of its storage decision (P1, Fig. 4c),
and Algorithm 2 recomputes execution decisions from any event set. No record
names the event set of an earlier execution decision (E3), so establishing
that an earlier decision is stale needs an added record.

## 6. Summary

| Question | EQuack (executed) | ECAC (derived) |
|---|---|---|
| Common history | W1, W2, Wc APPLY | executed; agreement |
| Withdrawal R1 | W1 APPLY, W2 SKIP | W2 ignored iff W1 precedes W2 in hash order; otherwise executed |
| Informed re-grant G3 | W2 SKIP, W4 APPLY | W2 executed in every order; W4 executed |
| Concurrent re-grant G2 | W3 SKIP | depends on levels, level reading and hash (table above) |
| Issuer status | W1, W2 SKIP; Wc APPLY | unspecified (no input; needs E2) |
| Verification after changes | old run STALE, new run VERIFIED | no status input (E2); the log keeps events and storage bases, and no record names an earlier execution's event set (E3) |

The derived differences come from one rule. ECAC decides a write by its
position in the execution order: a grant or revocation placed before it
counts, whether or not the write has seen it. EQuack decides by causal
coverage: a grant counts only for writes that have seen it, and a revocation
removes the writes it has not seen that rely on the grants it overrides.
