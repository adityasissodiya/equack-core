# One trace in three systems: EQuack, p2panda-auth, and ECAC

This folder backs Table 2 and Section 4.2 of the paper. All three systems are
compared on the same trace, the two-issuer experiment with the rights of
Figure 2: `crates/cli/tests/fixtures/jisa_maintenance/trace.json`. It holds
the labels of the events, the actors with their configured rights, the
parents, the credential references, the histories, and the writes to decide.

| System | Content | Reproduce |
|---|---|---|
| EQuack | `crates/core/tests/jisa_maintenance.rs`, `crates/cli/tests/jisa_maintenance_audit.rs` | `bash revision_jisa/tools/run_tests.sh maintenance <new-dir>` |
| ECAC, [`ecac/`](ecac/) | [walkthrough](ecac/WALKTHROUGH.md) of Algorithm 2 (Jacob and Hartenstein, CODASPY '25) and a script that checks it mechanically | `python3 -I revision_jisa/comparison/ecac/enumerate_algorithm2.py crates/cli/tests/fixtures/jisa_maintenance/trace.json` |
| p2panda-auth, [`p2panda/`](p2panda/) | [Rust harness](p2panda/README.md) pinned to p2panda-auth =0.5.2, default `StrongRemove` resolver | `bash revision_jisa/comparison/p2panda/run.sh`, after the one-time setup in its README |

Recorded outputs: EQuack in
[`jisa-round3-1/tests-maintenance/`](../evidence/jisa-round3-1/tests-maintenance/),
the other two in
[`jisa-round2-1/comparison/`](../evidence/jisa-round2-1/comparison/). The files
use the labels of the trace: APPLY and SKIP are EQuack's decisions, and the
history that the paper shows in Figure 7 is called `figure6`.

## Result

Each cell states its basis: **[E]** executed, **[S]** derived from the
specification (walkthrough), **[A1]**/**[A2]** supplied by a named
application rule ([`p2panda/README.md`](p2panda/README.md)), **[U]** unspecified. An unspecified
result is not a rejection: the system has no input for the question.

| Question (history) | EQuack | ECAC Algorithm 2 | p2panda-auth 0.5.2 |
|---|---|---|---|
| Common history | [E] W1, W2, Wc APPLY | [S] all executed | [E] engineer and engineer2 hold Write; [A1] all kept |
| Withdrawal: R1 has seen W1, not W2 | [E] W1 APPLY, W2 SKIP, Wc APPLY | [S] W1 executed; W2 ignored iff W1 precedes W2 in hash order, otherwise executed | [E] engineer removed at the heads; [A1] W2 kept; [A1+A2] W2 removed; W1 kept |
| Informed re-grant: G3 has seen R1; W4 has seen G3 | [E] W2 SKIP, W4 APPLY | [S] W2 executed in every hash order (G3 precedes it in execution); W4 executed | [E] G3 accepted, engineer holds Write again; [A1+A2] W2 removed, W4 kept |
| Concurrent re-grant: G2 concurrent with R1; W3 has seen G2 | [E] W3 SKIP | [S] depends on permission levels, the level criterion's reading and hashes; reopens in every hash order under the prose reading with the operator above the manufacturer | [E] G2 rejected by validation (AlreadyAdded): no equivalent input; [A1+A2] W3 removed |
| Issuer withdrawal: higher status-list version marks C1 | [E] W1, W2 SKIP; Wc APPLY | [U] no issuer evidence (needs an added rule) | [U] no input; membership unchanged |
| Verification after the evidence changes | [E] old run STALE (exit 2); retained copy VERIFIED against the original inputs; new run VERIFIED; changed verdicts W1, W2 | [U] no input for the status change; [S] in general, the audit log keeps every event with the basis of its storage decision, execution decisions are recomputed, and no record names the event set of an earlier execution decision | [U] no record of decisions in the library |

EQuack's rows hold in every insertion order tried (identity, reverse and 16
seeded shuffles). The ECAC rows are checked by enumerating every hash order,
three level assignments and both readings of the level criterion. The
p2panda-auth rows hold in every dependency order of the group operations.

## Supported claim

- **p2panda-auth.** On every question with an equivalent input, p2panda-auth
  plus the notes' guaranteed-consistency pattern for data (A2) reaches
  EQuack's decision for every write. p2panda-auth itself decides only group
  membership. The agreement rests on that application rule; with A1 alone,
  W2 would be kept.
- **ECAC.** On equivalent inputs, Algorithm 2 differs from EQuack exactly
  where a grant or revocation is concurrent with a write. ECAC authorizes a
  write by its execution-order prefix; EQuack requires causal coverage. So in
  ECAC the withdrawal result depends on the hash order of W1 and W2, an
  informed re-grant also authorizes the concurrent W2, and a concurrent
  re-grant can reopen access. These are derived results, not executions.
- **Issuer status and verification.** Neither ECAC nor p2panda-auth has an
  input for an issuer's status change. ECAC's audit log records each event
  with the basis of its storage decision, and Algorithm 2 recomputes
  execution decisions from the log. It defines no record that names the
  event set of an earlier execution decision. p2panda-auth leaves records of
  application decisions to the application. EQuack's audit runs name their
  inputs by digest, and the experiment executes the distinction between a
  stale run and a verified one.
