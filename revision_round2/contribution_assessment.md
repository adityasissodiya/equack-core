# Contribution assessment (round 2, Phase 5)

Date: 2026-11-21. Written before any change to the abstract or conclusion
(Phase 6 was then blocked by D-001; it was completed on 2026-11-22, see `manuscript/LEDGER.md`).

Two kinds of statement are kept apart below:

- **Measured.** From `evidence/r2-final-1` (frozen source
  `a50cd59fb5e6b37c7bc55b83abeac59b5a1814f124dfd6f4944fc2d7511c315c`, one
  laptop, synthetic workloads) and from the round-2 trace rerun
  `evidence/r2-traces-1`.
- **Analytical.** From the code, `semantics.md`, and the primary sources in
  `related_work_sources.md` (checked 2026-11-21).

No other system was run. Nothing below claims that EQuack performs better
than another system. The DATA-only and hb-chain runs are internal ablations
of EQuack itself, not competitors.

## Q1. Which multi-issuer reconciliation task, and which observed outcomes show it?

**The task.** Several organizations work on one asset, for example
refurbishing an industrial motor:

- Two independent issuers (a vendor and a contractor) issue signed
  credentials (JWT VCs) with a role, a scope of tags, and a validity window.
- An operator decides which issuer keys are trusted, who may GRANT and who may
  REVOKE. This is the pinned configuration.
- Technicians write while offline. Replicas later exchange their event logs.

After reconciliation, every replica must reach the same decision for every
write:

- (a) A write is accepted only if a valid credential from a trusted issuer,
  bound by an authorized GRANT, covers the write's tags.
- (b) A REVOKE denies the subject's writes that sort after it. This holds
  across issuers, because the REVOKE closes the whole epoch.
- (c) An issuer's status list revokes only that issuer's credentials.
- (d) Control events from keys without the matching right have no effect.
- (e) The decisions and the history they came from can be checked later.

**Observed outcomes (measured).**

| Requirement | Evidence | Observed |
| --- | --- | --- |
| (a)–(d), every decision | Part A policy fixtures. Two issuers, an operator, 8 subjects, 23 control events, 10,000 and 100,000 DATA events, chain and DAG8 shapes. The independent oracle (`expected.tsv`) is derived from the fixture rules, not from replay output. | Every DATA decision equals the oracle in every case. Per 16 DATA: 9 authorized, 4 `deny_wins`, 2 `out_of_scope`, 1 `revoked_cred`. That gives 56,250 applied and 43,750 skipped at 100K. Other checks: the ignored unauthorized GRANT and REVOKE, the exposed status-list versions, write epochs per subject, and identical state and decision digests across 5 trials (`A/*/validation.json`, 32 checks per case). |
| (b) cross-issuer revocation with collateral denial | Same fixtures, subject S2 | S2's writes before the REVOKE apply. Its writes after the REVOKE are `revoked_cred`, including the out-of-band collateral denial. |
| (c) status list per issuer | Same fixtures, subjects S5 and S2 | Version 2 of the contractor's list sets bit 2. S5 (contractor credential, index 2) is denied in both phases, by the final-snapshot rule F1. S2 (vendor credential, also index 2) stays authorized until the REVOKE, because the bit is checked only in the issuer's own list. |
| (d) unauthorized control events | Same fixtures, subject S8 | The contractor key's GRANT to S8 and its REVOKE of S1 are both ignored. S8 is denied, and S1 keeps writing. |
| Convergence under partition | Part B, three in-process replicas, 907 events | Before healing, A and B apply 600/600 and C applies 500/500 (C has not seen the REVOKE). After healing in forward, reverse and shuffled delivery orders, all replicas reach 650 applied and 250 `revoked_cred`, with one digest (`25afa36c9e9b3844…`). Writes before the revocation and the other subject's writes are kept. |
| (e) audit | Part C (1,024 DATA) and the CLI check | One audited run records 1,027 records (RunStart, 1,024 decisions, Checkpoint, RunEnd). The chain verifies, the record count matches, and `semantic_verify` reports Verified. `ecac-cli audit-record` reports `mode=enforced`, and `ecac-cli audit-verify-full` prints `OK: latest run @seq 1 matches replay of the current history`. |
| Round-1 traces under the new default | `evidence/r2-traces-1` | See `claims.md` (E1–E7 rerun on the frozen source). |

The partition outcome depends on timestamps. U's 50 offline writes with
earlier HLCs stay applied, although they are concurrent with the REVOKE.
This is the preserved positional rule, not strong removal (see Q4).

## Q2. What do external credentials and in-band trust add beyond deterministic log replay?

Measured contrast:

- Replaying the same DATA events without authorization (the DATA-only
  ablation, explicit `legacy-compat`) converges just as deterministically.
  But it applies all 100,000 writes, including the 43,750 that the
  enforced replay rejects.
- In round 2, deterministic replay alone gives convergence, not
  authorization. That is why the round-2 default is `enforced`, and why an
  empty configuration now denies everything (E1 rerun, `claims.md`).

Analytical additions (`semantics.md`):

1. **Externally issued evidence.** Grants cite credentials signed by
   independent issuers. Replicas check them offline against issuer keys that
   travel in the log. No online status lookup is needed.
2. **Status lists per issuer, in the log.** Their revocation effect is
   deterministic: the highest complete, digest-valid version wins (rules S1–S4).
   Issuer separation prevents one issuer from revoking another issuer's
   credentials.
3. **A pinned, digest-bound configuration.** It states which keys may
   publish trust evidence, grant or revoke. The digest and the mode are
   bound into every audit run, so a configuration change makes older runs
   *stale*, not silently valid.
4. **Audit runs tied to replay.** Each run records every decision and is
   checked against a full replay of the current history. A stale run is
   distinguished from a tampered one.

These are integrations of known mechanisms. The VC data model, bitstring
status lists, CRDT replay, deterministic topological authorization and
hash-chained logs all exist. None of them is a new primitive.

## Q3. What did the extra processing, storage and audit work cost, and under which assumptions?

All costs below are measured. Conditions:

- One i7-1355U laptop, Linux 6.17, rustc 1.85.0, release profile.
- The `powersave` governor with `balance_performance` energy preference,
  turbo on. CPU frequency was not fixed, so the timings are indicative.
- Single-threaded replay of synthetic fixtures with seed 42.
- Audit directories on ext4 on an NVMe SSD (WD PC SN740).

**Replay with enforcement (Part A, median of 5 trials, fresh process per case).**

| DATA | Shape | Enforced (policy) | DATA-only, same events | hb-chain | Policy / DATA-only | Policy / hb-chain |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 10,000 | chain | 425 ms | 428 ms | 405 ms | 0.993 | 1.050 |
| 100,000 | chain | 4,257 ms | 4,371 ms | 4,083 ms | 0.974 | 1.043 |
| 10,000 | DAG8 | 450 ms | 839 ms | — | 0.536 | — |
| 100,000 | DAG8 | 9,271 ms | 60,469 ms | — | 0.153 | — |

How to read this table:

- **Chain shape.** Enforced replay of the policy fixture takes about 42.6 µs
  per event (100,023 events in 4.26 s). That is within 3% of replaying the
  same DATA without authorization, and about 4–5% above the historical
  hb-chain workload.
- **The gate cost is not isolated.** The enforced run skips CRDT application
  for 43.75% of the writes, which offsets its credential and epoch work. So a
  ratio below 1 does **not** mean that authorization is free.
- **DAG8 shape.** The large gap is CRDT work, not authorization. Concurrent
  writes to the shared register `o.x` call an unmemoized ancestor search
  (`dag_is_ancestor`, `crates/core/src/replay.rs`) once for every concurrent
  winner. The cost therefore grows superlinearly with concurrency on one key.
  - The DATA-only ablation applies four concurrent writers to `o.x`, while
    the enforced run applies two.
  - The DATA-only DAG8 run at 100K also has the highest variation (CV 7.7%,
    56.1–68.1 s). All trials are kept.
  - The enforced DAG8 run takes 2.18× the enforced chain run at 100K, but
    only 1.06× at 10K.
  - This is a measured limitation of the current implementation. It is not
    optimized here, because that would change the measured system.
- **Memory.** Peak RSS during a timed replay at 100K was 177,600 KiB
  (173 MiB) for the enforced fixture, 191,116 KiB (187 MiB) for the
  DATA-only ablation and 167,852 KiB (164 MiB) for hb-chain. These are
  process peaks (VmHWM), not replay-only memory:
  - The decoded fixture and DAG alone hold about 145 MB at 100K.
  - The heap retained after the validation and warm-up replays adds the
    rest.
  - The timed replay raised the peak by at most 196 KiB over the RSS
    before the trial, and in 41 of 50 trials not at all.

**Synchronization (Part B, in-process).** Event exchange only: no network, no
latency claim.

| Phase | Messages | Bytes |
| --- | ---: | ---: |
| Partition, A↔B | 401 | 173,193 |
| Healing | 1,001 | 430,713 |

That is about 430 bytes per event message (one event's canonical CBOR
encoding).

**Audit (Part C, 1,024 DATA, median of 5 alternating fresh processes).**

| Variant | Median replay | Records | Bytes |
| --- | ---: | ---: | --- |
| Audit disabled | 44.6 ms | — | — |
| Persistent audited replay | 832.1 ms | 1,027 | 433,047 in the segment; 434,114 for the directory |

- The difference is about 767 µs and 422 segment bytes per record.
- The writer issues `sync_data` after each record and rewrites the index.
  This durability work, not the replay, dominates the cost.
- One run records the decisions of the whole history. A replica that records
  after every reconciliation therefore pays the sum of the history sizes at
  each recording.
- *Analytical extrapolation, not measured:* recording after each of 10 equal
  batches of 1,024 DATA writes about 56,000 decision records instead of
  about 10,000. At the measured per-record cost this is roughly 43 s, against
  about 8 s for one run at the end. It assumes linear cost and the same
  device.

**Synthetic assumptions that limit generality:**

- Fixed role/tag table and few control events (23 per fixture).
- Two DAG shapes only.
- Signature verification of every event at every replay. There is no
  checkpoint resumption or compaction in the claimed path, so every
  reconciliation is a full replay.
- One machine, and no real network.

## Q4. What remains weaker or narrower than ECAC, p2panda-auth, Keyhive and other cited systems?

Analytical, from the primary sources (`related_work_sources.md`). "Not
addressed" means that the source read does not mention the feature. It does
not mean that the system cannot provide it.

| Scenario / requirement | EQuack (this revision) | ECAC (CODASPY 2025) | p2panda-auth (0.8.1) | Keyhive (notebook) |
| --- | --- | --- | --- | --- |
| A write concurrent with the revocation of its author | Applied if and only if it sorts before the REVOKE in canonical order. Depends on timestamps; no precedence. **Weaker.** | Priority order can put revocations first; replicas roll back "as if they had known" (p. 113). | Default strong removal invalidates concurrent actions of the removed member, cascading to dependants. | Concurrent cases deferred in entry 01; a removed member's concurrent key update must not survive (BeeKEM, entry 02). |
| Fault model | Signed events and a trusted, pinned configuration. No Byzantine-tolerance claim; equivocation by a key holder is not analyzed. **Narrower.** | Arbitrary fraction of Byzantine entities, asynchronous timing (p. 110; Table 2). | Not fixed; Byzantine behaviour named as future work. | Not assessed in the pages read. |
| Who changes authority | Static role/tag table; out-of-band configuration of control keys. No dynamic governance. **Narrower.** | Abstract policies; only invariant-confluent policies are enforceable (Table 2). | Group members with the Manage level add, remove and demote; custom resolvers possible. | User-to-user capability delegation in a group-management CRDT. |
| Confidentiality | None (write authorization only). **Narrower.** | Integrity-focused: "protect the integrity of a replicated data structure" (§3). | Separate encryption crate with DCGKA, per the manuscript's citation (not re-checked here). | End-to-end encryption with post-compromise security (BeeKEM). |
| External credentials from several issuers, status lists | Yes (implemented; measured in Part A). | Not addressed (the word "credential" does not occur). | Not addressed. | "Deliberately excludes user identity"; VCs not addressed. |
| Decision record | Signed audit runs bound to the event set, configuration and mode; stale vs. tampered distinguished (measured in Part C, traces in E7). | Decisions and their basis recorded in the replicated causal log (Fig. 4). | Events API lists operations concurrent to a removal; not described as an audit log. | Not addressed in the pages read. |
| Formal results | Construction guarantees of the replay (Theorems 1–4 of the manuscript); no new security proof. | Formal model with properties; abstract algorithm. | No formal model stated. | Design notes. |
| Evaluation | Prototype measured on synthetic fixtures (this revision). | No performance evaluation in the paper. | None stated; API marked unstable. | Not assessed. |

Other narrower points (analytical):

- Every reconciliation is a full replay, with no checkpoint resumption in
  the claimed path.
- Audit recording cost grows with the history at each recording.
- The REVOKE target rule closes whole epochs across issuers, which causes
  collateral denial.
- A concurrent GRANT that sorts after a REVOKE reopens access.

These are preserved semantics, listed in `semantics.md` §4–§5.

## Defensible claim

EQuack is an **engineering integration**, not a new access-control model. It
combines:

- credentials signed by several independent issuers;
- issuer keys and issuer-scoped status lists carried in the replicated log;
- an operator-pinned, digest-bound configuration of control rights;
- deterministic full replay of a signed causal log with a default-deny
  role/tag gate;
- signed audit runs bound to the replayed history, configuration and mode.

On a synthetic two-issuer workload the evidence shows:

- Every DATA decision matched an independently derived oracle, for chain and
  eight-branch histories up to 100,000 writes.
- All replicas converged after a partition in three delivery orders.
- Enforced replay of chain histories cost within 3% of replaying the same
  events without authorization.
- Persistent auditing cost about 0.77 ms and 422 bytes per decision record,
  dominated by per-record `sync_data`.

The modest theorems remain construction guarantees.

## Remaining originality risk

- **The mechanisms are not new.** ECAC already defines deterministic
  topological authorization with prioritized revocations. p2panda-auth ships
  stronger concurrent removal. Keyhive adds encryption. The EQuack-specific
  part is the use of external, multi-issuer credential evidence with
  in-band trust, plus replay-bound audit runs. A reviewer may judge this
  incremental.
- **No equivalent-task comparison.** No ECAC, p2panda-auth or Keyhive
  implementation was run, and the plan forbids adding one only to get a
  comparison. The closest-system comparison stays analytical.
- **Recent preprints.**
  - GUARDTs (arXiv:2611.08083, November 2026) embeds permissions in
    replicated data types with Byzantine replicas, proofs and an evaluation.
  - Jacob, Stuber and Hartenstein (arXiv:2604.23560, April 2026) verify
    local-first access-control semantics.
  - Both are close to the "access-controlled replicated data" framing. The
    authors should decide whether to cite them (only their abstracts were
    checked).
- **Performance limitation.** The superlinear DAG8 cost is an EQuack CRDT
  limitation that the manuscript should state.

## Consequences for the manuscript (Phase 6; applied 2026-11-22, see `manuscript/LEDGER.md` A10–A14, A24)

Table numbers refer to the repository manuscript `equack.tex`.

1. **Narrow Table 1 (`tab:gap-summary`).** It assigns Yes/No/Partial to
   whole paradigm families. Some cells read as claims about every member of
   a family, which the closest systems named in the same section contradict:
   - "CRDT-only: R3 No" — p2panda-auth is a convergent access-control CRDT
     that removes concurrent actions.
   - "Capability-based: R2 No" — Keyhive's convergent capabilities.

   Keep R1–R5 as requirement definitions. Drop the paradigm matrix, or
   restrict it to statements with citations.
2. **Narrow Table 2 (`tab:mech-compare`).** Merge it into
   `tab:closest-systems`, or cut it to the axes where EQuack differs
   (authority evidence, decision record). Add the scenario rows of the Q4
   table.
3. **Check the `tab:closest-systems` cells.**
   - Keyhive "Pre-alpha": a primary source was not found in the pages read.
     Use "research project" or cite the release note.
   - p2panda-auth "Released library": add "API marked unstable".
4. **State the cost results as above.**
   - Chain within 3% of unauthorized replay of the same events.
   - The DAG8 superlinearity and its cause.
   - Audit about 0.77 ms per record, with the cadence caveat.
   - No superiority claim.
5. **Replace the E8 partition paragraph.** Its round-1 limitation ("a REVOKE
   but no GRANT, so replay skips every DATA event") is replaced by the Part B
   scenario with valid grants.
6. **Keep the conclusion's framing at "engineering integration".**

## Is a decision needed?

The evidence supports a candid integration contribution with a measured
cost. No new scientific decision is raised here.

Whether this contribution is enough for FGCS is a venue judgement for the
authors. The risks above are the input for it. If the authors want a
stronger case, the options named in the plan are:

- a specific larger addition (for example, strong concurrent removal), which
  the plan currently excludes;
- reconsidering the venue.

Neither is started without an explicit decision.
