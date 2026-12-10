# Evidence map: EQuack paper (JISA version), Section 4

This file maps the claims in Section 4 of the paper *EQuack: Offline Authorization Across Organizations with Trusted Authorities* (JISA version, December 2026, second review round; earlier title *EQuack: Deterministic Replay for Eventually Consistent Access Control*) to the test or benchmark that checks each claim and to the file that holds the run output.

Table and section numbers follow Section 4 as revised for the second review round: 4.1 Method; 4.2 Security Results, with Table 2 (findings by property), Table 3 (decisions on the two-issuer trace) and four results after them (the two withdrawals; the same trace in p2panda-auth and ECAC; the timestamp comparison; the simulated partition); 4.3 Replay and Audit Costs, with Table 4 (replay times); 4.4 Limitations. Table 5 (closest systems) belongs to Section 5 and cites primary sources only. The copy of this file at tag `jisa-submission` maps the earlier Section 4, whose Table 2 listed 18 attack vectors. The last section of this file shows where each of those rows is now. Details that the revision moved out of the paper are listed under "Moved to the artifact".

All runs use frozen source `032364a45b8a2ba0001894fc78fd1095337def87ec9b91b783b6db2533e4444b` (manifest v3, frozen 2026-11-25T10:56:17Z, replay rules `equack-replay-v4`), unless a row says otherwise. To check that a checkout holds this source, run `bash revision_jisa/tools/source_manifest.sh --id` in it; it must print this ID.

Rows marked **R2** come from the second review round. They use tested source `27d886aa89439649db2f83cec181adb95b1fd51e2400ca84fe34356245434850` (manifest v3, 145 files): the 133 frozen files, byte-identical, plus 12 added test and fixture files (`crates/core/tests/jisa_maintenance.rs`, `crates/cli/tests/jisa_maintenance_audit.rs`, 10 files under `crates/cli/tests/fixtures/jisa_maintenance/`). No production source changed, and the replay rules are still `equack-replay-v4`. `jisa-round2-1/README.md` records the working-tree state, toolchains and file hashes.

Rows marked **R2b** come from the status-and-expiry revision of the paper (2026-12-08). They cite tests and archived outputs that already exist, or the source of the tested checkout; the revision changed no source or test file, so the source ID is still `27d886aa…`. The property that earlier drafts called *Default deny* is now *Explicit grant required*; test names keep their old wording. Claims of this revision outside Section 4 are listed under "Claims outside Section 4 (R2b)".

Evidence folders (under `revision_jisa/evidence/`):
- `jisa-tests-1/`: test suites and attack traces. `jisa_attacks.log` holds the `EVIDENCE` lines of the attack traces. `attack_evidence.txt` is empty; earlier versions of this map pointed to it by mistake.
- `jisa-traces-1/`: correctness traces (delivery orders, policy logs, partition simulator, audit lifecycle), compared with round 2
- `jisa-final-1/`: measurements, Parts A–D; `summary/` holds the aggregated tables
- `jisa-mutation-1/`: trust-rule mutation check
- `jisa-round2-1/` (R2): the two-issuer experiment and the existing tests it builds on (`tests-maintenance/`), the baseline suites re-run on the tested source (`tests-baseline/`), and the outputs of the system comparison (`comparison/`)

The experiment's fixtures and handwritten expectation are under `crates/cli/tests/fixtures/jisa_maintenance/`. The comparison's trace mapping, p2panda-auth harness and ECAC walkthrough are under `revision_jisa/comparison/`.

Test files are under `crates/core/tests/` unless a path is given.

## Table 2 (security results by property)

Rows in the order of Table 2.

### Authority binding

| Finding in the paper | Test | Output |
|---|---|---|
| Grants and re-grants by keys without the grant right (the subject, a key without rights, a credential holder granting to another key) and a grant with a forged signature have no effect | `fgcs_regressions.rs::t3_regrant_requires_grant_right`, `::forged_grant_signature_is_ignored` | `jisa-tests-1/fgcs_regressions_traces.log` |
| REVOKEs by an outsider, another issuer's key, a forged author, and the subject have no effect | `fgcs_regressions.rs::t4_revoke_requires_authenticated_authorized_author` | same |
| No key without the trust right registers an issuer key or changes another issuer's status list, even with a self-issued credential that claims administrator rights; a status list acts only on its own issuer's credentials | `fgcs_regressions.rs::t5_status_lists_issuer_scoped_and_authenticated`, `::t6_unauthorized_trust_registration_rejected` | same |
| Eight tests with conflicting trust evidence, each in eight delivery orders, select the same issuer key or status-list version in every order | `round2_trust.rs` (8 tests, `PERMUTATIONS = 8`) | `jisa-tests-1/core_audit.log` |

### Explicit grant required (earlier *Default deny*)

| Finding in the paper | Test | Output |
|---|---|---|
| A write that has not seen its grant is denied, although stamped after the grant; a later write that has seen the grant applies | `jisa_attacks.rs::writes_made_before_the_grant_was_seen_are_denied` | `jisa-tests-1/jisa_attacks.log` |
| (R2b) A write stamped inside the credential window applies, and a write stamped after it is skipped | `jisa_attacks.rs::expiry_is_only_as_strong_as_author_clocks` (window `[NBF, 3,000)`: E stamped 2,500 applies, LATE stamped 3,500 is skipped). The trace models claimed timestamps and event order, not signing times | `jisa-tests-1/jisa_attacks.log`, line 47 |
| (R2b) A credential whose status list is missing, or whose entry lies beyond the published bits, still supports its grant | `round2_trust.rs::s4_missing_list_or_out_of_range_bit_is_not_revoked` (cases "no list published under this id" and "bit beyond the published bytes": W1 applies; control case "bit inside the published byte": W1 is skipped) | `jisa-tests-1/core_audit.log`; R2 re-run `jisa-round2-1/tests-maintenance/round2_trust.log` |
| (R2b) While a newer version lacks a part or fails its digest check, an older complete version that marks the credential as revoked stays in effect | `round2_trust.rs::s3_highest_complete_valid_version_is_used` (version 1 complete and marking; version 2 lacks chunk 1; version 3's bytes do not match its digest: W1 is skipped) | same |
| Design rule: a grant that cites a credential of an unknown issuer covers no write | Stated as a design rule (Section 2.3, *Explicit grant required*; credential verification against the TrustView, `crates/core/src/trustview.rs`). The paper does not cite a test for it; see "Unknown-issuer evidence" under "Moved to the artifact" | — |

### Revocation safety

| Finding in the paper | Test | Output |
|---|---|---|
| 20 writes backdated to before a REVOKE that has not seen them are skipped; the 3 writes it has seen keep their effect; the order-based variant applies all 20 | `jisa_attacks.rs::backdated_writes_after_revocation_are_removed` | `jisa-tests-1/jisa_attacks.log`, line 44 (`EVIDENCE backdating: v4 removes 20/20 backdated writes; v3 applied 20/20`) |
| A re-grant stamped far in the future by a key with the grant right that has not seen the REVOKE does not restore access; a re-grant that has seen the REVOKE does; the order-based variant lets the future-dated re-grant restore access | `jisa_attacks.rs::concurrent_future_dated_regrant_does_not_reopen`; `vc_policy_tests.rs::concurrent_fresh_regrant_does_not_override_revoke`, `::causal_fresh_regrant_after_revoke_reopens`; `fgcs_regressions.rs::t1_concurrent_grant_revoke_revocation_wins` | `jisa-tests-1/jisa_attacks.log`, `workspace.log`, `fgcs_regressions_traces.log` |
| Scope: the results concern writes that rely on overridden grants; a separate covering grant can still authorize a write | Theorem 4 (Revocation safety, Appendix A); the re-grant that has seen the REVOKE (row above) is one such grant | — |
| In this test, the revoking key also publishes the issuer's evidence and the re-granting key holds only a grant right; Table 3 repeats the case with the parties of Table 1 | `jisa_attacks.rs::cfg`: key I1 has the trust, grant and revoke rights for issuer-1, key I2 only the grant right; in `::concurrent_future_dated_regrant_does_not_reopen`, I1 signs R and I2 signs G2 and G3. In Table 1, the operator revokes and grants on both issuers' credentials, and the manufacturer publishes its own evidence and grants on its own credentials (R2: `jisa_maintenance.rs::table1_configuration_grants_the_stated_rights`, histories `common+R1+G3+W4` and `common+R1+G2+W3`) | `jisa-tests-1/jisa_attacks.log`; R2 re-run `jisa-round2-1/tests-maintenance/attacks_regrant.log`; Table 1 case: `jisa-round2-1/tests-maintenance/maintenance_observed.tsv` |

### Agreement

| Finding in the paper | Test | Output |
|---|---|---|
| Condition: correct replicas with the same history, configuration, initial state, and replay rules | Theorem 2 (Agreement, Appendix A) | — |
| Two policy logs with a REVOKE (credentials from one and from two issuers) each give one state digest in ten delivery orders; the revoked subject's writes after the REVOKE are skipped (500 of 1,000; 20 of 120) | E3/E4 (`experiments/make_policy_logs` `e3`/`e4`, `experiments/replay_permute <log> --trials 10 --seed 42`) | `jisa-traces-1/e3_outcomes.txt`, `e4_outcomes.txt` |
| Every tested replay path, including the command-line option that names a checkpoint, accounts for late evidence and matches full replay | `fgcs_regressions.rs::t7_reconciliation_is_full_replay_through_every_public_path`, `::t7_audit_paths_record_full_replay_decisions`; `crates/store/tests/m5_store.rs::checkpoint_parity_matches_full_replay` | `jisa-tests-1/fgcs_regressions_traces.log`, `store_audit.log` |
| A changed event payload fails the identifier and signature checks | `crates/core/src/bin/bench_adversarial.rs` (tampered op, Part D); `crates/store/tests/m5_store.rs::integrity_scan_detects_corruption` | `jisa-final-1/D/adversarial.csv`; `jisa-tests-1/store_audit.log` |

### Accountability

| Finding in the paper | Test | Output |
|---|---|---|
| Prefix integrity: with a pinned head, a bit flip, a deleted record, and two exchanged records are rejected | `crates/store/tests/audit_chain.rs::pinned_head_detects_bitflip`, `::pinned_head_detects_deletion`, `::pinned_head_detects_reorder` | `jisa-tests-1/store_audit.log` |
| Insertions are detected | No trace; follows from the argument of Theorem 6 (Audit integrity, Appendix A) | — |
| Decision checks: stale, incomplete (no RunEnd), and mismatched runs are distinguished | `crates/store/tests/audit_runs.rs::record_verify_merge_stale_rerecord_verify`, `::incomplete_trailing_run_is_reported`, `::wrong_decisions_for_current_history_are_a_mismatch` | `jisa-tests-1/store_audit.log` |
| (R2) In the two-issuer experiment, a run recorded before an issuer's status change was stale afterwards and still verified against a retained copy of its inputs | `crates/cli/tests/jisa_maintenance_audit.rs::issuer_status_change_makes_the_old_run_stale_and_the_new_run_verifiable` (see Table 3 below) | `jisa-round2-1/tests-maintenance/maintenance_audit_observed.tsv`, `jisa_maintenance_audit.log` |

## Table 3 and Section 4.2: the two withdrawals keep different work (R2)

Histories and their parts are listed in `crates/cli/tests/fixtures/jisa_maintenance/README.md`. Each history counts once; its insertion orders are permutations of one signed history.

| Finding in the paper | Test | Output |
|---|---|---|
| Table 1 rights: the manufacturer publishes its own issuer evidence and grants on its own credentials; the contractor publishes its own issuer evidence only; the operator grants on either issuer's credentials and revokes; the engineers hold no control rights | `crates/core/tests/jisa_maintenance.rs::table1_configuration_grants_the_stated_rights` | `crates/cli/tests/fixtures/jisa_maintenance/authority.toml`; `jisa-round2-1/tests-maintenance/jisa_maintenance.log` |
| Common history: the manufacturer's credential C1 for the engineer, the operator's grant G1 citing C1, sibling writes W1 and W2 under G1, and a control write Wc by a second engineer under an operator grant citing the contractor's credential C2; complete status lists; R1 has seen W1 but not W2; G3 has seen R1; the manufacturer's status version 2 marks C1 and leaves C2 valid | `jisa_maintenance.rs::common_events_are_valid_and_shaped_as_specified` | `fixtures/jisa_maintenance/labels.tsv`, `trace.json`; `jisa_maintenance.log` |
| The expected decision for every write was written down before the first run | Handwritten `fixtures/jisa_maintenance/expected.tsv`: the first four histories and `figure6` before the first run; `common+R1+G2+W3` after it and before its own first run | — |
| EQuack column of Table 3: every decision equals the expectation in 18 insertion orders per history (identity, reverse, 16 seeded shuffles), and each history gives one state digest and one decision digest | `jisa_maintenance.rs::table1_maintenance_decisions_match_frozen_expectation` | `jisa-round2-1/tests-maintenance/maintenance_observed.tsv`, `jisa_maintenance.log` |
| The operator's REVOKE kept W1 and removed W2; the issuer's status change removed both and kept Wc; with the parties of Table 1, G2 did not reopen access and G3 did without approval by the operator | same test, histories `common+R1`, `common+status`, `common+R1+G2+W3`, `common+R1+G3+W4`, `figure6` | `maintenance_observed.tsv` |
| The stored fixtures equal a fresh build from fixed seeds | `jisa_maintenance.rs::stored_fixtures_match_builder`; regenerate with `cargo test --locked -p ecac-core --test jisa_maintenance -- --ignored write_jisa_maintenance_fixtures` | `fixtures/jisa_maintenance/*.cbor` |
| Verification row of Table 3: the run on the common history verified (exit 0); after the status continuation was appended it was stale (exit 2); a retained copy of the common history and configuration still verified it (exit 0); a new run verified (exit 0) while the old run was reported stale; the runs differ exactly in the decisions for W1 and W2 | `crates/cli/tests/jisa_maintenance_audit.rs::issuer_status_change_makes_the_old_run_stale_and_the_new_run_verifiable` (same signed bytes, label map and authority file as the core test) | `jisa-round2-1/tests-maintenance/maintenance_audit_observed.tsv`, `jisa_maintenance_audit.log` |
| Existing component tests, re-run on the tested source | `jisa_attacks.rs::concurrent_future_dated_regrant_does_not_reopen`, `::status_revocation_removes_every_write_of_the_credential`; `round2_trust.rs` (8 tests); `crates/store/tests/audit_runs.rs::record_verify_merge_stale_rerecord_verify`; `crates/cli/tests/fgcs_cli.rs` | `jisa-round2-1/tests-maintenance/summary.tsv`, one log per row |

## Table 3 and Section 4.2: the same trace in p2panda-auth and ECAC (R2)

| Finding in the paper | Source or harness | Output |
|---|---|---|
| The experiment exported as a logical trace of labeled events with their signers, rights and parent links, and the histories with their write queries | `jisa_maintenance.rs` (fixture builder) | `crates/cli/tests/fixtures/jisa_maintenance/trace.json` |
| p2panda-auth column [E]: the released crate `=0.5.2` with its lockfile and the default `StrongRemove` resolver; grants become Add and REVOKEs Remove operations of one group; every dependency order of these operations; G2 rejected as an Add of a current member (`AlreadyAdded`), so it has no equivalent input | `revision_jisa/comparison/p2panda/` (`run.sh`, `Cargo.toml`, `Cargo.lock`, `src/`; mapping in `README.md`); run with `bash revision_jisa/comparison/p2panda/run.sh` | `jisa-round2-1/comparison/p2panda_output.txt` |
| [A] entries: write decisions from the design notes' pattern for application data (A1: a write counts if its author is a member at its dependencies; A2: it is removed if an accepted removal of its author is concurrent with it); with A1 alone, W2 would have kept its effect | `revision_jisa/comparison/p2panda/README.md` (rules A1 and A2); the harness prints them separately from the crate's own output | `p2panda_output.txt` |
| ECAC column [S]: Algorithm 2 of Jacob and Hartenstein (CODASPY '25) worked through by hand; the derivation checked by enumerating every hash order, three assignments of permission levels and both readings of the level criterion | `revision_jisa/comparison/ecac/WALKTHROUGH.md`; `enumerate_algorithm2.py` (a check of the walkthrough, not an ECAC implementation) | `jisa-round2-1/comparison/ecac_enumeration.txt` |
| [U] entries: neither system has an input for an issuer's status change; ECAC's audit log records each event with the basis of its storage decision, but no record names the event set of an earlier execution decision; p2panda-auth keeps no record of decisions | `WALKTHROUGH.md` (additions E2 and E3); `revision_jisa/comparison/p2panda/README.md` | — |
| Summary of all three systems with the basis of each entry | `revision_jisa/comparison/README.md` | — |

## Section 4.2: the causal rule removes one source of timestamp sensitivity

| Claim | Test | Output |
|---|---|---|
| 500 generated histories, each built with three timestamp assignments (increasing, random, decreasing in creation order), which gives 1,500 signed histories; 9,069 write decisions per assignment (1,173 applied); the same decisions under all three assignments; equal to the reference gate (`reference_v4`) in every history; under the order-based variant (`reference_v3`), reassigning timestamps changed decisions in 482 of the 500 histories | `jisa_attacks.rs::random_histories_match_reference_and_ignore_timestamps_full` (marked `#[ignore]`, run with `--include-ignored`; seed `0x5eed_1234_abcd_0001`); a 40-history version runs in the default suite | `jisa-tests-1/jisa_attacks.log`, line 50 (`EVIDENCE random: 500 histories, ...`); the 40-history run is line 48 |
| Trust evidence and credential-window membership stay fixed: the setup events (one issuer key, three credentials) keep their timestamps, and every assigned timestamp lies inside the window `[NBF, EXP) = [1,000, 10^12)` | `jisa_attacks.rs` (`NBF`, `EXP`, `fn build`, `fn random_histories`) | — |

The same log line also reports `(1889 decisions)`. For each history the test counts the decisions that change under the random assignment and under the decreasing assignment, both relative to creation order, and keeps the larger of the two counts (`jisa_attacks.rs`, lines 660–667). 1,889 is the sum of these per-history maxima. It is not a sum over both reassignments, as the earlier version of the paper and of this map said. The revised paper does not cite this number.

## Section 4.2: reconciliation removes provisional writes at a cost (simulated partition)

| Claim | Test | Output |
|---|---|---|
| Three replicas in one process; a shared prefix with 200 writes; the operator revokes U at one replica, another subject writes 400 times at a second, and U writes 300 times at the isolated third replica, 50 of them with timestamps before the REVOKE | `crates/core/src/bin/bench_sync.rs` (Part B; workload in the file header, `U_EARLY = 50`) | `jisa-final-1/B/` |
| During the partition, the isolated replica provisionally applies all 300 writes (506 events, 500 writes applied, none skipped) | `bench_sync` | `jisa-final-1/B/partition_views.csv` (stage `partition`, node C) |
| After reconciliation, every replica skips the 300 writes and applies the other 600, with the same state and decision digests in all three delivery orders (forward, reverse, shuffled) | `bench_sync` | `jisa-final-1/B/partition_views.csv` (stage `healed`), `partition_summary.csv` |

## Section 4.3 (replay and audit costs)

| Claim | Benchmark | Output |
|---|---|---|
| Table 4: median full replay with access checks, five trials: chain 372 and 3,695 ms, branches 390 and 8,168 ms at 10,000 and 100,000 writes; the timer covers one replay call on an event graph that is already built and loaded | `crates/core/src/bin/bench_policy_replay.rs` (Part A; timer boundary in the file header) | `jisa-final-1/A/policy-chain-*.log`, `policy-dag8-*.log`; `jisa-final-1/summary/A_cases.csv` |
| About 10× (chain) and 21× (branches) from 10,000 to 100,000 writes | Ratios of the medians above | `jisa-final-1/summary/A_cases.csv` |
| Peak process memory about 175 MiB at 100,000 writes in both shapes, including the decoded history and its graph | `bench_policy_replay` (peak RSS per trial: 179,248 and 180,184 KiB at most) | same logs; `A_cases.csv` |
| Persistent audit: 1,024-write chain, median 38.6 ms with auditing disabled and 902.1 ms audited; 1,027 records per run, 433,179 segment bytes (about 423 KiB); the writer writes, flushes, syncs (`sync_data`) and rewrites its index for each record | `crates/store/src/bin/bench_audit_cost.rs` (Part C) | `jisa-final-1/C/`; `jisa-final-1/summary/C_audit.csv`; `summary/summary.md` (Part C) |

## Section 4.4 (limitations)

| Claim | Test | Output |
|---|---|---|
| Expiry: the window bounds the claimed time; a write stamped inside the window is applied and one stamped after it is skipped; a REVOKE issued at expiry, which has not seen the backdated write, removes it once present | `jisa_attacks.rs::expiry_is_only_as_strong_as_author_clocks` (window `[NBF, 3,000)`; E stamped 2,500 and LATE stamped 3,500, both children of W; R stamped 3,000 with parent W, then F stamped 2,600 with parent W: W applies, E and F are skipped). The trace models claimed timestamps and event order, not signing times | `jisa-tests-1/jisa_attacks.log`, line 47 |
| (R2b) Under the grants that it overrides, the same causal cutoff removes honest pre-expiry work that the operator's replica had not received, and a later REVOKE keeps every write that it has seen; while a device is disconnected, nothing bounds in real time how long such writes keep their provisional effect | Theorem 4 (Revocation safety) and strong removal (Section 3.3); in the trace, nothing distinguishes an honest E from a backdated one. No test of real time | — |
| Issuer status: while the highest complete, verified version of a status list marks a credential as revoked, grants that cite the credential cover no write, including earlier writes that the operator has seen | `jisa_attacks.rs::status_revocation_removes_every_write_of_the_credential` | `jisa-tests-1/jisa_attacks.log`; R2 re-run `jisa-round2-1/tests-maintenance/attacks_status.log` |
| (R2b) The status mark carries neither a reason nor an effective date | Design fact: the `StatusListChunk` payload (`crates/core/src/op.rs`) holds only issuer, list, version, chunk index, digest and bytes | — |
| (R2) In the two-issuer experiment, such a version removed W1 and W2 but not Wc, which relies on another issuer's credential. (R2b) The paper now states this in Section 3.2, citing Table 3 | `jisa_maintenance.rs::table1_maintenance_decisions_match_frozen_expectation` (history `common+status`) | `jisa-round2-1/tests-maintenance/maintenance_observed.tsv` |
| (R2b) Missing status evidence: a newer version that lacks a part or fails its digest check leaves the older complete version in effect; an older version that does not mark the credential leaves its writes eligible, and one that marks it keeps blocking them | `round2_trust.rs::s3_highest_complete_valid_version_is_used` (first case: version 1 marks, version 2 lacks chunk 1, version 3 fails its digest: W1 is skipped; second case: once version 2 is complete, it does not mark, and version 3 still fails its digest: W1 applies). Selection rule in `crates/core/src/trustview.rs`: only versions whose `digest_matches()` holds are kept, and the highest wins. Mutation M2 (lowest complete version) fails S3 and F1 | `jisa-tests-1/core_audit.log`; R2 re-run `jisa-round2-1/tests-maintenance/round2_trust.log`; `jisa-mutation-1/summary.tsv` |
| A higher complete version that cleared the mark restored an earlier write; the other checks still apply, and the signed writes stay in the log | `round2_trust.rs::f1_final_status_snapshot_applies_to_earlier_positions` (status version 1 marks the credential after W1: W1 skipped; version 2 clears it: W1 applied) | `jisa-tests-1/core_audit.log`; R2 re-run `jisa-round2-1/tests-maintenance/round2_trust.log` |
| No availability guarantee against flooding | Design fact; no test. The store admits every validly signed event (`crates/store/src/lib.rs`), and pending events are never evicted | — |
| Audit verification covers only the prefix up to a pinned head; reproducing an earlier decision needs its original inputs, which a run identifies by digest but does not keep | Scope of Theorem 6 (Audit integrity); the audit chain does not keep event sets. (R2) `jisa_maintenance_audit.rs` verifies an earlier run against a retained copy of its inputs | `jisa-round2-1/tests-maintenance/maintenance_audit_observed.tsv` |
| Agreement across delivery orders holds for one signed history and configuration. Two concurrent registrations of different keys under one key identifier by an authorized publisher selected the same key in every delivery order, but swapping the publisher's timestamps between two otherwise equal histories swapped the selected key | `round2_trust.rs::k1_first_accepted_issuer_key_registration_wins` (cases "A sorts first" and "B sorts first", 8 delivery orders each; conflict rules in `crates/core/src/trustview.rs`) | `jisa-tests-1/core_audit.log`; R2 re-run `jisa-round2-1/tests-maintenance/round2_trust.log` |
| An untrusted subject's write in a registration's causal past can have the same effect | Analytical: Appendix B, *Example: competing registrations*; no test | — |
| Theorem 5 assumes the same TrustView and the same credential-window membership in both histories | Theorem 5 (Appendix A); the timestamp comparison above keeps both fixed | — |
| Key retirement supports planned rotation only: replay selects the issuer key at the credential's recorded nbf, chosen by the signer; a retirement dated before nbf invalidated the credential, one dated after nbf left it valid; retirement does not contain a compromised key, and the grant and coverage checks still apply | `round2_trust.rs::k3_issuer_key_revocation_timing` (cases "causal revoke, time before nbf" and "causal revoke, time after nbf") | `jisa-tests-1/core_audit.log`; R2 re-run `jisa-round2-1/tests-maintenance/round2_trust.log` |
| (R2) Evaluation scope: the ECAC results of Table 3 are derived from the published algorithm, not executed; the p2panda-auth results for writes depend on an application rule taken from the design notes | `revision_jisa/comparison/ecac/WALKTHROUGH.md`; `revision_jisa/comparison/p2panda/README.md` | `jisa-round2-1/comparison/` |

The earlier version of the paper and of this map said that the trust-selection tests did not exercise timestamp steering. `k1_first_accepted_issuer_key_registration_wins` varies the publisher's own timestamps; only the indirect case of Appendix B, through an untrusted subject's write, is untested.

The compaction sentence of Section 4.4 (R2b: a state checkpoint is not enough, because later evidence can change earlier decisions) rests on the stability argument of Section 6, listed below; Table 2, *Agreement*, already shows that every tested replay path accounts for late evidence.

## Claims outside Section 4 (R2b)

| Claim (section) | Evidence | Kind |
|---|---|---|
| Section 2.1: the issuer sets `nbf` and `exp`; a grant names only the subject and the credential and has no interval of its own | `crates/core/src/op.rs`, `Payload::Grant { subject_pk, cred_hash }`; `crates/core/src/policy.rs` takes the window bounds from the credential (`Hlc::new(vc.nbf_ms, 0)`, `Hlc::new(vc.exp_ms, 0)`) | Code inspection |
| Sections 2.3, 3.3 and Appendix A: condition 4 compares only the physical time recorded in the write's HLC with `[nbf, exp)` | `crates/core/src/policy.rs` (`in_time`): both bounds have logical counter 0 and node 0, so the HLC comparison reduces to the physical time | Code inspection |
| Section 3.1: received timestamps do not move the prototype's clock. `Hlc::observed` is called only in the unit test `hlc::tests::tick_and_merge_behave` (`crates/core/src/hlc.rs`, line 110). The command-line write command (`crates/cli/src/commands.rs`, `cmd_write`), the HTTP write path (`crates/cli/src/server/api.rs`, `Hlc::new(now_ms, 0)` from `SystemTime::now()`) and the node binary (`crates/core/src/bin/equack_node.rs`, `tick_local(now_ms)`) take the local system time | Search of all tracked and untracked Rust files for `observed(`, 2026-12-08; unit test `hlc::tests` | Code inspection |
| Section 3.1: a deployment that merged every received value into its clock could push an honest author's later timestamps outside its credential window; the HLC authors ignore out-of-bounds messages | Analytical. Kulkarni et al., University at Buffalo technical report 2014-04, Section 4.1 ("a rule to ignore out of bounds messages") | Analysis, no test |
| Section 3.2: the mistaken-certification example | Policy rationale, not an observed incident | — |
| Sections 3.2 and 6: W1 and W2 apply in the common history; the manufacturer's later status version (SL-M2) has W1, Wc and W2 as parents and turns W1 and W2 to SKIP; Wc applies | `crates/cli/tests/fixtures/jisa_maintenance/labels.tsv` (SL-M2 parents `W1,Wc,W2`); `jisa_maintenance.rs::table1_maintenance_decisions_match_frozen_expectation` (histories `common` and `common+status`) | `jisa-round2-1/tests-maintenance/maintenance_observed.tsv` |
| Section 6: decision stability; causal stability (Baquero, Almeida and Shoker, Definition 5.1) cannot make a prefix of authorization decisions final; a signed write whose causal past contains no grant is skipped in every extension | Analytical; the row above is the witness | Analysis, no test |
| Section 6: a signed beacon alone cannot bound the real time of a write; leases assume hosts without Byzantine clock failures and a known bound on clock drift | Analytical. Gray and Cheriton, SOSP 1989, Section 5 | Analysis, no test |

## Moved to the artifact

The revised Section 4 no longer states these results. They stay in the tagged evidence.

| Result | Test / benchmark | Output |
|---|---|---|
| Hardware and toolchain (Intel Core i7-1355U, 31 GiB, Linux 7.0, Rust 1.85 release builds, no fixed CPU frequency); a fresh process per case after one untimed warm-up | `environment.txt`; `bench_policy_replay --warmup` | `jisa-final-1/environment.txt`; `jisa-final-1/A/` |
| Replay workload checks: 23 control events, 7 of every 16 writes skipped, every decision equal to the expectation built into the workload, the same digests in every trial; DATA-only and single-writer cases | `bench_policy_replay` self-checks; `bench_replay` cross-check for the single-writer chain | `jisa-final-1/A/` |
| 434 bytes per event | `bench_storage --sizes 10000,50000,100000,500000` on the hb-chain workload, FGCS round 1 (mean 434 B, range 431–438 B); event encoding unchanged since | `revision/claims.md` row E10; `revision/evidence/phase3/e10_storage.csv` |
| Configuration variants: with an empty configuration the grant is ignored and all writes are skipped; without the revoke right the revocation is ignored and all writes apply | E3 configuration variants | `jisa-traces-1/e3_outcomes_empty_config.txt`, `e3_outcomes_norevoke_config.txt` |
| A configured REVOKE overrides grants of two issuers and the whole scope | `round2_mode.rs::p1_policy_histories_are_unchanged_by_the_mode` (history 2: REVOKE with scope {hv} overrides grants of two issuers; a *mech* write that sorts first is skipped); E4 policy log (credentials of issuers A and B, REVOKE by issuer C's key with the configured revoke right: 20 of 120 writes skipped) | `jisa-tests-1/core_audit.log`; `jisa-traces-1/e4_outcomes.txt` |
| Mutation catalogue: each of seven mutations of the conflict rules makes at least one trust test fail | `revision_round2/tools/mutation_check_trust.sh` (run with `CARGO_TARGET_DIR=/tmp/equack-jisa-target`); unmodified control run passes; `trustview.rs` restored (sha256 `d3b9ba3e…`), source ID unchanged before and after | `jisa-mutation-1/summary.tsv`, `summary.txt`; same detecting tests as round 2 (`revision_round2/evidence/phase2/mutation_check/summary.tsv`) |
| Legacy-mode stress: one state digest in 100 delivery orders of a 10,000-event DATA-only log of 8 authors | E1 (`replay_permute --scenario concurrent --ops 10000 --peers 8 --trials 100 --seed 42`, explicit legacy-compat configuration for the DATA-only workload) | `jisa-traces-1/e1_convergence.txt` |
| Duplicate events collapse into one, because an event's identifier is a hash of its content | `bench_adversarial` (duplicate op_id, Part D); `crates/net/tests/duplicate_storm.rs` | `jisa-final-1/D/adversarial.csv` |
| Entry-point inventory: the library and command-line replay paths, including the deprecated continuation API, all perform full replay | `fgcs_regressions.rs::t7_reconciliation_is_full_replay_through_every_public_path`, `::t7_audit_paths_record_full_replay_decisions` (see Agreement) | `jisa-tests-1/fgcs_regressions_traces.log` |
| Command-line audit lifecycle: a run verifies, becomes stale after a late REVOKE merges, a new run verifies, and a changed signed field fails chain verification | `crates/cli/tests/fgcs_cli.rs`; E7 transcript | `jisa-tests-1/cli_audit.log`; `jisa-traces-1/e7_audit_lifecycle.txt` |
| Partition inventory, formerly Table 3: 607, 506 and 907 events; 401 messages (169 KiB) during the partition and 1,001 messages (421 KiB) at healing | `bench_sync` | `jisa-final-1/B/partition_summary.csv`, `partition_transfer.csv` |
| Backdating trace details: the subject writes three times, the REVOKE cites the last of these writes, 20 more writes build on that write, and 5 of them are stamped before the subject's first write | `jisa_attacks.rs::backdated_writes_after_revocation_are_removed` | `jisa-tests-1/jisa_attacks.log` |
| Random-history generator: 30 events after a fixed setup; three subjects; grants by two administrators and by a key without rights; revocations by the operator and by a key without rights; writes to two fields with different tags; one or two parents per event, usually among the four most recent | `jisa_attacks.rs::random_shape` | — |
| Unknown-issuer evidence: 10 of 10 dependent writes denied. Not cited as evidence for the unknown-issuer rule, because the benchmark's grant is signed by a key without the grant right and the writes have not seen the grant, so other conditions also deny them; the focused test `vc_policy_tests.rs::vc_unknown_issuer_denies` uses the older position-based helpers (`policy::build_auth_epochs_with`, `is_permitted_at_pos`), not the v4 replay path | `bench_adversarial.rs` (`scenario_forged_grant_unknown_issuer`, Part D); `vc_policy_tests.rs::vc_unknown_issuer_denies` | `jisa-final-1/D/adversarial.csv`; `jisa-tests-1/workspace.log` |
| Earlier-version comparison, no longer cited: in a round-2 run of the partition benchmark under rules v3, the order-based variant kept the 50 writes stamped before the REVOKE (650 applied, 250 skipped). This run used a different frozen source (`a50cd59f…`) | `bench_sync`, round 2 | `revision_round2/evidence/r2-final-1/B/partition_summary.csv` |

## Where the earlier Table 2 rows are now

The tagged copy of this file (`jisa-submission`) maps the 18 rows of the earlier Table 2. Each row's evidence is listed above under its new place.

| Earlier row | Now |
|---|---|
| Backdate writes after a revocation | Table 2, *Revocation safety* |
| Re-grant concurrently with a REVOKE, stamped far in the future | Table 2, *Revocation safety* |
| Write before the grant arrives, stamped after it | Table 2, *Explicit grant required* |
| Choose the timestamps of grants, revocations, and writes, inside credential windows | Section 4.2, timestamp comparison |
| Keep writing while the REVOKE is delayed | Section 4.2, simulated partition |
| Write after expiry with a timestamp inside the window | Section 4.4 |
| Self-grant, or re-grant without the grant right | Table 2, *Authority binding* |
| Revoke another subject's access | Table 2, *Authority binding* |
| Forge trust evidence | Table 2, *Authority binding* |
| Grant a credential of an unknown issuer | Table 2, *Explicit grant required* (design rule); benchmark under "Moved to the artifact" |
| Reorder, delay, or duplicate events | Table 2, *Agreement* (policy logs); legacy-mode stress and duplicates under "Moved to the artifact" |
| Modify an event in transit or in storage | Table 2, *Agreement* |
| Alter, delete, insert, or reorder audit records | Table 2, *Accountability* |
| Present a run recorded on other evidence as current | Table 2, *Accountability* |
| Truncate the audit log after the pinned head | Section 4.4 |
| Flood the store with signed events, or with events whose parents never arrive | Section 4.4 |
| Steer a trust conflict that an erring administrator created | Section 4.4 |
| Misuse a configured key | Section 2.2 (configured keys are trusted); no longer in Section 4 |
