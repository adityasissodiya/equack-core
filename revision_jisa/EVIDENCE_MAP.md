# Evidence map: EQuack paper (JISA version), Section 4

This file maps the claims in Section 4 of the paper *EQuack: Deterministic Replay for Eventually Consistent Access Control* (JISA version, December 2026) to the test or benchmark that checks each claim and to the file that holds the run output.

Table and section numbers follow the revised Section 4: 4.1 Method; 4.2 Security Results, with Table 2 (findings by property) and two results after it (timestamp comparison, simulated partition); 4.3 Limits; 4.4 Replay and Audit Costs, with Table 3 (replay times). The copy of this file at tag `jisa-submission` maps the earlier Section 4, whose Table 2 listed 18 attack vectors. The last section of this file shows where each of those rows is now. Details that the revision moved out of the paper are listed under "Moved to the artifact".

All runs use frozen source `032364a45b8a2ba0001894fc78fd1095337def87ec9b91b783b6db2533e4444b` (manifest v3, frozen 2026-11-25T10:56:17Z, replay rules `equack-replay-v4`), unless a row says otherwise. To check that a checkout holds this source, run `bash revision_jisa/tools/source_manifest.sh --id` in it; it must print this ID.

Evidence folders (under `revision_jisa/evidence/`):
- `jisa-tests-1/`: test suites and attack traces. `jisa_attacks.log` holds the `EVIDENCE` lines of the attack traces. `attack_evidence.txt` is empty; earlier versions of this map pointed to it by mistake.
- `jisa-traces-1/`: correctness traces (delivery orders, policy logs, partition simulator, audit lifecycle), compared with round 2
- `jisa-final-1/`: measurements, Parts A–D; `summary/` holds the aggregated tables
- `jisa-mutation-1/`: trust-rule mutation check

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

### Default deny

| Finding in the paper | Test | Output |
|---|---|---|
| A write that has not seen its grant is denied, although stamped after the grant; a later write that has seen the grant applies | `jisa_attacks.rs::writes_made_before_the_grant_was_seen_are_denied` | `jisa-tests-1/jisa_attacks.log` |
| Design rule: a grant that cites a credential of an unknown issuer covers no write | Stated as a design rule (Section 2.3, *Default deny*; credential verification against the TrustView, `crates/core/src/trustview.rs`). The paper does not cite a test for it; see "Unknown-issuer evidence" under "Moved to the artifact" | — |

### Revocation safety

| Finding in the paper | Test | Output |
|---|---|---|
| 20 writes backdated to before a REVOKE that has not seen them are skipped; the 3 writes it has seen keep their effect; the order-based variant applies all 20 | `jisa_attacks.rs::backdated_writes_after_revocation_are_removed` | `jisa-tests-1/jisa_attacks.log`, line 44 (`EVIDENCE backdating: v4 removes 20/20 backdated writes; v3 applied 20/20`) |
| A re-grant stamped far in the future by a key with the grant right that has not seen the REVOKE does not restore access; a re-grant that has seen the REVOKE does; the order-based variant lets the future-dated re-grant restore access | `jisa_attacks.rs::concurrent_future_dated_regrant_does_not_reopen`; `vc_policy_tests.rs::concurrent_fresh_regrant_does_not_override_revoke`, `::causal_fresh_regrant_after_revoke_reopens`; `fgcs_regressions.rs::t1_concurrent_grant_revoke_revocation_wins` | `jisa-tests-1/jisa_attacks.log`, `workspace.log`, `fgcs_regressions_traces.log` |
| Scope: the results concern writes that rely on overridden grants; a separate covering grant can still authorize a write | Theorem 4 (Revocation safety, Appendix A); the re-grant that has seen the REVOKE (row above) is one such grant | — |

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

## Section 4.2: timestamp comparison

| Claim | Test | Output |
|---|---|---|
| 500 generated histories, each built with three timestamp assignments (increasing, random, decreasing in creation order); 9,069 write decisions per assignment (1,173 applied); the same decisions under all three assignments; equal to the reference gate (`reference_v4`) in every history; under the order-based variant (`reference_v3`), reassigning timestamps changed decisions in 482 of the 500 histories | `jisa_attacks.rs::random_histories_match_reference_and_ignore_timestamps_full` (marked `#[ignore]`, run with `--include-ignored`; seed `0x5eed_1234_abcd_0001`); a 40-history version runs in the default suite | `jisa-tests-1/jisa_attacks.log`, line 50 (`EVIDENCE random: 500 histories, ...`); the 40-history run is line 48 |
| Trust evidence and credential-window membership stay fixed: the setup events (one issuer key, three credentials) keep their timestamps, and every assigned timestamp lies inside the window `[NBF, EXP) = [1,000, 10^12)` | `jisa_attacks.rs` (`NBF`, `EXP`, `fn build`, `fn random_histories`) | — |

The same log line also reports `(1889 decisions)`. For each history the test counts the decisions that change under the random assignment and under the decreasing assignment, both relative to creation order, and keeps the larger of the two counts (`jisa_attacks.rs`, lines 660–667). 1,889 is the sum of these per-history maxima. It is not a sum over both reassignments, as the earlier version of the paper and of this map said. The revised paper does not cite this number.

## Section 4.2: simulated partition

| Claim | Test | Output |
|---|---|---|
| Three replicas in one process; a shared prefix with 200 writes; the operator revokes U at one replica, another subject writes 400 times at a second, and U writes 300 times at the isolated third replica, 50 of them with timestamps before the REVOKE | `crates/core/src/bin/bench_sync.rs` (Part B; workload in the file header, `U_EARLY = 50`) | `jisa-final-1/B/` |
| During the partition, the isolated replica provisionally applies all 300 writes (506 events, 500 writes applied, none skipped) | `bench_sync` | `jisa-final-1/B/partition_views.csv` (stage `partition`, node C) |
| After reconciliation, every replica skips the 300 writes and applies the other 600, with the same state and decision digests in all three delivery orders (forward, reverse, shuffled) | `bench_sync` | `jisa-final-1/B/partition_views.csv` (stage `healed`), `partition_summary.csv` |

## Section 4.3 (limits)

| Claim | Test | Output |
|---|---|---|
| Expiry: a write made after expiry and stamped inside the window is applied, and is skipped once a REVOKE issued at expiry is present | `jisa_attacks.rs::expiry_is_only_as_strong_as_author_clocks` | `jisa-tests-1/jisa_attacks.log` |
| Status-list revocation: grants citing the revoked credential cover no write, which can affect earlier writes | `jisa_attacks.rs::status_revocation_removes_every_write_of_the_credential` | `jisa-tests-1/jisa_attacks.log` |
| No availability guarantee against flooding | Design fact; no test. The store admits every validly signed event (`crates/store/src/lib.rs`), and pending events are never evicted | — |
| Audit verification covers only the prefix up to a pinned head; rechecking an earlier run needs its original replay inputs | Scope of Theorem 6 (Audit integrity); the audit chain does not keep event sets; no test | — |
| Accidental trust conflicts: the replay order decides which event wins, and author timestamps can affect that order; the trust-selection tests do not exercise timestamp steering | Conflict rules in `crates/core/src/trustview.rs` (Appendix B); `round2_trust.rs` tests selection across delivery orders only | `jisa-tests-1/core_audit.log` |

## Section 4.4 (replay and audit costs)

| Claim | Benchmark | Output |
|---|---|---|
| Table 3: median full replay with access checks, five trials: chain 372 and 3,695 ms, branches 390 and 8,168 ms at 10,000 and 100,000 writes; the timer covers one replay call on an event graph that is already built and loaded | `crates/core/src/bin/bench_policy_replay.rs` (Part A; timer boundary in the file header) | `jisa-final-1/A/policy-chain-*.log`, `policy-dag8-*.log`; `jisa-final-1/summary/A_cases.csv` |
| About 10× (chain) and 21× (branches) from 10,000 to 100,000 writes | Ratios of the medians above | `jisa-final-1/summary/A_cases.csv` |
| Peak process memory about 175 MiB at 100,000 writes in both shapes, including the decoded history and its graph | `bench_policy_replay` (peak RSS per trial: 179,248 and 180,184 KiB at most) | same logs; `A_cases.csv` |
| Persistent audit: 1,024-write chain, median 38.6 ms with auditing disabled and 902.1 ms audited; 1,027 records per run, 433,179 segment bytes (about 423 KiB); the writer writes, flushes, syncs (`sync_data`) and rewrites its index for each record | `crates/store/src/bin/bench_audit_cost.rs` (Part C) | `jisa-final-1/C/`; `jisa-final-1/summary/C_audit.csv`; `summary/summary.md` (Part C) |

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
| Write before the grant arrives, stamped after it | Table 2, *Default deny* |
| Choose the timestamps of grants, revocations, and writes, inside credential windows | Section 4.2, timestamp comparison |
| Keep writing while the REVOKE is delayed | Section 4.2, simulated partition |
| Write after expiry with a timestamp inside the window | Section 4.3 |
| Self-grant, or re-grant without the grant right | Table 2, *Authority binding* |
| Revoke another subject's access | Table 2, *Authority binding* |
| Forge trust evidence | Table 2, *Authority binding* |
| Grant a credential of an unknown issuer | Table 2, *Default deny* (design rule); benchmark under "Moved to the artifact" |
| Reorder, delay, or duplicate events | Table 2, *Agreement* (policy logs); legacy-mode stress and duplicates under "Moved to the artifact" |
| Modify an event in transit or in storage | Table 2, *Agreement* |
| Alter, delete, insert, or reorder audit records | Table 2, *Accountability* |
| Present a run recorded on other evidence as current | Table 2, *Accountability* |
| Truncate the audit log after the pinned head | Section 4.3 |
| Flood the store with signed events, or with events whose parents never arrive | Section 4.3 |
| Steer a trust conflict that an erring administrator created | Section 4.3 |
| Misuse a configured key | Section 2.2 (configured keys are trusted); no longer in Section 4 |
