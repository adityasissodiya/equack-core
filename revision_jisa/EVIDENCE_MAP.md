# Evidence map: EQuack paper (JISA version), Section 4

This file maps the claims in Section 4 of the paper *EQuack: Deterministic Replay for Eventually Consistent Access Control* (JISA version, December 2026) to the test or benchmark that checks each claim and to the file that holds the run output. Table and section numbers are those of that version.

All runs use frozen source `032364a45b8a2ba0001894fc78fd1095337def87ec9b91b783b6db2533e4444b` (manifest v3, frozen 2026-11-25T10:56:17Z, replay rules `equack-replay-v4`), unless a row says otherwise. To check that a checkout holds this source, run `bash revision_jisa/tools/source_manifest.sh --id` in it; it must print this ID.

Evidence folders (under `revision_jisa/evidence/`):
- `jisa-tests-1/`: test suites, attack traces, `attack_evidence.txt`
- `jisa-traces-1/`: correctness traces (delivery orders, policy logs, partition simulator, audit lifecycle), compared with round 2
- `jisa-final-1/`: measurements, Parts A–D
- `jisa-mutation-1/`: trust-rule mutation check

## Table 2 (attack vectors)

Rows in the order of Table 2.

| Row | Claim in the paper | Test / benchmark | Output |
|---|---|---|---|
| Backdate writes after a revocation | 20 of 20 backdated writes removed; the 3 writes the REVOKE had seen stay; order-based variant applies 20 of 20 | `crates/core/tests/jisa_attacks.rs::backdated_writes_after_revocation_are_removed` | `jisa-tests-1/attack_evidence.txt` (line `EVIDENCE backdating`), `jisa_attacks.log` |
| Re-grant concurrently with a REVOKE, stamped far in the future | Writes under the concurrent re-grant removed; a re-grant that has seen the REVOKE reopens; order-based variant reopens | `jisa_attacks.rs::concurrent_future_dated_regrant_does_not_reopen`; `vc_policy_tests.rs::concurrent_fresh_regrant_does_not_override_revoke`, `::causal_fresh_regrant_after_revoke_reopens`; `fgcs_regressions.rs::t1_concurrent_grant_revoke_revocation_wins` | `jisa-tests-1/jisa_attacks.log`, `workspace.log`, `fgcs_regressions_traces.log` |
| Write before the grant arrives, stamped after it | Write denied; a later write that has seen the grant applies | `jisa_attacks.rs::writes_made_before_the_grant_was_seen_are_denied` | `jisa-tests-1/jisa_attacks.log` |
| Choose the timestamps of grants, revocations, and writes, inside credential windows | 500 random histories × 3 timestamp assignments; 9,069 DATA decisions (1,173 applied); no decision changed; equal to the reference; order-based variant changed 482 histories (1,889 decision changes, summed over the random and reverse assignments relative to creation order) | `jisa_attacks.rs::random_histories_match_reference_and_ignore_timestamps_full` (seed `0x5eed_1234_abcd_0001`); 40-history version runs in the default suite | `jisa-tests-1/attack_evidence.txt` (line `EVIDENCE random: 500 histories`) |
| Keep writing while the REVOKE is delayed | All 300 offline writes removed after healing, 50 stamped before the REVOKE | `crates/core/src/bin/bench_sync.rs` (Part B) | `jisa-final-1/B/partition_summary.csv`, `partition_views.csv` |
| Write after expiry with a timestamp inside the window | Write applied; removed once a REVOKE issued at expiry exists | `jisa_attacks.rs::expiry_is_only_as_strong_as_author_clocks` | `jisa-tests-1/jisa_attacks.log` |
| Self-grant, or re-grant without the grant right | Re-grants by the subject and by a key without rights ignored; a credential holder cannot grant to another key; forged grant signature ignored | `fgcs_regressions.rs::t3_regrant_requires_grant_right`, `::forged_grant_signature_is_ignored` | `jisa-tests-1/fgcs_regressions_traces.log` |
| Revoke another subject's access | REVOKEs by an outsider, another issuer's key, a forged author, and the subject ignored | `fgcs_regressions.rs::t4_revoke_requires_authenticated_authorized_author` | same |
| Forge trust evidence | Issuer-key registration, self-certified administrator and foreign status list rejected; list acts only on its own issuer | `fgcs_regressions.rs::t5_status_lists_issuer_scoped_and_authenticated`, `::t6_unauthorized_trust_registration_rejected` | same |
| Grant a credential of an unknown issuer | 10 of 10 dependent writes denied | `crates/core/src/bin/bench_adversarial.rs` (forged-grant scenario, Part D); `vc_policy_tests.rs::vc_unknown_issuer_denies` | `jisa-final-1/D/adversarial.csv` |
| Reorder, delay, or duplicate events | One digest in 100 delivery orders of 10,000 events; in 10 orders of each of two policy logs; in 3 orders after the partition; duplicates collapse | `experiments/replay_permute` (E1, E3, E4 traces); `bench_sync` (Part B); `bench_adversarial` (duplicate op_id); `crates/net/tests/duplicate_storm.rs` | `jisa-traces-1/e1_convergence.txt`, `e3_outcomes.txt`, `e4_outcomes.txt`; `jisa-final-1/B/partition_summary.csv`; `jisa-final-1/D/adversarial.csv` |
| Modify an event in transit or in storage | A changed payload fails the identifier and signature checks | `bench_adversarial.rs` (tampered op, Part D); `crates/store/tests/m5_store.rs::integrity_scan_detects_corruption` | `jisa-final-1/D/adversarial.csv`; `jisa-tests-1/store_audit.log` |
| Alter, delete, insert, or reorder audit records | Bit flip, deletion and exchange of two records rejected with a pinned head; no trace covers insertion, which the hash chain detects (Section 3.4) | `crates/store/tests/audit_chain.rs::pinned_head_detects_bitflip`, `::pinned_head_detects_deletion`, `::pinned_head_detects_reorder` | `jisa-tests-1/store_audit.log` |
| Present a run recorded on other evidence as current | Stale, incomplete (no RunEnd) and mismatch distinguished | `crates/store/tests/audit_runs.rs::record_verify_merge_stale_rerecord_verify`, `::incomplete_trailing_run_is_reported`, `::wrong_decisions_for_current_history_are_a_mismatch`; E7 lifecycle transcript | `jisa-tests-1/store_audit.log`; `jisa-traces-1/e7_audit_lifecycle.txt` |
| Truncate the audit log after the pinned head | Not prevented beyond the pinned head | Residual risk; no test (follows from the scope of Theorem 6, Audit integrity) | — |
| Flood the store with signed events, or with events whose parents never arrive | Not prevented; replay skips unauthorized events | Residual risk; store admits every validly signed event (`crates/store/src/lib.rs`), pending events are never evicted | — |
| Steer a trust conflict that an erring administrator created | Not prevented; the replay order decides the conflict (Section 3.2) | Residual risk; no test. The conflict rules are in `crates/core/src/trustview.rs` (Appendix B); `crates/core/tests/round2_trust.rs` tests them (Section 4.5 below) | — |
| Misuse a configured key | Not prevented; outside the attacker model | Section 2.2: configured keys are trusted; no test | — |

## Section 4.3 (timestamps and parents)

| Claim | Test | Output |
|---|---|---|
| Backdating: 3 writes, REVOKE cites the last, 20 more from the old frontier, 5 predate the first write | `jisa_attacks.rs::backdated_writes_after_revocation_are_removed` | `attack_evidence.txt` |
| Random histories: 30 events after a fixed setup; three subjects; grants by two administrators and by a key without rights; revocations by the operator and by a key without rights; writes to two fields with different tags; timestamps in creation order, random, reverse | `jisa_attacks.rs::random_histories` (generator) | `attack_evidence.txt` |
| Status-list revocation removes earlier honest writes | `jisa_attacks.rs::status_revocation_removes_every_write_of_the_credential` | `jisa_attacks.log` |

## Section 4.4 (network and partition attacks)

| Claim | Test | Output |
|---|---|---|
| 100 delivery orders of a 10,000-event log of 8 authors: one digest | E1 (`replay_permute --scenario concurrent --ops 10000 --peers 8 --trials 100 --seed 42`, explicit legacy-compat config for the DATA-only workload) | `jisa-traces-1/e1_convergence.txt` |
| Two policy logs (credentials from one and from two issuers): one digest each in 10 orders; revoked subject's writes after the REVOKE removed (500 of 1,000; 20 of 120) | E3/E4 (`make_policy_logs e3/e4`, `replay_permute <log> --trials 10 --seed 42`) | `jisa-traces-1/e3_outcomes.txt`, `e4_outcomes.txt` |
| Partition table (607/506/907 events; 600/500/600 applied; 300 skipped; messages and bytes) | `bench_sync` | `jisa-final-1/B/partition_summary.csv`, `partition_views.csv`, `partition_transfer.csv` |
| Order-based variant keeps the 50 writes stamped before the REVOKE | Round-2 run of the same benchmark under rules v3: 650 applied, 250 skipped | `revision_round2/evidence/r2-final-1/B/partition_summary.csv` (frozen source `a50cd59f…`) |

## Section 4.5 (attacks on authority, trust evidence, and audit)

| Claim | Test | Output |
|---|---|---|
| Configured REVOKE removes the subject's writes across issuers and for the whole scope | `crates/core/tests/round2_mode.rs::p1_policy_histories_are_unchanged_by_the_mode` (history 2: REVOKE with scope {hv} overrides grants of two issuers; a *mech* write that sorts first is removed); E4 policy log (credentials of issuers A and B, REVOKE by issuer C's key with the configured revoke right: 20 of 120 writes removed) | `jisa-tests-1/core_audit.log`; `jisa-traces-1/e4_outcomes.txt` |
| Empty configuration: grant ignored, all writes skipped; no revoke right: revocation ignored, all writes apply | E3 configuration variants | `jisa-traces-1/e3_outcomes_empty_config.txt`, `e3_outcomes_norevoke_config.txt` |
| Eight trust tests, eight insertion orders each | `crates/core/tests/round2_trust.rs` (8 tests, `PERMUTATIONS = 8`) | `jisa-tests-1/core_audit.log` |
| Seven mutations of the conflict rules each fail at least one trust test | `revision_round2/tools/mutation_check_trust.sh` (run with `CARGO_TARGET_DIR=/tmp/equack-jisa-target`); unmodified control run passes; `trustview.rs` restored (sha256 `d3b9ba3e…`), source ID unchanged before and after | `jisa-mutation-1/summary.tsv`, `summary.txt`; same detecting tests as round 2 (`revision_round2/evidence/phase2/mutation_check/summary.tsv`) |
| Checkpoints: every public replay path returns the full-replay digest | `fgcs_regressions.rs::t7_reconciliation_is_full_replay_through_every_public_path`, `::t7_audit_paths_record_full_replay_decisions`; `m5_store.rs::checkpoint_parity_matches_full_replay` | `jisa-tests-1/fgcs_regressions_traces.log`, `store_audit.log` |
| CLI audit lifecycle (verify, stale after a late REVOKE, new run verifies, changed field fails) | `crates/cli/tests/fgcs_cli.rs`; E7 transcript | `jisa-tests-1/cli_audit.log`; `jisa-traces-1/e7_audit_lifecycle.txt` |

## Section 4.7 (cost of the defenses)

| Claim | Benchmark | Output |
|---|---|---|
| Replay table (10k/100k writes, chain and branches; DATA-only; single writer) | `bench_policy_replay` (Part A), `bench_replay` cross-check for the single-writer chain | `jisa-final-1/A/` |
| Every decision matched the oracle; trials of a case produced the same digests | `bench_policy_replay` self-checks | `jisa-final-1/A/` |
| Persistent audit cost | `bench_audit_cost` (Part C) | `jisa-final-1/C/` |
| 434 bytes per event | `bench_storage --sizes 10000,50000,100000,500000` on the hb-chain workload, FGCS round 1 (mean 434 B, range 431–438 B); event encoding unchanged since | `revision/claims.md` row E10; `revision/evidence/phase3/e10_storage.csv` |
| Hardware and toolchain | `environment.txt` | `jisa-final-1/environment.txt` |
