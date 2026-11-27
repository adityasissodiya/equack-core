# Claims ledger (round 2)

This ledger maps each reported number and claim to the following:

- the final source, configuration and workload;
- the raw evidence and its aggregation;
- the manuscript location.

The round-1 ledger `revision/claims.md` is kept unchanged as history. Every
round-1 result is marked **retained**, **replaced**, **removed** or **not
rerun**.

**Manuscript location.** Locations below were written against the old
repository manuscript (`ad4ea21a…`). The final round-2 manuscript
(`equack.tex` `539ebf8a…`, 2026-11-22) is mapped in the table that follows.
Every changed statement and number is also in `manuscript/LEDGER.md`.

### Final manuscript locations (confirmed 2026-11-22)

| Claim | Final location |
| --- | --- |
| E1 (explicit legacy configuration; enforced default denies all) | §4.2 "Delivery-order independence (E1)"; Table 6 |
| E2–E7 | §4.2, Table 7 (E6); unchanged text, except E6 now has the trust-rule tests (R2-T) |
| Rerun statement for E1–E7 and E8 scenario 1 | §4.1, second paragraph |
| E8 scenario 1 (retained) and scenario 2 (replaced by R2-B) | §4.2 "Three-node sync with partition (E8)", Table 8 |
| E9 (DATA-only baseline; 10K and 100K remeasured) | §4.3 "Replay scaling (E9)", Table 9 |
| E10, E11 (not rerun) | §4.3, Tables 10–11 (old Figure 8 removed; it duplicated these tables) |
| R2-A (enforced replay) | §4.3 "Enforced replay (E12)", Table 12; workload in §4.1 and Tables 4 and 6; summary in the Abstract, Discussion and Conclusion |
| R2-B (partition) | E8 above |
| R2-C (audit cost and cadence) | §4.3 "Persistent audit cost (E13)"; cadence also in §3.5 and §4.4; Abstract, Conclusion |
| R2-M (mode contract, digest binding) | §3.4 (contract); §3.6 gate definition and Theorem 3; §3.5 and §3.6 RunStart (digest covers the mode) |
| R2-T (trust rules K1–K3, S1–S4, F1) | §3.2, "Fixed rules over the canonical order…" paragraph (F1 in "First, the snapshot…"); tests in §4.2 E6 |
| Invalidated statements (lines ~564, ~708 of the old manuscript) | Replaced; see `manuscript/LEDGER.md` A1–A3 |

## Common provenance

| Item | Value |
| --- | --- |
| Source | Manifest scheme v2. Source identifier `a50cd59fb5e6b37c7bc55b83abeac59b5a1814f124dfd6f4944fc2d7511c315c` (frozen 2026-11-21, `evidence/FROZEN_SOURCE_ID`; manifest `evidence/source_manifest_v2_frozen.txt`, 132 files). Git HEAD `999571a` plus the uncommitted worktree (`patches/`). |
| Source checks | `r2-final-1` checked the identifier before the build, after the build and at the end (`run_experiments.sh`). `r2-traces-1` checked it at the start and the end (`source_check.txt`). |
| Platform | Intel Core i7-1355U, Linux 6.17.0-1033-oem x86_64, rustc 1.85.0, release profile. Governor `powersave`, EPP `balance_performance`, turbo on, frequency not fixed. Run directory on ext4, NVMe WD PC SN740 (`r2-final-1/environment.txt`). |
| Measurement command | `CARGO_TARGET_DIR=<outside> EQUACK_R2_FIXTURE_ROOT=<outside> bash revision_round2/tools/run_experiments.sh r2-final-1`. Serial, 17 min 34 s wall time, 2026-11-21. Declared configuration: `tools/experiments.conf` (copied to `r2-final-1/experiments.conf`). |
| Trace command | `CARGO_TARGET_DIR=<outside> bash revision_round2/tools/run_traces.sh r2-traces-1` (2026-11-21) |
| Aggregation | `tools/aggregate_r2.py` (Python standard library, `python3 -I`) → `r2-final-1/summary/{A_cases,A_ratios,B_partition,C_audit}.csv`, `summary.md`. Trace comparison: inline in `run_traces.sh` → `r2-traces-1/comparison.tsv`. |
| Pilots (not final) | `evidence/pilot-p1`, `evidence/pilot-p2` (marked PILOT) |

Paths below are relative to `revision_round2/evidence/` unless they start
with `revision/`.

## A. Round-1 results (manuscript E1–E11)

Round-1 evidence: `revision/evidence/phase3/`, source v1 `0e114f64…e461`.
Round-2 trace evidence: `r2-traces-1/`. Its comparison table has no
DIFFERS row.

| ID | Round-1 claim | Round-2 status | Round-2 evidence | Manuscript location | Required text change |
| --- | --- | --- | --- | --- | --- |
| E1 | 100/100 delivery orders, digest `cbab89ee…f493b2`, 10,000 DATA applied, "compatibility mode" | **Retained.** Same digest, decisions and 100/100 orders under an explicit `mode = "legacy-compat"` configuration (digest `d1101429…`). New: under the enforced default without a configuration, all 10,000 DATA are `deny_wins` (digest `932a8a58…`). | `r2-traces-1/e1_convergence.txt`, `e1_default_enforced.txt`, `e1-legacy.authority.toml` | §`subsec:correctness`, E1 paragraph; `tab:workloads` | "The log has no GRANT or REVOKE event, so replay runs in compatibility mode" no longer holds. Replace with: the DATA-only log is replayed under the explicit legacy-compat configuration; the enforced default would deny all writes. |
| E2 | 127-event fixture, digest `4ea9684a…bdc2b9` | **Retained.** `cross_platform_determinism` passes on the frozen source and asserts the constant. | `r2-traces-1/e2_fixture_test.txt`; `phase7/full/` | E2 paragraph | none |
| E3 | 1,004 events; 500 applied, 500 `revoked_cred`; digest `8da8b49e…633fbf`; 10 orders. Empty configuration: 1,000 skipped. No revoke right: 1,000 applied. | **Retained.** All three digests and decision counts identical. Configuration digests changed because the V2 domain binds the mode: pinned `08ff1413…` → `ea375354…`; empty `03218a65…` → `9be7ad79…`; no-revoke `0ae8f461…` → `be8e0b1e…`. | `r2-traces-1/e3_*.txt` | E3 paragraph | none (the manuscript prints no configuration digest) |
| E4 | 128 events; 100 applied, 20 skipped; digest `f2fbb024…03c2b2`; 10 orders | **Retained.** Configuration digest `99974581…` → `102a6ec7…`. | `r2-traces-1/e4_outcomes.txt` | E4 paragraph | none |
| E5 | A 50, B 60, merged 50/10; digest `f411e964…`; A+B = B+A | **Retained.** All rows identical. Configuration digest `e31b3cc7…` → `250cd54b…`. | `r2-traces-1/e5_partition.csv` | E5 paragraph | none |
| E6 | 11 library tests (1 ignored) and 2 CLI tests pass; 35 TRACE lines | **Retained.** Same results; the 35 TRACE lines are identical in content and order. | `r2-traces-1/e6_regressions_core.txt`, `e6_e7_cli_tests.txt` | E6 paragraph, `tab:regressions` | Typo in the manuscript: "2 CLI tests tests pass" |
| E7 | 6 chain + 6 run tests pass; lifecycle exit codes 0 0 0 0 2 0 0 1 1 | **Retained.** Same tests and exit codes. The transcript differs only by the printed mode line, the configuration digest (`0f42758c…` → `714153fa…`) and `rules=equack-replay-v2` → `v3`. Event-set and state digests are identical. | `r2-traces-1/e7_audit_store_tests.txt`, `e7_audit_lifecycle.txt` | E7 paragraph | none |
| E8 scenario 1 | No partition: 3,000 events, 2,589,940 B, 6,000 msgs, 12 ms, replay 369 ms | **Retained** (rerun in `bench_sync`, explicit legacy-compat): 3,000 events, 2,589,940 B, 6,000 msgs, digest prefix `5e82f902fe0ca3a8`, 12 ms exchange, 371 ms replay of three replicas. | `r2-final-1/B/no_partition.csv`, `B.log` | E8 paragraph, `tab:e12-sync` row 1 | "no control events, so replay runs in compatibility mode" → explicit legacy-compat |
| E8 scenario 2 | Partition + heal: 7 ms, 1.3 MiB, 3,201 msgs, 362 ms; "a REVOKE but no GRANT, so replay skips every DATA event" | **Replaced** by Part B (valid grants, see R2-B). The round-1 scenario showed transfer only, with no authorization outcome. | `r2-final-1/B/` | E8 paragraph, `tab:e12-sync` row 2 | Replace the second scenario and the sentence "E5 covers enforcement". |
| E9 | hb-chain 10K–500K, 5 trials: 405 ± 1 … 20,715 ± 20 ms; slope 41.5 µs/event; ≈24,000 events/s | **Retained, partly re-measured.** 10K and 100K were measured on the frozen source with `bench_policy_replay`. The workload is identical: digest equal to `bench_replay`, checked by the run. Medians are 404.9 ms (round 1: 405 ± 1) and 4,083.1 ms (round 1: 4,089 ± 2). The 20K, 50K, 250K and 500K sizes were **not rerun**. | `r2-final-1/A/hb-chain-chain-*/trials.csv`, `A/bench_replay_crosscheck_*.csv` | §`subsec:performance`, `tab:e6-replay`, `fig:eval-replay-cost` | "replay runs in compatibility mode" → explicit legacy-compat. State that E9 is the DATA-only baseline and that R2-A measures enforcement. |
| E10 | CBOR log 431–438 B/event; store 792–1,165 B/event; checkpoint 118–130 B | **Not rerun.** `bench_storage` changed only to call the explicit legacy mode (`replay_full_with_config(&dag, legacy_compat())`), which keeps the materialized checkpoint. The store library is unchanged in round 2. | — (round-1 values stand) | `tab:e8-storage` | none required. (Part B's about 430 B per event message is of the same magnitude, but for a different workload.) |
| E11 | Peak RSS 31/131/422 MiB at 20K/100K/250K (`bench_memory`) | **Not rerun.** R2-A reports RSS with a different definition, so the values are not comparable: hb-chain 100K gives 167,852 KiB (164 MiB) against round-1's 131 MiB. | `r2-final-1/A/*/trials.csv` | `tab:e9-memory`, `fig:eval-replay-cost` | Do not mix the two definitions in one table. |

How the RSS definitions differ:

- `bench_memory` reads VmHWM once. That covers generating the log in
  memory, building the DAG and one replay.
- `bench_policy_replay` resets VmHWM before each trial. Its value includes
  the decoded fixture and DAG (about 145 MB at 100K) and the heap retained
  after the validation and warm-up replays.

### Manuscript statements invalidated by the round-2 code change

These describe the removed implicit compatibility mode (Phase 1:
enforced by default, explicit legacy opt-in).

| Location | Current text | Status |
| --- | --- | --- |
| §`subsec:policy` (line ~564) | "As a compatibility mode, replay applies the gate only if the event set contains at least one GRANT or REVOKE event. Without such events, every DATA event with a valid signature applies." | **Must change.** The gate always applies in the default mode. Legacy behaviour exists only under an explicit `mode = "legacy-compat"` configuration, outside the credential-enforcement guarantee (`semantics.md` §1). |
| §`subsec:formal-model` (line ~708) | "If the event set contains no GRANT and no REVOKE event, replay uses Gate(e) := true (compatibility mode)." | **Must change.** Gate(e) := true only in the legacy-compat mode. The theorems' gate is the enforced gate. |
| E1, E8, E9 paragraphs | "compatibility mode" | see the table above |
| Audit description (§`subsec:audit`) | The audit context binds event set, configuration and rules | **Extend.** The configuration digest (domain `ECAC_AUTHORITY_V2`) binds the mode. The rules version is `equack-replay-v3`. |

## B. New round-2 results

### R2-A Authorization-enabled replay cost (Part A)

- **Workload.** Seed 42, generated by `gen_policy_fixture`. The `policy`
  kind runs enforced. The `data-only` kind has the same DATA under explicit
  legacy-compat. The `hb-chain` kind is bench_replay's workload.
- **Shapes.** Chain and DAG8, at 10,000 and 100,000 DATA. The policy kind
  adds 23 control events.
- **Trials.** 5 timed trials after 1 untimed warm-up, one fresh process per
  case.
- **Oracle.** `expected.tsv`, derived from the fixture rules (`r2fixture`).
  The checks are listed in `validation.json` (32 per policy case).
- **Raw evidence.** `r2-final-1/A/<case>/{trials.csv,validation.json}`,
  `A/fixtures/`, `fixture_manifests/`.
- **Aggregation.** `summary/A_cases.csv` and `summary/A_ratios.csv`, using
  the median, min–max and sample CV.

| Claim | Value | Source |
| --- | --- | --- |
| Every DATA decision equals the oracle in every case | 10/10 cases ok; identical state and decision digests over 5 trials | `A/*/validation.json` |
| Decision mix per 16 DATA (policy) | 9 authorized, 4 `deny_wins`, 2 `out_of_scope`, 1 `revoked_cred`. At 100K: 56,250 applied and 43,750 skipped. At 10K: 5,625 and 4,375. | `A/policy-*/validation.json` |
| Enforced chain replay | 425.1 ms (10K), 4,257.0 ms (100K). That is 23,522 and 23,491 DATA/s, or about 42.6 µs per event at 100K. | `A_cases.csv` |
| Policy / DATA-only, chain | 0.993 (10K), 0.974 (100K): "within 3%". Includes different CRDT work, because 43.75% of the writes are skipped. | `A_ratios.csv` |
| Policy / hb-chain, chain | 1.050 (10K), 1.043 (100K) | `A_ratios.csv` |
| DAG8 | Policy 449.6 ms (10K) and 9,270.8 ms (100K). DATA-only 839.4 ms and 60,469.1 ms (CV 7.66%, range 56.1–68.1 s). Ratios 0.536 and 0.153. Cause (analytical, code reading): unmemoized `dag_is_ancestor` per concurrent MVReg winner. | `A_cases.csv`, `A_ratios.csv`; `crates/core/src/replay.rs` |
| Enforced DAG8 / enforced chain | 1.06 (10K), 2.18 (100K) | derived from `A_cases.csv` |
| Peak RSS at 100K (process VmHWM) | Policy 177,600 KiB; DATA-only 191,116 KiB (chain) and 190,676 KiB (DAG8); hb-chain 167,852 KiB. Setup alone about 144,500 KiB. The replay increment is ≤ 196 KiB over the RSS before the trial, and 0 in 41 of 50 trials. | `A/*/trials.csv`, `validation.json` (`rss_after_setup_kb`) |
| Variation | CV ≤ 4.26% except DATA-only DAG8 100K (7.66%). No sample was discarded. | `A_cases.csv` |

### R2-B Three-node partition (Part B, in-process)

- **Workload.** `bench_sync --out-dir B --seed 99`. Issuer I, operator O,
  subjects U and W with scope `[mech]`. Valid grants and 200 prefix writes.
  The REVOKE of U is at node A (HLC 20000). W writes 400 at node B. U writes
  300 offline at node C: 50 before the REVOKE's HLC and 250 after.
- **Configuration digest.** `f5da0c4b…c637` (enforced).
- **Raw evidence.** `r2-final-1/B/{no_partition,partition_summary,partition_views,partition_transfer}.csv`,
  `validation.json`, `B.log`.
- **Aggregation.** `summary/B_partition.csv`.

| Claim | Value |
| --- | --- |
| Local views before healing | A and B: 607 events, 600/600 applied, same digest `df23a8d1…`. C: 506 events, 500/500 applied, digest `51677915…` (C has not seen the REVOKE). |
| After healing, three delivery orders (forward, reverse, shuffled) | 907 events (900 DATA, 7 control). All replicas: 650 applied, 250 `revoked_cred`, digest `25afa36c9e9b3844…`. The oracle expects authorized 650 and revoked_cred 250. |
| What is kept | The 200 prefix writes, W's 400 writes and U's 50 writes that sort before the REVOKE. U's 250 later writes are skipped. |
| Transfer | Partition (A↔B): 401 messages, 173,193 B. Heal: 1,001 messages, 430,713 B. In-process; no latency claim. |

### R2-C Audit cost (Part C)

- **Workload.** Policy chain fixture, 1,024 DATA and 23 control events
  (576 applied, 448 skipped).
- **Runs.** 5 audit-disabled and 5 audited processes, alternating. The
  driver calls `sync` between them (`run_experiments.sh`; not echoed in
  `commands.log`). Each audited run writes a fresh directory with the
  real `AuditWriter` (`sync_data` and an index rewrite per record).
- **Raw evidence.** `r2-final-1/C/{disabled,audited}-N.{json,log}`,
  `C/audit/trial-N/`, `C/cli_*.log`.
- **Aggregation.** `summary/C_audit.csv`.

| Claim | Value |
| --- | --- |
| Replay time | Disabled median 44.6 ms (44.4–45.6). Audited median 832.1 ms (808.6–892.6). |
| Records and bytes | 1,027 records (RunStart, 1,024 decisions, Checkpoint, RunEnd). Segment 433,047 B; directory 434,114 B. |
| Per record | About 767 µs and 422 segment bytes |
| Verification after the timer | No append errors; the chain verifies; record count = appended; AppliedOp/SkippedOp counts equal the oracle; `semantic_verify` = Verified with 1 run |
| CLI cross-check | `audit-record` reports `mode=enforced`, `rules=equack-replay-v3`, ops 1,047, and state `285ee620…`, which equals the harness state digest. `audit-verify-full`: `OK: latest run @seq 1 matches replay of the current history`. |
| Cadence cost (analytical) | One run records the whole history. Recording after each of k batches costs the sum of the history sizes. The 10-batch estimate in `contribution_assessment.md` is labelled as extrapolation. |

### R2-M Authorization mode (Phase 1) and R2-T trust rules (Phase 2)

| Claim | Evidence | Manuscript location |
| --- | --- | --- |
| The default is enforced. Legacy is an explicit opt-in. The mode is bound into the configuration digest and the audit context. CLI, node and benches report the mode. | Tests `round2_mode` (7), `round2_audit_mode` (4), `round2_cli_mode` (3). Prefix-regression test fails on the unmodified code (`phase1/prefix_regression_on_unmodified_code.log`). `semantics.md` §1. | §`subsec:policy`, §`subsec:formal-model`, §`subsec:audit` (Phase 6) |
| Trust-conflict rules K1–K3, S1–S4 and F1 are specified, and each has a test | `round2_trust` (8 tests); mutation check M1–M7, each detected (`phase2/mutation_check/`); `semantics.md` §3 | §`subsec:authority` or an appendix (Phase 6) |

### Phase 7 test validation

`run_tests.sh full` on the frozen source: `phase7/full/summary.tsv` (see
`STATUS.md` for the result). The focused pre-freeze run is in
`phase3/focused-prefreeze/`.

## C. Numbers in `contribution_assessment.md`

Each number there comes from R2-A, R2-B or R2-C above. The exception is the
10-batch audit cadence estimate, which is labelled as an analytical
extrapolation from R2-C.
