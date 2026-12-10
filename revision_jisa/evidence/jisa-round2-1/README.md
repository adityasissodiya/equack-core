# Evidence: JISA review round 2 (run 1, 2026-12-08)

Evidence for the second-round revision of the JISA paper: the two-issuer
maintenance experiment with the Table 1 rights, its command-line audit check,
the comparison with ECAC and p2panda-auth on the same logical trace, and a
re-run of the baseline test suites.

## Source

- Source manifest v3 ID `27d886aa89439649db2f83cec181adb95b1fd51e2400ca84fe34356245434850`
  (145 files, `source_manifest_v3.txt`), recorded on the working tree of branch
  `revision-round2` at `1138d51` with the uncommitted changes listed in
  `git_status.txt`.
- Compared with the frozen source `032364a4…` (133 files,
  `../source_manifest_v3_frozen.txt`), all 133 files are byte-identical. The
  tested source adds 12 files: `crates/core/tests/jisa_maintenance.rs`,
  `crates/cli/tests/jisa_maintenance_audit.rs` and 10 files under
  `crates/cli/tests/fixtures/jisa_maintenance/`. No production source changed,
  and the replay rules are still `equack-replay-v4`.
- The earlier evidence (`jisa-tests-1/`, `jisa-traces-1/`, `jisa-final-1/`,
  `jisa-mutation-1/`) keeps its frozen source ID `032364a4…` and is unchanged.
  The measurements were not repeated.
- `revision_jisa/tools/run_tests.sh` (not in the manifest allowlist) gained the
  `maintenance` suite used here.
- Toolchains and file hashes: `environment.txt`. The workspace uses the
  pinned Rust 1.85.0. The p2panda harness needs Rust ≥ 1.88 and ran on 1.90.0
  (see `../../comparison/p2panda/README.md`).

## Contents

| Path | Produced by | Holds |
|---|---|---|
| `tests-maintenance/` | `bash revision_jisa/tools/run_tests.sh maintenance <new-dir>` | the new experiment (`jisa_maintenance`, `jisa_maintenance_audit`) and the existing tests it builds on (`concurrent_future_dated_regrant_does_not_reopen`, `status_revocation_removes_every_write_of_the_credential`, `round2_trust`, `record_verify_merge_stale_rerecord_verify`, `fgcs_cli`); `summary.tsv`, one log per row, and the observed output extracted as `maintenance_observed.tsv` and `maintenance_audit_observed.tsv` |
| `tests-baseline/` | `bash revision_jisa/tools/run_tests.sh baseline <new-dir>` | the four baseline suites (workspace, core, store and CLI with `audit`) on the tested source |
| `comparison/p2panda_output.txt` | `bash revision_jisa/comparison/p2panda/run.sh <new-file>` | p2panda-auth 0.5.2 run on the trace |
| `comparison/ecac_enumeration.txt` | `python3 -I revision_jisa/comparison/ecac/enumerate_algorithm2.py crates/cli/tests/fixtures/jisa_maintenance/trace.json` | mechanical check of the ECAC walkthrough (not an ECAC run) |
| `source_manifest_v3.txt`, `git_head.txt`, `git_status.txt`, `environment.txt` | `LC_ALL=C bash revision_jisa/tools/source_manifest.sh --out …`, `git`, the toolchains | source identity, working-tree state, toolchains and hashes |

All runs were made with `CARGO_TARGET_DIR` outside the repository and
`LC_ALL=C`.

Baseline compared with `jisa-tests-1/summary.tsv` (all rows exit 0 in both):
workspace 117 → 121 passed (9 → 10 ignored), core with `audit` 97 → 101
(5 → 6), store with `audit` 23 (4), CLI with `audit` 8 → 9. The differences
are the four `jisa_maintenance` tests, its ignored fixture writer
(`write_jisa_maintenance_fixtures`) and `jisa_maintenance_audit`. The
`baseline` mode runs these four suites only; the property tests and the
500-history attack run of `jisa-tests-1` were not repeated.

## Expected and observed

The handwritten expectation is
`crates/cli/tests/fixtures/jisa_maintenance/expected.tsv`. Its first four
histories (the brief's table) and `figure6` were written down on 2026-12-08
before the first run of the test. `common+R1+G2+W3` was added after that run
and before its own first run. The observed decisions are in
`tests-maintenance/maintenance_observed.tsv`; the test compares them with the
expectation in 18 insertion orders per history (identity, reverse and 16
seeded shuffles).

| History | W1 | W2 | W3 | W4 | Wc |
|---|---|---|---|---|---|
| common | APPLY | APPLY | — | — | APPLY |
| common+R1 | APPLY | SKIP (`revoked_cred`) | — | — | APPLY |
| common+R1+G3+W4 | APPLY | SKIP (`revoked_cred`) | — | APPLY | APPLY |
| common+R1+G2+W3 | APPLY | SKIP (`revoked_cred`) | SKIP (`revoked_cred`) | — | APPLY |
| figure6 (R1, G2, W3, G3, W4) | APPLY | SKIP (`revoked_cred`) | SKIP (`revoked_cred`) | APPLY | APPLY |
| common+status | SKIP (`deny_wins`) | SKIP (`deny_wins`) | — | — | APPLY |

Audit check (`tests-maintenance/maintenance_audit_observed.tsv`): the run on
the common history verifies (exit 0). After the issuer-status continuation is
appended, it is STALE (exit 2). A retained copy of the original inputs still
verifies it (exit 0). A new run verifies (exit 0) while the old run is
reported STALE. Between the two runs, the decisions for W1 and W2 changed from
APPLY to SKIP (`deny_wins`), and Wc stayed APPLY.

Each history counts once. Its insertion orders (18 for the core test) and its
dependency orders (p2panda harness) are permutations of one signed history.
