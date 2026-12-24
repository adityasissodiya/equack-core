# Recorded results

All results of EQuack in the paper come from one set of runs on one version of the code, in [`jisa-round3-1/`](jisa-round3-1/). The comparison with p2panda-auth and ECAC is in [`jisa-round2-1/`](jisa-round2-1/). The [evidence map](../EVIDENCE_MAP.md) names the file for each statement of the paper.

## Tests and measurements: `jisa-round3-1/`

| Folder | Contents | Start with |
|---|---|---|
| `tests-jisa/` | All test suites, including the attack traces and the 500 generated histories | [`summary.tsv`](jisa-round3-1/tests-jisa/summary.tsv) |
| `tests-maintenance/` | The two-issuer experiment (Table 2) with its audit check, and the trust tests | [`maintenance_observed.tsv`](jisa-round3-1/tests-maintenance/maintenance_observed.tsv) |
| `tests-round3/` | The propositions of Appendix A | [`jisa_round3.log`](jisa-round3-1/tests-round3/jisa_round3.log) |
| `traces/` | Policy logs replayed in ten delivery orders, and a complete audit cycle | [`e3_outcomes.txt`](jisa-round3-1/traces/e3_outcomes.txt) |
| `mutation/` | Seven deliberate faults in the trust rules, and the tests that each one failed | [`summary.tsv`](jisa-round3-1/mutation/summary.tsv) |
| `experiments/` | Measurements: `A` replay time and memory (Table 3), `B` partition, `C` audit cost, `D` changed and duplicate events | [`summary.md`](jisa-round3-1/experiments/summary/summary.md) |

Three folders are not part of the paper's results:

| Folder | Contents |
|---|---|
| `before-after/` | Replay times before and after a change to the CRDT step, which now searches only a bounded set of ancestors |
| `comparison/` | A check that this run and the earlier runs gave the same decisions and digests: 416 items compared, no differences |
| `interrupted-2026-12-11/` | Incomplete output of two test suites that a full disk stopped |

## How the runs were made

[`run_round3.sh`](jisa-round3-1/run_round3.sh) and [`run_round3_resume.sh`](jisa-round3-1/run_round3_resume.sh) contain the commands, and [`run_round3.log`](jisa-round3-1/run_round3.log) gives the start, the end, and the exit code of each one. The measurements ran on 11 December 2026. A full disk then stopped the tests, so all tests, the traces, and the mutation check ran on 14 December, with the same commands on the same code.

`FROZEN_SOURCE_ID` holds the identifier of that code, and `source_manifest_v3.txt` lists its 146 files with their hashes. The code was committed after the runs. For this reason, the recorded Git commit is older, and the logs call the working folder "dirty".

The files are unchanged since the runs. Two small files are incomplete, because the script that extracted them from the logs missed some lines: `tests-jisa/attack_evidence.txt` is empty, and `tests-round3/round3_evidence.txt` lacks six lines. The logs next to them are complete, and the evidence map cites only the logs.

The logs name two paths that no longer exist:

- `revision_round2/tools/mutation_check_trust.sh` is now [`revision_jisa/tools/mutation_check_trust.sh`](../tools/mutation_check_trust.sh).
- `revision_jisa/evidence/jisa-traces-1` was an earlier run on an older version of the code. This run, and the other earlier ones in `comparison/`, are in the Git history at commit `33f2538`.
