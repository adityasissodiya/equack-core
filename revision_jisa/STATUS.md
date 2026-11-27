# JISA revision: status

Start here, then read DECISIONS.md.

## Done (2026-11-25)
- Rules v4 ("revocation wins") implemented and tested; see J-002.
- Developer docs updated: `docs/policy-model.md`, `docs/architecture.md`, `README.md`.
- Source frozen; see J-003.
- Tools in `tools/`:
  - `run_tests.sh`, with the new suites `attacks` and `jisa`;
  - `run_traces.sh`, compared with round-2 `r2-traces-1`;
  - `run_experiments.sh`, with the new Part D, `bench_adversarial`.
- Evidence runs complete (below), and the manuscript is rewritten (below).

## Evidence runs (frozen source `032364a4…`; all passed on 2026-11-25)
- `evidence/jisa-tests-1`: `run_tests.sh jisa`. All 8 suites exit 0. Attack traces are in `attack_evidence.txt`:
  - backdating: 20/20 removed (the order-based rule v3 applied 20/20);
  - 500 random histories:
    - 9,069 decisions, 1,173 applied;
    - v4 gives the same decisions under 3 timestamp assignments;
    - v3 changed decisions in 482 histories (1,889 changes, summed over two reassignments).
- `evidence/jisa-traces-1`: `run_traces.sh`.
  - Only one difference from round 2: the regression-test TRACE lines now show the v4 outcomes (T1/T2).
  - All digests, counts and exit codes are unchanged.
- `evidence/jisa-final-1`: `run_experiments.sh`, parts A–D, exit 0.
  - Part A, at 100k writes:

    | Shape | With checks | DATA-only | Single writer |
    |---|---:|---:|---:|
    | chain | 3,695 ms | 3,732 ms | 3,506 ms |
    | branches | 8,168 ms | 55,538 ms | — |

    The coefficient of variation is ≤ 0.73%. Peak RSS is 175 MiB.
  - Part B (partition):
    - 600 applied and 300 skipped in each of 3 delivery orders;
    - 401 messages / 169 KiB during the partition;
    - 1,001 messages / 421 KiB to heal.
  - Part C (audit): 0.84 ms and 422 B per record (1,027 records, 433,179 B).
  - Part D (adversarial): 5/5 PASS.
- `evidence/jisa-mutation-1`: `revision_round2/tools/mutation_check_trust.sh`.
  - All 7 mutations are detected, by the same tests as in round 2.
  - The control run passes.
  - The source ID is identical before and after the run.

## Manuscript (2026-11-25)
- The working copy `manuscript/work/equack.tex` (`5f4aab7f…`) is rewritten per J-004:
  - named properties;
  - a §4 threat analysis;
  - v4 semantics throughout;
  - no opaque labels.

  It builds to 17 pages with no LaTeX warnings and a 250-word abstract. All numbers come from the runs above.
- `manuscript/CHANGES.md` lists what changed and why: content first, then the reader-load checks.
- `manuscript/EVIDENCE_MAP.md` maps each §4 claim → test → output file.
- The review package is `output/EQuack_JISA_Review_2026-11-25/` plus a `.zip` (`b9bcd60d…`). It holds:
  - the PDF;
  - the LaTeX project, which builds as is;
  - CHANGES;
  - EVIDENCE_MAP.
- Open author items (`[TO FILL]`):
  - tag/commit;
  - AI-tool statement;
  - funding;
  - CRediT;
  - competing interests;
  - licence.
- The author's folder `site-work/EQuack_JISA_Overleaf_Review/` is unchanged.
- Nothing is committed (D-007).

## FIGURE_NOTES (manuscript/work, 2026-11-25)
- Fig. 1 (offline enforcement problem) is redrawn in TikZ with the v4 outcomes: A kept, B removed, C removed. The old `offline-enforecemnt-composite.pdf` is no longer referenced.
- The permission-epoch figure is replaced by a TikZ coverage figure in causal order (G1, W1, R1, G3, W5, W2, G2, W4). `permission-epoch.drawio.pdf` is no longer referenced.
- Graphical abstract / architecture figure: kept, but the earlier note here was WRONG (corrected 2026-11-25, readability pass). R1 has not seen W1 in the drawn DAG, so under v4 W1 is skipped, yet the figure applies it; panel 3 draws the epoch as a span of replay positions (the order-based rule); panels 1 and 4 draw other DAGs than panel 2. Resolved 2026-11-26: the author supplied the draw.io source. The figure now uses the log of Figures 3–4, and both writes are skipped. Source: `revision_readability/graphical-abstract.drawio`; see `revision_readability/STATUS.md`.
- userFacingJourney, dag-set-union, gossip-sync, vc-validation-trustview and topo-linearization show no outcome that differs between v3 and v4, so they are unchanged.
