# Round-2 revision status

Plan: `EQuack_Claude_Code_Revision_Plan.md` (repository root). Decisions:
`revision_round2/DECISIONS.md`. On a new session, read both files first.

## Current phase

**All phases are complete as a review package (2026-11-22).** What
remains:

- the author declarations (D-002);
- the room for the declarations (D-005; D-003 A was withdrawn on
  2026-11-23, see below);
- the author actions in `SUBMISSION_CHECKLIST.md`: publish the code,
  verify the FGCS guide, highlights, and the related decisions;
- the PDF export of the corrected Figure 7 source (D-009, section "Figure
  overlay fix" below).

## Diagram restoration (2026-11-23; D-008, patch 06)

The canonical manuscript changed on the author's request. Details:
`DECISIONS.md` D-008, `manuscript/LEDGER.md` §E,
`manuscript/checks/build-diagrams.txt`.

- `EQuack__…/equack.tex` is now `0ea7e3be…` (snapshot
  `manuscript/snapshots/equack-r2-diagrams-17p.tex`), 17 pages; `equack.pdf`
  rebuilt (`499623af…`, SOURCE_DATE_EPOCH 2026-11-23). `equack.bib`
  unchanged.
- Restored: user-facing journey (Figure 3), gossip/anti-entropy (Figure 5).
  Kept: set union (Figure 4), topological order (Figure 8); D-003 A is
  withdrawn. Not restored, on the author's answer: the E9/E11 plot and the
  key-rotation diagram.
- Text that the figures carry was cut (D1–D7). No number, claim or caveat
  changed. Build: 0 errors, 0 undefined references, 0 overfull and 0
  underfull boxes, 1 BibTeX warning (Macaroons).
- Consequences:
  - Stage 2 starts from `equack-r2-diagrams-17p.tex`, not from
    `equack-r2-final-16p.tex`, and skips D-003 A. The next patch number is
    07.
  - `output/EQuack_FGCS_Overleaf_Round2.zip` and the v1 co-author copy
    predate this change. The v1 builder
    (`finalization/coauthor-review/make_review_copy.py`) pins `539ebf8a…`
    and now aborts by design. The co-author copy was rebuilt as v2 (next
    section).
  - The D-005 measurements assumed D-003 A and 16 pages; re-measure on the
    new base.

## Co-author review copy v2 (2026-11-23, on the author's request)

It replaces v1 for review; v1 stays in `output/` unchanged. It is not for
submission.

- `output/EQuack_FGCS_Overleaf_CoauthorReview_v2.zip`, SHA-256
  `a22e58d8…3252af` (in `output/SHA256SUMS`).
- Built by `finalization/coauthor-review-v2/build_review_zip.sh OUT_ZIP
  NEW_WORKDIR` from the canonical `0ea7e3be…`. The builder pins that hash.
  It differs from v1 in three ways:
  - no D-003 A cut;
  - an extra note, `notes/diagram_restoration.md`, listing every D-008
    change;
  - dates of 2026-11-23.
  The proposal markup (R1, P1–P8, K1) and the D-002/D-007/AI-M slots are
  the same as in v1. All their anchors still match once.
- Build: 17 pages, 0 errors, 0 undefined references, 0 overfull and 0
  underfull boxes, 1 BibTeX warning (Macaroons).
  - The unpacked ZIP rebuilds to a byte-identical PDF and `.bbl`.
  - A second run gives the same ZIP bytes.
- The preview with every proposal accepted is 17 pages, with room for 28
  more lines. It has one invisible 3.7 pt vertical overflow on page 5.
  The README tells the co-authors.
- Details: `finalization/coauthor-review-v2/build-check.txt`.
- v2 was built before the figure overlay fix (next section), so its
  Figures 1 and 7 still show the clipped strokes. Rebuild the copy after
  the D-009 export decision.
  - If `equack.tex` stays `0ea7e3be…` (option C), the v2 builder's pin
    still holds.
  - The author moved their unpacked copy of v2 out of the repository, to
    `/media/aditya/File System 21/EQuack_FGCS_Overleaf_CoauthorReview_v2/`.
    They placed the Figure 7 export in it, and it was rebuilt for their
    check (next section).

## Figure overlay fix (2026-11-23; D-009)

The author asked why Figure 7 looks slightly clipped. Details:
`DECISIONS.md` D-009, `manuscript/LEDGER.md` §F,
`manuscript/checks/build-figfix.txt`.

- **Cause.** The overlays of Figures 1 and 7 hid the old labels with filled
  rectangles. The labels had already been redacted, so the fills only
  painted over neighbouring strokes:
  - Figure 7: the top border of the I1 chip;
  - Figure 1: the note-box borders and the tails of "p" in "update" and
    "kept".
- **Applied.**
  - The three fills were deleted from `diagrams/*-composite.tex`, and the
    composites were rebuilt with `build_composites.sh`. The Figure 3
    composite rebuilt byte-identically.
  - `equack.pdf` was rebuilt (`82e70f39…`). It is still 17 pages, with
    identical text and layout on every page; only pages 3 and 8 changed.
  - `equack.tex` is unchanged (`0ea7e3be…`).
- **Figure 7 source.** The author supplied
  `revision_round2/Stored causality versus replay-derived authorization.drawio`.
  - It was received with SHA-256 `9ce61db8…`. Its header was corrected to
    "TrustView (final snapshot)" (now `6682f1b6…`).
  - A local headless-Chrome export was refused by the session's
    permission check. The author then exported the file (option A) to
    `~/Downloads/vc-validation-trustview-composite.pdf` (SHA-256
    `19ba0b10…8851`):
    - draw.io online export (HeadlessChrome 152 + pdf-lib), 426 × 81.12 pt,
      Liberation Sans embedded, no diagram copy;
    - its content is about 1.7 % smaller than the June export on the same
      page size.
  - The author put the export into their review folder under the
    composite's name. That folder was rebuilt for their check, also using
    the fixed Figure 1 composite:
    - 17 pages, 0 errors, 0 overfull boxes; the PDF is `8c679246…`;
    - a rebuild from the folder is byte-identical;
    - only pages 3 and 8 change visibly. The page-8 body text moves up by
      at most 2 pt, with the same line breaks, because the figure is about
      0.7 pt shorter.
  - Waiting for the author's confirmation. Then copy the export into
    `diagrams/` under a new name such as
    `vc-validation-trustview-r2.drawio.pdf`. Do not overwrite the
    composite's name, because `build_composites.sh` would replace it.
    Change the include path (patch 07), rebuild, and build the co-author
    copy v3.

## Finalization, Stage 1 (2026-11-22; prompt `EQuack_Claude_Finalization_Prompt.md`)

Stage 1 (verification and decision packet) is done. Stage 2 (applying the
approved batch) has **not** started; the canonical manuscript, bibliography
and Round-2 ZIP are unchanged.

- Baseline re-verified: source ID `a50cd59f…c315c` unchanged; `equack.tex`
  `539ebf8a…`, `equack.bib` `aa108591…`, ZIP `24b10d68…`; 16 pages.
- D-003 answered **A** (exact text in `DECISIONS.md`). Applied in Stage 2
  together with the declarations.
- FGCS guide: HTTP 403 again; the one official alternative route failed →
  D-004. Elsevier AI policy (June 2026) and highlights page re-read.
- GUARDTs (arXiv:2611.08083v1) and Jacob–Stuber–Hartenstein
  (arXiv:2604.23560v1) read in full; no manuscript claim is contradicted;
  citation text proposed (`finalization/related_work_comparison.md`).
- Page fit with realistic-length proxies: D-003 A alone gives 17 pages →
  D-005 (`finalization/checks/page-fit-proxies.txt`).
- Precision edits, Keyhive note (pre-alpha verified in the official
  repository README) and draft highlights → D-006.
- Release plan prepared, nothing executed → D-007
  (`finalization/RELEASE_PLAN.md`).
- Packet: `finalization/PACKET.md`.

## Co-author review copy (2026-11-22, on the author's request)

This is not the finalization package and not for submission. It lets the
co-authors review the proposals and supply the D-002 facts.

- `output/EQuack_FGCS_Overleaf_CoauthorReview.zip`, SHA-256
  `5ae4b3fe…6b70a2` (in `output/SHA256SUMS`). It was generated by
  `finalization/coauthor-review/build_review_zip.sh` (with
  `make_review_copy.py` and `README_REVIEW.md`) from the canonical
  `equack.tex` and `equack.bib`. Their hashes are checked first, and they
  are only read.
- Content:
  - D-003 A is applied, with the `\allowbreak` fix in the tuple.
  - R1, P1–P8 and K1 are shown as tagged blue and struck-through markup.
  - `[TO FILL]` slots hold the D-002 declarations, the funding footnote,
    the Methods AI sentence (AI-M) and the D-007 tag and commit.
  - `\reviewmarkupfalse` shows the text with every proposal accepted.
  - Layout aids for the review copy only: `\emergencystretch` around R1
    and around the declaration frames.
- Build:
  - 17 pages with markup and 17 without (the biographies run onto
    p. 17).
  - Both builds: 0 errors, 0 undefined references, 0 overfull and
    0 underfull boxes, 1 BibTeX warning (Macaroons).
  - The unpacked ZIP rebuilds with byte-identical PDF and `.bbl`. A
    second run gives the same ZIP bytes. All 17 pages were inspected.
- For Stage 2: without markup, R1 needs the local `\emergencystretch` (or
  a wording change). Otherwise a 35 pt overfull line appears at
  `GUARDTs~\cite`.

On 2026-11-22, D-001 was answered A. The corrected archive was verified
and reconciled (Phase 0.4–0.5). The manuscript was revised and fitted to
16 pages (Phase 6). The Overleaf ZIP was produced and rebuilt independently
(Phase 7, manuscript part).

Frozen source: `evidence/FROZEN_SOURCE_ID` =
`a50cd59fb5e6b37c7bc55b83abeac59b5a1814f124dfd6f4944fc2d7511c315c`
(manifest `evidence/source_manifest_v2_frozen.txt`, 132 files). It was
re-checked after all document edits and is unchanged. Any edit to a manifest
input invalidates the measurements.

## Baseline identifiers

| Item | Value |
| --- | --- |
| Git HEAD | `999571a50815edf57624ec02d87456bc9b40c2d1` (`init`) |
| Working branch | `revision-round2` (local, created at HEAD with the dirty worktree carried over; no commit) |
| Historical source digest (v1 definition, unchanged) | `0e114f643a9f33f396025ed1357775c34a7475fe27c47a27786f3c53f72fe461` (`bash revision/tools/source_digest.sh`, reproduced 2026-11-21) |
| Repository manuscript | `EQuack__…/equack.tex` SHA-256 `ad4ea21aee3248f895025bf9d96e7fbaf394eacbc3230fbd21b750b8fe7d5cc2`; `equack.pdf` 16 pages (2026-11-20 build) |
| Corrected manuscript (`EQuack_FGCS_Overleaf_Corrected.zip`, repository root, SHA-256 `376af138…74d7`) | root `equack.tex` `10e7c3cd…5f83` verified; reconciled 2026-11-22 (`manuscript/00-reconcile/`) |
| Final round-2 manuscript | `equack.tex` `539ebf8a52dbd4051e05a5ffe0761e432a988ec892e1273449c3c2859bd51a37`, `equack.bib` `aa108591…0596`; 16 pages |
| Snapshot | `revision_round2/baseline/worktree_snapshot.tar.gz` (348 files: 43 modified tracked + 305 untracked; 6 tracked deletions recoverable from HEAD); manifest `snapshot_manifest.sha256`; verified by extraction into an empty directory and `sha256sum -c` (all 348 OK) |
| Toolchain | `revision_round2/baseline/toolchain.txt` (rustc 1.85.0, i7-1355U, governor `powersave`, turbo on) |
| Build output | `CARGO_TARGET_DIR` outside the repository (session scratchpad); nothing written to `target/` in the repo |

ZIP permission noise: none on this machine (`mode_change_count.txt` = 0;
both status views identical). 659 tracked build outputs under
`experiments/*/target/` are listed in `tracked_build_outputs.txt`; they are
left untouched (experiments are built with an external `CARGO_TARGET_DIR`).

## Completed

- Phase 0.1: read plan, revision report, `revision/claims.md`, relevant source
  (no `AGENTS.md`/`CLAUDE.md` in the repository).
- Phase 0.2: baseline capture (`revision_round2/tools/capture_baseline.sh`).
- Phase 0.3: local branch `revision-round2` (dirty worktree preserved).
- Phase 0.4: corrected archive searched; absent → D-001. Answered A on
  2026-11-22; archive verified and reconciled (`patches/03`).
- Phase 0.5: reconciled paper built: 16 pages, clean diagnostics
  (`manuscript/00-reconcile/README.md`).
- Phase 0.7: author declaration facts requested → D-002 (pending, nonblocking).

## Commands and results

| Command | Result |
| --- | --- |
| `bash revision/tools/source_digest.sh` | `0e114f64…e461` (matches the plan) |
| `sha256sum -c snapshot_manifest.sha256` after extraction | 348/348 OK |
| `bash revision_round2/tools/run_tests.sh baseline revision_round2/baseline/tests` | all exit 0: workspace 89 passed / 8 ignored; core+audit 71/4; store+audit 19/4; cli+audit 5/0 (`baseline/tests/summary.tsv`) |
| `cargo test -p ecac-core --test round2_mode` on the UNMODIFIED code | exit 101 as expected: DATA-only W applied under the empty configuration; with an unconfigured GRANT/REVOKE it is skipped (`evidence/phase1/prefix_regression_on_unmodified_code.log`) |
| same test after the fix (`--features audit`) | 7 passed (`evidence/phase1/round2_mode_after_fix.log`) |
| `cargo test -p ecac-core --lib authority::tests` | 6 passed |
| `round2_audit_mode` (store), `round2_cli_mode` (cli) | 4 passed; 3 passed |
| experiments build (`--release --locked --offline`, external target) | replay_permute, partition_sim, make_policy_logs: exit 0 |
| `bash revision_round2/tools/mutation_check_trust.sh revision_round2/evidence/phase2/mutation_check` | each of M1–M7 detected (M1→k1, M2→f1+s3, M3→k2, M4→s4, M5→s2, M6→s1, M7→k1); unmodified control exit 0; `trustview.rs` SHA-256 restored (`evidence/phase2/mutation_check/summary.*`) |
| `bash revision_round2/tools/run_tests.sh focused revision_round2/evidence/phase1-2/focused` | exit 0: authority unit 6; trustview unit 7; fgcs_regressions 11 (1 ignored); round2_mode 7; round2_trust 8; audit_runs 6; round2_audit_mode 4; fgcs_cli 2; round2_cli_mode 3. The `replay_unit` entry ran 0 tests (no `replay::tests` module); it was removed afterwards and `run_tests.sh` now fails any suite that runs no tests |
| `bash revision_round2/tools/run_tests.sh full revision_round2/evidence/phase1-2/full` | exit 0: workspace 109 passed / 8 ignored (baseline 89/8); core+audit 89/4 (71/4); store+audit 23/4 (19/4); cli+audit 8/0 (5/0); prop_topo 1; revision_props + replay_policy_prop with `--include-ignored` 6 |

## Pending decisions

- D-001: answered A (2026-11-22).
- D-002 (pending): author declaration facts (CRediT, competing interests,
  funding and sponsor role, data/code availability, AI use per stage, human
  review); placement A implied by the D-003 answer, to be confirmed.
- D-003: answered A (2026-11-22); applied in Stage 2.
- D-004 (pending): FGCS requirements (guide HTTP 403).
- D-005 (pending): extra room; D-003 A alone gives 17 pages with
  realistic-length texts.
- D-006 (pending): related-work text, references, precision edits,
  highlights.
- D-007 (pending): commit/tag/push of the measured source.

## Phase 1 summary (details: `semantics.md` §1 and §7)

- `AuthorizationMode {Enforced (default), LegacyCompat}` in `authority.rs`;
  TOML `mode` key (missing = enforced, unknown = error); digest domain
  `ECAC_AUTHORITY_V2` binds the mode; `REPLAY_RULES_VERSION = equack-replay-v3`.
- `replay_order`: enforced always gates; legacy keeps the raw GRANT/REVOKE scan.
- CLI/node/bench/replay_permute report the mode; audit-record/verify print it.
- DATA-only tests/benches/examples moved to explicit `legacy_compat()`;
  authorization tests unchanged.
- Docs updated: README, docs/architecture.md, docs/policy-model.md,
  docs/audit.md, docs/eval/README.md.

## Phase 2 summary (details: `semantics.md` §2–§4)

- `crates/core/tests/round2_trust.rs`: one test per trust rule (K1, K2, K3,
  S1–S4, F1); mutation check shows each rule's test fails when the rule is
  mutated.
- `semantics.md`: mode contract, preserved replay/gate rules, trust rules with
  code and test references, vendor/operator/contractor/technician example and
  trade-offs, preserved limitations, relation to ECAC.
- Not changed: server code (`--features serve` does not build offline because
  `crates/cli/src/server/ui/dist/` is absent in the baseline; the server
  reports the mode on stderr through the shared loader).

## Phase 3 summary (harnesses and pilots)

New sources (all under the v2 source manifest):
- `crates/core/src/bin/r2fixture/{mod.rs,files.rs}`: fixture family with an
  independent oracle (two issuers, operator, eight subjects; valid grants, a
  REVOKE with collateral denial, a status-list change, an out-of-scope
  writer, an unauthorized GRANT and REVOKE); kinds `policy` (enforced),
  `data-only` (same DATA, legacy-compat), `hb-chain` (bench_replay's DATA-only
  chain); shapes `chain` and `dag8`. Expected per 16 DATA: 9 authorized,
  4 deny_wins, 2 out_of_scope, 1 revoked_cred; 23 control events.
- `crates/core/src/bin/gen_policy_fixture.rs` (ops.cbor, authority.toml,
  expected.tsv, manifest.json with BLAKE3 and SHA-256 digests).
- `crates/core/src/bin/bench_policy_replay.rs` (times only
  `replay_full_with_config`; validates every decision, counts, status
  versions, write epochs, ignored GRANT/REVOKE, per-trial digests).
- `crates/core/src/bin/bench_sync.rs` scenario 2 replaced (valid grants,
  REVOKE at A, offline writes at C placed before/after the REVOKE, other
  subject's writes at B, local views checked, three delivery orders).
  Scenario 1 events unchanged (reproduces 2,589,940 B, 6,000 messages, digest
  prefix 5e82f902fe0ca3a8 of the historical E12 run).
- `crates/store/src/bin/bench_audit_cost.rs` (`--features audit`; real
  `AuditWriter`, append errors fail the run, chain + record count +
  `semantic_verify` checked).
- `crates/core/src/policy.rs`: read-only `EpochIndex::write_epochs()` plus a
  unit test (diagnostics only; no semantic change).
- Tools: `source_manifest.sh` (v2), `run_experiments.sh`, `aggregate_r2.py`,
  `experiments.conf`.

Pilots (marked PILOT):
- `evidence/pilot-p1` (1,024 and 10,000 DATA, 2 trials, parts A–C): all
  checks pass; hb-chain digest equals bench_replay; CLI audit-record +
  audit-verify-full verify the same run.
- `evidence/pilot-p2` (100,000 DATA, 1 trial): all checks pass; wall time
  6 min 24 s. Projected final grid (5 trials, 10K + 100K): about 20 min, so
  the planned grid is feasible without reduction.
- Finding: DAG8 replay grows superlinearly. Concurrent writes to a shared
  multi-value register call `dag_is_ancestor` (unmemoized DFS over the causal
  past, `crates/core/src/replay.rs`) for each concurrent winner. At 100K the
  DATA-only DAG8 replay (four branches write `o.x`) takes ~57 s against ~9 s
  for the policy DAG8 replay (two branches write `o.x`; the others are
  denied). Reported as a measured limitation; not optimized (would change
  the measured system).

## Pre-freeze checks (2026-11-21)

- `run_tests.sh focused revision_round2/evidence/phase3/focused-prefreeze`:
  all 10 suites exit 0 (authority 6, trustview 7, policy 9, fgcs_regressions
  11 + 1 ignored, round2_mode 7, round2_trust 8, audit_runs 6,
  round2_audit_mode 4, fgcs_cli 2, round2_cli_mode 3).
- `cargo build --workspace --all-targets` and the `audit` feature build of
  core/store/cli: exit 0. Remaining warnings come from
  `crates/store/tests/audit_chain.rs`, which is unchanged from HEAD.
- `source_manifest.sh` allowlist narrowed to the four driver files under
  `revision_round2/tools/` (other tools there do not affect measurements);
  `run_experiments.sh` refuses a non-pilot run whose source differs from
  `evidence/FROZEN_SOURCE_ID`.
- Any later edit to a manifest input (crates/**, experiments sources, the
  four driver files, Cargo files) invalidates the frozen measurements.

## Phase 4 summary (final measurements, `evidence/r2-final-1`)

- Command: `bash revision_round2/tools/run_experiments.sh r2-final-1`
  (serial, 17 min 34 s). Source checked before the build, after the build
  and at the end. All validations OK (`STATUS` = OK).
- Part A:
  - All 10 cases match the oracle, with identical digests over 5 trials.
  - Policy/DATA-only: chain 0.993 (10K) and 0.974 (100K); DAG8 0.536 and
    0.153 (CRDT superlinearity, see Phase 3).
  - Policy/hb-chain: 1.050 and 1.043.
  - hb-chain medians 404.9 ms and 4,083.1 ms (round-1 E9: 405 and
    4,089 ms).
- Part B: before healing, A and B apply 600/600 and C applies 500/500. After
  healing, in 3 delivery orders: 650 applied and 250 `revoked_cred`, one
  digest. Partition 401 msgs and 173,193 B; heal 1,001 msgs and 430,713 B.
  Scenario 1 reproduces round-1 E8.
- Part C: disabled 44.6 ms against audited 832.1 ms for 1,027 records
  (about 767 µs and 422 B per record). The chain, the count and
  `semantic_verify` are verified. The CLI audit-record and audit-verify-full
  check passes.
- Fixture configurations and the Part C manifest were copied after the run
  into `r2-final-1/fixture_manifests/` (see its README).

## Round-1 trace rerun (`evidence/r2-traces-1`)

`bash revision_round2/tools/run_traces.sh r2-traces-1`:

- E1–E7 reproduce on the frozen source: same state digests, decisions,
  order checks, test results, TRACE lines (35, identical order) and
  lifecycle exit codes.
- Expected differences only: configuration digests (V2 domain binds the
  mode), the mode line, and `rules=equack-replay-v3`.
- E1 now needs an explicit legacy-compat configuration. Under the enforced
  default, all 10,000 DATA events are denied.

## Phase 5 summary

- `contribution_assessment.md`: answers to the four questions, a
  scenario/requirements comparison from primary sources
  (`related_work_sources.md`), the defensible engineering-integration claim
  and the originality risk. No new decision raised: venue judgement stays
  with the authors.
- `claims.md`: every round-1 result is marked:
  - retained: E1–E7, E8 scenario 1;
  - retained and partly re-measured: E9;
  - replaced: E8 scenario 2;
  - not rerun: E10, E11.

  It also lists the new R2-A/B/C/M/T claims and the manuscript statements
  invalidated by the mode change (lines ~564, ~708).

## Phase 7 summary (independent parts)

- Final full suite (`evidence/phase7/full`), all exit 0:
  - workspace 110 passed / 8 ignored;
  - core+audit 90/4;
  - store+audit 23/4;
  - cli+audit 8/0;
  - prop_topo 1;
  - revision_props + replay_policy_prop `--include-ignored` 6.

  The source identifier was unchanged before and after. The ignored set is
  the same as the baseline, with causes in `REVISION_REPORT.md`.
  `replay_prop::convergence_and_idempotence` passes when run explicitly
  (`evidence/phase7/ignored_checks/`).
- `patches/`: `01-round2-code-tests.patch` (32 files) and
  `02-round2-docs.patch` (5 files). Each was applied to a fresh baseline
  and the result equals the working tree (`patches/verification.txt`). The
  manuscript patch is pending.
- `SUBMISSION_CHECKLIST.md`: the FGCS guide is still HTTP 403, so its
  requirements are unverified; the publication steps are listed (none
  performed).

## Phase 6 summary (manuscript, 2026-11-22; details: `manuscript/LEDGER.md`)

- The work started from the reconciled corrected source `10e7c3cd…`.
- Technical batch (`patches/04`, 18 pages):
  - the mode contract (§3.4, §3.6 gate, Theorem 3);
  - mode binding, retention limits and audit cadence (§3.5);
  - the trust-conflict rules (§3.2);
  - the stakeholder configuration (Table 4) and the timing rationale;
  - Tables 1–2 removed, paradigm claims narrowed, the closest-systems
    table extended (Table 1);
  - the ECAC relation (§2.5) and the rerun statement (§4.1);
  - E1/E9 legacy wording, E8 scenario 2 replaced (Table 8), E12 (Table 12)
    and E13 added;
  - limitations, discussion, abstract and conclusion;
  - four DOI fields in `equack.bib`.
- 16-page batch (`patches/05`):
  - repeated prose removed;
  - the E9/E11 plot removed (it duplicated Tables 9 and 11);
  - the module-mapping table and the "five elements" list removed;
  - the gossip/anti-entropy figure removed;
  - new paragraphs tightened;
  - five evidence corrections R1–R5.
- No font, margin, spacing or equation change.
- The frozen source was re-checked and is unchanged (`a50cd59f…`), so no
  measurement rerun is needed.

## Phase 7 summary (manuscript part, 2026-11-22)

- Final build in a fresh directory: 16 pages, 0 errors, 0 undefined
  references, 0 overfull boxes, all fonts embedded, 1 BibTeX warning
  (Macaroons has no pages) (`manuscript/checks/`).
- `output/EQuack_FGCS_Overleaf_Round2.zip` (review package). It was
  unpacked into an empty directory and rebuilt. The PDF and `.bbl` are
  byte-identical, and both composite sources recompile.
- All 16 pages were rendered and inspected.
- Patches 03–05 were verified on the baseline (`patches/verification.txt`).
- `claims.md` final locations, `REVISION_REPORT.md` and
  `SUBMISSION_CHECKLIST.md` were updated.

## Next exact action (resume point)

D-009 first, when the author chooses how to export the corrected Figure 7
source:

- A or B: put the export into `diagrams/`. Change the Figure 7
  `\includegraphics` path in `equack.tex` and rebuild. Check that the page
  layout is unchanged, then record it as patch 07, from `0ea7e3be…`.
  Rebuild the co-author copy as v3, with a new pin. Stage 2 then becomes
  patch 08.
- C: only rebuild the co-author copy.

Finalization Stage 2 (supersedes item 1 below where they differ):

1. Wait for D-002 facts, D-005 and D-006 (D-004 and D-007 can follow,
   but submission readiness needs them).
2. Assemble in a scratch copy of `manuscript/snapshots/equack-r2-diagrams-17p.tex`
   (updated 2026-11-23, D-008) and `equack-r2-final.bib`: the approved
   declarations before `\bibliographystyle`, the Methods AI sentence, R1
   and its two entries, the approved P/K edits, the D-005 option. Do NOT
   apply D-003 A (withdrawn; the `\allowbreak` fix is already in). Edit
   list: `finalization/PACKET.md` §3–§6; none of its anchors overlap the
   patch-06 changes (checked 2026-11-23).
3. Build with `revision/fgcs-format/tools/build.sh` into a new directory;
   if the page count exceeds the D-005 target (the stated limit is 18),
   report and ask.
4. Then Stage 3 as in `EQuack_Claude_Finalization_Prompt.md`: patch 07
   (06 is the diagram restoration; 08 if D-009 A/B took 07),
   `output/EQuack_FGCS_Overleaf_Finalization.zip`, independent rebuild,
   source-ID re-check.

Earlier plan (kept for reference):

1. On the D-002 answer, with the approved texts:
   - If they go inside the manuscript (A, or B for the AI declaration),
     apply the D-003 choice to a copy of `equack.tex`. Insert the
     declarations before `\bibliographystyle` (the Elsevier AI policy
     places the AI declaration before the references) and rebuild. If the
     result is not 16 pages, raise a new decision. Do not shrink fonts,
     margins or spacing.
   - Record the change as `patches/06-manuscript-declarations.patch` from
     `manuscript/snapshots/equack-r2-final-16p.tex`.
   - Regenerate the ZIP (drop the REVIEW PACKAGE label only if every
     declaration is approved). Rebuild it independently again and update
     the checklist.
2. Do not rerun the measurements unless a manifest input changes.
3. Do not regenerate the manuscript from older snapshots
   (`revision/fgcs-16page/tools/run_all.sh`, `fill_manuscript.py`).
