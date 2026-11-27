# Round-2 revision report

Date: 2026-11-21; manuscript part 2026-11-22. Plan: `EQuack_Claude_Code_Revision_Plan.md`. Branch
`revision-round2` (local) at HEAD `999571a` with an uncommitted worktree.
Nothing was committed, pushed, tagged, published or submitted.

## Outcome in brief

- **Code, semantics, workload, measurements and contribution assessment are
  complete** (Phases 0–5 and Phase 7).
  All measurements come from one frozen source, identifier
  `a50cd59fb5e6b37c7bc55b83abeac59b5a1814f124dfd6f4944fc2d7511c315c`.
- **The manuscript is revised and fits in 16 pages** (2026-11-22). The work
  started from the author-supplied corrected archive (D-001: A, verified).
  The ZIP was rebuilt independently, and the rebuild is byte-identical. The
  author declarations are still missing (D-002, D-003), so the output is a
  **review package**, not a submission package.
- **The evidence supports a candid engineering-integration claim, not a
  new access-control model** (`contribution_assessment.md`). An originality
  risk remains with respect to ECAC, p2panda-auth, Keyhive and two recent
  preprints.

## What was fixed (code)

| Phase | Change | Evidence |
| --- | --- | --- |
| 1 | **Authorization is enforced by default.** `AuthorizationMode {Enforced (default), LegacyCompat}`, set by the TOML `mode` key (missing = enforced; unknown = error). The implicit compatibility mode is gone: before, a history without GRANT/REVOKE applied every signed DATA event. The mode is bound into the configuration digest (domain `ECAC_AUTHORITY_V2`) and so into every audit run. Rules version `equack-replay-v3`. The CLI, node, benches and `replay_permute` report the mode. DATA-only callers use an explicit `legacy_compat()`. | `round2_mode` (7 tests; it fails on the unmodified code), `round2_audit_mode` (4), `round2_cli_mode` (3); `semantics.md` §1, §7 |
| 2 | Trust-conflict rules K1–K3, S1–S4 and F1 are specified, with one test each. No rule was changed. | `round2_trust` (8 tests); mutation check M1–M7, each detected (`evidence/phase2/mutation_check/`); `semantics.md` §3 |
| 3 | Measurement code: fixture family with an independent oracle (`r2fixture`, `gen_policy_fixture`), `bench_policy_replay`, `bench_sync` scenario 2 (valid grants, three delivery orders), `bench_audit_cost` (real `AuditWriter`); read-only `EpochIndex::write_epochs()` with a unit test. | `evidence/pilot-p1`, `pilot-p2`; `evidence/phase3/focused-prefreeze` |

API consequences (`semantics.md` §1):

- The legacy entry points keep their signatures but now enforce with the
  empty configuration.
- `AuthorityError` has a new variant, `BadMode`.
- `AUTHORITY_DIGEST_DOMAIN` and `REPLAY_RULES_VERSION` have new values.
- Some CLI output lines gained `mode=`.

Preserved, as the plan requires:

- event encoding and identifiers;
- signatures;
- canonical ordering;
- positional grant/revoke rules;
- cross-issuer whole-epoch revocation;
- final-snapshot TrustView;
- the static role/tag table;
- full replay.

The round-1 traces reproduce bit-for-bit (below).

## What was clarified (documents)

- `semantics.md`:
  - the mode contract;
  - the replay and gate rules;
  - the trust rules with code and test references;
  - an example configuration (vendor, operator, contractor, technician)
    with its trade-offs;
  - the preserved limitations;
  - the relation to ECAC.
- Updated documentation: `README.md`, `docs/architecture.md`,
  `docs/audit.md`, `docs/policy-model.md`, `docs/eval/README.md` (round-2
  reproduction path).
- `related_work_sources.md`: primary-source notes, with quotes and page
  references, for ECAC (CODASPY 2025), p2panda-auth 0.8.1 and the Keyhive
  notebook. Two recent preprints were found: GUARDTs, arXiv:2611.08083,
  and Jacob et al., arXiv:2604.23560.
- `contribution_assessment.md`: the four questions, a scenario and
  requirements comparison, the defensible claim and the originality risk.
- `claims.md`: every number mapped to its source, configuration, raw
  evidence, aggregation and manuscript location. The round-1 results are
  marked.

## What was measured

All on one i7-1355U laptop. The CPU frequency was not fixed (`powersave`
governor, turbo on), so the timings are indicative.

| Experiment | Result | Evidence |
| --- | --- | --- |
| A. Authorization-enabled replay | 10/10 cases match the oracle, with identical digests over 5 trials. Enforced chain replay is within 3% of DATA-only replay of the same events: 0.993 at 10K, 0.974 at 100K, 4.26 s at 100K. It is 4–5% above hb-chain. The gate cost is not isolated, because the skipped writes do less CRDT work. DAG8: superlinear CRDT cost from unmemoized ancestor checks (DATA-only 60.5 s, enforced 9.3 s at 100K). | `evidence/r2-final-1/A`, `summary/` |
| B. Three-node partition (in-process) | Local views checked before healing. After healing, all three delivery orders give 650 applied and 250 `revoked_cred`, with one digest. Pre-revocation writes and the other subject's writes are kept. | `r2-final-1/B` |
| C. Audit cost | Audit disabled 44.6 ms; audited 832.1 ms for 1,027 records, about 767 µs and 422 B per record, dominated by `sync_data`. Verified afterwards: chain, record count, `semantic_verify`, and the CLI audit-verify-full. | `r2-final-1/C` |
| Round-1 traces E1–E7 | Reproduced on the frozen source with no differences. The only changes are the expected ones: configuration digests, the mode line and the rules version. E1 now needs an explicit legacy-compat configuration; under the enforced default all 10,000 DATA events are denied. | `evidence/r2-traces-1/comparison.tsv` |
| E8 scenario 1 | Reproduced: 2,589,940 B, 6,000 messages, digest prefix `5e82f902fe0ca3a8` | `r2-final-1/B` |

Conditions: the 1-minute load average was 4.70 when measurement started,
after the release build. Every Part A case has CV ≤ 4.3%, except the
DATA-only DAG8 case at 100K (7.7%). No sample was discarded.

## What was revised (manuscript, Phase 6)

Details, with evidence for every changed statement and number, are in
`manuscript/LEDGER.md`.

- **Reconciliation (D-001: A).** The archive's root `equack.tex` hash
  matched the expected value. The archive's own patch, applied to the
  repository version, reproduces it exactly. The bibliography and all
  assets are byte-identical. A local build gives 16 pages
  (`manuscript/00-reconcile/`, `patches/03`).
- **Technical content (`patches/04`).**
  - Enforced-by-default mode contract and explicit legacy mode: §3.4, the
    §3.6 gate, Theorem 3.
  - Mode bound into the audit context; limits of run retention and the
    audit cadence cost (§3.5).
  - Trust-conflict rules (§3.2).
  - Vendor/operator/contractor configuration and the two revocation timing
    rules (Table 4).
  - Paradigm matrices removed, mechanism claims narrowed, and the
    closest-systems table extended from primary sources (Table 1).
  - Explicit ECAC-inspired, no-conformance statement (§2.5).
  - Rerun statement (§4.1).
  - E8 scenario 2 replaced (Table 8).
  - New E12 (Table 12) and E13.
  - Limitations, discussion, abstract and conclusion updated.
  - Four DOI fields corrected in `equack.bib`.
- **16 pages (`patches/05`).** The technical batch gave 18 pages. The page
  budget was restored without changing fonts, margins or spacing:
  - repeated prose removed;
  - a figure that duplicated Tables 9 and 11 removed;
  - the module-mapping table and the "five elements" list removed;
  - the generic gossip/anti-entropy figure removed.

  The evidence review also found and fixed five statements, R1–R5:
  - the environment claim;
  - E12's theorem mapping;
  - an RSS unit;
  - the scope of legacy mode;
  - the rerun scope.

## What was deferred or not done

- **Declarations** (D-002): none was written or assumed. The manuscript
  has no free space. Fitting the declarations inside 16 pages needs two
  figure removals (D-003, measured in
  `manuscript/checks/declarations-room-r2.txt`).
- **Not cited:** the two recent preprints (author decision).
- **No wording-only pass** on unchanged paragraphs. New text was written in
  short, active sentences (STE-guided). No ASD-STE100 compliance is
  claimed.
- **Not rerun:**
  - E9 at 20K, 50K, 250K and 500K (10K and 100K were re-measured within
    0.2%);
  - E10 storage;
  - E11 memory (round 2 reports RSS with a different definition);
  - the optional ten-batch audit cadence study (only an analytical estimate
    is given).
- **Not changed (disclosed in `semantics.md`):**
  - the K3 edge case (a key revocation that sorts before its registration
    has no effect);
  - the `as u32` wrap of status indexes;
  - the DAG8 ancestor-check cost (optimizing it would change the measured
    system).
- **Not built:** the `--features serve` server, because
  `crates/cli/src/server/ui/dist/` is absent in the baseline. It reports the
  mode through the shared loader.

## Test outcomes

All suites ran on the frozen source. The source identifier was unchanged
before and after (`evidence/phase7/source_id_*`).

| Suite | Baseline (`baseline/tests`) | Final (`evidence/phase7/full`) |
| --- | --- | --- |
| `cargo test --workspace` | 89 passed, 8 ignored | **110 passed**, 0 failed, 8 ignored |
| `-p ecac-core --features audit` | 71 / 4 ignored | **90** / 4 ignored |
| `-p ecac-store --features audit` | 19 / 4 ignored | **23** / 4 ignored |
| `-p ecac-cli --features audit` | 5 / 0 | **8** / 0 |
| `prop_topo` (`--features prop-topo`) | — | 1 passed |
| `revision_props` + `replay_policy_prop` `--include-ignored` | — | 6 passed |

Focused pre-freeze run: all 10 suites pass (`evidence/phase3/focused-prefreeze`).
No test was weakened, unignored or removed.

The ignored tests are the same as in the baseline (no new ones). Causes,
from the code:

- `m5_store` `append_and_get_roundtrip`, `parent_missing_then_arrives` and
  `integrity_scan_detects_corruption` need `ops.cbor` at the repository
  root, which does not exist.
- `m5_store::checkpoint_parity_matches_full_replay` is an unfinished stub:
  its op list is empty, so it returns at once.
- `count_e3_ops` needs an external `e3-policy.cbor` outside the repository.
- `fgcs_regressions::write_fgcs_fixtures` is a fixture generator, run on
  demand.
- `replay_policy_prop` passes with `--include-ignored` (above).
- `replay_prop::convergence_and_idempotence` passes when run explicitly,
  in 118 s (`evidence/phase7/ignored_checks/`).

Compiler warnings come only from `crates/store/tests/audit_chain.rs`, which
is unchanged from HEAD.

## Manuscript checks

| Check | Result | Record |
| --- | --- | --- |
| Corrected archive identity | root `equack.tex` = `10e7c3cd…5f83`; the archive patch reproduces it from `ad4ea21a…` | `manuscript/00-reconcile/` |
| Final build (`revision/fgcs-format/tools/build.sh`, fresh directory) | **16 pages**; 0 errors; 0 undefined references or citations; 0 multiply defined labels; 0 missing files; 0 overfull and 0 underfull boxes; 0 rerun requests; 0 missing characters; all fonts embedded; 1 BibTeX warning (Macaroons has no pages; not invented) | `manuscript/checks/build-final.txt`, `equack-final.log`, `pdffonts-final.txt` |
| Independent rebuild from the unpacked ZIP | 16 pages, same diagnostics; PDF and `.bbl` **byte-identical** to the packaged ones (`SOURCE_DATE_EPOCH` fixed) | `manuscript/checks/zip-rebuild.txt` |
| Composite figure sources in the ZIP | both compile standalone; text identical to the shipped composites | — |
| Rendered inspection | all 16 pages inspected; no clipped text, no overflow; floats follow their first reference; Table 1 set ragged-right for legibility; page 16 ends with the last biography | — |
| Obsolete wording | no "compatibility mode" or "authorization mode" qualifier left in the text or in any figure | `manuscript/LEDGER.md` §D |
| Patches 03–05 | applied in order to the baseline manuscript from the verified snapshot; result byte-identical to the working tree | `patches/verification.txt` |
| Frozen source after the manuscript work | `a50cd59f…` unchanged; no measurement is invalidated | — |
| Official FGCS requirements | the Guide for Authors still returned HTTP 403 in round 2, so it is unverified | `SUBMISSION_CHECKLIST.md` |

## Material unresolved risks

1. **Originality.** The mechanisms exist individually. EQuack's distinct
   part is external multi-issuer credential evidence with in-band trust,
   plus replay-bound audit runs. No equivalent-task comparison with another
   system was run.
2. **Weaker concurrent-revocation semantics** than ECAC and p2panda-auth.
   The outcome is positional and depends on timestamps, as Part B shows.
3. **No Byzantine-tolerance claim**, a static configuration, and no
   confidentiality.
4. **Cost limits.**
   - Superlinear replay with concurrent writes to one register.
   - Every reconciliation is a full replay.
   - Audit cost is fsync-dominated, and the cost of repeated recording
     grows with the sum of the history sizes.
5. **Artifact availability.** The public HEAD `999571a` does not contain
   the revised code. Twenty-seven measured source files are untracked and
   must be committed (`SUBMISSION_CHECKLIST.md` §3).
6. **No free space in the manuscript.** Fitting the declarations inside 16
   pages needs further cuts (D-003). The removed gossip figure, and other
   page-budget cuts the author may want back, compete for the same space.

## Deliverables

| Path (under `revision_round2/`) | Status |
| --- | --- |
| `STATUS.md`, `DECISIONS.md` | current; D-001 answered (A); D-002 and D-003 pending |
| `baseline/` | complete (snapshot verified, 348 files) |
| `semantics.md` | complete |
| `tools/` | complete: `run_tests.sh`, `source_manifest.sh`, `run_experiments.sh`, `aggregate_r2.py`, `experiments.conf`, `run_traces.sh`, `make_patches.sh`, `mutation_check_trust.sh`, `capture_baseline.sh` |
| `evidence/` | `r2-final-1`, `r2-traces-1`, `phase1`, `phase1-2`, `phase2`, `phase3`, `phase7`; pilots `pilot-p1`, `pilot-p2`; `FROZEN_SOURCE_ID`, `source_manifest_v2_frozen.txt` |
| `claims.md`, `contribution_assessment.md`, `related_work_sources.md` | complete; final manuscript locations confirmed in `claims.md` |
| `manuscript/` | `00-reconcile/` (D-001 verification), `LEDGER.md`, `snapshots/` (reconciled, 18-page content stage, final), `checks/` (builds, ZIP rebuild, declarations room) |
| `patches/` | 01 code/tests, 02 docs, 03 manuscript reconciliation, 04 manuscript content, 05 manuscript 16 pages; all verified against a fresh baseline |
| `output/EQuack_FGCS_Overleaf_Round2.zip` | **review package**: 16 pages, independently rebuilt; no declarations (D-002) |
| `SUBMISSION_CHECKLIST.md` | complete for the current state |
