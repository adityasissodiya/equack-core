# Submission checklist (round 2)

Status on 2026-11-22: **not ready for submission**. No submission
readiness is claimed.

- The revised 16-page manuscript and the Overleaf **review package**
  (`output/EQuack_FGCS_Overleaf_Round2.zip`) are done, and the package was
  rebuilt independently (Section 4).
- 2026-11-23 (D-008): two removed diagrams were restored and D-003 A was
  withdrawn; the manuscript is now 17 pages without declarations
  (`STATUS.md`, "Diagram restoration"). The Round-2 ZIP and the v1
  co-author copy predate this change. The co-author copy was rebuilt from
  it as `output/EQuack_FGCS_Overleaf_CoauthorReview_v2.zip` (not for
  submission).
- 2026-11-23 (D-009): the overlays of Figures 1 and 7 no longer paint over
  neighbouring strokes. `equack.pdf` was rebuilt: the same 17 pages with
  identical text. The corrected draw.io source of Figure 7 still needs a
  PDF export (D-009 A–C). The co-author copy v2 predates this fix.
- The declarations wait for D-002. D-003 was answered (A), but with
  realistic texts it is not enough room on its own (D-005). Finalization
  packet: `finalization/PACKET.md` (2026-11-22).
- The official FGCS guide is still unverified (Section 1).
- A co-author review copy with markup and `[TO FILL]` slots is in
  `output/EQuack_FGCS_Overleaf_CoauthorReview.zip` (2026-11-22). It is not
  for submission (`STATUS.md`, "Co-author review copy").
- Nothing was committed, tagged, pushed, published or submitted.

## 1. Official FGCS requirements

| Source | Checked | Result |
| --- | --- | --- |
| FGCS Guide for Authors, https://www.sciencedirect.com/journal/future-generation-computer-systems/publish/guide-for-authors | 2026-11-21 | HTTP 403 (also on 2026-11-20) |
| same, with `?amp` | 2026-11-21 | HTTP 403 |
| https://www.elsevier.com/journals/future-generation-computer-systems/0167-739X/guide-for-authors | 2026-11-21 | HTTP 301 to the ScienceDirect guide (HTTP 403 on 2026-11-20) |
| Elsevier LaTeX instructions | 2026-11-20 (round 1, `revision/fgcs-format/FORMATTING_REPORT.md`); not re-read | All files at one folder level. Include `.tex`, `.bib`, `.bbl` and figures, plus only those classes and packages that are not in TeX Live. |
| Elsevier generative-AI policy (updated June 2026) | 2026-11-20 (round 1); re-read 2026-11-22 | The AI-use declaration goes in the manuscript, immediately before the references. AI-assisted research code must also be described in the Methods section. AI-edited references and AI-made explanatory images must be declared. |
| FGCS guide, re-checked | 2026-11-22 11:31 UTC | HTTP 403; the official guide-PDF route redirects to a generic page. Recorded as D-004 |
| Elsevier highlights page (general) | 2026-11-22 | 3–5 bullets, at most 85 characters each including spaces (general format; whether FGCS requires highlights is unverified) |

No unofficial mirror was used. Each item below is **unverified** until an
author reads the current guide, for example in a logged-in browser or the
journal's PDF instructions.

| # | Requirement | Current state (round-2 manuscript, 2026-11-22) | Author action |
| --- | --- | --- | --- |
| U1 | Page or length limit | 16 pages, elsarticle. The 16-page target is the authors' own; no FGCS rule was verified. | Confirm |
| U2 | Abstract length and form | 291 words, 3 paragraphs (counted 2026-11-22) | Confirm (D-004) |
| U3 | Number of keywords | 10 (counted 2026-11-22) | Confirm (D-004) |
| U4 | Highlights (required? count and length) | none in the package. A new draft from the final claims (5 bullets, 74–85 characters) is in `finalization/PACKET.md` §6; the round-1 draft is superseded | D-004 (required?), D-006 (approve) |
| U5 | Graphical abstract | Fig. 2 (`diagrams/graphical-abstract.drawio.pdf`) | Confirm |
| U6 | Competing-interest declaration | none; the manuscript has no free space (D-003) | D-002, D-003 |
| U7 | CRediT author statement | none | D-002 |
| U8 | Data and code availability statement | footnote link to the repository, whose HEAD lacks the revised code | D-002 and Section 3 |
| U9 | Generative-AI declaration and its placement | none. This round used Claude Code (model `claude-opus-5-5`) for code, tests, evidence scripts and documents. | D-002 |
| U10 | Review type (single- or double-anonymized) | names, affiliations, funding and a GitHub URL with the first author's user name are in the manuscript | Confirm; anonymize if required |
| U11 | Template (elsarticle options, reference style) | elsarticle, from the round-1 formatting stage | Confirm |
| U12 | Author biographies and photographs | present (4 entries) | Confirm keep, move or remove. Removing them would also free space for the declarations. |
| U13 | Reference metadata | four DOI fields corrected (resolver URL removed). The Macaroons entry has no pages (BibTeX warning; not invented). "Pre-alpha" for Keyhive is now verified in the official repository README (2026-11-22); proposed note K1 names that source (`finalization/PACKET.md` §6) | D-006 |
| U14 | Recent related work | Both preprints read in full on 2026-11-22 (`finalization/related_work_comparison.md`); citation text and two entries proposed; not yet in the manuscript | D-006 |

## 2. Author declarations (D-002, pending)

None of these was written or assumed:

- CRediT roles for each author;
- competing interests;
- funding confirmation (the title footnote names Vinnova 2024-02510,
  Horizon Europe COP-PILOT 101189819 and RemaNet 101138627);
- data availability;
- generative-AI use for all stages and tools.

`revision/fgcs-format/DECLARATIONS_DRAFT_FOR_REVIEW.md` holds unapproved
round-1 wording with placeholders. It is not an attestation. Without
approved texts, any output is labelled a review package.

## 3. Artifact publication steps (for the authors; none was performed)

The round-2 results were measured on the uncommitted worktree. The public
code link must point to a commit or tag that contains exactly the measured
source.

1. Review the patches in `revision_round2/patches/` and the deliverables in
   `revision_round2/`.
2. Commit on a branch of your choice. Commit these:
   - every file of the measured source. They are listed in
     `revision_round2/evidence/source_manifest_v2_frozen.txt` (132 files).
     27 of them are currently untracked and need `git add`:
     - `crates/core/src/authority.rs`, `crates/store/src/audit_runs.rs`
     - `crates/core/src/bin/{bench_policy_replay.rs,gen_policy_fixture.rs,r2fixture/mod.rs,r2fixture/files.rs}`
     - `crates/store/src/bin/bench_audit_cost.rs`
     - `crates/core/tests/{fgcs_regressions.rs,r2common/mod.rs,round2_mode.rs,round2_trust.rs}`
     - `crates/store/tests/{audit_runs.rs,round2_audit_mode.rs}`
     - `crates/cli/tests/{fgcs_cli.rs,round2_cli_mode.rs}` and
       `crates/cli/tests/fixtures/fgcs/` (8 files)
     - `revision_round2/tools/{source_manifest.sh,run_experiments.sh,aggregate_r2.py,experiments.conf}`
   - the documentation changes (`README.md`, `docs/`);
   - the evidence you want to publish: `revision_round2/evidence/` (no
     ignored files; no private key found by name search). Also the other
     `revision_round2/` documents and tools (`run_traces.sh`,
     `make_patches.sh`, `run_tests.sh` and the others).
   - Whether to publish `revision_round2/baseline/worktree_snapshot.tar.gz`
     (the recovery snapshot of the pre-round-2 worktree) is your choice.
     It is not needed for reproduction.
3. Check in a fresh clone of that commit:
   - `bash revision_round2/tools/source_manifest.sh --id` must print
     `a50cd59fb5e6b37c7bc55b83abeac59b5a1814f124dfd6f4944fc2d7511c315c`.
   - If it does not, the published source differs from the measured source.
     Find the differing files with `--out` and a `diff` against the frozen
     manifest.
4. Create a tag with a name you choose, and push the branch and the tag.
   Optionally archive the tag (for example Zenodo) for a DOI.
5. Cite that exact commit or tag (and the DOI, if any) in the
   data-availability statement and the code footnote. No tag or commit
   identifier was invented here.
6. Optional: rerun `run_experiments.sh` and `run_traces.sh` from the fresh
   clone to confirm reproducibility on your machine. Timing values will
   differ; decisions and digests must not.

## 4. Manuscript package (review package, done 2026-11-22)

| Item | State |
| --- | --- |
| Revised manuscript | `EQuack__…/equack.tex` `539ebf8a…`, `equack.bib` `aa108591…`; 16 pages; no font, margin or spacing change |
| ZIP | `output/EQuack_FGCS_Overleaf_Round2.zip` (SHA-256 in `output/SHA256SUMS`): `equack.tex` at the root, `.bib`, regenerated `.bbl`, final PDF, `README_OVERLEAF.md`, the six used figures plus the two composite sources, the four photographs. The README labels it a REVIEW PACKAGE. |
| Independent rebuild | unpacked into an empty directory and rebuilt: 16 pages, 0 errors, 0 undefined references, 0 overfull boxes, all fonts embedded; PDF and `.bbl` byte-identical to the packaged ones |
| Rendered inspection | all 16 pages |
| Patches | `patches/03`–`05`, verified on the baseline |
| Claims | final locations in `claims.md`; every change and number in `manuscript/LEDGER.md` |

Before submission, the authors must:

1. Answer D-002 and D-003, insert the approved declarations, rebuild, and
   check that the result is 16 pages.
2. Publish the code (Section 3) and put the commit or tag into the footnote
   and the data-availability statement.
3. Verify the official FGCS requirements (Section 1). The Elsevier LaTeX
   instructions ask for one folder level; the ZIP keeps `diagrams/` and
   `photographs/` for Overleaf. Flatten it for the Elsevier submission
   system if required (round 1 has a flat-export tool:
   `revision/fgcs-format/tools/export_flat.py`; check it before use).
4. Review the manuscript changes, especially the removed figures and tables
   (`manuscript/LEDGER.md` §A11 and §C).
