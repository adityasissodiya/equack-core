# Readability rewrite: status

Task: `EQuack_Claude_Sequential_Reading_Rewrite_Prompt.md` (sha256 `5fcae952…`), started 2026-11-25. Nothing has been committed, tagged, pushed, reset, cleaned or stashed. Study code, tests, fixtures and evidence were only read.

## Baseline (recorded before any edit)
- Authoritative manuscript: `revision_jisa/manuscript/work/equack.tex`.
  - Baseline sha256 `5f4aab7f65c1496041de7018eea40f194c9b18f4c34ce9b3b71fdbb2a56744ed`, 1,049 lines. It equals `source/equack.tex` in the review ZIP.
  - Rules `equack-replay-v4`; frozen source `032364a4…`.
- Snapshot: `baseline/manuscript-work-baseline.tar.gz` (`00826ddc…`) and the review ZIP; hashes in `baseline/SHA256SUMS`.
- Build: 17 pages, no LaTeX warnings, one inherited BibTeX warning (empty `pages` in `birgisson2014macaroons`).

## Current state
- `work/equack.tex` is the revised manuscript (single authoritative copy).
  - It is generated: `tools/assemble.py` applies the baseline plus `tools/equack.tpl` and documented POST edits.
  - Edit `tools/equack.tpl` / `tools/assemble.py`, then run `tools/finalize.sh <scratch-dir>`. Do not hand-edit `work/equack.tex`; the next finalize run would overwrite it.
- `work/highlights.txt` is edited by hand (`finalize.sh` only diffs it). Four highlights differ from the baseline; the fourth gained "concurrent" in round 12. See `diff/highlights.txt.diff`.

## Progress
1. [x] Baseline record, snapshot and build.
2. [x] Audit (`AUDIT.md`; sections 4–17 cover rounds 2–12, the Table 3 decision and Figures 2, 4, 5, 6 and 7).
3. [x] Structural rewrite.
4. [x] Preservation check: `checks/preservation_report.txt` PASS with 42 guards. `checks/figure_files.txt` shows that only Figures 2, 4, 5 and 7 differ from the baseline.
5. [x] Build and inspection of every page: 19 pages, 0 LaTeX warnings, 1 inherited BibTeX warning.
6. [x] Reader tests (11 rounds).
   - Rounds 1–6 are done (`REPORT.md`). The round-4 edits are in `assemble.py` under "Reader round 4" and in `tools/equack.tpl`. The 46 round-5 and 21 round-6 edits are in `assemble.py` under "Reader round 5" and "Reader round 6".
   - Round 6's substantive finding was decided by the author on 2026-11-26: one untested Table 3 row for subject timestamps in trust conflicts. It is applied in `assemble.py` under "Reader round 6, author decision", followed by one entry for the Table 3 caption. Contribution 2, §4.2 and the caption now say that four residual risks have no trace.
   - Round 7 is done (verdict "Partly"): S1 (key selection) is fixed in §3.2. S2 (check cost not isolated) needs new runs, so it is an author item (REPORT.md, open item 10). The 22 round-7 edits are in `assemble.py` under "Reader round 7".
   - Round 8 is done (verdict "Partly"): its three substantive findings are fixed in the text (15 edits under "Reader round 8" in `assemble.py`).
   - Round 9 is done (verdict "Partly"). Its 10 text fixes are under "Reader round 9" in `assemble.py`.
   - Its substantive finding (S1, Figs. 2 and 5) and the density of §3.2 are fixed by the round-10 edits ("Reader round 10" in `assemble.py`, `tools/fig2_fix.py`). No question is pending: Fig. 2 was relabeled through the FGCS-stage TeX overlay, an editorial change. The Fig. 5 redraw is open item 18 for the author.
   - Round 10 is done. Its verdict was "yes, with qualifications", the first yes. Its one substantive finding (the Fig. 5 drawing) and the verified minor fixes are the round-11 edits ("Reader round 11" in `assemble.py`, `tools/fig5_fix.py`).
   - Round 11 is done. Its verdict was "yes" with no substantive finding. Its minor findings are fixed by the 23 round-12 edits ("Reader round 12" in `assemble.py`). They were checked by the build, the preservation checks and inspection of every page. No twelfth reader was run.
7. [x] Overleaf ZIP; the clean-room rebuild matches the packaged PDF's text.
8. [x] Source diff: `diff/` (tex, highlights, bib).
9. [x] `REPORT.md`: the answer, rounds 1–11, the figures, the deliverable hashes and open items 1–21 for the authors.

The task is complete. What remains are author items (REPORT.md, "Author decisions and open items"): `[TO FILL]` fields, figure sources, the abstract's cost sentence, the evidence limits, and items 19–21.

## Figure 5: redrawn in TikZ, 2026-11-27 (author request)
- The author asked to replace the four-step prose of §3.2 with `EQuack_TrustView_TikZ.zip` and disliked its diagram. The redesign is `tools/fig5_trustview.tex`; `tools/assemble.py` (block after the POST loop) inserts it, moves the four steps to Appendix A.1 (`app:trustview-construction`) and writes the three-sentence lead-in. Details: REPORT.md, "Figure 5 redrawn in TikZ".
- `vc-validation-trustview-composite.pdf` and `tools/fig5_fix.py` are no longer used. The composite stays in `work/` and is left out of the ZIP (`tools/package.sh`).
- `checks/preservation.py` allows exactly this change (composite removed, one new TikZ picture marked by its `tvstep` style).
- Second version installed (the author found the first "waayy too wordy"): short labels only, about 55 words in the drawing; the step-3 consequence sentence is no longer repeated in Appendix A.1 because §3.2 states it.
- Build: 19 pages, 0 LaTeX warnings. Snapshot of the state before: `snapshots/pre-fig5-tikz-2026-11-27.tar.gz` (`7459bc76…`).
- No reader round has been run on this change.

## Figure 7: resolved 2026-11-26
- The author supplied `graphical-abstract.drawio`.
- The fix keeps the log of Figures 3–4, and both writes are skipped (the recommended option).
- Files:
  - original: `baseline/graphical-abstract.drawio`;
  - fixed source: `graphical-abstract.drawio`;
  - edit script: `tools/fig7_fix.py`;
  - renderer, no Chrome: `tools/drawio2svg.py`, then Inkscape to PDF.
- The installed PDF is `revision_jisa/manuscript/work/graphical-abstract.drawio.pdf` (`ab118ef9…` since round 6; baseline `a489fa64…`).

## Figures 4 and 6: round 4, 2026-11-26
- Figure 4 has no source. `tools/fig4_fix.py <baseline gossip-sync.drawio.pdf> <out.pdf> <scratch>` edits the author's PDF through Inkscape; the installed file is `9203053…` (baseline `be2d2483…`). The baseline PDF is in `baseline/manuscript-work-baseline.tar.gz`.
- Figure 2 has no draw.io source. `tools/fig2_fix.py <revision/fgcs-16page/pre-compression/manuscript/diagrams/userFacingJourney.drawio.pdf> <out.pdf> <scratch>` builds the composite: it redacts the old labels with MuPDF and sets the new ones in the FGCS-stage TeX overlay. The installed file is `04605ee9…` (baseline `65b5c3b0…`). The script checks the text layer and that no pixel outside the edited labels changed.
- Figure 5 has no draw.io source in the project. `tools/fig5_fix.py <baseline vc-validation-trustview-composite.pdf> <out.pdf> <scratch>` uses the same method on the author's export. Extract the baseline file from `baseline/manuscript-work-baseline.tar.gz` first. The installed file is `012734df…`.
- Figure 6 is TikZ in the source; its edits are listed in `checks/preservation.py`.
- Figure 7 was regenerated with the panel-3 position fix (round 4) and without "and VC expiry" in the bottom banner (round 6): source `d7191857…`, PDF `ab118ef9…`.

## Resume point
1. Expect `sha256sum revision_jisa/manuscript/work/equack.tex` = `59f749e2…` since the Figure 5 TikZ change of 2026-11-27 (PDF `967c8e77…`, 19 pages; ZIP `9b6e31aa…`; figure source `tools/fig5_trustview.tex` `3920ca7d…`; before it: tex `9e2f37ee…`; Figure 7 PDF `ab118ef9…`, source `d7191857…`; Figure 2 PDF `04605ee9…`, built by `tools/fig2_fix.py` from the FGCS-stage export `9175d893…`; the old Figure 5 composite `012734df…`, built by `tools/fig5_fix.py` from your export `19ba0b10…`, is no longer used).
2. If a reader result is missing, rerun the reader on `output/EQuack_JISA_2026-11-25_readability.pdf` with the protocol in `REPORT.md`.
3. Fix any substantive findings with `tools/equack.tpl` or `assemble.py` POST entries.
   - The round-3 to round-12 edits are in `assemble.py` under "Reader round 3" to "Reader round 12".
   - The scripts that applied them are in the scratchpad (`r3_apply.py` to `r12_apply.py`, and `r6b_apply.py`). They are not needed to rebuild.
4. Run `tools/finalize.sh <scratch-dir>`. Then update the deliverable hashes in `REPORT.md` (PDF `967c8e77…`, ZIP `9b6e31aa…` since 2026-11-27).
5. To re-render Figure 7 after editing the `.drawio`:
   1. `python3 -I tools/drawio2svg.py graphical-abstract.drawio <scratch>/f.svg`
   2. `inkscape <scratch>/f.svg --export-type=pdf --export-filename=revision_jisa/manuscript/work/graphical-abstract.drawio.pdf`
   3. `tools/finalize.sh <scratch-dir>`
