# 16-page stage: change log (2026-11-20)

Task: `EQuack_FGCS_16_Page_Prompt.md`. **Result: 16 pages** (pdfinfo and qpdf).
Nothing was committed, pushed, or submitted.

## Starting point

- The working manuscript from the formatting stage: `elsarticle[5p,times]`, 17 pages.
  Page 17 held the end of references 31–33 and the four biographies in the left
  column (632 of 682 pt). The right column was empty.
- Snapshot in `pre-compression/`:
  - `manuscript/`: TeX, bib, all diagrams, the photographs and the 17-page PDF. It
    includes the removed figure (`userFacingJourney-composite.{tex,pdf}` and
    `userFacingJourney.drawio.pdf`).
  - `export17/`: the 17-page review PDF, the source ZIP, the export folder and the
    path map.
- A rebuild of the snapshot gives the same text and 0 differing pixels
  (`pre-compression/BUILD-baseline.txt`). Per-file hashes are in `manuscript.sha256`.
  The code source digest was `0e114f64…`.
- Build command: `SOURCE_DATE_EPOCH=1795132800 FORCE_SOURCE_DATE=1
  revision/fgcs-format/tools/build.sh SRC OUT` (pdflatex, bibtex, then pdflatex twice).

## Retained changes

`tools/compress.py` applies these changes to the snapshot's `equack.tex`.

| Step | Change | Why it was kept |
| --- | --- | --- |
| BIO | `\authorbio`: the lines beside the photo cannot break (`\clubpenalties`). The old macro used a `\pagegoal` test that read stale page state. | The old macro left the "Author biographies" heading alone in a column (builds L1 and "A only"). In the final layout the change moves 0 pixels. |
| L1 | Tables 10–13: `[!htbp]` → `[!htb]` | Page 14 no longer has a column holding only Tables 10–12. |
| L4a | `fig:gossip-sync` and `fig:dag-setunion` (now Figures 3–4): `[!htbp]` → `[!htb]` | Needed. Without it, BIO+L1+A and BIO+A are 17 pages. |
| A | Former Figure 3 (user-facing journey) removed | Needed. Layout changes alone stayed at 17 pages. |

**Removals B, C and D were not needed and were not applied.**

## Attempts that were not retained

The full record of every build is in `checks/attempts.log`. "Last page" gives the
used height of the left and right columns, in pt out of 682.

| Attempt | Pages | Last page L/R |
| --- | --- | --- |
| L1a: Tables 10–11 only (reverted) | 17 | 632/0 |
| L1 with the old biography macro | 17 | 13/491 (heading split from the biographies) |
| BIO+L1+L2 (xurl) | 17 | 521/0 |
| BIO+L1+L2+L3 (Figure 2 at 0.85 width) | 17 | 365/0 |
| BIO+L1+L2+L4a, and BIO+L1+L2+L4b | 17 | 521/0 |
| All layout changes together: BIO+L1+L2+L3+L4b | 17 | 365/0 |
| BIO+L1+L2+A | 17 | 365/0 |
| BIO+L1+L2+A+B, and BIO+L1+L2+L3+A | 17 | 211/0 |
| BIO+L1+L2+L4a+A, BIO+L1+L2+L4b+A, BIO+L2+L4a+A, BIO+L4a+A | 16 | p16 675/632 |
| **BIO+L1+L4a+A (retained)** | **16** | **p16 675/632** |
| A only, with the old macro | 17 | 20/211 |
| BIO+L1+A, and BIO+A | 17 | 365/0 and 242/0 |

Reasons for not keeping the other changes:

- L2 (xurl) gained nothing.
- L3 and L4b were not needed.
- Figure borders are at most 7 pt, so the figures were not cropped.

## Removal A: what was checked

The figure showed eight steps: a request, then a signed event (who, what, when, and
the parents seen), then the log as evidence that is not yet final, then late sync,
replay, the default-deny check, CRDT update (MV-register, OR-set), and the same
answer on every device. Each step is also stated in the remaining text or figures:

- the signed header with parent links, HLC timestamp, producer key and typed payload
  (Section 3);
- set-union merge and tolerance of late, duplicate and out-of-order arrival
  (Figures 3–4, Section 3);
- replay from the initial state in canonical order, and the default-deny gate
  (Section 3);
- "An event that fails a replay check stays in the log but has no effect"
  (Section 3);
- only authorized DATA events reach the MVReg and OR-Set CRDTs (Section 3);
- convergence (R2, Theorem 2);
- decisions stay tentative until logs synchronize (Discussion).

The figure held no measurement and no qualification that is missing elsewhere.

Changes made by A:

- The introduction sentence became "Figure 2 summarizes the entire model." The
  following reference to the notation table is unchanged.
- The deleted figure had no other reference. Later figures renumbered
  automatically (old 4–9 → 3–8).
- The asset stays in the snapshot and, unused, in the working `diagrams/` folder. It
  is not exported and not offered as supplementary material.

## Verification

- **Build.** 0 errors, undefined references or citations, multiply defined labels or
  missing files. The one overfull box is the 1.9 pt elsarticle first-page footer
  (class, unchanged). 0 underfull boxes, all fonts embedded. An extra pdflatex pass
  leaves the text unchanged.
- **Content check.** `tools/check_compression.py` passed 44 of 44 checks (`checks/compression-check.txt`):
  - unchanged: citation keys, labels, references, tables, the algorithm, display and
    inline math, theorem headings, section headings, URLs, numbers, front matter,
    biographies, `.bib` and `.bbl` (33 entries);
  - the body is byte-identical apart from the allowed changes;
  - captions Figure 1–8 and Table 1–13 are present;
  - four photographs are on page 16, and no text lies outside the page boxes.
- **Diff review.** All 8 hunks of the `equack.tex` diff were reviewed by hand: the
  macro, the sentence, the removed figure, and six float specifiers.
- **Page inspection.** All 16 pages were rendered and inspected:
  - pages 1–4 are pixel-identical to the 17-page version;
  - the overlays of Figures 1 and 5 are correct;
  - page 14: Tables 10–11 are on the left and Tables 12–13 on the right, with no
    column holding only floats;
  - page 16: references 13–33 and the four biographies with photographs.
- **Export.** The source ZIP (15 flat files) was built in a clean room, with and
  without BibTeX. Both builds give 16 pages, identical text and 0 differing pixels
  (`checks/export-cleanroom.txt`).
- **Patch.** `revision/patches/05-manuscript-16page.patch`. Applying it to the
  snapshot gives the working manuscript, and pre-format plus patch 04 gives the
  snapshot (`checks/patch05.txt`).

## Declarations: not resolved

- No approved declarations are in the manuscript; only drafts exist. **The 16-page
  count applies to the manuscript without declarations.**
- Room left: about 50 pt, roughly 4 body lines, at the end of page 16's right column.
- A scratch build with the draft wording (placeholders kept) gives 17 pages.
  Applying B, C and D as well still leaves 95 pt on page 17
  (`checks/declarations-room.txt`).
- After the declarations are approved, the 16-page target needs a new decision.
