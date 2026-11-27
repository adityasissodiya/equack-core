# EQuack: FGCS formatting report (2026-11-20)

**Result: formatted for FGCS using the stated specification, 17 pages (limit 18).**

> **16-page stage (2026-11-20).** The manuscript, `EQuack_FGCS.pdf`, the export and
> `EQuack_FGCS_Source.zip` are now the 16-page version (`revision/fgcs-16page/CHANGELOG.md`).
> The 17-page outputs described here are in `revision/fgcs-16page/pre-compression/export17/`.
> `tools/run_all.sh` now stops unless `FGCS_FORMAT_STAGE_ONLY=1` is set.
It is not fully submission-ready yet. The declarations are missing, the FGCS
guide could not be read, the public code link does not point to the revised code,
and four DOI fields need a fix. See `AUTHOR_ACTIONS.md`.

This stage changed layout only. No code, configuration, experiment, evidence,
claim, number, or wording was changed. Nothing was committed, pushed, or
submitted.

## 1. Specification and sources

| Source (read 2026-11-20) | Result |
| --- | --- |
| FGCS Guide for Authors (sciencedirect.com), one attempt | HTTP 403 |
| FGCS editorial-office announcement, 8 January 2026 (hpc-announce archive) | HTTP 403 |
| Elsevier LaTeX instructions | Readable: all files at one folder level, no subfolders; include `.tex`, `.bib`, `.bbl` and figures; include only classes and packages that are not in TeX Live |
| Elsevier generative-AI policy (updated June 2026) | Readable. Used only for the declaration items (`AUTHOR_ACTIONS.md` A4–A5, `DECLARATIONS_DRAFT_FOR_REVIEW.md`) |

Working specification, as stated in the task:

- `\documentclass[5p,times]{elsarticle}`.
- At most 18 manuscript pages, including figures, tables, and references.
- No manual change to class margins, font sizes, line spacing, or columns.

The special issue's category and deadlines were not adopted. No rules were
invented for the abstract, keywords, anonymity, biographies, or a graphical
abstract.

## 2. Class, toolchain, and build

| Item | Value |
| --- | --- |
| Class | `elsarticle` 3.3 (2020/11/20), options `5p,times` (twocolumn, A4, txfonts); `\journal{Future Generation Computer Systems}` |
| Bibliography | natbib 8.31b, numeric, `\biboptions{sort&compress}`; `elsarticle-num.bst` 2.1 |
| Toolchain | TeX Live 2023/Debian: pdfTeX 1.40.25, BibTeX 0.99d |
| Build command | `revision/fgcs-format/tools/build.sh SRC_DIR BUILD_DIR` runs pdflatex, bibtex, pdflatex, pdflatex with `SOURCE_DATE_EPOCH=1795132800` and `FORCE_SOURCE_DATE=1` |
| Whole stage | `revision/fgcs-format/tools/run_all.sh`. It regenerates every output below and the evidence in `checks/`. Two runs gave the same ZIP hash |
| Pages | **17** (A4). The IEEE version had 16 pages on letter paper |

## 3. Changes

`equack.tex` is generated from the pre-format snapshot by
`tools/convert_to_elsarticle.py`. Each edit in that script must match the source
exactly, or the script stops.

| Change | Reason |
| --- | --- |
| `IEEEtran` → `elsarticle` `[5p,times]`, plus `\journal{…}` | Working specification |
| `\usepackage{cite}` → `\biboptions{sort&compress}` | `cite` conflicts with natbib. The citations stay sorted and compressed |
| Title, authors, and affiliation moved to the `frontmatter` environment. The four authors keep their order, with `\ead` e-mails and `\corref`/`\cortext` for the corresponding author. One `\affiliation[ltu]` holds the original text, split into `organization`, `addressline`, and `country` | Class frontmatter. The label gives every author the same mark as the affiliation (an unlabeled affiliation printed a mark that no author carried) |
| Funding footnote: IEEE `\thanks` → `\tnotetext` on the title. Same text, still on page 1 | Class mechanism for title notes |
| `\pdfstringdefDisableCommands{…}` | elsarticle copies `\title` and `\author` into the PDF metadata. This drops the footnote marks there and removes 4 hyperref warnings. Title and author metadata are correct |
| `IEEEkeywords` → `keyword` with `\sep` | 10 keywords, same text and order |
| `\bibliographystyle{IEEEtran}` → `elsarticle-num` | Elsevier numeric style. `equack.bib` is byte-identical |
| `IEEEbiography` → `\authorbio` macro under "Author biographies" | IEEE-only environment. The macro keeps the same photos, the same `width=1in,height=1.25in,clip,keepaspectratio`, `\footnotesize` text as in IEEEbiography, and the same text |
| Three inline TikZ overlays → `\includegraphics` of standalone composites `diagrams/*-composite.pdf`, built from `diagrams/*-composite.tex`, at the same widths | Image and overlay now scale as one vector PDF (§5) |
| `\footnotesize` in Tables 6 and 10–13 | IEEEtran sets every table float in `\footnotesize`; elsarticle does not. Two of these tables overflowed the column, by 21 pt and 41 pt |
| `\allowbreak` after `::` in 5 module paths; `[style=unboxed]` on the R1–R5 list; `\hspace{0pt}` after the hyphen of "authorization-reconciliation"; `sloppypar` around the first paragraph of Section 3.2 | IEEEtran sets `\sloppy` for the whole document; elsarticle does not. Without these, 5 lines ran into the margin, one by 109 pt. All fixes are local; there is no global `\sloppy` |
| Figure 2: `[!htbp]` → `[!t]` | Figures 2 and 3 had formed a float-only page that the IEEE layout did not have. The page count is unchanged |

Not changed: all other packages; the author's `\raggedbottom`,
`\setlength{\emergencystretch}{1em}`, `\hbadness=10000`, `\vbadness=10000`, `\vfuzz=2pt`;
the figure caption-skip hooks; and all text, mathematics, tables, captions,
labels, and citations.

All cross-references to sections, tables, figures, and algorithms already used
`\ref`; no hard-coded number was found. The four theorems are numbered by hand in
their bold headings ("Theorem~1" to "Theorem~4"), not by a theorem environment.
The 5 references to them in the text ("Theorem~3", "Theorem~4", "Theorems~1--4")
and the 26 T1–T4 labels in Section 4 are plain text. They do not depend on the
class, so they were not changed.

## 4. Build, reference, and asset checks (final build)

| Check | Result |
| --- | --- |
| LaTeX errors, undefined references or citations, multiply defined labels, missing files, rerun requests | 0 |
| Overfull boxes | 1, a class defect, not content. In elsarticle 3.3, `\ps@pprintTitle` leaves a space after the `\hbox to \textwidth` of the first-page footer, so the footer box is 1.9 pt too wide. It occurs in a minimal elsarticle document with only a title and an author, in the `5p`, `3p`, and `preprint` options alike. Fixing it would need a class override |
| Underfull boxes, with the author's settings | 0 reported |
| Underfull boxes, diagnostic build without `\hbadness`, `\vbadness`, `\vfuzz` (`checks/diagnostic-badness.txt`) | IEEE pre-format: 72 lines (50 at badness 10000). elsarticle: 64 lines (38 at badness 10000). They are loose lines in narrow table cells, in URLs in a footnote and the references, and in the one `sloppypar` paragraph. No underfull vbox |
| BibTeX warnings | 1: "empty pages in birgisson2014macaroons". elsarticle-num reports it; IEEEtran.bst did not (`AUTHOR_ACTIONS.md` C3) |
| Bibliography | 33 entries = the 33 cited keys. All 48 citation occurrences are unchanged and in the same order |
| Links | All 9 URL links of the IEEE PDF are present. The new style also prints 23 DOIs (IEEEtran.bst printed none). 19 have the usual form `https://doi.org/10.…` (the links were not opened). 4 point to `https://doi.org/https://doi.org/…`, because their bib field already holds a URL. This is a data error in the bib, recorded in `AUTHOR_ACTIONS.md` C2 and not fixed, because the bib must not change in this task |
| Fonts | All embedded; no Type 3 fonts (`checks/fonts.txt`) |
| Every page rendered and inspected | All 17 pages at 100 dpi, plus zooms: the frontmatter at 220 dpi, the display mathematics at 220 dpi, and the composite overlays at 400 dpi. No clipped material, no float-only page, and no figure separated from its caption. One small point: under txfonts, the sans-serif "H(" in the hash definitions sits tight, but it is legible. The inspected build and `EQuack_FGCS.pdf` differ in 0 pixels on all 17 pages (100 dpi) |

Visible style differences that come from the class or the style, not from the
source:

- "Figure 1:" and "Table 1:" captions; Arabic section and table numbers.
- Left-aligned display equations (elsarticle loads `fleqn`); Times math from
  txfonts.
- The first-page footer "Preprint submitted to Future Generation Computer
  Systems" with the build date.
- "accessed:" in lower case where a bibliography note starts mid-sentence
  (`elsarticle-num` changes the case of notes).

## 5. Figure-composite checks

The three corrected figures are Figure 1 (offline enforcement), Figure 3 (user
journey), and Figure 6 (TrustView). Each is one standalone vector PDF: the
redacted draw.io export plus the TeX overlay of the technical revision.

- **Same drawing.** The `tikzpicture` code in each `*-composite.tex` is identical
  to the former inline code; only the image path changed. The fill colours are
  identical (`check_preservation.py`).
- **Same pixels.** At 300 dpi and equal width, the old inline rendering and the
  composite differ in 0 pixels (Figures 3 and 6). Figure 1 differs in 247
  anti-aliasing pixels, and none of them differs by more than 30 % in intensity.
- **Same scale.** Image and overlay now scale together, at the former widths:
  `\textwidth`, `0.85\textwidth`, and `0.91\textwidth`.
- **Reproducible.** `tools/build_composites.sh` builds byte-identical PDFs. All
  fonts are embedded.
- **Final PDF, 400 dpi.** All corrected text is present, legible, aligned, and
  unclipped:
  - Figure 1: "The update comes before the revoke in the replay order." and
    "Order: grant, revoke, update. The revoke closes the access."
  - Figure 3: "6. Permission check. (default deny)".
  - Figure 6: "TrustView (final snapshot)".
- **Known artifact.** In Figure 1, the overlay fills cover small parts of two box
  borders. The pre-format IEEE build shows the same thing (`AUTHOR_ACTIONS.md` C4).
- No baseline diagram was restored, and no wording was changed.

## 6. Content-preservation review

- `tools/check_preservation.py` compares the pre-format and formatted sources:
  56 checks, 0 failures (`checks/preservation.txt`). It finds identical:
  - citation keys (48, in order), labels (42), and cross-references (70);
  - 9 figures, 13 tables (all 13 tabular bodies byte-identical), the algorithm,
    and all 23 captions;
  - the display mathematics (8 blocks) and the 315 inline math segments;
  - the 4 theorem headings, sections, subsections, and the R1–R5 items;
  - the footnote and the URL;
  - the title, the abstract (15 sentences, same paragraphs), the 10 keywords in
    order, the funding text, the author names and order, the e-mails, the
    corresponding author, the affiliation text, and the biographies (text and
    photos);
  - the bib file and every unchanged asset (byte-identical).
- **Body text.** From the Introduction to the end of the Conclusion, the body is
  **byte-identical** to the pre-format body once the listed formatting edits are
  removed: 5 × `\allowbreak`, 1 × `\hspace{0pt}`, 1 × `sloppypar`,
  1 × `[style=unboxed]`, 5 × `\footnotesize`, 1 float specifier, and the 3
  composite blocks.
- **Manual review.** I reviewed all 18 diff hunks of `equack.tex` by hand. Each
  one is a row of §3. No number, unit, inequality, quantifier, condition,
  assumption, result statement, citation association, or table cell changed.
- These checks support the manual review; they do not prove that the meaning is
  the same.

## 7. Submission-source export

| Item | Value |
| --- | --- |
| Archive | `revision/fgcs-format/EQuack_FGCS_Source.zip`: 16 files at one level, no folders. SHA-256 `20533da9…05c1`. Contents: `equack.tex`, `equack.bib`, `equack.bbl`, 8 figure PDFs, `fig-eval-replay-cost.tex` (pgfplots, inline data), and 4 photographs |
| Path map | `export/PATH_MAP.tsv` (`diagrams/x` → `x`, `photographs/y` → `y`; no basename clashes). Only the image and input paths in the exported `equack.tex` differ from the working copy |
| Not exported | Unused files (`fig-eval-replay-throughput.tex`, `key-rotation-confidentiality.drawio.pdf`), the composite sources and their redacted base images (the composite PDFs are exported), the build PDF, and all code, logs, reports, and patches. No class or style file is bundled, because all are in TeX Live |
| Clean-room builds | The archive was unzipped into an empty temporary directory and built with `openin_any=p`, `openout_any=p`, and no `TEXINPUTS`: once with BibTeX, once with only the shipped `.bbl`. Both give 17 pages, the same text as the working build, and 0 differing pixels on all pages at 100 dpi. BibTeX regenerates the shipped `.bbl` byte for byte (`checks/export-cleanroom.txt`) |
| Byte differences | Only the 8 embedded image paths that pdfTeX records (`/PTEX.FileName`, `./diagrams/x.pdf` → `./x.pdf`) and the xref offsets that shift with them |
| Review PDF | `revision/fgcs-format/EQuack_FGCS.pdf`, from the clean-room build: 17 pages, SHA-256 `ad418222…5eb6` |

## 8. Formatting patch

- **Patches 01–03 reproduce the starting manuscript.** `equack.tex` equals the
  output of patch 03, and `equack.bib` equals the bib after patch 02. So the empty
  `revision/patches/04-manuscript-format.patch` was filled. Patches 01–03 were not
  touched.
- **Base.** `revision/fgcs-format/pre-format/manuscript/`, described in its
  README.
- **Content.** The patch is in git format, 209 414 bytes, SHA-256
  `0ec0aec3…bdfa`. It changes `equack.tex` and adds the three
  `diagrams/*-composite.tex` files and the three `*-composite.pdf` files (in git
  binary form). `equack.pdf` is a build output and is excluded.
- **Verified** by `tools/make_format_patch.sh` (`checks/patch04.txt`):
  - `git apply` on a fresh copy of the base reproduces the formatted manuscript
    exactly;
  - `git apply --check -R` succeeds on the working tree.
- **Regeneration.** Use `tools/make_format_patch.sh` or `tools/run_all.sh`. Do
  not rerun `revision/tools/make_patches.sh` now: its last stage would replace
  patch 04 with a text-only diff that does not contain the composite files.
  `run_all.sh` also regenerates `equack.tex` from the pre-format snapshot, so a
  direct edit of the working `equack.tex` is lost when it runs.

## 9. Code, configuration, and evidence unchanged

- **Protected files.** `tools/protected_manifest.sh` hashes every repository file
  except `.git`, the cargo `target` directories, the manuscript directory,
  `revision/fgcs-format/`, and patch 04. That is 333 files: crates, tests,
  configurations, experiments, `revision/evidence/`, the snapshots, patches
  01–03, and the earlier reports. The manifest before and after is identical
  (`protected-manifest.before.txt` and `.after.txt`, SHA-256 `a85765af…`).
- **Digest and status.** The source digest is still `0e114f64…`. `git status
  --short` is identical to the start (63 entries). HEAD is `999571a`.
- **Not run.** No Cargo command, test, experiment, or `fill_manuscript.py`.

## 10. Files

| Path | Content |
| --- | --- |
| `EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/equack.tex`, `equack.bib` | Converted working manuscript (the bib is unchanged) and its build `equack.pdf` |
| `…/diagrams/*-composite.tex`, `*-composite.pdf` | The three corrected figure composites |
| `revision/fgcs-format/EQuack_FGCS.pdf` | Review PDF, 17 pages |
| `revision/fgcs-format/EQuack_FGCS_Source.zip`, `export/` | Verified source archive, its unpacked copy, and the path map |
| `revision/patches/04-manuscript-format.patch` | Formatting-only patch |
| `revision/fgcs-format/AUTHOR_ACTIONS.md` | Open declarations and unverified requirements |
| `revision/fgcs-format/DECLARATIONS_DRAFT_FOR_REVIEW.md`, `highlights-DRAFT.txt` | Drafts for the authors; neither is in the manuscript |
| `revision/fgcs-format/pre-format/` | Starting manuscript, baseline build record, git state, and digest |
| `revision/fgcs-format/checks/` | Build logs and summaries, the diagnostic build, preservation, export, and patch verification |
| `revision/fgcs-format/tools/` | `run_all.sh`, `convert_to_elsarticle.py`, `build.sh`, `build_composites.sh`, `check_preservation.py`, `export_flat.py`, `make_format_patch.sh`, `protected_manifest.sh` |

`revision/FGCS_packaging_checklist.md` and `EQuack_FGCS_Revision_Report.md`
still say that patch 04 is empty. They are outputs of the earlier stage and were
left unchanged; this report supersedes that statement.
