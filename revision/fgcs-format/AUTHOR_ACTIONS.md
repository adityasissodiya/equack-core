# Author actions after the FGCS formatting stage (2026-11-20)

The manuscript is formatted for FGCS using the stated specification:
`\documentclass[5p,times]{elsarticle}`, 18 pages at most. After the 16-page stage
(`revision/fgcs-16page/CHANGELOG.md`) the result is 16 pages, without declarations.
It is **not yet submission-ready**. The items below need facts or decisions that
only the authors can supply, or rules that could not be checked. Nothing was
submitted, committed, or published.

Two files hold drafts for review. They contain no author attestation:

- Declaration wording: `DECLARATIONS_DRAFT_FOR_REVIEW.md`
- Highlights: `highlights-DRAFT.txt`

## A. Declarations missing from the manuscript

| # | Item | State | Action |
| --- | --- | --- | --- |
| A1 | CRediT authorship statement | Missing | Assign the roles of each author |
| A2 | Declaration of competing interest | Missing | Choose and complete the statement |
| A3 | Data availability | Missing | Name the code tag or commit, and say where the evidence is (see C1) |
| A4 | Generative-AI declaration | Missing | Required by Elsevier policy (updated June 2026). Place it immediately before the references. Name the tools and versions for all stages. Only the formatting stage is recorded: Claude Code, `claude-opus-5-5` |
| A5 | Methods note on AI-assisted research code | Missing | Required by the same policy. Describe it in Section 4.1 |
| A6 | Funding | Present: the IEEE first-page footnote is now the title footnote (`\tnotetext`), same text | Confirm the grant numbers. Decide whether FGCS also needs a separate funding section |
| A7 | ORCID iDs | None in the source; none added | Add them in Editorial Manager if wanted |

## B. Requirements not verified

The FGCS Guide for Authors returned HTTP 403 (one attempt, 2026-11-20). The
8 January 2026 editorial-office announcement also returned HTTP 403. So the
working specification was taken from the task statement. Check these items
against the live guide:

| # | Item | Current manuscript | Note |
| --- | --- | --- | --- |
| B1 | Class and page limit | elsarticle `5p,times`, 16 pages (author target; limit 18). About 50 pt is free; the draft declarations would make it 17 pages (`revision/fgcs-16page/checks/declarations-room.txt`) | From the task statement; the source announcement was not readable |
| B2 | Abstract | 259 words, 3 paragraphs | Limit unknown. The checklist notes that one paragraph would exceed the STE sentence limit |
| B3 | Keywords | 10 | Maximum unknown |
| B4 | Highlights | Not in the manuscript. The unapproved draft is in `highlights-DRAFT.txt` (5 bullets, 74–84 characters) | Approve or discard it. Requirement at first submission unknown. Delete the header before upload |
| B5 | Graphical abstract | None was created. `graphical-abstract.drawio.pdf` is Figure 2 of the paper | Decide only if the guide requires one |
| B6 | Biographies and photographs | Kept: 4 entries under "Author biographies", same text and photos | Keep, move, or remove them as the guide states |
| B7 | Review anonymity | Not anonymized (names, affiliation, funding, GitHub user name in the code URL) | Confirm single- or double-anonymized review |
| B8 | Reference style | `elsarticle-num` (numeric, sorted and compressed) | From the working specification |

## C. Facts and links for the authors to fix

| # | Item | Action |
| --- | --- | --- |
| C1 | Code link | The footnote links `github.com/adityasissodiya/equack-core`. Its HEAD (`999571a`, "init") does not contain the revised code. After your review, commit and tag the code, then cite the tag or commit. The URL was not changed. Results belong to source digest `0e114f64…` |
| C2 | Four DOI fields hold a full URL | `MISTRY2020106382`, `DIFRANCESCOMAESA201993`, `DU2024101878` and `HASSELGREN2020104040` store `https://doi.org/10.1016/…` in the `doi` field. `elsarticle-num` adds its own resolver, so these four printed links point to `https://doi.org/https://doi.org/…` and do not resolve. Fix: delete the `https://doi.org/` prefix in those four fields. The bibliography was not changed, because this task did not allow bib changes. IEEEtran printed no DOIs |
| C3 | `birgisson2014macaroons` has no pages | Optional. BibTeX warns "empty pages". Add the pages only if the proceedings give them |
| C4 | Figure sources | Two figures (1 and 5) are composites: a redacted draw.io export plus a TeX text overlay (`diagrams/*-composite.tex`). The third composite, the former Figure 3, was removed in the 16-page stage. Correct the draw.io sources and re-export them before production. At high zoom, the overlay fills in Figure 1 cover small parts of the borders of the two corrected boxes, most visibly at their lower-right corners. The pre-format IEEE build shows the same thing |
