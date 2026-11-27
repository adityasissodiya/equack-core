# FGCS packaging checklist (prepared 2026-11-20; nothing submitted)

The official FGCS Guide for Authors could not be read, so none of its
requirements is confirmed here. No template or layout change was applied;
`revision/patches/04-manuscript-format.patch` is empty. The authors must check
each item below against the current guide before they submit.

## Access record

| Date | Source | Result |
| --- | --- | --- |
| 2026-11-20 | https://www.sciencedirect.com/journal/future-generation-computer-systems/publish/guide-for-authors | HTTP 403 |
| 2026-11-20 | https://www.sciencedirect.com/science/journal/0167739x/publish/guide-for-authors | HTTP 403 |
| 2026-11-20 | https://www.elsevier.com/journals/future-generation-computer-systems/0167-739X/guide-for-authors | HTTP 301 to the previous URL, then 403 |
| 2026-11-20 | https://shop.elsevier.com/journals/future-generation-computer-systems/0167-739X | Readable. Aims and scope only (distributed systems, IoT, security, protocol verification); no author requirements |
| 2026-11-20 | Web search | Unofficial copies only: a 2017 "Author Information Pack" mirror on a university library site and a 2027 special-issue LaTeX preview. Not used as evidence. Special-issue calls do not set the general requirements. |

## Current state of the manuscript (facts)

- Class `IEEEtran` (journal, letter paper). 16 pages, 9 figures, 13 tables.
- The abstract has three paragraphs and about 256 words (rough count of the source text).
- 10 "Index Terms".
- IEEE-style author biographies with four photographs.
- Funding is stated in a first-page footnote. A footnote links the code (`github.com/adityasissodiya/equack-core`).
- There are no highlights and no CRediT, competing-interest, data-availability, or generative-AI statements.
- All fonts are embedded (`pdffonts`).
- `elsarticle.cls` and `elsarticle-num.bst` are installed locally (TeX Live 2023) if a template change is needed.

## Checklist

| # | Item | Current state | Action (owner) |
| --- | --- | --- | --- |
| 1 | Article type | Regular research article | Submit as a new FGCS submission, not as a resubmission of the IEEE manuscript (authors) |
| 2 | Template and layout | IEEEtran | Confirm whether a first submission may use any layout or must use `elsarticle`. Put any change in a separate formatting diff (patch 04) after the technical and STE diffs (authors) |
| 3 | Biographies and photographs | IEEE style, 4 entries | Keep, move, or remove as the guide states (authors) |
| 4 | Abstract | 3 paragraphs, about 256 words | Confirm the word limit and whether one paragraph is required. One paragraph would have 15 sentences (4 + 5 + 6), so it would exceed the STE six-sentence limit. Shorten it to six sentences, or record the abstract as an STE exception (authors) |
| 5 | Keywords | 10 IEEE "Index Terms" | Confirm the maximum number and change the environment to "Keywords" if a template change is made (authors) |
| 6 | Highlights | None | If required, see the draft below; confirm the count and length limits (authors) |
| 7 | Graphical abstract | `diagrams/graphical-abstract.drawio.pdf` (Fig. 2) | Optional in the unofficial 2017 copy; confirm. Its text was checked and contains no withdrawn claim (authors) |
| 8 | Declarations | None in the manuscript | The authors must write them; nothing was drafted: CRediT roles, competing interests, funding (check the grant numbers in the footnote), and the use of generative AI. This revision used an AI coding assistant for code, tests, evidence scripts, and manuscript edits. Declare it as the guide requires (authors) |
| 9 | Code and data availability | The footnote links the public repository, but its HEAD (`999571a`, "init") does not contain the revised code | After review: commit (including the untracked files listed in the report), tag, and cite the tag or commit. An archived release with a DOI is optional. The reported results come from source digest `0e114f64…` (`revision/claims.md`) (authors) |
| 10 | Raw evidence | `revision/evidence/` | Some logs contain absolute local paths; remove or replace them before publishing the evidence (authors) |
| 11 | Figures | Three figures carry TeX overlays over redacted text, because the draw.io sources are missing | Correct the draw.io sources and re-export the figures before production; confirm the figure-file rules (authors) |
| 12 | Reference style | IEEE numeric (`IEEEtran.bst`) | Confirm whether the first submission needs a specific style. Bibliography titles were not changed (authors) |
| 13 | Review anonymity | Names, affiliations, funding, and a GitHub URL with the first author's user name | Confirm single- or double-anonymized review. If anonymized: separate title page, anonymized code link (authors) |
| 14 | Length | 16 two-column pages | Confirm any limit (authors) |
| 15 | Prior review history | IEEE reviews not in the workspace | Answer any form question about earlier reviews as asked; do not conceal or invent (authors) |
| 16 | Cover letter, suggested reviewers | None | Authors |
| 17 | Submission | Not done | Do not submit until items 2–15 are resolved (authors) |

## Draft highlights (optional; for the authors to edit or discard)

Each line is 85 characters or fewer, a common Elsevier limit that is not confirmed for FGCS:

- A signed causal log holds data, credentials, grants, revocations, and trust evidence
- Replicas with the same events and configuration compute the same decisions
- A revocation removes the operations that sort after it in canonical replay order
- Only keys with a right in a pinned configuration can grant, revoke, or add trust
- Audit runs bind recorded decisions to the event set, configuration, and rules
