# EQuack (FGCS revision): co-author review copy, v2

**Not for submission.** This copy was prepared on 2026-11-23 so that all
authors can review the proposed final changes and supply the facts that
only they can give. It replaces the review copy of 2026-11-22 (v1). The
submission version will be built separately from the approved texts.

**New in v2.** Two diagrams that earlier revision stages had removed are
back, and the two figures that v1 had removed stay. Text that the figures
now show was removed. Everything else is as in v1. See "Already applied"
below and `notes/diagram_restoration.md`.

## Open it on Overleaf

- Upload the ZIP with *New Project → Upload Project*. The main file is
  `equack.tex`. Use pdfLaTeX (Overleaf's default); Overleaf runs BibTeX
  itself.
- `equack.pdf` is the reference build of this copy: 17 pages, no errors,
  no undefined references, no overfull lines. BibTeX gives one warning:
  the Macaroons reference has no page numbers (none were invented).

## How the changes are shown

- Blue text with a tag such as **[R1]** or **[P2]**: proposed new text.
- Red struck-through text: proposed deletion. The blue text after it
  replaces it.
- Orange **[TO FILL: …]**: facts that the authors must supply.
- To read the paper with every proposal accepted, change
  `\reviewmarkuptrue` to `\reviewmarkupfalse` at the end of the preamble
  of `equack.tex`. The orange slots stay visible. This preview is also 17
  pages. Its page 5 is 3.7 pt too tall, which you cannot see. The final
  build will be checked again.

Only the proposals of 2026-11-22 are marked. Earlier revision changes,
including the diagram restoration of 2026-11-23, are already in the text
without markup.

Please do not delete the tags: they let us match your answers to the
proposals.

## Already applied

- **Diagrams restored (decision D-008, 2026-11-23).**
  - Two figures are back: the user-facing journey of an operation
    (Figure 3) and gossip with anti-entropy (Figure 5).
  - The set-union illustration (Figure 4) and the worked topological-order
    example (Figure 8) stay. v1 had removed them; that cut (D-003 A) is
    withdrawn.
  - Text that a figure now shows was removed, mainly in Sections 2.1, 2.2,
    3.1, 3.2 and 3.6. No number, claim or caveat changed.
  - `notes/diagram_restoration.md` lists every removed sentence and the
    figure that replaces it.
- **Not restored:**
  - the replay-cost plot, because Tables 9 and 11 give the same numbers;
  - the key-rotation diagram, because the paper makes no confidentiality
    claim.

If you disagree with any of this, please say so.

## What we need from each author

Answer in an Overleaf comment next to the tag, or type your text into the
slot (replace the whole `\fillin{…}`).

1. **CRediT roles** (end of the paper, tag D-002). Choose from:
   Conceptualization, Data curation, Formal analysis, Funding acquisition,
   Investigation, Methodology, Project administration, Resources,
   Software, Supervision, Validation, Visualization, Writing – original
   draft, Writing – review & editing.
2. **Competing interests**: confirm "none", or state them.
3. **Funding** (title footnote, page 1): confirm the three grants, name
   any other funding, and say whether the funders had a role in the study
   design, data, writing or the decision to submit.
4. **Generative AI use** at each stage you worked on (text, code, tests,
   scripts, analysis, figures, references): tool, developer, model or
   version, and purpose.
   - Elsevier also requires AI-assisted research code to be described in
     the Methods (tag AI-M, Section 4.1, page 12).
   - The project notes record Claude Code (Anthropic) for the formatting
     stage, the round-2 code, tests, evidence scripts, manuscript revision
     and bibliography edits, the diagram restoration of 2026-11-23, and
     both review copies. An earlier technical revision used an AI coding
     assistant whose name is not recorded, and ChatGPT is mentioned as a
     source of advice. Versions must come from the authors' own records.
   - The text labels drawn over Figures 1, 3 and 7 were written during the
     AI-assisted revision. Elsevier asks for AI-made explanatory images to
     be disclosed in the caption and in the AI statement; please say
     whether that applies.
5. **Review**: confirm that you have reviewed the AI-assisted content and
   approve the manuscript.

## Proposed text changes (approve, edit or reject)

| Tag | Page | Change | Reason |
| --- | --- | --- | --- |
| R1 | 4; refs [27], [28] | New paragraph in Section 2.5 on two 2026 preprints: GUARDTs (Kuessner et al.) and Jacob, Stuber and Hartenstein | Both full texts were read (`notes/related_work_comparison.md`). Both are close to EQuack and stronger on revocation precedence and Byzantine faults. Neither describes credentials from external issuers, status lists or audit records. The paper claims no "first", so no other claim changes. |
| P1, P3 | 1, 16 | The 0.77 ms audit cost is described as added replay time per record | 0.77 ms is the extra replay time per audited record: (832.1 − 44.6) ms / 1,027 records |
| P2 | 15 | Drops "the per-record disk synchronization dominates this cost" | Signing, disk sync and the index rewrite were not timed separately |
| P4 | 16 | "concurrent operations that sort before a revocation remain" becomes "… is unaffected by its epoch closure" | Such an operation can still be skipped, for example if status evidence invalidates its credential. The new wording matches the abstract. |
| P5, P6 | 14, 15 | The DAG8 slowdown is "consistent with" the CRDT ancestor search; adds "We did not profile the runs" | The cause comes from reading the code, not from profiling |
| P7, P8 | 1, 16 | States that enforced replay skipped 43.75% of the writes, so the 3% ratio does not isolate the cost of the gate | Replaces a causal explanation that was not measured |
| K1 | ref [11] | The Keyhive "pre-alpha" note names its source, the official code repository | Checked on 2026-11-22 |

D-002 (declarations, funding) and D-007 (tag and commit of the evaluated
code: footnote 1 on page 5 and the data-availability statement) mark
slots, not wording proposals.

## Open decisions for all authors

- **Page budget.**
  - Without declarations, the paper is now 17 pages. The corresponding
    author accepted this for the diagram restoration.
  - This copy is 17 pages both with markup and with every proposal
    accepted. In the all-accepted version, page 17 still holds about 28
    lines of text before the paper reaches 18 pages. The declarations, once
    the slots are filled, will probably need some of this room.
  - The stated limit is 18 pages. It is not yet confirmed in the FGCS guide
    (see "Journal rules").
  - Please say whether 17–18 pages is acceptable to you, and whether you
    know of a stricter limit.
- **Code release.** The GitHub link does not yet identify the evaluated
  code. The evaluated source will be committed and tagged first; footnote 1
  and the data-availability statement will then cite that tag and commit.
  The repository uses the MIT licence. Please confirm it, name any
  restrictions, and say whether you want an archive DOI (for example
  Zenodo).
- **Journal rules.** The FGCS guide for authors returned "access denied"
  (HTTP 403) when we checked. Could someone who can open it check: abstract
  length (now 291 words), number of keywords (now 10), whether highlights
  are required (draft below), the graphical abstract (Figure 2 is in the
  body), biographies and photographs, page limit, where the declarations
  go, and single- or double-anonymized review?

## Highlights (draft, only if FGCS requires them)

- Signed causal log carries credentials, issuer keys, status lists, grants and revokes
- Default-deny replay gives identical decisions for the same events and configuration
- All write decisions matched an independent oracle in a two-issuer workload
- Signed audit runs bind decisions to the replayed history, configuration and mode
- Concurrent revocations get no precedence: the canonical replay order decides outcomes

Elsevier's general format is 3–5 bullets of at most 85 characters each.

## Contents

- `equack.tex`, `equack.bib`: this review copy, with markup and slots
- `equack.bbl`, `equack.pdf`: its reference build
- `diagrams/`: the eight figures used
- `photographs/`: the four author photographs
- `notes/diagram_restoration.md`: what the diagram restoration changed
  (new in v2)
- `notes/related_work_comparison.md`: the comparison behind R1 (file names
  in it refer to the project repository)
