# EQuack (FGCS revision): co-author review copy

**Not for submission.** This copy was prepared on 2026-11-22 so that all
authors can review the proposed final changes and supply the facts that
only they can give. The submission version will be built separately from
the approved texts.

## Open it on Overleaf

- Upload the ZIP with *New Project → Upload Project*. The main file is
  `equack.tex`. Use pdfLaTeX (Overleaf's default); Overleaf runs BibTeX
  itself.
- `equack.pdf` is the reference build of this copy: 17 pages, no errors,
  no undefined references. BibTeX gives one warning: the Macaroons
  reference has no page numbers (none were invented).

## How the changes are shown

- Blue text with a tag such as **[R1]** or **[P2]**: proposed new text.
- Red struck-through text: proposed deletion. The blue text after it
  replaces it.
- Orange **[TO FILL: …]**: facts that the authors must supply.
- To read the paper with every proposal accepted, change
  `\reviewmarkuptrue` to `\reviewmarkupfalse` at the end of the preamble
  of `equack.tex`. The orange slots stay visible.

Only the proposals of 2026-11-22 are marked. Earlier revision changes are
already in the text without markup.

Please do not delete the tags: they let us match your answers to the
proposals.

## Already applied

To make room for the declarations, two figures were removed: the
set-union illustration and the worked topological-order example (Figures 3
and 6 of the previous version), together with the references to them in
the text. The "In plain terms" explanations of the theorems stay. The
removed files are in `removed_by_D003/`. The remaining figures are
renumbered: the TrustView figure is now Figure 3 and the epoch timeline is
now Figure 4. If you disagree with this cut, please say so.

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
     the Methods (tag AI-M, Section 4.1, page 11).
   - The project notes record Claude Code (Anthropic) for the formatting
     stage, the round-2 code, tests, evidence scripts, manuscript revision
     and bibliography edits, and this review copy. An earlier technical
     revision used an AI coding assistant whose name is not recorded, and
     ChatGPT is mentioned as a source of advice. Versions must come from
     the authors' own records.
   - The text labels drawn over Figures 1 and 3 were written during the
     AI-assisted revision. Elsevier asks for AI-made explanatory images to
     be disclosed in the caption and in the AI statement; please say
     whether that applies.
5. **Review**: confirm that you have reviewed the AI-assisted content and
   approve the manuscript.

## Proposed text changes (approve, edit or reject)

| Tag | Page | Change | Reason |
| --- | --- | --- | --- |
| R1 | 4; refs [27], [28] | New paragraph in Section 2.5 on two 2026 preprints: GUARDTs (Kuessner et al.) and Jacob, Stuber and Hartenstein | Both full texts were read (`notes/related_work_comparison.md`). Both are close to EQuack and stronger on revocation precedence and Byzantine faults. Neither describes credentials from external issuers, status lists or audit records. The paper claims no "first", so no other claim changes. |
| P1, P3 | 1, 15 | The 0.77 ms audit cost is described as added replay time per record | 0.77 ms is the extra replay time per audited record: (832.1 − 44.6) ms / 1,027 records |
| P2 | 14 | Drops "the per-record disk synchronization dominates this cost" | Signing, disk sync and the index rewrite were not timed separately |
| P4 | 15 | "concurrent operations that sort before a revocation remain" becomes "… is unaffected by its epoch closure" | Such an operation can still be skipped, for example if status evidence invalidates its credential. The new wording matches the abstract. |
| P5, P6 | 14 | The DAG8 slowdown is "consistent with" the CRDT ancestor search; adds "We did not profile the runs" | The cause comes from reading the code, not from profiling |
| P7, P8 | 1, 15 | States that enforced replay skipped 43.75% of the writes, so the 3% ratio does not isolate the cost of the gate | Replaces a causal explanation that was not measured |
| K1 | ref [11] | The Keyhive "pre-alpha" note names its source, the official code repository | Checked on 2026-11-22 |

D-002 (declarations, funding) and D-007 (tag and commit of the evaluated
code: footnote 1 on page 5 and the data-availability statement) mark
slots, not wording proposals.

## Open decisions for all authors

- **Page budget.** The figure cut alone is not enough. Even with every
  proposal accepted and the slots still short, this copy is 17 pages. With
  stand-in declarations of realistic length we measured:
  - A: also remove Figure 4 (epoch timeline) and move the one statement
    that only its caption makes into the text: 16 pages, 3 lines spare;
  - B: biographies without photographs: 16 pages, no line spare;
  - C: A and B: 16 pages, 13 lines spare;
  - D: only the CRediT and AI statements in the paper, the others in the
    submission system (if FGCS allows it): 16 pages, 3 lines spare;
  - E: accept 17 pages, if 16 is not a journal limit.

  We recommend E if the 16-page target can move, otherwise C. The final
  count depends on the real texts.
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
- `diagrams/`: the four figures used
- `photographs/`: the four author photographs
- `removed_by_D003/`: the two removed figures (not used)
- `notes/related_work_comparison.md`: the comparison behind R1 (file names
  in it refer to the project repository)
