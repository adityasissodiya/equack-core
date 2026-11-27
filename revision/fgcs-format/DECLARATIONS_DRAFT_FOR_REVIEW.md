# Declarations: draft wording for author review

**DRAFT. Not part of the manuscript or of `EQuack_FGCS.pdf`.** This file holds no
author attestation. Text in `[square brackets]` is for the authors to complete,
choose, or delete. Facts outside brackets were checked in the working tree on
2026-11-20. Nothing here was added to `equack.tex`.

## 1. CRediT authorship contribution statement

No roles are recorded anywhere in the repository, so none are proposed.

- Aditya Sissodiya: [roles]
- Johan Kristiansson: [roles]
- Eric Chiquito: [roles]
- Ulf Bodin: [roles]

The CRediT roles are: Conceptualization, Data curation, Formal analysis, Funding
acquisition, Investigation, Methodology, Project administration, Resources,
Software, Supervision, Validation, Visualization, Writing – original draft, and
Writing – review & editing.

## 2. Declaration of competing interest

[Authors: choose one option and complete it.]

- [The authors declare that they have no known competing financial interests or
  personal relationships that could have appeared to influence the work reported
  in this paper.]
- [The authors declare the following financial interests/personal relationships
  which may be considered as potential competing interests: ...]

## 3. Funding

The manuscript already contains this text, unchanged, as the title footnote
(`\tnotetext`):

> The work presented in this paper was supported by Digitala Stambanan IndTech
> (Vinnova Reference Number: 2024-02510), and the Horizon Europe projects
> COP-PILOT under grant agreement 101189819 and RemaNet under grant agreement
> 101138627.

[Authors: confirm the grant numbers. Decide whether FGCS also needs a separate
funding statement or section.]

## 4. Data availability

Facts:

- The manuscript footnote links `https://github.com/adityasissodiya/equack-core`.
- The repository HEAD (`999571a`, "init") does not contain the revised code.
  The revision is uncommitted in the working tree.
- The reported results come from source digest `0e114f64…`
  (`revision/claims.md`).
- The evaluation scripts, configurations, and raw outputs are in
  `revision/evidence/`. Some logs there contain absolute local paths.

Draft:

> The source code of the prototype is available at
> https://github.com/adityasissodiya/equack-core [authors: cite the tag or
> commit that contains the revised code, after publishing it]. [Authors: state
> where the evaluation scripts, configurations, and raw outputs are available,
> and under which terms, or state that they are available on request.]

## 5. Declaration of generative AI and AI-assisted technologies in the manuscript preparation process

Elsevier policy, page "Generative AI policies for journals" (policy updated June
2026, read 2026-11-20):

- Use this heading.
- Place the declaration as a separate section at the end of the manuscript,
  immediately before the references.
- Template: "During the preparation of this work, the author(s) used [NAME OF
  TOOL / SERVICE] in order to [REASON]. After using this tool/service, the
  author(s) reviewed and edited the content as needed and take(s) full
  responsibility for the content of the published article."
- Basic checks of grammar, spelling, and punctuation need no declaration.

Facts about tool use in this working tree:

- The 2026-11 revision used an AI coding assistant for code, tests, evidence
  scripts, and manuscript edits. This includes the technical revision and the
  STE-guided wording pass (`revision/FGCS_packaging_checklist.md`, item 8).
- The FGCS formatting stage (2026-11-20) was done with Claude Code (Anthropic),
  model ID `claude-opus-5-5`. It changed layout only (`FORMATTING_REPORT.md`).
- The repository does not record which tool or version made the earlier
  revision stages, or whether other tools were used before the revision.

Draft:

> During the preparation of this work, the author(s) used [NAME OF TOOL /
> SERVICE, version] in order to [REASON, e.g. revise the wording of the
> manuscript and convert it to the journal template]. After using this
> tool/service, the author(s) reviewed and edited the content as needed and
> take(s) full responsibility for the content of the published article.

[Authors: the second sentence is the policy's wording and an attestation. Keep
it only if it is true. List every tool that applies, not only the formatting
stage.]

## 6. Methods note on AI-assisted research code

The policy says that AI-assisted code should be declared in detail in the
Methods section. The manuscript has no such text, and this file does not add any.

Draft for Section 4.1 (Methodology). Authors to complete:

> [Parts of the prototype code, tests, and evaluation scripts were written or
> modified with the assistance of TOOL, VERSION. Describe which parts. Describe
> how the authors reviewed and validated the changes, for example with the test
> suites and the evidence runs that produced the reported numbers.]
