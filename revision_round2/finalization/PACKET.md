# Finalization decision packet (Stage 1, 2026-11-22)

Status: **PREPARED, not applied.** The canonical manuscript, the bibliography
and the Round-2 ZIP are unchanged. Nothing was committed, tagged, pushed,
published or submitted.

Supporting files: `related_work_comparison.md`, `RELEASE_PLAN.md`,
`checks/page-fit-proxies.txt` (this directory).

## 1. Baseline (verified today)

| Item | Recorded | Now | Result |
| --- | --- | --- | --- |
| Branch / HEAD | `revision-round2` / `999571a` | same | unchanged |
| Measured-source ID (`source_manifest.sh --id`) | `a50cd59f…c315c` | `a50cd59fb5e6b37c7bc55b83abeac59b5a1814f124dfd6f4944fc2d7511c315c` | **unchanged** |
| `equack.tex` | `539ebf8a…1a37` | `539ebf8a52dbd4051e05a5ffe0761e432a988ec892e1273449c3c2859bd51a37` | unchanged |
| `equack.bib` | `aa108591…0596` | same | unchanged |
| Review ZIP `output/EQuack_FGCS_Overleaf_Round2.zip` | `24b10d68…ed60` | same | unchanged |
| Pages | 16 without declarations | 16 | unchanged |
| Worktree | uncommitted | 50 modified, 6 deleted, 815 untracked files; only new file since the last session: `EQuack_Claude_Finalization_Prompt.md` | as expected |

Figure identities (labels and assets, checked in the PDF): Figure 3 =
`fig:dag-setunion`, `diagrams/dag-set-union.drawio.pdf`; Figure 6 =
`fig:dag-linearization`, `diagrams/topo-linearization.drawio.pdf`. Each is
referenced once.

## 2. Journal requirements

| Source | Accessed | Result |
| --- | --- | --- |
| FGCS Guide for Authors, https://www.sciencedirect.com/journal/future-generation-computer-systems/publish/guide-for-authors | 2026-11-22 11:31 UTC | **HTTP 403** (Cloudflare; page says "There was a problem providing the content you requested") |
| Official alternative: Elsevier guide-PDF route, https://www.elsevier.com/wps/find/journaldescription.cws_home/505611?generatepdf=true | 2026-11-22 11:31 UTC | 301 to the generic `elsevier.com/products/journals` page; no guide. Stopped after two routes, as instructed |
| Elsevier generative-AI policy (journals), https://www.elsevier.com/about/policies-and-standards/generative-ai-policies-for-journals | 2026-11-22 11:31 UTC | Read; "Policy updated June 2026" |
| Elsevier highlights page, https://www.elsevier.com/researcher/author/tools-and-resources/highlights | 2026-11-22 11:46 UTC | Read |

General publisher policy (verified, applies to all Elsevier journals):
- AI used for manuscript preparation: a separate section "at the end of
  your manuscript, immediately before the references", titled for instance
  "Declaration of generative AI and AI-assisted technologies in the
  manuscript preparation process", naming the tool, the purpose, and
  confirming review and responsibility. Basic grammar/spelling checks need
  no declaration; substantive changes to sentence structure or organization
  do.
- AI used to write or edit research code: "declare this in detail in the
  Methods section". So both a declaration and a Methods sentence are needed.
- AI used to select, collate, generate or edit references: declare it.
- AI used to create explanatory images: disclose "in the image caption and
  general AI disclosure statement".
- Highlights (general format): 3–5 bullet points, at most 85 characters
  each, including spaces.

FGCS-specific requirements: **all unverified.**

| Requirement | Manuscript now |
| --- | --- |
| Review type (single/double anonymized) | Names, affiliations, funding and a GitHub URL with the first author's user name are in the paper |
| Template, reference style, source-file layout | `elsarticle` 5p, `elsarticle-num`; Overleaf ZIP keeps `diagrams/` and `photographs/` folders |
| Abstract length | **291 words** (3 paragraphs) |
| Keyword count | **10** keywords |
| Highlights | none in the package; draft in §6 |
| Graphical abstract | Figure 2 is a full-width overview figure in the body; no separate file |
| Author biographies/photos | 4 biographies with photographs |
| Declarations required and where | none in the paper yet (D-002) |
| Page or length limit | 16 pages is the authors' target, not a verified rule |

If FGCS sets lower abstract or keyword limits, the abstract and keywords
must change; I made no change on that basis.

## 3. D-002: author facts still missing

Only the authors can supply these. Please answer all items in one reply.

1. **CRediT roles**, separately for Aditya Sissodiya, Johan Kristiansson,
   Eric Chiquito and Ulf Bodin (from: Conceptualization, Data curation,
   Formal analysis, Funding acquisition, Investigation, Methodology, Project
   administration, Resources, Software, Supervision, Validation,
   Visualization, Writing – original draft, Writing – review & editing).
2. **Competing interests** for all four authors: "none", or the
   disclosures.
3. **Funding**: confirm Vinnova 2024-02510 (Digitala Stambanan IndTech),
   COP-PILOT 101189819 and RemaNet 101138627, and say whether there is any
   other funding. State the sponsors' involvement (study design, data,
   writing, decision to submit), or that they had none.
4. **Data/code availability**: what will be released (see `RELEASE_PLAN.md`
   §2), the licence, any restrictions, and whether an archive DOI is
   wanted. The immutable tag/commit can be cited only after it exists (D-007).
5. **AI use, per stage, with tool, developer, model/version and purpose**:
   manuscript text, code, tests, experiment and aggregation scripts,
   analysis, figures, references. What the repository records (to confirm,
   not to copy): the earlier sessions noted Claude Code (Anthropic) with
   model ID `claude-opus-5-5` for the 2026-11-20 formatting stage, Round 2
   (code, tests, evidence scripts, manuscript revision, bibliography edits)
   and this finalization. The earlier 2026-11 technical revision and wording
   pass used "an AI coding assistant" whose name is not recorded. ChatGPT is
   mentioned as an advice source; its model and use are not recorded.
   Figures 1 and 4 contain TikZ text overlays written during the AI-assisted
   revision (`diagrams/*-composite.tex`); decide whether the caption
   disclosure rule applies.
6. **Human review**: confirm that all four authors reviewed the AI-assisted
   content and approve the final manuscript. Passing tests is not this
   confirmation.
7. **Placement**: your D-003 answer ("make room for those declarations …
   the current 16 pages exclude them") implies D-002 placement **A** (all
   statements inside the manuscript). Please confirm. Placement B (separate
   files) needs D-004.

DRAFT FOR AUTHOR APPROVAL — frames only; ⟨…⟩ marks author facts. Inserted
before `\bibliographystyle`, in this order:

```latex
\section*{CRediT authorship contribution statement}
\textbf{Aditya Sissodiya:} ⟨roles⟩. \textbf{Johan Kristiansson:} ⟨roles⟩.
\textbf{Eric Chiquito:} ⟨roles⟩. \textbf{Ulf Bodin:} ⟨roles⟩.

\section*{Declaration of competing interest}
% if none (Elsevier standard wording):
The authors declare that they have no known competing financial interests or
personal relationships that could have appeared to influence the work reported
in this paper.

\section*{Data availability}
The source code, test fixtures, measurement scripts and raw results are
available at \url{https://github.com/adityasissodiya/equack-core}, tag
⟨tag⟩ (commit ⟨full hash⟩)⟨, archived at ⟨DOI⟩⟩.

\section*{Declaration of generative AI and AI-assisted technologies in the manuscript preparation process}
During the preparation of this work the authors used ⟨tool, developer,
model/version⟩ in order to ⟨purposes⟩. After using this tool/service, the
authors reviewed and edited the content as needed and take full
responsibility for the content of the published article.
```

Methods (§4.1, end of the rerun paragraph), required by the policy if AI
assisted the research code:
`⟨Which parts⟩ of the prototype code, tests and experiment scripts were
written or modified with ⟨tool, model/version⟩; ⟨how and by whom the changes
were reviewed⟩.`

Funding: the title footnote stays. A sponsor-role sentence is added to it
only if you supply one. The code footnote in §3 changes to the tag and
commit only after D-007.

## 4. D-003 (answered A) and the page budget (new D-005)

D-003 A is recorded as approved: remove Figures 3 and 6 and their two
references; keep Algorithm 1, the set-union sentence and the four "In plain
terms" sentences. One consequential layout fix: removing the Figure 6
sentence makes the tuple `(physical_ms, logical, node_id, op_id)` overflow
by 17.6 pt; fix it with `\allowbreak` after the commas (no wording change).

New measurement with realistic-length proxies
(`checks/page-fit-proxies.txt`; proxies are not proposed facts):
D-003 A plus lean declarations, the compact related-work text and the
required precision edits gives **17 pages** (18 lines on p. 17). The
earlier "16 pages, 16 spare lines" relied on short placeholders.

| Option | Extra change | Measured | Consequence |
| --- | --- | --- | --- |
| A | Remove Figure 5 (permission-epoch illustration); move its only caption-only fact into §3.2: "Replay checks the validity window of the credential against the HLC time of the data event; wall-clock time and the \textit{at} field of the REVOKE do not close the epoch." | 16 pp., 3 spare lines | Loses a third explanatory figure; margin too small for longer real texts |
| B | Text-only biographies (remove the 4 photographs, keep the text) | 16 pp., 0 spare | Not enough alone; may conflict with an FGCS photo rule (unverified) |
| C | A + B | 16 pp., 13 spare | Most robust 16-page option; both losses above |
| D | Placement B: only CRediT and the AI declaration in the paper | 16 pp., 3 spare | Only if FGCS allows separate files (D-004); thin margin |
| E | Change the target to 17 pages | 17 pp. | No content loss; page-limit compliance unverified |

Recommendation: **E** if the target can move. If 16 pages is firm,
**C**. In both cases I build the approved real texts and report the actual
count before packaging.

## 5. Recent work (D-006, item R1)

Evidence: `related_work_comparison.md` (both full texts read). Neither
paper contradicts a claim the manuscript makes, and the manuscript claims
no uniqueness. Both are stronger on revocation precedence and Byzantine
tolerance; neither describes external issuers, status lists or decision
records.

Proposed insertion, §2.5, as a new paragraph before
"\equack{} differs in its authority evidence." Recommended compact version
(51 words):

> Two recent preprints also assume Byzantine participants and give
> revocations precedence over concurrent writes. GUARDTs~\cite{kuessner2026guardts}
> embed capabilities in replicated data types and prove confidentiality,
> integrity, and availability; Jacob, Stuber, and Hartenstein~\cite{jacob2026verification}
> verify simplified capability-based group semantics with Verus. Neither
> source describes externally issued credentials, status lists, or audit
> records of decisions.

Fuller alternative (120 words; about 6 more lines):

> Two recent preprints address access control for replicated data with
> Byzantine participants. GUARDTs~\cite{kuessner2026guardts} embed path-based
> capabilities in algebraic replicated data types and record delegations,
> revocations, and updates in a signed, hash-linked event graph. A write
> that is concurrent with a revocation of its capability is rejected, which
> also defeats backdating. The authors prove confidentiality, integrity, and
> availability and measure the overhead of a prototype. Jacob, Stuber, and
> Hartenstein~\cite{jacob2026verification} specify a capability-based
> replicated data type for collaboration groups in which a revocation also
> de-authorizes concurrent uses, and they verify simplified variants in Rust
> with Verus. Both give a revocation precedence over concurrent writes;
> \equack{} does not. Neither source describes credentials signed by
> external issuers, status lists, or audit records of decisions.

Bibliography additions (`equack.bib`):

```bibtex
@misc{kuessner2026guardts,
  author       = {Kuessner, Christian and Mogk, Ragnar and Haas, Julian and Bieniusa, Annette and Mezini, Mira},
  title        = {{GUARDTs}: Decentralized Access Control for Replicated Data Types},
  howpublished = {arXiv:2611.08083v1 [cs.PL], \url{https://arxiv.org/abs/2611.08083}},
  year         = {2026},
  note         = {Preprint. Accessed: 2026-11-22}
}

@misc{jacob2026verification,
  author       = {Jacob, Florian and Stuber, Johanna and Hartenstein, Hannes},
  title        = {Towards System-Oriented Formal Verification of Local-First Access Control},
  howpublished = {arXiv:2604.23560v1 [cs.DC], \url{https://arxiv.org/abs/2604.23560}},
  year         = {2026},
  note         = {Preprint. Accessed: 2026-11-22}
}
```

No DOI field: the GUARDTs arXiv DOI is still "pending registration". Line
breaking at "GUARDTs~\cite" gave a 35 pt overfull box in the trial build;
the inserted wording is rechecked in Stage 2.

## 6. Precision edits, bibliography note and highlights (D-006)

| # | Location | Current text | Proposed text |
| --- | --- | --- | --- |
| P1 | Abstract | A persistent audit record cost about 0.77\,ms. | Persistent auditing added about 0.77\,ms of replay time per record. |
| P2 | §4.3 E13 | …832.1\,ms, which is about 0.77\,ms and 422 bytes per record. The per-record disk synchronization, not replay, dominates this cost. | …832.1\,ms, so auditing added about 0.77\,ms and 422 bytes per record. This time includes signing and synchronizing each record and rewriting the index; we did not time these steps separately. |
| P3 | Conclusion | persistent auditing cost about 0.77\,ms per record | persistent auditing added about 0.77\,ms of replay time per record |
| P4 | Conclusion | and concurrent operations that sort before a revocation remain. | and a concurrent operation that sorts before a revocation is unaffected by its epoch closure. |
| P5 | §4.3 E12 | The code shows that the large difference on the DAG8 shape comes from CRDT work, not from authorization: for concurrent writes to one register field, the prototype runs an unmemoized ancestor search over the causal past. The DATA-only variant has four concurrent writers on that field and the enforced variant two. This superlinear cost is a limitation of the prototype. | The large difference on the DAG8 shape is consistent with CRDT work rather than authorization: for concurrent writes to one register field, the prototype runs an unmemoized ancestor search over the causal past, and the DATA-only variant has four concurrent writers on that field and the enforced variant two. We did not profile the runs to isolate this cost. This superlinear growth is a limitation of the prototype. |
| P6 | §4.4 | Concurrent writes to one field add a superlinear CRDT cost (E12), and each audit run … | On the DAG8 shape, replay time grew superlinearly with history size, consistent with the CRDT ancestor search for concurrent writes to one field (E12), and each audit run … |
| P7 (recommended) | Abstract | …without authorization, because skipped writes offset the credential and epoch work. | …without authorization; it skipped 43.75\% of the writes, so this ratio does not isolate the cost of the gate. (+6 words) |
| P8 (recommended) | Conclusion | Enforced replay of chain histories stayed within 3\% of replay without authorization, | Enforced replay of chain histories, which skipped 43.75\% of the writes, stayed within 3\% of replay without authorization, |
| K1 | `equack.bib`, `keyhive2025` | `note = {Pre-alpha. Accessed: 2026-11-20}` | `note = {Pre-alpha code: \url{https://github.com/inkandswitch/keyhive}. Accessed: 2026-11-22}` |

Basis:
- P1–P3: (832.064 − 44.624) ms / 1,027 records = 0.7667 ms, the amortized
  extra audited-replay time. `crates/store/src/audit.rs` `append` signs
  (Ed25519), writes, calls `sync_data` and rewrites `index.json` per
  record; the parts were not timed separately.
- P5–P6: causation is from code reading, not profiling.
- K1: the official repository README (inkandswitch/keyhive, `main` at
  commit `e24dd04d…`, fetched 2026-11-22) says "opening the _pre-alpha_
  code" and "DO NOT use this release in production". The cited notebook
  does not carry that label, so the note names its source.

Checked and left unchanged:
- The abstract sentence "A concurrent operation that sorts before a
  revocation is unaffected by its epoch closure." It is already exact.
- §3.4 "can still apply if it passes the gate".
- The E8 and E4 sentences that describe measured traces.
- The E12 sentence "The ratio does not isolate the cost of the gate…"
  (kept).
- Macaroons: no page range is invented; the BibTeX warning is cosmetic.
- The Round-2 versus retained E9/E10/E11 separation; no number changes.

Highlights. DRAFT FOR AUTHOR APPROVAL. Use only if FGCS requires them
(unverified). The 85-character limit is Elsevier's general format.

```text
Signed causal log carries credentials, issuer keys, status lists, grants and revokes  (84)
Default-deny replay gives identical decisions for the same events and configuration  (83)
All write decisions matched an independent oracle in a two-issuer workload           (74)
Signed audit runs bind decisions to the replayed history, configuration and mode     (80)
Concurrent revocations get no precedence: the canonical replay order decides outcomes (85)
```

## 7. Files to change in Stage 2 (after approval)

- `EQuack__…/equack.tex`: D-003 A and its `\allowbreak` fix, the approved
  declarations and Methods sentence, R1, P1–P8 as approved, the D-005
  option, and the code footnote after D-007.
- `EQuack__…/equack.bib`: two entries and K1.
- `EQuack__…/equack.pdf`: rebuilt.
- New: `revision_round2/patches/06-manuscript-finalization.patch` (+
  `.stat`, `patches.sha256`, an entry in `verification.txt`); snapshot
  `manuscript/snapshots/equack-finalization.{tex,bib}`; build logs in
  `manuscript/checks/`; `output/EQuack_FGCS_Overleaf_Finalization.zip` (+
  `SHA256SUMS`). The Round-2 ZIP stays.
- `STATUS.md`, `DECISIONS.md`, `SUBMISSION_CHECKLIST.md`,
  `manuscript/LEDGER.md` (new section E), `claims.md` (only if a location
  changes), and one short change note.
- A highlights file only if FGCS requires highlights.
- No Rust, test, fixture, manifest, measurement or evidence file.
