# Round-2 decisions

Each entry records the question as asked, the author's exact answer, its
rationale, and the files it affects. Pending entries have no answer yet.
Silence or elapsed time is never an answer.

---

## D-001 — Corrected manuscript archive not found (ANSWERED 2026-11-22: A)

```text
DECISION D-001 — Corrected manuscript archive not found
Phase and blocked objective: Phase 0, steps 4–5: reconcile the separately
  corrected paper into the repository manuscript directory, build it, and
  record its page count. Phase 6 (manuscript revision) depends on it.
Verified facts:
  - Searched "/media/aditya/File System 21" and /home/aditya (incl. Downloads,
    Documents, Desktop) by name for EQuack_FGCS_Overleaf_Corrected.zip and any
    *overleaf* / *corrected* file, and by content for every equack*.tex.
    No archive found. No equack.tex on disk has SHA-256
    10e7c3cdd188a80d47a32ce58ecb12146264d453964e826d9ed9a6893f9d5f83.
    "/media/aditya/File System 2" is not readable (permission denied).
  - The repository manuscript
    EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/equack.tex
    has SHA-256 ad4ea21aee3248f895025bf9d96e7fbaf394eacbc3230fbd21b750b8fe7d5cc2,
    the plan's "older" version (2026-11-20 16-page elsarticle stage;
    its equack.pdf has 16 pages).
  - The 7 other equack.tex copies on disk are historical stage snapshots under
    revision/; none matches the corrected hash.
Attempts made and what each established:
  1. Name search on both writable filesystems: no archive.
  2. Content-hash search of all equack*.tex copies: no matching source.
Option A — Put EQuack_FGCS_Overleaf_Corrected.zip in the repository root (or
  give its path). I verify the root equack.tex hash, reconcile it into the
  manuscript directory as a new recorded change (keeping bibliography and
  assets), build it, and record pages and diagnostics.
Option B — Declare the repository manuscript (ad4ea21a…) canonical and drop
  the corrected archive. Consequence: whatever was corrected in that archive
  is lost; Phase 6 starts from the 2026-11-20 16-page version.
Option C — Supply a different canonical manuscript (path + SHA-256).
Recommendation and reason: A. The plan makes the corrected version the
  manuscript baseline, and its corrections cannot be reconstructed here.
Effect on code, claims, experiments, and the 16-page target: none on code or
  experiments. Manuscript editing and the 16-page restoration wait. The claims
  ledger can map evidence now; manuscript locations stay pending.
Work already saved; independent work that can continue: verified baseline
  snapshot (revision_round2/baseline/, 348 files). Phases 1–5 (code, semantics,
  workload, measurements, contribution assessment) continue meanwhile.
Needed answer: "D-001: A" (with the ZIP placed or its path), "D-001: B", or
  "D-001: C <path> <sha256>".
```

Author answer (2026-11-22, exact text): `D-001: A ./EQuack_FGCS_Overleaf_Corrected.zip`

Status: ANSWERED — Option A.

Rationale: the plan makes the corrected paper the manuscript baseline; the
author placed the archive at the repository root.

Verification (2026-11-22, details in `revision_round2/manuscript/00-reconcile/`):
- Archive SHA-256
  `376af1381b2b8cfe2501ca3cdb608e40c6cbb1075efc395154fe8a9d1a2974d7`
  (1,770,365 bytes, 28 entries).
- Root `equack.tex` SHA-256
  `10e7c3cdd188a80d47a32ce58ecb12146264d453964e826d9ed9a6893f9d5f83`
  = the plan's expected hash.
- The archive's `manuscript-corrections.patch` applied to the repository
  manuscript `ad4ea21a…` yields exactly `10e7c3cd…`, so the corrected
  version descends from the repository version with no intermediate loss.
- `equack.bib`, all 17 diagram files and all 4 photographs are byte-identical
  to the repository copies. Only `equack.tex`, `equack.pdf` and the new
  `equack.bbl`, `CHANGES.md`, `README_OVERLEAF.md` and
  `manuscript-corrections.patch` differ.

Affected files: `EQuack__…/equack.tex` (replaced by the corrected source,
recorded as `revision_round2/patches/03-manuscript-reconcile.patch`),
`EQuack__…/equack.pdf` (rebuilt locally), `revision_round2/manuscript/`.
The round-1 patches under `revision/patches/` are not changed.

---

## D-002 — Author declaration facts and their page budget (PENDING; blocks submission readiness, not the review package)

```text
DECISION D-002 — Author declaration facts and page budget (nonblocking)
Phase and blocked objective: Phase 0 step 7 / Phase 6: approved declarations
  and whether they must fit inside the 16-page manuscript.
Verified facts:
  - The repository manuscript has no CRediT, competing-interest,
    data-availability, or generative-AI section. Funding exists only as the
    title footnote (\tnotetext: Vinnova 2024-02510; Horizon Europe COP-PILOT
    101189819; RemaNet 101138627).
  - revision/fgcs-format/DECLARATIONS_DRAFT_FOR_REVIEW.md holds unapproved
    draft wording with placeholders. It is not an author attestation.
  - revision/fgcs-16page/checks/declarations-room.txt: about 50 pt is free on
    page 16; the drafts alone would make the old version 17 pages.
  - Elsevier's generative-AI policy (read 2026-11-20 by the earlier session)
    places the AI declaration in the manuscript, before the references.
Attempts made: none needed; these are author facts.
Option A — Authors send, now or later, approved text for: (1) CRediT roles of
  Aditya Sissodiya, Johan Kristiansson, Eric Chiquito, Ulf Bodin;
  (2) competing interests; (3) funding confirmation (and whether a separate
  funding section is wanted); (4) data availability (repository URL and the
  tag/commit you will create; archive DOI if any); (5) generative-AI use:
  tools, versions and purposes for all stages (this round uses Claude Code
  with claude-opus-5-5; state any other tools you used). All of them count
  inside the 16 pages. I reserve space for them during Phase 6.
Option B — Same texts, but only the AI declaration is inside the 16 pages;
  the others go in separate submission files. Choose this only if you know
  FGCS accepts that.
Recommendation and reason: A. It is the conservative reading of the page
  target and of the Elsevier AI-declaration placement rule.
Effect on code, claims, experiments, and the 16-page target: none on code or
  experiments; A needs roughly 0.3–0.5 page of reserved space.
Work already saved; independent work that can continue: everything except the
  final declaration text. Without it, the output is labeled a review package.
Needed answer: "D-002: A" or "D-002: B", with the approved texts whenever ready.
```

Author answer: —

Update 2026-11-22 (new evidence, no answer yet): the round-2 manuscript is
16 pages with page 16 completely full. The draft declarations now make it
17 pages, and getting back to 16 needs figure removals. See D-003
(`manuscript/checks/declarations-room-r2.txt`). Option B (only the AI
declaration inside the 16 pages) was not measured separately. The AI
declaration alone is about 6 lines, which is still more than the free space
(0 lines).

Update 2026-11-22 (finalization Stage 1; still no facts). The author wrote:
`D-002: approve the declarations. Supply CRediT roles, competing interests,
funding confirmation, data/code availability, and accurate AI-use
information—including research-code assistance.` This names what is still
needed; it supplies no roles, interests, sponsor role, release identifier or
AI facts. The consolidated request, the policy basis (Elsevier AI policy
re-read 2026-11-22: a declaration before the references **and** a Methods
description for AI-assisted research code) and the frames marked DRAFT FOR
AUTHOR APPROVAL are in `finalization/PACKET.md` §3. Placement A (all inside
the manuscript) is implied by the D-003 answer ("make room for those
declarations"); the request asks the author to confirm it.

---

## D-003 — Cuts that make room for declarations inside 16 pages (ANSWERED 2026-11-22: A; WITHDRAWN 2026-11-23, see D-008)

```text
DECISION D-003 — Room for the author declarations inside 16 pages
Phase and blocked objective: Phase 6/7, final submission package. Only
  matters if the declarations must sit inside the 16-page manuscript
  (D-002 Option A, or Option B for the AI declaration alone).
Verified facts:
  - Round-2 manuscript EQuack__…/equack.tex (SHA-256 539ebf8a…1a37) builds to
    exactly 16 pages; page 16 is full (rendered and inspected). Review
    package: revision_round2/output/EQuack_FGCS_Overleaf_Round2.zip.
  - To reach 16 pages after the round-2 content (18 pages), these were
    already cut (revision_round2/manuscript/LEDGER.md §C): repeated prose,
    the two paradigm tables, the E9/E11 plot (duplicated Tables 9/11), the
    module-mapping table, and the generic gossip/anti-entropy figure.
  - Measurement (scratch copies only;
    revision_round2/manuscript/checks/declarations-room-r2.txt), with the
    round-1 draft declarations (placeholders, so a lower bound):
      no cuts                                 17 pages
      Fig. 6 + four "In plain terms" lines    16 pages, ~6 spare lines
      Fig. 6 + Fig. 3                         16 pages, ~16 spare lines
      Fig. 6 + Fig. 3 + "In plain terms"      16 pages, ~20 spare lines
    Fig. 6 = worked tie-break example of Algorithm 1 (figure*,
    topo-linearization). Fig. 3 = set-union merge illustration
    (dag-set-union). Neither carries a result; Algorithm 1 and the
    set-union text remain.
Attempts made and what each established:
  1. Prose-only cuts were exhausted while fitting the round-2 content.
  2. Every single-figure cut and the "In plain terms" cut alone still give
    17 pages (see the table in the measurement file).
Option A — Remove Figure 6 and Figure 3 (keep the "In plain terms"
  sentences). About 16 lines of margin for the final declaration wording.
Option B — Remove Figure 6 and the four "In plain terms" sentences (keep
  Figure 3). Only about 6 lines of margin; real CRediT/AI texts may not fit.
Option C — Remove all three. About 20 lines of margin.
Recommendation and reason: A. It keeps the plain-language theorem
  restatements, which help non-specialist readers. It removes two
  illustrations whose content is fully stated in the text. It leaves
  enough margin for realistic declaration texts.
Effect on code, claims, experiments, and the 16-page target: none on code,
  claims or experiments; restores the 16-page target with declarations.
  Each figure removal is one small, reversible edit.
Work already saved; independent work that can continue: the full review
  package (16 pages, no declarations), patches 03–05, ledger, checks.
Needed answer: "D-003: A", "D-003: B", "D-003: C", or an alternative.
  Only needed together with "D-002: A" (or B) and the approved texts.
```

Author answer (2026-11-22, exact text): `D-003: make room for those
declarations. The current 16 pages exclude them. I agree with Option A:
remove Figures 3 and 6, the generic set-union illustration and worked
topological-order example. Keep the plain-language theorem explanations. The
actual approved statements must then be inserted and rebuilt; the page
estimate used placeholder text.`

Status: ANSWERED — Option A. Not yet applied: it is applied together with
the approved declarations (Stage 2), not alone, because alone it would leave
an under-filled review package.

Verification (2026-11-22): Figure 3 = `fig:dag-setunion`
(`diagrams/dag-set-union.drawio.pdf`); Figure 6 = `fig:dag-linearization`
(`diagrams/topo-linearization.drawio.pdf`); one reference each. A
consequential fix is needed when applying: the re-flowed tuple
`(physical_ms, logical, node_id, op_id)` overflows by 17.6 pt; `\allowbreak`
after its commas fixes it without a wording change.

New evidence on the page estimate: with realistic-length proxies instead of
placeholders, D-003 A alone gives 17 pages (`finalization/checks/page-fit-proxies.txt`).
The remaining room question is D-005.

Status update (2026-11-23): WITHDRAWN by the author in D-008 ("Keep both;
withdraw D-003 A"). The set-union and topological-order figures (now
Figures 4 and 8) stay. Do not apply D-003 A in Stage 2. The `\allowbreak`
tuple fix is already in the manuscript (patch 06).

---

## D-004 — FGCS-specific requirements cannot be read here (PENDING; blocks submission readiness)

```text
DECISION D-004 — FGCS Guide for Authors unavailable to automated access
Blocked item: verification of FGCS-specific rules: review/anonymization type,
  template and source-file layout, abstract length, keyword count,
  highlights, graphical abstract, biographies/photographs, which declarations
  belong in the manuscript, page limit.
Verified facts, files and exact error/requirement:
  - https://www.sciencedirect.com/journal/future-generation-computer-systems/publish/guide-for-authors
    returned HTTP 403 (Cloudflare; "There was a problem providing the
    content you requested") on 2026-11-22 11:31 UTC, as on 2026-11-20/21 and
    in the author's own check.
  - Current manuscript: abstract 291 words in 3 paragraphs; 10 keywords; no
    highlights; Figure 2 is a full-width overview figure in the body; 4
    biographies with photographs; names and affiliations present.
  - Verified general Elsevier policy (not journal-specific): AI declaration
    before the references and AI-assisted code described in Methods
    (generative-AI policy, updated June 2026); highlights, where used, 3-5
    bullets of at most 85 characters (Elsevier highlights page).
Attempts made (maximum two distinct technical attempts):
  1. The official guide URL: HTTP 403.
  2. The official guide-PDF route
     (elsevier.com/wps/find/journaldescription.cws_home/505611?generatepdf=true):
     redirects to the generic elsevier.com/products/journals page; no guide.
Option A — The author opens the guide in a logged-in browser and sends the
  relevant text, or saves it as PDF into the repository. I then record each
  rule with its section and adjust only what you approve.
Option B — The author states the requirements from the browser (abstract
  limit, keyword limit, highlights yes/no, separate declaration files
  allowed yes/no, biographies/photographs required yes/no, review type).
Recommendation and reason: A. A copy of the official text is the only basis
  for a compliance claim; no unofficial mirror is used.
Effect on claims, approved text, evidence and page count: no effect on
  claims or evidence. It may require a shorter abstract, fewer keywords, a
  highlights file, or anonymization. It decides whether D-005 option D
  (separate declaration files) exists.
Work saved and independent work that can continue: finalization/PACKET.md
  §2 lists every requirement and the manuscript state. All other prepared
  items remain valid.
Needed answer: "D-004: A" with the text/PDF, or "D-004: B" with the values.
```

Author answer: —

---

## D-005 — Room for realistic declarations inside 16 pages (PENDING)

```text
DECISION D-005 — The approved D-003 A cut is not enough for realistic texts
Blocked item: final 16-page assembly with the declarations (D-002), the
  related-work text (D-006) and the precision edits.
Verified facts, files and exact error/requirement:
  - finalization/checks/page-fit-proxies.txt (scratch builds only). The
    earlier 16 spare lines came from short placeholders (reproduced: V0).
  - D-003 A + realistic-length proxies (CRediT with role lists, standard
    competing-interest sentence, one-sentence data availability, AI
    declaration, a Methods AI sentence) + compact related-work text + two
    references + required precision edits: 17 pages, 18 lines on p. 17 (L2).
  - Proxies are not proposed facts; the real texts may be longer or
    shorter. Float placement is non-linear.
Attempts made (maximum two distinct technical attempts):
  1. Lean wording of every new text (no separate funding section, compact
     related-work paragraph, required edits only): still 17 pages.
  2. Measured single extra adjustments (A, B, D below) and one combination
     (C).
Option A — Also remove Figure 5 (permission-epoch illustration) and move its
  one caption-only fact into §3.2. Measured: 16 pages, 3 spare lines.
Option B — Text-only biographies (photos removed). 16 pages, 0 spare.
Option C — A and B. 16 pages, 13 spare lines.
Option D — Only CRediT and the AI declaration inside the paper, the other
  statements as separate files; only if FGCS allows it (D-004). 16 pages,
  3 spare lines.
Option E — Change the page target to 17 pages; no further removal.
Recommendation and reason: E if the target can move (no content loss); C if
  16 pages is firm (the only option with a usable margin).
Effect on claims, approved text, evidence and page count: no claim, number
  or evidence changes. A and C remove an explanatory figure; B and C remove
  the photographs.
Work saved and independent work that can continue: all scratch builds and
  the edit list. Nothing in the canonical manuscript changed.
Needed answer: "D-005: A|B|C|D|E" (or an alternative). The count is final
  only after the approved real texts are built.
```

Author answer: —

Context change (2026-11-23, D-008): every option above assumed D-003 A and
a 16-page target. D-003 A is withdrawn, two figures were restored, and the
manuscript is now 17 pages without declarations (page 17: biographies
only, right column empty); the author accepted 17 pages for that change.
D-005 is not answered by this. Its options must be re-measured against the
new base `manuscript/snapshots/equack-r2-diagrams-17p.tex` once the
declaration texts exist (stated limit: 18 pages, `revision/fgcs-format/AUTHOR_ACTIONS.md` B1).

---

## D-006 — Approval of the prepared manuscript text (PENDING)

```text
DECISION D-006 — Recent-work paragraph, references, precision edits, highlights
Blocked item: the text part of the Stage-2 batch.
Verified facts, files and exact error/requirement: finalization/PACKET.md
  §5-§6; evidence in finalization/related_work_comparison.md (full texts of
  arXiv:2611.08083v1 and arXiv:2604.23560v1 read on 2026-11-22).
Attempts made: not applicable (author approval).
Option A — Approve: R1 compact (51 words) + the two bibliography entries;
  P1-P6; P7 and P8; K1; and the highlights draft if FGCS requires highlights.
Option B — Same, with the fuller R1 (120 words; about 6 more lines).
Option C — Approve item by item (name the items).
Recommendation and reason: A. The compact text states the overlap and the
  weaker revocation semantics honestly at the lowest page cost.
Effect on claims, approved text, evidence and page count: no number
  changes. P2, P5 and P6 withdraw causal attributions that were not
  isolated by measurement. The citations add two references.
Work saved and independent work that can continue: exact old/new text is in
  PACKET.md §6.
Needed answer: "D-006: A", "D-006: B", or "D-006: C <items>".
```

Author answer: —

---

## D-007 — Publishing the measured code and evidence at an immutable revision (PENDING)

```text
DECISION D-007 — Commit, tag and push of the measured source
Blocked item: an immutable code identifier for the code footnote and the
  data-availability statement.
Verified facts, files and exact error/requirement: HEAD 999571a does not
  contain the evaluated implementation (27 of the 132 manifest files are
  untracked, 43 modified). The source ID is unchanged (a50cd59f…).
  The E2 fixture results/fixtures/compliance_log.cbor (bf65a41e…) is outside
  the manifest and untracked. 184 evidence files contain absolute local
  paths. Plan and commands: finalization/RELEASE_PLAN.md.
Attempts made: none (publication needs the author's instruction).
Option A — The author authorizes me to stage the listed files, commit, tag
  with a name the author gives, and run the fresh-clone manifest check
  locally; the push stays with the author or needs a separate "push" reply.
Option B — The author runs RELEASE_PLAN.md steps 4-6 and sends the tag and
  commit hash.
Option C — Submit without an immutable identifier. Not recommended: the
  manuscript says the artifact gives "the code revision" for each number.
Recommendation and reason: A or B. Either yields a verified identifier that
  the paper can cite.
Effect on claims, approved text, evidence and page count: none on code or
  evidence; the footnote and data statement change by a few words.
Work saved and independent work that can continue: the release list,
  hashes and commands are ready.
Needed answer: "D-007: A <tag> <branch>", "D-007: B" (then the tag and
  hash), or "D-007: C".
```

Author answer: —

---

## D-008 — Reintroduce the removed diagrams (ANSWERED 2026-11-23)

Author request (2026-11-23, exact text): `I would like you to reintroduce
all of the diagrams that were taken out from the current version of the
paper. A lot of text can be replaced by the diagrams. Ask me questions if
you're unsure.`

Verified facts: the figures removed since the reviewed manuscript
(`revision/baseline/manuscript/equack.tex`) are the user-facing journey
(round-1 16-page stage), the gossip/anti-entropy figure (round-2 §C4), the
E9/E11 replay-cost plot (round-2 §C1; it replaced the original throughput
plot, whose numbers had no raw source) and the key-rotation/confidentiality
diagram (round 1, with the confidentiality claims). Restoring the journey,
gossip and plot without cuts gave 17 pages with about 98 text lines on
page 17 (`manuscript/checks/build-diagrams.txt`).

Questions and answers (2026-11-23, options as asked):

| Question | Answer |
| --- | --- |
| Page target after restoring the figures and cutting only text that the diagrams (new and existing) make redundant: 17 pages, or hold 16 with further cuts | "17 pages is fine (Recommended)" |
| E9/E11 plot: replace Tables 9 and 11, keep both, or leave out | "Leave the plot out" |
| Key-rotation/confidentiality diagram: leave out, or restore with a corrected caption | "Leave it out (Recommended)" |
| Figures 3 and 6 of the 16-page version (set union, topological order): keep and withdraw D-003 A, or still remove in Stage 2 | "Keep both; withdraw D-003 A (Recommended)" |

Status: ANSWERED and applied as patch 06 (`patches/06-manuscript-diagrams.patch`,
`manuscript/LEDGER.md` §E). Restored: user-facing journey (Figure 3) and
gossip/anti-entropy (Figure 5). Kept: set union (Figure 4), topological
order (Figure 8). Not restored: the plot and the key-rotation diagram.
Effect on claims, numbers and evidence: none.

## D-009 — Clipped strokes in Figures 1 and 7; export of the Figure 7 source (FIX APPLIED 2026-11-23; author exported (A); integration PENDING the author's check)

Author question (2026-11-23, exact text): `why is figure 7 slightly
clipped? is there a reason for it?`

Verified facts:
- LaTeX does not trim or clip the figure.
- The overlay fills of Figures 1 and 7 were sized to hide the old labels;
  in Figure 7 the descenders of the old header reach y = 20.6 pt. The
  fills also cover neighbouring strokes.
- Since the redaction of 2026-11-20 the fills hide nothing.
- Figure 3 is not affected.
- Removing the fills changes no figure size and no page
  (`manuscript/checks/build-figfix.txt`).

Author answer (2026-11-23, exact text): `'/media/aditya/File System
21/equack-core/revision_round2/Stored causality versus replay-derived
authorization.drawio' please make the required changes.`

Applied:
1. The supplied file is the draw.io source of Figure 7. Its header was
   corrected from "TrustView (assembled by replay)" to "TrustView (final
   snapshot)", the wording of the overlay and of `semantics.md`. Nothing
   else in the file changed.
2. The fills were removed from the overlays of Figures 1 and 7, and
   `equack.pdf` was rebuilt (`manuscript/LEDGER.md` §F).

Pending: a PDF export of the corrected source. A local export (draw.io
viewer v32.7.4 in headless Chrome, network blocked) was refused by the
session's permission check.

Options:
- A: the author exports the file in app.diagrams.net, as the original was
  exported: File > Export as > PDF, Crop on, zoom 100 %, "Include a copy
  of my diagram" off.
- B: the author allows the local export.
- C: keep the corrected composite.

With A or B, `equack.tex` includes the new PDF instead of the composite.
That is patch 07, and Stage 2 then becomes patch 08. The co-author copy is
rebuilt afterwards; v2 still shows the clipped strokes.

Status update (2026-11-23):
- The author exported the corrected source (option A) and placed the PDF
  in their copy of the v2 review folder (moved to `/media/aditya/File
  System 21/EQuack_FGCS_Overleaf_CoauthorReview_v2/`). The PDF replaces
  `diagrams/vc-validation-trustview-composite.pdf` there.
- Export: SHA-256 `19ba0b10…8851`, 426 × 81.12 pt, Liberation Sans, no
  diagram copy. Its content is about 1.7 % smaller than in the June export.
- That folder was rebuilt with the export and with the fixed Figure 1
  composite. It is 17 pages with 0 errors and 0 overfull boxes, and only
  pages 3 and 8 change visibly (`STATUS.md`, "Figure overlay fix").
- Author request, exact text: `Please rebuild it so I may confirm the
  clipping is corrected.`
- Next, after the author's confirmation: patch 07 (include the export
  under a new name in the canonical manuscript) and co-author copy v3.
