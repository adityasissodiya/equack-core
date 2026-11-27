# Readability revision of the JISA manuscript: report (2026-11-25)

This report covers the task in `EQuack_Claude_Sequential_Reading_Rewrite_Prompt.md`: a sequentially readable paper whose science is unchanged.

Nothing was committed, tagged or pushed, and no study code, test, fixture or evidence file was changed. No experiment was rerun. Only the manuscript's preservation of the science was checked, not the experiments.

## Answer: can a reader follow the paper without mandatory lookups?

**Yes, with qualifications.** A reader can follow the main argument, the authorization rule, the evidence and the limits in order from the main text. No look-up in Appendix A is needed, and no look-back is needed to decode an explanation. The last two fresh readers both answered yes, and reader 11 found nothing substantive.

Eleven rounds of PDF-only reader tests support this. Each round used a fresh reader who had not seen earlier versions.
- **Appendix.** From round 2 on, no reader needed Appendix A for the rule, the results or the limits. None found that it contradicted the main text.
- **Rule for writes and revocations.** From round 2 on, every reader restated it correctly before opening the appendix, including override, re-grants and status lists.
- **Credential validity.** This took longer. Readers 7 to 9 found gaps: which key verifies a credential, whether validity includes the window, and which order each step uses. Readers 10 and 11 restated validity fully: the four steps, key selection at nbf, the first registration winning, and the highest complete list version.
- **Verdicts.**
  - Reader 10 answered "yes, with qualifications". Its one substantive finding, the drawing of Fig. 5, was fixed in round 11.
  - Reader 11 answered "yes". Its minor findings were fixed in round 12. Those fixes were checked by the build, the preservation checks and page inspection, but not by a twelfth reader.

The qualifications:
- **Credential validity** takes four steps (§3.2), each with its own kind of time or order. Readers follow them, but they need care.
- **Look-aheads.** Two remain:
  - The abstract's terms are defined only in the introduction, because the abstract is at its word limit.
  - Table 3 comes before §4.2–4.7, which explain its evidence. You kept it there (round 6). Its caption now glosses the order-based variant and legacy mode.
- **Repetition.** The rule and the limits are stated several times. Readers rated this a reading cost, not a gap.
- **Evidence limits.** Some remaining questions concern the evidence, not the writing (open items 10 and 15):
  - the cost of the checks is not isolated;
  - agreement under concurrent authorization rests on the partition run, because the other delivery-order tests use chains or legacy mode;
  - the random histories mostly exercise denials.

**Resolved reader-test examples.** Each item gives the round, the problem and the repair. A later reader confirmed every repair except the last.

1. **Rounds 1–3, Fig. 7.** The graphical abstract drew the old order-based rule, in which a write concurrent with the REVOKE kept its effect. It was redrawn from your draw.io source. Both writes are now skipped, as the rule says.
2. **Round 1 (F3) to round 10, where timestamps matter.** Passages disagreed about where timestamps still affect decisions.
   - One statement is now used throughout.
   - Table 3 has the trust-conflict row you chose.
   - §3.2 gives a worked example of a timestamp deciding a trust conflict.
3. **Round 1 (F15), status lists.** Two statements about missing status lists contradicted each other. §3.2 now states that the highest complete version counts and when a credential counts as not revoked.
4. **Round 3, "482 of 500".** The number had no named comparison. The abstract now names the variant in which timestamp order decides concurrent cases.
5. **Round 7 (S1), key selection.** Readers could not tell which issuer key verifies a credential or what retiring a key does. Step 3 of §3.2 now answers both: replay uses the key that is active at nbf, and a retirement does not affect earlier credentials.
6. **Round 8 (S3), the abstract's cost sentence.** It read as "checks are free". It now says that unchecked replay also applies the writes that are unauthorized by design. Open item 15 remains.
7. **Rounds 8–10, validity versus the window.** "Valid" seemed to include the time window, and Figs. 2 and 5 drew it that way.
   - The window is now called the "credential window" throughout.
   - §3.2 says that validity does not involve it.
   - Figs. 2 and 5 are corrected.
8. **Round 9, the density of §3.2.** One paragraph mixed three kinds of order. It now gives four named steps.
9. **Round 10 (S1), Fig. 5.** The drawing placed VALID and REJECT after "Extract claims". It now asks "Signature OK, not revoked?" and selects the key at nbf. Reader 11 found no contradiction with §3.2.
10. **Round 11, Table 3 evidence (fixed in round 12; not re-tested).**
    - "One digest in 100 orders" now reads "the same digest across all 100 orders".
    - §4.5 says what the eight conflict tests check and that no trace steers a conflict.
    - The Conclusion names the audit tampering that the traces cover.

## Deliverables

| Item | Path | sha256 (prefix) |
|---|---|---|
| Revised LaTeX source (the single authoritative copy) | `revision_jisa/manuscript/work/equack.tex`, with `equack.bib` and `highlights.txt` alongside | `59f749e2…` |
| Compiled PDF (19 pages) | `revision_readability/output/EQuack_JISA_2026-11-25_readability.pdf` | `967c8e77…` |
| Overleaf ZIP (all sources, figures, fresh `.bbl`, PDF) | `revision_readability/output/EQuack_JISA_Overleaf_2026-11-25_readability.zip` | `9b6e31aa…` |
| Figure 5 source (TikZ, 2026-11-27) | `revision_readability/tools/fig5_trustview.tex` | `3920ca7d…` |
| Source diff against the baseline | `revision_readability/diff/equack.tex.diff` (+348/−311 lines); also `highlights.txt.diff` and `equack.bib.diff` | |
| Preservation record | `revision_readability/checks/preservation_report.txt` | |
| Audit, status, round-2 findings | `AUDIT.md`, `STATUS.md`, `READER2_FINDINGS.md` | |

**Baseline.** `work/equack.tex` sha256 `5f4aab7f…` (1,049 lines; 17 pages), snapshotted in `baseline/`.

**Rebuilding.** `tools/finalize.sh <scratch-dir>` regenerates everything from the baseline snapshot, the template (`tools/equack.tpl`) and the assembler (`tools/assemble.py`).

## Structural moves

The baseline order was: introduction; problem setting with properties and related work (§2); mechanisms (§3); threat analysis with the adversary in §4.2; discussion; conclusion. Its §2 and its §3 openings used terms (replay order, has seen, accepted, overrides) that §3 defined later. The revised order lets each concept arrive before its first use:

1. **§2 Setting and Trust Boundary.**
   - Actors, resources and tags, the configured control rights and their table (from baseline §3.4), and the meaning of *accepted* come first.
   - Then the adversary (moved from §4.2), then the six properties, which are stated against that adversary.
2. **§3 Following an Update Through EQuack.** The section follows one update:
   1. signed events and the has-seen relation;
   2. credentials and trust evidence;
   3. when a grant covers a write;
   4. when a revocation overrides a grant, including the permission epoch;
   5. replay;
   6. audit runs.

   Coverage, override and epoch are now taught in that order and in one place. In the baseline, the epoch appeared before override was defined, and override was defined twice.
3. **Related work moves after the evaluation, as a new §5.** The gap analysis and the closest-systems table use the replay order and has seen; both are now defined before them.
4. **Baseline §3.7 "Replay Guarantees" becomes one paragraph at the end of §3.5**, with a pointer to the appendix theorems. The per-mechanism "Provides:" restatements are removed.
5. **The event-mark legend table (baseline Table 2) is removed.** Each figure caption now carries its own key. The paper has 6 tables instead of 7; no data table changed its numbers.
6. **The legacy-mode description moves into §3.5**, where replay is described. Status lists versus REVOKE get one home, in §3.4.
7. **§3.2 gives credential validity as four named steps** (round 10): conflicts by replay position, key activity by physical time, key selection at nbf, and status by list version. One example shows how a timestamp can decide a trust conflict, and §3.1 points to it.

## Removed repetition

- **Roadmaps:** one sentence in the introduction. The §3 and §4 openers state their question instead.
- **Conclusion:** the recap of the Controller A/B/C outcomes is removed; Fig. 1 already gives it.
- **Restated properties:** the "Provides:" lines and §3.7 are removed.
- **Round 2 removals:**
  - the synchronize-before-revoking advice in §4.6, which §3.4 and §6 already give;
  - "every reconciliation replays the whole history" in §4.7, which §3.5 and §6 already state;
  - the second expansion of "CRDTs" in §5.

## Substantive wording clarifications

None of these changes the rule, a result or a number. Each makes a statement exact where a reader could take a wrong meaning. Each was checked read-only against the code, the tests or the frozen evidence (details in `AUDIT.md` §3 and `READER2_FINDINGS.md`).

- **Two revocation instruments.**
  - The abstract and introduction now say that an issuer's status list revokes retroactively, including writes that the status-list update has seen. The abstract's causal rule applies to REVOKE events only.
  - *Valid credential* is defined at its first use.
- **Timestamps.** One consistent statement now appears in the abstract, introduction, §3.1, §3.2, §4.3 and §6:
  - a write's own timestamp is checked against its credential window;
  - trust evidence uses the timestamps of configured keys, and the replay order settles conflicts between such pieces of evidence.

  The random-history result is now qualified as "within credential windows". Lesson 1 in §6 separates dependence on the replay order from dependence on timestamps.
- **Replay order.** It is now described as Algorithm 1 works: repeatedly take the smallest (HLC, identifier) among events whose parents have already been taken. The baseline described it as "among concurrent events, the smaller HLC first", which is not true in general.
- **Expiry and credential windows.**
  - §3.4 now states the costs of revoking at expiry:
    - the REVOKE also removes the subject's honest writes that it has not seen;
    - a renewed grant must have seen it;
    - a later REVOKE keeps the backdated writes it has seen.
  - §4.6 and §7 now cover both ends of the window.
- **Offline verifiability** holds by construction, and the text says so. The baseline said Section 4 tests every property, but Table 3 has no vector for this one.
- **Residual risks** now include status-list freshness and the fact that rechecking an audit run needs that run's event set. The conclusion now lists every limit: strong removal, and replay and audit costs that grow with the log, superlinearly on branching histories.
- **Status lists.** Replay uses the highest complete version. A credential counts as not revoked if there is no complete version or its index lies beyond the chunks. This resolves an apparent contradiction (round 1, F15).
- **Accountability** now reads: runs record digests of the history and the configuration, and rechecking a run needs that same history.
- **Table 1.** Only `grant_for` accepts "*" (`authority.rs`). The table also glosses the three kinds of trust event.
- **Table 3.**
  - Audit row: insertion is covered by Theorem 6 (Audit integrity), not by a trace (`store/tests/audit_chain.rs`).
  - Forge row: "self-certified administrator" is renamed to what the test does, a self-issued administrator credential.
- **Other corrections.**
  - **Event kinds:** the text now says "Authorization involves five kinds of signed events", because the appendix also defines the class OTHER.
  - **Provenance:** the text names the two results that come from earlier prototype versions.
  - **Benchmark:** the oracle and the REVOKE in the benchmark are described as the code builds them.
- **New citation:** W3C Bitstring Status List v1.0, a W3C Recommendation of 15 May 2025. The baseline named it without a citation.

## Preservation checks

`checks/preservation.py` compares the revision with the baseline. Result: **PASS**.

- Display math, theorems and proof arguments, Algorithm 1 and the gate are unchanged.
- All data tables keep identical numbers. Changed text cells:
  - Table 6: 4 (the Matrix label, ECAC's authority cell, and two EQuack cells);
  - Table 1: 4 (the TRUST row and its effect, the GRANT effect, and "have not seen" in the REVOKE row);
  - Table 2: 1 (the header "Key holder");
  - Table 3: 15 (goal headers with section pointers, definitions, the audit, truncation and forge rows, the scoped timestamp row, the partition and expiry rows' attacker needs, and the Agreement row's log descriptions), plus the trust-conflict group and row that you approved in round 6;
  - Table 4: 1 (subject W renamed Y).
- Body numbers:
  - "600" no longer appears in the body text; it is still in Table 4.
  - One number is new: 206, the partition prefix, which Table 4's counts imply.
- All 8 figures, all labels and references, and all author-fill fields are kept.
  - TikZ figures: Figure 1 has its documented wording edits and Figure 6 its round-4 edits. Both are listed in the check.
  - Figure files: `tools/finalize.sh` compares each file's contents with the baseline. Only Figures 4 and 7 differ, as intended (`checks/figure_files.txt`).
- Citations: all 42 kept, 1 added.
- All 42 guards on required qualifications hold. Examples:
  - has seen is not wall-clock time or knowledge;
  - the override is cross-issuer and covers the grant's whole scope;
  - timestamp independence requires the same TrustView and the same window membership;
  - the audit chain protects the pinned prefix only;
  - the benchmark ratios are confounded;
  - single host, synthetic workloads, simulated transport.

One guard changed in round 2: the expiry residual risk is now required in its stronger form, covering both ends of the window. Round 10 renamed "validity window" to "credential window", so two guards now match the new words for the same claims.

## Reader tests

**Protocol.** Each round used a fresh sub-agent with no repository access and no knowledge of earlier versions. It received only the PDF and the intended audience (general CS and security knowledge). It read sequentially and answered three questions before opening the appendix: the rule, the results, and the limits.

### Round 1 (structural rewrite)

The reader made 41 findings, 4 of them substantive:

- **F2, the abstract's cost sentence.** The reader could not tell whether EQuack denies almost half of all writes or whether the checks cost nothing.
  - Round 1 fix: the abstract says the 7 in 16 skipped writes are unauthorized by design, and the Table 5 caption says the ratio does not isolate the cost of the checks.
  - Round 2 fix: the abstract adds the branching-history growth.
- **F3, the scope of timestamp dependence shifted between six passages.** For example, "the only timestamp check is the credential window" sat next to "Third, key selection depends on time". Now one consistent statement appears everywhere (see the clarifications above).
- **F15, status lists.** "Incomplete versions do not count" contradicted "a missing chunk counts as not revoked". Now the fallback to the highest complete version is stated, along with when a credential counts as not revoked.
- **F24, Fig. 7** shows the order-based rule. Resolved after round 3 with your draw.io source (below).

The remaining minor findings were fixed except three:

- F9: the tags hv and mech have no documented meaning, so the text cannot gloss them.
- F25: Fig. 7.
- F34: the strong-removal residual-risk bullet is kept on purpose.

### Round 2 (after the round-1 fixes)

**Verdict: "Partly".**

- **The rule was followable.** The reader explained the causal revocation rule without the appendix, including concurrent writes and re-grants. Its formal restatement matched the appendix's gate term for term, and it judged the appendix "not needed".
- **The evidence and limits were not yet followable.** Five findings were substantive:
  - **S1, Fig. 7:** resolved after round 3 (below).
  - **S2, status lists were not mentioned before §3.2:** resolved in the abstract and introduction.
  - **S3, the cost of revoking at expiry:** resolved in §3.4, §4.6 and §7.
  - **S4, Offline verifiability had no vector:** resolved in §2.3 and §4.1, and status-list freshness was added to §4.6.
  - **S5, abstract and conclusion costs:** resolved with the superlinear branching growth and a complete limits sentence.
- **Minor fixes.** 31 of the 37 minor findings were fixed, fully or in part. Examples:
  - **Fig. 1 and "has seen":** the reader saw a contradiction between Fig. 1's "had seen" and §3.1's "has seen is not what the author knew". §3.1 now says an honest replica names its heads as parents (the CLI uses `store.heads(8)`).
  - **Figure captions:** the Fig. 4, 5 and 6 captions now match what the images show.
  - **Table 1's "*":** the caption now says only `grant_for` accepts it.
  - **The Matrix 2025 sentence** no longer uses the unexplained term "state-reset".
- **Not changed:**
  - glosses in the abstract, which is at its 250-word limit; the introduction defines these terms;
  - the tags hv and mech, which have no documented meaning;
  - the related-work summary in the introduction, which positions the contribution early;
  - the repeated reminders about status lists and timestamps, each of which serves its own section;
  - the outcome class "Bounded by delivery" (an author choice);
  - "per event" in 36.9 µs per event, which matches the arithmetic;
  - Fig. 6's numbering, which skips W3 (inside the image).

### Round 3 (after the round-2 fixes)

**Verdict: "mostly yes, with two exceptions".** The reader judged the main argument, the rule (from the text) and the limits followable without the appendix. It restated the rule, including override, re-grants and status lists. Its account of the results and limits matched the paper; it called expiry and audit integrity "the best-explained limits".

Two findings were substantive. Both are resolved:

- **Figure 7 showed the order-based rule.**
  - The drawn log made W1 concurrent with R1, yet W1 was applied.
  - Panel 3 decided verdicts by replay position ("open epoch", "close matching epoch").
  - Panels 1, 2 and 4 drew different logs; replica B in panel 1 was drawn upside down.
  - **Resolved:** you supplied the draw.io source (see the Figure 7 section below).
- **The comparison behind "482 of 500" was not identified.** The abstract did not say that the 482 come from an order-based variant of the rule, and the introduction named only the comparison with the reference implementation.
  - **Resolved:** the abstract now says "it changed decisions in 482 under a variant where timestamp order decides concurrent cases". It stays at 250 words through three wording cuts: "external", and two articles.
  - The introduction's contribution list now names both the reference implementation and the order-based control.

**Minor findings fixed.** Each fix was checked against the code or the frozen text where it states a fact.

- **The HLC timestamp is now stated as (physical time, logical counter, node identifier), compared in that order** (`hlc.rs`, `impl Ord`). The tie-break rule "among equal timestamps, the smallest event identifier" is therefore complete. The reader had found it incomplete because the node identifier appeared only in the appendix.
- **Condition 4** now says that the physical time in the write's HLC timestamp must lie in [nbf, exp), as in the appendix.
- **"Control key" is defined** at the configuration ("which we also call configured keys").
- **"Other control events"** now reads "Control events that are not accepted".
- **Status lists.** The advertised digest is explained where it is first used. The opening of §4.6 now also lists the fail-open default: a replica with no complete version of the list treats the credential as not revoked.
- **The IssuerKey bullet in §3.2** now carries the appendix's consequence that validity does not depend on the replay position of the event that uses the credential.
- **Table 1** gives the fields of IssuerKey: key identifier and declared start and end times (`op.rs`, `trustview.rs`).
- **§3.6** says what the audit Checkpoint record holds: the number of replayed events and the state digest (`replay.rs`, line 417).
- **"Strong removal"** is marked as a defined term, and §6 now gives its root reason. Authors choose their parents, so a revoked subject can make any new write concurrent with the REVOKE; only the forgeable timestamp could then separate such a write from an honest concurrent one.
- **Fig. 1 caption:** an honest controller names the newest events it holds as parents, which links delivery to has-seen.
- **Fig. 2 caption:** "invalid" in the image is mapped to the paper's "skipped". This keeps *valid* for the credential definition, which excludes the window.
- **Table 3:**
  - "all passing" becomes "each matching its expected outcome", which is accurate for rows whose outcome is "not prevented";
  - "the reference" becomes "the reference implementation's".
- **§4.5:** the run statuses are no longer defined a second time.
- **§4.7:** "DATA-only" is linked to the abstract's "unchecked replay".
- **Table 6:** ECAC's "Abstract" becomes "Abstract authority model".
- **Conclusion:** the first sentence now claims only what holds. Authors' timestamps do not decide whether a write came before a revocation; validity windows still use them, as the next paragraph says.
- **Highlights:** "Except for credential windows, authorization rests on causal links" omitted trust evidence. It now reads "Timestamps matter only for credential windows and configured keys' trust evidence".

**Not changed:**

- **Figure 4 and Figure 6 image text** ("missing parent chain"; Fig. 6's numbering, which skips W3). Both were fixed in round 4: Figure 6 is TikZ in the source, and Figure 4 was edited through Inkscape.
- **"Activation"** for store admission, which is the code's term.
- **Numbered conditions** were not given names; the list sits next to its uses.
- **The legacy-mode pointer in §2.1**, which round 2 asked for.
- **The control-event parent check (finding 2.4).** I could not confirm from the code which parent conditions the acceptance of a GRANT applies, so the sentence stays as it was.
- **Repetitions** of the physical-effects caveat, the expiry gap and where timestamps matter. Each occurrence serves its section, and several are protected by preservation guards.
- **The audit-cost framing and the absence of an isolated cost of the checks.** These are reported as measured; changing them would need new measurements.

### Round 4 (after the round-3 fixes)

**Verdict: "Partly".**

- **What worked.** The reader found the main argument and the limits followable. Its restatement of the rule matched the appendix's gate term for term, and it judged the appendix "not needed" for the rule, the results or the limits.
- **What would make it "yes".** Fixing S1, its finding 3.3 (one place that gathers the kinds of time and order), and the cost framing (5.9).

Three findings were substantive. All are resolved:

- **S1, does the replay order affect authorization?**
  - The problem:
    - §3.5 said the order serves authorization "only as a traversal that puts parents first".
    - Four other places said it resolves conflicts between trust events, and those conflicts decide credential validity.
    - The reader also asked whether untrusted authors' timestamps can change which conflicting trust event wins.
  - **§3.5.** It now reads "For conditions 1–5, the replay order serves only as a traversal that puts parents first". A new list (finding 3.3) states which time or order each decision input uses:
    - conditions 1 and 5: the has-seen relation;
    - condition 4: the write's own timestamp;
    - issuer-key activity: times that configured keys set;
    - conflicting trust evidence: positions in the replay order;
    - status lists: the list versions that are complete in the event set, whatever their arrival order.
  - **§3.2** answers the reader's second question:
    - Replay places an event after everything it has seen (Algorithm 1; `dag.rs`, Kahn's algorithm with a min-heap).
    - So a late timestamp in a trust event's causal past, such as a subject's write, can move that event later. That can change which conflicting event wins.
    - Only configured keys can create such a conflict. So the claim stands that timestamps reach decisions only through credential windows and configured keys' trust evidence.
  - **Appendix.** "Authorization does not depend on this order (Theorem 5)" now begins "For a fixed TrustView", which is what Theorem 5 assumes.
  - **§6.** Lesson 1 says that trust evidence depends on the order only when configured keys publish conflicting evidence.
- **S2, Figure 4 contradicted its caption.**
  - The problem:
    - Replica D drew a "?" box labelled "missing parent chain" below I1. Below is the parent direction in this figure, but I1 has no parents, and the caption says "?" stands for the later events.
    - Figure 4 also drew parents below children, while Figures 3, 7 and A.1 draw them above.
  - **Fix.** No source exists for this figure, so `tools/fig4_fix.py` imports your PDF with Inkscape and edits only the four replica columns.
    - Each column is flipped, so parents are above their children.
    - Replica D now shows I1, C1, and then "?" with a dashed arrow to C1, labelled "missing later events".
  - **Check.** Compared with an unedited Inkscape round trip of your PDF, no pixel outside the four columns differs. The round trip itself differs from your PDF only in anti-aliasing of the same glyphs. The new labels use Liberation Sans, the font of your export.
- **S3, Figure 6's "epoch of G1" region enclosed G1,** which the definition excludes.
  - The region now encloses W1 only.
  - The caption reads: "The dashed region marks G1's permission epoch, the events that have seen G1 and that R1 has seen; here it holds only W1."
  - The writes are renumbered W1–W4, because there was no W3.
  - The TikZ edits are listed in `checks/preservation.py`.

**Minor findings fixed** (reader's numbering). Facts were checked against the code where a fix states one.

- **1.1:** the Fig. 1 caption says the operator and a second administrator hold control keys, which may grant or revoke access.
- **1.2:** "accept" is now used only for control events. Writes are "applied" (abstract, introduction, §2.1); a log or run "verifies" (§4.5, §4.7).
- **1.3:** "Issuers publish their keys" becomes "Issuer keys and status lists enter the log as TRUST events". A TRUST event counts if "its author is a configured key with the trust right". Table 1's row is labelled "TRUST event for issuer V".
- **1.4:** a run's *context* is defined where it is used: what its RunStart record holds.
- **1.6:** one term, "pinned head" (§4.5, §4.6, §7, Table 3).
- **1.7 and 2.7:**
  - The text now says "a REVOKE for the tags {hv}".
  - It also states the revoked subject's credential scope, {hv, mech} (subject S2 in `r2fixture/mod.rs`).
- **1.8:** the partition experiment's subject W is renamed Y, because W1, W2 … are writes.
- **1.11:** *correct replica* (one the adversary does not control) and *reconciled* (holding the same events and having replayed them) are defined.
- **1.13:** control events are named: GRANT, REVOKE and TRUST.
- **2.1:** the introduction says what a grant is, and that the credential's role, scope and validity window must match the write.
- **2.2:** "no write that relies only on that credential" becomes "no write keeps its effect under a grant of that credential" (introduction and §3.2).
- **2.3:** the contribution list glosses the reference implementation: "a naive reference implementation that searches parent links".
- **2.4:** legacy mode is explained in one clause where it is first mentioned.
- **2.5:**
  - Each group in Table 3 names the section that explains its evidence.
  - The audit row cites §3.6 instead of an appendix theorem.
- **2.6:** the partition prefix size is stated (206 events). Table 4's event counts follow from it: 607 = 206 + 1 + 400; 506 = 206 + 300; 907 = 206 + 1 + 400 + 300.
- **3.1:** in §6, "explicit acknowledgment of the writes it accepts" becomes: the REVOKE's causal past "fixes which writes it keeps: … all writes that the operator's replica held, inspected or not".
- **3.2:** the checkpoint hazard is now explained by arrival, not by position (§3.5, §4.5), as §6 already did. Under the causal rule, a late REVOKE changes earlier decisions wherever it falls in the order.
- **3.5:** §3.1 states that an event has seen only events created before it.
- **3.6:** the Fig. 1 caption is stated per grant ("Under a grant that the revocation overrides").
- **5.5:** Fig. 7, panel 3 gave I1 and C1 the same position. They now take positions 1–2, and the later positions move up by one (`tools/fig7_fix.py`).
- **5.6:** Table 1's GRANT row adds the role, scope and window conditions.
- **5.9 (wording only):**
  - Contribution 3 now promises "measurements of replay and audit costs", not "the measured cost of the defenses".
  - §4.7 adds that audited replay took about 23 times as long (38.6 against 902.1 ms).
- **O.2:** §4's opener speaks of the five properties that do not hold by construction.
- **O.3:** "Two recent preprints also assume Byzantine participants" becomes "Like ECAC, two recent preprints assume …".

**Not changed:**

- **1.5:** "checkpoint" names both the saved states and the audit Checkpoint record. A preservation guard fixes the first; the code names the second.
- **1.9:** "unchecked replay" and "DATA-only" are already linked in §4.7, and the abstract is at its limit.
- **1.10:** the tags hv and mech have no documented meaning.
- **1.12:** the order-based variant's exact gate is not in the production code, and I did not verify it.
- **3.4:** "arrival order never does" in the abstract is accurate, and the abstract is at its limit.
- **Category 4:** repetitions are kept. Each serves its section, and several are guarded.
- **5.1–5.3, figure content in Figs. 1, 2 and 5:**
  - Fig. 1's panel texts are guarded TikZ wording.
  - Figs. 2 and 5 are composite PDFs without sources.
- **5.7:** the caption already explains Table 2's Technician row.
- **5.8:** a Table 3 row for withholding status-list chunks would change the scope of the threat analysis (open item 6).
- **5.9:** the cost of the checks cannot be isolated without new measurements.
- **O.1:** the `[TO FILL]` fields are for the authors.
- **O.4:** §3.1 already says that the header contains the payload.
- **Appendix tensions 2–4** are listed as open item 7.

### Round 5 (after the round-4 fixes)

**Verdict: "Partly".**

- **What worked.** The reader followed the main argument and the rule in one pass. Its restatement of the gate and of override matched the appendix, which it found "not needed" and free of substantive contradictions.
- **What did not.** The evidence and the limits did not yet agree with each other.

Two findings were substantive. Both are resolved:

- **S1, a Table 3 row overstated its evidence.**
  - The problem:
    - The row "Choose timestamps to steer decisions in general … Prevented" summarized the random-history result. But those histories keep every timestamp inside the credential windows (§4.3).
    - The test (`crates/core/tests/jisa_attacks.rs`, `build`) holds one issuer key with a fixed timestamp and no other trust evidence; its random steps are only GRANT, REVOKE and write events.
    - Two other rows already mark timestamp attacks "Not prevented".
  - **Fix:**
    - The row now reads "Choose the timestamps of grants, revocations, and writes, inside credential windows".
    - Its evidence reads "500 random histories without conflicting trust evidence".
    - §4.3 adds that the histories test neither expiry nor conflicting trust evidence.
- **S2, one place stated the trust-conflict channel, and the summaries contradicted it.**
  - The problem:
    - Round 4 added to §3.2 that timestamps chosen by other authors can decide which of two conflicting trust events wins.
    - The summaries still tied this effect to configured keys alone.
    - §6 lesson 1 implied that a trusted signer is enough.
  - **Checked in the code first:**
    - The TrustView walks the replay order (`trustview.rs`, `build_from_dag`). The first IssuerKey for a key identifier wins, the first chunk of a version fixes its digest, and an IssuerKeyRevoke placed before the registration is ignored.
    - Replicas never take on received timestamps: `Hlc::observed` is called only in tests, and the node uses `tick_local`. Trust-event times therefore come from configured keys' own clocks.
    - The only route for other authors' timestamps is the replay order, which places an event after everything it has seen. A subject's late-stamped write in a trust event's causal past can therefore move that event later.
  - **Fix.** One consistent statement now appears in:
    - the introduction;
    - §3.1 ("with the replay order, and thus the timestamps of any author, settling its conflicts");
    - §3.2 ("untrusted subjects included");
    - the §3.5 list, and a sentence after the guarded TrustView condition;
    - the §4.6 configured-keys item, which now covers conflicting evidence published by mistake;
    - §6 lesson 1 ("a trusted signer limits this dependence to conflicts that it creates but does not remove it");
    - the Conclusion.
  - The §4.6 heading becomes "Expiry: the gate's remaining timestamp dependence".
  - **Abstract unchanged.** "Author-chosen timestamps affect decisions only through credential validity windows and configured keys' trust evidence" names the channel, and that remains correct.
  - A Table 3 row for this risk was not added (open item 6).

**Minor findings fixed** (reader's numbering):

- **1.3, valid and window:**
  - §3.2 now says that validity does not involve the credential's window; condition 4 checks each write against it.
  - `vc.rs` parses `nbf` and `exp` but does not enforce them (lines 9–10 and 226–228).
- **1.5:**
  - Control and trust events are "accepted" (§4.5), not "counted".
  - §3.5 says "control events that are not accepted".
- **1.7:** a subject is identified by the public key that signs its writes. Credentials, GRANTs and REVOKEs name the subject by that key (`jisa_attacks.rs`: `vc`, `grant_op`, `revoke_op`).
- **1.8:** Accountability defines the head as the chain's newest record.
- **1.9:** the Figure 4 caption glosses "inventories".
- **1.11:** STRIDE's six categories appear at its first use.
- **1.12:** §5 glosses Matrix power events and power levels.
- **1.13:** JSON-LD is glossed.
- **O.2:** the assets now say that no property covers the availability of replay.
- **2.1:** contribution 3 is split into two sentences, and "timestamp order" replaces a forward reference to the replay order.
- **2.2:** the legacy-mode sentence points to the unchecked-replay baselines of §4.7.
- **2.3:** §3.4 says that the vendor holds no revoke right (Table 2).
- **2.4:** after the guarded sentence on the TrustView, §3.5 says how timestamps change the TrustView.
- **2.6:** the second administrator holds the grant right but not the revoke right (`jisa_attacks.rs`, `cfg`: key I2).
- **3.1:** an event has seen only events created before it, "though not necessarily all of them".
- **3.2:** "has seen" replaces "had seen" in:
  - Table 1;
  - the Revocation safety property;
  - Table 3;
  - §4.1, §4.3 and §4.4;
  - Table 6;
  - the Conclusion.

  Figure 1 keeps its narrative past tense, because its TikZ text is guarded.
- **3.3:** §3.2 states that *first* and *later* in the trust rules refer to positions in the replay order. "A newer version counts only once all its chunks have arrived" is guarded and accurate: arrival matters, arrival order does not.
- **3.5:** the Conclusion says "writes backdated to before a REVOKE". The abstract keeps "backdated writes", because it is at its limit; its last sentence states the window limit.
- **3.6:** the heading is changed (see S2).
- **5.1:** the Figure 6 caption says that its log differs from that of Figure 3.
- **5.2:** the Figure 2 caption says that the check uses the whole merged history.
- **5.4:** the Figure 7 caption says that trust evidence and the credential are evaluated over the whole merged log, not at their positions. The figure itself is unchanged.
- **5.6:** Table 2's first column is headed "Key holder", and the caption says that the entries name issuers.
- **5.7 (part):** the Table 3 audit row reads "no trace covers insertion, which the hash chain detects".
- **O.4:** the Conclusion adds the status-list limits: removal of earlier writes, and fail-open without a complete list.
- **Appendix 1:** the definition of the log now says that the figures draw each edge from an event to its parent.
- **Appendix 2:**
  - Round 4's §4 opener said "the five properties that do not hold by construction".
  - That clashed with the appendix, where Authority binding follows from the definitions.
  - The opener now says "the five properties other than Offline verifiability".

**Not changed:**

- **1.1, 1.2, O.2 (abstract glosses and "six properties"):** the abstract is at 250 words, and the introduction explains each term.
- **1.4:** the three revocation mechanisms are named where each matters, and the Revocation safety property concerns REVOKE.
- **1.6:** hv and mech have no documented meaning.
- **1.10 and 3.4:** the permission epoch is defined in §3.4 and used by the appendix's formal rule.
- **1.12 (part):** why Matrix room version 2 is compared is not verified, so the text does not say.
- **1.14:** the title is the authors' choice (open item 9).
- **2.5:** Table 3 is a float, and its group headers point to the sections.
- **2.7:** "a key without the grant right" needs no lookup.
- **2.8:** Figure 7's pointer to Figure 3 is kept as a consistency check.
- **3.7:** "checkpoint" is kept, as in round 4.
- **3.8:** this is figure-internal wording.
- **Category 4:** repetitions are kept, as in rounds 2–4.
- **5.3:** Figure 5 has no source.
- **5.5:** Figure 4's place in the argument is the authors' choice.
- **5.7 (part):**
  - "Bounded by delivery" is the authors' outcome class.
  - The unknown-issuer row is kept.
- **5.8:** the Table 5 ratio cannot be changed without new measurements.
- **5.9:** a sharper ECAC comparison needs the authors' reading of ECAC.
- **O.1:** the `[TO FILL]` fields are for the authors.
- **O.3:** the evidence limits are open item 10.
- **Appendix 3 and 4:** these are open item 7.

### Round 6 (after the round-5 fixes)

**Verdict: "Partly (close to yes)".**

- **Main argument: yes.**
- **Authorization rule: yes.**
- **Evidence: mostly.**
- **Limits: partly.**
- **Appendix:** not needed.

The reader's own account of the limits already included the new channel: "Conflicting trust evidence is settled by replay order, which subjects' timestamps can shift."

One finding was substantive:

- **S1, Table 3 and the text disagreed about who can steer a trust conflict.**
  - The text (§3.2, §4.6) says that a subject's late timestamp can decide a conflict that an erring administrator created. The erring administrator is inside the adversary model (§2.2).
  - Table 3 lists timestamps that win trust conflicts only under "Outside the adversary model", with a configured key as the attacker.
  - **Fixed in the text:**
    - §4.6 now lists *Conflicting trust evidence* as its own item and names the erring administrator, so the risk is visibly inside the model.
    - The abstract now says "trust evidence" instead of "configured keys' trust evidence", which read as if only configured keys' timestamps mattered.
  - **Your decision (2026-11-26): add one untested row.**
    - Table 3 has a new group, "Trust conflicts (no property claimed); Section 4.6", with the row "Steer a trust conflict that an erring administrator created, with a late timestamp in a conflicting event's causal past — Subject key; timestamps — Not prevented — No trace; the replay order decides the conflict (Section 3.2)".
    - **Consequence.** Two sentences and the Table 3 caption claimed that every vector has a trace: contribution 2 and §4.2. `revision_jisa/manuscript/EVIDENCE_MAP.md` already listed three rows without a test: audit truncation, flooding, and misuse of configured keys. With the new row, that makes four. All three places now say so:
      - contribution 2: "check each resulting attack vector with an attack trace …, except residual risks that follow directly from the design";
      - §4.2: "Each vector in Table 3, except four residual risks that follow directly from the design (audit truncation, flooding, trust conflicts, and the misuse of configured keys), is checked by one or more attack traces";
      - Table 3 caption: the evidence is traces and experiments, "except for the four residual risks without a trace (Section 4.2), whose rows state the design fact behind the outcome".

**Minor findings fixed** (reader's numbering):

- **Abstract (3.7, 5.8; reader 5's 1.2):**
  - "writes backdated to before a revocation";
  - "security properties" instead of "six security properties";
  - "instead" dropped.

  The abstract stays at 250 words.
- **1.2:** the introduction glosses scope as "the resource tags it covers".
- **1.4:** the self-signed administrator credential is described where it is first named.
- **1.6:** the Accountability property says "audit head", which keeps it apart from the heads of the event log.
- **1.7:** the paper now says what a status-list entry is: a list and an index. It also says what a chunk carries: a numbered part of one version, with the SHA-256 digest of that version's whole bitstring (`trustview.rs`, `digest_matches`).
- **1.10 and 2.4:**
  - *Checkpoint* is defined at its first use in §3.5.
  - "the store" becomes "the replica's event store".
- **1.11:** "the artifact" is identified as the repository named in the data availability statement.
- **2.7:** the availability sentence is split.
- **3.4:**
  - §3.2 says "the maximum of" the declared start time and the HLC time.
  - "a later position" replaces "later", so *later* in those rules always means a position.
- **3.8:** §3.1 says that authorization does not depend on a write's "own" position.
- **5.5:** Figure 7's bottom banner no longer mentions VC expiry (`tools/fig7_fix.py`). Only that line of the figure changed.
- **5.6:** Table 1's GRANT effect reads "If the credential is valid, covers …".
- **5.7:** the Figure 1 caption says that both administrators may grant and only the operator may revoke, as in Table 2.
- **5.9:** table captions no longer touch their top rule (see Build and page checks).
- **Limits (the reader's verdict):** §3.4 states the cost of synchronizing before revoking: the REVOKE then also keeps backdated writes that have already arrived.
- **Highlights:** aligned with the abstract ("has seen", "trust evidence", "Writes backdated to before a REVOKE"). All are within 85 characters.

**Not changed:**

- **1.1, 3.3, 3.9:** abstract glosses, "causally follows" and "retroactively" stay, because the abstract is at its limit and the introduction explains each.
- **1.3:** "control keys" and "configured keys" stay. The guarded title of Assumption 3 uses "control", and the alias is defined once.
- **1.5:** hv and mech have no documented meaning.
- **1.8 and 3.5:** the permission epoch is used by the appendix.
- **1.9:** the initial state is left as it is, because I did not verify how the prototype initializes it.
- **1.12:** the synonyms for an update are kept; Figure 2's "invalid" is mapped in its caption.
- **2.1 and 2.2:** the §3.1 summary is followed at once by §3.2's mechanism.
- **2.3:** the legacy-mode pointer stays, because round 2 asked for it.
- **2.5:** the trace's second administrator has its own configuration, so it is not "the vendor".
- **2.6:** comparing the order-based variant with ECAC needs the authors' reading of ECAC.
- **3.1:** the has-seen definition is guarded.
- **3.2 and 5.1–5.4:** these concern figure-internal wording, or figures without a source.
- **3.6:** "issued at expiry" is the authors' mitigation wording.
- **Category 4:** repetitions are kept.
- **5.8 (rest):** Table 3's evidence entries are kept.
- **5.9 (rest):** "per event", as in round 2.
- **5.10:** Matrix room version 2.
- **Placeholders:** these are for the authors.

### Round 7 (after the round-6 fixes and your Table 3 decision)

**Verdict: "Partly".**

- **Main argument: yes.**
- **Authorization rule for writes and REVOKEs: yes.** The reader's restatement matched the paper, including where timestamps still matter.
- **Validity half of the rule: no** (S1).
- **Evidence: partly** (S2, and experiments it found under-described).
- **Limits: yes.**
- **Appendix:** not needed, and it contradicts nothing of substance.

The reader read PDF `52d16d14…`. That PDF still had the broken §4.2 sentence from round 6, which was corrected while the reader worked (see round 6). The reader flagged it as well (1h).

Two findings were substantive:

- **S1, issuer-key selection and retirement could not be worked out.** The reader could not tell three things: whether a named key must be active at nbf, what retiring a key does to earlier credentials, and why retirement uses both HLC times and replay positions.
  - **Checked in the code.**
    - `vc.rs` calls `TrustView::select_key` (`trustview.rs`) with the credential's nbf.
    - A named key is the only candidate, and it must be active at nbf. Otherwise the active key with the latest activation wins.
    - A key is active from max(declared start, IssuerKey HLC time) until its declared end or the earliest retirement time.
  - **Fixed in §3.2.**
    - Key selection is now one procedure, in the paragraph "Third, key selection depends on time".
    - It states that a retirement does not affect credentials whose nbf lies before the retirement time, unlike a status-list revocation.
    - The conflict paragraph adds that a retirement that has seen the registration always comes after it, so replay positions matter only when the two are concurrent.
    - The appendix's validity definition points to §3.2 for the selection.
  - **Outside the model.** Under Assumption 3, issuer keys are not compromised, so nobody signs new credentials, dated before the retirement, with a retired key (open item 14).
- **S2, the cost results do not isolate the cost of the checks.**
  - The paper already says so: the abstract gives the 7 in 16 skipped writes, and the Table 5 caption and §4.7 state the confound.
  - Isolating the cost needs new measurements: either a workload in which every write is authorized, run with checks on and off, or per-phase timings. Both are study runs, which were outside this task (open item 10).
  - **Fixed.** §4.7 explained the branch growth with "four authors write that field concurrently; with checks, two do", but never said which field.
    - §4.7 now describes the shared register field as the fixture builds it (`r2fixture/mod.rs`, `data_key`).
    - The out-of-scope subject writes only that field, and three others write it at every fourth write.
    - Checks skip two of the four writers.

**Also fixed:**

- **O1, risk count.** §4.6 said "Five further risks" above six items, because round 6 had split one item. It now says six.
- **1c:** the tag and role tables are fixed in the prototype's code (`policy.rs`: `tags_for`, `role_perms`), so every replica uses the same ones.
- **1f:**
  - "Initial state" is now "empty initial state": `replay.rs` starts from `State::new()`.
  - The decision digest is defined as the digest over the run's AppliedOp and SkippedOp records (`audit.rs`).
- **1g:** an attack trace's expectation "comes from the rules, not from the output of earlier runs".
- **1h:** §4.2's list of untraced residual risks points to §4.6.
- **1i:**
  - "State-reset" is dropped from the Matrix sentence in §5, as it was from the introduction in round 2.
  - "Public replay path" is spelled out.
  - The experimental encryption code is introduced before it is excluded.
- **2a:** the §3.1 summary now gives the mechanism: an event comes after every event it has seen, so a late timestamp in a trust event's causal past moves that event to a later position.
- **2b:** "even a write that the status-list update has seen".
- **3a:** §3.1 says that an event that has seen another "causally follows" it, which is the abstract's term.
- **3e:** "evidence that arrives after a checkpoint was saved" separates arrival from replay position.
- **5e:** the partition row needs the revoked subject's key as well as the network.
- **O3:**
  - The random histories' parents are described: each event names one or two earlier events, usually among the four most recent (`jisa_attacks.rs`, `random_shape`).
  - 9,069 decisions is, for each assignment, the total over the 500 histories (`jisa_attacks.log`).
  - The 10,000-event log has no control events and is replayed in legacy mode (`EVIDENCE_MAP.md`, E1).

**Not changed:**

- **O2:** you chose to add one row rather than also the status-list row (open item 6).
- **1a, 1b, 1d, 2c–2f, 4a–4d:** abstract glosses, early terms, aliases, the position of Table 3, and the repetitions, for the reasons given in earlier rounds. §4.4 already describes its two policy logs as chains.
- **1c (hv, mech), 1e, 5a–5c:** the tags have no documented meaning, and the rest is text inside figures without a source (Figs. 2, 4 and 5).
- **3b:** the Fig. 1 caption already says that an honest controller names the events it holds as parents.
- **3c:** §3.5 lists which time or order each decision input uses.
- **3d:** "valid" excludes the window, as §3.2 states, and the Fig. 2 caption maps the figure's "invalid".
- **5d:** Fig. 7 numbers positions from 1, while the appendix's indices are formal.
- **5e (rest):**
  - The row itself states that no trace covers insertion.
  - "Timestamps of all authors" describes what the random histories vary.
- **5f:** Table 6's "timestamps untrusted" mirrors Assumption 5 ("every author chooses its timestamps freely").
- **O4:** the placeholders are for the authors.

### Round 8 (after the round-7 fixes)

**Verdict: "Partly".**

- **Main argument: yes.**
- **Authorization rule: yes, without the appendix.** The reader's restatement covered key selection at nbf, the status list's highest complete version, the five conditions and the override, as the paper states them. Reader 7's S1 is therefore resolved.
- **Evidence: partly.**
- **Limits: partly.**
- **Appendix:** not needed, and it contradicts nothing.

The reader separated readability problems from limits of the evidence. Its evidence limits are listed under open item 10.

Three findings were substantive. All three are fixed in the text:

- **S1, "valid" seemed to include the window in Figs. 2 and 5.**
  - §3.2 defines validity without the window. Fig. 5 ends in VALID/REJECT after "Extract claims", and its caption lists the window among the claims. Fig. 2's caption spoke of "an expired credential".
  - **Fixed (captions only; neither figure has a source):**
    - The Fig. 5 caption now says that VALID and REJECT concern the signature under the selected key and the status-list entry, and that the claims, including the window, enter the per-write conditions of §3.3.
    - The Fig. 2 caption now says that an event is skipped if its timestamp lies outside its credential's window ("expired"), and that its credential can still be valid in the sense of §3.2.
    - The introduction's "role, scope, and validity window match the write" now gives the three conditions: the role permits the action, the scope shares a tag with the field, and the window contains the write's timestamp.
- **S2, the first statement about the replay order overstated a guarantee.**
  - §3.1 said that EQuack "uses this order only where it cannot favor an attacker". Yet §3.2, §4.6 and Table 3 say that a subject's late timestamp can steer a trust conflict that an erring administrator created.
  - **Fixed:**
    - §3.1 now says that the order decides only conflicts between trust events. Only configured keys can create such a conflict, but once one exists, any author, a subject included, can change which event wins. It points to §4.6.
    - The "In sum" sentence no longer repeats the mechanism (reader 8, 2.2 and 4.2).
    - The introduction now says "any author's timestamps can also decide which piece wins".
    - The abstract's "Author-chosen timestamps affect decisions only through credential validity windows and trust evidence" is accurate as it stands, so it is unchanged.
- **S3, the abstract's cost sentence.**
  - "Replay with access checks, which skips the 7 in 16 writes unauthorized by design, took 95–99% of the time of unchecked replay" read as if checking were nearly free.
  - **Fixed within the 250-word limit:** "replay with access checks took 95–99% of the time of unchecked replay, which also applies the 7 in 16 writes unauthorized by design". The clause now says what the baseline does in addition.
  - To make room for the extra word, "revocations do not affect grants that causally follow them" became "grants that causally follow a revocation are unaffected".
  - The body keeps its guarded statements that the ratio does not isolate the cost of the checks (Table 5 caption and §4.7).
  - An explicit "this does not isolate the cost of the checks" in the abstract would need about seven more words, so it is left to you (open item 15).

**Also fixed:**

- **1.5, default deny and fail-open.** The Default deny property now adds: "Missing revocation evidence does not deny: a credential whose status list has no complete version counts as not revoked".
- **1.8:** the prototype paragraph introduces the library and its command-line interface, which §4.2 mentions.
- **2.5:** Revocation safety now reads "Only a grant that the revocation does not override, such as one that has seen the revocation, restores access", as Theorem 4 says. Before, a grant with another role was covered by "a grant restores access only if it has seen the revocation".
- **2.9:** §4.7 now gives the workload's 23 control events (fixture: "23 control events"), which before appeared only in the Limitations paragraph.
- **3.3:** "a REVOKE issued later" became "issued after expiry" in §3.4 and §4.6, so that *later* keeps its replay-order meaning.
- **5.5:** the Table 3 caption no longer gives a count of untraced risks. Only §4.2 counts them, and it names all four.
- **5.6:** the Table 5 caption explains the dash: the single writer was measured only as a chain.

**Not changed:**

- **1.1, 1.2, 1.4, 1.6, 1.7, 1.9 and 4.1–4.5:** terms, aliases and repetitions, for the reasons given in earlier rounds. "Causally follows" has been equated with "has seen" since round 7.
- **2.1–2.4, 2.8 and 2.10:**
  - §3.2 gives the trust rules in one place.
  - §4.7 now names the shared field, so the per-subject table that the reader asked for is not added.
  - Table 3 keeps its position.
- **2.6:** "These are prototype policy choices" is baseline text. Whether it also covers the retroactive status list is your call (open item 16).
- **2.7 and 5.7:** mapping Fig. 1's second administrator to the vendor, and whether the vendor's issuer key is also its control key, are not stated in the source, so they stay as they are.
- **3.1, 3.2 and 3.4:**
  - The Fig. 1 caption carries the delivery-to-has-seen bridge.
  - §3.5 lists the order behind each decision input.
  - "Timestamps of all authors" describes what the random histories vary.
- **5.1–5.4:** these concern text inside figures without a source, and label reuse across figures.
- **Placeholders:** these are for the authors.

### Round 9 (after the round-8 fixes)

**Verdict: "Partly".**

- **Main argument: yes.**
- **Rule for writes and revocations: yes.** The reader called §3.3–3.4 and Fig. 6 "self-contained", and its restatement matched the paper.
- **Credential validity: partly** (S1, and the density of §3.2).
- **Evidence: yes, with look-ups.**
- **Limits: yes.**
- **Appendix:** not needed, and it contradicts nothing.

The reader rated the heavy repetition a reading cost, not a gap. It kept the evidence limits that the paper states apart from readability problems.

One finding was substantive:

- **S1, the drawings of Figs. 2 and 5 contradict the definition of a valid credential.**
  - Round 8 fixed the captions, but the drawings still say otherwise:
    - Fig. 2 labels skipped writes "invalid", including "expired".
    - Fig. 5 draws VALID and REJECT as outputs of "Extract claims".
  - So the captions have to overrule their own figures.
  - **Fixed after round 9 (the round-10 edits in `assemble.py`):**
    - **Fig. 2 drawing.** The FGCS stage had already corrected this figure through a TeX overlay on the redacted draw.io export ("(default deny)"). `tools/fig2_fix.py` uses the same composite to relabel the permission check's outcomes:
      - "valid"/"invalid" became "allowed"/"denied";
      - "7. Valid events" became "7. Allowed events";
      - "Invalid event. revoked/expired/unclear stays as evidence only" became "Denied event. revoked/outside window/no grant: evidence only".

      The old words are removed from the PDF's text layer. Rendering confirms that no pixel outside the edited labels changed. The caption now says: "An event is denied if it relies on revoked access, if its timestamp lies outside its credential window, or if no grant covers it … a denied event is skipped". The sentence that overruled the drawing is gone.
    - **The term.** "Validity window" named the one field that validity excludes. It is now "credential window" in all ten places, defined at its first use in §1. Two preservation guards quoted the old phrase; they now check the same claims in the new wording.
    - **Fig. 5 drawing.** Round 10 left it unchanged, because it is your re-export from draw.io. Reader 10 still found it contradicting §3.2, so round 11 fixed it with the same overlay method (see Round 10).
- **Why the verdict stayed "Partly": the density of §3.2** (reader 9, 3.3, 2.1 and 4.2). This is fixed in the same round-10 edits:
  - §3.2 now gives validity as four named steps, each with the order it uses:
    1. conflicts, by position in the replay order;
    2. key activity, by physical time;
    3. key selection, at the credential's nbf time;
    4. status, by list version.
  - Every sentence of the old "three consequences" and conflict paragraphs is kept; only their order changed.
  - The trust-conflict mechanism is now explained once, in §3.2, with an example. Two configured keys register different issuer keys for one key identifier, in concurrent events I and I′; if I has seen a subject's write stamped later than I′, then I′ wins. The example was checked against `dag.rs` (parents first, then the smallest HLC timestamp and identifier), the first-wins rule in `trustview.rs`, and `equack_node.rs`, whose clock does not merge received timestamps.
  - §3.1 now states the caveat once and points to the example.
- **3.6:** the abstract says "concurrent future-dated re-grants", using a word that the rename freed. It now has 249 words.

**Fixed (text only):**

- **3.4:** key activity uses the physical time in the IssuerKey and IssuerKeyRevoke timestamps, as the code does (`trustview.rs`: `hlc.physical_ms`).
- **1.4 and 3.5:** credentials expire, keys do not. The "Subject keys" capability and Table 3 now say "subjects whose credentials expired" and "Subject key with an expired credential".
- **2.7:** audit runs record write decisions and invalid events (`replay.rs`: AppliedOp and SkippedOp), not the acceptance of control events. The introduction and the Accountability property now say "write decision".
- **2.6:** the tag table in §2.1 now lists controller parameter fields such as `c1.param0`, with tags {hv, mech} (`policy.rs`, `tags_for`). The §4.7 workload writes these fields.
- **2.2:** the Default deny clause no longer uses "complete version" before §3.2 defines it.
- **5.5(a):** Table 3's Agreement row says that the 10,000-event log has no control events and that the two policy logs are chains, as §4.4 states.
- **5.6:** the Table 5 caption defines the two shapes.
- **3.6:** the Conclusion says "concurrent future-dated re-grants". The abstract is at its limit; its rule sentence already says that grants which causally follow a revocation are unaffected.

**Not changed:**

- **2.4:** the abstract's cost sentence. Reader 9 read "95–99% of the time" as possible overhead, whereas reader 8 read it as checks being nearly free. Each reading is resolved by the sentence's own clause and by Table 5. Rephrasing the figure as "1–5% less time" would change the abstract's numbers, so it stays.
- **3.7:** Fig. 7 shows I1 and C1 at positions 1–2; its caption already says they are evaluated over the whole log.
- **5.5(b):** the trust-conflict tests appear in §4.5. Adding them to Table 3 would extend the table beyond your decision.
- **The rest:** for the reasons given in rounds 7 and 8:
  - abstract glosses, aliases and repetitions;
  - "permission epoch", which the appendix uses;
  - the position of legacy mode and Table 3;
  - the figures without a source;
  - Fig. 1's administrator mapping;
  - "These are prototype policy choices" (open item 16);
  - the GRANT parent check (round 3);
  - the placeholders.

### Round 10 (after the round-9 fixes)

**Verdict: "yes, with qualifications".** This is the first "yes".

- **Main argument and the rule for writes and revocations:** clear from §1, Fig. 1, §3.3–3.4 and Fig. 6.
- **Credential validity:** recoverable from the four steps of §3.2. The reader's own restatement matched them, including key selection at nbf and the highest complete version.
- **Evidence:** clear once §4.2–4.7 are read. Table 3 comes before those sections.
- **Limits:** clear, if repeated.
- **Look-ups:** looking back was routine. The abstract's terms, the trust-conflict claim and Table 3 needed look-aheads.
- **Appendix:** not needed, and it contradicts nothing.

One finding was substantive, and it is fixed:

- **S1, the drawing of Fig. 5 still contradicted §3.2.**
  - VALID and REJECT followed "Extract claims (subject, action)".
  - The TrustView box listed I2's superseded entry as if it counted.
  - Key selection at nbf was not drawn.
  - **Fixed** (round-11 edits; `tools/fig5_fix.py`, the same overlay method as Fig. 2, on your export):
    - the last box asks "Signature OK, not revoked?", and VALID and REJECT are its answers;
    - the key lookup reads "key lookup at nbf";
    - I2's entry is greyed out.

    Rendering confirms that nothing outside these three places changed. The caption now says that the key lookup selects the key active at nbf, and that status[c] is C1's entry. It says that C1 is VALID only if its signature verifies and its entry does not mark it as revoked, and that the claims (subject, role, scope and window) are checked for each write in §3.3.

**Minor findings fixed (round-11 edits; each checked against the code where it states a fact):**

- **3.9:** the §3.5 list of where time enters a decision now includes key selection at the credential's nbf. It also uses "physical times" for key activity.
- **1.5:**
  - "a matching IssuerKeyRevoke" now reads "an IssuerKeyRevoke for the same issuer and key identifier" (`trustview.rs`: lookup by `issuer_id` and `key_id`).
  - §3.2 states that a credential without a status-list entry cannot be revoked through a status list (`vc.rs`: without a `status` claim, nothing is looked up).
- **3.2:** the example now names the order in each clause: "comes first in the replay order"; "if its replica held that write when creating I".
- **3.7:** the Fig. 2 caption says that the "earlier events seen" are the causal parents and, through them, their ancestors.
- **3.6:** "every replica sees event structure" became "can read", because *sees* is the technical term.
- **1.9:** "self-certify an administrator credential" now says what trace H2 checks (`fgcs_regressions.rs`). A key without the trust right cannot register an issuer key, "even after issuing itself a credential for an administrator role".
- **5.1:** Table 3's Agreement row adds "in legacy mode", as §4.4 states.
- **5.6:** Table 5 was never cited in the text, nor in the baseline. §4.7 now cites it.

**Not changed:**

- **3.5 ("an honest replica normally names its heads"):** "normally" is accurate. The command-line interface names at most eight heads (`store.heads(8)`), so the paper cannot say "always".
- **2.4, 3.1, 3.3, 3.4, 3.8 and 3.10:** wording of orders inside single sentences, which earlier rounds already made precise.
- **Repetition (4.1–4.6), synonyms (1.4, 1.6–1.8) and the abstract glosses (1.1, 2.1):** for the reasons given in rounds 2, 7 and 8.
- **Table 3's position and its missing row for the trust-conflict tests (5.1):** your decision of round 6.
- **Figs. 2 and 4 beyond the fixes (5.2 and 5.3), Fig. 1's administrator (5.4) and Table 4's column name (5.5):** figures without a source, or table headings whose meaning the reader inferred correctly.

**Evidence limits that the paper does not state** (reader 10; none is a readability problem):

- the two policy logs used for the delivery-order tests are chains, which have only one replay order (reader 9 said the same);
- the random histories apply about 13% of their writes (1,173 of 9,069), so they mostly exercise denials;
- with one role, condition 2 and the role match of a REVOKE are never exercised;
- no trace is described for clearing a status-list bit.

### Round 11 (after the round-10 fixes)

**Verdict: "yes", with no substantive finding.**

- **What the reader did.** Reader 11 read pp. 1–15 in order and answered question 6 before reading Appendix A. The first two paragraphs of Appendix A were then visible on p. 15. The reader disclosed this and said they matched §3.2. The appendix now starts on p. 16.
- **Restatement.** The reader restated the rule for writes and revocations and the definition of credential validity correctly from the main text. The validity restatement covered:
  - key selection at nbf, with the tie-break;
  - the first IssuerKey winning;
  - activation and retirement times;
  - the highest complete version, with missing or incomplete lists counting as not revoked;
  - retroactive status revocation;
  - validity being judged against the whole TrustView, not against what the write has seen.
- **Numbers.** The reader checked the arithmetic of Tables 4 and 5, the audit figures and Fig. 6. No number disagreed.
- **Appendix.** Not needed for the rule, the results or the limits, and no contradiction of substance. Its smaller points are in open item 7.

**Priority minor findings and their fixes** (the round-12 edits, "Reader round 12" in `assemble.py`; each fact checked against the code or a trace):

- **2.1.** The introduction defined a valid credential as "one that an issuer key in the log verifies". That suggested any registered key would do. Validity now has its own sentence: the signature must verify "under the issuer key that replay selects from all the trust evidence the replica holds, whether or not the write has seen that evidence", and the status list must not revoke the credential. The sentence points to §3.2.
- **3.1.** Step 1 of §3.2 defines *first* and *later* as positions in the replay order, but steps 2 and 3 then compared times with "comes first" and "before". Steps 2 and 3 now use "whichever is earlier" and "earlier than the retirement time".
- **5.3. Table 3 read at its position:**
  - (a) Its caption now also glosses legacy mode.
  - (b) "Old parents" now reads "parents that the REVOKE has seen, timestamps earlier than the REVOKE's". In the trace, all 20 writes name W2, which the REVOKE names (`jisa_attacks.rs`).
  - (c) §4.5 now says what the eight trust-conflict tests check: which key or list version the rules select, and that delivery order does not change it. It also says that no trace steers a conflict through timestamps.
  - (d) "One digest in 100 delivery orders" read as "one out of 100". Table 3 and §4.4 now say "the same digest across all" orders. §4.4 adds that legacy mode "then applies every write" (also finding 2.6).
  - (e) The Conclusion said that "audit tampering … was detected". Table 3 says that no trace covers insertion. The Conclusion now names the three traced kinds: a bit flip, a deletion and an exchange of two records.

**Other minor findings fixed:**

- **1.2:** the Fig. 1 caption says "configured keys", the term the introduction uses.
- **1.3:** "subject" is glossed at first use.
- **1.9:** "audit head" became "pinned head", the term used everywhere else.
- **1.10:** "administrator credential" became "a credential that claims administrator rights" (Table 3, §4.5). The prototype has one role, and trace H2 uses such a self-issued credential.
- **1.11:** "and the parents" was dropped from the §3.2 acceptance sentence.
  - §3.1 already gives the parent rule for every event.
  - The grant, revoke and trust acceptance code checks the signature, the right and the cited credential.
  - The DAG holds back an event until its parents are present (`dag.rs`, `policy.rs`, `trustview.rs`).
- **2.2:** the introduction's trust-conflict caveat points to the example in §3.2.
- **2.4:** §3.2 names condition 4 as "a separate check for each write" instead of only citing it.
- **3.4:** the backdating paragraph names each writes' parent and compares timestamps explicitly (trace in `jisa_attacks.rs`).
- **3.5:** "a REVOKE issued at expiry" is now explained as one signed when the credential expires, whatever timestamps the REVOKE and the write carry.
- **3.6:** the TrustView is "one final snapshot of the event set as the replica holds it at replay time". The guarded phrase is kept.
- **3.7:** the three timestamp assignments are now described: increasing in creation order, random, and decreasing (`jisa_attacks.rs`, lines 639–647).
- **5.4:** Table 6's EQuack row said that "the replay order merges data". It now says that CRDTs merge data and that the replay order decides only conflicts between trust events, as §3.1 says.
- **Highlight:** the fourth highlight gained "concurrent", as the abstract did in round 10 (open item 12).

**Not changed:**

- **2.3 (the abstract's cost sentence):** open item 15, with reader 11's suggestion added.
- **1.1 (abstract terms):** for the reason given in round 2.
- **1.4 (hv and mech):** the repository uses them only as tag names and never expands them (open item 21).
- **1.5 (rename legacy mode):** it is the name used by the code and in §3.5. It is now glossed in Table 3 and §4.4 instead.
- **1.6 (figure labels):** these are labels inside figures without a source (open item 18).
- **1.7 ("permission epoch"):** Fig. 6 and the appendix use it, and a preservation guard protects its definition.
- **1.8 ("checkpoint"):** a Checkpoint record and a saved checkpoint do share the word, but the record type has that name in the audit format.
- **1.12 (whether an organization's configured key and issuer key differ):** open item 21.
- **2.5 (the second administrator):** Fig. 1 is a generic illustration. §4.3 defines the trace's second administrator by its rights.
- **3.2 ("physical time"):** the standard HLC term, defined in §3.1.
- **3.3 and category 4 (synonyms and repetition):** for the reasons given in rounds 7 and 8.
- **5.1 and 5.2 (Figs. 2 and 5 beyond the fixes):** open item 18.
- **Table 3's position:** your decision.
- **6.1 (placeholders):** `[TO FILL]` fields for you.

**Evidence limits that the paper does not flag** (reader 11; added to open item 10):

- Agreement under concurrent authorization rests on the three-order partition run. The 100-order test runs in legacy mode, and the two REVOKE logs are chains.
- The random histories are dominated by denials: 13% of decisions apply.
- The "independent oracle" for the cost runs is the workload generator, which derives the expected decisions from the workload's construction.

## Build and page checks

- **Build.** pdfLaTeX with a freshly generated BibTeX bibliography (`latexmk`).
  - 19 pages, also after the Figure 5 change of 2026-11-27 (see "Figure 5 redrawn in TikZ" below).
  - No LaTeX warnings, no overfull or underfull boxes.
  - One inherited BibTeX warning: `birgisson2014macaroons` has an empty `pages` field.
- **References.** All printed Section, Figure and Table numbers resolve, and no "??" appears.
- **Clean room.** The ZIP was unpacked into an empty directory, its `.bbl` deleted, and the project rebuilt. The text is identical to the packaged PDF.
- **Page inspection.** Every page was inspected. Problems found and fixed:
  - **Floats:** a text page that held only floats (fixed by declaring Table 3 earlier) and Table 6 sitting away from §5.
  - **Footnote:** footnote 1 was split across pages 4 and 5; footnotes now never split.
- **Length.** The page count rose from 17 to 19 because of the added limits, clarifications and one reference.
- **Placement after round 12.**
  - Figure 6 opens page 8, the page after its first reference.
  - Figure 7, a full-width float, appears at the top of page 9, and §4 starts below it.
  - Tables 5 and 6 are on pages 13 and 14, each within a page of its first reference.
  - The Conclusion ends at the foot of page 15, and Appendix A starts at the top of page 16.
  - Every page of the round-12 build was inspected again, because page breaks moved from page 2 on.
- **Table captions (round 6).** In the baseline, `elsarticle` put table captions directly on the top rule; in Table 5 the rule touched the caption's last line. A layout-only preamble setting (`\belowcaptionskip` of 4 pt for `table` and `table*`) separates them in every table.

## Figure 5 redrawn in TikZ (author request, 2026-11-27)

- **Request.** Replace the four-step prose of §3.2 ("Replay decides validity in four steps …") with the TikZ package `revision_readability/EQuack_TrustView_TikZ.zip`, and redesign its diagram, which the author disliked. After the first redesign the author found it "waayy too wordy" for the paper's easy-to-understand aim. The second version below is the installed one.
- **What changed in the paper.**
  - Figure 5 (`fig:vc-validation`) is now a TikZ drawing (`tools/fig5_trustview.tex`). It replaces both the four-step prose and the composite PDF `vc-validation-trustview-composite.pdf`, as the package's README asks. The composite stays in `work/` unused and is no longer in the Overleaf ZIP.
  - §3.2 keeps a three-sentence lead-in. Its first sentence: the figure shows the four steps, each relying on a different order or time, and Appendix A.1 states the exact rules. Its second: because the key is selected at nbf, retiring a key does not affect credentials whose nbf is earlier. Its third: a status list acts on every check, including writes that the update has seen, and a higher version can restore validity.
  - The four steps moved to the new Appendix A.1, "TrustView Construction Rules" (`app:trustview-construction`), before the main theorems (now A.2). Two changes were made in the move. The opening sentence became "These are the four steps of Figure 5." The consequence sentence at the end of step 3 ("Retiring a key therefore does not affect credentials …") was dropped, because the §3.2 lead-in now states it. All rules are unchanged.
  - "(step~1 below)" now reads "(step~1 in Figure 5)". The formal definition of validity points to Appendix A.1 for key selection instead of §3.2.
- **Design (second version).**
  - Words inside the drawing went from about 220 (first redesign) to about 55, and the caption from 93 words to two lines. Each box has a name, the order or time it relies on (grey), and at most one short plain line. The rule sentences are only in Appendix A.1.
  - Layout: two rows read left to right, issuer keys (upper) and status lists (lower). They pass through "TrustView: one snapshot for every check" and "Check credential c" and end in one VALID/INVALID box, labelled in words, not colour alone. Step 1 is one box shared by both rows.
  - The step names and numbers match Appendix A.1: 1 Conflicts, by replay order; 2 Key activity, by physical time; 3 Key selection, at c's nbf time; 4 Status, by list version.
  - It uses the paper's TikZ palette (`diagtrust`, `diagcred`, `diagdata`, `diagrevoke`) and the sans-serif text of Figures 1 and 6, drawn at its final size without scaling. It is about 37 mm tall; the package's original was about 165 mm and the first redesign about 62 mm.
  - The caption keeps two facts that the drawing leaves out: missing status evidence counts as not revoked, and §3.3 checks the credential window, role and scope for each write.
- **Guards.** `checks/preservation.py` now allows exactly this change: the composite is removed and one new TikZ picture is added. The figure count is unchanged, and the 42 required qualifications still match, now in Appendix A.1. `tools/assemble.py` checks that the moved block has exactly four steps, that the replaced figure was the composite, and that the dropped step-3 sentence was present once.
- **Length.** 19 pages, as before. The main text is shorter: the Conclusion and Appendix A start on page 15, and the rules fill about half a column of the appendix. The first version needed 20 pages; removing the duplicated step-3 sentence brought the count back to 19.
- **Before this change.** `snapshots/pre-fig5-tikz-2026-11-27.tar.gz` holds the previous tex (`9e2f37ee…`), PDF (`17b5fdae…`), ZIP (`3ba4cebb…`) and scripts.

## Author decisions and open items

1. **Figure 7 is resolved with your draw.io source (`revision_readability/graphical-abstract.drawio`).**
   - **Content.** The figure now uses the log of Figs. 3 and 4: W1, R1 and W2 are concurrent children of G1. Under the paper's rule, R1 overrides G1 and has seen neither write, so both are skipped. This was the recommended option.
     - Panel 1 draws replica B correctly: I1 ← C1 ← G1 ← {R1, W2}.
     - Panel 2 matches panel 4.
     - Panel 3 states the has-seen facts that decide each verdict. It also gives each event its own position; I1 and C1 shared position 1 before (round 4).
     - The "permission epoch" interval diagram is replaced by the note "Verdicts come from what R1 has seen, not from positions: W1 precedes R1 yet is skipped."
     - Every other cell, style and text is unchanged. Your original file is kept in `baseline/graphical-abstract.drawio`, and `tools/fig7_fix.py` records each edit.
   - **Export.** Headless-Chrome export stays off, as instructed. `tools/drawio2svg.py` renders the draw.io file to SVG, and Inkscape converts it to PDF.
     - Checked by rendering your unchanged file: the result matches your app.diagrams.net export in layout, line wraps, fonts (Liberation Sans) and colours, with differences of about one pixel.
     - The caption is updated and its `[TO FILL]` marker removed.
     - You can re-export the corrected `.drawio` from app.diagrams.net at any time; it should reproduce the same figure.
   - **Other figures.** `checks/figure_files.txt` confirms that only Figures 2, 4, 5 and 7 differ from the baseline.
2. **Figure 4 was edited without a source (round 4, S2).**
   - `tools/fig4_fix.py` edits your exported PDF through Inkscape. It flips the replica columns so that parents are above, and fixes replica D. Nothing outside the four columns changed.
   - If you have `gossip-sync.drawio`, send it and I will make the same change there, so that the figure can be re-exported from draw.io.
3. **Figure 6** is TikZ in `equack.tex`. Its round-4 edits are listed in `checks/preservation.py`, so no separate file is affected. `permission-epoch.drawio.pdf`, the old order-based version, is not used by the paper. The TikZ proposals for Fig. 7 in `proposals/` are superseded by the draw.io fix.
4. **`[TO FILL]` fields** for authors: funding, CRediT, data-availability tag and commit, AI-use declaration, and footnote 1.
5. **Provenance exception.** Two results come from earlier prototype versions: the order-based variant's partition run and the storage size. Rerunning them on frozen source `032364a4…` would restore a single-revision statement, but that needs study runs, which were outside this task.
6. **Threat-analysis scope (reader 4, finding 5.8; readers 5 and 6, S2/S1).** You decided on 2026-11-26 to add the trust-conflict row (see round 6). You chose that option over also adding a status-list row, so that row is not in the table. Reader 7 asked for it again (O2):
   - **Withholding status lists.** A replica that holds no complete status list treats the credential as not revoked (§3.2, §4.6), so a network attacker could withhold the newest list version. Proposed row: "Withhold the newest status-list version — Network — Bounded by delivery".
7. **Appendix points for the authors (reader 4).** None contradicts the rule, a number or a limit:
   - The class OTHER (encryption key-management events) is omitted from the model, but these events are in the DAG and can shift replay positions.
   - §3.1 says that CRDT results are the same for every parents-first order. The appendix assumes only determinism for one fixed order.
   - The Theorem 1 proof makes the acceptance of control events a function of the order as well, which is weaker than §2.1 and the Theorem 5 proof.
   - Reader 11 added four points:
     - Theorem 6 reads backwards: its premise is that verification passes, and its conclusion is that modifications are detectable.
     - "Permission epoch" is defined in §3.4 and again in the appendix, but no theorem uses it.
     - Record $a_j$ has both an index $j$ and a counter $t_j$.
     - Formal edges run from parent to child, opposite to the figures, as the appendix says.
   - Theorem and proof text was left unchanged by design. A preservation check requires every theorem and proof to match the baseline.
8. **Layout.** Appendix A starts at the top of page 16, after the Conclusion fills page 15. The journal's typesetting will reflow the pages anyway.
9. **Title.** Reader 5 noted that "Eventually Consistent Access Control" is also the expanded name of ECAC [11], which invites a link that §5 denies. It is unchanged; that is your call.
10. **Evidence limits that reader 5 inferred (finding O.3).** Both are accurate. Adding them to the limitations paragraph is your decision:
    - The prototype has one role. `role_perms` gives permissions only to `editor`, and every test uses it. No test therefore denies a write because the role lacks the action (condition 2).
    - In the random histories, 1,173 of 9,069 decisions per assignment apply (13%), so "no decision changed" is mostly about stable denials.
    - The cost of the checks is not isolated (reader 7, S2). The paper says so. Isolating it needs new runs: either a workload in which every write is authorized, run with checks on and off, or per-phase timings.
    - Reader 8 listed further limits that the paper states or implies:
      - the branch growth was not profiled, and only two sizes were run;
      - cost as control events grow is unmeasured, since the workload has 23;
      - the 100-order agreement test uses writes only, and the policy logs are chains;
      - the random histories do not exercise expiry, key activation or trust conflicts;
      - the audit cost comes from one 1,024-write chain.
      None needs a wording change, but each would need new runs to remove.
    - Reader 11 added two:
      - agreement under concurrent authorization rests on the three-order partition run;
      - the "independent oracle" for the cost runs (§4.7) is the workload generator, which derives the expected decisions from the workload's construction.
      Whether "independent" fits is your call.
11. **Please confirm the trust-conflict statement.**
    - Round 4 added it to §3.2, and round 5 carried it into §3.1, §3.5, §4.6, §6 lesson 1, the introduction and the Conclusion.
    - It follows from Algorithm 1 (`dag.rs`, lines 92–105) and `TrustView::build_from_dag`, and it narrows the lesson that a trusted signer suffices.
12. **Highlights** are proposals; the journal requirement is unverified.
    - Round 6 aligned three of them with the abstract ("has seen", "trust evidence", "writes backdated to before a REVOKE").
    - Round 12 added "concurrent" to the fourth, as round 10 did in the abstract. A future-dated re-grant that has seen the REVOKE does reopen access. The highlight now reads "Writes backdated past a REVOKE and concurrent future-dated re-grants have no effect" (83 characters).
13. **Corrected earlier error.** `revision_jisa/STATUS.md` wrongly said that Fig. 7 agrees with rules v4. The note is now corrected.
14. **Retired issuer keys (reader 7, S1).**
    - The code checks a credential with a key that is active at the credential's nbf. A retirement therefore does not affect credentials whose nbf lies before it, and §3.2 now says so.
    - Someone who stole a retired key could sign new credentials with an earlier nbf. Assumption 3 rules out compromised keys, so the paper does not list this.
    - If you want the paper to cover key compromise, §4.6 needs that sentence.
15. **Abstract cost sentence (reader 8, S3).** The abstract now says that unchecked replay "also applies the 7 in 16 writes unauthorized by design". An explicit "so the comparison does not isolate the cost of the checks", as Table 5 and §4.7 say, would need about seven more words and a cut elsewhere. That trade-off is yours.
    - Reader 11 again marked the sentence as a priority. It proposed leading with the single-writer comparison (5–7% slower than a single-writer chain) and then stating the confound.
    - That chain differs in its authors and its control events, so it does not isolate the cost of the checks either.
    - One option within the word limit is to move the clause forward: "replay with access checks, which skips the 7 in 16 writes unauthorized by design, took 95–99% of the time of unchecked replay" (one word shorter).
16. **"These are prototype policy choices" (§3.4, baseline text; reader 8, 2.6).** It follows the sentences on the status list's reach, the REVOKE's reach and the vendor's missing revoke right. Please say whether it covers the configuration of Table 2 only, or also the retroactive status list, which the abstract presents as part of the design.
17. **A consequence of the scope rule (reader 8, inference).** Condition 3 asks only that the scope share a tag with the field. A credential scoped to {hv} can therefore write `o.x`, which carries {hv, confidential}. This is the rule as designed and is stated in §3.3; if *confidential* is meant to restrict access, the paper should say how.
18. **Figures 2 and 5 have no draw.io source in the project (readers 9 and 10, S1).** *Update 2026-11-27: Figure 5 is now TikZ (see "Figure 5 redrawn in TikZ"); the Fig. 5 notes below are historical.* Both were corrected through TeX overlays on your exports. `tools/fig2_fix.py` and `tools/fig5_fix.py` list every change, and each checks that nothing else changed.
    - **Fig. 2:** "valid"/"invalid" became "allowed"/"denied", and the red box gives the three reasons for a denial.
    - **Fig. 5:**
      - the last box asks "Signature OK, not revoked?";
      - the key lookup is "at nbf";
      - I2's superseded entry is greyed out.
    - If you have `userFacingJourney.drawio` and `vc-validation-trustview.drawio`, please make the same changes there and re-export, or send them and I will.
    - A fuller Fig. 5 redraw would draw REJECT from each check and draw the claims as a separate output to the per-write conditions. That needs your source.
19. **Credentials whose nbf precedes their key's activation (reader 10, inference; confirmed against the code).**
    - A key becomes active at the later of its declared start and the physical time of its IssuerKey event, and replay checks a credential only with a key that is active at the credential's nbf (Fig. 5 and Appendix A.1, steps 2 and 3; `trustview.rs`).
    - So if an issuer's key is registered after the issuer signed credentials with an earlier nbf, those credentials have no active key and are invalid, unless the IssuerKey event's timestamp and declared start lie at or before their nbf.
    - The paper does not state this consequence. If you want it stated, one sentence in step 3 of Appendix A.1 or in §4.6 would do.
20. **Matrix comparison point (reader 11, 5.4).** Table 6 compares Matrix at room version 2 (state resolution v2), while §1 and §5 cite the 2025 revision of that algorithm. Please say why version 2 is the comparison point, for example that the cited analysis and vulnerabilities concern it, or update the row.
21. **Two small definitions only you can give (reader 11, 1.4 and 1.12).**
    - The tags *hv* and *mech* are never expanded. If they stand for high voltage and mechanical work, one parenthesis in §2.1 would say so.
    - Whether an organization's configured key and its issuer key are distinct keys. Table 2 suggests they are separate roles.
