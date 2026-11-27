# Claude Code execution prompt: make EQuack readable from beginning to end

## Task and authority

Work in the paper repository. Complete a structural and editorial rewrite of the current JISA manuscript, then build and package it for Overleaf. Do not stop after producing an audit or a plan.

The reader should be able to follow the main paper in one sitting. A reader may consult a reference to examine a proof, implementation detail or supporting evidence. They must not have to follow it to discover the first explanation needed to understand the current paragraph.

Assume general computer-science and security knowledge, but no prior knowledge of EQuack or its repository. Explain the problem, the authorization rule, the evidence and the limitations in that order. Preserve scientific meaning.

This is more than a sentence-shortening pass. Reorder prerequisites, remove repeated explanations, and give each paragraph a useful job. A clean build, short average sentences and a lower page count do not establish readability.

Proceed autonomously on routine editorial decisions. Ask the author only about genuine unresolved meaning, scope or baseline conflicts. Continue independent work while a question is pending. Do not commit, tag, push, release or submit anything.

## 1. Establish the correct baseline

Read the repository instructions and identify the authoritative manuscript, its bibliography, figures, included files, build command, evidence map and current revision notes. Use repository evidence to distinguish the working manuscript from old exports. Do not edit several copies and leave competing versions.

The expected baseline is the 25 November 2026 JISA revision, represented by EQuack_JISA_Review_2026-11-25.zip. Its notes identify replay rules equack-replay-v4 and frozen measured source:

032364a45b8a2ba0001894fc78fd1095337def87ec9b91b783b6db2533e4444b

The review package's main source is source/equack.tex; repository notes may instead identify manuscript/work/equack.tex. Locate the actual working file rather than assuming either path.

This version uses causal revocation. It differs materially from the earlier timestamp/order-based versions. Do not restore old authorization rules, the old honest-subject assumption or old measurements from memory. If the repository has a newer authoritative revision, establish its provenance. Ask only if multiple plausible baselines remain unresolved.

Before editing:

- Record Git HEAD, dirty/untracked status, the manuscript path and build command.
- Snapshot the current manuscript and all its inputs, including untracked manuscript files. Preserve existing changes. Do not reset, clean or stash away the author's work.
- Build the baseline and record errors, warnings, pages, figures and tables.
- Read the current manuscript as a whole, including captions and Appendix A.
- Read CHANGES.md and EVIDENCE_MAP.md where present. Inspect code or existing evidence read-only when needed to understand a claim.

Use a small revision directory, for example revision_readability/, for STATUS.md, the audit and final report. Keep these working documents out of the manuscript PDF.

## 2. Freeze the science before changing the presentation

Create a concise internal preservation checklist. These are guardrails, not another framework to insert into the paper.

Treat study code, tests, fixtures, raw evidence and recorded result files as read-only. Do not modify or regenerate them or launch new study runs. Manuscript builds and exports from editable figure sources are allowed. Ask if resolving a contradiction requires a research or implementation change.

### Authorization and time

- A write needs an accepted grant of a valid credential that is its causal ancestor.
- Define "has seen" as ancestry through signed parent links. It does not mean wall-clock order, delivery order, replay position or everything an author may actually have known. An author can omit an event from its ancestry.
- For a write to use a grant, every accepted REVOKE that overrides that grant must have seen the write. A concurrent write may therefore lose its effect even if its claimed timestamp is earlier.
- Preserve the grant-override definition: subject, role, intersecting scope and the grant's causal relation to the revocation. Preserve cross-issuer effects and whole matching scope. Do not silently narrow this to one issuer, one credential or only the intersecting tags.
- A write can still be authorized by another grant that the revocation does not override. A future timestamp alone cannot make a concurrent re-grant restore access.
- Do not call a permission epoch a simple interval in the total replay order. In this revision it denotes causal coverage, which can involve branches.
- Timestamp independence is conditional on the same resulting TrustView AND unchanged credential-window membership for the relevant DATA/grant pairs. Identical trust-event payloads alone are not an adequate replacement condition.
- Credential expiry still uses author timestamps. Blocking backdating around a causal REVOKE does not supply a trusted clock or solve expiry by itself.

### Trust, replay and audit

- Keep configured control/issuer keys trusted and uncompromised, while subjects and their timestamps can be adversarial.
- Preserve final-snapshot trust evaluation, highest complete digest-valid status versions, retrospective status effects, key selection at credential nbf, missing-status behavior and conflict-resolution rules.
- Enforced mode is the default. Explicit legacy compatibility lies outside credential-enforcement guarantees. Preserve its actual trigger behavior; do not rewrite it into a safer mode.
- Reconciliation performs full replay. Saved checkpoints support reads, not suffix-only reconciliation.
- Audit integrity concerns a prefix relative to an out-of-band pinned head. It does not establish that authorization decisions were correct.
- Preserve verified/stale/incomplete/mismatch distinctions and the inability to reconstruct historical input evidence that was not retained.
- Do not turn rejection of an operation's effect during replay into a claim that it could never be recorded or acted on while offline.
- Preserve provisional offline decisions, finite/eventual delivery assumptions, no rollback of physical effects, and the stated confidentiality and Byzantine limits.

### Evidence and contribution

- Preserve current measured values, denominators, units, trial counts, experiment conditions, attack classifications, comparison baselines and limitations.
- Preserve the current 500-history evidence and its exact accounting. Do not reinterpret the reported decision counts.
- Keep the 43.75% skipped-write qualification: end-to-end timing ratios do not isolate authorization-check overhead.
- Keep audit time as additional amortized audited-replay time in the measured configuration. Do not attribute an unprofiled cost to one component.
- Keep single-host, synthetic-workload, simulated-transport and no-cross-system-benchmark qualifications.
- The order-based variant is an experimental control, not the current rule and not a universal description of ECAC or competing systems.
- Preserve the equations, theorem statements, proof arguments, algorithm, numerical table cells and evidence links. Presentation may move; meaning and data may not.
- Keep all eight current figures, including the current causal-rule TikZ figures. Do not restore obsolete order-based diagrams.
- Do not manufacture novelty, empirical validation, new comparisons or author declarations.

If the manuscript, code and evidence disagree, record the exact conflict and ask a narrow question. Do not silently repair the protocol, alter results or select the interpretation that makes the paper stronger.

## 3. Audit why the reader must turn pages

Before rewriting, make three short working tables.

### Concept order

For every essential concept, record its first meaningful use, first explanation and prerequisites. Include:

subject; issuer; replica; credential; control key; configured right; signed event; causal parent; has seen; concurrent; accepted; resource/role/scope; grant coverage; overrides; permission epoch; TrustView; replay order; audit run; pinned head.

Find terms used before they are explained. An acronym expansion alone is not an explanation. Include first uses inside figures, captions, table headings and contribution lists.

### Cross-reference dependence

List references that carry understanding rather than optional support. Examples to inspect in this draft:

- accepted control events refer ahead to control rights;
- credential scope refers ahead to the resource/tag table;
- permission epochs use overrides before the complete override rule is explained;
- captions send readers to the global diagram legend;
- the guarantees summary sends readers to several numbered theorems;
- the threat analysis repeatedly sends readers back to property definitions.

For each, decide whether to move the prerequisite earlier, explain it locally in a short phrase, or retain the reference as optional supporting detail. Do not replace every reference with a repeated paragraph.

### Repetition

Give each explanation one primary home. Record whether each additional occurrence is a useful brief reminder or a duplicate to cut.

Specifically inspect:

- property definitions in current Section 2.2;
- all Provides: lines in Section 3;
- the six-item guarantee list in current Section 3.7;
- repeated roadmaps and statements announcing what sections provide;
- causal-revocation explanations across the introduction, captions, design, discussion and conclusion;
- attack-table results repeated almost verbatim in the following prose;
- the controller-by-controller recap repeated in the conclusion.

Do not report only sentence-length statistics. Identify actual reader dependencies.

## 4. Rebuild the reading order

Use the following target structure unless the repository provides a clearly better dependency order. Explain small departures in the report; routine organization changes do not need approval.

### Introduction: one problem and one useful answer

Start with the existing factory example. Make the reader understand the disputed offline update before naming frameworks.

Explain briefly:

1. Why a device can accept an update before learning of permission withdrawal.
2. Why reconnecting replicas need a common answer.
3. EQuack's causal-rule intuition and the important offline/physical limits.
4. What this paper specifies and what evidence it supplies.

Acknowledge closest existing work without requiring a tour of Matrix, ECAC, capability systems, STRIDE and vulnerability history before the reader understands EQuack. Move detailed comparisons to related work. Keep contribution claims bounded. Use at most one short roadmap.

### Setting and trust boundary: who can do what

Introduce the actors, their keys, shared resources and pinned control rights before the design relies on them. Make the difference between issuing a credential and being allowed to grant access explicit.

Move the adversary capabilities needed to understand the design here, rather than revealing them only during evaluation. Keep one coherent account of assumptions and capabilities.

Retain the six security objectives if they are needed for the claimed threat-analysis method. State them once, briefly. Treat them as requirements/conditional properties, not six newly discovered results.

### Design: follow an update through the system

Order the explanation so each step uses concepts already introduced:

1. Signed events, parent links, has seen, concurrency and merging.
2. Credentials, role/scope/resource meanings, configured control rights and local issuer/status evidence.
3. How an accepted grant can authorize a write.
4. How a revocation overrides a grant and removes coverage, with the causal re-grant case.
5. How replicas reconstruct state from the merged evidence; distinguish authorization from total replay order.
6. How an audit run records and verifies the outcome.

This is an explanatory sequence, not necessarily six required subsection headings. Introduce the TrustView and validity rules before using them as unexplained prerequisites.

Define overrides before listing conditions that quantify over overriding revocations. Explain permission epoch only after grant coverage is concrete; do not make the reader learn the term to discover the rule.

Use the existing factory actors consistently. Reuse current event labels when needed to match figures, but explain their local meaning. Let a later example add a complication instead of repeating the whole protocol.

Show the three central cases clearly: a write in the revocation's causal past, a write outside that past, and a grant that does or does not causally follow the revocation. Preserve scope and alternative-grant qualifications.

Remove the Provides: lines. They repeat the property framework without explaining the mechanism.

Replace current Section 3.7's six-theorem catalogue with, at most, one short paragraph of operational guarantees and one appendix pointer. Alternatively remove the subsection if its content is already stated clearly at the relevant mechanisms. Keep all qualifications locally where the corresponding claim is made. Do not merely hide a condition in the appendix.

### Evaluation: what was checked, what happened, what it means

Keep the threat-analysis method and the evidence needed to assess it. Explain the actual process concisely: adversary goals, trace construction, independently derived expected outcomes, reference comparison and interpretation of outcomes.

Do not expand this into another abstract property-mapping framework. Avoid broad claims such as "there is no standard test method" unless the existing sources establish the exact scope. The paper can explain the method it uses without claiming a universal absence.

Give the attack table and prose distinct jobs:

- Table: concise coverage, outcome and evidence.
- Prose: why the important attack succeeds or fails, what the comparison demonstrates, and what remains untested.

Do not repeat every table cell in prose. Preserve all measured evidence; remove duplicated reporting, not inconvenient results.

Make the current causal rule and the order-based control unmistakable before presenting their comparison. Keep the expiry/backdating negative result prominent.

Present performance after correctness/security outcomes. Explain timed work, skipped writes and confounds beside the corresponding numbers. Preserve the reproducibility information necessary to interpret a measurement. Keep granular commands, file paths and row-to-output mappings in the artifact/evidence map.

### Related work, discussion and conclusion

Put the full related-work comparison after the reader knows the design; a short introductory acknowledgement is sufficient earlier. Retain source attribution and fair comparison qualifications.

Use discussion to interpret applicability, costs and unresolved limits. Do not explain the complete protocol again.

Use the conclusion to state the supported answer and remaining limitation. Do not repeat all three controller outcomes, the mechanism inventory and the threat-analysis procedure once more.

### Appendix

Keep notation, full formal definitions, the ordering algorithm, theorem statements and proof arguments in Appendix A. The appendix must be optional for following the main explanation, while available for verifying it.

Preserve labels where possible and update every reference after moving text. Check the compiled references: this Elsevier class can include "Appendix" in the reference itself, so do not produce "Appendix Appendix A".

## 5. Make figures and tables locally understandable

Retain the eight figures. Give each a distinct explanatory job.

- Place each figure close to its first meaningful discussion, subject to sound LaTeX float layout.
- Introduce the question the figure answers before asking the reader to inspect it.
- Explain the symbols used by that figure in its caption or a small local key. A reader must not need Table 2 to decode W, G, R, C or I.
- State arrow direction locally. Do not assume all existing figures use the same arrow convention.
- Give a caption one main takeaway. The body should explain reasoning that the caption does not already supply.
- Remove compulsory "Event marks: Table 2" dependencies once local keys suffice. The master legend may move to the appendix if still useful; do not preserve it solely to justify more references.
- Define table column meanings, units, comparison baselines and outcome labels locally.

Use short local reminders when they save a page turn. The objective is not zero repetition; it is no unnecessary search for meaning.

Do not alter a diagram's outcome to simplify its story. Re-export editable sources if a necessary label changes. If an essential correction needs an unavailable source, record the exact required correction and ask about that figure; finish unrelated work.

## 6. Rewrite the prose after the structure works

For each paragraph, identify the reader question it answers and the information it adds. Merge, move or delete a paragraph with no useful job.

Use direct verbs, concrete subjects and connected sentences. Avoid dense noun chains, unnecessary abbreviations and metatext about the document. Keep symbols out of explanatory prose until their meanings are known. Use one stable term for each concept; do not alternate among several names for stylistic variety.

Specify which order a word refers to: causal order, delivery order, claimed time or replay order. Avoid ambiguous earlier/later/after near revocation rules.

Use ASD-STE100 principles as guidance, while preserving natural research prose and exact technical conditions. Do not claim compliance without the standard and an actual compliance assessment. Do not force every sentence into a mechanical word limit.

Do not introduce new labels, property codes, coloured boxes, repeated mappings, a compulsory glossary or a long "how to read this paper" section as substitutes for fixing the explanation.

A shorter paper is allowed. There is no minimum page target. Do not pad it or reduce type size, margins or figure legibility. Keep the current Elsevier/JISA preparation and author metadata. Preserve unresolved author-fill fields; do not invent declarations or approvals.

## 7. Check meaning and conduct a genuine first-pass reading

### Technical comparison

Compare the revision against the frozen baseline:

- equations, theorem statements, proof arguments and algorithm;
- every numerical table cell and all measured claims;
- all eight scientific figures and their outcomes;
- causal rule, alternative grants, trust timing, expiry, modes and audit conditions;
- citations, source versions and links to evidence.

Moving or renumbering a table is acceptable. Changing its data or silently omitting a measured result is not. Reordering paragraphs must not separate a claim from the condition that limits it.

### Reader test

If independent reviewers/sub-agents are available, give one only the new PDF and the intended audience. Do not give it the old draft, repository or explanation of what was improved. Ask it to read sequentially and record:

1. Each unexplained term or symbol at first use.
2. Each sentence requiring a backward/forward lookup to understand.
3. Each apparent switch in the meaning of time, order or has seen.
4. Each repeated passage that adds no understanding.
5. Each figure/table that cannot be interpreted locally.
6. Whether it can explain the causal revocation rule, the observed results and the remaining expiry/audit limits without consulting the appendix.

Every finding needs a page/paragraph, the missing prerequisite and a proposed repair. Fix substantive findings and check again. If independent review is unavailable, perform a separate PDF-only reading and label it honestly as self-review.

A request to inspect the proof is optional deeper reading. A need to inspect the proof to understand what the authorization rule means is a failure.

### Build and visual checks

- Build with pdfLaTeX and a freshly generated BibTeX bibliography. Do not rely on a stale supplied .bbl after citation order changes.
- Resolve errors, undefined citations/references, duplicate labels, missing inputs, broken hyperlinks and overfull boxes. Document genuine inherited warnings.
- Inspect every rendered page for split headings, isolated list labels, dense captions, unreadable figures, incorrect appendix numbering and unnecessary blank regions.
- Check references against the rendered text, not only successful compilation.
- Unpack the final Overleaf ZIP into a fresh directory and rebuild without access to manuscript files from the working directory. Include every required source/figure and the compiled PDF.

No experiment reruns or new code tests are needed solely for prose/layout changes. Do not claim experiments were revalidated when only manuscript preservation was checked.

## 8. Decisions and completion

Do not ask the author to choose ordinary wording, paragraph order, shorter length or removal of clear duplication.

Ask when there is an unresolved baseline conflict, technical contradiction, required assumption/policy change, proposed removal of essential evidence or an unsupported contribution claim that cannot be repaired within the authorized editorial scope.

For each decision, provide:

- the exact passage and conflicting evidence;
- two or three concrete options;
- a recommendation and its scientific consequence;
- work completed independently of the answer.

Keep the question pending; elapsed time is not approval. Do not leave an unresolved meaning conflict hidden in a supposedly final paper.

Deliver:

1. Revised LaTeX project and compiled PDF.
2. A working Overleaf ZIP.
3. A short report: structural moves, removed repetition, any substantive wording clarifications, preserved content checks, reader-test findings/resolutions, build results and unresolved author decisions.
4. A source diff against the actual baseline.
5. STATUS.md with the current state and exact resume point if interrupted.

Keep the report, audit tables, patches and process instructions outside the manuscript PDF.

The final report must answer: Can a reader follow the main argument, authorization rule, evidence and limits without mandatory lookups in the appendix or earlier sections to decode the explanation? Support the answer with resolved reader-test examples, not just a page count or sentence score. Ordinary rereading for deeper scrutiny is not a failure.

Start now. Audit briefly, then perform the rewrite, checks and packaging. Stop only on a genuine decision that prevents faithful progress.
