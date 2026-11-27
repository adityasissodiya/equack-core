# EQuack: repository audit for a minimal FGCS revision

## Task

You have access to the manuscript's LaTeX sources and the EQuack implementation and experiment repositories. Audit them to support a minimal revision for submission to Future Generation Computer Systems (FGCS).

The author wants to preserve the existing architecture, implementation, and useful results. The goal is the smallest scientifically defensible revision. Address reasonable concerns from the IEEE Internet of Things Journal reviews through precise descriptions, narrower claims, existing evidence, and a few targeted checks. Do not treat every reviewer suggestion as a requirement.

This task is an audit and planning task. Do not edit the manuscript, production code, or committed tests. You may run existing builds/tests and create a disposable reproduction harness outside tracked source directories. You may write an audit report. Do not commit, push, or submit anything. Preserve unrelated local changes.

Read applicable AGENTS.md files. Record repository roots, commit IDs, and existing working-tree changes. Identify which source revision corresponds to the reviewed PDF. Do not assume the current checkout and reviewed manuscript are identical.

## Provisional strategy to assess

Preserve the deterministic replay-position epoch model unless the source establishes a different behavior. Describe the core contribution as deterministic reconciliation of authorization decisions from signed histories, with credential checks, fine-grained policy, in-band trust evidence, and reproducible audit outcomes.

If concurrent grants can reopen access after revocations, remove system-wide claims of concurrent deny-wins/revocation precedence. Retain the term deny-overrides for the actual policy combiner where accurate. State the concurrent cases plainly. Align figures, requirements, abstract, theorems, discussion, and conclusion with the same semantics.

Do not implement a new conflict-resolution protocol merely to preserve stronger wording. Do not mechanically sort revocations first: a later grant can still reopen an epoch under the current fold.

Checkpoint correctness is a separate obligation. A limitation paragraph cannot excuse incorrect incremental replay used by synchronization. Prefer an existing validity check, a simple safe fallback to full replay, or restricting the optimization and its claims. Do not develop a new distributed stability protocol for this revision.

Treat encryption as experimental unless the repository supports stronger claims. Keep the distinction between a cryptographic statement conditional on key exclusion and a demonstrated protocol that maintains that exclusion during partitions.

The primary unresolved publication risk is whether the resulting integration contribution remains sufficiently distinct from closest prior work. Assess this candidly. Do not invent novelty to make the minimal route look sufficient.

## Evidence rules

- Support implementation findings with exact file paths, line numbers, function/type names, and relevant test names.
- Distinguish behavior observed by execution, behavior inferred from source, manuscript claims, and facts that remain unknown.
- Do not count identical final digests as independent evidence that authorization decisions satisfy the intended policy.
- Use existing tests/results where sufficient. Run small, decisive reproductions where they materially resolve uncertainty. Avoid a new benchmark campaign.
- Do not alter data or select expected outcomes merely to match the implementation. For each trace, state the candidate policy expectation separately from the observed result.
- Record commands, exit status, and concise results. Report missing tools or data without inventing output.

## Questions to answer

### 1. Source and result provenance

Find the main TeX entry point, included sections, bibliography, figure sources, manuscript build command, and experiment entry points. Identify the authoritative reviewed manuscript version and current implementation revision, if possible.

Map E1-E14 and the paper's result tables to scripts, workload generators, raw outputs, and commands. Distinguish reproducible artifacts from manually copied or unavailable numbers. Verify the report that examples/ contains empty files. Identify the actual policy engine and credential format; distinguish Cedar-inspired behavior from the full Cedar implementation.

Do not rerun every performance experiment during the audit. Identify the smallest necessary reruns.

### 2. Actual authorization semantics

Trace these histories using valid prerequisites. Use small fixtures; reuse existing tests where possible:

| History | Required variants |
| --- | --- |
| Concurrent GRANT and REVOKE for the same authority scope | Exercise each possible canonical relative order. |
| DATA concurrent with REVOKE after a common valid grant | Exercise each possible canonical relative order. |
| Causally ordered REVOKE, then GRANT, then DATA | Distinguish legitimate re-grant from concurrent re-grant. |
| Repeated revoke/re-grant with overlapping credentials | Use an existing test if available; otherwise explain the smallest missing case. |

For each decisive trace, report parents, timestamps, canonical order, epoch changes, and each DATA decision. Identify what a revocation matches: subject, action, scope/resource, issuer, credential ID, or a combination. Can one issuer close another issuer's epoch? Can a later grant reuse an already revoked credential?

Identify whether clocks affect only tie-breaking, credential expiry, or other decisions. Do not infer real-time precedence between disconnected replicas from timestamp ordering.

### 3. Credential, trust, and policy composition

Trace where credential signature, issuer authority, validity interval, status revocation, issuer-key revocation, attributes, and permits/forbids enter admission and replay. Determine whether the manuscript's Auth predicate is actually included in the DATA gate or enforced through another documented path.

Explain how late TRUST, attribute, and policy events affect existing epochs and DATA outcomes. Determine whether decisions depend only on the replay prefix or also on later evidence. Flag differences between the formal model and implementation.

### 4. Checkpoints and audit records

Identify every caller of incremental replay, especially synchronization after merging new events. What state does a checkpoint persist? What establishes that it can continue with the same result as full replay? Examine CRDT state and metadata, epochs, trust, policy, relevant key state, and audit handling; some may be reconstructed rather than stored, so explain the actual dependency.

How is a checkpoint boundary identified? What detects an inserted event before that boundary? A count or timestamp watermark alone is not evidence that the ordered prefix is unchanged. Prefix equality also needs sufficient continuation state and compatible gate semantics.

Inspect or reproduce these minimal cases:

- Normal continuation with causally later events.
- Checkpoint a history containing a grant and accepted write. Merge an unseen concurrent revocation that sorts between them. Full replay should reflect the implementation's stated epoch rule; incremental replay must match it or explicitly fall back.
- Merge a late ordinary DATA event that sorts before the checkpoint boundary. Verify that its effect is neither omitted nor duplicated.

Compare final state and per-operation decisions. Does the system invalidate, roll back, reject unsafe incremental execution, or continue incorrectly? If prior decisions change, explain how older signed audit chains remain verifiable and how new reconciliation outcomes are distinguished or supersede them.

Recommend the least expensive supported option:

1. Document and preserve an existing correct check/fallback.
2. Add a small validity guard and fall back to full replay on invalidation, if this is sufficient for the actual state dependencies.
3. Use full replay after merges and restrict the incremental API/claims to its valid conditions.

Do not implement these changes during this audit. Do not propose optimized rollback or a new causal-stability protocol as the default.

### 5. Trust boundaries and experimental encryption

Identify who authenticates a subject, assigns timestamps, signs each event category, and verifies authority to issue GRANT/REVOKE/TRUST. State what a compromised subject account can do and what a compromised PEP/replica could fabricate. Determine whether a trusted-PEP assumption accurately describes the existing design.

For encryption, trace key creation, recipients, rotation, delayed KeyGrant processing, and decryption. Identify existing tests for revoked readers and concurrent membership/key changes. Does post-rotation mean ciphertext under the new key version, or every write generated later in real time? Account for offline writers still using an old version.

Recommend precise scope restrictions where the current implementation does not establish distributed key exclusion. Do not add subject signatures, Byzantine tolerance, or a production key-management ceremony for this submission.

### 6. Minimum evidence and contribution

Map existing tests to the review concerns. Identify the smallest missing semantic regression tests that check expected APPLY/SKIP decisions, rather than only agreement.

Inspect the existing comparison with ECAC, Matrix, p2panda, and relevant capability systems. Use primary sources to verify only disputed distinctions. p2panda already describes application replay that excludes concurrent operations from removed members; mandatory integration may be a contribution, but replay/filtering alone should not be advertised as new.

Assess whether a focused comparison table and explicit contribution statement can support the reduced claims. If a small existing component baseline or ablation is available, identify it. Do not build a full comparison platform by default. If narrowing claims leaves an insufficiently supported novelty argument, flag that as a decision point rather than silently expanding the project.

### 7. LaTeX and ASD-STE100 editing readiness

Inventory recurring readability problems, repetitions, inconsistent terms, and misleading figure captions. Propose a small terminology map. Reserve causally before, before in canonical replay order, received earlier, and earlier in physical time for their distinct meanings.

Prepare requirements for a later ASD-STE100 pass; do not perform the full rewrite now:

- Use the official ASD-STE100 Issue 9 rules and dictionary where available. Treat the scientific exposition as descriptive writing: at most 25 words per sentence and six sentences per paragraph under the standard's counting rules. Label any automated approximation.
- Keep one topic per paragraph, introduce information gradually, use explicit actors and references, and use technical terms consistently.
- Establish a glossary of technical nouns/verbs, acronyms, and event names. Do not replace precise domain terms with inaccurate everyday synonyms.
- Protect equations, quantifiers, assumptions, logical connectives, units, numerical results, identifiers, citation keys, labels, references, and algorithm behavior. Quantifier or claim changes must be a separate substantive diff.
- Apply language edits to prose in sections, captions, tables, and explanatory algorithm text where practical. Do not rewrite third-party quotations, bibliography titles, or code literals.
- Do not use sentence splitting or global substitutions that alter the scope of conditions or turn conditional guarantees into unconditional claims.
- Record necessary exceptions and unresolved dictionary checks. Do not claim complete STE compliance without the corresponding validation.
- Compile after each section or small batch and inspect the rendered PDF. Separate semantics corrections, language edits, and journal-format changes into reviewable diffs.

If official rules/dictionary access fails, report that limitation and continue the repository audit. Do not substitute an unofficial word list while claiming full standard compliance.

### 8. FGCS packaging

Verify the current regular-research-article Guide for Authors from the official journal/publisher. Record access date, exact URL, confirmed requirements, and unresolved items. Check template/class, length, review/anonymity requirements, abstract/keyword limits, required submission components, data/code availability, and declarations applicable to the actual work. Do not assume old special-issue calls establish current general requirements.

Frame the existing work for distributed and edge systems with intermittent connectivity. Do not invent deployments or claim the prototype is a production IoT system. Identify the smallest edits needed to the introduction and contribution statement.

Treat this as a new submission to FGCS. Use the old reviews as an internal improvement checklist. Check any request for prior-review history in the actual submission instructions; do not fabricate a requirement to submit an IEEE response letter or conceal information that is requested.

## Scope limits

The default revision excludes a new authorization protocol, new Byzantine guarantees, a physical IoT testbed, extensive network emulation, large-scale deployment experiments, mechanized proofs, production key management, and a full competing-system benchmark. These may be valid future work. Where omitting one leaves a current claim unsupported, recommend narrowing or removing that claim.

Do not recommend deleting inconvenient existing results. Preserve useful measurements with accurate workload and validity conditions. Do not relabel an implementation correctness defect as an optional reviewer preference.

## Requested output

Write a concise report, preferably no more than 2,000 words plus small evidence tables, and save it as EQuack_FGCS_Audit_Report.md. Include:

1. A short verdict on whether a bounded revision is defensible, with the main unresolved decision.
2. An evidence table: concern; observed implementation; source/test evidence; manuscript mismatch; smallest remedy.
3. A reviewer triage table: address with prose, reuse evidence, add a targeted test, make a local correctness fix, or defer with a scope restriction. Explain the reason for each material deferral.
4. A minimal ordered change list with affected files, dependencies, rough effort categories, and completion checks. Separate required changes from conditional or optional work.
5. Commands and outcomes for the small reproductions actually run, and a short list of unverified facts.

Return the report and stop. Do not start revising the paper or redesigning the implementation in this task.

## Primary reference links

- FGCS journal: https://www.sciencedirect.com/journal/future-generation-computer-systems
- FGCS Guide for Authors: https://www.sciencedirect.com/journal/future-generation-computer-systems/publish/guide-for-authors
- Publisher's scope description: https://shop.elsevier.com/journals/future-generation-computer-systems/0167-739X
- ASD-STE100 official site: https://www.asd-ste100.org/
- ASD-STE100 Issue 9: https://www.asd-ste100.org/assets/files/ASD-STE100_ISSUE9.pdf
- p2panda primary discussion: https://p2panda.org/2025/08/27/notes-convergent-access-control-crdt.html

The FGCS scope was confirmed from the publisher on 19 November 2026. The current ScienceDirect author guide could not be retrieved in the planning environment; its detailed requirements remain to be verified. The official STE document was indexed with Issue 9 descriptive-writing rules, but full dictionary validation has not been performed here.
