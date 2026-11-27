# Reader round 2 (2026-11-25): findings and fixes

**Status: APPLIED on 2026-11-25.** The edits below are in `tools/equack.tpl` (29) and `tools/assemble.py` (18 POST entries under "Reader round 2"). The preservation check passes after one guard update (expiry residual risk, now both ends of the window).

Differences from the plan:
- **Abstract.** Three cuts keep it at 250 words: "pinned in advance" → "pinned"; "message delivery" → "delivery"; "when concurrent cases were decided by timestamp order" → "when timestamp order decided concurrent cases".
- **Conclusion.** It reads "removes the revoked subject's honest writes that it has not seen", which is more precise than planned.
- **Highlights.** "Under an overridden grant…" and "Except for credential windows, authorization rests on causal links, not timestamps" (82 characters).
- **Layout.** Added `\interfootnotelinepenalty=10000`, because footnote 1 was split across pages 4 and 5.
- **Length.** 18 pages (was 17). Page 18 holds only the last ten references.

**Reader.** A fresh PDF-only sub-agent read the round-1 build: `output/EQuack_JISA_2026-11-25_readability.pdf`, the same text as PDF sha `fb175ec1…`. It answered Q6 before reading the appendix.

**Verdict: "Partly".**
- The reader could follow the main argument and the REVOKE rule without the appendix. Its formal reading matched Appendix A term for term.
- It could not yet follow the evidence and the limits.

## Substantive findings
- **S1 – Fig. 7 depicts the order-based rule.** This is an open author decision; the options are in `proposals/`.
- **S2 – The abstract and introduction present revocation as purely causal.**
  - A status-list revocation is retroactive: it also removes writes that the status update has seen.
  - It appears only in §3.2.
  - The abstract's "revocations do not affect grants that causally follow them" is false for status lists.
- **S3 – §4.6 says "revoking at expiry closes the gap" without stating the costs.**
  - The REVOKE also removes the subject's honest writes that it has not seen.
  - A renewal grant must have seen the REVOKE.
  - A REVOKE issued later keeps the backdated writes it has seen.
  - The nbf side of the window is not mentioned.
- **S4 – §2.3 says Section 4 tests each property, but Table 3 has no goal for Offline verifiability.**
  - Only the appendix says that Offline verifiability holds by definition.
  - Status-list freshness is not listed as a residual risk: while a newer version is incomplete, the older complete version is used.
- **S5 – The abstract and conclusion omit two costs.**
  - Replay grows superlinearly on branches: 10× the writes took 21× the time with checks and 79× without.
  - Audit makes replay much slower: 38.6 → 902.1 ms.

## Facts verified read-only for these fixes
- **Wildcard.** Only `grant_for` accepts "*" (`crates/core/src/authority.rs`: `ANY_ISSUER`, line 115). The Table 1 caption wrongly implies that `trust_for` accepts it too.
- **Legacy mode.** DATA-only baselines use explicit legacy mode (`core/src/bin/bench_replay.rs` lines 81–85; `cli/src/bench.rs` lines 113–116).
- **HLC.** No code compares an event's HLC with its parents' HLCs (checked `core/src/op.rs`, `store/src/lib.rs`, `core/src/replay.rs`).
- **Parents.** The CLI names up to 8 current heads as parents: `store.heads(8)` in `cli/src/commands.rs`, lines 537 and 611.
- **Audit tests.** They cover bit flip, deletion and reorder (`store/tests/audit_chain.rs`, lines 169–202). Insertion is covered only by Theorem "Audit integrity".
- **"Self-certified administrator"** means a self-issued `issuer_admin` credential (`core/tests/fgcs_regressions.rs`, lines 603–617).
- **Event classes.** The appendix also defines a class OTHER: key-management events of the experimental encryption path. The main text's "five kinds" therefore needs rewording.
- **W3C spec.** Bitstring Status List v1.0 became a W3C Recommendation on 15 May 2025.
  - The bib entry `w3c_bitstring_2025` is **already added** to `revision_jisa/manuscript/work/equack.bib`.
  - It stays uncited until edit T2 is applied. The current ZIP predates it.
- **Tags.** hv/mech have no documented meaning, so they stay unexplained (F9).

## Planned edits
Apply each edit where its text lives:
- template text: in `tools/equack.tpl`;
- otherwise: as new POST entries at the end of `tools/assemble.py`.

The old strings are exact text from the current assembled `equack.tex`. After applying, check:
- preservation;
- abstract ≤ 250 words (`len(abstract.split())`);
- every page.

**Abstract**
- "hash-linked event log of writes" → "hash-linked log of writes".
- After "revocations do not affect grants that causally follow them.", add "Issuers' status lists instead revoke credentials retroactively."
- "We derive attack vectors from six security properties for an adversary controlling the network, timestamps, and subject keys." → "We derive attack vectors from six security properties."
- "reassigning timestamps changed no decision" → "reassigning timestamps within credential windows changed no decision".
- "took 95--99\% of the time of unchecked replay." → "…unchecked replay; on branching histories, both grew superlinearly."
- If the abstract is still over 250 words, shorten "message delivery" to "delivery".

**Introduction**
- Matrix: "state-reset vulnerabilities led the Matrix protocol to revise how it resolves conflicting permission changes" → "vulnerabilities in how the Matrix protocol resolves conflicting permission changes led it to revise that algorithm".
- "a grant of a valid credential." → "a grant of a \emph{valid} credential, one that an issuer key in the log verifies and that the issuer's status list does not revoke."
- After "…only a grant that has seen the revocation restores access.", add "An issuer's status list acts differently: if it revokes a credential, no write that relies only on that credential keeps its effect, even one that the status-list update has seen."

**§2.1**
- "No replica can check this timestamp." → "…, and replay does not compare it with the timestamps of the event's parents."
- "The log records five kinds of signed events:" → "Authorization involves five kinds of signed events:".
- Delete "An issuer only signs credentials and publishes its trust evidence."
- Legacy aside → "…enforced mode. An explicit legacy mode, which we use only for baselines without control events, is described in Section~\ref{subsec:replay}."
- "certify itself as an administrator" → "gain rights from an administrator credential that it signs for itself".

**§2.3**
- Drop ", and Section~\ref{sec:evaluation} tests each of them against the adversary".
- After `\end{description}`, add "Section~\ref{sec:evaluation} tests five of these properties against the adversary. \prop{Offline verifiability} holds by construction, because replay uses only the replica's event set and its configuration."
- Revocation safety: "under a revoked grant unless the revocation" → "under a grant that a revocation overrides unless that revocation".
- Accountability:
  - "together with the history and configuration" → "together with digests of the history and configuration";
  - ", and can recheck the decisions by replay." → "; a verifier who holds the same history can recheck the decisions by replay."

**§3.1**
- After "…make an existing event see a new one.", add "An honest replica normally names its newest events, its heads, as parents, so its new event has seen every event that the replica holds."
- Replay order → "Parents come first: replay repeatedly takes, among the events whose parents it has already taken, the one with the smallest HLC timestamp, and among equal timestamps the one with the smallest event identifier (Algorithm…)".
- Append to "…does not depend on its position in this order": ", because replay first records which grants each event has seen and which revocations have seen it (Section~\ref{subsec:replay})".

**§3.2**
- "Fixed rules over the replay order resolve conflicting trust evidence." → "Conflicting trust evidence, unlike a REVOKE, is resolved by fixed rules over the replay order, and thus by timestamps."
- (T2) Add "~\cite{w3c_bitstring_2025}" after "W3C Bitstring Status List specification".
- Fig. 5 caption:
  - "…of the status list, the snapshot keeps only the highest complete version, I3." → "…only the highest complete version, I3, counts, so the entry from I2 has no effect."
  - Before "The extracted claims…", add "The JWT fields iss and kid name the issuer and its key, and nbf and exp bound the validity window."
  - "The extracted claims are" → "The extracted claims, abbreviated in the figure as subject and action, are".
- Fig. 4 caption: name the events that D lacks: "the box marked ``?'' stands for the later events it lacks, G1, R1, W1, and W2".

**§3.4**
- "when a write's authorization is in doubt, replay denies it" → "a write that the REVOKE has not seen may come from a compromised key, so replay denies it".
- After "A status-list update that revokes the credential removes such writes as well.", add:
  - "Like any REVOKE, the REVOKE issued at expiry also removes the subject's honest writes that it has not seen, and a renewed grant restores access only if it has seen that REVOKE."
  - "A REVOKE issued later keeps the backdated writes that it has seen."
- Fig. 6 caption: "The dashed region marks G1 and W1, the only event in" → "The dashed region encloses G1 and W1; W1 is the only event in".

**Table 1 caption (POST)**
- "list issuers (``*'': every issuer);" → "list issuers, and \textit{grant\_for} may be ``*'' (every issuer);".
- Add "IssuerKey registers an issuer key, IssuerKeyRevoke retires one, and StatusListChunk carries part of a status list."

**§4.1 and Table 3**
- §4.1 step 1 → "For \prop{Revocation safety}, the goal is a write that keeps its effect under an overridden grant although the REVOKE had not seen it. \prop{Offline verifiability} yields no goal, because it holds by construction."
- Table 3 caption (POST): name Sections 4.3–4.5 as the place where the vectors are explained.
- Table 3 audit row (POST): add "; insertion is not traced but is covered by Theorem~\ref{thm:audit}".
- Table 3 forge row (POST): "a self-certified administrator" → "a self-issued administrator credential".

**§4.6**
- Replace "Five risks remain, in addition to physical effects:" with "Offline decisions stay provisional until the revocation evidence arrives, whether a REVOKE or a complete status-list version that revokes the credential, and replay cannot undo physical effects. Five further risks remain:".
- First bullet → "\textit{Credential validity windows} rely on author timestamps, so a subject can stamp a write made after expiry, or before the window opens, with a time inside the window. A REVOKE issued at expiry removes the late writes at the cost of strong removal; a REVOKE issued later keeps the backdated writes that it has seen."
- Strong-removal bullet: delete "An operator who synchronizes before revoking keeps the writes that the REVOKE has seen." It repeats §3.4 and §6.
- Audit bullet: add "Rechecking a run by replay also needs the run's event set, which the audit chain does not retain."

**§4.7**
- "Two are out of scope" → "Two lie outside their credential's scope".
- "a REVOKE with scope $\{\textit{hv}\}$" → "a REVOKE for the tags $\{\textit{hv}\}$".
- Add "in legacy mode (Section~\ref{subsec:replay})" to the DATA-only variant.
- Storage paragraph: drop the repetition ", and every reconciliation replays the whole history".

**§5, Table 6 and §6**
- §5: "Conflict-free replicated data types (CRDTs) make" → "CRDTs make".
- §5: "with Verus." → "with the Rust verifier Verus."
- Table 6, EQuack row (POST): "Revocation removes every write it had not seen;" → "A REVOKE removes the writes it had not seen under the grants it overrides;".
- §6 lesson 1 → "Any decision that depends on it needs either a causal criterion or a trusted signer. In \equack{}, only trust evidence, which configured keys alone can publish, depends on the replay order; credential windows depend instead on the untrusted timestamp of the write itself."
- §6 Limitations: "JSON-LD and selective disclosure" → "JSON-LD processing and selective disclosure of individual claims".

**§7**
- "under a revoked grant" → "under an overridden grant".
- "until the revocation arrives" → "until the revocation evidence arrives".
- After the physical-effects sentence, add "A REVOKE also removes honest writes that it has not seen."
- Before the last sentence, add "Every reconciliation replays the whole history and every audit run records it again; on branching histories, replay time grew superlinearly."

**Highlights** (≤ 85 characters each)
- "Under a revoked grant" → "Under an overridden grant".
- "Apart from expiry" → "Except for validity windows", if the line still fits.

**Not changed, minor**
- 5.6(i): "Bounded by delivery" is the authors' outcome class.
- 5.7: "per event" matches 36.9 µs.
- Fig. 6: numbering skips W3 (image).
- Terms: subject names U/W; "checkpoint"; "administrator".
- 4.1, 4.2, 4.4, 4.6: other repetition.

## After applying
1. Run `tools/finalize.sh <scratch>`. It assembles the manuscript, checks preservation, installs it, writes the diff and packages it.
   - Extend it to also diff `equack.bib`.
   - Update the REQ regexes in `checks/preservation.py` only where a wording change keeps the same science.
2. Inspect every page.
3. Run a fresh PDF-only reader (round 3) with the same protocol.
4. Write `REPORT.md`.
5. Ask the author for the Fig. 7 decision.
