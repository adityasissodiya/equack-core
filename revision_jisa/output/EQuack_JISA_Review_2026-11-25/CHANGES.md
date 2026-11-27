# JISA manuscript: what changed and why (2026-11-25)

Working copy: `manuscript/work/equack.tex`. The author's folder (`site-work/EQuack_JISA_Overleaf_Review/`) is unchanged; its snapshot is `snapshots/jisa-overleaf-2026-11-24.tar.gz`.

## Content

1. **Revocation wins (replay rules v4).** Every description of the rule, the formal gate, the figures that showed outcomes, and the theorems now use the causal rule:
   - a write needs a grant that it has seen;
   - every REVOKE that overrides the grant must have seen the write;
   - a REVOKE overrides every matching grant that had not seen it.

   The order-based rule of the earlier version appears only as a control in the threat analysis ("order-based variant").
2. **Requirements became named properties.** Req1–Req5 became six properties:
   - *Offline verifiability*
   - *Authority binding*
   - *Default deny*
   - *Revocation safety*
   - *Agreement*
   - *Accountability*

   §2.2 defines them. Each §3 subsection ends with a "Provides:" line naming the properties it provides. §4 groups the attack vectors by property, and Appendix A maps properties to theorems.
3. **§4 is a threat analysis** ("Threat Analysis: Attacks on Offline Authorization"). It covers:
   - the method: anti-goals and misuse cases → a capability × property enumeration → an attack trace for each vector → an outcome;
   - a capability-based adversary;
   - Table 5, which lists 17 attack vectors with their outcome and evidence;
   - ordering, partition, and authority/trust/audit attacks;
   - residual risks, with STRIDE as a completeness check;
   - the cost of the defenses.

   The old correctness experiments are kept as evidence for specific vectors.
4. **New theorems.** Two theorems are new: *Revocation safety* (Thm. 4) and *Timestamp independence* (Thm. 5). The appendix defines the gate with Grants(s) and Ovr(g) in place of replay positions.
5. **New citations.** Eight entries are new, and each was checked against its primary source:
   - Matrix access-control analysis (SACMAT '20);
   - Project Hydra (Matrix.org, 2025);
   - CVE-2025-49090 (NVD);
   - Shostack 2014;
   - NIST SP 800-192;
   - van Lamsweerde 2004 (anti-models);
   - Sindre & Opdahl 2005 (misuse cases);
   - Dolev & Yao 1983.
6. **Figures.**
   - Fig. 1 is redrawn in TikZ with the v4 outcomes. Controller A's update is kept, and B's and C's updates are removed.
   - The permission-epoch figure (old draw.io) is replaced by a TikZ coverage figure in causal order.

   Both old PDFs (`offline-enforecemnt-composite.pdf`, `permission-epoch.drawio.pdf`) are no longer referenced. The other figures are unchanged.
7. **Highlights** were rewritten (≤85 characters each).

## Reader load (check IDs of the reduce-reader-cognitive-load skill)

- **C06/C07: labels and terms.**
  - Removed every opaque case label from the text: A1–K5, E1–E13, T1–T4, Req1–Req5. Event names (W1, G1, R1, …) remain only in figures and their captions, where Table 2 explains them.
  - One name per concept:
    - *has seen* (causal ancestor);
    - *replay order* (it replaces "canonical order" and "sorts before");
    - *permission epoch*, *overrides*, *covers*, *accepted*.
- **C10/C20: through-line.** The intro poses the question for three controllers, and the conclusion answers it for each. Properties recur in §2 → §3 ("Provides:") → §4 (table groups) → Appendix (theorem map).
- **C13: headings.** Headings now carry content, for example "Policy Evaluation: Default Deny and Revocation Wins", "Method: From Properties to Attack Vectors", "Ordering Attacks: Timestamps and Parents", and "Cost of the Defenses".
- **C14: captions.** The captions of Fig. 1, Fig. 6 and Tables 5–7 explain every mark and outcome without the body text.
- **C02: sentence length.** Mean sentence length is 13–24 words in every section. Sentences of more than 40 words were split; the remaining long ones are lists.
- **C22: contributions.** Three numbered contributions sit at the end of the introduction, each with its sections.

## Open items for the authors

- `\fillin` placeholders: source tag/commit (footnote 1) and the AI-tool statement in §4.3.
- Bio files and declarations are unchanged from the author's folder.
- Some figures from the earlier version still use their old event names inside the images. They agree with v4 outcomes; see `FIGURE_NOTES` in STATUS.md.
