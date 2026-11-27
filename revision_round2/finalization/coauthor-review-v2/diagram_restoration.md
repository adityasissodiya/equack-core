# Diagram restoration (decision D-008, 2026-11-23)

On 2026-11-23 the corresponding author asked us to bring back the diagrams
that earlier revision stages had removed, and to let the diagrams replace
text. This change is already applied in this copy. It is **not** shown as
blue or struck-through markup. This note lists every change so that you can
check it. If you disagree with an item, add an Overleaf comment near the
figure or the paragraph.

No number, claim or caveat changed.

## Figures

| Figure in this copy | Content | What happened |
| --- | --- | --- |
| 1 | Offline enforcement problem | Unchanged |
| 2 | Model overview (graphical abstract) | Unchanged |
| 3 | User-facing journey of an operation | **Restored.** It was removed on 2026-11-20 to save space. |
| 4 | Set-union merge | **Kept.** The v1 review copy removed it (D-003 A). D-003 A is withdrawn. |
| 5 | Gossip and anti-entropy | **Restored.** It was removed in the round-2 page fit. |
| 6 | Permission epoch | Moved forward. It is now cited where epochs are defined, before the TrustView figure. In v1 it was Figure 4. |
| 7 | TrustView and credential check | Unchanged. In v1 it was Figure 3. |
| 8 | Worked topological order | **Kept.** The v1 review copy removed it (D-003 A). |

Figures are numbered in the order in which the text first cites them.

Two removed figures were **not** restored:

- the replay-cost plot (E9/E11), because Tables 9 and 11 give the same
  numbers;
- the key-rotation/confidentiality diagram. Its caption says that the
  revoked replica is "locked out", but the paper makes no confidentiality
  claim, and the Discussion states that the experimental encryption path
  does not exclude revoked readers.

## Text removed because a figure now shows it

The quotes are from the 16-page version of 2026-11-22.

| Section | Removed or shortened | Now |
| --- | --- | --- |
| 2.1 | The list "Partition-time divergence … Out-of-order delivery … Multi-authority conflicts …" and "Figure 1 illustrates these challenges." | Three short sentences that name the same causes and point to Controllers A, B and C in Figure 1. |
| 2.2 | "For example, an edge replica may accept a configuration update before it receives a revocation from another authority." and "Offline admission records the operation and its evidence" | "… as Controller B does in Figure 1." The Introduction and step 3 of Figure 3 state that offline admission records the event. |
| 3 | — | The overview sentence again introduces Figure 3: "restates the same logic as a user-facing request-to-replay journey". |
| 3.1 | "The DAG encodes happens-before relations, and system state is derived by deterministically sorting and replaying events. A fixed traversal order ensures every replica produces the same sequence." | Removed. Figure 2 and the next sentences say this. |
| 3.1 | The paragraph "A common point of confusion … only DATA events that pass the gate are handed to the CRDTs." | One sentence: the canonical order fixes the sequence in which replay evaluates authorization, and the CRDTs only merge the payloads of DATA events that pass the gate (steps 6–7 of Figure 3). |
| 3.1 | "Each operation carries a signed header with parent links, HLC timestamp, producer key, and typed payload." | Removed. Step 2 of Figure 3 shows it, and Section 3.6 defines the header formally. |
| 3.1 | "Gossip advertises the heads of each replica, and anti-entropy fetches missing parent chains." | "Gossip and anti-entropy (Figure 5) affect liveness, …" |
| 3.2 | "A matching REVOKE closes the epoch, and the validity window of the credential further limits it." and "Figure 5 renders the resulting permission window on a replay-position timeline." | The epoch definition cites Figure 6, whose caption states both points. |
| 3.2 | "To check a credential, a replica parses the JWT and selects the issuer key from the TrustView. It then verifies the Ed25519 signature, checks the status bit in the issuer's own list, and extracts the claims." | Removed. Figure 7 shows these steps; the text says that the figure shows the check. The sentence on issuer-keyed status lists moved into the TrustView paragraph. |
| 3.6 | The two-event walk-through of the key order ("If hlc(e_A) < hlc(e_B) … the smaller op_id") and "HLC is a deterministic tie-breaker over ready nodes, not a causality relation." | One sentence: ready events are concurrent, and Algorithm 1 emits the one with the smallest key. Figure 8 traces an example. Section 3.1 states that the HLC does not define causality. |

## Length

The manuscript without declarations is now 17 pages. The corresponding
author accepted this for the restoration. The stated limit is 18 pages,
but we could not check it in the FGCS guide (access denied). The length of
this review copy is in `README_REVIEW.md`.
