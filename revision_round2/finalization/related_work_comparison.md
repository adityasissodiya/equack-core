# Focused comparison: GUARDTs and Jacob–Stuber–Hartenstein (finalization, 2026-11-22)

Scope: the two preprints named in `contribution_assessment.md` only. No
general literature review. Both full texts were read from arXiv on
2026-11-22 (PDF, extracted locally with `pdftotext`). Page numbers are PDF
pages. "Not described" means the full text does not describe the feature
(also checked by full-text search); it does not mean the system cannot
provide it.

| Item | GUARDTs | Jacob–Stuber–Hartenstein |
| --- | --- | --- |
| Identifier, version | arXiv:2611.08083v1 [cs.PL], submitted 2026-11-05; 24 pp., 10 figures; DOI 10.48550/arXiv.2611.08083 ("pending registration" on the abstract page) | arXiv:2604.23560v1 [cs.DC], submitted 2026-04-26; 8 pp., 3 figures; DOI 10.48550/arXiv.2604.23560 |
| Authors | Christian Kuessner, Ragnar Mogk, Julian Haas, Annette Bieniusa, Mira Mezini | Florian Jacob, Johanna Stuber, Hannes Hartenstein |
| Status | Preprint, one version, no journal reference | Preprint, one version, no journal reference. The acknowledgements thank "the anonymous PaPoC 2026 reviewers" (p. 7); no proceedings record was checked, so cite as a preprint |
| PDF SHA-256 (as read) | `6cc551fe…dfe9f7` | `2b10a976…2e8eb5` |
| Sections read in full | §1 Introduction and contributions (pp. 1–2), §2.2 System and threat model (p. 4), §3 Overview and example (pp. 4–6), §4.3 read and write enforcement (pp. 12–13), §5 opening of Correctness (pp. 13–14), §6 Evaluation (pp. 18–22), §7 Related work, §8 Conclusion (pp. 22–23). §4.1–4.2 definitions and §5 proofs skimmed for the revocation predicates only | Whole paper (8 pp.) |

## What each source states

GUARDTs:
- Authorization: path-based capabilities over algebraic replicated data
  types; delegation chains from a genesis replica; "Replicas can only
  delegate permissions they already hold" (p. 4).
- Replication: delegations, revocations and updates as events in a signed
  HashDAG; "hash links and signatures prevent Byzantine replicas from
  forging events" (p. 5).
- Revocation vs. concurrent writes: "Condition (iv) implements a
  revocation-wins semantics: writes that are concurrent with a revocation of
  their authorizing capability are rejected" (p. 13); "This semantics
  eliminates the backdating loophole" (p. 13). Reads concurrent with a
  revocation stay permitted (p. 12). Writes are applied optimistically and
  "reverted if concurrent revocations become locally known" (p. 5).
- Fault model: "We adopt a Byzantine adversary model" (p. 4); eventual
  delivery among non-Byzantine replicas (p. 4).
- Confidentiality: deltas are sent only to replicas with read permission;
  salted-hash commitments in the event graph (p. 5).
- Claims: proofs of confidentiality, integrity and availability (abstract;
  §5).
- Evaluation: JVM/JMH micro-benchmarks, 13 replicas, 10,000 and 100,000
  updates; access control adds "≈ 4 μs or ≈ 4 % more" than a signed
  HashDAG for create+send+receive (p. 22); concurrent revocations cost
  about a full rematerialization (p. 22).
- Running example: service engineers inspecting industrial plants,
  contractors with temporary write access, revocation after a stolen tablet
  (pp. 2–6). This scenario is close to EQuack's motivation.
- Relation to ECAC: GUARDTs "do not rely on such a derived total order but
  instead exploit the immutable causal order" (p. 23).
- Not described: credentials, issuers, status lists, verifiable
  credentials, certificates, expiry, audit records (0 full-text hits).

Jacob–Stuber–Hartenstein:
- Contribution: semantics and invariants of a capability-based replicated
  data type for collaboration groups; verification of simplified algorithms
  in Rust with Verus (abstract; §4.2, p. 6). The full specification is
  "pursued but not yet met" (§3, p. 3).
- Revocation: "a revocation event matching the grant deauthorizes successor
  and concurrent events" (p. 5); needed "to make backdating ineffective"
  (p. 5). Mutual revocations among equally privileged entities are out of
  scope (pp. 2, 7).
- Fault model: "an arbitrary strict subset 𝑓 of the 𝑛 overall system
  entities is Byzantine" (p. 3).
- Verified steps: allow on creation; deny on creation, grant later; allow
  on creation, revoke later (p. 6). No performance evaluation.
- Not described: credentials, issuers, status lists, certificates, expiry,
  audit records (0 full-text hits).

## Effect on EQuack's claim

- Overlap: both reconcile authorization over signed, hash-linked causal
  event graphs without a central authority, as ECAC, p2panda-auth and
  Keyhive already do. GUARDTs also targets an industrial maintenance
  scenario close to EQuack's.
- Both are stronger than EQuack on axes that the manuscript already
  concedes for ECAC and p2panda-auth: revocation precedence over concurrent
  writes, Byzantine participants and backdating, and (GUARDTs)
  confidentiality and machine-checked or written proofs.
- Neither source describes EQuack's stated contribution: grants that cite
  credentials of several external issuers, issuer keys and per-issuer
  status lists carried in the log, a pinned configuration of control rights,
  and audit runs bound to the replayed history.
- The manuscript makes no uniqueness or "first" claim (checked: no "first",
  "novel", "no existing" or "to our knowledge" statement), and it already
  frames the work as an engineering integration. No central claim is
  contradicted, so no stop for a new claim decision is needed.
- The originality risk grows: a reviewer who knows GUARDTs will see a
  Byzantine-tolerant, proven, evaluated design for a similar industrial
  scenario. Citing both preprints, and stating the weaker revocation
  semantics next to them, is the honest response. The proposed text is in
  `PACKET.md` §5.
