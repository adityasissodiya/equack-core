# Primary-source notes for the closest-work comparison (round 2, Phase 5)

Checked 2026-11-21. Quotes are short and verbatim; page numbers refer to the
published proceedings pagination unless stated otherwise. These notes record
what each source states. Where a source does not mention a feature, the note
says "not addressed": absence from a paper or documentation page is not proof
that a system cannot provide the feature.

## ECAC — Jacob & Hartenstein, CODASPY 2025

"To the Best of Knowledge and Belief: On Eventually Consistent Access
Control", ACM CODASPY 2025, pp. 107–118, DOI 10.1145/3714393.3726520,
CC BY 4.0. Read from the open-access PDF in the KIT repository
(https://publikationen.bibliothek.kit.edu/1000182337, 12 pages; the ACM DL
page returned HTTP 403). Text extracted locally with `pdftotext`.

| Topic | What the paper states | Quote and location |
| --- | --- | --- |
| Two orders | Storage is a causal partial order (the replicated "audit log"); execution is a total order obtained by topological sorting with a lexicographic priority order. | "using two orders instead of one central order: an append-only partial order for storage as audit log, and a grow-only total order for execution" (§3, p. 110) |
| Tie-breaking / priority | The priority order is a lexicographic product of criteria and may prioritize revocations or more privileged subjects. | "authorization revocations can be prioritized, or subjects with more permissions get to act before subjects with less" (§3, p. 110) |
| Topological authorization | An event is topologically authorized if its topological predecessors authorize it; causal authorization does not imply it. | "topologically authorized if it is authorized by its topological predecessors" (§3, p. 110) |
| Concurrent revocation | A replica that executed a use before seeing a concurrent revocation rolls back; all correct replicas converge. | "must roll back its execution result to an earlier event" … "entities eventually decide “as if they had known” of concurrent events" (§4, p. 113) |
| Decisions in the log | The model records decisions and their basis in its (replicated, causally ordered) audit log. | "The decision and basis for decision-making is recorded in the audit log" (Fig. 4, p. 110) |
| Fault model | Arbitrary fraction of Byzantine entities, asynchronous timing, availability under partition. | "tolerate an arbitrary fraction of Byzantine faulty entities under an asynchronous timing assumption" (§3, p. 110); Table 2: f/n < 1 (p. 116) |
| Policy limit | Only invariant-confluent security policies can be enforced. | "can only enforce invariant-confluent security policies" (Table 2, p. 116) |
| Implementation | An abstract algorithm that abstracts Matrix; no performance evaluation in the paper. | "abstracts the complex ECAC implementation of Matrix" (Appendix, p. 117) |
| External credentials, issuers, status lists | Not addressed. The word "credential" does not occur; PKI certificate validation appears only as an analogy for local decisions (p. 108). | — |

## p2panda-auth (Rust crate) and p2panda blog

Read on docs.rs: https://docs.rs/crate/p2panda-auth/latest (version 0.8.1,
published 2026-11-13) and https://docs.rs/p2panda-auth/latest/p2panda_auth/ ;
the 0.7.1 crate page matches on the points below. Blog: "Notes on building a
convergent, offline-first Access Control CRDT" (2025-08-27),
https://p2panda.org/2025/08/27/notes-convergent-access-control-crdt.html .

| Topic | What the source states | Quote |
| --- | --- | --- |
| Access model | Groups with four access levels; only Manage members change group state. | "The access levels are `Pull`, `Read`, `Write` and `Manage`." (docs.rs) |
| Concurrency detection | Signed operations form a DAG; concurrent "bubbles" are found by a depth-first walk. | "all operations in the DAG are walked in a depth-first search so that any "bubbles" of concurrent operations may be identified." (docs.rs) |
| Default resolver ("strong removal") | Removal/demotion of a manager invalidates that member's concurrent actions (cascading to dependants); mutual removals both apply; a re-added member's concurrent actions stay invalidated. | "Re-adds are allowed; if Alice removes Charlie then re-adds them, they are still a member of the group but all of their concurrent actions are invalidated" (docs.rs) |
| Custom resolvers | Applications can replace the resolver. | "alternative approaches can be realised using custom implementations of the provided `Resolver` trait." (docs.rs) |
| Decision reporting | An application-facing events API reports group changes; removals list operations possibly created concurrently by the removed member. Not described as an audit log. | "we also mention the set of operations which potentially have been created by the removed member concurrent to their removal." (blog) |
| Threat model | Not fixed; Byzantine behaviour and equivocation discussed as future work. | "Which strategy to pick should be decided by a treat model …" (blog, original spelling) |
| Maturity | Unstable API; no evaluation or benchmark stated. | "the APIs are not yet considered stable for production use." (docs.rs) |
| External credentials, issuers, status lists | Not addressed in the crate documentation or the blog post. | — |

## Keyhive (Ink & Switch)

Read: https://www.inkandswitch.com/keyhive/notebook/ (index),
https://www.inkandswitch.com/keyhive/notebook/01/ ,
https://www.inkandswitch.com/keyhive/notebook/02/ (partly),
https://www.inkandswitch.com/project/keyhive/ . Later notebook entries were
not read in full.

| Topic | What the source states | Quote and location |
| --- | --- | --- |
| Capability model | "Convergent capabilities": capabilities carrying CRDT state, between object- and certificate-capabilities. | "A new capability model appropriate for CRDTs, and sits between object- and certificate-capabilities" (notebook 01) |
| Revocation | Coordination-free revocation through a group-management CRDT; concurrent cases (mutual revocation, dependent operations, back-dated updates) deferred in entry 01. | "There is quite a lot to discuss on this topic, so we'll leave it for a future post." (notebook 01) |
| Concurrent removal vs. update (BeeKEM) | A removed member's concurrent update must not survive. | "if a removed member performs an update concurrently with its removal, we need to ensure that the update does not survive." (notebook 02) |
| Encryption | End-to-end encryption with causal keys; BeeKEM continuous group key agreement. | "E2EE with Causal Keys: With post-compromise security (PCS) and symmetric key management" (notebook 01) |
| Identity / credentials | Deliberately excludes user identity; VCs/JWT and status lists not addressed in the pages read. | "deliberately excludes user identity" (notebook 01) |
| Audit records | Not addressed in the pages read. | — |
| Maturity | Project period 2024–2026; a pre-alpha release is reported only in a summary of a later notebook entry that was not read verbatim (unverified). | — |

## Recent work found during the check (abstracts only; not yet assessed in depth)

- C. Kuessner, R. Mogk, J. Haas, A. Bieniusa, M. Mezini, "GUARDTs:
  Decentralized Access Control for Replicated Data Types", arXiv:2611.08083
  (v1, 2026-11-05): permissions embedded in the application data model, no
  central authority, dynamic policy evolution, Byzantine replicas, formal
  proofs and an overhead evaluation. Abstract: "embed fine-grained
  permissions directly into the application data model, operate without a
  central authority". The abstract does not mention external credentials,
  revocation concurrent with writes, or audit records.
- F. Jacob, J. Stuber, H. Hartenstein, "Towards System-Oriented Formal
  Verification of Local-First Access Control", arXiv:2604.23560 (v1,
  2026-04-26): semantics and invariants of a replicated data type for
  simplified collaboration groups (capabilities, hash chronicles), verified
  in Rust with Verus. Abstract: "we contribute semantics and invariants of a
  replicated data type for managing simplified collaboration groups".

Both are recent preprints; whether the manuscript cites them is an author
decision (see `contribution_assessment.md`).
