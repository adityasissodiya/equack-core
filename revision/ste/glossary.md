# Protected glossary for the STE-guided pass

The STE-guided pass (Phase 4) does not reword, abbreviate, or replace the
terms below. Each term keeps one meaning in the whole manuscript. Equations,
quantifiers, logical conditions, assumptions, numbers, units, event
identifiers (G0, W1, R, ...), citation keys, labels, references, code
literals (`core::replay`, `Dag::topo_sort`, `--from-checkpoint`), and
bibliography entries are also protected.

The official ASD-STE100 Issue 9 specification and dictionary were not
accessible (asd-ste100.org returned HTTP 403 on 2026-11-20). The pass is
therefore STE-guided, not STE-compliant: it applies the sentence and
paragraph limits of the task (25 words, 6 sentences) and general STE writing
rules (one idea per sentence, active voice where the actor is known,
consistent terms, articles kept), but it does not check words against the
STE dictionary.

## Technical terms

| Term | Meaning in the manuscript |
| --- | --- |
| event, operation | A signed entry of the log. "Operation" is kept where the code says `Op`. |
| DATA, CRED, GRANT, REVOKE, TRUST event | Event categories of the formal model (Section III). |
| IssuerKey, IssuerKeyRevoke, StatusListChunk | TRUST event payloads in the prototype. |
| RunStart, RunEnd, AppliedOp, SkippedOp, Checkpoint | Audit record types. |
| causal DAG | The directed acyclic graph of events and their parent links. |
| canonical replay order | The total order from Kahn's algorithm over parent links, ties broken by (HLC, operation identifier). |
| replay position, position | Index of an event in canonical replay order. |
| authorization epoch, epoch | Interval of replay positions in which a subject holds a role and scope. |
| role/tag scope, scope | Set of resource tags that an epoch or credential covers. |
| role/tag table | The static permission table of the prototype (role `editor`, tags `hv`, `mech`, `confidential`). |
| gate, Gate(e) | The default-deny predicate that replay applies to each DATA event. |
| compatibility mode | Replay of an event set without GRANT or REVOKE events; every valid DATA event applies. |
| pinned authority configuration, configuration, $\mathcal{A}$ | The out-of-band file that lists control keys and their rights. |
| control event, control key | GRANT, REVOKE, and TRUST events; keys listed in the configuration. |
| trust right, grant right, revoke right | `trust_for`, `grant_for`, `revoke` in the configuration. |
| TrustView | Final snapshot of accepted trust evidence over the whole event set. |
| verifiable credential (VC), credential | A JWT credential (subject, role, scope, issuer, nbf, exp, status entry). |
| status list | Per-issuer bitstring that marks credentials as revoked. |
| issuer, subject, producer, replica | Signer of credentials; credential holder; author of an event; node with a copy of the log. |
| audit run, stale, incomplete, mismatch, verified | Audit-run contents and verification statuses. |
| chain verification, semantic verification | Hash-chain and signature check; re-check of recorded decisions by full replay. |
| Ed25519, BLAKE3, SHA-256, CBOR, JWT, HLC | Cryptographic primitives and encodings. |
| MVReg, OR-Set, CRDT | Data types of the replicated state. |

## Time and order words

| Relation | Wording used |
| --- | --- |
| causal order | "causally before", "ancestor", "concurrent" (neither is causally before the other) |
| canonical replay order | "sorts before/after", "comes before/after ... in canonical replay order", "earlier/later replay position" |
| arrival at a replica | "arrives", "is received", "receives ... later" |
| physical time | "earlier/later in physical time", "wall-clock time", "producer timestamp" |

"Before" and "after" without one of these qualifiers are used only where the
context fixes the relation (for example inside a single causal chain).
