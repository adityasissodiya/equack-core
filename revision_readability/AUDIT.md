# Reader audit of the JISA baseline (2026-11-25)

## Baseline
- Manuscript: `revision_jisa/manuscript/work/equack.tex` (sha256 `5f4aab7f…`), identical to `source/equack.tex` in `revision_jisa/output/EQuack_JISA_Review_2026-11-25.zip` (`b9bcd60d…`).
  - Replay rules: `equack-replay-v4`.
  - Frozen measured source: `032364a45b8a2ba0001894fc78fd1095337def87ec9b91b783b6db2533e4444b`.
- Older copies are superseded by this baseline (J-004 in `revision_jisa/DECISIONS.md`):
  - the author's Overleaf folder `site-work/EQuack_JISA_Overleaf_Review/` (`50f16291…`, order-based v3 text);
  - FGCS exports under `revision/` and `EQuack_FGCS_Overleaf_CoauthorReview_v2/`.

  No newer manuscript exists anywhere: searched `site-work`, `~/Downloads` and `~/Documents`.
- Git HEAD `999571a`; worktree dirty with 79 entries; `revision_jisa/` and `revision_readability/` are untracked.
- Snapshot: `revision_readability/baseline/` (tarball of `manuscript/work`, the review ZIP, per-file sha256).
- Build: `latexmk -pdf equack.tex` (pdfLaTeX + BibTeX). The baseline build (fresh .bbl) gives:
  - 17 pages; 8 figures; 7 tables;
  - 0 LaTeX warnings, 0 over/underfull boxes;
  - 1 inherited BibTeX warning (empty `pages` in `birgisson2014macaroons`).

## Preservation checklist (guardrails, not paper content)

**Rule**
- A write needs an accepted grant of a valid credential that is a causal ancestor.
- *Has seen* = ancestry through signed parent links. It is not wall-clock order, delivery order, replay position, or what the author knew; an author can omit events.
- *Overrides*: same subject and role, intersecting scope, and the grant has not seen the REVOKE.
  - It applies across issuers and over the whole scope of the grant.
  - Another, non-overridden grant can still authorize the write.
  - A future-dated concurrent re-grant cannot restore access.
- The permission epoch is a causal set; it can span branches. It is not a replay-order interval.
- Timestamp independence holds only if (a) the resulting TrustView is unchanged AND (b) window membership is unchanged for each DATA/grant pair.
- The credential window (both `nbf` and `exp`) uses author timestamps; expiry is the security-relevant end.

**Trust**
- Configured control/issuer keys are trusted; subjects and timestamps are not.
- TrustView behaviour to keep:
  - final snapshot;
  - highest complete digest-valid version;
  - retroactive status effects;
  - key active at credential nbf;
  - no complete version, or an index beyond the chunks of the highest complete version = not revoked; an incomplete newer version does not count until complete;
  - first-accepted conflict rules over the replay order.

**Modes**
- Enforced is the default.
- Legacy applies to histories with no GRANT/REVOKE, and counts rejected ones too; it carries no credential guarantee.

**Replay**
- Full replay from the initial state; checkpoints are for reads only.

**Audit**
- Integrity holds for the prefix up to an out-of-band pinned head; it does not establish that decisions are correct.
- Run outcomes are verified / stale / incomplete / mismatch.
- Earlier input evidence cannot be recovered.

**Offline**
- Decisions taken offline are provisional; replay removes effects but does not erase records.
- Delivery is finite/eventual.
- Physical effects are not rolled back.
- No confidentiality claim; no Byzantine guarantees for configured keys.

**Numbers and qualifications**
- Keep every number in the abstract, Tables 1–7, §4, the appendix and the evidence map.
- Keep these exact accountings:
  - random histories: 500 histories; 9,069 decisions, 1,173 applied; the control changed 482 histories, with 1,889 changes summed over two reassignments;
  - skipped writes: 43.75% (ratios do not isolate check overhead);
  - audit: 0.84 ms per record, an amortized addition whose steps were not timed separately.
- Keep the limitations: single host, synthetic workloads, simulated transport, no cross-system benchmark.
- The order-based variant is a control, not a description of ECAC or other systems.

**Unchanged**
- Equations, theorems, proofs, Algorithm 1, table cells.
- All 8 figures. Do not restore order-based diagrams.
- Author-fill fields.

## Concept order (baseline)

| Concept | First use | First explanation | Problem |
|---|---|---|---|
| subject | Abstract; Fig. 1 ("engineer") | §2.1 ¶2 | ok |
| issuer | Abstract; Intro ¶4 | §2.1 ¶2 | ok |
| replica | Intro ¶4 | Intro ¶4 / §2.1 | ok |
| credential (role, scope, window) | Intro ¶4; §2.2 | contents only in §3.2 | properties use "valid credential" before its meaning |
| control key / configured right | §2.1 assumption 2 | §3.4 + Tables 3–4 | rights needed by §2.2 and §3.1 arrive in §3.4 |
| signed event, causal parent | Intro ¶4 | §3.1 | ok |
| **has seen** | Fig. 1 caption; Intro ¶4; §2.2 | §3.1 ¶2 | used 3× before definition; intro gloss "its author had seen" conflates it with knowledge |
| concurrent | Intro ¶3; Table 1 | §3.1 | used before definition |
| **accepted** | §2.2 (Default deny) | §3.1 ¶1, which forward-refs §3.4 | forward dependency |
| resource / tag / role / scope | §3.2 | §3.5 (tag and role tables) | §3.2 sends the reader forward to §3.5 |
| grant coverage ("covers") | §2.2 | §3.2 ¶2 | ok after move |
| **overrides** | Table 2 legend; §3.2 | §3.4 ¶4 and again §3.5 | used in §3.2 before definition; defined twice |
| **permission epoch** | Fig. 2 caption; §3.2 | §3.2 (via "overrides") | term taught before the rule; "interval" wording |
| TrustView | §3.2 forward ref | §3.3 | Fig. 7 floats before §3.3 |
| **replay order** | §2.4 (Table 1, text) | §3.1 ¶5 | related work uses it before definition |
| audit run | Abstract; Intro; §2.2 | §3.6 | ok (short gloss in intro) |
| pinned head | §2.2 ("pinned run") | §3.6 ("pinned chain head") | never says who pins it or how |

## Cross-reference dependence (baseline)

| Where | Reference | Carries understanding? | Repair |
|---|---|---|---|
| §3.1 ¶1 | "accepted … (Section 3.4)" | yes | Move configured rights to §2; define *accepted* locally |
| §3.2 ¶1 | scope tags "of Section 3.5" | yes | Introduce resources, tags, actions and roles together with credentials |
| §3.2 ¶2 | "overrides (Section 3.5)", epoch | yes | Explain coverage → override → epoch in one subsection, in that order |
| 6 captions | "Event marks: Table 2" | yes | Local key in each caption; drop Table 2 |
| §3.3 4th consequence | "(Section 3.5)" | partly | Status list vs REVOKE gets one home, in the revocation subsection |
| §3.4 ¶5 | "default mode … (Section 3.5)" | yes | Mode text moves before it is needed |
| §3.7 | six theorem refs | presented as the summary | One paragraph + appendix pointer; conditions stated at each mechanism |
| §4 Table 5 / §4.1 | "capabilities of Section 4.2", "properties of Section 2.2" | yes | Adversary moves to §2; table groups state the attacker goal in words |
| §2.4 Table 1 | uses replay order, has seen | yes | Related work moves after design and evaluation |
| §3.5 → §4.4 | expiry gap | optional | Keep as pointer |
| §3.6 → §4.8, App. A | cost, checkpoints | optional | Keep |

## Repetition (baseline → decision)

| Explanation | Occurrences | Primary home | Others |
|---|---|---|---|
| Causal revocation rule | Abstract; Fig. 1; Intro ¶4; §2.2; §2.4 text + Table 1; Table 2; §3.2; §3.4 + Table 3; §3.5; §3.7; Fig. 6; §4; §5; §6 ×2; App. | Design subsection on revocation (+ App. A formal) | Abstract and intro (intuition); Fig. 1/6 captions explain their own example; Table 1 one cell; **cut** §2.2 restatement, Table 2, §3.7, conclusion recap |
| Property definitions | §2.2 + 6 Provides: + §3.7 + App. map | §2 requirements list | **cut** Provides: and §3.7; Table 5 group headers kept (short) |
| Roadmaps | Intro last ¶; §3 opener; §4 opener | One sentence in intro | §3/§4 openers state their question, not their subsections |
| Status list vs REVOKE reach | §3.3 (4th), §3.4 last ¶, §4.4, §4.7 | Revocation subsection | Brief reminder in residual risks |
| Configured keys trusted | §2.1 ×2, §2.4, §3.3, §4.7, Table 5 | §2 assumptions | One clause in TrustView conflict rules; Table 5 row; residual bullet |
| Full replay / checkpoints | §3.5, §3.6, §4.6, §5, App. | Replay subsection | Evidence in §4; lesson in §5 shortened; App. formal |
| Attack table vs prose | §4.4–4.6 restate rows | Table for coverage | Prose only explains why and adds what the table cannot (construction, control comparison, ablation, mutations, lifecycle) |
| Controller A/B/C outcomes | Fig. 1 caption; conclusion ¶2 | Fig. 1 caption | **cut** conclusion recap |

## Science conflicts found

1. **Fig. 2 (graphical-abstract.drawio.pdf) shows an order-based outcome.**
   - In panels 2 and 4, R1 and W1 are both children of G1, so they are concurrent. Under v4, W1 is therefore skipped, yet the figure marks W1 "apply" (replay position 3 < 4). Panel 4 also differs from panel 2: W2 is a child of G1 there, not of R1.
   - Panel 1's replica-B column draws parent arrows from G1 → C1 → R1 → W2, which does not match any DAG.
   - No draw.io source exists (only PDFs), and draw.io export is not available without the author.
   - **Decision requested** (see STATUS.md).
2. Wording that overstates the sources or the rule, fixed editorially:
   - "lacks a standard test method";
   - NIST "assumes a single point of policy decision";
   - "designs that let the replay order decide";
   - "typically break ties";
   - "timestamps do not matter" (Table 1);
   - "Decisions therefore rest on…" (the abstract omits the window);
   - "an interval of the causal order" (epoch);
   - "trust evidence stays the same" (it must be the resulting TrustView);
   - audit time "including signing…" (the qualification "not timed separately" was dropped).
3. **Statements made precise after reader-test round 1.** Each was checked read-only against the code or the frozen evidence before the wording changed.
   - Status lists: "incomplete versions do not count" and "a missing chunk counts as not revoked" read as a contradiction (reader F15). `trustview.rs::build_from_dag` keeps the highest complete, digest-valid version per (issuer, list); `is_revoked` returns false when no complete version exists or the index lies beyond its chunks. The text now states both rules in those terms.
   - IssuerKeyRevoke "comes before" means the replay order. `build_from_dag` applies a revoke only to a registration it already holds.
   - Replay re-checks every event's signature and parents and records a SkippedOp (`replay.rs`, lines 272–287). §3.1 now says so; before, only the appendix defined the parent check (reader F21).
   - 9,069 DATA decisions are counted per timestamp assignment (`jisa_attacks.rs`, line 658).
   - Partition table: messages and bytes are per phase. `partition_summary.csv`: partition 401 messages / 173,193 B; healing 1,001 / 430,713 B (= 421 KiB).
   - Trust tests use 8 insertion permutations (`round2_trust.rs`, `PERMUTATIONS = 8`); the text says "eight delivery orders".
   - Benchmark oracle: `gen_policy_fixture.rs` derives the expected decisions from the fixture construction, never from replay. It is separate from the reference implementation of §4.2.
   - Benchmark REVOKE: the revoked subject's phase-2 writes have seen the REVOKE (`r2fixture/mod.rs`, both shapes). "follows a REVOKE" now reads "has seen a REVOKE".
   - Policy logs E3/E4 are chains with one REVOKE (`experiments/make_policy_logs`).
   - **Provenance.** The baseline says "All evidence comes from one source revision". `manuscript/EVIDENCE_MAP.md` lists two exceptions:
     - the storage size, FGCS round 1;
     - the order-based variant's partition result, a round-2 run under rules v3 on frozen source `a50cd59f…`.

     The text now names both. Rerunning them on `032364a4…` would restore the single-revision statement, but that needs new study runs, which were not done.
   - The abstract and conclusion say "credential validity windows", not "credential expiry". Condition 4 checks both window ends against the author's timestamp.
   - Matrix row label: "room version 2" (the cited spec is `spec.matrix.org/v1.4/rooms/v2/`).
4. **Statements made precise after reader-test round 2.** The full list, with old and new text, is in `READER2_FINDINGS.md`. Facts checked read-only before the wording changed:
   - **Wildcard.** Only `grant_for` accepts "*" (`authority.rs`, `ANY_ISSUER`), so the Table 1 caption was corrected.
   - **Legacy mode.** DATA-only baselines run in explicit legacy mode (`bench_replay.rs`, lines 81–85; `cli/src/bench.rs`, lines 113–116).
   - **HLC.** Nothing compares an event's HLC with its parents' HLCs (`op.rs`, `store/src/lib.rs`, `replay.rs`).
   - **Parents.** The CLI names up to eight current heads as parents (`store.heads(8)`); the paper says "normally".
   - **Audit insertion.** The audit tests cover bit flip, deletion and reorder (`store/tests/audit_chain.rs`). Insertion is covered only by Theorem "Audit integrity", and Table 3 now says so.
   - **Administrator credential.** "Self-certified administrator" is a self-issued `issuer_admin` credential (`fgcs_regressions.rs`, lines 603–617).
   - **Event kinds.** The appendix's OTHER class holds the experimental encryption key-management events, hence "Authorization involves five kinds of signed events".
   - **Replay order.** Algorithm 1 takes the smallest (HLC, id) among ready events (`dag.rs`, lines 92–105). The old text, "among concurrent events, the smaller HLC first", was not true in general.
   - **W3C Bitstring Status List v1.0** became a W3C Recommendation on 15 May 2025. It is now cited (`w3c_bitstring_2025`).
   - **Guard update.** `checks/preservation.py` now requires the expiry residual risk in its stronger form, covering both ends of the window.
5. **Statements made precise after reader-test round 3 (2026-11-26).** Facts checked read-only before the wording changed:
   - **HLC order.** `Hlc` compares (physical_ms, logical, node_id) lexicographically (`crates/core/src/hlc.rs`, `impl Ord`, lines 65–73). §2.1 now names all three parts, so the tie-break "among equal timestamps, the smallest event identifier" is complete.
   - **IssuerKey fields.** The payload has issuer_id, key_id, algo, pubkey, valid_from_ms, valid_until_ms and prev_key_id (`op.rs`, line 108; `trustview.rs`, lines 231–238). Table 1 now names the key identifier and the declared start and end times.
   - **Audit Checkpoint.** At the end of an audited replay, a `Checkpoint` record holds checkpoint_id = topo_idx = the number of processed events and the state digest, followed by `RunEnd` (`crates/core/src/replay.rs`, lines 416–423; `audit.rs`, lines 49–53).
   - **Condition 4.** The window check compares the physical part of the write's HLC with [nbf, exp), as in the appendix gate (phys(hlc(e)) ∈ [nbf_c, exp_c)).
   - **Status-list fail-open default.** There is an existing guard, "missing status = not revoked". §4.6 restates that behaviour as a residual risk; it adds no new claim.
   - **Not changed.** For the control-event "parents" check (§3.2), the replay loop skips any event whose parents do not all come earlier in the order (`replay.rs`, lines 278–286). I could not confirm whether grant acceptance in the epoch builder applies the same check, so the sentence was not made more specific.
6. **Figure 7 (2026-11-26).** The author supplied `graphical-abstract.drawio`, which is identical to the published figure. Under rules v4, its drawn verdicts were wrong: W1 is concurrent with R1, so it must be skipped.
   - **Correction.** `tools/fig7_fix.py` changes only content cells; the original is kept in `baseline/graphical-abstract.drawio`.
   - **Export.** `tools/drawio2svg.py` and Inkscape produce the PDF. I validated the renderer on the unchanged file against the author's export.
   - **Check.** `tools/finalize.sh` now also compares every figure file with the baseline (`checks/figure_files.txt`); only Figure 7 may differ.

7. **Statements made precise after reader-test round 4 (2026-11-26).** Facts checked read-only before the wording changed:
   - **Replay order and trust conflicts (S1).** Algorithm 1 is Kahn's algorithm with a min-heap on (HLC, op_id) over ready events (`dag.rs`, lines 92–105). An event is placed only after all of its ancestors.
     - So an ancestor with a late timestamp delays its descendants. Such an ancestor can be a write by an untrusted subject that a configured key's replica held.
     - When configured keys have published conflicting trust evidence, other authors' timestamps can therefore change which event comes first, and so which one wins.
     - §3.2 now says so. The claim "timestamps affect decisions only through credential validity windows and configured keys' trust evidence" stands, because the conflict itself can come only from configured keys.
     - The appendix sentence on authorization and order now says "For a fixed TrustView", the assumption of Theorem 5. It is not part of a theorem or proof block.
   - **Revoked subject in the two-issuer workload (2.7).** The workload's fixture (`crates/core/src/bin/r2fixture/mod.rs`, lines 20–37) issues subject S2 a credential with scope {hv, mech}. The operator's REVOKE(S2, editor, [hv]) also denies S2's writes to the {mech} field `o.s`, which the fixture comment calls "collateral denial".
   - **Partition prefix (2.6).** Table 4 implies a shared prefix of 206 events: 607 − 1 REVOKE − 400 writes = 506 − 300 writes = 206. That matches the listed contents: issuer key, status list, two credentials, two grants and 200 writes.
   - **Audit overhead (5.9).** 902.1 / 38.6 = 23.4, so "about 23 times as long"; both numbers are already in §4.7.
   - **Checkpoint hazard (3.2).** Under the causal rule, a REVOKE removes earlier-placed writes that it has not seen, wherever it falls in the replay order (Fig. 7: W1 precedes R1 yet is skipped). The §3.5 and §4.5 wording now explains the hazard by arrival after the checkpoint, as §6 lesson 2 already did. The appendix's position-based statement remains true and is unchanged.
   - **Not verified, so not changed:** the order-based variant's exact gate (1.12). It is not in the production code (`policy.rs` has only the causal `covers`).
8. **Figures 4 and 6 (round 4).**
   - **Figure 4** (`gossip-sync.drawio.pdf`, no source in the repository or embedded in the PDF). `tools/fig4_fix.py` imports the author's PDF with Inkscape's internal importer and edits only the four replica columns, after asserting every object's position.
     - It flips each column so that parents are above, and fixes replica D: I1, C1, then "?" with a dashed arrow to C1, labelled "missing later events".
     - Checked by rendering at 250 dpi: no pixel outside the columns differs from an unedited round trip, and the round trip differs from the original only by anti-aliasing.
   - **Figure 6** is TikZ in `equack.tex`. The epoch region now fits W1 only, and the writes are renumbered W1–W4. The seven edits are listed in `checks/preservation.py` (`TIKZ_EDITS`).
   - **Figure 7.** Panel 3 now gives I1 and C1 positions 1–2 (`tools/fig7_fix.py`).
9. **Statements made precise after reader-test round 5 (2026-11-26).** Facts checked read-only before the wording changed:
   - **Random histories (S1).** `crates/core/tests/jisa_attacks.rs`, `build` and `random_shape`: the setup holds one IssuerKey at a fixed HLC and three credentials without status entries. The random steps are only Grant, Revoke and Data, so the histories contain no conflicting trust evidence. Every non-setup timestamp is reassigned in creation order, at random, and in reverse creation order. Table 3's row and §4.3 now state this scope.
   - **Trust-conflict channel (S2).**
     - `TrustView::build_from_dag` (`trustview.rs`, lines 196–330) iterates the replay order:
       - the first accepted IssuerKey for an (issuer, key id) pair wins;
       - an IssuerKeyRevoke takes effect only if its key is already registered in that order, and the earliest revocation time is kept;
       - the first chunk of a version fixes the advertised digest;
       - a later chunk with the same digest and index replaces the earlier one.
     - Key activation is max(declared start, the IssuerKey's HLC physical time).
     - `Hlc::observed` (merge with a remote clock) is called only in `hlc.rs` tests; the node uses `tick_local` (`equack_node.rs`, line 262). A received timestamp therefore never advances a configured key's clock.
     - The only way other authors' timestamps reach the TrustView is the replay order: Kahn's algorithm with a min-heap (`dag.rs`, lines 92–105) places an event after its ancestors.
   - **Validity and the window (1.3).** `vc.rs` parses `nbf` and `exp` but does not enforce them; replay checks the write's HLC against [nbf, exp) (lines 9–10 and 226–228).
   - **Subjects (1.7).** Credentials (`vc`), GRANTs (`grant_op`) and REVOKEs (`revoke_op`) name the subject by its public key, and the subject signs its writes with that key (`jisa_attacks.rs`).
   - **Second administrator (2.6).** Key I2 holds the grant right for issuer-1 and no revoke right (`jisa_attacks.rs`, `cfg`).
   - **Vendor (2.3).** Table 2 gives the vendor no revoke right.
   - **Roles (O.3, not changed in the paper).** `role_perms` (`policy.rs`, lines 95–100) gives permissions only to `editor`, and the tests use no other role for writes. The only role-related unit test (`policy.rs`, line 1237) concerns read tags.
   - **Guards respected.** Three passages keep their guarded wording:
     - "the first accepted IssuerKey event wins";
     - "a newer version counts only once all its chunks have arrived";
     - "resulting TrustView stays the same and no write's timestamp moves across the boundary of a credential window".

     Round 5 added sentences around them instead of rewording them.
10. **Statements made precise after reader-test round 6 (2026-11-26).** Facts checked read-only before the wording changed:
   - **Status-list chunks (1.7).**
     - A credential's status entry is a list name and an index (`jisa_attacks.rs`, `vc(..., status: Option<(&str, u64)>)`).
     - A version is complete when its chunks are contiguous from index 0 and the SHA-256 of their concatenation equals the advertised `bitset_sha256` (`trustview.rs`, `digest_matches`, lines 112–140).
   - **Trust-conflict tests (S1).** `round2_trust.rs` holds eight tests:
     - k1–k3 cover issuer keys, s1–s4 cover status lists, and f1 covers the final status snapshot.
     - They replay each log in several insertion orders.
     - In `conflicting_key_log` the conflicting IssuerKey events have no parents, and their own timestamps decide the winner ("A sorts first" / "B sorts first").
     - So the tests show that timestamps decide trust conflicts, but none places a subject's write in a conflicting event's causal past. The paper states the risk (§3.2, §4.6) but makes no claim about tests for it.
   - **Table caption spacing (5.9).**
     - `elsarticle.cls` (`\@makecaption`, line 1223) ends a caption with `\vskip\belowcaptionskip`, which is 0 pt for tables. The baseline's preamble zeroes the caption skips only for figures.
     - The layout-only fix sets `\belowcaptionskip` to 4 pt in `table` and `table*`.
   - **Figure 7 banner (5.5).** `tools/fig7_fix.py` now also relabels cell 126. A 150-dpi pixel diff against the round-5 render changes only the banner's second line.
   - **Highlights.** Three highlights were aligned with the abstract; each has at most 85 characters.
   - **Abstract.** It stays at 250 words (counted from `\begin{abstract}` to `\begin{keyword}`).
11. **Author decision after round 6 (2026-11-26): one untested Table 3 row.**
   - The row: "Steer a trust conflict that an erring administrator created, with a late timestamp in a conflicting event's causal past". It sits in a new group, "Trust conflicts (no property claimed)".
   - `revision_jisa/manuscript/EVIDENCE_MAP.md` lists no test for three existing rows: audit truncation ("no test (follows from Theorem 6's scope)"), flooding (a store property), and misuse of configured keys (Assumption 3). With the new row, four rows have no trace.
   - Contribution 2, §4.2 and the Table 3 caption had claimed a trace for every vector; they now name the four exceptions.
12. **Statements made precise after reader-test round 7 (2026-11-26).** Facts checked read-only before the wording changed:
   - **Issuer-key selection (S1).**
     - `vc.rs` (`verify_vc_with_trustview`) calls `TrustView::select_key(iss, kid, nbf)`.
     - With a `kid`, only that key is considered, and it must be active at nbf. Without one, the active key with the highest (activation time, key id) is chosen.
     - `IssuerKeyRecord::is_active_at`: a key is active on [activated_at, valid_until) and before the earliest retirement time.
     - `build_from_dag` applies an IssuerKeyRevoke only if the registration already exists at that point of the replay order.
     - Hence a retirement does not affect credentials whose nbf precedes it. A retirement that has seen the registration always comes after it, because replay puts parents first.
   - **Cost workload (S2).** `r2fixture/mod.rs`, `data_key` and `spec`:
     - S7 (out of scope) writes only the register `o.x`. S1, S6 and S8 write `o.x` at every fourth write.
     - With checks, S7 and S8 are skipped, which confirms "four authors … with checks, two do".
     - Other writes go to the author's own `c<k>.param<n>` registers, or add elements to the set `o.s`.
   - **Replay start.** `replay.rs` starts every replay from `State::new()`, the empty state.
   - **Decision digest.** `audit.rs`: the RunEnd `decisions_digest` is a `DecisionDigest` over the run's AppliedOp/SkippedOp records.
   - **Tag and role tables.** `policy.rs`: `tags_for` and `role_perms` are code, not configuration.
   - **Random histories.** `jisa_attacks.rs`, `random_shape`: each event takes one or two parents. Each parent is, with probability 2/3, one of the four most recent events, and otherwise any earlier event. `jisa_attacks.log`: "500 histories, 9069 DATA decisions (1173 applied)", for each assignment.
   - **Delivery-order log.** `EVIDENCE_MAP.md`, E1: a DATA-only workload in explicit legacy-compat mode.
   - **Risk count.** §4.6 had six items under "Five further risks" after round 6. Now it says six.
13. **Statements made precise after reader-test round 8 (2026-11-26).**
   - **Replay order (S2).** In §3.1 the order now "decides only conflicts between trust events".
     - CRDT results are order-independent for parents-first orders (§3.1, unchanged).
     - Write authorization uses the has-seen relation computed before the gate (§3.5).
     - The order decides only the first-wins trust rules in `trustview.rs`: IssuerKey registration, digest fixing by the first chunk, and an IssuerKeyRevoke that comes after its registration.
     - Audit records store replay positions, but positions decide nothing else.
   - **Valid vs window (S1).** The Fig. 2 and Fig. 5 captions now separate credential validity (signature under the selected key; status-list entry; `vc.rs` does not enforce nbf/exp) from condition 4.
   - **Default deny (1.5).** `trustview.rs`: with no complete version, or an index beyond the chunks, a credential is not revoked.
   - **Revocation safety (2.5).** The new wording follows Theorem 4: access returns only under a grant that the revocation does not override.
   - **Workload size (2.9).** `r2fixture/mod.rs`: "policy: setup + mid controls (23 control events)".
   - **CLI (1.8).** `crates/cli` is the command-line interface over the library in `crates/core`.
   - **Abstract (S3).** Still 250 words. The guarded caveats in the Table 5 caption and §4.7 are unchanged.
14. **Facts checked for reader-test round 9 (2026-11-26).**
   - `trustview.rs`: key activation and retirement use `op.header.hlc.physical_ms`.
   - `policy.rs` `tags_for`: controller fields `c<N>.param<N>` carry {hv, mech}, in addition to `o.x` and `o.s`.
   - `replay.rs`: audit records are AppliedOp and SkippedOp per write decision, plus SkippedOp for events with an invalid signature or parent. There is no record for control-event acceptance.
   - Figs. 2 and 5: both PDFs hold real text in embedded Liberation Sans. Fig. 2 is a pdfTeX composite; Fig. 5 is a headless-Chrome/pdf-lib draw.io export. Neither has an editable source in the project.
15. **Facts behind the round-10 edits (fixes for reader 9; 2026-11-26).**
   - **Figure 2 input.** The baseline composite (`65b5c3b0…`) is byte-identical to the FGCS-stage composite in `revision/fgcs-16page/pre-compression/manuscript/diagrams/`. That composite overlays "(default deny)" on the redacted export `userFacingJourney.drawio.pdf` (`9175d893…`), and `revision/tools/redact_figures.sh` had removed "(deny-wins)" from it. `tools/fig2_fix.py` repeats that method: it redacts text only, then sets the overlay in `phv` at the draw.io size, 7.92 pt, on the old baselines.
   - **Figure 5.** The JISA file (`19ba0b10…`) is a draw.io export: its Creator is HeadlessChrome and its Producer is pdf-lib. It is not the FGCS composite (`88ba6428…`). The author therefore has its source. The "Extract claims" box (about 315–371 pt wide) is filled by "(subject, action)" at 7.78 pt, so an overlay cannot add "role" or move the arrows.
   - **Example in §3.2.**
     - `dag.rs` `topo_sort` emits ready events from a `BTreeSet<(Hlc, OpId)>`, smallest first. An event becomes ready only after all its parents.
     - `trustview.rs` ignores an IssuerKey whose (issuer, kid) already holds a different definition ("First-wins semantics").
     - `equack_node.rs` only calls `hlc.tick_local`. `Hlc::observed`, which would merge a received timestamp, is called only in a unit test, so a received far-future timestamp does not change the replica's own clock.
     - Hence I, having seen W, comes after W whatever its own timestamp. In the example, W comes after I′, so I′ wins.
   - **Term.** "Validity window" was renamed "credential window" in all 10 places. `checks/preservation.py` guards 'credential windows use author timestamps' and 'expiry residual risk' now match the new words. The claims are unchanged.
16. **Facts behind the round-11 edits (fixes for reader 10; 2026-11-26).**
   - **IssuerKeyRevoke.** `trustview.rs` looks the key up by `issuer_id` and then `key_id`, and acts only if the key is already registered. It keeps the earliest revocation time. Hence "for the same issuer and key identifier".
   - **No status entry.** In `vc.rs` `verify_vc_with_trustview`, without a `status` claim nothing is looked up, so such a credential cannot be revoked through a status list.
   - **Parents.** The CLI's event-creating commands use `store.heads(8)`, so a replica names at most eight heads. "Normally" in §3.1 therefore stays.
   - **Trace H2.** In `fgcs_regressions.rs` (lines 603–617), V issues itself an `issuer_admin` credential with scope {trust}, grants it to itself, and registers a key for issuer-1. The registration is rejected and V's write is skipped. This supports "even after issuing itself a credential for an administrator role".
   - **Table 5.** `tab:enforced-replay` was cited neither in the baseline nor in the revision. §4.7 now cites it.
   - **Figure 5.** `tools/fig5_fix.py` changes three regions of the author's export: the claims box, I2's row and the label "at nbf". The pixel check confirms that nothing else changed.
   - **Random histories.** They apply 1,173 of 9,069 decisions (12.9%), the figure quoted for reader 10's evidence limit.
17. **Facts behind the round-12 edits (fixes for reader 11; 2026-11-26).**
   - **Acceptance of control events.**
     - `policy.rs` (`build_epochs_from_vc_index`, lines 670–700) accepts a GRANT if its signature verifies, its cited credential is in the index of valid credentials, the credential's subject equals the GRANT's subject, and the author holds the grant right for the credential's issuer. It accepts a REVOKE if its signature verifies and the author holds the revoke right.
     - `trustview.rs` (lines 206–227) accepts a TRUST event on signature and trust right.
     - Neither checks parents. `dag.rs` `insert` holds an event back until all its parents are present, and `replay.rs` (lines 279–287) records `bad_parent` for any event whose parent does not sort before it.
     - §3.1 states that parent rule for every event, so "and the parents" was dropped from §3.2.
     - The credential index is built from every credential event in the replay order. A GRANT therefore need not have seen the event that carries its credential. The paper does not say so, and no edit was made.
   - **Validity in the introduction.** The TrustView is built from all accepted TRUST events in the replay order, not from what a write has seen (`TrustView::build_from_dag`; `replay.rs`, lines 239–242). Hence "from all the trust evidence the replica holds, whether or not the write has seen that evidence".
   - **Backdating trace.** In `jisa_attacks.rs` (lines 401–428), W0–W2 are at 2000, 2100 and 9000, and R (5000) names W2. All 20 X writes name W2. Fifteen are at 4000–4140 and five at 1115–1119, before W0. Hence "parents that the REVOKE has seen" and "five … earlier than that of the subject's first write".
   - **Timestamp assignments.** In `jisa_attacks.rs` (lines 639–647) they are `2000 + 10 i` (creation order), random, and `900000000 − 10 i`.
   - **Key activation and selection** (open item 19). In `trustview.rs`, `activated_at_ms = max(valid_from_ms, hlc.physical_ms)` (lines 254–255). `is_active_at` is false before activation, at or after `valid_until_ms`, and at or after a retirement. `select_key` returns only a key that is active at the given time.
   - **Theorem 6.** `checks/preservation.py` requires every theorem and proof block to equal the baseline, so reader 11's point about its wording goes to the authors (open item 7).
   - **Audit traces.** Table 3 and §4.5 list a bit flip, a deletion and the exchange of two adjacent records, and say that no trace covers insertion. The Conclusion now names these three.
   - **Highlights.** `work/highlights.txt` is not generated. The fourth highlight gained "concurrent" (83 characters, within the 85-character limit).
