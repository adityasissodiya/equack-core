# Manuscript change ledger (round 2, Phase 6)

Date: 2026-11-22.

- Start: the reconciled corrected manuscript, `equack.tex` `10e7c3cd…5f83`
  (D-001: A; see `00-reconcile/README.md`).
- End: `equack.tex` `539ebf8a…1a37` and `equack.bib` `aa108591…0596`, 16
  pages. The build checks are in `checks/`.

Locations use the final numbering: sections, Table n, Figure n.

Evidence paths are relative to `revision_round2/evidence/` unless they start
with another directory. The measured source is the frozen v2 identifier
`a50cd59f…c315c`. It was re-checked on 2026-11-22 and is unchanged.

The manuscript changes come as three patches:

| Patch | Scope |
| --- | --- |
| `patches/03-manuscript-reconcile.patch` | The reconciliation (D-001). |
| `patches/04-manuscript-round2-content.patch` | The technical batch, §A–B below. It gave 18 pages. |
| `patches/05-manuscript-round2-16page.patch` | The page-budget changes and five corrections found in the evidence review, §C below. |

## A. Technical changes required by the plan (patch 04; some wording later tightened by 05)

| # | Location | Change | Evidence / basis |
| --- | --- | --- | --- |
| A1 | §3.4 (Policy) | The text about automatic mode selection was replaced with the mode contract. **Enforced** is the default and evaluates the gate for every history. A configuration without a mode selects enforced mode. An unknown mode name is an error. **Legacy** must be selected explicitly. It keeps the earlier rule and gives no credential-based guarantee. Earlier versions switched automatically, so an unauthorized GRANT or REVOKE could change decisions. | `semantics.md` §1; `crates/core/src/authority.rs`; tests `round2_mode` (7), `authority::tests`, `round2_cli_mode` (3); `phase1/prefix_regression_on_unmodified_code.log` |
| A2 | §3.6 (gate definition), Theorem 3 and its argument | The model and the theorems use the enforced gate. `Gate := true` holds only in the explicit legacy mode, for histories without GRANT and REVOKE events. Theorem 3 gives no authorization guarantee in legacy mode. | as A1 |
| A3 | Abstract, §1 (two places), §3.1, §3.2 ("first", "fourth"), §2.2 assumption 3, §3.3 (rejected events), Discussion, Conclusion | Every "authorization mode / compatibility mode" qualifier was removed or rewritten. A rejected control event changes no other decision in the default mode. | as A1 |
| A4 | §3.5 (Audit), §3.6 (RunStart context) | The configuration digest covers the mode. A run recorded under another mode is stale, even if the decisions coincide. | `semantics.md` §1 (domain `ECAC_AUTHORITY_V2`, rules `equack-replay-v3`); `round2_audit_mode` (4); `r2-traces-1` (E7 transcript) |
| A5 | §3.5 | Run retention qualified: the log keeps runs but not the event sets they replayed. A stale run shows what was recorded, not that its decisions were right for the evidence held at the time. | plan Phase 6; `store::audit_runs` (no history snapshots) |
| A6 | §3.5, §4.3 E13, §4.4 | Audit cadence cost: each run records the whole history, so k recordings cost the sum of the k history sizes. The cadence is a deployment choice. One run does not establish bounded storage. | `claims.md` R2-C; `contribution_assessment.md` Q3 (analytical) |
| A7 | §3.2 (new paragraph) | Trust-conflict rules: first accepted IssuerKey wins (K1); key choice with and without `kid`, with the tie rule (K2); IssuerKeyRevoke updates only an earlier registration, and the edge case is disclosed (K3); first chunk fixes the digest (S1); a same-digest chunk replaces its index (S2); missing data counts as not revoked (S4). "Deterministic, not correct". | `semantics.md` §3; `crates/core/tests/round2_trust.rs` (8 tests); `phase2/mutation_check/` |
| A8 | §4.2 E6 | Eight trust-rule tests, each over 8 insertion orders. Each of 7 code mutations is detected by at least one test. | `phase2/mutation_check/summary.*` (M1–M7 detected); `round2_trust` |
| A9 | §3.3, new Table 4 and paragraph | Vendor/operator/contractor configuration (the rights exactly as in the E12 fixture). Two revocation instruments: the status list acts on the whole history, the REVOKE positionally. Reason for keeping both timing rules. Costs kept: collateral denial, re-grant, backdating. | `semantics.md` §4; `r2-final-1/fixture_manifests/policy-*/authority.toml` |
| A10 | §2.4 | Paradigm statements limited to basic mechanisms ("in their basic form", "the token formats alone"; "these statements concern mechanisms, not every system that uses them"). | `contribution_assessment.md`, consequence 1 |
| A11 | §2 (old Tables 1 and 2) | **Removed:** the paradigm Yes/No matrix (old Table 1) and the mechanism-by-paradigm table (old Table 2). | `contribution_assessment.md`, consequences 1–2 (cells contradicted by p2panda-auth and Keyhive); plan Phase 5 |
| A12 | Table 1 (closest systems) | Two new columns: "Decision record" and "Fault model; maturity". Keyhive "Pre-alpha" → "research project with end-to-end encryption" (pre-alpha not verified). p2panda-auth: "API marked unstable". "Not addressed" defined in the caption and in §2.5. | `related_work_sources.md` (ECAC pp. 110, 113, 116, Fig. 4; p2panda-auth docs.rs 0.8.1 and blog; Keyhive notebook 01/02) |
| A13 | §2.5 (new paragraph) | ECAC relation: ECAC-inspired, not a formal instance. Only the execution side is implemented. The store does not check author rights. No rollback or priority. No Byzantine model. No conformance claimed. | `semantics.md` §6; `related_work_sources.md` (ECAC §3, p. 110); `Store::put_op_cbor` |
| A14 | Abstract, §1 contribution 1, Conclusion | "Instantiates ECAC" → "applies ideas"; contribution 1 is "ECAC-inspired integration"; the Conclusion states "engineering integration, not a new access-control model". | `contribution_assessment.md` ("Defensible claim") |
| A15 | §4.1 (new paragraph) | Rerun statement. E1–E7 and E8 scenario 1 were rerun on the revised source with unchanged decisions, digests and tests; only the configuration digests and the rule version differ. E9 was remeasured at 10K and 100K. The other E9 sizes, E10 and E11 come from the earlier version. | `claims.md` §A; `r2-traces-1/comparison.tsv` (no DIFFERS row) |
| A16 | §4.1 | Governor `powersave`, turbo enabled. | `r2-final-1/environment.txt` |
| A17 | §4.2 E1 | The log is replayed under an explicit legacy configuration. The enforced default denies all 10,000 writes. | `r2-traces-1/e1_convergence.txt`, `e1_default_enforced.txt` |
| A18 | §4.2 E8, Table 8 | Scenario 2 **replaced**: valid grants; a REVOKE at A; W writes 400 at B; U writes 300 offline at C (50 before, 250 after). | `r2-final-1/B/*`, `B/validation.json`; `crates/core/src/bin/bench_sync.rs` header |
| A19 | §4.3 E9 | E9 is the DATA-only baseline under explicit legacy configuration; it was remeasured (same timer boundary as `bench_replay`). | `r2-final-1/A/hb-chain-chain-*/trials.csv`; `bench_replay_crosscheck_*.csv` |
| A20 | §4.1 workloads, Table 6 | Two-issuer and three-node workloads added; legacy and enforced configurations stated. | `A/fixtures/*.manifest.json` (`events_by_type`); `crates/core/src/bin/r2fixture/mod.rs` |
| A21 | §4.3 E12, Table 12 | New result (numbers in §B). | `r2-final-1/summary/A_cases.csv`, `A_ratios.csv`, `A/*/validation.json` |
| A22 | §4.3 E13 | New result (numbers in §B). | `r2-final-1/summary/C_audit.csv`, `C/*` |
| A23 | Table 5 | E8 renamed (T2, T3); E9 labelled the DATA-only baseline; E12 and E13 added. | — |
| A24 | §4.4 | DAG8 superlinearity and audit cost added to the limitations; the threats to validity name the 23 control events, the single table, the two shapes, and "variants of EQuack, not other systems". | `claims.md` R2-A; `contribution_assessment.md` Q3–Q4 |
| A25 | Discussion | Scalability gives the hb-chain and enforced throughput; the "automatic mode selection" limitation is replaced by the explicit-legacy statement. | as A1, A21 |
| A26 | Abstract, Conclusion | New results summarized: oracle match; within 3% of unauthorized replay on chains, with the reason (skipped writes offset the work); about 0.77 ms per persistent audit record. | §B |
| A27 | `equack.bib` | Resolver prefix `https://doi.org/` removed from four `doi` fields (MISTRY2020106382, DIFRANCESCOMAESA201993, DU2024101878, HASSELGREN2020104040). This removes the doubled DOI links in the `.bbl`. The DOIs themselves are unchanged. | `00-reconcile/build/` (`.bbl` showed `https://doi.org/https://doi.org/…`) |

## B. Every new or changed number in the manuscript

| Number(s) as printed | Location | Raw evidence | Aggregation / derivation |
| --- | --- | --- | --- |
| 100,000 writes; within 3% | Abstract, Conclusion, §4.3 | `A/policy-chain-*/trials.csv`, `A/data-only-chain-*/trials.csv` | `A_ratios.csv`: 0.993 (10K) and 0.974 (100K) |
| 0.77 ms per record | Abstract, Conclusion, §4.3 E13 | `C/disabled-*.json`, `C/audited-*.json` | `C_audit.csv`: (832.064 − 44.624) ms / 1,027 = 766.7 µs |
| 23 control events: 2 issuer keys, 3 status-list chunks, 8 credentials, 8 grants, 2 revokes | Table 6, §4.4 | `A/fixtures/policy-*.manifest.json` (`events_by_type`) | — |
| 9 / 2 / 4 / 1 of every 16 DATA | §4.1 | `expected_counts` in the manifests: 56,250 / 12,500 / 25,000 / 6,250 per 100,000 | 16 × count / 100,000 |
| 56,250 applied, 43,750 skipped | §4.3 E12 | `A/policy-*-100000/validation.json` | — |
| 425 / 428 / 0.99 / 405; 4,257 / 4,371 / 0.97 / 4,083; 450 / 839 / 0.54; 9,271 / 60,469 / 0.15 | Table 12 | `A/*/trials.csv` | `A_cases.csv` (medians 425.135, 428.319, 404.855, 4257.010, 4371.122, 4083.108, 449.622, 839.425, 9270.842, 60469.108), `A_ratios.csv`, rounded |
| 42.6 µs per event; 4–5% above hb-chain | §4.3 E12 | as above | 4,257.010 ms / 100,023 events; 1.050 and 1.043 |
| 43.75% of writes skipped | §4.3 E12 | as above | 43,750 / 100,000 |
| four vs. two concurrent writers on `o.x` | §4.3 E12 | `r2fixture/mod.rs` (S1, S6, S7 and S8 write `o.x`; enforced: S1 and S6 apply) | analytical (code) |
| CV ≤ 4.3%; 7.7% | §4.3 E12 | `A_cases.csv` `cv_percent` (max 4.26 excluding 7.66) | — |
| 173 MiB; about 141 MiB setup | §4.3 E12 | `A/policy-chain-100000` peak RSS 177,600 KiB; `rss_after_setup_kb` 144,500–144,760 | KiB / 1,024 |
| 405 and 4,083 ms (E9 remeasured) | §4.3 E9 | `A/hb-chain-chain-*/trials.csv` | `A_cases.csv` medians 404.855, 4083.108 |
| about 23,500 per second (enforced) | Discussion | `A_cases.csv` `data_events_per_s_at_median` 23,521.9 and 23,490.7 | — |
| E8: 3,000 events, 6,000 msgs, 2.5 MiB; 12 ms and 371 ms | §4.3 E8, Table 8 | `B/no_partition.csv`, `B.log` | 2,589,940 B = 2.47 MiB |
| E8: 607 / 401 / 169 KiB / 600; 506 / 500; 907 / 1,001 / 421 KiB / 650 / 250; 200, 400, 300, 50, 250 | §4.3 E8, Table 8 | `B/partition_views.csv`, `B/partition_transfer.csv`, `B/partition_summary.csv`, `B/validation.json` | 173,193 B = 169.1 KiB; 430,713 B = 420.6 KiB |
| E13: 1,024 DATA (576 / 448); 1,027 records; 433,047 bytes; 44.6 → 832.1 ms; 422 bytes per record | §4.3 E13 | `C/*`, `C/audit/trial-*/` | `C_audit.csv`; 433,047 / 1,027 = 421.7 |
| 8 tests; 8 insertion orders; 7 mutations | §4.2 E6 | `crates/core/tests/round2_trust.rs`; `phase2/mutation_check/summary.*` | — |

Numbers that are unchanged from the corrected manuscript (E1–E7, the other
E9 sizes, E10, E11) keep their round-1 evidence. `claims.md` §A records
their round-2 status.

## C. Page-budget changes and review corrections (patch 05)

The technical batch gave 18 pages. The plan's page-budget order was
followed:

1. repeated prose;
2. paradigm comparisons (already removed in A11);
3. generic explanation;
4. superseded or duplicated figures and tables.

Result-bearing evidence was kept. No font, margin, spacing or equation was
changed.

| # | Change | Why it is not a substantive loss |
| --- | --- | --- |
| C1 | Removed old Figure 8 (E9/E11 plots, `fig-eval-replay-cost.tex`) | It plotted exactly the numbers of Tables 9 and 11, which remain. The text references were adjusted. |
| C2 | Removed old Table 5 (concept-to-module mapping) and the four-crate list; the crates are named in one sentence in §3 | Every module is still named in its own subsection. |
| C3 | Removed the "EQuack combines five elements" list | It repeated contribution 1 and the abstract. |
| C4 | Removed the "Gossip and anti-entropy" figure (`gossip-sync.drawio.pdf`) and replaced it with one sentence in §3.1 | Generic explanation of a mechanism that, by the paper's own statement, does not affect the replay result. It is not measured (E8 is in-process). **The author may want it back;** restoring it costs about 0.25 page. |
| C5 | §2: removed the paragraph that repeated the system model; shortened the §2.1 opening; shortened the Section 3 reading guide | The text is repeated in §2.2. |
| C6 | Removed the §3.6 sentence about gossip and parent fetching | Repeats §3.1. |
| C7 | Zookie aside shortened to one sentence (CAP phrase removed) | The comparison is kept. |
| C8 | Discussion: removed sentences repeating §3.3 and §4.4 (revocation timing, full-replay cost, configuration digest); merged the comparison-scope, legacy and prototype-scope paragraphs | Each point is stated in the cited section. |
| C9 | Conclusion second paragraph condensed | The same guarantees and limits are kept in shorter form. |
| C10 | Removed the stale roadmap sentence "performance benchmarks (E9–E11)" | It was wrong after E12 and E13 were added, and Table 5 gives the mapping. |
| C11 | New round-2 paragraphs (workload, configuration, E8, E12) tightened | No number or caveat was dropped (checked against §B). |
| C12 | Table 1 columns set ragged-right (`L{}` instead of `p{}`) | Readability; the content is unchanged. |

Five corrections found while checking the text against the evidence:

| # | Correction | Evidence |
| --- | --- | --- |
| R1 | "All experiments use … a deterministic environment (TZ=UTC, SOURCE_DATE_EPOCH=1)" was narrowed. Only the correctness traces set these variables; the E8, E12 and E13 workloads set every timestamp explicitly. | `tools/run_traces.sh` line 33 sets them; `tools/run_experiments.sh` does not; `bench_sync.rs` and `r2fixture` use explicit HLCs |
| R2 | E12 supports T1 and T3, not T2 (no delivery-order variation) | `bench_policy_replay` design |
| R3 | Setup RSS: "about 145 MB" → "about 141 MiB" | `rss_after_setup_kb` 144,500 KiB |
| R4 | "legacy … only for the DATA-only baselines" → "DATA-only logs". E1 is a correctness trace, not a baseline. | E1, E8 scenario 1 |
| R5 | "We reran E1–E8" → "E1–E7 and the first E8 scenario". The second scenario is new. Configuration digests **and the rule version** differ. | `claims.md` §A (E7 transcript shows `rules=equack-replay-v3`) |

## D. Not changed, deliberately

- All six remaining figures. The text of each figure PDF (via `pdftotext`)
  and of the overlay sources was searched for "compatib", "permissive",
  "authorization mode" and "legacy": no matches.
- E10 and E11 tables (not rerun; their definitions differ from the E12 RSS,
  which the text states).
- Bibliography content other than A27. Two items are left for the authors:
  - The Macaroons entry has no page numbers (BibTeX warning). They were not
    invented.
  - The Keyhive reference note still says "pre-alpha". This is unverified
    and is listed in the checklist.
- The recent preprints named in `contribution_assessment.md` (GUARDTs,
  Jacob–Stuber–Hartenstein) are **not cited**. This is an author decision.
- No STE-100 compliance is claimed. The new text was written in short,
  active sentences (STE-guided). Unchanged paragraphs got no wording-only
  pass.
- No declarations (D-002).

## E. Diagram restoration (patch 06, 2026-11-23; D-008)

Author request: reintroduce the diagrams removed in earlier stages and let
the diagrams replace text. Answers in `DECISIONS.md` D-008. Start
`equack.tex` `539ebf8a…`; end `0ea7e3be…` (snapshot
`snapshots/equack-r2-diagrams-17p.tex`), 17 pages; checks in
`checks/build-diagrams.txt`. `equack.bib`, diagrams and photographs are
unchanged. No number, claim or caveat was added or removed.

Figures (final numbering):

| Figure | Change | Source of the restored text |
| --- | --- | --- |
| 3, user-facing journey (`userFacingJourney-composite.pdf`) | Restored after Figure 2, with its caption and the Section 3 sentence "restates the same logic as a user-facing request-to-replay journey". | Removed in the round-1 16-page stage (step A); text from `revision/fgcs-16page/pre-compression/manuscript/equack.tex` |
| 5, gossip and anti-entropy (`gossip-sync.drawio.pdf`) | Restored in §3.1 with its caption. Placed after the set-union figure so that figures are numbered in the order of first citation. | Removed by §C4; text from `snapshots/equack-r2-content-18p.tex` |
| 4 and 8, set union and topological order | Kept (D-003 A withdrawn). | — |
| 6, permission epoch | Moved next to the paragraph that defines epochs and cited there, before the TrustView figure (now 7). | — |
| Not restored | E9/E11 replay-cost plot (author: leave out); key-rotation/confidentiality diagram (author: leave out, it contradicts the withdrawn confidentiality claim); the original throughput plot (hand-entered numbers without raw source, superseded in round 1). | — |

Text that a figure now carries (removed or shortened):

| # | Location | Removed or shortened | Carried by |
| --- | --- | --- | --- |
| D1 | §2.1 | Three-item list (partition-time divergence, out-of-order delivery, multi-authority conflicts) and "Figure 1 illustrates these challenges" → three short sentences that point to Controllers A, B and C | Figure 1 |
| D2 | §2.2 | "For example, an edge replica may accept a configuration update before it receives a revocation …" → "as Controller B does in Figure 1"; "Offline admission records the operation and its evidence" dropped | Figure 1 (Controller B); Figure 3 step 3; Introduction |
| D3 | §3 | Journey sentence added to the figure-overview sentence | — |
| D4 | §3.1 | "The DAG encodes happens-before relations … A fixed traversal order ensures every replica produces the same sequence" dropped; the "common point of confusion" paragraph (DAG vs. CRDT roles) → one sentence citing steps 6–7 of Figure 3; "Each operation carries a signed header with parent links, HLC timestamp, producer key, and typed payload" dropped; "Gossip advertises the heads … anti-entropy fetches missing parent chains" → "Gossip and anti-entropy (Figure 5)" | Figure 2; Figure 3 steps 2 and 6–7; formal header definition (§3.6); Figure 5 |
| D5 | §3.2 | "A matching REVOKE closes the epoch, and the validity window of the credential further limits it" and "Figure 6 renders the resulting permission window …" dropped; the definition now cites Figure 6 | Figure 6 and its caption |
| D6 | §3.2 | Credential-check steps (parse JWT, select issuer key, verify signature, check status bit, extract claims) dropped; the issuer-separation sentence moved into the TrustView paragraph, which now says the figure shows the check | Figure 7 |
| D7 | §3.6 | The two-event case analysis of the key order and "HLC is a deterministic tie-breaker over ready nodes, not a causality relation" → one sentence (ready events are concurrent; the smallest key is emitted) | Lexicographic key definition, Figure 8; §3.1 states the HLC/causality point. `\allowbreak` added in the implementation tuple (the D-003 note), no wording change |

Page effect: journey + gossip without cuts gave 17 pages with 63 text
lines on page 17; with D1–D7, 36 lines (biographies only). The 16-page
target was lifted by the author for this change (D-008).

## F. Figure overlay fix (2026-11-23; D-009)

Author question: why Figure 7 looks slightly clipped. Cause: the TeX
overlays that carry the corrected labels of Figures 1 and 7 covered the old
labels with filled rectangles. The old labels had already been redacted
from the images (2026-11-20), so the fills only painted over neighbouring
strokes. Details and hashes: `checks/build-figfix.txt`.

| Figure | Change | Effect |
| --- | --- | --- |
| 7 (`diagrams/vc-validation-trustview-composite.tex`) | Gray fill (111.5,1.3)–(208.5,21.2) deleted | Top border of the I1 chip restored |
| 1 (`diagrams/offline-enforecemnt-composite.tex`) | Green and red fills deleted | Borders of the two note boxes and the tails of "p" in their headings restored |
| 3 | None; its fill covers background only | — |

`equack.tex` is unchanged (`0ea7e3be…`). `equack.pdf` was rebuilt
(`82e70f39…`): same 17 pages, identical text and layout on every page.
No wording changed.

The author also supplied the draw.io source of Figure 7
(`revision_round2/Stored causality versus replay-derived authorization.drawio`).
Its header now reads "TrustView (final snapshot)", the wording of the
overlay. Once that source is exported to PDF, the export replaces the
Figure 7 composite: a one-line change of the `\includegraphics` path in
`equack.tex` (then patch 07).
