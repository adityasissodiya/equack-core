# Evidence map

This file links each result in the paper *EQuack: Offline Authorization Across Organizations with Trusted Authorities* to the test or benchmark that checks it and to the recorded output. It follows the paper: first Section 4, then the claims in other sections that a test or the code supports.

**How to read the tables**

- Tests are in `crates/core/tests/` and outputs are in `revision_jisa/evidence/jisa-round3-1/`, unless a row names another place. File names are links.
- Every EQuack result comes from one version of the source code, `decd1ebcaea246f022dea6ff12cdb4441987d708d446c261d82823d0c3daf55c`. The command `bash revision_jisa/tools/source_manifest.sh --id` prints this identifier for a checkout.
- A row without an output file rests on the code, on a design choice, or on an argument in the paper. The row says which.
- The README shows how to [run everything again](../README.md#reproduce-the-results) and lists the [names in the code](../README.md#names-in-the-code) that differ from the paper, such as `reference_v4` for the reference gate.

**Contents:** [Method](#section-41-method) · [Table 1](#table-1-results-by-property) · [Table 2 and Section 4.2](#section-42-and-table-2-security-results) · [Table 3 and Section 4.3](#section-43-and-table-3-replay-and-audit-costs) · [Limitations](#section-44-limitations) · [Other sections](#claims-in-sections-2-3-and-6) · [Appendices](#appendices) · [Checks that the paper does not cite](#recorded-checks-that-the-paper-does-not-cite)

## Section 4.1: Method

| The paper says | Checked by | Output |
|---|---|---|
| All cited EQuack tests and measurements ran on one version of the source code; only the p2panda-auth harness and the ECAC script lie outside it | [`run_round3.sh`] and [`run_round3_resume.sh`] list the runs. The source identifier was the same before and after them, and the last run of every step ended with exit code 0. A full disk stopped the test runs of 11 December 2026; all tests, the traces, and the mutation check then ran on 14 December with the same commands | [`run_round3.log`], [`source_manifest_v3.txt`] |
| We wrote down the expected decisions of the two-issuer experiment before the first run | The handwritten file [`expected.tsv`]. Its rows for the history `common+R1+G2+W3` were added after the other histories had run and before that history's own first run | – |
| The reference gate checks conditions 1, 3, 4, and 5 with fixed scopes and one window. It takes as given which keys' grants and REVOKEs count and which credentials are valid, ignores roles and cited credentials, and builds no TrustView | [`jisa_attacks.rs`]: `reference_v4` with its helpers `ancestors`, `facts`, `subject_scope`, and `key_tags`. It calls nothing from `policy.rs`, `replay.rs`, or `trustview.rs` | Code |
| The order-based variant decides concurrent cases by their positions in the replay order and is used only in tests | [`jisa_attacks.rs`]: `reference_v3` | Code |

## Table 1: Results by property

### Authority binding

| The paper says | Checked by | Output |
|---|---|---|
| Grants, re-grants, and REVOKEs by keys without the configured right (the subject, an outsider, another issuer's key, or a forged author) had no effect | [`fgcs_regressions.rs`]: `t3_regrant_requires_grant_right`, `forged_grant_signature_is_ignored`, `t4_revoke_requires_authenticated_authorized_author` | [`tests-jisa/fgcs_regressions_traces.log`] |
| No key without the trust right for an issuer could register an issuer key or change that issuer's status list, even with a self-issued credential that claims administrator rights | [`fgcs_regressions.rs`]: `t6_unauthorized_trust_registration_rejected`, `t5_status_lists_issuer_scoped_and_authenticated` | Same |
| A status list acted only on its own issuer's credentials | [`fgcs_regressions.rs`]: `t5_status_lists_issuer_scoped_and_authenticated` | Same |
| In a mutation check of the TrustView construction rules, each of seven mutants failed at least one of eight tests | The [mutation script] changes one rule in [`trustview.rs`] at a time and runs [`round2_trust.rs`]. Failed tests: M1 (last registration wins) `k1`; M2 (lowest complete version) `f1`, `s3`; M3 (earliest active key) `k2`; M4 (missing chunk means revoked) `s4`; M5 (first chunk kept) `s2`; M6 (conflicting digest accepted) `s1`; M7 (trust right not checked) `k1`. The unchanged code passes all eight | [`mutation/summary.tsv`], [`mutation/control.log`], and one log per mutant |

### Explicit grant required

| The paper says | Checked by | Output |
|---|---|---|
| A write that had not seen its grant was denied, though stamped after the grant; a later write that had seen it applied | [`jisa_attacks.rs`]: `writes_made_before_the_grant_was_seen_are_denied` | [`tests-jisa/jisa_attacks.log`] |
| A write stamped inside the credential window applied; one stamped after it was skipped | [`jisa_attacks.rs`]: `expiry_is_only_as_strong_as_author_clocks` (writes `E` and `LATE`) | Same |
| A credential with a missing status list, or with an entry beyond the published bits, still supported its grant | [`round2_trust.rs`]: `s4_missing_list_or_out_of_range_bit_is_not_revoked` | [`tests-maintenance/round2_trust.log`] |
| While a newer version lacked a part or failed its digest check, an older complete version that marked the credential as revoked stayed in effect | [`round2_trust.rs`]: `s3_highest_complete_valid_version_is_used` | Same |
| Design rule: a grant citing a credential of an unknown issuer covers no write | A design rule, not a test result. [`jisa_round3.rs`]: `trust_evidence_changes_verdicts_either_way` also shows it: without a registered issuer key the write is skipped, and with the key it applies | [`tests-round3/jisa_round3.log`], line 28 |

### Revocation safety

| The paper says | Checked by | Output |
|---|---|---|
| Twenty writes that a REVOKE had not seen, backdated to before it, were skipped; the three writes that it had seen kept their effect. The order-based variant applied all 20 | [`jisa_attacks.rs`]: `backdated_writes_after_revocation_are_removed` | [`tests-jisa/jisa_attacks.log`], line 92 |
| A re-grant stamped far in the future by a key with the grant right that had yet to see the REVOKE did not restore access; a re-grant that had seen the REVOKE did. The order-based variant let the future-dated re-grant restore access | [`jisa_attacks.rs`]: `concurrent_future_dated_regrant_does_not_reopen`. Related cases: [`fgcs_regressions.rs`]: `t1_concurrent_grant_revoke_revocation_wins`; [`vc_policy_tests.rs`]: `concurrent_fresh_regrant_does_not_override_revoke`, `causal_fresh_regrant_after_revoke_reopens` | [`tests-jisa/jisa_attacks.log`], [`tests-jisa/fgcs_regressions_traces.log`], [`tests-jisa/workspace.log`] |
| Table 2 repeats this case with the parties of the running example | [`jisa_maintenance.rs`], histories `common+R1+G2+W3` and `common+R1+G3+W4` | [`tests-maintenance/maintenance_observed.tsv`] |

### Agreement

| The paper says | Checked by | Output |
|---|---|---|
| Two policy logs with a REVOKE each gave one state digest in ten delivery orders | Traces E3 and E4: [`make_policy_logs`] writes the logs, and [`replay_permute`] replays each one in ten random orders. Replay skips the revoked subject's later writes: 500 of 1,000 writes in E3 and 20 of 120 in E4 | [`traces/e3_outcomes.txt`], [`traces/e4_outcomes.txt`] |
| The eight trust tests, each run in eight delivery orders, selected the same issuer key or status-list version in every order | [`round2_trust.rs`], all eight tests; `decisions_all_orders` and `trust_all_orders` insert each history in eight orders | [`tests-maintenance/round2_trust.log`] |
| Every tested replay path, including one naming a checkpoint, accounted for late evidence and matched full replay | [`fgcs_cli.rs`]: `k2_late_concurrent_revoke_through_cli`, `k4_late_status_evidence_through_cli` (command line, with and without `--from-checkpoint`). [`fgcs_regressions.rs`]: `t7_reconciliation_is_full_replay_through_every_public_path`, `t7_audit_paths_record_full_replay_decisions` (library) | [`tests-maintenance/fgcs_cli.log`], [`tests-jisa/fgcs_regressions_traces.log`] |
| A changed payload failed the identifier and signature checks | [`bench_adversarial.rs`], scenario `E19-sig-forgery`, and the unit test `op_id_stable_and_signature_valid_for_data` in [`op.rs`]: an event changed after signing fails `Op::verify`, which recomputes the identifier and checks the signature | [`experiments/D/adversarial.csv`], [`tests-jisa/workspace.log`] |

### Accountability

| The paper says | Checked by | Output |
|---|---|---|
| With a pinned head, chain verification rejected a bit flip, a deleted record, and two exchanged records | [`audit_chain.rs`]: `pinned_head_detects_bitflip`, `pinned_head_detects_deletion`, `pinned_head_detects_reorder` | [`tests-jisa/store_audit.log`] |
| The argument of Theorem 6 covers insertions | No test; Appendix A.1 | Analysis |
| Run-status verification distinguished stale, incomplete, and mismatched runs | [`audit_runs.rs`]: `record_verify_merge_stale_rerecord_verify`, `incomplete_trailing_run_is_reported`, `wrong_decisions_for_current_history_are_a_mismatch` | [`tests-jisa/store_audit.log`] |
| In the two-issuer experiment, a run recorded before the status change became stale but verified on retained inputs; a new run differed from it exactly in the decisions for W1 and W2 | [`jisa_maintenance_audit.rs`]: `issuer_status_change_makes_the_old_run_stale_and_the_new_run_verifiable` | [`tests-maintenance/maintenance_audit_observed.tsv`] |

## Section 4.2 and Table 2: Security results

The signed events, the configuration, and the expected decisions of the two-issuer experiment are in [`jisa_maintenance/`]. The files name the histories as follows.

| Row of Table 2 | History in the files |
|---|---|
| Common history | `common` |
| + R1, which has seen W1 but not W2 | `common+R1` |
| + R1; manufacturer's G3, which has seen R1; W4 | `common+R1+G3+W4` |
| + R1; manufacturer's G2, concurrent with R1; W3 | `common+R1+G2+W3` |
| + R1; G2 and W3; G3 and W4 (Figure 7) | `figure6` |
| + manufacturer's status version that marks C1 | `common+status` |

### The two withdrawals keep different work

| The paper says | Checked by | Output |
|---|---|---|
| The experiment uses the parties and rights of Figure 2 | [`jisa_maintenance.rs`]: `table1_configuration_grants_the_stated_rights` | [`tests-maintenance/jisa_maintenance.log`] |
| The common history and its continuations have the stated events and parents | [`jisa_maintenance.rs`]: `common_events_are_valid_and_shaped_as_specified`, `stored_fixtures_match_builder` | Same; [`labels.tsv`] lists every event with its parents |
| Each history was replayed in 18 insertion orders; every decision matched the expectation, and each history gave one state digest and one decision digest | [`jisa_maintenance.rs`]: `table1_maintenance_decisions_match_frozen_expectation` compares the decisions with [`expected.tsv`] in the original order, the reverse order, and 16 seeded shuffles | [`tests-maintenance/maintenance_observed.tsv`] |
| R1 kept W1 and removed W2; the status change removed both and kept Wc; G2 did not reopen access, and G3 did without the operator's approval | Same test, histories `common+R1`, `common+status`, `common+R1+G2+W3`, `common+R1+G3+W4`, and `figure6` | Same |
| After the status change, the first run was stale but verified on retained inputs, and a new run verified | [`jisa_maintenance_audit.rs`]: `issuer_status_change_makes_the_old_run_stale_and_the_new_run_verifiable` records and verifies the runs with the command-line tool | [`tests-maintenance/maintenance_audit_observed.tsv`] |

### The same trace in p2panda-auth and ECAC

The outputs of both comparisons are in `revision_jisa/evidence/jisa-round2-1/comparison/`. The [comparison README] summarizes all three systems.

| The paper says | Checked by | Output |
|---|---|---|
| A harness pinned to p2panda-auth 0.5.2 runs the trace in every dependency order, mapping grants to Add and REVOKEs to Remove operations of one group under the default resolver | [p2panda harness]; its README explains the mapping | [`p2panda_output.txt`] |
| For writes, it applies the rule of the design notes: a write counts if its author is a member at its dependencies (rule A1), unless an accepted removal of its author is concurrent with it (rule A2). It then matched EQuack on every write that it could represent; without the exception, W2 would have kept its effect | Same; the harness prints the results for A1 alone and for A1 and A2 together | [`p2panda_output.txt`], lines that start with `p2panda` |
| G2 has no equivalent input | Same; the library rejects G2 as an Add of a current member (`AlreadyAdded`) | [`p2panda_output.txt`], histories `common+R1+G2+W3` and `figure6` |
| We worked the trace through ECAC's Algorithm 2 by hand, checking every hash order, three assignments of permission levels, and both readings of a criterion on which its pseudo-code and prose differ | [ECAC walkthrough]; [`enumerate_algorithm2.py`] checks the walkthrough mechanically. It is not an ECAC implementation | [`ecac_enumeration.txt`] |
| Neither system has an input for a status change, and neither keeps a record that answers the last row of Table 2 | [ECAC walkthrough], Section 4, additions E2 and E3; [comparison README] | Analysis |

### The causal rule removes one source of timestamp sensitivity

| The paper says | Checked by | Output |
|---|---|---|
| 500 histories, each built with three timestamp assignments, gave the same decisions under all three (9,069 per assignment, 1,173 applied) and matched the reference gate; reassigning timestamps changed the order-based variant's decisions in 482 of them | [`jisa_attacks.rs`]: `random_histories_match_reference_and_ignore_timestamps_full`. `cargo test` skips this test unless `--include-ignored` is given; the suites `attacks` and `jisa` of `run_tests.sh` include it | [`tests-jisa/jisa_attacks.log`], line 98 |
| Each history has four setup events and 30 random writes, grants, and REVOKEs, some signed by keys without rights | [`jisa_attacks.rs`]: `build` adds the issuer key and three credentials; `random_shape` draws writes (60 %), grants (30 %), and REVOKEs (10 %). On average, a third of the grants and a fifth of the REVOKEs come from a key without rights | Code |
| The generator fixes the trust evidence and uses one role, no status list, and one credential window, [1,000, 10^12) ms, containing every timestamp. The experiment does not test expiry, status changes, or trust conflicts | [`jisa_attacks.rs`]: constants `NBF` and `EXP`, functions `build` and `random_histories` | Code |

### Reconciliation removes provisional writes at a cost

| The paper says | Checked by | Output |
|---|---|---|
| Three replicas in one process shared 200 writes. In a partition, the operator revoked U at one, another subject wrote 400 times at a second, and the isolated third provisionally applied 300 writes by U, 50 stamped before the REVOKE | [`bench_sync.rs`], scenario `partition_revoke` (described at the top of the file) | [`experiments/B/partition_views.csv`], stage `partition` |
| All replicas then applied only the other 600, with matching state and decision digests in all three delivery orders | Same | [`experiments/B/partition_views.csv`], stage `healed`; [`experiments/B/partition_summary.csv`] |

## Section 4.3 and Table 3: Replay and audit costs

In the file names, `dag8` stands for the paper's eight *branches*.

| The paper says | Checked by | Output |
|---|---|---|
| The policy workload has 23 control events, including a REVOKE and a status mark, and replay skips 43.75 % of its writes; the all-authorized workload has 20 control events, and every write applies | [`r2fixture/mod.rs`] describes both workloads. Before timing, [`bench_policy_replay.rs`] compares every decision with the expected one that the generator stored | [`experiments/summary/A_growth.csv`], columns `applied`, `skipped`, `skipped_percent` |
| Table 3: median time of full replay, growth, peak memory, and bytes per event | [`bench_policy_replay.rs`]: one untimed warm-up, then five trials. The timer covers one replay call on an event graph that is already loaded | [`experiments/summary/A_growth.csv`], columns `replay_ms_median`, `growth_vs_smallest`, `peak_rss_replay_kb_max`, `peak_rss_bytes_per_event`; the same values in [`experiments/summary/summary.md`] |
| Twenty times as many writes took 20.5 to 22.8 times as long, and every trial stayed within 7 % of its case's median | Largest difference from a median: 6.6 % (policy workload, branches, 200,000 writes) | [`experiments/summary/A_growth.csv`], columns `growth_vs_smallest`, `replay_ms_min`, `replay_ms_max` |
| The policy workload took about as long as the all-authorized one | 0.89 to 1.03 times its median at the same size and shape | [`experiments/summary/A_ratios.csv`] |
| All runs used one laptop (Intel Core i7-1355U), pinned to one thread of a performance core; the CPU frequency was not fixed | [`run_experiments.sh`] with [`experiments.conf`] | [`experiments/environment.txt`] |
| If a value stays concurrent while a long branch writes the field, replay time grows quadratically in the branch length | `AncestorIndex` in [`replay.rs`]. Its unit test `long_lived_concurrent_value` builds this case and checks the result, not the time | Code; analysis |
| Auditing raised the median replay time of a 1,024-write chain from 40.8 to 710.0 ms, and each run wrote about 423 KiB of records | [`bench_audit_cost.rs`]: five trials with auditing and five without. Each audited run wrote 1,027 records in 433,179 bytes | [`experiments/summary/C_audit.csv`] |
| Each record costs a signature, a disk synchronization, and an index rewrite | `append` in [`crates/store/src/audit.rs`] | Code |

## Section 4.4: Limitations

| The paper says | Checked by | Output |
|---|---|---|
| A status mark removes earlier work too, including writes that the operator has seen | [`jisa_attacks.rs`]: `status_revocation_removes_every_write_of_the_credential`; [`jisa_maintenance.rs`], history `common+status` | [`tests-jisa/jisa_attacks.log`], [`tests-maintenance/maintenance_observed.tsv`] |
| It carries neither a reason nor an effective date | `StatusListChunk` in [`op.rs`] holds only the issuer, list, version, chunk number, digest, and bytes | Code |
| A higher complete version that cleared the mark restored an earlier write | [`round2_trust.rs`]: `f1_final_status_snapshot_applies_to_earlier_positions` | [`tests-maintenance/round2_trust.log`] |
| A newer version that lacks a part leaves the older complete version in effect | [`round2_trust.rs`]: `s3_highest_complete_valid_version_is_used` | Same |
| The credential window bounds only the claimed time. In the expiry trace, a REVOKE issued at expiry removed a write that was backdated into the window and that it had not seen | [`jisa_attacks.rs`]: `expiry_is_only_as_strong_as_author_clocks`. The trace models claimed timestamps and event order, not signing times | [`tests-jisa/jisa_attacks.log`] |
| The same cutoff removes honest offline work from before expiry that the operator's replica had not received, and nothing bounds in real time how long such writes keep their provisional effect | Follows from condition 5 (Theorem 4). Nothing in the trace distinguishes an honest write from a backdated one | Analysis |
| With two concurrent registrations under one key identifier, swapping the authorized publisher's timestamps swapped the selected key | [`round2_trust.rs`]: `k1_first_accepted_issuer_key_registration_wins`, cases "A sorts first" and "B sorts first" | [`tests-maintenance/round2_trust.log`] |
| An untrusted subject's write in a registration's causal past can have the same effect | No test, as the paper says; Proposition 2 and Appendix B | Analysis |
| A retirement dated before nbf invalidates the credential, and one dated after leaves it valid | [`round2_trust.rs`]: `k3_issuer_key_revocation_timing` | [`tests-maintenance/round2_trust.log`] |
| The store admits every validly signed event, and events whose parents never arrive stay pending | `put_op_cbor` in [`crates/store/src/lib.rs`]; `Dag::insert` in [`dag.rs`] | Code |
| Audit verification covers only records up to a pinned head, and rechecking an earlier run needs inputs that the audit chain does not retain | `verify_against_head` in [`crates/store/src/audit.rs`]; the first record of a run (`RunStart` in [`crates/core/src/audit.rs`]) holds digests, not events. [`jisa_maintenance_audit.rs`] rechecks an old run with a separate copy of its inputs | [`tests-maintenance/maintenance_audit_observed.tsv`] |
| The measurements come from one laptop-class machine, and the partition experiment simulates transport in one process | [`bench_sync.rs`] (top of the file) | [`experiments/environment.txt`] |
| Gossip uses basic flooding; credential validation omits JSON-LD processing and selective disclosure | `build_gossipsub` in [`gossip.rs`]; [`vc.rs`] | Code |

## Claims in Sections 2, 3, and 6

| The paper says | Checked by | Output |
|---|---|---|
| 2.1: A grant names only the subject and the credential and takes its role, scope, and window from the credential | `Payload::Grant` in [`op.rs`]; `build_epochs_from_vc_index` in [`policy.rs`] | Code |
| 2.1: A field is in scope if it shares at least one tag with the credential's scope. All replicas load the same role and tag tables | `is_permitted_at_pos`, `role_perms`, and `tags_for` in [`policy.rs`]. The prototype's tables are fixed in the code | Code |
| 3.1: The prototype stamps new events from the device's clock and does not merge received timestamps into it | `Hlc::observed` in [`hlc.rs`] would merge them; only its own unit test calls it | Code |
| 3.1: A replica stores an event only if its identifier and signature verify | `put_op_cbor` in [`crates/store/src/lib.rs`] and `Op::verify` in [`op.rs`] | Code |
| 3.1: Events with missing parents stay outside replay until those parents arrive | Unit tests in [`dag.rs`]: `chain_parent_before_child_even_if_child_inserted_first`, `multi_parent_child_activates_only_after_all_parents_arrive` | [`tests-jisa/workspace.log`] |
| 3.1, Algorithm 1: Every replica processes the events in the same replay order | `Dag::topo_sort` in [`dag.rs`]; [`topo_prop.rs`]: `topo_is_deterministic_across_insertion_orders`, `topo_determinism_concurrent_diamond_100_shuffles`; [`prop_topo.rs`]: `topo_never_violates_parents` | [`tests-jisa/workspace.log`], [`tests-jisa/prop_topo.log`] |
| 3.2 and 6: The manufacturer's status mark removes W1 and W2, which applied in the common history, and keeps Wc | [`jisa_maintenance.rs`], histories `common` and `common+status` | [`tests-maintenance/maintenance_observed.tsv`] |
| 3.3: A REVOKE overrides grants of any issuer and acts on a grant's whole scope, including tags that it does not name | [`round2_mode.rs`]: `p1_policy_histories_are_unchanged_by_the_mode`, second history: a REVOKE that names *hv* overrides grants of two issuers, and a *mech* write is skipped | [`tests-jisa/workspace.log`] |
| 3.3: A re-grant that has seen the REVOKE and cites the same credential reopens the whole scope | [`jisa_round3.rs`]: `regrant_after_partial_revoke_restores_every_tag` | [`tests-round3/jisa_round3.log`], lines 19–25 |
| 3.4: Replay never resumes from a checkpoint | [`fgcs_cli.rs`] and `t7_reconciliation_is_full_replay_through_every_public_path`, as under *Agreement* above | [`tests-maintenance/fgcs_cli.log`] |
| 6: A write computed from a skipped write's provisional value still applies, as a test confirmed | [`jisa_round3.rs`]: `dependent_write_after_skipped_write_applies` | [`tests-round3/jisa_round3.log`], lines 6–10 |
| 6: A device should report writes that it applied and replay skips; causal stability cannot finalize decisions; an owner veto would be needed to keep reopening with the operator | Suggestions and arguments; not implemented | Analysis |

## Appendices

Appendix A.1 says that randomized tests check each result beyond the definitions. All of them are in [`jisa_round3.rs`] with output in [`tests-round3/jisa_round3.log`]. They draw new random cases on every run and print the seed of a failing case.

| Result | Test |
|---|---|
| Lemma 1 (new events do not reorder old ones) | Every `growth_…` test below checks it (`projected_order`) |
| Proposition 1 (what can change a verdict) | `growth_data_and_grant_change_no_verdict`, `growth_revoke_only_skips`, `growth_late_credential_only_applies`: 32 random histories each. `growth_properties_are_exercised` shows that the cases occur: with 20 fixed seeds, new DATA and GRANT events changed 0 of 250 verdicts, new REVOKEs 6 of 222, and new CRED events 13 of 337 (lines 14–16). `trust_evidence_changes_verdicts_either_way` covers TRUST events (line 28) |
| Proposition 2 (TrustView and replay order) | `trustview_does_not_depend_on_the_order`: without conflicts, 24 random trust histories give one TrustView in eight orders each. `trustview_conflicts_depend_on_the_order`: each kind of conflict changes the TrustView (lines 30–32). `trustview_order_changes_only_conflicting_entries`: entries with a conflict differed in 138 of 192 orders and other entries in none (line 35) |
| Proposition 3 (what a revoked subject can still cause); also Section 2.3, *Revocation safety* | `revoked_subject_causes_nothing_outside_the_revoke_past`: 32 random cases in which the revoked subject adds events with random timestamps and parents |
| Theorem 5 (conditional timestamp independence) | The 500 histories of Section 4.2 check the prototype within the theorem's conditions |
| Theorems 1–4 and 6 | They follow from the definitions, as the paper says; *Agreement*, *Explicit grant required*, *Revocation safety*, and *Accountability* above test the prototype |

The rules of Appendix B are in [`trustview.rs`] (`build_from_dag`, `select_key`). [`round2_trust.rs`] tests them, with output in [`tests-maintenance/round2_trust.log`].

| Rule of Appendix B | Test |
|---|---|
| 1. The first accepted registration of a key identifier wins | `k1_first_accepted_issuer_key_registration_wins` |
| 1. A retirement counts only if it follows the registration; a key is active only within its bounds | `k3_issuer_key_revocation_timing`, `k2_key_selection_with_and_without_kid` |
| 2. Replay selects the named key, or else the active key with the latest activation time | `k2_key_selection_with_and_without_kid` |
| 3. The first accepted chunk of a version fixes its digest | `s1_first_accepted_chunk_fixes_the_version_digest` |
| 3. A later chunk with the same digest replaces an earlier one at its index | `s2_later_same_digest_chunk_replaces_the_index` |
| 3. Replay uses the highest complete version | `s3_highest_complete_valid_version_is_used` |
| A credential without usable status evidence counts as not revoked (Section 3.2) | `s4_missing_list_or_out_of_range_bit_is_not_revoked` |
| Status evidence also applies to writes that precede it (Section 3.2) | `f1_final_status_snapshot_applies_to_earlier_positions` |

## Recorded checks that the paper does not cite

| Check | Made by | Output |
|---|---|---|
| Configuration variants of trace E3: with an empty configuration all 1,000 writes are skipped, and without the revoke right all apply | [`replay_permute`] | [`traces/e3_outcomes_empty_config.txt`], [`traces/e3_outcomes_norevoke_config.txt`] |
| A log of 10,000 DATA events by eight authors gives one state digest in 100 delivery orders (`legacy-compat` mode) | [`replay_permute`] | [`traces/e1_convergence.txt`] |
| A stored log gives the state digest that is fixed in the test | [`cross_platform_determinism.rs`] | [`traces/e2_fixture_test.txt`] |
| The complete audit cycle on the command line: record, verify, stale after a late REVOKE, record again, detect a changed record | [`audit_lifecycle.sh`] | [`traces/e7_audit_lifecycle.txt`] |
| A duplicate event is applied once | [`bench_adversarial.rs`], scenario `E19-duplicate-opid` | [`experiments/D/adversarial.csv`] |
| The bounded ancestor search of the CRDT step gives the same results as a simple search | Unit tests in [`replay.rs`]: `ancestor_index_matches_reference`, `replay_matches_reference` | [`tests-round3/replay_ancestor_unit.log`] |

[`run_round3.sh`]: evidence/jisa-round3-1/run_round3.sh
[`run_round3_resume.sh`]: evidence/jisa-round3-1/run_round3_resume.sh
[`run_round3.log`]: evidence/jisa-round3-1/run_round3.log
[`source_manifest_v3.txt`]: evidence/jisa-round3-1/source_manifest_v3.txt
[`tests-jisa/jisa_attacks.log`]: evidence/jisa-round3-1/tests-jisa/jisa_attacks.log
[`tests-jisa/fgcs_regressions_traces.log`]: evidence/jisa-round3-1/tests-jisa/fgcs_regressions_traces.log
[`tests-jisa/workspace.log`]: evidence/jisa-round3-1/tests-jisa/workspace.log
[`tests-jisa/store_audit.log`]: evidence/jisa-round3-1/tests-jisa/store_audit.log
[`tests-jisa/prop_topo.log`]: evidence/jisa-round3-1/tests-jisa/prop_topo.log
[`tests-maintenance/round2_trust.log`]: evidence/jisa-round3-1/tests-maintenance/round2_trust.log
[`tests-maintenance/fgcs_cli.log`]: evidence/jisa-round3-1/tests-maintenance/fgcs_cli.log
[`tests-maintenance/jisa_maintenance.log`]: evidence/jisa-round3-1/tests-maintenance/jisa_maintenance.log
[`tests-maintenance/maintenance_observed.tsv`]: evidence/jisa-round3-1/tests-maintenance/maintenance_observed.tsv
[`tests-maintenance/maintenance_audit_observed.tsv`]: evidence/jisa-round3-1/tests-maintenance/maintenance_audit_observed.tsv
[`tests-round3/jisa_round3.log`]: evidence/jisa-round3-1/tests-round3/jisa_round3.log
[`tests-round3/replay_ancestor_unit.log`]: evidence/jisa-round3-1/tests-round3/replay_ancestor_unit.log
[`mutation/summary.tsv`]: evidence/jisa-round3-1/mutation/summary.tsv
[`mutation/control.log`]: evidence/jisa-round3-1/mutation/control.log
[`traces/e1_convergence.txt`]: evidence/jisa-round3-1/traces/e1_convergence.txt
[`traces/e2_fixture_test.txt`]: evidence/jisa-round3-1/traces/e2_fixture_test.txt
[`traces/e3_outcomes.txt`]: evidence/jisa-round3-1/traces/e3_outcomes.txt
[`traces/e3_outcomes_empty_config.txt`]: evidence/jisa-round3-1/traces/e3_outcomes_empty_config.txt
[`traces/e3_outcomes_norevoke_config.txt`]: evidence/jisa-round3-1/traces/e3_outcomes_norevoke_config.txt
[`traces/e4_outcomes.txt`]: evidence/jisa-round3-1/traces/e4_outcomes.txt
[`traces/e7_audit_lifecycle.txt`]: evidence/jisa-round3-1/traces/e7_audit_lifecycle.txt
[`experiments/environment.txt`]: evidence/jisa-round3-1/experiments/environment.txt
[`experiments/B/partition_views.csv`]: evidence/jisa-round3-1/experiments/B/partition_views.csv
[`experiments/B/partition_summary.csv`]: evidence/jisa-round3-1/experiments/B/partition_summary.csv
[`experiments/D/adversarial.csv`]: evidence/jisa-round3-1/experiments/D/adversarial.csv
[`experiments/summary/A_growth.csv`]: evidence/jisa-round3-1/experiments/summary/A_growth.csv
[`experiments/summary/A_ratios.csv`]: evidence/jisa-round3-1/experiments/summary/A_ratios.csv
[`experiments/summary/C_audit.csv`]: evidence/jisa-round3-1/experiments/summary/C_audit.csv
[`experiments/summary/summary.md`]: evidence/jisa-round3-1/experiments/summary/summary.md
[`p2panda_output.txt`]: evidence/jisa-round2-1/comparison/p2panda_output.txt
[`ecac_enumeration.txt`]: evidence/jisa-round2-1/comparison/ecac_enumeration.txt
[`jisa_attacks.rs`]: ../crates/core/tests/jisa_attacks.rs
[`fgcs_regressions.rs`]: ../crates/core/tests/fgcs_regressions.rs
[`round2_trust.rs`]: ../crates/core/tests/round2_trust.rs
[`round2_mode.rs`]: ../crates/core/tests/round2_mode.rs
[`jisa_round3.rs`]: ../crates/core/tests/jisa_round3.rs
[`jisa_maintenance.rs`]: ../crates/core/tests/jisa_maintenance.rs
[`vc_policy_tests.rs`]: ../crates/core/tests/vc_policy_tests.rs
[`topo_prop.rs`]: ../crates/core/tests/topo_prop.rs
[`cross_platform_determinism.rs`]: ../crates/core/tests/cross_platform_determinism.rs
[`jisa_maintenance_audit.rs`]: ../crates/cli/tests/jisa_maintenance_audit.rs
[`fgcs_cli.rs`]: ../crates/cli/tests/fgcs_cli.rs
[`audit_chain.rs`]: ../crates/store/tests/audit_chain.rs
[`audit_runs.rs`]: ../crates/store/tests/audit_runs.rs
[`prop_topo.rs`]: ../crates/store/tests/prop_topo.rs
[`jisa_maintenance/`]: ../crates/cli/tests/fixtures/jisa_maintenance/
[`expected.tsv`]: ../crates/cli/tests/fixtures/jisa_maintenance/expected.tsv
[`labels.tsv`]: ../crates/cli/tests/fixtures/jisa_maintenance/labels.tsv
[`op.rs`]: ../crates/core/src/op.rs
[`hlc.rs`]: ../crates/core/src/hlc.rs
[`dag.rs`]: ../crates/core/src/dag.rs
[`policy.rs`]: ../crates/core/src/policy.rs
[`replay.rs`]: ../crates/core/src/replay.rs
[`trustview.rs`]: ../crates/core/src/trustview.rs
[`vc.rs`]: ../crates/core/src/vc.rs
[`crates/core/src/audit.rs`]: ../crates/core/src/audit.rs
[`crates/store/src/audit.rs`]: ../crates/store/src/audit.rs
[`crates/store/src/lib.rs`]: ../crates/store/src/lib.rs
[`gossip.rs`]: ../crates/net/src/gossip.rs
[`bench_sync.rs`]: ../crates/core/src/bin/bench_sync.rs
[`bench_adversarial.rs`]: ../crates/core/src/bin/bench_adversarial.rs
[`bench_policy_replay.rs`]: ../crates/core/src/bin/bench_policy_replay.rs
[`r2fixture/mod.rs`]: ../crates/core/src/bin/r2fixture/mod.rs
[`bench_audit_cost.rs`]: ../crates/store/src/bin/bench_audit_cost.rs
[`make_policy_logs`]: ../experiments/make_policy_logs/src/main.rs
[`replay_permute`]: ../experiments/replay_permute/src/main.rs
[`run_experiments.sh`]: tools/run_experiments.sh
[`experiments.conf`]: tools/experiments.conf
[mutation script]: tools/mutation_check_trust.sh
[`audit_lifecycle.sh`]: ../revision/evidence/phase3/audit_lifecycle.sh
[comparison README]: comparison/README.md
[p2panda harness]: comparison/p2panda/README.md
[ECAC walkthrough]: comparison/ecac/WALKTHROUGH.md
[`enumerate_algorithm2.py`]: comparison/ecac/enumerate_algorithm2.py
