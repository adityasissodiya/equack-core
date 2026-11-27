# EQuack replay and trust semantics (round 2)

This file states the authorization semantics that the code implements after
round-2 Phase 1, and the existing trust-conflict rules that Phase 2 tests
without changing. Every rule names the code that implements it and the test
that exercises it. Expected test values follow from the rules below, not from
recorded program output.

Code references are to the working tree on branch `revision-round2`.

## 1. Authorization mode contract (Phase 1)

The pinned control-plane configuration (`AuthorityConfig`,
`crates/core/src/authority.rs`) has two parts: the control rights of each
key, and the authorization mode.

| Mode | How it is selected | DATA gate |
| --- | --- | --- |
| `enforced` | Default: `AuthorityConfig::empty()`, `Default`, a file without `mode`, `mode = "enforced"`, no file at all in the CLI | Every validly signed DATA event must pass the credential gate (Section 2), whether or not the history contains GRANT/REVOKE events. Without an accepted GRANT there is no epoch, so no DATA event applies. |
| `legacy-compat` | Only explicitly: `mode = "legacy-compat"` in the file, or `AuthorityConfig::legacy_compat()` / `.with_mode(AuthorizationMode::LegacyCompat)` | The rule of replay rules v1/v2: if the history has no raw `Grant` or `Revoke` payload (checked before any signature or rights check), every validly signed DATA event applies. Otherwise the gate is evaluated as in `enforced`. |

- Any other `mode` value, including a different spelling or case, makes the
  file invalid (`AuthorityError::BadMode`). The CLI then refuses to replay.
- `legacy-compat` is **outside the credential-enforcement guarantee**. It
  exists for CRDT-only tests and for the DATA-only performance baseline.
  Every migrated caller is listed in Section 7.
- Unconfigured control events cannot open or close epochs in either mode.
  In `enforced` mode they cannot switch the gate on or off, because the gate
  is always on. In `legacy-compat` mode, a raw GRANT/REVOKE, even an
  unauthorized one, still switches the history from "apply all" to "gated".
  This is the earlier behaviour, kept unchanged, and it can only cause more
  denial.
- Digest and audit binding. `AuthorityConfig::digest` uses the domain
  `ECAC_AUTHORITY_V2` (previously `V1`). It now covers the length-prefixed
  mode label and then the rights. `REPLAY_RULES_VERSION` is
  `equack-replay-v3` (previously `v2`). `RunStart.authority_digest` therefore
  binds the mode without a new audit record format. An audit run recorded
  under the other mode, under the V1 digest or under rules v2 is reported as
  **stale** (`audit-verify-full` exit 2), never as verified. This holds even
  when both modes produce the same decisions and the same final state.
- Where the mode is reported:
  - Every CLI replay path prints `authority: mode=<m> source=<s>
    digest=<hex>` on stderr, and a warning when `legacy-compat` is selected.
  - `audit-record` and `audit-verify-full` print `mode=<m>` on stdout.
  - `trust-dump` JSON contains `authority_mode`.
  - `equack_node` prints the mode at start-up.
  - The HTTP server (`--features serve`) uses the same loader as the CLI
    and prints the same stderr line at every replay. This feature does not
    build in this repository, because its UI assets
    (`crates/cli/src/server/ui/`) are neither tracked nor present. That
    limitation predates this revision, and the server code was not changed
    further.
  - `ecac-cli bench` prints `authorization mode=legacy-compat`.
  - `replay_permute` prints `authority mode: <m>`.

Tests: `crates/core/tests/round2_mode.rs`, the `authority::tests` unit tests
(`mode_defaults_to_enforced_and_is_bound_into_the_digest`,
`toml_mode_is_optional_explicit_and_validated`, `digest_layout_is_pinned`),
`crates/store/tests/round2_audit_mode.rs` and
`crates/cli/tests/round2_cli_mode.rs`.

Before the fix, one signed DATA event without any grant was applied under the
empty configuration. Adding an unconfigured GRANT or REVOKE switched it to
denied. The regression output on the unmodified code is in
`evidence/phase1/prefix_regression_on_unmodified_code.log` (exit 101).

### API and behaviour consequences

- `replay_full`, `replay_full_inband`, `replay_full_with_audit` and the
  deprecated `apply_incremental*` wrappers keep their signatures. They use the
  empty configuration, which now enforces. A DATA-only history therefore
  yields an empty state where it used to apply every signed write. The
  wrappers still perform a full replay and ignore any checkpointed state.
- `AuthorityConfig` has a new private field. `AuthorityError` has a new
  variant `BadMode`, so an exhaustive `match` outside the crate must add an
  arm. `AUTHORITY_DIGEST_DOMAIN` and `REPLAY_RULES_VERSION` have new values.
- `to_toml_string` always writes `mode = "..."`. Files without `mode` keep
  their rights and select `enforced`.
- Several CLI output lines changed: `mode=` was added, and `trust-dump`
  gained a JSON key. The `authority digest:` line of `replay_permute` is
  unchanged.

## 2. Replay and gate rules (preserved)

These rules are unchanged by round 2. The plan's "Scope and preserved
behavior" section requires them to be kept.

1. **Canonical order.** Kahn topological order over the activated DAG. Ties
   are broken by `(HLC, op_id)`. The TrustView, the credential index and the
   epochs are built over this same order with the same pinned configuration.
   Replay always starts from the initial state.
2. **Credential index.** Each CREDENTIAL event's JWT is verified against
   the final TrustView (Section 3). The whole history is indexed before any
   epoch is built, so a GRANT finds its credential even if the CREDENTIAL
   event sorts after it. The JWT is issuer-signed and anyone may publish one,
   so the outer signature of a CREDENTIAL event is not checked
   (`policy::build_auth_epochs_with_trustview`).
3. **GRANT** (`policy::build_epochs_from_vc_index`). The event must have a
   valid signature. Its author must hold `grant_for` for the credential's
   verified issuer (or `"*"`). Its `subject_pk` must equal the credential
   subject. It opens an epoch `(subject, role, scope)` at the GRANT's
   position, with time window `[nbf, exp)` from the credential.
4. **REVOKE.** The event must have a valid signature and its author must
   hold `revoke = true`. At the REVOKE's position it closes **every open
   epoch** of the same `(subject, role)` whose scope intersects the revoke
   scope, whatever issuer's credential opened it. Each closed epoch is
   closed whole.
5. **DATA gate.** A validly signed DATA event applies if and only if some
   epoch of its author meets all four conditions:
   - its role permits the action (only `editor` permits `SetField`,
     `SetAdd` and `SetRem`);
   - its scope intersects the resource tags from `policy::tags_for`;
   - the event's position lies in `[start_pos, end_pos)`;
   - the event's HLC lies in `[nbf, exp)`.

   Otherwise the event is skipped and recorded with a reason.
6. **Concurrency.** For concurrent events the canonical order decides.
   - A DATA event concurrent with a REVOKE applies if it sorts before the
     REVOKE.
   - A GRANT concurrent with a REVOKE reopens access if it sorts after the
     REVOKE.
   - Revocations get no precedence over concurrent events.
   - A DATA event causally after a REVOKE always sorts after it.

## 3. Trust-conflict rules (existing behaviour, specified and tested)

TRUST events are `IssuerKey`, `IssuerKeyRevoke` and `StatusListChunk`. One
is accepted only if its signature verifies and its author holds `trust_for`
for the named issuer (`trustview.rs`, `TrustView::build_from_dag`). Rejected
TRUST events are counted in `rejected_trust_ops` and have no other effect.

The TrustView is built once over the complete activated event set. It is a
**final snapshot**, not a per-position view.

Tests are in `crates/core/tests/round2_trust.rs`. Every history is replayed
in 8 insertion orders of the same activated event set: identity, reverse,
and 6 pseudo-random permutations. The tests check the selected evidence (key
bytes, revocation time, exposed list version and chunk) and every DATA
decision, not only a digest.

| Id | Rule | Code | Test |
| --- | --- | --- | --- |
| K1 | For one `(issuer, key_id)`, the first accepted `IssuerKey` in canonical order wins. A later one with a different algorithm, key or window is ignored, and a later identical one changes nothing. A rejected (unauthorized) registration does not count as "first". | `trustview.rs` (IssuerKey arm) | `k1_first_accepted_issuer_key_registration_wins` |
| K2 | A credential with `kid` uses exactly that key, and the key must be active at the credential's `nbf`. Without `kid`, the active key with the highest `(activated_at_ms, key_id)` at `nbf` is used, so a tie goes to the larger `key_id`. Activation time is `max(valid_from_ms, HLC of the IssuerKey event)`. A key is active in `[activated_at_ms, valid_until_ms)` and before any recorded revocation time. | `TrustView::select_key`, `IssuerKeyRecord::is_active_at`, `vc::verify_vc_with_trustview` | `k2_key_selection_with_and_without_kid` (7 cases, including the tie and a key activated after `nbf`) |
| K3 | `IssuerKeyRevoke` updates only an **already processed** registration. If several revocations apply, the earliest revoke HLC is kept. The key is inactive from the revoke event's HLC onward, and the check is made at the credential's `nbf`. So a key revoked after `nbf` does not invalidate the credential. **Edge case:** a revocation that sorts before the registration finds nothing to update and has no effect, for example a concurrent revocation with an earlier HLC. Changing this would change preserved semantics and needs an author decision. It is disclosed here, not changed. | `trustview.rs` (IssuerKeyRevoke arm) | `k3_issuer_key_revocation_timing` |
| S1 | For one `(issuer, list_id, version)`, the first accepted chunk fixes the advertised bitset digest. A chunk advertising a different digest is ignored. | `trustview.rs` (StatusListChunk arm) | `s1_first_accepted_chunk_fixes_the_version_digest` |
| S2 | A later accepted chunk with the same advertised digest **replaces** the chunk at the same index. A version is exposed only if its chunks are contiguous from 0 and the SHA-256 of their concatenation equals the advertised digest. So a later bad chunk can hide an earlier valid version, and a later good chunk can repair a bad one. | `StatusList::digest_matches` | `s2_later_same_digest_chunk_replaces_the_index` |
| S3 | Per `(issuer, list_id)`, the **highest** complete, digest-valid version is exposed. An incomplete or invalid newer version leaves an older complete version in use. A newer complete version that clears the bit restores validity. | `TrustView::build_from_dag` (collapse step) | `s3_highest_complete_valid_version_is_used` |
| S4 | A missing list, a missing chunk, or an out-of-range bit means **not revoked** (availability-biased). Lists are keyed by `(issuer, list_id)`, and a credential is checked only against its own issuer's list. | `TrustView::is_revoked` | `s4_missing_list_or_out_of_range_bit_is_not_revoked` |
| F1 | Final snapshot: status evidence that sorts after a DATA event still decides that event. A revoking version published after the write denies the write, and a later clearing version restores it. | `replay.rs` (one TrustView per replay) | `f1_final_status_snapshot_applies_to_earlier_positions` |

Additional observation, not changed: the status index from the credential is
converted with `as u32`. An index of 2^32 or more therefore wraps to a lower
bit, where an exact reading would treat it as out of range. The index is
signed by the issuer, and the wrap can only add denials.

These rules make conflicting trust evidence deterministic. They do not make
it correct. Conflicts can only come from a key that holds `trust_for` for
that issuer, that is, the issuer's own publisher or a compromised key. Another
issuer cannot create them.

## 4. Who may do what: example authority configuration

The configuration below is for a maintenance setting with an equipment
vendor, a site operator and a service contractor. It shows the intended
application powers and their trade-offs. Rights are static and identical on
every replica, and the configuration digest is recorded in every audit run.

```toml
mode = "enforced"

[[principal]]                       # vendor (OEM) control key
name = "vendor"
pk = "<vendor control key>"
trust_for = ["vendor"]              # its own issuer keys and status lists
grant_for = ["vendor"]              # may grant credentials it issued
revoke = false

[[principal]]                       # site operator
name = "operator"
pk = "<operator key>"
grant_for = ["vendor", "contractor"]
revoke = true                       # the only REVOKE right

[[principal]]                       # service contractor control key
name = "contractor"
pk = "<contractor control key>"
trust_for = ["contractor"]          # its own issuer keys and status lists
revoke = false
```

| Party | Can | Cannot |
| --- | --- | --- |
| Vendor | Register and revoke its own issuer keys. Publish its own status lists, which suspends or clears its credentials everywhere in the history (final snapshot). Grant its own credentials. | Grant contractor credentials. Emit REVOKE. Publish trust evidence for another issuer. Change the configuration. |
| Operator | Grant credentials of either issuer. Revoke any subject's epochs, including epochs opened from vendor credentials. | Publish issuer keys or status lists. Make a credential valid that its issuer's evidence rejects. |
| Contractor | Register its keys and publish its status lists. | Grant its own credentials (the operator must grant them). Revoke. |
| Technician (credential holder) | Write DATA inside its epochs, as the role/tag table allows. | Any control action. Holding a credential gives no right to grant or revoke. |

Trade-offs that follow from the preserved rules:

- **Two revocation instruments with different timing.**
  - An issuer's status list is *retroactive within the replayed history*:
    the final snapshot applies to every position, including DATA written
    before the status change (F1).
  - The operator's REVOKE is *positional*: it denies only DATA that sorts
    after it.
  - A vendor that wants to stop a technician immediately, but not erase
    earlier writes, has to ask the operator.
- **Collateral denial from whole-epoch revocation.** A REVOKE closes the
  whole epoch, not only the revoked tags.
  - Example: a technician holds an epoch with scope `[hv, mech]`, and the
    operator revokes `[hv]`. Later `mech` writes are denied too, although
    `mech` was not revoked.
  - The fix is a new GRANT, with a credential for the remaining scope.
- **Re-grant reopens access.** An authorized GRANT that sorts after a REVOKE
  opens a new epoch. This is intended, for example after a suspension ends.
  It also means that a concurrent GRANT sorting after a REVOKE can undo the
  REVOKE's effect for later DATA (Section 2, rule 6). Operators who need
  revocation to take precedence must coordinate. Strong concurrent removal is
  out of scope.
- **Cross-issuer reach of REVOKE.** The revoke right is global. The operator
  can close an epoch opened from a vendor credential without the vendor's
  involvement, and the vendor cannot revoke at all. This is a deliberate
  single authorization scope, not per-issuer revocation.
- **Static configuration.** Adding a contractor or rotating a control key
  means distributing a new configuration out of band. Every replica then
  replays under the new digest, and older audit runs become stale.

## 5. Preserved limitations

- No Byzantine tolerance. The design does not handle equivocation,
  withholding, or keys that backdate HLCs. A subject that keeps its key and
  backdates writes inside its credential window is not detected.
- Concurrent revocation has no precedence (see rule 6). There is no strong
  removal and no rollback of concurrent actions.
- One static role/tag table (`policy::tags_for`, `role_perms`). There is no
  general policy engine and no dynamic governance of the configuration.
- The TrustView is a final snapshot, not a historical per-position view
  (F1). The K3 edge case: a key revocation sorting before its registration
  has no effect.
- Status evidence is availability-biased: missing or incomplete means "not
  revoked" (S4).
- No checkpoint resumption and no log compaction. Every replay is a full
  replay.
- The encryption/read path (`project_field_for_subject`, KeyGrant) is
  experimental and outside the security claims. It gates only encrypted
  values. Plaintext values come from the write replay under the configured
  mode, so it adds no bypass of the DATA gate.
- `legacy-compat` is outside the credential-enforcement guarantee.

## 6. Relation to ECAC

This section uses only what the repository's audit report records about
Jacob and Hartenstein's ECAC (CODASPY 2025). According to that report, ECAC
defines:

- a causal storage order;
- a deterministic total execution order with lexicographic tie-breaking;
- "topological authorization";
- rollback of actions that are concurrent with a revocation;
- revocations that can be prioritized.

The authors should check these points against the paper before relying on
them in the manuscript.

EQuack implements the execution side:

- a deterministic total order (topological, ties by `(HLC, op_id)`);
- authorization of each DATA event at its position in that order.

EQuack does not implement the following:

- **Storage-level authorization.** The store (`Store::put_op_cbor`)
  admits any event whose op id and signature verify. It does not check the
  author's rights, and it stores events whose parents are still missing.
  The replay order only contains events whose parents are present. An event
  from a key with no right is stored and replicated, and replay then skips
  it.
- Rollback of concurrent actions, or prioritized revocation.
- The Byzantine setting in which ECAC is formalized.

No formal conformance to the ECAC model is claimed or proved here.
Deterministic replay alone does not establish it. The manuscript should
therefore describe EQuack as **ECAC-inspired**, or as applying ECAC's
deterministic-execution and topological-authorization idea to
credential-based multi-issuer authorization. It should state the three
missing elements above. Its "ECAC instantiation" wording should be
qualified accordingly (Phase 6).

## 7. Callers migrated to the explicit legacy mode

Only genuine CRDT-only or DATA-only-baseline callers were migrated.
Authorization tests were not migrated. They use explicit rights, and their
expected outcomes are unchanged.

| Caller | Why it has no grants | Now uses |
| --- | --- | --- |
| `crates/core/tests/replay_prop.rs` | CRDT convergence over random DATA-only histories | `legacy_compat()` for convergence. The deprecated path is still compared with `replay_full` (enforced). |
| `crates/core/tests/replay_split_prop.rs` | Checkpoint-split parity over DATA-only histories | The legacy checkpoint is non-empty. The deprecated path still equals `replay_full` (enforced) and ignores the checkpoint. |
| `crates/cli/tests/replay_parity.rs` | DATA-only hb-chain | Legacy checkpoint state. The deprecated path still equals `replay_full`. |
| `crates/cli/tests/e2e.rs` | CLI CRDT scenarios, where `project` must show values | A legacy `ECAC_AUTHORITY` file |
| `crates/store/tests/prop_topo.rs` | Store vs memory replay parity | `legacy_compat()`, plus an assertion that the state is non-empty |
| `crates/store/tests/audit_runs.rs` | Audit-run framing tests on a DATA-only chain | `legacy_compat()`. Default-mode framing is covered by `round2_audit_mode.rs`. |
| `crates/core/src/bin/bench_replay.rs`, `bench_memory.rs`, `bench_profile.rs`; `crates/store/src/bin/bench_storage.rs`; `crates/cli/src/bench.rs` | DATA-only performance baseline | `legacy_compat()`. `bench` prints the mode. |
| `crates/core/src/bin/bench_sync.rs` scenario 1 | DATA-only partition demo | `legacy_compat()`. Scenario 2 is reworked in Phase 4B. |
| `crates/core/examples/m2_replay.rs` | M2 CRDT demonstration | `legacy_compat()` |

Not migrated, but checked:

- These have grants or build epochs directly, so their results do not
  depend on the mode: `bench_adversarial` (every scenario has a GRANT),
  `bench_gate`, `bench_iot_fleet`, `simulate_policy`, `partition_sim`,
  `make_policy_logs`, `fgcs_regressions`, `fgcs_cli`, `epoch_pos_time`,
  `vc_policy_tests`, `replay_policy_*`, `revision_props`,
  `cross_platform_determinism`.
- `crates/net/tests/anti_entropy.rs` and `two_node_sync_minimal.rs` are
  unchanged. Their DATA keys (`obj<N>.field<N>`) have no CRDT prefix, so
  replay ignores them in both modes. The digest comparison covers the
  processed count of the synced event set, not CRDT content.
- `revision_props` P2 lost its default-allow early return. Every generated
  scenario has a GRANT, which the test now asserts.
- `audit_e2e` replays a DATA-only chain under the default and checks only
  the integrity of the audit chain. It now records denials.
- `equack_node`, `vc_replay` and `replay_permute` read `ECAC_AUTHORITY` and
  default to `enforced`. `equack_node` and `replay_permute` print the mode.
  For `vc_replay`, this note is the documentation.
