# Authorization rules

This document states the rules that decide whether a write takes effect, where the code implements them, and which tests check them. It covers Sections 2.1, 3.2, and 3.3 and Appendix B of the paper. The events are described in [protocol.md](protocol.md).

- [Authority configuration](#authority-configuration)
- [Trust evidence](#trust-evidence)
- [Credentials](#credentials)
- [When a grant covers a write](#when-a-grant-covers-a-write)
- [Roles and tags](#roles-and-tags)
- [Recorded reasons](#recorded-reasons)
- [Authorization modes](#authorization-modes)
- [Rule versions](#rule-versions)

## Authority configuration

The stakeholders agree on this file before deployment, and every replica loads the same one. It lists the keys that may sign control events ([`authority.rs`](../crates/core/src/authority.rs)). For the parties of the paper's Figure 2 it looks like this:

```toml
mode = "enforced"

[[principal]]
name = "operator"
pk = "<public key, 64 hex digits>"
grant_for = ["manufacturer", "contractor"]
revoke = true

[[principal]]
name = "manufacturer"
pk = "<public key, 64 hex digits>"
trust_for = ["manufacturer"]
grant_for = ["manufacturer"]

[[principal]]
name = "contractor"
pk = "<public key, 64 hex digits>"
trust_for = ["contractor"]
```

| Entry | Right | Default |
|---|---|---|
| `trust_for` | Publish keys and status lists of the named issuers | None |
| `grant_for` | Grant access with credentials of the named issuers; `"*"` means every issuer | None |
| `revoke` | Sign REVOKEs, which act on matching grants of every issuer | `false` |
| `mode` | See [Authorization modes](#authorization-modes) | `enforced` |
| `name` | A label without effect | – |

- The command-line tool reads the file named by `ECAC_AUTHORITY`, or else `./trust/authority.toml`. Without a file, the configuration is empty: no control event counts, so no write applies.
- The digest of the configuration covers the mode and all rights but not the names. Each audit run records it.
- The configuration cannot change through the log. Holding a credential gives no control right.

The files used in the experiments are examples with real keys: [`authority.toml`](../crates/cli/tests/fixtures/jisa_maintenance/authority.toml) of the two-issuer experiment and the `*.authority.toml` files of the [recorded traces](../revision_jisa/evidence/jisa-round3-1/traces/).

## Trust evidence

Replay accepts a TRUST event only if its signature verifies and its author holds `trust_for` for the issuer that it names. The accepted events of the whole history form one TrustView ([`trustview.rs`](../crates/core/src/trustview.rs)), including events that a write has not seen. *First* below means first in the replay order.

| | Rule | Test in [`round2_trust.rs`](../crates/core/tests/round2_trust.rs) |
|---|---|---|
| K1 | The first accepted registration of a key identifier wins. Later ones with other content are ignored | `k1_first_accepted_issuer_key_registration_wins` |
| K2 | A credential that names a key uses exactly that key. Otherwise replay takes the active key with the latest activation time, then the largest identifier. The key must be active at the start of the credential window. Activation is the later of the declared start and the time of the registration event | `k2_key_selection_with_and_without_kid` |
| K3 | A retirement counts only if it follows the registration. It ends the key's activity at its own time, and the earliest retirement counts | `k3_issuer_key_revocation_timing` |
| S1 | The first accepted part of a status-list version fixes the digest of that version. Parts that state another digest are ignored | `s1_first_accepted_chunk_fixes_the_version_digest` |
| S2 | A later part with the same digest replaces an earlier one with the same number | `s2_later_same_digest_chunk_replaces_the_index` |
| S3 | Replay uses the highest complete version: its parts are numbered from zero without gaps and match the digest | `s3_highest_complete_valid_version_is_used` |
| S4 | A missing list, a missing part, or an entry beyond the published bits means *not revoked* | `s4_missing_list_or_out_of_range_bit_is_not_revoked` |
| F1 | Status evidence also acts on writes that precede it. A later complete version that clears the mark restores them | `f1_final_status_snapshot_applies_to_earlier_positions` |

Each test replays its history in eight insertion orders. A list belongs to one issuer and never affects another issuer's credentials.

## Credentials

A credential is a JSON Web Token signed with Ed25519 (`alg` must be `EdDSA`), checked in [`vc.rs`](../crates/core/src/vc.rs). A CRED event carries its exact bytes, and a grant names their BLAKE3 hash.

```json
{
  "iss": "manufacturer",
  "jti": "credential-1",
  "sub_pk": "<subject's public key, 64 hex digits>",
  "role": "editor",
  "scope": ["mech"],
  "nbf": 1000,
  "exp": 100000,
  "status": { "id": "list-1", "index": 5 }
}
```

- `nbf` and `exp` are milliseconds. The window contains `nbf` and ends just before `exp`.
- The header field `kid` names the issuer key and is optional. `status` is optional as well; without it, no status list can revoke the credential.
- Anyone may put a credential into the log. It counts only through the issuer's signature and authorizes nothing without a grant.

## When a grant covers a write

[`policy.rs`](../crates/core/src/policy.rs) collects the accepted grants and REVOKEs in `build_epochs_from_vc_index`:

- **GRANT.** Accepted if its signature verifies, its author holds `grant_for` for the credential's issuer, the credential is valid, and the grant names the credential's subject.
- **REVOKE.** Accepted if its signature verifies and its author holds `revoke`. It *overrides* every accepted grant for the same subject and role whose scope shares a tag with the REVOKE, unless the grant has seen the REVOKE.

A write applies if one accepted grant for its author meets all five conditions:

| | Condition | Code |
|---|---|---|
| 1 | The write has seen the grant | `EpochIndex::after_grant` |
| 2 | The credential's role permits the action | `role_perms` |
| 3 | The credential's scope shares a tag with the field | `is_permitted_at_pos` |
| 4 | The physical time in the write's timestamp lies in the credential window | `is_permitted_at_pos` |
| 5 | Every REVOKE that overrides the grant has seen the write | `EpochIndex::revoked_for` |

Conditions that different grants meet do not add up. Consequences of these rules:

- A REVOKE keeps the writes that it has seen and removes all others under the grants that it overrides, whatever their timestamps.
- A grant that is concurrent with the REVOKE does not reopen access. A grant that has seen it does.
- A REVOKE ends the whole grant, also for tags that it does not name.
- Only condition 4 reads a timestamp, and the author chose it.

`has seen` is computed for all events at once with bit sets, in one forward and one backward pass over the replay order (`build_reach`). [`jisa_attacks.rs`](../crates/core/tests/jisa_attacks.rs) compares the result with the separately written reference gate, and [`jisa_maintenance.rs`](../crates/core/tests/jisa_maintenance.rs) with the decisions that were written down for the two-issuer experiment.

## Roles and tags

Both tables are fixed in the code, so all replicas share them:

- **Role.** `editor` may set a field and add or remove set elements. No other role has a permission.
- **Tags** (`tags_for`):

| Object | Field | Tags |
|---|---|---|
| `c<number>` | `param<number>` | `hv`, `mech` |
| `o` | `x` | `hv`, `confidential` |
| `o` | `s` | `mech` |
| Any other | | None, so no grant covers it |

The two-issuer experiment writes to the device parameters `param1` and `param2` of the object `c1`.

## Recorded reasons

| Label | Meaning |
|---|---|
| `authorized` | A grant covers the write |
| `revoked_cred` | A grant that the write has seen has a matching scope, but a REVOKE overrides it and has not seen the write |
| `expired_cred` | A grant would cover the write, but the timestamp lies at or after the end of the window |
| `out_of_scope` | The write has seen a grant that is in effect, but its scope shares no tag with the field |
| `deny_wins` | None of these: no accepted grant that the write has seen explains the result. This includes a credential that is marked as revoked, a missing or unauthorized grant, and a timestamp before the window |
| `invalid_sig`, `bad_parent` | The event failed a basic check |

If several reasons apply, the first one in the order `revoked_cred`, `expired_cred`, `out_of_scope`, `deny_wins` is recorded. The label `deny_wins` comes from an earlier version of the prototype and stands for the paper's property *Explicit grant required*. A withdrawal by REVOKE gives `revoked_cred`, and a withdrawal by status list gives `deny_wins`.

## Authorization modes

- **`enforced`** is the default and the mode of the paper. Every write needs a grant.
- **`legacy-compat`** must be selected in the configuration. If the history contains no GRANT and no REVOKE event, accepted or not, every validly signed write applies without authorization. Otherwise the rules are the same as in `enforced`. The mode exists for tests of the data types and for data-only measurements. It gives none of the paper's authorization guarantees.

Any other value makes the file invalid. The mode is part of the configuration digest, so an audit run that was recorded in one mode is stale in the other. [`round2_mode.rs`](../crates/core/tests/round2_mode.rs) tests both modes.

## Rule versions

Each audit run records the version of the replay rules, `REPLAY_RULES_VERSION` in [`replay.rs`](../crates/core/src/replay.rs). The paper describes `equack-replay-v4`. Test names and comments mention earlier versions:

| Version | Change |
|---|---|
| v2 | Control events count only with a configured right; a status list belongs to one issuer; replay never resumes from a checkpoint |
| v3 | `enforced` became the default mode |
| v4 | Causal order decides between a REVOKE and a concurrent write or grant. In v3 the replay order decided. The tests keep the v3 rule as the paper's *order-based variant* |
