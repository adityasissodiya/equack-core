**Usage:**

```
cargo run -p ecac-cli -- simulate
cargo run -p ecac-cli -- simulate offline_edit
cargo run -p ecac-cli -- simulate grant_after_edit
```

---

# `docs/policy-model.md` (new file)

````markdown
# ECAC Policy Model (M3)

This document specifies the **write authorization model** used in M3 and how it integrates with the deterministic replay engine from M1/M2.

## Summary

- **Policy is in-band.** Grants/Revoke events live in the *same* signed, hash-linked DAG as data ops.
- **Control-event authority is pinned out of band (revision 2026-11).** A TRUST event (`IssuerKey`, `IssuerKeyRevoke`, `StatusListChunk`), `Grant`, `KeyGrant` or `Revoke` counts only if its signature verifies and its author holds the matching right in the pinned `AuthorityConfig` (`trust/authority.toml` or `ECAC_AUTHORITY`): `trust_for = [issuer]`, `grant_for = [issuer | "*"]`, `revoke = true`. An empty configuration authorizes nothing. Credential holders cannot re-grant or revoke. Registered issuers have no implied administrative right. The former bootstrap (first trust event accepted from any author) and the self-certified `issuer_admin` path were removed. Every replica must use the same configuration; audit runs record its digest.
- **Authorization mode (round 2, replay rules `equack-replay-v3` and later).** The pinned configuration selects `mode = "enforced"` (default, also when the key is missing) or `mode = "legacy-compat"` (explicit opt-in). In `enforced`, every DATA event passes the gate, with or without GRANT/REVOKE events in the history; without an accepted GRANT no epoch exists and no DATA applies. `legacy-compat` keeps the earlier automatic rule (no raw GRANT/REVOKE payload: every validly signed DATA event applies) and is outside the credential-enforcement guarantee. "Raw" means accepted or not: a GRANT or REVOKE from any key, even one without the right, whose event replay rejects, still turns the gate on (`crates/core/tests/round2_mode.rs`, test `p1_legacy_opt_in_reproduces_the_previous_automatic_result`). It serves only DATA-only baselines, and the paper describes only `enforced`. The mode is part of the configuration digest (`ECAC_AUTHORITY_V2`), so audit runs record it. Migration: files without `mode` keep their rights and now enforce; DATA-only workloads that relied on the automatic rule must select `legacy-compat` explicitly.
- **Revoke target rule.** An authorized `Revoke(subject, role, scope)` acts on every epoch with the same `(subject, role)` and an intersecting scope whose GRANT does not causally follow it, whichever issuer's credential opened it, and acts on the whole epoch. This can deny more than the revoked scope (for example a `mech` write under a `[hv, mech]` epoch revoked by an `[hv]` revoke).
- **TrustView timing.** Trust evidence is evaluated as one snapshot built from the complete event set, not as a prefix at each position. A late status list therefore affects earlier positions. Status lists are keyed by `(issuer_id, list_id)`.
- **Auth epochs (rules v4).** Each accepted GRANT defines one epoch. Whether an epoch covers a write is decided causally, not by positions in the total order; see "Revocation wins" below.
- **Scope = intersects.** A grant’s `scope_tags` applies to a data op iff the op’s `resource_tags` **intersect** the grant’s scope.
- **Default deny, revocation wins.** During replay, a data op is applied iff an epoch covers it; otherwise it is **skipped**. Grants are **not retroactive**: a write that does not causally follow a GRANT is not covered by it.
  *Terminology:* the decision label `deny_wins` means default deny (no epoch covers the write). Since rules v4 a `Revoke` also takes precedence over concurrent events: a concurrent `Grant` does not reopen access, and a concurrent data op is removed, whatever the canonical order. Until rules v3 the canonical order decided between concurrent events.

## Revocation wins (replay rules v4, revision 2026-11-25)

This section is authoritative. Where the historical milestone notes below
describe epochs that open and close at positions of the total order, they
describe the superseded rules v3.

Notation: `a -> b` means event `a` is a strict causal ancestor of `b` (a
path of parent links leads from `b` back to `a`).

A DATA event `w` by subject `s` is covered by an accepted GRANT `g` for `s`
iff all of the following hold:

1. `g -> w` (the writer had seen the GRANT);
2. the credential's role permits the action, and its scope intersects the
   resource tags of `w`;
3. the physical part of `w`'s HLC is in the credential window `[nbf, exp)`;
4. for every accepted REVOKE `r` with the same subject and role and an
   intersecting scope that does not precede the GRANT (NOT `r -> g`): `w -> r`
   (the revoker had seen `w`).

`w` applies iff some accepted GRANT covers it; otherwise it is skipped
(default deny). Consequences:

- A REVOKE wins over every matching epoch whose GRANT does not causally
  follow it, and removes every write it had not seen, whatever the
  timestamps. Backdating a write (an old parent set, a timestamp before the
  REVOKE) does not help: the REVOKE had not seen it.
- Only a GRANT issued after the REVOKE was seen (`r -> g`) reopens access.
  A GRANT concurrent with the REVOKE stays closed, also if it sorts after it.
- Coverage does not depend on the canonical order or on HLCs, except for the
  credential window in rule 3, which compares author-chosen timestamps.
  Mitigation for the residual risk: revoke at expiry.
- Honest writes concurrent with a REVOKE are removed too (strong removal).

The canonical order still decides CRDT application and conflicts between
TRUST events. Implementation: `policy::build_epochs_from_vc_index` collects
the accepted GRANTs and REVOKEs, `build_reach` computes per-position bitsets
(GRANTs in each event's causal past, REVOKEs in its causal future) in one
forward and one backward pass, and `EpochIndex::covers` evaluates rules 1
and 4. Tests: `crates/core/tests/jisa_attacks.rs` (attack traces and a naive
reference implementation checked on random histories).

## Event types

```text
Grant {
  subject_pk: [u8;32],
  role: String,           // e.g., "editor"
  scope_tags: Vec<String>,
  not_before: Hlc,
  not_after: Option<Hlc>  // None = open-ended
}

Revoke {
  subject_pk: [u8;32],
  role: String,
  scope_tags: Vec<String>,
  at: Hlc
}
````

* **Role→permissions** is a static table in code. In M3:

  * `editor` permits: `SetField`, `SetAdd`, `SetRem` (no required tags).
* **Resource tags** are derived from the data key via a static mapping:

  * `(obj="o", field="x") → {"hv"}`
  * `(obj="o", field="s") → {"mech"}`
  * else: `{}`

## Epoch construction

We scan the deterministic total order and maintain per-key `(subject, role)` a vector of `Epoch`:

```
Epoch {
  scope: TagSet,
  grant_pos: usize,         // position of the GRANT (identifies the event)
  revoked_by: Vec<usize>,   // accepted REVOKEs that win over this epoch
  not_before: Option<Hlc>,  // HLC guard, inclusive
  not_after: Option<Hlc>,   // HLC guard, exclusive
}
```

Rules (v4; positions identify events, they do not bound coverage):

* On **Grant**, append an epoch with the grant’s scope and HLC window.
* For every accepted **Revoke** with the same `(subject, role)` and an intersecting scope that is not a causal ancestor of the GRANT, add it to `revoked_by`.

Normalization is optional in M3; overlapping open intervals are fine because we only need an existential check at replay time.

## Deny-wins replay

For each **data** op at `(pos, hlc)` with author `pk`, action `A`, and `resource_tags`:

1. Check role permissions: `A` must be included in the static permissions for at least one role held by `pk` (in M3 we only use `"editor"` in scenarios).
2. Search epochs for `(pk, role)`:

   * the GRANT is a causal ancestor of the op, and the op is a causal ancestor of every REVOKE in `revoked_by`
   * `not_before ≤ hlc < not_after` (if present)
   * `scope ∩ resource_tags ≠ ∅`
3. **Apply** if any epoch passes; otherwise **skip** (no side effects).

**No retroactive authorization:** a data op that does not causally follow a `Grant` is not covered by it, wherever it sorts.

## Invariants

* **Policy-Safety.** No data op outside any valid epoch can affect materialized state.
* **Revocation wins.** No data op that an accepted, matching REVOKE had not seen applies under an epoch that the REVOKE wins over.
* **Convergence w/ policy.** Any permutation of delivery of the same event set yields the same filtered state at all replicas.
* **Determinism.** Coverage depends only on the causal DAG, the pinned configuration and the credential windows; results are byte-identical.

## Implementation references

* `policy.rs` — epoch builder + `is_permitted_at_pos`
* `replay.rs` — deny-wins gate before CRDT apply
* `crdt/` — MVReg and OR-Set remain unchanged

````

---

# `docs/architecture.md` (replace with an updated file that includes the new M3 section)

```markdown
# ECAC Architecture (M1–M3)

This document describes the end-to-end pipeline and the main invariants.

## M1: Signed, Hash-Linked DAG + Deterministic Total Order

- **Event structure:** `Op { header, sig, op_id }`, where `op_id = BLAKE3("ECAC_OP_V1" || CBOR(header))`.
- **Header:** `parents: Vec<op_id>`, `hlc`, `author_pk`, `payload`.
- **DAG staging:** children wait until all parents are present.
- **Total order:** deterministic topological sort — parents before children; tie-break `(HLC, op_id)` ascending.

**Invariant:** All replicas derive the same total order for the same activated set of ops.

## M2: Deterministic Replay + Baseline CRDTs

- **CRDTs:**
  - **MV-Register:** HB-aware overwrite; keeps set of concurrent winners; deterministic projection = min hash(value).
  - **OR-Set:** adds tagged with `op_id`; remove kills only HB-visible add-tags; projection is deterministic.
- **Replay:** scan total order once; apply verified data ops with CRDT semantics; materialize an object/field map with stable JSON export and a state digest.

**Invariant:** Same op set ⇒ byte-identical materialized state (convergence + determinism).

## M3: Replay with Policy Filter (Authorization Epochs + Deny-Wins)

**Core idea:** Treat **policy** as first-class events in the log, build **auth epochs** from the same total order, and apply a **deny-wins** gate *before* CRDT apply.

### Event types

- `Grant { subject_pk, role, scope_tags, not_before, not_after }`
- `Revoke { subject_pk, role, scope_tags, at }`

Roles→permissions are static in code; in M3, `"editor"` permits `SetField`, `SetAdd`, `SetRem`.

### Scope and tags

- **Scope semantics:** **intersects** — a grant applies when `scope ∩ resource_tags ≠ ∅`.
- **Resource tags:** derived from data keys by a fixed mapping (e.g., `("o","x")→{"hv"}`, `("o","s")→{"mech"}`).

### Epoch construction

- (Superseded by rules v4, see "Revocation wins" above.) Each accepted **Grant** defines an epoch with its `scope` and HLC window; every matching accepted **Revoke** that does not causally precede the Grant wins over it.
- Coverage is causal: the op must follow the Grant and precede every winning Revoke. HLC bounds further restrict validity (`[nbf, naf)`).

### Deny-wins gate

For each data op at `(pos, hlc)` by `author`:
1. Derive `action` and `resource_tags` from the key.
2. Check role permissions.
3. Check if **any** epoch for `(author, role)` covers the op causally, intersects the tags, and admits the HLC.
4. **Apply** if permitted; otherwise **skip**. Skipped ops have **no side effects**.

### Invariants

- **Policy-Safety:** If a matching `Revoke` had not seen a data op (the op is not its causal ancestor) and does not precede the Grant, that op does not change state.
- **Convergence with policy:** Any permutation of delivery yields the same filtered state (coverage depends only on the DAG).
- **No retroactive authorization:** Grants only cover operations that causally follow them.

### Reference path

````

Signed Events (data + policy)
↓ verify(sig)
Causal DAG staging
↓ topo + (HLC, op_id) tie
Deterministic total order
↓ build epochs (policy)
Deny-wins gate per op
↓ apply CRDT (MVReg/OR-Set)
Materialized State + Digest

```

### Repro

- **Core**: `cargo run -p ecac-core --example simulate_policy`
- **CLI**: `cargo run -p ecac-cli -- simulate [offline_edit|grant_after_edit|both]`
- **Property tests**: `cargo test -p ecac-core --tests`
```

---

## Run commands

* Build CLI:

  ```
  cargo build -p ecac-cli
  ```
* Simulate M3 scenarios:

  ```
  cargo run -p ecac-cli -- simulate
  cargo run -p ecac-cli -- simulate offline_edit
  cargo run -p ecac-cli -- simulate grant_after_edit
  ```
* Replay a CBOR file:

  ```
  cargo run -p ecac-cli -- replay ops.cbor
  cargo run -p ecac-cli -- project ops.cbor o x
  ```

If anything doesn’t compile on your end, paste the exact error block and I’ll adjust immediately.

Here are drop-in docs you can add under `docs/`. They match what you’ve implemented (JWT-VCs, pinned issuers, local status lists, VC-backed `Grant`), and mention the helper + file layout.

---

### `docs/policy-model.md`

````markdown
# Policy model — VC-backed grants (M4)

> **TL;DR** Grants only count if they are backed by a *valid* Verifiable Credential (VC).
> Valid = signature under a *trusted issuer*, not revoked in local status lists, and the op’s
> HLC physical time is within the VC’s `[nbf, exp)` window. Scope is enforced via tag intersection.

## Overview

- A user’s ability to mutate state is governed by **grants**.
- In M4, a `Grant` doesn’t carry role/scope inline; it references a **credential** by hash.
- During replay, we verify that credential against a **trust store** and **status lists**,
  then derive **auth epochs** from the credential’s time window. Deny-wins gating uses those epochs.

## Terms

- **VC (JWT-VC)**: a compact JWS with fixed claims:
  `iss`, `jti`, `sub_pk`, `role`, `scope[]`, `nbf`, `exp`, and optional `status {id,index}`.
- **Trust store**: `trust/issuers.toml` mapping issuer → Ed25519 verifying key (hex).
- **Status lists**: `trust/status/<list_id>.bin` bitstrings (little-endian bit order).
- **Auth epoch**: an interval `[start_ms, end_ms)` for a `(subject, role, tags)` binding created
  from a *verified* VC, optionally intersected by explicit `Revoke` ops.

## Replay model

1. **Scan DAG** (stable topo order).
2. **Index credentials**: for each `Payload::Credential {cred_bytes, format=Jwt}`, compute
   `cred_hash = blake3(cred_bytes)` and *verify*:
   - Signature under `TrustStore[iss]` (Ed25519 / `alg=EdDSA`).
   - Parse claims; collect `{sub_pk, role, scope_tags, nbf_ms, exp_ms}`.
   - If `status` is present, check `StatusCache.is_revoked(list_id, index) == false`.
   - If all checks pass, store **VerifiedVc** keyed by `cred_hash`.
3. **Build epochs from grants**: for each `Payload::Grant {subject_pk, cred_hash}`:
   - Look up `VerifiedVc` by `cred_hash`.
   - Require `subject_pk == vc.subject_pk`.
   - Create an epoch `[vc.nbf_ms, vc.exp_ms)`, associated with `(subject_pk, vc.role, vc.scope_tags)`.
4. **Apply revocations** (rules v4): an accepted `Revoke` wins over every matching epoch whose
   Grant does not causally follow it.
5. **Gate data ops (deny-wins)**:
   - Derive `(action, tags)` from the key (e.g., `"mv:o:x"`, `"set+:o:s:e"`).
   - A write at HLC `t_ms` is **permitted** iff there exists an epoch for the author where:
     - `t_ms ∈ [nbf_ms, exp_ms)`, and
     - **scope intersection** holds: `op_tags ∩ vc.scope_tags ≠ ∅`, and
     - the op causally follows the grant and precedes every applicable revoke (rules v4).

Determinism:
- No wall clock is consulted. We compare `nbf/exp` to the **physical** part of the op’s HLC.
- Output depends only on the DAG and local `trust/` files.

## Scope intersection

- `scope` in the VC is a set of strings (tags).
- Operation keys imply tags (e.g., `mv:<obj>:<field>` → tags inferred by your key scheme; tests use `"hv"`).
- Permission requires **non-empty intersection** between VC scope and op tags.

## Negative cases (must deny)

- **Expired VC**: `t_ms ≥ exp_ms` → no epoch; ops denied.
- **Not-yet-valid VC**: `t_ms < nbf_ms` → no epoch; ops denied.
- **Unknown issuer**: `iss` not in `issuers.toml` (or signature invalid) → VC ignored.
- **Hash mismatch**: `Grant.cred_hash` has no matching verified credential → grant ignored.

## File layout & helpers

- `trust/issuers.toml`:
  ```toml
  [issuers]
  oem-issuer-1 = "10f84d06187932d244b4cdb29e3d371a8ce849249bb0631691d207279f0550ac"
````

* `trust/status/<list_id>.bin`: little-endian bitstring, bit `index` set → **revoked**.
* `ecac-cli vc-status-set <list_id> <index> <0|1>`: convenience to flip status bits.
* `ecac-cli vc-verify <vc.jwt>`: print parsed/verified VC claims + `cred_hash`.
* `ecac-cli vc-attach <vc.jwt> <issuer_sk_hex> <admin_sk_hex> [out_dir]`:
  emits `Credential` + `Grant` ops (CBOR).

## Security notes

* We hash the **exact compact JWT bytes** (ASCII) for `cred_hash` using BLAKE3 (32 bytes).
* Only `alg="EdDSA" (Ed25519)` JWTs are accepted.
* Status checking is local & deterministic; no network fetches in M4.

````

---

### `docs/protocol.md`

```markdown
# Protocol — Operations added in M4 (VC-backed policy)

This doc describes the on-log encodings for **Credential** and **Grant** in Milestone 4.

> Serialization: when written to files, ops use *canonical CBOR*.
> In memory, they’re Rust structs. Fields below match `ecac_core::op::Payload`.

## Credential

Carries a Verifiable Credential (JWT) onto the log so that grants can reference it by hash.

```rust
Payload::Credential {
  cred_id: String,        // VC jti (credential identifier)
  cred_bytes: Vec<u8>,    // the exact compact JWS bytes (header.payload.signature)
  format: CredentialFormat::Jwt, // currently only Jwt is supported
}
````

* **cred_hash** (not stored here) = `blake3(cred_bytes)`; 32-byte digest used by `Grant`.
* The verifier (`vc::verify_vc`) enforces:

  * header: `alg == "EdDSA"`.
  * payload claims: `iss`, `jti`, `sub_pk` (hex 32 bytes), `role` (string),
    `scope` (array of strings), `nbf` (u64), `exp` (u64).
  * optional `status { id: string, index: u64 }`.

## Grant

References a credential by its hash; no inline role/scope.

```rust
Payload::Grant {
  subject_pk: [u8; 32],   // must match the VC’s sub_pk
  cred_hash: [u8; 32],    // BLAKE3 of the JWT bytes from the corresponding Credential
}
```

Rules:

* During replay, the `cred_hash` must resolve to a **verified** `Credential` in the DAG.
* If no matching verified credential exists (hash mismatch, bad issuer, revoked, expired),
  the grant is ignored (no epoch).

## Revoke (carried over from M3)

```rust
Payload::Revoke {
  subject_pk: [u8; 32],
  role: String,
  scope_tags: Vec<String>,
  at: Hlc,                // effective timepoint
}
```

* Revoke events win over matching epochs whose Grant does not causally follow them (rules v4).

## JWT claims (frozen for M4)

A VC is a compact JWS where the **payload** is JSON with the following fields:

```json
{
  "iss": "oem-issuer-1",
  "jti": "uuid-or-test-id",
  "sub_pk": "a82f...e27e",           // 64 hex chars (32 bytes)
  "role": "editor",
  "scope": ["hv"],                   // string tags
  "nbf": 10000,                      // ms since epoch; compared to op HLC physical
  "exp": 20000,                      // ms since epoch
  "status": {"id": "list-0", "index": 1}   // optional; if set bit=true => revoked
}
```

* Only `alg="EdDSA"` is accepted; Ed25519 verifying keys are pinned in `trust/issuers.toml`.

## Files on disk for trust & status

* **Issuers** (`trust/issuers.toml`):

  ```toml
  [issuers]
  oem-issuer-1 = "<32-byte ed25519 verifying key as 64 hex chars>"
  ```
* **Status lists** (`trust/status/<list_id>.bin`):

  * Byte array, **little-endian bits**. Bit `index` set → credential **revoked**.

Helpful CLI:

* `ecac-cli vc-verify <vc.jwt>` — verify a VC and print claims + `cred_hash`.
* `ecac-cli vc-attach <vc.jwt> <issuer_sk_hex> <admin_sk_hex> [out_dir]`
  — emit `cred.op.cbor` + `grant.op.cbor`.
* `ecac-cli vc-status-set <list_id> <index> <0|1>` — flip a specific revocation bit.

````

---

### `docs/architecture.md`

```markdown
# Architecture — M4 pipeline

The M4 replay pipeline adds **VC verification** and builds **auth epochs** from verified credentials.
Data ops are filtered via **deny-wins** using those epochs.

````

+-----------------+       +--------------------+       +---------------------+       +-------------------------+
|    Op log /     |  -->  |  Credential index  |  -->  |  Auth epoch builder |  -->  |  Deny-wins gate on ops  |
|  DAG (topo)     |       |  (verify_vc)       |       |  (from Grants + VC) |       |  (is_permitted_at_pos)  |
+-----------------+       +--------------------+       +---------------------+       +-------------------------+
|                         |                                |                               |
|                         v                                v                               v
|                 trust/issuers.toml           trust/status/<list>.bin               State (CRDTs)
|                     (pinned Ed25519)           (little-endian bits)
v
Revoke ops (optional)  -> win over concurrent and earlier epochs (rules v4)

```

## Components

### Credential verification (`vc::verify_vc`)
- Input: compact JWT bytes, `TrustStore`, `StatusCache`.
- Steps:
  1. Parse header/payload, require `alg="EdDSA"`.
  2. Verify signature against `TrustStore[iss]` (Ed25519).
  3. Extract `{sub_pk, role, scope[], nbf, exp, iss, jti}`.
  4. If `status` present, check `StatusCache.is_revoked(id, index) == false`.
  5. Output: `VerifiedVc` and `cred_hash = blake3(compact_bytes)`.

### Epoch index (`policy::build_auth_epochs_with`)
- Consumes `Credential` ops (to verify & index by `cred_hash`) and `Grant` ops (to attach to a verified VC).
- Produces per-subject epochs `[nbf, exp)` with attached scope tags and role.
- Records, per epoch, the accepted `Revoke` ops that win over it (rules v4).

### Deny-wins
- For each data op (action + tags derived from the key), allow iff **an epoch covers the op causally**
  (rules v4), **admits the op’s HLC physical**, and **scope intersection** is non-empty.
- Mode `enforced` (default): gating is applied to every DATA op. Mode `legacy-compat` (explicit): if no GRANT/REVOKE payload is present, accepted or not, M2 behavior (allow-all) is used; otherwise gating is applied.

## Determinism & clocks
- No wall clock in replay. All comparisons use the **physical part of HLC** carried by ops.
- Given the same DAG + `trust/` files, all nodes converge.

## Trust & status on disk

- **Issuers**: `trust/issuers.toml` mapping issuer IDs to Ed25519 verifying keys (hex).
- **Status**: `trust/status/*.bin` little-endian bitstrings (bit set = revoked).
- **Helper**: `ecac-cli vc-status-set <list_id> <index> <0|1>` to toggle revocation bits.

## CLI quick reference

- `ecac-cli vc-verify <vc.jwt>` → verify & print claims and hash.
- `ecac-cli vc-attach <vc.jwt> <issuer_sk_hex> <admin_sk_hex> [out_dir]`
  → write `cred.op.cbor` + `grant.op.cbor`.
- `ecac-cli replay <ops.cbor>` → deterministic state + digest (policy enforced if present).

```

---

If you want, I can also add a tiny “Examples” section with copy/pasteable commands showing `vc-status-set` flipping a bit from `0→1` and how it changes `vc-verify`/replay behavior.

Here’s a drop-in **Examples** section you can append to `docs/architecture.md` (or keep as `docs/examples.md`). It shows end-to-end: make a JWT-VC, verify, attach (emit ops), replay (allowed), flip a status bit to revoke (denied), and flip it back.

````markdown
## Examples — end-to-end with vc-verify / vc-attach / vc-status-set

> Prereqs:
> - `trust/issuers.toml` + `trust/status/` will be created below.
> - All paths are relative to repo root.

### 0) Generate keys and folders

```bash
ISSUER_SK_HEX=$(openssl rand -hex 32)
ADMIN_SK_HEX=$(openssl rand -hex 32)
SUBJECT_SK_HEX=$(openssl rand -hex 32)

mkdir -p trust/status fixtures out
````

### 1) Create a test JWT-VC (subject-bound)

This helper writes a compact JWS to `fixtures/example.jwt` and prints the issuer’s verifying key.

```bash
cargo run -p ecac-cli --example make_jwt_subject -- \
  "$ISSUER_SK_HEX" "$SUBJECT_SK_HEX" fixtures/example.jwt
# prints:
#   issuer_vk_hex  = <PASTE_ME>
#   subject_pk_hex = <subject pubkey hex>
```

### 2) Pin the issuer in `trust/issuers.toml`

Copy the `issuer_vk_hex` printed above:

```bash
cat > trust/issuers.toml <<'EOF'
[issuers]
oem-issuer-1 = "<PASTE_issuer_vk_hex_here>"
EOF
```

### 3) Verify the VC (should pass)

```bash
cargo run -p ecac-cli -- vc-verify fixtures/example.jwt
# {
#   "issuer": "oem-issuer-1",
#   "role": "editor",
#   "scope": ["hv"],
#   "nbf_ms": 10000,
#   "exp_ms": 20000,
#   "status_list_id": "list-0",
#   "status_index": 1,
#   "cred_hash_hex": "<...>",
#   "subject_pk_hex": "<...>"
# }
```

> If `trust/status/list-0.bin` doesn’t exist, verification still succeeds (treated as not revoked).

### 4) Attach the VC to the log (emit `Credential` + `Grant` ops)

```bash
cargo run -p ecac-cli -- vc-attach fixtures/example.jwt \
  "$ISSUER_SK_HEX" "$ADMIN_SK_HEX" out/
# prints:
# credential_op_id=<...>
# grant_op_id      =<...>
# cred_hash        =<...>
# wrote: out/cred.op.cbor and out/grant.op.cbor
```

### 5) Make a write op signed by the subject (within VC time window)

```bash
cargo run -p ecac-cli --example make_write -- \
  "$SUBJECT_SK_HEX" 15000 mv:o:x OK out/write.op.cbor
# Wrote out/write.op.cbor
```

### 6) Replay — write is **ALLOWED** with a valid VC

```bash
cargo run -p ecac-cli --example vc_replay -- \
  out/cred.op.cbor out/grant.op.cbor out/write.op.cbor
# order=[..., ..., ...]
# <write_op_id>: mv:o:x → ALLOWED
```

### 7) Flip status bit to **revoke** the credential

`status_index` from step 3 was `1`, and `status_list_id` was `list-0`. Set that bit to 1:

```bash
cargo run -p ecac-cli -- vc-status-set list-0 1 1
# status list-0[1] = 1
# wrote trust/status/list-0.bin
```

Re-verify (now fails with a clear error):

```bash
cargo run -p ecac-cli -- vc-verify fixtures/example.jwt
# Error: VC verify failed: Revoked
```

Replay again — the write is now **DENIED** (grant doesn’t produce an epoch):

```bash
cargo run -p ecac-cli --example vc_replay -- \
  out/cred.op.cbor out/grant.op.cbor out/write.op.cbor
# order=[..., ..., ...]
# <write_op_id>: mv:o:x → DENIED
```

### 8) Clear the bit to un-revoke

```bash
cargo run -p ecac-cli -- vc-status-set list-0 1 0
# status list-0[1] = 0
# wrote trust/status/list-0.bin
```

Verification and replay return to **ALLOWED**:

```bash
cargo run -p ecac-cli -- vc-verify fixtures/example.jwt
# ... prints claims again (OK)

cargo run -p ecac-cli --example vc_replay -- \
  out/cred.op.cbor out/grant.op.cbor out/write.op.cbor
# <write_op_id>: mv:o:x → ALLOWED
```

> Notes
>
> * `vc-status-set` uses **little-endian bits**: byte = `index / 8`, bit = `index % 8`.
> * Replay is deterministic and consults only the **physical HLC ms** in ops + local `trust/` files.
> * Hash mismatch, unknown issuer, expired/not-yet-valid VCs all behave similarly: no epoch → **DENIED**.

```
```
