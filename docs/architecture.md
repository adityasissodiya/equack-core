# Architecture

This document shows how the prototype is organized and what happens to an event on its way to the shared state. Section numbers refer to the paper.

## The four crates

| Crate | Folder | Contents |
|---|---|---|
| `ecac-core` | [`crates/core`](../crates/core/) | Events, event graph, trust evidence, authorization rules, replay, and data types |
| `ecac-store` | [`crates/store`](../crates/store/) | Event store on disk (RocksDB), audit log, and audit runs |
| `ecac-net` | [`crates/net`](../crates/net/) | Announcing and fetching events between replicas (libp2p) |
| `ecac-cli` | [`crates/cli`](../crates/cli/) | Command-line tool |

Auditing is an optional Cargo feature, `audit`, of the first two crates and of the command-line tool.

## The path of an event

The steps follow Figures 3 and 8 of the paper.

| Step | What happens | Code | Paper |
|---|---|---|---|
| 1. Sign | The author's device builds the event on its newest events and signs it | `Op::new` in [`op.rs`](../crates/core/src/op.rs) | 3.1 |
| 2. Store | A replica checks the identifier and the signature and stores the exact bytes. It does not check rights here | `put_op_cbor` in [`store/src/lib.rs`](../crates/store/src/lib.rs) | 3.1 |
| 3. Merge | Replicas exchange missing events. An event waits until all its parents are present | [`crates/net`](../crates/net/src/), [`dag.rs`](../crates/core/src/dag.rs) | 3.1 |
| 4. Order | All active events are put into the replay order | `Dag::topo_sort` in [`dag.rs`](../crates/core/src/dag.rs) | 3.1, Algorithm 1 |
| 5. Collect trust evidence | The accepted TRUST events of the whole history form one TrustView | `TrustView::build_from_dag` in [`trustview.rs`](../crates/core/src/trustview.rs) | 3.2, Appendix B |
| 6. Check credentials | Every credential is checked against the TrustView | `verify_vc_with_trustview` in [`vc.rs`](../crates/core/src/vc.rs) | 3.2 |
| 7. Collect permissions | Accepted grants and REVOKEs are collected, with the events that each has seen | `build_epochs_from_vc_index` in [`policy.rs`](../crates/core/src/policy.rs) | 3.3 |
| 8. Decide and apply | Each write is tested against the five conditions and then applied or skipped | `is_permitted_at_pos_with_reason` in [`policy.rs`](../crates/core/src/policy.rs), `replay_order` in [`replay.rs`](../crates/core/src/replay.rs) | 3.3, 3.4 |
| 9. Record | An audited replay appends the decisions to a hash chain | `replay_full_with_audit_config` in [`replay.rs`](../crates/core/src/replay.rs), [`store/src/audit.rs`](../crates/store/src/audit.rs) | 3.4 |

Steps 4 to 9 run again from the empty state whenever a replica replays. No decision reads the clock: replay depends only on the events and on the authority configuration ([`authority.rs`](../crates/core/src/authority.rs), Section 2.1).

The details are in [protocol.md](protocol.md) (steps 1 to 4 and 8), [policy-model.md](policy-model.md) (steps 5 to 8), and [audit.md](audit.md) (step 9).

## Storage

The store is a RocksDB database with these tables:

| Table | Key | Value |
|---|---|---|
| `ops` | Event identifier | The exact bytes of the event |
| `edges` | Event identifier | Parents, author, and timestamp, used to compute the replay order without decoding every event |
| `by_author` | Author, timestamp, identifier | Empty; an index |
| `checkpoints` | Number | A saved state with its digest, for reading only |
| `vc_raw`, `vc_verified` | Hash of the credential | A cache; replay does not use it |
| `keys` | Tag and version | Keys of the encryption experiment |
| `meta` | Name | Schema version and other settings |

One event is written to `ops`, `edges`, and `by_author` in a single synchronized batch, so a crash cannot leave a partly stored event. `verify_integrity` (command `verify-store`) recomputes every identifier, checks every signature, and compares the tables.

## Programs for tests and measurements

| Program | Purpose | Used for |
|---|---|---|
| `gen_policy_fixture`, `bench_policy_replay` | Generate the two workloads and time full replay | Table 3 |
| `bench_audit_cost` | Time replay with and without auditing | Section 4.3 |
| `bench_sync` | Partition and reconciliation of three replicas in one process | Section 4.2 |
| `bench_adversarial` | Forged, changed, duplicate, and late events | Table 1 |
| `make_policy_logs`, `replay_permute` | Write policy logs and replay them in random orders | Table 1 |
| `partition_sim`, `bench_replay` | A second partition trace, and a cross-check of the timing program | Recorded, not cited in the paper |
| `bench_gate`, `bench_iot_fleet`, `bench_memory`, `bench_profile`, `bench_storage`, `equack_node` | Earlier experiments | Not used for the paper |

`make_policy_logs`, `replay_permute`, and `partition_sim` are separate crates in [`experiments/`](../experiments/). The other programs are in `crates/core/src/bin/` and `crates/store/src/bin/`.

## Parts outside the paper

The code contains some features that the paper does not describe or evaluate:

- **Encrypted fields.** Values can be encrypted per tag (XChaCha20-Poly1305), with keys distributed by `KeyGrant` and `KeyRotate` events and read through `ecac-cli show`. Confidentiality is outside the paper's threat model.
- **Local trust files.** Some commands, such as `vc-verify` and `vc-attach`, can read issuer keys and status lists from `./trust/issuers.toml` and `./trust/status/`. Replay never does: it takes them only from TRUST events.
- **Web server.** The feature `serve` needs web pages that are not in the repository, so it does not build.
- **Mode `legacy-compat`.** It applies data-only histories without authorization, for tests of the data types. See [policy-model.md](policy-model.md#authorization-modes).
