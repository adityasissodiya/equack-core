# Events, replay order, and synchronization

This document describes the signed events, the order in which replay visits them, the shared data, and the exchange of events between replicas. It covers Sections 3.1 and 3.4 of the paper. The authorization rules are in [policy-model.md](policy-model.md).

## Events

An event is an `Op` ([`op.rs`](../crates/core/src/op.rs)):

```rust
struct Op       { header: OpHeader, sig: Vec<u8>, op_id: [u8; 32] }
struct OpHeader { parents: Vec<OpId>, hlc: Hlc, author_pk: [u8; 32], payload: Payload }
struct Hlc      { physical_ms: u64, logical: u32, node_id: u32 }
```

- **Encoding.** CBOR with a fixed field order. The parents are sorted, so the same header always has the same bytes.
- **Identifier.** `op_id = BLAKE3("ECAC_OP_V1" || CBOR(header))`.
- **Signature.** Ed25519 over `op_id`. `Op::verify` recomputes the identifier and then checks the signature.
- **Parents.** The events that the author chose to build on. They are the only source of causal order: *a has seen b* means that a path of parent links leads from a to b.
- **Timestamp.** Authors choose it. The command-line tool stamps new events from the device's clock and does not merge received timestamps into it.

| Payload in the code | Event in the paper | Content |
|---|---|---|
| `Data` | DATA | Key and value of a write |
| `Credential` | CRED | A signed credential (JSON Web Token) |
| `Grant` | GRANT | Subject key and the hash of the credential; role, scope, and window come from the credential |
| `Revoke` | REVOKE | Subject key, role, and tags. The payload also has a time field `at`, which replay ignores |
| `IssuerKey`, `IssuerKeyRevoke` | TRUST | Registers or retires an issuer's public key |
| `StatusListChunk` | TRUST | One part of a numbered version of a status list |
| `KeyGrant`, `KeyRotate` | – | Encryption experiment, outside the paper ([architecture.md](architecture.md#parts-outside-the-paper)) |
| `StatusPointer`, `_Reserved` | – | Defined but unused |

## Event graph and replay order

[`dag.rs`](../crates/core/src/dag.rs) holds the events in memory.

- An event becomes active once all its parents are active. Until then it is pending and outside replay. Pending events are never discarded.
- A second copy of an event is ignored, so merging two histories is a set union.
- `Dag::topo_sort` is Algorithm 1 of the paper: every event comes after its parents, and among the ready events the one with the smallest `(physical_ms, logical, node_id, op_id)` comes next.

The replay order decides how the shared data is built and which of two conflicting TRUST events wins. It does not decide who may write: that depends on parent links and on the credential window.

## Shared data

The key of a write selects the data type:

| Key | Action | Type |
|---|---|---|
| `mv:<object>:<field>` | Set a field | Multi-value register |
| `set+:<object>:<field>:<element>` | Add an element | Observed-remove set |
| `set-:<object>:<field>:<element>` | Remove an element | Observed-remove set |

Names must not contain a colon. Replay ignores a write with any other prefix and records no decision for it.

- **Register** ([`mvreg.rs`](../crates/core/src/crdt/mvreg.rs)). A write replaces the values that it has seen and keeps concurrent ones. When a single value is needed, the one with the smallest BLAKE3 hash is shown.
- **Set** ([`orset.rs`](../crates/core/src/crdt/orset.rs)). A removal deletes only the additions that it has seen, so a concurrent addition survives.

## Replay

`replay_full_with_config` in [`replay.rs`](../crates/core/src/replay.rs) follows Section 3.4 of the paper:

1. compute the replay order;
2. build the TrustView from the complete history;
3. verify the credentials and collect the accepted grants and REVOKEs;
4. visit the writes in the replay order, decide each one, and apply the authorized ones to the state.

Every replay starts from the empty state. `replay_full` does the same with an empty configuration, under which no write applies. The functions named `apply_incremental…` are deprecated; they also run a full replay and ignore the state that they are given. A saved checkpoint can be read, but replay never resumes from one.

Three digests identify a replay. All use BLAKE3 with a domain prefix:

| Digest | Prefix | Covers |
|---|---|---|
| Event set | `ECAC_EVENT_SET_V1` | The identifiers of all active events |
| Decisions | `ECAC_DECISIONS_V1` | Every decision with its reason, in replay order |
| State | `ECAC_STATE_V1` | The state as JSON with sorted keys, including the number of processed events |

Replicas with the same configuration and the same events compute the same three digests.

## Synchronization

[`crates/net`](../crates/net/src/) is a library that uses libp2p over TCP with Noise encryption.

1. **Announce.** A replica publishes a message on the gossip topic `ecac/v1/<project>/announce`. It contains the replica's identifier, a progress counter, its heads (16 at most by default), and a 16-bit Bloom filter. The receiver uses it only to decide what to request.
2. **Fetch.** A replica that lacks a head asks a peer for it with the request `/ecac/fetch/1`. The peer returns the exact stored bytes of the event. If a parent is missing, the replica holds the event back and requests the parent.
3. **Admit.** Once all parents are present, the event goes to the store, which checks its identifier and signature.

The tests in [`crates/net/tests`](../crates/net/tests/) connect two nodes on one machine. The command-line tool has no command that synchronizes over the network, and the partition experiment of the paper does not use this layer: `bench_sync` moves events between three replicas inside one process. There is no protection against flooding.
