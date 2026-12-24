# Audit log and audit runs

An audited replay records every decision in a signed hash chain. This document describes the record format and the two checks of Section 3.4 of the paper: *chain verification* (was the log changed?) and *decision verification* (do the recorded decisions follow from the history?). The code is behind the Cargo feature `audit`.

## Try it

The commands record a run, let a REVOKE arrive late, and show that the old run becomes stale. They use the signed events in [`revision/fixtures/K2`](../revision/fixtures/K2/).

```bash
cargo build --release --locked -p ecac-cli --features audit
CLI="${CARGO_TARGET_DIR:-target}/release/ecac-cli"
F=revision/fixtures
W=$(mktemp -d)
export ECAC_AUTHORITY=$F/authority_i1.toml ECAC_AUDIT_DIR=$W/audit

"$CLI" op-append --db "$W/db" $F/K2/prefix.cbor   # the history without the REVOKE
"$CLI" audit-record --db "$W/db"                  # write a run
"$CLI" audit-verify-full --db "$W/db"; echo $?    # 0: verified
"$CLI" op-append --db "$W/db" $F/K2/late.cbor     # the REVOKE arrives
"$CLI" audit-verify-full --db "$W/db"; echo $?    # 2: the run is stale
"$CLI" audit-record --db "$W/db"                  # write a new run
"$CLI" audit-verify-full --db "$W/db"; echo $?    # 0: verified
```

[`e7_audit_lifecycle.txt`](../revision_jisa/evidence/jisa-round3-1/traces/e7_audit_lifecycle.txt) is a recorded transcript that also changes a record and shows that verification fails.

## What a run contains

One audited replay appends one run ([`audit.rs`](../crates/core/src/audit.rs) in `ecac-core`):

| Record | Content |
|---|---|
| `RunStart` | The context: digest of the event set, digest of the authority configuration, version of the replay rules, and number of events |
| `AppliedOp`, `SkippedOp` | One per decision: event, position in the replay order, and [reason](policy-model.md#recorded-reasons) |
| `Checkpoint` | Digest of the resulting state |
| `RunEnd` | Number and digest of the decisions, and digest of the state |

The log stores digests of the inputs, not the events. To check an old run later, keep a copy of its events and its configuration.

If `ECAC_NODE_SK_HEX` holds a signing key, the store also writes an `IngestedOp` record to `<store>/audit` for every event that it receives. These records belong to no run and are never verified as decisions. `ViewEvent` and `SyncEvent` are defined but unused.

## The hash chain

[`audit.rs`](../crates/store/src/audit.rs) in `ecac-store` writes the records to a folder:

| File | Content |
|---|---|
| `segment-00000001.log`, … | Records, each with a length prefix of four bytes. A new file starts after 8 MB (`ECAC_AUDIT_ROTATE_MB`) |
| `index.json` | List of the segments with their first and last record |
| `node_pk.bin`, `node_id.bin` | Public key and identifier of the replica that signs the records |
| `node_sk.bin` | Its private key. Do not share this file |

Each record contains a sequence number, the hash of the previous record, the event, and a signature:

```text
hash_i      = BLAKE3("ECAC_AUDIT_V1" || CBOR(seq, ts_monotonic, prev_hash, node_id, event))
prev_hash   = hash of the previous record, or zeros for the first
signature_i = Ed25519(private key, hash_i)
```

Every append signs the record, synchronizes the file to disk, and rewrites `index.json`. This is the cost measured in Section 4.3 of the paper. One signed Merkle root per run, which the paper suggests as a cheaper design, is not implemented.

## The two checks

**Chain verification** (`audit-verify-chain`) recomputes all hashes and checks sequence numbers and signatures. On its own it shows that the records match the public key in the folder. Someone who controls the folder and the private key can still write a new chain, or cut records off the end. `AuditReader::verify_against_head` therefore compares the chain with a *pinned head*, a record hash that the verifier obtained elsewhere. Theorem 6 of the paper is about this check. It is available in the library, not as a command.

If the last record is cut off, for example after a crash, the verifier removes the fragment and reports this. All complete records stay valid.

**Decision verification** (`audit-verify-full`, [`audit_runs.rs`](../crates/store/src/audit_runs.rs)) first verifies the chain. It then replays the current history under the current configuration and compares the result with every run:

| Status of a run | Meaning |
|---|---|
| Verified | Same context, and all decisions and digests match the replay |
| Stale | The run belongs to another event set, configuration, or rule version, for example because events arrived later. This is not evidence of tampering |
| Incomplete | The run has no `RunEnd` |
| Mismatch | Same context but different decisions. If the chain is valid, the replica signed wrong decisions |

The exit code describes the latest run: 0 verified, 1 mismatch or invalid chain, 2 stale or no run, 3 incomplete.

## Commands

All of them need `--features audit`.

| Command | Purpose |
|---|---|
| `audit-record --db <store>` | Replay the store and append a run |
| `audit-verify-chain --dir <folder>` | Check the chain |
| `audit-verify-full --db <store>` | Check the chain and the runs |
| `audit-cat --dir <folder>` | Print the records as JSON |
| `audit-export --dir <folder> --out <file>` | Check the chain and write all records to a file, one JSON object per line |

`audit-record` writes to the folder in `ECAC_AUDIT_DIR`, or else to `.audit`, and creates a signing key there if none exists. `audit-verify-full` looks in `ECAC_AUDIT_DIR`, then `<store>/audit`, then `.audit`.

## What the audit log does not show

- That a decision was correct when the replica itself records wrong decisions. Only decision verification with the original inputs shows that.
- Anything after the pinned head.
- When a write was really made. The log repeats the timestamps that the authors chose.
