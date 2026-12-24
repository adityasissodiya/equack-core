<div align="center">
  <h1>🦆 equack-core</h1>
  <p><strong>Research prototype of EQuack: offline authorization across organizations</strong></p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square" alt="License: MIT"></a>
    <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-1.85.0-orange.svg?style=flat-square" alt="Rust 1.85.0"></a>
  </p>
</div>

Several organizations share one dataset, and their devices may be offline for hours or days. Each organization has its own part in deciding who may change the data: a manufacturer certifies an engineer, for example, and a factory operator grants and withdraws access. EQuack records all updates and permission changes as signed events. When devices reconnect, they exchange their events, and every device computes the same result: which updates keep their effect, and why.

This repository contains the prototype, its tests, the raw results, and the manuscript of the paper

> *EQuack: Offline Authorization Across Organizations with Trusted Authorities*

It is a research prototype and not meant for production use.

## Where to look

| You want to | Go to |
|---|---|
| Find the test and the output behind a result in the paper | [Evidence map](revision_jisa/EVIDENCE_MAP.md) |
| Look at the raw results | [Recorded results](revision_jisa/evidence/README.md) |
| See the main idea at work in a few minutes | [Try it](#try-it) |
| Run the tests or the measurements yourself | [Reproduce the results](#reproduce-the-results) |
| Find the code for a section of the paper | [From the paper to the code](#from-the-paper-to-the-code) |
| Look up an unfamiliar name | [Names in the code](#names-in-the-code) |
| Read the exact rules and formats | [Authorization rules](docs/policy-model.md), [events and replay](docs/protocol.md), [audit log](docs/audit.md), [architecture](docs/architecture.md) |
| Read the paper | [paper/equack.pdf](paper/equack.pdf) |

## The idea in one example

This is the running example of the paper. A manufacturer issues an engineer a credential, **C1**. The site operator uses it to grant access, **G1**, and later withdraws the access with a REVOKE, **R1**. One device is offline at that time and still accepts the engineer's write W2.

After reconnection, every device decides alike. What counts is not the timestamp of a write but whether the REVOKE *has seen* it, that is, whether the signed links between events lead from the REVOKE back to the write:

| Write | Situation | Result |
|---|---|---|
| W1 | R1 has seen W1 | Keeps its effect |
| W2 | R1 has not seen W2 | Skipped, even if W2 carries an earlier timestamp |
| W3 | Under a new grant by the manufacturer, G2, that has not seen R1 | Skipped |
| W4 | Under a new grant by the manufacturer, G3, that has seen R1 | Applies |

The manufacturer can also mark C1 as revoked in its status list. Then every write that relies on C1 loses its effect, including W1. Skipped writes stay in the history, so each decision can be checked later.

## Try it

You need Rust, a C/C++ compiler, and libclang ([details](#build-and-test)). The first build takes about four minutes.

```bash
export BINDGEN_EXTRA_CLANG_ARGS="-I$(gcc -print-file-name=include)"   # so that libclang finds stddef.h
cargo build --release --locked -p ecac-cli

CLI="${CARGO_TARGET_DIR:-target}/release/ecac-cli"
F=crates/cli/tests/fixtures/jisa_maintenance      # signed events of the example
DB=$(mktemp -d)/db
export ECAC_AUTHORITY=$F/authority.toml           # who may grant, revoke, and publish evidence

"$CLI" op-append --db "$DB" $F/common.cbor        # C1, G1, W1, W2, and a second engineer's events
"$CLI" replay-from-store --db "$DB"
"$CLI" op-append --db "$DB" $F/withdrawal.cbor    # the REVOKE R1
"$CLI" replay-from-store --db "$DB"
```

The first replay lists two `winners` for `param1`: `7731` and `7732`, which stand for `w1` and `w2` in hexadecimal. Both writes apply, and because neither has seen the other, the field keeps both values. After the REVOKE, only `7731` is left. With `issuer_status.cbor` instead of `withdrawal.cbor`, both values disappear. The second engineer's value in `param2` stays in every case.

[docs/audit.md](docs/audit.md#try-it) shows how to record decisions and check them later.

## Repository layout

| Folder | Contents |
|---|---|
| [`crates/`](crates/) | The prototype: `core` (events, rules, replay), `store` (storage and audit log), `net` (synchronization), `cli` (command-line tool). Tests are in the `tests` folder of each crate |
| [`experiments/`](experiments/) | Three small programs that write and replay the recorded traces |
| [`revision_jisa/`](revision_jisa/) | [Evidence map](revision_jisa/EVIDENCE_MAP.md), [recorded results](revision_jisa/evidence/README.md), [scripts](revision_jisa/tools/), and the [comparison](revision_jisa/comparison/) with p2panda-auth and ECAC |
| [`revision/`](revision/README.md) | Files that the tests and scripts use, such as signed events for cases in which an event arrives late |
| [`docs/`](docs/) | Rules, formats, and architecture in more detail than the paper |
| [`paper/`](paper/README.md) | The manuscript with its figures and their sources |
| [`results/fixtures/`](results/fixtures/) | The event log that one determinism test reads |

## Build and test

**Requirements**

- Rust 1.85.0. With `rustup`, the file `rust-toolchain.toml` selects it automatically.
- A C/C++ compiler and libclang, to build RocksDB.
- Linux and Python 3 for the scripts in `revision_jisa/`.

```bash
export BINDGEN_EXTRA_CLANG_ARGS="-I$(gcc -print-file-name=include)"
cargo build --workspace --locked --release
cargo test --workspace --locked
```

On a laptop, the tests take about nine minutes and 9 GB of disk space. Expected result: 135 passed, none failed, 10 ignored. Of the ignored tests, two are longer runs that `run_tests.sh` includes (see below), two only write test files, and six are left over from development. The evidence map cites none of those six.

## Reproduce the results

All recorded results come from one version of the code and the scripts. This command must print the identifier in [`FROZEN_SOURCE_ID`](revision_jisa/evidence/jisa-round3-1/FROZEN_SOURCE_ID), `decd1ebc…`:

```bash
bash revision_jisa/tools/source_manifest.sh --id
```

The scripts build without network access and never overwrite an earlier run. Prepare them once:

```bash
cargo fetch --locked
for e in make_policy_logs partition_sim replay_permute; do
  cargo fetch --locked --manifest-path experiments/$e/Cargo.toml
done
export CARGO_TARGET_DIR=/path/outside/this/repository    # needs up to 20 GB
```

### Quick check: one minute

This runs the attack traces and the 500 generated histories of Section 4.2:

```bash
bash revision_jisa/tools/run_tests.sh attacks new-attacks
cat new-attacks/attack_evidence.txt
```

The last line must report 500 histories with 9,069 decisions, 1,173 of them applied. EQuack (`v4`) decides the same under all three timestamp assignments, and the order-based variant (`v3`) changes its decisions in 482 histories.

### All results

| Result in the paper | Command | Time | Recorded in [`jisa-round3-1/`](revision_jisa/evidence/jisa-round3-1/) |
|---|---|---|---|
| Table 1 and Section 4.2: all test suites | `bash revision_jisa/tools/run_tests.sh jisa new-tests` | 26 min | `tests-jisa/` |
| Table 2: two-issuer experiment. Table 1: trust tests | `bash revision_jisa/tools/run_tests.sh maintenance new-two-issuer` | 1 min | `tests-maintenance/` |
| Appendix A: propositions | `bash revision_jisa/tools/run_tests.sh round3 new-propositions` | 3 min | `tests-round3/` |
| Table 1: policy logs in ten delivery orders | `bash revision_jisa/tools/run_traces.sh new-traces revision_jisa/evidence/jisa-round3-1/traces` | 5 min | `traces/` |
| Table 1: mutation check | `bash revision_jisa/tools/mutation_check_trust.sh new-mutation` | 2 min | `mutation/` |
| Table 3 and Section 4.3: costs. Section 4.2: partition | `bash revision_jisa/tools/run_experiments.sh new-measurements` | 22 min | `experiments/` |

The [comparison README](revision_jisa/comparison/README.md) has the commands for p2panda-auth and ECAC, which take less than a minute.

- **Output.** Each command needs a new folder, here `new-…`. The scripts for traces and measurements create it in `revision_jisa/evidence/`. Compare `summary.tsv` (tests, mutation check) or `summary/summary.md` (measurements) with the recorded file. The trace script makes the comparison itself and prints the number of differences.
- **Times.** They were recorded on the laptop of Section 4.3 (Intel Core i7-1355U). Whichever command runs first also compiles the code, which adds a few minutes.
- **Mutation check.** The script changes `crates/core/src/trustview.rs` for a moment and restores it. Do not edit that file meanwhile.
- **Measurements.** The script pins each run to a performance core of an Intel hybrid processor. On other machines, set `PIN_CPU` in `revision_jisa/tools/experiments.conf` to a processor number and add `--pilot` to the command, because the changed file changes the source identifier.

## From the paper to the code

| Paper | Code |
|---|---|
| 2.1 Authority configuration | [`authority.rs`](crates/core/src/authority.rs) |
| 2.1 Roles, scopes, and tags | `role_perms` and `tags_for` in [`policy.rs`](crates/core/src/policy.rs) |
| 3.1 Signed events and timestamps | [`op.rs`](crates/core/src/op.rs), [`hlc.rs`](crates/core/src/hlc.rs), [`crypto.rs`](crates/core/src/crypto.rs) |
| 3.1 Event graph and replay order, Algorithm 1 | [`dag.rs`](crates/core/src/dag.rs) |
| 3.1 Gossip and anti-entropy | [`crates/net/src/`](crates/net/src/) |
| 3.2 and Appendix B: TrustView | [`trustview.rs`](crates/core/src/trustview.rs) |
| 3.2 Credentials | [`vc.rs`](crates/core/src/vc.rs) |
| 3.3 When a grant covers a write | [`policy.rs`](crates/core/src/policy.rs) |
| 3.4 Replay and shared data | [`replay.rs`](crates/core/src/replay.rs), [`state.rs`](crates/core/src/state.rs), [`crdt/`](crates/core/src/crdt/) |
| 3.4 Audit runs | [`audit.rs`](crates/store/src/audit.rs), [`audit_runs.rs`](crates/store/src/audit_runs.rs) |
| 4.1 Reference gate and order-based variant | [`jisa_attacks.rs`](crates/core/tests/jisa_attacks.rs) |
| 4.2 Two-issuer experiment | [`jisa_maintenance.rs`](crates/core/tests/jisa_maintenance.rs), [`jisa_maintenance_audit.rs`](crates/cli/tests/jisa_maintenance_audit.rs) |
| 4.2 Partition | [`bench_sync.rs`](crates/core/src/bin/bench_sync.rs) |
| 4.3 Replay and audit costs | [`bench_policy_replay.rs`](crates/core/src/bin/bench_policy_replay.rs), [`bench_audit_cost.rs`](crates/store/src/bin/bench_audit_cost.rs) |
| Appendix A: propositions | [`jisa_round3.rs`](crates/core/tests/jisa_round3.rs) |

Section 4.4 of the paper lists the limitations. The prototype also contains a few [parts that the paper does not cover](docs/architecture.md#parts-outside-the-paper), for example encrypted fields.

## Names in the code

Some names are older than the paper. They cannot be changed without changing the source version behind the recorded results.

| Name | Meaning |
|---|---|
| `ecac` in crate, command, and variable names | The project's earlier name. It is not the system ECAC by Jacob and Hartenstein, which the paper compares with EQuack |
| `Op`, op | Event |
| `deny_wins` | Reason for skipping a write that no grant covers. The paper's property is called *Explicit grant required* |
| `reference_v4` | The reference gate, the separately written test oracle |
| `reference_v3`, "v3 rule" | The order-based variant |
| `figure6`, "Figure 6" | The history of Figure 7 |
| "Table 1" in tests and test files | The parties and rights of Figure 2 |
| `dag8` | The workload with eight branches |
| `IK-M`, `IK-C`, `SL-M1`, … | Issuer keys and status-list versions of the manufacturer (M) and the contractor (C) |
| `Gc`, `Wc`, C2 | Grant, write, and credential of the second engineer |
| `fgcs`, `round2`, `round3`, `jisa` in file names | Stages of the work on the paper |
| `legacy-compat` | A test mode without authorization for data-only histories, [not used for the paper's results](docs/policy-model.md#authorization-modes) |

[`crates/cli/commands.md`](crates/cli/commands.md) and [`crates/store/sanity.md`](crates/store/sanity.md) are notes from development, and many of their commands no longer work. `ecac-cli --help` lists the current commands.

## Citation and license

Please cite the software with the data in [`CITATION.cff`](CITATION.cff). The code is available under the [MIT License](LICENSE).
