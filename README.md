<div align="center">
  <h1>🦆 equack-core</h1>
  <p><strong>Rust prototype of EQuack: deterministic replay for eventually consistent access control</strong></p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square" alt="License: MIT"></a>
    <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-1.85.0-orange.svg?style=flat-square" alt="Rust 1.85.0"></a>
    <a href="https://github.com/adityasissodiya/equack-core/tree/jisa-submission"><img src="https://img.shields.io/badge/paper%20artifact-jisa--submission-informational?style=flat-square" alt="Paper artifact: tag jisa-submission"></a>
  </p>
</div>

EQuack is an access-control design for settings in which several organizations decide who may change shared data, and devices may work offline for days. One organization may issue a credential while another grants and revokes access with it. Each device keeps a signed history of updates and permission changes. When devices reconnect, they exchange their histories and rebuild the shared state by deterministic replay, so they all agree on which updates keep their effect. Revocation is decided from the signed causal links between events, not from the timestamps that authors choose. Signed audit records tie each decision to the history and configuration that produced it.

This repository holds the prototype, its tests and raw results, and the manuscript of the paper *EQuack: Deterministic Replay for Eventually Consistent Access Control*, written for the Journal of Information Security and Applications (JISA).

> [!NOTE]
> equack-core is a research prototype, not a production access-control system.

## 🏭 Example

This is the running example of the paper. A service contractor sends an engineer to maintain equipment at a factory. The manufacturer issues the engineer's credential **C1** (role *editor*, scope {*mech*}). The site operator grants access with it (**G1**) and is the only party that may revoke. Then the operator revokes (**R1**). Device A has received R1 and rejects the engineer's next update. Device B is offline and applies its update **W2** provisionally under G1.

After reconnection, every replica replays the merged history and reaches the same result:

| Write | Its relation to R1 | After replay |
|---|---|---|
| W1, an earlier write under G1 | R1 has seen W1 | applies |
| W2, Device B's offline write under G1 | R1 has not seen W2, whatever W2's timestamp | skipped (it stays in the log) |
| W3, under the manufacturer's re-grant G2 | G2 has not seen R1, even if G2 is stamped after R1 | skipped |
| W4, under a re-grant G3 | G3 has seen R1 | applies |

An event *has seen* another event if it can reach it through signed parent links. R1's signed links fix which events it has seen, so backdating W2 does not help it.

## ⚙️ How it works

1. **Signed events.** Updates, credentials, grants, revocations and issuer evidence are all events in deterministic CBOR. An event's identifier is `BLAKE3("ECAC_OP_V1" ‖ header)`, signed with Ed25519. Each event names its parents; an event waits in a buffer until all its parents have arrived. The replay order puts parents first and breaks ties by (HLC timestamp, identifier).
2. **Pinned authority configuration.** A file agreed before deployment ([format below](#configuration)) states, for each control key, whose credentials it may grant with, whose issuer keys and status lists it may publish, and whether it may revoke. A control event counts only if its signature verifies and its author holds the matching right. Issuing or holding a credential gives no such right. With no file, the configuration is empty and no write applies.
3. **Credentials and trust evidence.** A grant cites a JWT verifiable credential by `BLAKE3(jwt_bytes)`. Issuer keys and status lists travel in the log as signed events. Replay builds one *TrustView* from the whole event set and checks each credential against it, without contacting the issuer.
4. **When a grant covers a write.** Replay denies every write by default. A write applies only if one accepted grant, citing a valid credential whose subject is the write's author, meets all five conditions:
   1. the write has seen the grant;
   2. the credential's role permits the write's action;
   3. the credential's scope shares a tag with the field the write changes;
   4. the physical time in the write's HLC timestamp lies in the credential window;
   5. every accepted REVOKE that overrides the grant has seen the write.

   A REVOKE overrides every grant for the same subject and role whose credential scope shares a tag with the REVOKE, unless the grant has seen the REVOKE. Only condition 4 reads a timestamp. These are replay rules `equack-replay-v4`.
5. **Full replay.** Every reconciliation replays the whole history from the initial state, so late evidence, such as a REVOKE or a new status list, can change earlier decisions. Checkpoints serve reads only. Authorized writes update CRDTs: a multi-value register (MVReg) and an observed-remove set (OR-Set).
6. **Audit runs.** An audited replay appends a run of signed, hash-linked records: a context record (rule version, digests of the event set and the configuration), one record per write decision with its reason, and an end record with the decision and state digests. Chain verification (`audit-verify-chain`) checks the hash links and signatures; against a pinned head, a record hash obtained out of band, the store's verifier detects any change up to that head. `audit-verify-full` replays the current history and reports the latest run as verified, stale, incomplete or mismatched.
7. **Networking (optional).** libp2p gossipsub announcements and frontier-based sync.
8. **Confidentiality (experimental).** Per-tag XChaCha20-Poly1305 encryption with key grants. It is incomplete and was not evaluated.

The configuration also selects the authorization mode. `enforced`, the default, applies the rules above to every write; the paper describes only this mode. `legacy-compat` must be selected explicitly and serves only DATA-only baselines: if the history contains no GRANT or REVOKE, it applies every validly signed write, and otherwise the rules above. The switch looks only at event types, so a GRANT or REVOKE from any key, even one that holds no right and that replay rejects, turns the rules on (`crates/core/tests/round2_mode.rs`, test `p1_legacy_opt_in_reproduces_the_previous_automatic_result`). `legacy-compat` gives no credential guarantee; do not use it in a deployment.

## 📂 Repository layout

| Path | Contents |
|---|---|
| `crates/core` | Events, causal graph, HLC, replay, policy, trust, credentials, CRDTs; benchmark binaries in `src/bin/` |
| `crates/store` | RocksDB persistence, checkpoints, audit writer and verifier |
| `crates/net` | Optional libp2p gossip and sync |
| `crates/cli` | The `ecac-cli` command-line tool and its end-to-end tests |
| `experiments/` | Stand-alone tools for the correctness traces: `make_policy_logs`, `replay_permute`, `partition_sim` |
| `revision_jisa/` | Evidence for the JISA version: [evidence map](revision_jisa/EVIDENCE_MAP.md), run scripts, recorded runs, frozen source snapshots |
| `revision_round2/`, `revision/` | Evidence of the two earlier review rounds, kept for comparison |
| `paper/` | Manuscript: LaTeX source, built PDF, figure PDFs and their draw.io sources |
| `archive/` | Retired figures |
| `docs/` | Design notes (architecture, protocol, policy, audit) and the earlier evaluation |
| `scripts/`, `tools/`, `results/`, `deploy/` | Earlier evaluation pipelines, their results, and Docker network experiments |
| `fixtures/`, `fixtures_m5/`, `trust/`, `schemas/` | Test inputs, sample trust files, protocol and credential schemas |

Crate and command names keep the project's earlier name, ECAC: `ecac-core`, `ecac-store`, `ecac-net`, `ecac-cli`.

## 🚀 Getting started

### Requirements

- **Rust 1.85.0**, pinned in `rust-toolchain.toml`; `rustup` installs it. `flake.nix` provides the same toolchain in a Nix shell (`nix develop`).
- **A C/C++ compiler and libclang** to build RocksDB.
- **Python 3** (standard library) for `revision_jisa/tools/aggregate.py`; matplotlib only for the older plot scripts.

### Build and test

```bash
cargo build --workspace --locked --release
cargo test --workspace --locked
```

If the build of `zstd-sys` or `librocksdb-sys` stops with `'stddef.h' file not found`, set `BINDGEN_EXTRA_CLANG_ARGS="-I$(gcc -print-file-name=include)"` and build again. The audit tests and commands need the `audit` feature, for example `cargo test -p ecac-store --features audit --locked`; `revision_jisa/tools/run_tests.sh` runs every suite with the right features.

### Try the CLI

Replay the E3 policy log from the paper's traces under its configuration:

```bash
ECAC_AUTHORITY=revision_jisa/evidence/jisa-traces-1/e3-policy.cbor.authority.toml \
  cargo run --release --locked -p ecac-cli -- \
  replay revision_jisa/evidence/jisa-traces-1/e3-policy.cbor
```

```text
{"objects":[{"id":"o","fields":[{"name":"x","project":"76343939","type":"mv","winners":["76343939"]}]}],"processed_count":1004}
digest=8da8b49e9e10e012aaa72adefb75f79f63c0df12f5034ec5ab1452d346633fbf
```

The log holds 1,004 events: an issuer key, a credential, a grant, 500 writes, a REVOKE and 500 more writes, all to the field `o.x`. The REVOKE has seen the first 500 writes, so they apply, and `o.x` ends at `v499` (printed in hex as `76343939`). The REVOKE has not seen the 500 later writes, so they are skipped. The digest equals the one recorded in `revision_jisa/evidence/jisa-traces-1/e3_outcomes.txt`. Without `ECAC_AUTHORITY`, the configuration is empty, no write applies, and the state is `{"objects":[],"processed_count":1004}`.

`cargo run -p ecac-cli -- --help` lists all commands.

### Configuration

The CLI reads the configuration from the path in `ECAC_AUTHORITY`, else from `./trust/authority.toml`. The repository ships no `trust/authority.toml`, so without `ECAC_AUTHORITY` the configuration is empty. The format, with the rights of the site operator and the manufacturer from the example (issuer IDs are illustrative):

```toml
mode = "enforced"                           # optional; "enforced" (default) or "legacy-compat"

[[principal]]
name = "site operator"                      # optional label, not part of the digest
pk = "<64 hex chars: Ed25519 public key>"
trust_for = []                              # issuers whose keys and status lists it may publish
grant_for = ["manufacturer", "contractor"]  # issuers whose credentials it may grant with ("*" = any)
revoke = true                               # whether it may revoke

[[principal]]
name = "manufacturer"
pk = "<64 hex chars: Ed25519 public key>"
trust_for = ["manufacturer"]
grant_for = ["manufacturer"]
revoke = false
```

Every replica must use the same file. Its digest (domain `ECAC_AUTHORITY_V2`) covers the mode, and every audit run records it. See `crates/core/src/authority.rs`.

## 🔁 Reproducing the paper's evidence

[`revision_jisa/EVIDENCE_MAP.md`](revision_jisa/EVIDENCE_MAP.md) maps each finding of the paper's Section 4 to the test or benchmark that checks it and to the file that holds the output. All recorded runs used one frozen source. Its identifier is a SHA-256 over the code, the lockfiles and the measurement scripts; check a checkout with:

```bash
bash revision_jisa/tools/source_manifest.sh --id
# must print 032364a45b8a2ba0001894fc78fd1095337def87ec9b91b783b6db2533e4444b
```

The run scripts build offline and refuse to overwrite earlier runs. Fetch the dependencies once and keep build output outside the repository:

```bash
cargo fetch --locked
for e in make_policy_logs partition_sim replay_permute; do
  cargo fetch --locked --manifest-path experiments/$e/Cargo.toml
done
export CARGO_TARGET_DIR=/path/outside/the/repository/target

bash revision_jisa/tools/run_tests.sh jisa revision_jisa/evidence/<new-dir>  # test suites and attack traces
bash revision_jisa/tools/run_traces.sh <new-run-id>                         # correctness traces E1-E7
bash revision_jisa/tools/run_experiments.sh <new-run-id>                    # measurements, Parts A-D
```

`run_traces.sh` and `run_experiments.sh` stop if the source differs from the frozen one. The recorded runs are in `revision_jisa/evidence/`:

| Run | Made by | Contents |
|---|---|---|
| `jisa-tests-1/` | `run_tests.sh jisa` | Test suites and attack traces; every suite in `summary.tsv` exited 0 |
| `jisa-traces-1/` | `run_traces.sh` | Delivery orders, policy logs, partition simulator, audit lifecycle |
| `jisa-final-1/` | `run_experiments.sh` | Measurements, Parts A-D; aggregated tables in `summary/` |
| `jisa-mutation-1/` | `revision_round2/tools/mutation_check_trust.sh` | Each of seven mutations of the trust-conflict rules makes a test fail |

Timings depend on the machine. The recorded ones come from one laptop (Intel Core i7-1355U) without a fixed CPU frequency.

**Older pipelines.** `scripts/reproduce.sh`, the `Makefile` targets and `tools/scripts/` belong to earlier rounds of the evaluation and did not produce the JISA evidence. The numbers in `docs/eval/` are historical; some depend on checkpoint continuation, which the current code no longer has.

## 📊 Results (JISA version)

From Section 4 of the paper. The evidence map names the test and the output file for each finding.

| Property | What the tests showed |
|---|---|
| Authority binding | Grants, re-grants and REVOKEs by keys without the configured right had no effect. No key without the trust right could register an issuer key or change an issuer's status list. Eight tests with conflicting trust evidence chose the same evidence in all eight delivery orders. |
| Default deny | A write that had not seen its grant was denied, although it was stamped after the grant. |
| Revocation safety | Twenty writes that a REVOKE had not seen, backdated to before it, were skipped; the three it had seen kept their effect. A future-dated re-grant that had not seen the REVOKE did not restore access; one that had seen it did. The earlier order-based rule applied all 20 backdated writes and let the future-dated re-grant restore access. |
| Agreement | Two policy logs with a REVOKE each gave one state digest in ten delivery orders. Every replay path, including one that names a checkpoint, matched full replay. |
| Accountability | With a pinned head, chain verification rejected a bit flip, a deleted record and two exchanged records. Verification told stale, incomplete and mismatched runs apart. |

**Timestamp comparison.** 500 generated histories were each built with three timestamp assignments: increasing, random and decreasing. Across the 500 histories, every assignment gave the same 9,069 apply/skip decisions (1,173 applied), and they matched a separately written reference implementation. Under the earlier order-based rule, new timestamps changed decisions in 482 of the 500 histories.

**Simulated partition.** Three replicas ran in one process. The isolated replica provisionally applied 300 writes of a revoked subject, 50 of them stamped before the REVOKE. After reconciliation, every replica skipped these writes and applied the other 600, with the same state and decision digests in all three delivery orders.

**Costs.** Median time of full replay with access checks, five trials:

| Writes | Chain | Eight branches |
|---:|---:|---:|
| 10,000 | 372 ms | 390 ms |
| 100,000 | 3,695 ms | 8,168 ms |

Peak memory at 100,000 writes was about 175 MiB. Persistent auditing raised the median replay time of a 1,024-write chain from 38.6 ms to 902.1 ms, and each audited run wrote about 423 KiB of records.

## 🔐 Guarantees and limits

The paper assumes that configured control keys and issuer keys are trusted, that subjects and their timestamps and parent links are not, and that every event eventually reaches every correct replica. Under these assumptions the design provides six properties:

- **Offline verifiability.** A replica checks events, credentials and issuer evidence against the events it holds and its configuration, without contacting an issuer or a server.
- **Authority binding.** Only configured keys with the matching right can grant, revoke or publish issuer evidence.
- **Default deny.** In enforced mode, a write changes the state only if an accepted grant that cites a valid credential covers it.
- **Revocation safety.** Under a grant that a revocation overrides, a write has no effect unless the revocation has seen it, whatever the write's timestamp.
- **Agreement.** Replicas with the same events, configuration and initial state compute the same decisions and state, whatever the delivery order.
- **Accountability.** Audit runs link each decision to its history and configuration. Changes to the records up to a pinned head are detected, and the decisions can be rechecked by replay.

Appendix A of the paper states the main guarantees as theorems with proof arguments, which are not mechanically verified.

**Limits.**

- Offline decisions stay provisional until the revocation evidence arrives and replay runs. Replay cannot undo physical effects.
- Under the grants it overrides, a REVOKE also removes honest writes that it has not seen (strong removal). An operator who synchronizes before revoking keeps them.
- A status-list revocation removes every write that relies on the credential, including earlier ones.
- Credential windows rely on author timestamps: a write made after expiry can be stamped inside the window. A REVOKE issued at expiry closes this gap.
- Audit verification protects records only up to a pinned head. Rechecking an earlier run needs its original inputs, which the chain does not keep.
- There is no availability guarantee: the store admits every validly signed event, so flooding is possible.
- If configured keys publish conflicting trust evidence by mistake, the replay order decides which evidence wins, and author timestamps can affect that order.
- Every reconciliation replays, and every audit run records, the whole history. There is no log compaction.
- The configuration is a static file, with no delegation, no rotation of control keys and no process for changing it.
- Credential validation omits JSON-LD processing and selective disclosure.
- The measurements come from one laptop, synthetic workloads and simulated transport.

## 📚 Documentation

| Document | Contents |
|---|---|
| [`docs/policy-model.md`](docs/policy-model.md) | Policy model; its section *Revocation wins (replay rules v4)* states the current rules |
| [`docs/architecture.md`](docs/architecture.md) | System architecture |
| [`docs/protocol.md`](docs/protocol.md) | Event encoding and sync protocol |
| [`docs/audit.md`](docs/audit.md) | Audit records, runs and verification |
| [`revision_round2/semantics.md`](revision_round2/semantics.md) | Authorization modes and trust-conflict rules, with the code and tests for each rule |

The notes in `docs/` were written during development and partly updated in the 2026-11 revision; some sections describe superseded rules. Where they differ, the paper and the evidence map apply.

## 📖 Paper and citation

- **Paper.** *EQuack: Deterministic Replay for Eventually Consistent Access Control*, written for the Journal of Information Security and Applications (JISA). The source and figures are in [`paper/`](paper/).
- **Cited version.** The paper cites tag [`jisa-submission`](https://github.com/adityasissodiya/equack-core/tree/jisa-submission) (commit `7535809`). The code and the recorded evidence have not changed since, so the source identifier is the same. Later commits added the manuscript and revised the evidence map: the copy of the map in the tag describes the earlier Section 4 (a Table 2 with 18 attack vectors), the current copy the revised one.
- **Citing the software.** Use [`CITATION.cff`](CITATION.cff), or:

```bibtex
@misc{equackcore2026,
  author       = {Sissodiya, Aditya},
  title        = {{equack-core}},
  howpublished = {Source code, \url{https://github.com/adityasissodiya/equack-core}},
  year         = {2026},
  note         = {Tag \texttt{jisa-submission}, commit \texttt{7535809580cc}}
}
```

## 📄 License

[MIT](LICENSE)
