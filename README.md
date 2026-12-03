<div align="center">
  <h1>🦆 equack-core</h1>
  <p><strong>Eventually Consistent Access Control with Deterministic Deny-Wins Replay.</strong></p>
  <p>
    <a href="https://github.com/adityasissodiya/equack-core/actions"><img src="https://img.shields.io/badge/build-passing-brightgreen?style=flat-square" alt="Build"></a>
    <a href="https://github.com/adityasissodiya/equack-core/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg?style=flat-square" alt="License"></a>
    <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.85%2B-orange.svg?style=flat-square" alt="Rust Version"></a>
  </p>
</div>

> A Rust implementation of a deterministic access-control substrate built around a signed, hash-linked causal operation log with VC-backed authorization, in-band trust, tamper-evident audit, and reproducible evaluation artifacts.

## 📂 Repository Layout

```
crates/
  core/       Deterministic core: ops, DAG, HLC, replay, policy, trust, CRDTs, crypto
  store/      RocksDB-backed persistence, checkpoints, audit writer/reader
  net/        libp2p networking, gossip, sync protocol
  cli/        CLI tool, benchmarks, server, e2e tests
              (integration tests live in crates/*/tests, examples in crates/*/examples)
fixtures/     Test fixtures (CBOR logs, JWTs)
schemas/      Protocol and VC schema artifacts
scripts/      Reproduction, golden-artifact verification, sanity tests
tools/        M7 evaluation grid scripts, checks, plotting
docs/         Architecture, protocol, policy, audit, evaluation documentation
  eval/       Evaluation results, plots, and methodology
deploy/       Docker and partition-simulation tooling
```

## 🚀 Quick Start

### 📋 Prerequisites

- **Rust 1.85** (pinned via `rust-toolchain.toml`; installed automatically by `rustup`)
- A C toolchain for RocksDB (the `rocksdb` crate requires `libclang` and a C compiler)
- **Python 3** and `matplotlib` (only for plotting scripts)

### 🛠️ Build

```bash
cargo build --workspace --locked --release
```

### 🧪 Test

```bash
cargo test --workspace --locked
```

### 📊 Reproduce Paper Artifacts

**EQuack paper (JISA version).** The tests, run outputs and source manifest behind the paper's threat analysis (Section 4) are in `revision_jisa/`. [`revision_jisa/EVIDENCE_MAP.md`](revision_jisa/EVIDENCE_MAP.md) maps each row of Table 2 and each claim of Section 4 to its test and output file. The scripts below belong to an older evaluation pipeline and did not produce that evidence.

The canonical reproduction script builds the workspace, runs all benchmark scenarios, generates audit and trust artifacts, computes SHA-256 hashes, and bundles a deterministic tarball:

```bash
scripts/reproduce.sh
```

Outputs land in `docs/eval/out/`. To verify against a golden artifact set:

```bash
scripts/golden.sh /path/to/golden-artifacts.tar.gz
scripts/verify_golden.sh
```

The `Makefile` provides shorthand targets:

| Target           | Description                              |
|------------------|------------------------------------------|
| `make test`      | Run workspace tests                      |
| `make repro`     | Run `scripts/reproduce.sh`               |
| `make verify-golden` | Verify against golden artifacts      |
| `make m7`        | Run M7 evaluation grid (quick mode)      |
| `make plots`     | Generate evaluation plots                |

## 🏗️ Design Overview

equack-core is a deterministic state machine driven by a signed, hash-linked operation log:

1. **Signed operations** -- Each op has a canonical CBOR header (parents, HLC, author key, payload). Op-ids are `BLAKE3("ECAC_OP_V1" || canonical_header)`, signed with Ed25519.

2. **Causal DAG** -- Ops reference parents, forming a DAG. A pending-parent buffer holds children until all parents arrive. Deterministic topological order breaks ties by `(HLC, op_id)`.

3. **Default-deny replay, revocation wins** -- Replay walks the DAG in topo order. A data op applies only if a valid VC-backed epoch covers it (role/tag table); otherwise it is deterministically skipped. Coverage is causal (replay rules `equack-replay-v4`): the op must causally follow the GRANT, and every matching accepted REVOKE that does not precede the GRANT must have seen the op. A revoked subject therefore cannot backdate writes past a revocation, and a concurrent re-GRANT does not reopen access; see `docs/policy-model.md`. This holds in every history, including histories without GRANT/REVOKE events (authorization mode `enforced`, the default). The earlier automatic rule (a log without GRANT/REVOKE events applies all valid data) is available only as the explicit mode `legacy-compat` in the configuration file; it is outside the credential-enforcement guarantee and is used for CRDT-only tests and the DATA-only performance baseline.

4. **VC-backed authorization** -- Grants reference JWT-VCs via `cred_hash = BLAKE3(jwt_bytes)`. VC verification checks EdDSA signatures, time windows, scopes, and revocation status.

5. **In-band trust, pinned authority** -- Issuer keys, key revocations, and status lists are signed ops. A TRUST, GRANT, KeyGrant or REVOKE event counts only if its signature verifies and its author holds the right in the pinned control-plane configuration (`trust/authority.toml` or `ECAC_AUTHORITY`; see `crates/core/src/authority.rs`). An empty configuration authorizes nothing, so no data op applies. The configuration digest (domain `ECAC_AUTHORITY_V2`) covers the authorization mode; audit runs recorded under another mode, an older digest domain or another rule version are reported as stale. The `TrustView` is one snapshot of the complete event set (first-wins keys, latest-complete status list per `(issuer, list)`).

6. **CRDT state** -- Authorized writes drive CRDTs (MVReg, OR-Set). Deterministic replay ensures identical final state for a fixed op-log.

7. **Durable store** -- RocksDB persistence. Checkpoints store materialized state for reads only; replay always starts from the initial state (checkpoint continuation was removed because late events can sort before the checkpoint boundary).

8. **Networking** -- Optional libp2p layer with gossipsub announcements and frontier-based sync.

9. **Audit** -- Ed25519-signed, BLAKE3-linked audit log. Each audited replay is one run bound to the event-set digest, the authority digest and the rule version. `audit-verify-full` reports the latest run as verified, stale (history changed), incomplete, or mismatched.

10. **Confidentiality** *(experimental, not part of the evaluated system)* -- Per-tag XChaCha20-Poly1305 encryption with VC-backed key grants. Key rotation is not authorized by replay. Functionally incomplete (over-redacts).

### 📚 Documentation Reference

| Document | Description |
|----------|-------------|
| 📐 [`docs/architecture.md`](docs/architecture.md) | System architecture |
| 🔌 [`docs/protocol.md`](docs/protocol.md) | Wire protocol |
| 🛡️ [`docs/policy-model.md`](docs/policy-model.md) | Policy semantics |
| 🔎 [`docs/audit.md`](docs/audit.md) | Audit subsystem |
| 📈 [`docs/eval/RESULTS.md`](docs/eval/RESULTS.md) | Evaluation results |

## 🌟 Highlighted Evaluation Results

> **Note:** Full plots and detailed metrics are available in [`docs/eval/plots/`](docs/eval/plots/).

Results were regenerated in the 2026-11 revision; see `revision/` for the
claim-to-artifact table and raw data. Earlier numbers in `docs/eval/` that
depend on checkpoint continuation (E10 speedup, incremental columns) are
historical and are not supported by the current code.

## 🔐 Guarantees

- **Deterministic replay**: identical op set and trust inputs produce identical state, regardless of insertion order or crash boundaries.
- **Deny-wins safety**: any VC verification failure causes data ops to be skipped, never partially applied.
- **In-band trust correctness**: TrustView assembly is deterministic and accepts only signature-valid trust events from keys with the pinned `trust_for` right.
- **Crash consistency**: RocksDB writes are crash-safe; no op is visible without all parents present.
- **Audit integrity**: append-only, hash-linked, signed log; the latest run is checked against a full replay of the current history.
- **Reproducible artifacts**: `scripts/reproduce.sh` yields bit-for-bit identical outputs for the same commit and toolchain.

## ⚠️ Limitations

- **Confidentiality**: per-tag encryption is implemented but functionally incomplete (authorized subjects still see `<redacted>`).
- **Trust model**: no StatusPointer support, no multi-issuer quorums, no advanced key rollover.
- **Networking**: not part of the reproduction pipeline; optional and tested separately.
- **Audit repair**: chain verification truncates a partial trailing record in the last segment (crash tail) in place; other corruption fails verification.
- **Authority configuration**: static and out of band; no delegation, no rotation of control keys, no governance of configuration changes. All replicas must use the same file.
- **Checkpoints**: no checkpoint-resumed replay; every replay is a full replay.

equack-core is a research prototype, not a production access-control system.

## ⚙️ Toolchain

| Component | Version |
|-----------|---------|
| Rust | 1.85.0 (`rust-toolchain.toml`) |
| Nix shell | `flake.nix` (same toolchain) |
| Build | `cargo build --locked --release` |

## 📄 License

[MIT](LICENSE)

## 📖 Citation

See [`CITATION.cff`](CITATION.cff) for machine-readable citation metadata.
