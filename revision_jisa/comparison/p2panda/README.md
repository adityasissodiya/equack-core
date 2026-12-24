# p2panda-auth 0.5.2 harness

Runs the logical trace of the two-issuer maintenance experiment
(`crates/cli/tests/fixtures/jisa_maintenance/trace.json`) through
p2panda-auth 0.5.2 with its default resolver, `StrongRemove`.

    # once, because the script builds without network access
    rustup toolchain install stable
    cargo +stable fetch --locked --manifest-path revision_jisa/comparison/p2panda/Cargo.toml

    bash revision_jisa/comparison/p2panda/run.sh [<new-output-file>]

The recorded output is
[`p2panda_output.txt`](../../evidence/jisa-round2-1/comparison/p2panda_output.txt).

- Pinned dependency `p2panda-auth = "=0.5.2"`, own `Cargo.lock`, own
  `[workspace]`: the harness is outside the equack workspace and its
  dependency graph. The script builds with `--locked --offline`.
- Toolchain: p2panda-auth 0.5.2 uses edition 2024 and `if let ... &&` chains,
  so it needs Rust >= 1.88; the repository's pinned 1.85.0 cannot build it. The
  script uses `$P2PANDA_TOOLCHAIN` (default `stable`; the recorded runs used
  rustc 1.90.0) and prints the versions and file hashes it ran with.
- Build output goes to `$CARGO_TARGET_DIR_P2PANDA` (default
  `${TMPDIR:-/tmp}/equack-p2panda-target`).

## Projection

| EQuack event | p2panda-auth |
|---|---|
| pinned configuration | `CFG`: Create by the operator with the operator and the manufacturer as Manage members |
| GRANT (author, subject, credential) | Add(subject, Write) by the same author; the credential is an annotation only |
| REVOKE (author, subject) | Remove(subject) by the same author |
| TRUST (issuer key, status list), CRED | no counterpart |
| DATA write | application data, outside p2panda-auth |

**Reachability.** A group operation's dependencies are the maximal group
operations in its causal past in the trace (`CFG` if there is none). If a
group operation a is in the causal past of b, then a is one of b's
dependencies or lies in the past of one, so b reaches a in the projection;
conversely, every dependency is in b's causal past. Reachability among group
operations is therefore unchanged. p2panda-auth
records no edge between a group operation and application data. A write is
checked at the maximal accepted group operations in its causal past, and the
harness takes the edges from group operations to writes (for example, R1 has
seen W1) from the trace. The application's own causal graph would hold them.

**Representation gaps.** Manage includes removal, so the manufacturer's
"grant but not revoke" right (Figure 2 of the paper) cannot be expressed; no event in the
trace has the manufacturer remove anyone. The contractor has no group
operation. Issuer keys, credentials and status lists have no counterpart.

## Rules applied to writes (supplied by the application)

p2panda-auth decides group membership only. The notes
(adz, "Notes on building a convergent, offline-first Access Control CRDT",
p2panda, 27 Aug 2025; `p2panda_auth2025`) leave data to the application and
describe two patterns: a "weak" one, which excludes a removed member's
messages from the point the application learns of the removal, and a
"guaranteed eventual consistency" one, which "removes the data from the point
where the group changed, including concurrent messages". The weak pattern
depends on local delivery time, so it is not evaluated on the trace.

- **A1:** a write counts only if its author holds Write access in the group
  state at the write's dependencies (`GroupCrdtInnerState::state_at`).
- **A2 (guaranteed-consistency pattern):** a write is also removed if an
  accepted Remove of its author is concurrent with it. A later re-add does not
  restore it, matching resolver rule 3 ("they are still a member of the group
  but all of their concurrent actions are invalidated").

The output prints native membership (at the heads and at each write's
dependencies), the resolver's filter, validation rejections, and the A1 and
A1+A2 results separately. It also has explicit rows for the issuer status
change and for audit, neither of which has a p2panda-auth input. Each history
is processed in every dependency order of its group operations, and the
results are required to be identical.
