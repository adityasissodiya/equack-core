# JISA revision: decisions

Branch `revision-round2`, HEAD `999571a`. Nothing is committed. Commit, tag
and push need the author's explicit approval (round-2 decision D-007 is
still open).

## J-001 Venue (2026-11-25)
The paper targets the Journal of Information Security and Applications
(JISA). The starting manuscript is the author's folder
`site-work/EQuack_JISA_Overleaf_Review/` (`equack.tex` `50f16291…`,
15 pages). Snapshot: `snapshots/jisa-overleaf-2026-11-24.tar.gz`. It is
never edited in place; the working copy is `manuscript/work/`.

## J-002 Revocation wins (author decision, 2026-11-25)
Replay rules v4 (`equack-replay-v4`) replace the replay-position rule (v3).
A write `w` is covered by an accepted GRANT `g` iff `g -> w`, the role and
scope permit it, its HLC is inside the credential window, and `w -> r` for
every accepted matching REVOKE `r` that does not precede `g` (NOT `r -> g`).

Reason: under v3 a revoked subject could backdate writes (old parents, an
HLC below the REVOKE's) and have them applied, and a concurrent GRANT with
a later timestamp reopened access. Authorization now depends only on the
causal DAG, the pinned configuration and the credential windows.

Residual risk: the credential window compares author-chosen timestamps.
Mitigation: revoke at expiry.

## J-003 New code freeze (author decision, 2026-11-25)
Source manifest scheme v3 (`tools/source_manifest.sh`) is the v2 allowlist
with `revision_jisa/tools` in place of `revision_round2/tools`.

- Frozen source: `evidence/FROZEN_SOURCE_ID` = `032364a4…` (133 files).
- Archive: `snapshots/jisa-frozen-source-032364a4.tar.gz`, `12acd53f…`.
- Changes relative to the round-2 freeze `a50cd59f…`: `policy.rs`,
  `replay.rs`, `bench_sync.rs` (E8 now expects 600 authorized / 300
  revoked), `bench_policy_replay.rs`, comment updates in
  `bench_adversarial.rs` and `r2fixture/mod.rs`, eight test files ported to
  v4, and the new `crates/core/tests/jisa_attacks.rs`.

## J-004 Paper structure (agreed 2026-11-25)
- Requirements Req1–Req5 become named properties. Each is cited at the
  mechanism that provides it.
- §4 becomes a threat analysis:
  - a capability-based adversary;
  - a capability × property matrix;
  - attack vectors with their evidence and outcome (prevented, detected,
    bounded, not prevented);
  - STRIDE only as a cross-check.
- Opaque labels (A1, B1, E1–E13, T1–T4, Req1–Req5) are removed from the
  text, because the author found they increase reader load.
