# Code and evidence release plan (PREPARED, NOT EXECUTED; 2026-11-22)

Nothing below was staged, committed, tagged, pushed or archived. Every
command is a proposal for the author. No tag name, commit or DOI is real
until the author creates it. The manuscript may cite an immutable revision
only after it exists and passes the fresh-clone check in step 5.

## 1. Current state (verified 2026-11-22)

- Branch `revision-round2`, HEAD `999571a` (`init`). Remote `origin` =
  `git@github.com:adityasissodiya/equack-core.git`.
- The measured source is the frozen manifest
  `revision_round2/evidence/source_manifest_v2_frozen.txt`: 132 files,
  identifier `a50cd59fb5e6b37c7bc55b83abeac59b5a1814f124dfd6f4944fc2d7511c315c`
  (re-computed today: unchanged). Of the 132 files, 27 are untracked,
  43 are modified tracked files, and 62 are unchanged tracked files.
  HEAD alone therefore does **not** contain the evaluated implementation,
  and the paper's general GitHub link does not identify it.
- Worktree outside the manifest: 7 modified documentation files
  (`README.md`, 6 files in `docs/`), 6 tracked deletions of orphaned root
  files (`examples/{motor_refurbish,multi_peer,offline_edit}.rs`,
  `tests/{convergence,policy_safety,replay_determinism}.rs`; the root
  `Cargo.toml` is a pure workspace, so no build uses them), and 815
  untracked files in total.

## 2. What a reproduction needs

| Group | Paths | Status | Needed? |
| --- | --- | --- | --- |
| Measured source | the 132 manifest paths (`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `crates/**`, `experiments/*/{Cargo.toml,Cargo.lock,src/**}`, 4 driver files in `revision_round2/tools/`) | 27 untracked, 43 modified | **Required** |
| E2 fixture outside the manifest | `results/fixtures/compliance_log.cbor`, SHA-256 `bf65a41eed890e4d6a2b6cf29987b5ebbba74d5fed346fcc96a296868dd2b362`, 56,613 B | untracked | **Required** (see note) |
| Other reproduction tools | `revision_round2/tools/{run_traces.sh,run_tests.sh,mutation_check_trust.sh}` | untracked | Required for the trace rerun, the test runs and the mutation check |
| Round-2 evidence | `revision_round2/evidence/` (420 files, 6.5 MB): `r2-final-1/`, `r2-traces-1/`, `phase*/`, pilots, `FROZEN_SOURCE_ID`, the frozen manifest | untracked | Required as the evidence for the reported numbers |
| Round-1 evidence for retained results | `revision/evidence/` (55 files), `revision/claims.md`, `revision/tools/` | untracked | Required for the E9 sizes not rerun, E10 and E11 |
| Documentation | `README.md`, `docs/` | modified tracked | Recommended (describes the enforced default) |
| Round-2 records | `revision_round2/*.md`, `patches/`, `manuscript/`, `finalization/` | untracked | Recommended (decisions, ledger, claims) |
| Recovery snapshot | `revision_round2/baseline/worktree_snapshot.tar.gz` (11.8 MB) and the other `baseline/` files | untracked | **Optional**; not a reproduction input |
| Manuscript and archives | `EQuack__…/` (paper source), `EQuack_FGCS_Overleaf_Corrected.zip`, `revision_round2/output/*.zip` | untracked | Author's choice; not reproduction inputs |
| Prompts and notes | `EQuack_Claude_Finalization_Prompt.md`, `audit.md` (an earlier task prompt), `revision/fgcs-*`, `revision/ste/` | untracked | Not needed |
| Build outputs | any `target/` directory; builds used an external `CARGO_TARGET_DIR` | — | **Exclude**. The 659 tracked files under `experiments/*/target/` are already in HEAD; leave them unchanged |

E2 fixture note: `crates/core/tests/cross_platform_determinism.rs` writes
the fixture only if it is missing and then asserts the replay digest
`4ea9684a5a81b022ff9cb76dc2d94e601088e772a3420121631f81c9f8bdc2b9`.
Whether a regenerated file is byte-identical to the current one was not
checked (no Rust rerun in this stage). Committing the existing file is the
conservative choice.

Privacy check of the candidate files (read-only):
- No file name that suggests a private key or secret among the untracked
  files. The audit evidence holds public keys only (`node_pk.bin`).
- No e-mail address in the evidence directories.
- 184 evidence files contain absolute local paths (`/home/aditya/…`,
  `/media/aditya/File System 21/…`, session scratch paths). Publishing them
  shows the local user name and directory layout. Editing them would alter
  the evidence, so the choice is to publish them as they are or to leave
  the affected logs out.

## 3. Names (author to choose)

Example names only; none exists: branch `revision-round2` (current) and an
annotated tag such as `fgcs-round2-measured`. A Zenodo archive of the tag
would give a DOI; that is optional and needs the author's account.

## 4. Proposed commands (for review; do not run before approval)

```bash
cd "/media/aditya/File System 21/equack-core"
git switch revision-round2

# (a) measured source: all 132 manifest paths, including the 27 untracked files
grep -v '^#' revision_round2/evidence/source_manifest_v2_frozen.txt \
  | awk '{print $2}' | tr '\n' '\0' | xargs -0 git add --

# (b) inputs and tools outside the manifest
git add -- results/fixtures/compliance_log.cbor \
           revision_round2/tools/run_traces.sh revision_round2/tools/run_tests.sh \
           revision_round2/tools/mutation_check_trust.sh

# (c) documentation and the 6 tracked deletions
git add -- README.md docs
git add -u -- examples tests

# (d) evidence and records (adjust to the author's choice in Section 2)
git add -- revision_round2/evidence revision_round2/*.md revision_round2/patches \
           revision_round2/manuscript revision_round2/finalization \
           revision/evidence revision/claims.md revision/tools

git status --short          # review every staged path before committing
git commit                  # message chosen by the author
git tag -a <tag> -m "<message>"
```

## 5. Required check after the commit exists, before citing it

```bash
tmp=$(mktemp -d)
git clone --no-local --branch <tag> "/media/aditya/File System 21/equack-core" "$tmp/equack"
cd "$tmp/equack" && bash revision_round2/tools/source_manifest.sh --id
# must print a50cd59fb5e6b37c7bc55b83abeac59b5a1814f124dfd6f4944fc2d7511c315c
test "$(sha256sum results/fixtures/compliance_log.cbor | cut -d' ' -f1)" = \
     bf65a41eed890e4d6a2b6cf29987b5ebbba74d5fed346fcc96a296868dd2b362
```

If the identifier differs, the commit is not the measured source. Find the
differing files with `source_manifest.sh --out <new-file>` and a `diff`
against the frozen manifest; do not regenerate the frozen manifest.

## 6. Publication and citation (after step 5 passes)

```bash
git push origin revision-round2
git push origin <tag>
```

Then the manuscript can cite the tag and the full commit hash (and a DOI,
if archived) in the code footnote and the data-availability statement.
Pushing publishes the code; it needs the author's explicit instruction.
