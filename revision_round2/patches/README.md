# Round-2 patches

These patches contain the round-2 changes to source, tests and documentation
relative to the preserved round-2 baseline. The earlier round-1 patches in
`revision/patches/01…04` are unchanged history. The round-1 changes are
part of the baseline below.

| File | Content |
| --- | --- |
| `01-round2-code-tests.patch` | `crates/`, `experiments/` sources (not the tracked `experiments/*/target/` build outputs), Cargo files. 32 files: 22 modified, 10 new. |
| `02-round2-docs.patch` | `README.md`, `docs/`. 5 files. |
| `03-manuscript-reconcile.patch` | Manuscript `equack.tex`: repository version `ad4ea21a…` → author-supplied corrected version `10e7c3cd…` (D-001: A). Same content as the archive's own `manuscript-corrections.patch`. |
| `04-manuscript-round2-content.patch` | Manuscript technical revision (Phase 6): `equack.tex` `10e7c3cd…` → `28cb3701…` (18 pages), and `equack.bib` (resolver URLs removed from four DOI fields). |
| `05-manuscript-round2-16page.patch` | Page-budget changes back to 16 pages, plus five evidence corrections found in review: `equack.tex` `28cb3701…` → `539ebf8a…`. See `revision_round2/manuscript/LEDGER.md` §C. |
| `06-manuscript-diagrams.patch` | Diagram restoration (D-008, 2026-11-23): user-facing journey and gossip/anti-entropy figures back, text that the figures carry removed; 17 pages. `equack.tex` `539ebf8a…` → `0ea7e3be…`. See `revision_round2/manuscript/LEDGER.md` §E. |
| `*.stat` | `git diff --stat` of each patch |
| `patches.sha256` | SHA-256 of the patches |
| `verification.txt` | baseline identity and verification result |

Not in the patches:

- `revision_round2/` itself (documents, tools, evidence) is delivered as
  plain files.
- `equack.pdf` in the manuscript directory, a build output. The final PDF
  is in `revision_round2/output/EQuack_FGCS_Overleaf_Round2.zip`.
- The manuscript patches touch only `equack.tex` and `equack.bib`. No
  diagram or photograph changed in round 2. Patch 05 stopped referencing
  `gossip-sync.drawio.pdf`; patch 06 references it again, together with
  `userFacingJourney-composite.pdf` (both files were always in the
  directory). Still unreferenced: `key-rotation-confidentiality.drawio.pdf`,
  `fig-eval-replay-cost.tex`, `fig-eval-replay-throughput.tex` (D-008).

## Baseline identity

- Git HEAD `999571a50815edf57624ec02d87456bc9b40c2d1` (`init`).
- Minus the 6 tracked files deleted in round 1
  (`revision_round2/baseline/deleted_tracked.txt`).
- Plus the worktree snapshot `revision_round2/baseline/worktree_snapshot.tar.gz`:
  SHA-256 `dede705b39b3ddbd534f3a7536fe2735419694ff3df749a5da431ace00f8e4ee`,
  348 files, listed in `snapshot_manifest.sha256`. It was captured on
  2026-11-21 before any round-2 change.

## Apply

```bash
mkdir base && cd base                       # an empty directory
git -C <repo> archive 999571a50815edf57624ec02d87456bc9b40c2d1 | tar -x
xargs -d '\n' rm -f -- < <repo>/revision_round2/baseline/deleted_tracked.txt
tar -xzf <repo>/revision_round2/baseline/worktree_snapshot.tar.gz
sha256sum --quiet -c <repo>/revision_round2/baseline/snapshot_manifest.sha256
git apply <repo>/revision_round2/patches/01-round2-code-tests.patch
git apply <repo>/revision_round2/patches/02-round2-docs.patch
git apply <repo>/revision_round2/patches/03-manuscript-reconcile.patch
git apply <repo>/revision_round2/patches/04-manuscript-round2-content.patch
git apply <repo>/revision_round2/patches/05-manuscript-round2-16page.patch
git apply <repo>/revision_round2/patches/06-manuscript-diagrams.patch
```

Patches 03–06 apply in this order. They are independent of 01 and 02.

`git apply` works in a plain directory; it does not need a Git
repository. The patches are binary-safe (`--binary --full-index`).

## Verification (done on 2026-11-21)

`revision_round2/tools/make_patches.sh` rebuilt the baseline in a scratch
directory and checked the snapshot hashes. It then created the patches with
Git and applied each one to a second, fresh baseline. Every in-scope file of
the result equals the working tree byte for byte, and no file that should
be deleted remains (`verification.txt`).

To regenerate:

```bash
bash revision_round2/tools/make_patches.sh <new-output-dir> <new-scratch-dir-outside-repo>
```

## Manuscript patches (2026-11-22)

Patches 03–05 were created with `git diff --no-index --full-index` from the
stage snapshots in `revision_round2/manuscript/snapshots/`. They were
verified as follows:

- the baseline manuscript was extracted from `worktree_snapshot.tar.gz`
  into an empty directory;
- `git apply` of 03, 04 and 05 in order succeeded;
- the resulting `equack.tex` and `equack.bib` equal the working tree byte
  for byte.

Details are in `verification.txt`.

