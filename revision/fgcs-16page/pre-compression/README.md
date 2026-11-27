# Pre-compression snapshot (2026-11-20)

This is the state at the start of the 16-page task: the 17-page FGCS-formatted
manuscript, i.e. the result of patch 04. Do not edit these files:

- `tools/compress.py` reads `manuscript/equack.tex` as its input.
- Patch 05 uses this folder as its base.

| Path | Content |
| --- | --- |
| `manuscript/` | Copy of the manuscript directory: `equack.tex`, `equack.bib`, all diagrams, the photographs and the 17-page `equack.pdf`. It includes the removed Figure 3: `diagrams/userFacingJourney-composite.{tex,pdf}` and `diagrams/userFacingJourney.drawio.pdf`. |
| `manuscript.sha256` | SHA-256 of every file in `manuscript/` |
| `BUILD-baseline.txt` | Build command and result of rebuilding `manuscript/`: 17 pages, identical text, 0 differing pixels |
| `export17/` | The 17-page outputs of the formatting stage: `EQuack_FGCS.pdf`, `EQuack_FGCS_Source.zip`, the export folder and `PATH_MAP.tsv` |
| `git-head.txt`, `git-status.txt` | Git HEAD and `git status --short` at the start |
| `source-digest.txt` | Code source digest at the start (`revision/tools/source_digest.sh`) |
| `patches.sha256` | SHA-256 of patches 01–04 at the start |

The changes and the steps that were tried are described in `../CHANGELOG.md`.
