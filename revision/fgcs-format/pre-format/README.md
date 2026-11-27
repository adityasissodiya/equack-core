# Pre-format snapshot (2026-11-20)

`manuscript/` is an exact copy of the working manuscript directory at the start of
the FGCS formatting task, before any change: the IEEEtran manuscript after the
technical revision and the STE-guided wording pass. It is the base of
`revision/patches/04-manuscript-format.patch`. It is not the older baseline in
`revision/snapshots/`, which contains withdrawn claims.

| File | Content |
| --- | --- |
| `manuscript/` | `equack.tex`, `equack.bib`, `diagrams/`, `photographs/`, and the compiled `equack.pdf` (16 pages) |
| `manuscript.sha256` | SHA-256 of every file in `manuscript/` |
| `git-head.txt` | HEAD `999571a50815edf57624ec02d87456bc9b40c2d1`. The manuscript and the revision are untracked or uncommitted |
| `git-status.txt` | `git status --short` at the start (63 entries) |
| `source-digest.txt` | `revision/tools/source_digest.sh`: `0e114f64…`, the digest that the reported results belong to |
| `BUILD-baseline.txt` | One build of this snapshot: 16 pages, 0 errors, 0 warnings, 0 overfull boxes, all fonts embedded; text identical to the snapshot PDF |

How the snapshot relates to patches 01–03:

- `equack.tex` is byte-identical to `revision/snapshots/equack.ste.tex`, the
  output of patch 03.
- `equack.bib` is byte-identical to `revision/snapshots/equack.technical.bib`.
- The three redacted diagram PDFs (`offline-enforecemnt`, `userFacingJourney`,
  `vc-validation-trustview`) come from the technical stage
  (`revision/tools/redact_figures.sh`). Patches 02 and 03 cover only `.tex` and
  `.bib`, so they do not carry these PDFs.
