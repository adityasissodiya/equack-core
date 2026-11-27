# Baseline record (Phase 0)

Recorded: 2026-11-20T08:19:25+01:00

## Repository
- root: /media/aditya/File System 21/equack-core
- HEAD: 999571a50815edf57624ec02d87456bc9b40c2d1 (init, 2026-05-11 15:26:40 +0200)
- branch: main; origin/main: 999571a50815edf57624ec02d87456bc9b40c2d1
- tags: 0
- AGENTS.md files: 0

## Working tree before revision (git status --short)
```
?? EQuack_FGCS_Audit_Report.md
?? EQuack_FGCS_Revision_Execution_Prompt.md
?? EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/
?? audit.md
?? revision/   (created by this revision task in Phase 0; not an author file)
```
- tracked diff vs HEAD: 0 lines (empty = clean)

## Manuscript
- directory (untracked): EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/
- entry point: equack.tex (IEEEtran journal class), bibliography equack.bib
- snapshot: revision/baseline/manuscript/ ; per-file SHA-256 in revision/baseline/manuscript.sha256
- equack.tex sha256: 626fb3884450a15ae214449189e7788de91f22e86f224832a546807904712cbe

## Toolchain
```
rustc 1.85.0 (4d91de4e4 2025-02-17)
cargo 1.85.0 (d73d2caf9 2024-12-31)
Linux 6.17.0-1033-oem x86_64 GNU/Linux
pdfTeX 3.141592653-2.6-1.40.25 (TeX Live 2023/Debian)
BibTeX 0.99d (TeX Live 2023/Debian)
Python 3.12.3
```

## Reviewed PDF and IEEE reviews
Search for PDFs outside target/ and the manuscript diagrams, and for review text files:
```
```

None found. The reviewed PDF and the IEEE review text are not in the workspace. The reviewer-concern table therefore uses the concern list in audit.md and the reviewer tags in code comments; no reviewer wording is quoted or invented.

## Baseline build commands
- Rust: `cargo build --workspace --locked --offline` and `cargo test --workspace --locked --offline` (Makefile `make test` = `cargo test --workspace --locked`).
- Environment needed on this host: `BINDGEN_EXTRA_CLANG_ARGS=-I/usr/lib/gcc/x86_64-linux-gnu/13/include` (libclang lacks stddef.h for zstd-sys bindgen).
- Manuscript: `pdflatex equack; bibtex equack; pdflatex equack; pdflatex equack`.
