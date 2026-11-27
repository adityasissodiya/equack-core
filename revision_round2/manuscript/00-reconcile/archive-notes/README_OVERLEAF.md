# EQuack: corrected FGCS manuscript

Upload this ZIP as a new Overleaf project. The main document is `equack.tex`. Select **pdfLaTeX** as the compiler. The project uses BibTeX and the standard `elsarticle-num` bibliography style; Overleaf normally runs the required compilation passes automatically.

The root contains the editable manuscript, bibliography, and compiled `equack.pdf`. Keep the `diagrams/` and `photographs/` directories in place. Standard LaTeX packages are supplied by Overleaf; no local build-support replacements are included.

The supplied PDF is 16 pages. The source keeps the Elsevier `5p,times` class, all references, figures, tables, biographies, and photographs. A repeated conclusion recap was removed to accommodate the correctness qualifications without changing the page target.

See `CHANGES.md` for the corrections and `manuscript-corrections.patch` for the complete source diff.

## Important scope

These are manuscript corrections. The archive contains no Rust implementation, so the automatic compatibility-mode behavior has **not** been fixed in code. The manuscript now explicitly describes that permissive mode, the effect of rejected controls on mode selection, and the resulting limitation. No implementation fix or new experiment is claimed.

Author declarations, the public revised-code release/link, and any remaining journal-specific submission requirements still need their separate final checks. No author attestations or experimental results were invented.
