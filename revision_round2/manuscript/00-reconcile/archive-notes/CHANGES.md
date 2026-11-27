# Manuscript corrections

This project starts from the supplied 16-page FGCS manuscript and makes the corrections identified in its correctness review.

## Correctness

- Qualified Theorem 3's no-epoch conclusion to authorization mode.
- Explicitly documented permissive compatibility mode and its automatic trigger, including GRANT/REVOKE events rejected for missing control rights.
- Replaced claims that rejected controls have no effect with the precise distinction between direct authorization-state updates and mode-selection effects.
- Stated that compatibility mode supplies no credential-based authorization guarantee and that an unauthorized control can change DATA decisions by switching modes. This is a disclosed implementation limitation, not a claimed code fix.
- Added the valid-epoch/re-grant exception to revocation summaries in the abstract, comparison table, Discussion, and Conclusion.
- Clarified that a concurrent write is unaffected by a revocation's epoch closure; it still needs the other applicable checks.
- Clarified that a credential holder may have separately configured control rights.
- Qualified credential-status revocation when another valid epoch can authorize the same DATA event.
- Clarified retention of historical audit records versus the absence of earlier input-history snapshots.
- Renamed the notification metric to revocation-delivery delay, without changing its equation.
- Clarified that the compatibility-mode replay benchmark excludes gate evaluation.
- Corrected the E4 theorem list and removed the duplicated word in “2 CLI tests tests”.

## Layout and portability

- Retained the 16-page target and the Elsevier `5p,times` class without changing geometry or font sizes.
- Removed only the repeated final Conclusion recap; its mechanisms and limitations remain in the preceding Conclusion and Discussion.
- Removed an unused siunitx package load.
- Added a footer whitespace compatibility fix for older elsarticle releases; the footer wording and dimensions are unchanged.

## Validation

The manuscript was rebuilt with pdfLaTeX/BibTeX. The final source and its independently extracted ZIP copy compile to the same 16-page content. All fonts are embedded. There are no undefined citations/references, missing glyphs, or overfull boxes in the final build.

The bibliography, figure assets, and photographs are byte-identical to the supplied files. Displayed equations and the algorithm are unchanged. Citation keys, labels, all 13 tables, all 8 figures, all 33 bibliography entries, and the four author biographies are retained. Numerical results were not changed or rerun.

The archive includes a fresh compiled PDF. Temporary build files and locally recovered TeX support files are excluded.
