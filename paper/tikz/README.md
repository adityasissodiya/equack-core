# Figures of the EQuack paper

TikZ sources of all nine figures. The paper includes the PDFs in `../diagrams/`.

## Edit a figure

Change `figN_*.tex`, then run `make` here. It writes the PDFs to `../diagrams/` and needs
pdflatex with TikZ and the `standalone` class.

- `eqfig.sty`: colours, two type sizes (8 pt and 7 pt), event boxes, arrows, badges, devices.
  The event colours are those of `\textcolor{id...}` in `equack.tex`.
- `eqicons.tex`: the icons of the original `EQuack-Figure-1.drawio`, as TikZ paths.
- Every figure is drawn at its printed size (252 pt or up to 522 pt wide), so include it
  without `width=`. Keep the `%` after each `\includegraphics{...}`: without it, a full-width
  image puts an empty line before its caption.

## Conventions

- A thin arrow between event boxes points to the parent.
- A solid red box is the revocation R1.
- A dashed box has no effect: a skipped write, a replaced status list, or a credential that is not valid.
