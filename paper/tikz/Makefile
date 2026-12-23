# Builds every figure at its printed size into ../diagrams/.
FIGS := $(wildcard fig*.tex)
all: $(FIGS:%.tex=../diagrams/%.pdf)
../diagrams/%.pdf: %.tex eqfig.sty eqicons.tex
	pdflatex -interaction=nonstopmode -halt-on-error $< >/dev/null && mv $*.pdf $@ && rm -f $*.aux $*.log
.PHONY: all
