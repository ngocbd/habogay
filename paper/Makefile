.PHONY: all clean arxiv

all: habogay.pdf

habogay.pdf: main.tex calculus.tex type_system.tex references.bib
	pdflatex -interaction=nonstopmode -halt-on-error main.tex
	bibtex main
	pdflatex -interaction=nonstopmode -halt-on-error main.tex
	pdflatex -interaction=nonstopmode -halt-on-error main.tex
	cp main.pdf habogay.pdf

arxiv: habogay.pdf
	./build_arxiv.sh

clean:
	rm -f *.aux *.bbl *.blg *.log *.out *.toc *.fls *.fdb_latexmk main.pdf
