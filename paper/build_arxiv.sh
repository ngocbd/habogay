#!/usr/bin/env bash
set -euo pipefail

OUT="habogay-arxiv-submission.tar.gz"
rm -f "$OUT"
tar -czf "$OUT" main.tex calculus.tex type_system.tex references.bib main.bbl
echo "Created arXiv submission bundle: paper/$OUT"
tar -tzvf "$OUT"
