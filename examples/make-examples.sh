#!/usr/bin/env bash
# Regenerate the deterministic fixture corpus, reports and strip receipts.
# Run from anywhere: paths are resolved relative to the repo root and the
# committed artifacts are byte-identical on every run (CI replays this).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

python3 examples/build_fixtures.py > /dev/null

JPEG_FIXTURES="clean gps xmp inject thumbnail dup truncated countlie"
for name in $JPEG_FIXTURES; do
    python3 shutterproof.py audit "examples/fixtures/$name.jpg" --quiet \
        --report-md "examples/reports/$name.jpg.report.md" \
        --report-json "examples/reports/$name.jpg.report.json" || true
done

for name in clean meta badcrc; do
    python3 shutterproof.py audit "examples/fixtures/$name.png" --quiet \
        --report-md "examples/reports/$name.png.report.md" \
        --report-json "examples/reports/$name.png.report.json" || true
done

python3 shutterproof.py audit "examples/fixtures/gps.tif" --quiet \
    --report-md "examples/reports/gps.tif.report.md" \
    --report-json "examples/reports/gps.tif.report.json" || true

python3 shutterproof.py audit "examples/fixtures/geotag.webp" --quiet \
    --report-md "examples/reports/geotag.webp.report.md" \
    --report-json "examples/reports/geotag.webp.report.json" || true

python3 shutterproof.py audit "examples/fixtures/unknown.dat" --quiet \
    --report-md "examples/reports/unknown.dat.report.md" \
    --report-json "examples/reports/unknown.dat.report.json" || true

rm -f examples/stripped/*
for spec in "gps.jpg gps.stripped.jpg" "meta.png meta.stripped.png" \
            "geotag.webp geotag.stripped.webp"; do
    set -- $spec
    src="examples/fixtures/$1"
    out="examples/stripped/$2"
    python3 shutterproof.py strip "$src" -o "$out" --yes --quiet \
        --receipt-md "examples/reports/$1.strip.receipt.md" \
        --receipt-json "examples/reports/$1.strip.receipt.json" || true
done

echo "examples regenerated deterministically"
