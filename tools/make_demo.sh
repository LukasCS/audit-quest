#!/usr/bin/env bash
# Rebuilds the demo report in docs/ from the made-up bad repository and the bad cloud sample.
set -euo pipefail
cd "$(dirname "$0")/.."
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
python3 tools/make_fixtures.py "$TMP" > /dev/null
python3 -m auditquest --repo "$TMP/repo-bad" --name repo-bad --cloud samples/cloud-bad.json --out "$TMP/out" --stamp "2026-12-11 (demo)" > /dev/null
cp "$TMP/out/report.html" docs/index.html
cp "$TMP/out/evidence.json" docs/evidence.json
echo "wrote docs/index.html and docs/evidence.json"
