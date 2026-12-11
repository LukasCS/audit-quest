#!/usr/bin/env bash
# Runs every check of Audit Quest and stops at the first failure.
# Needs Python 3.10+ and git. No packages to install.
#   tools/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

pass=0
ok() { pass=$((pass + 1)); echo "ok   $*"; }
fail() { echo "FAIL $*"; exit 1; }

out=$(python3 -W error::ResourceWarning -m unittest discover -s tests 2>&1) || { echo "$out"; fail "unit tests"; }
ok "unit tests: $(echo "$out" | grep -E '^Ran ' )"

python3 tools/make_fixtures.py "$TMP" > /dev/null

set +e
python3 -m auditquest --repo "$TMP/repo-bad" --name repo-bad --cloud samples/cloud-bad.json --out "$TMP/bad" --stamp "2026-12-11 (demo)" --fail-on-fail > "$TMP/bad.txt"
code=$?
set -e
[ $code -eq 2 ] && ok "bad repository and bad cloud file: exit code 2 with $(grep -c '  FAIL' "$TMP/bad.txt") failed checks" || fail "bad scan exit code $code"
grep -q "SOC 2: 0 pass" "$TMP/bad.txt" && grep -q "ISO 27001: 0 pass" "$TMP/bad.txt" && ok "bad scan: no control passes" || fail "bad scan has passing controls: $(head -2 "$TMP/bad.txt")"

python3 -m auditquest --repo "$TMP/repo-good" --name repo-good --cloud samples/cloud-good.json --out "$TMP/good" --stamp "fixed" --fail-on-fail > "$TMP/good.txt" || fail "good scan failed: $(cat "$TMP/good.txt")"
warns=$(python3 -c "import json,sys; d=json.load(open('$TMP/good/evidence.json')); print(' '.join(f['check'] for f in d['findings'] if f['status']!='pass'))")
[ "$warns" = "R16" ] && ok "good repository and good cloud file: 31 of 32 checks pass, R16 (signed commits) warns" || fail "good scan: unexpected non-passing checks: $warns"

for f in index.html evidence.json; do
  src=$([ $f = index.html ] && echo report.html || echo evidence.json)
  cmp -s "$TMP/bad/$src" "docs/$f" || fail "docs/$f is out of date: run tools/make_demo.sh"
done
ok "demo page in docs/ matches a fresh scan"

for secret in $(python3 -c "import sys; sys.path.insert(0,'tools'); import make_fixtures; print(' '.join(make_fixtures.FAKE.values()))"); do
  grep -rqF -- "$secret" "$TMP/bad" docs && fail "a fixture secret appears in a report"
done
ok "no fixture secret appears in the reports"

python3 -m auditquest --repo . --name audit-quest --out "$TMP/self" --stamp fixed > "$TMP/self.txt"
self=$(python3 -c "import json; d=json.load(open('$TMP/self/evidence.json')); s={f['check']:f['status'] for f in d['findings']}; print(s['R01'], s['R02'], s['R03'])")
[ "$self" = "pass pass pass" ] && ok "this repository: no secrets in files or history, no key files" || fail "self scan: $self"
grep -q "  FAIL" "$TMP/self.txt" && fail "this repository fails a check: $(grep '  FAIL' "$TMP/self.txt")"
ok "this repository: no failed check ($(head -2 "$TMP/self.txt" | tr '\n' ' '))"

echo "all $pass checks passed"
