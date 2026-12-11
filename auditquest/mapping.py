"""Turns check findings into a status for every control."""

from .controls import CHECKS, FRAMEWORKS, title
from .model import PASS, FAIL, WARN, NA

NO_EVIDENCE = "no evidence"
ORDER = {FAIL: 0, WARN: 1, NO_EVIDENCE: 2, PASS: 3}


def control_status(statuses):
    real = [s for s in statuses if s != NA]
    if not real:
        return NO_EVIDENCE
    if FAIL in real:
        return FAIL
    if WARN in real:
        return WARN
    return PASS


def map_findings(findings):
    by_check = {f.check: f for f in findings}
    result = {}
    for fw, catalog in FRAMEWORKS.items():
        rows = []
        for cid, name in catalog.items():
            checks = [c for c, (_, m) in CHECKS.items() if cid in m.get(fw, [])]
            ran = [by_check[c] for c in checks if c in by_check]
            rows.append({
                "id": cid,
                "name": name,
                "status": control_status([f.status for f in ran]),
                "checks": [{"check": f.check, "title": title(f.check), "status": f.status, "summary": f.summary} for f in ran],
            })
        counts = {s: sum(1 for r in rows if r["status"] == s) for s in (PASS, WARN, FAIL, NO_EVIDENCE)}
        result[fw] = {"controls": rows, "counts": counts}
    return result
