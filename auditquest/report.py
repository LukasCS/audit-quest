"""Writes the evidence as JSON and as a single self-contained HTML page."""

import html
import json
from datetime import datetime, timezone

from .controls import title, CHECKS
from .mapping import NO_EVIDENCE
from .model import PASS, FAIL, WARN, NA

LABEL = {PASS: "pass", FAIL: "fail", WARN: "warning", NA: "not applicable", NO_EVIDENCE: "no evidence"}

CSS = """
body{font:15px/1.45 system-ui,sans-serif;margin:0;color:#1d2330;background:#f6f7f9}
header,main{max-width:1100px;margin:0 auto;padding:16px 20px}
header{border-bottom:1px solid #d8dce3;background:#fff;max-width:none}
header div{max-width:1100px;margin:0 auto}
h1{margin:0 0 4px;font-size:24px}h2{margin:28px 0 8px;font-size:19px}
.meta{color:#58607a;margin:0}
.cards{display:flex;gap:12px;flex-wrap:wrap}
.card{background:#fff;border:1px solid #d8dce3;border-radius:8px;padding:12px 16px;min-width:230px}
.card b{display:block;font-size:16px;margin-bottom:6px}
table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #d8dce3}
th,td{text-align:left;vertical-align:top;padding:7px 10px;border-bottom:1px solid #e6e9ee}
th{background:#eef0f4;font-weight:600}
.s{display:inline-block;padding:1px 8px;border-radius:10px;font-size:13px;font-weight:600;white-space:nowrap}
.pass{background:#dcf3e3;color:#17663a}.fail{background:#fbe0e0;color:#9b1c1c}
.warn{background:#fdf0d5;color:#8a5a00}.na,.none{background:#e9ebef;color:#4b5263}
ul{margin:4px 0;padding-left:18px}code{font-size:13px;word-break:break-all}
details{background:#fff;border:1px solid #d8dce3;border-radius:6px;margin:6px 0;padding:6px 10px}
summary{cursor:pointer}
.filter{margin:8px 0}.filter label{margin-right:12px}
.note{color:#58607a;font-size:13px}
"""

JS = """
for (const box of document.querySelectorAll('.filter input')) {
  box.addEventListener('change', () => {
    const table = document.getElementById(box.dataset.table);
    const on = [...box.parentElement.parentElement.querySelectorAll('input:checked')].map((b) => b.value);
    for (const row of table.tBodies[0].rows) row.hidden = !on.includes(row.dataset.status);
  });
}
"""


def _cls(status):
    return {PASS: "pass", FAIL: "fail", WARN: "warn", NA: "na", NO_EVIDENCE: "none"}[status]


def _badge(status):
    return f'<span class="s {_cls(status)}">{LABEL[status]}</span>'


def e(s):
    return html.escape(str(s), quote=True)


def build(findings, mapped, sources, stamp=None):
    stamp = stamp or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    data = {
        "tool": "Audit Quest",
        "created": stamp,
        "sources": sources,
        "findings": [f.to_dict() for f in findings],
        "frameworks": mapped,
    }
    return data


def to_json(data):
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def to_html(data):
    out = []
    w = out.append
    w("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    w("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
    w("<title>Audit Quest report</title><style>" + CSS + "</style></head><body>")
    w("<header><div><h1>Audit Quest report</h1>")
    src = []
    for s in data["sources"]:
        if s["kind"] == "repo":
            src.append(f"repository <code>{e(s['name'])}</code> ({s['files']} files{', with git history' if s['git'] else ', no git history'})")
        else:
            src.append(f"cloud description <code>{e(s['name'])}</code> for account {e(s['account'])}, taken {e(s['generated_at'])}")
    w(f"<p class=\"meta\">Scanned {' and '.join(src)}. Created {e(data['created'])}.</p></div></header><main>")

    w("<h2>Summary</h2><div class=\"cards\">")
    for fw, block in data["frameworks"].items():
        c = block["counts"]
        total = sum(c.values())
        w(f"<div class=\"card\"><b>{e(fw)}: {total} controls</b>")
        w(" ".join(f"{_badge(k)} {c[k]}" for k in (PASS, WARN, FAIL, NO_EVIDENCE)))
        w("</div>")
    checks = data["findings"]
    cc = {k: sum(1 for f in checks if f["status"] == k) for k in (PASS, WARN, FAIL, NA)}
    w(f"<div class=\"card\"><b>{len(checks)} checks</b>" + " ".join(f"{_badge(k)} {cc[k]}" for k in (PASS, WARN, FAIL, NA)) + "</div>")
    w("</div>")
    w("<p class=\"note\">A control shows <i>fail</i> when any check mapped to it failed, <i>warning</i> when one warned, "
      "<i>pass</i> when every check that applied passed, and <i>no evidence</i> when no check applied. "
      "Passing every check here does not make a system compliant: most controls also need policies, people and "
      "procedures that a scanner cannot see. The mapping from checks to controls is the tool author's reading of the control texts.</p>")

    for n, (fw, block) in enumerate(data["frameworks"].items()):
        tid = f"t{n}"
        w(f"<h2>{e(fw)} controls</h2><div class=\"filter\">Show: ")
        for k in (FAIL, WARN, NO_EVIDENCE, PASS):
            w(f"<label><input type=\"checkbox\" value=\"{_cls(k)}\" data-table=\"{tid}\" checked> {LABEL[k]}</label>")
        w(f"</div><table id=\"{tid}\"><thead><tr><th>Control</th><th>Status</th><th>Evidence from checks</th></tr></thead><tbody>")
        for r in sorted(block["controls"], key=lambda r: ({FAIL: 0, WARN: 1, NO_EVIDENCE: 2, PASS: 3}[r["status"]])):
            items = "".join(f"<li>{_badge(c['status'])} <a href=\"#{e(c['check'])}\">{e(c['check'])}</a> {e(c['title'])}: {e(c['summary'])}</li>" for c in r["checks"])
            w(f"<tr data-status=\"{_cls(r['status'])}\"><td><b>{e(r['id'])}</b> {e(r['name'])}</td><td>{_badge(r['status'])}</td><td><ul>{items or '<li>No check in this tool covers this control.</li>'}</ul></td></tr>")
        w("</tbody></table>")

    w("<h2>Checks and evidence</h2>")
    for f in checks:
        maps = "; ".join(f"{fw} {', '.join(ids)}" for fw, ids in CHECKS[f['check']][1].items())
        w(f"<details id=\"{e(f['check'])}\"{' open' if f['status'] == FAIL else ''}><summary>{_badge(f['status'])} <b>{e(f['check'])}</b> {e(title(f['check']))}: {e(f['summary'])}</summary>")
        w(f"<p class=\"note\">Maps to {e(maps)}.</p>")
        if f["evidence"]:
            w("<ul>" + "".join(f"<li><code>{e(x['where'])}</code>: {e(x['detail'])}</li>" for x in f["evidence"][:200]) + "</ul>")
            if len(f["evidence"]) > 200:
                w(f"<p class=\"note\">{len(f['evidence']) - 200} more in the JSON file.</p>")
        w("</details>")
    w("</main><script>" + JS + "</script></body></html>\n")
    return "".join(out)
