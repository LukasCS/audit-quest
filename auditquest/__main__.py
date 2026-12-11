"""Command line: python -m auditquest --repo PATH [--cloud FILE] [--out DIR]"""

import argparse
import os
import sys

from .cloud_checks import ConfigError, scan_cloud
from .mapping import map_findings
from .model import FAIL
from .repo_checks import scan_repo
from .report import build, to_html, to_json


def main(argv=None):
    ap = argparse.ArgumentParser(prog="auditquest", description="Map evidence from a repository and a cloud description file to SOC 2 and ISO 27001 controls.")
    ap.add_argument("--repo", help="path to the repository to scan")
    ap.add_argument("--cloud", help="path to a cloud description JSON file (see samples/README.md)")
    ap.add_argument("--out", default="out", help="folder for evidence.json and report.html (default: out)")
    ap.add_argument("--name", help="name to show for the repository (default: its folder name)")
    ap.add_argument("--stamp", help="creation time to print in the report (default: now); fixed values make the output repeatable")
    ap.add_argument("--fail-on-fail", action="store_true", help="exit with status 2 when any check fails")
    a = ap.parse_args(argv)
    if not a.repo and not a.cloud:
        ap.error("give --repo, --cloud or both")

    findings, sources = [], []
    if a.repo:
        if not os.path.isdir(a.repo):
            ap.error(f"{a.repo} is not a folder")
        f, info = scan_repo(a.repo)
        findings += f
        sources.append({"kind": "repo", "name": a.name or os.path.basename(os.path.abspath(a.repo)), **info})
    if a.cloud:
        try:
            f, info = scan_cloud(a.cloud)
        except (ConfigError, OSError) as err:
            print(f"auditquest: {err}", file=sys.stderr)
            return 1
        findings += f
        sources.append({"kind": "cloud", "name": os.path.basename(a.cloud), **info})

    data = build(findings, map_findings(findings), sources, a.stamp)
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "evidence.json"), "w", encoding="utf-8") as fh:
        fh.write(to_json(data))
    with open(os.path.join(a.out, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(to_html(data))

    for fw, block in data["frameworks"].items():
        c = block["counts"]
        print(f"{fw}: {c['pass']} pass, {c['warn']} warning, {c['fail']} fail, {c['no evidence']} no evidence")
    bad = [f for f in findings if f.status == FAIL]
    for f in bad:
        print(f"  FAIL {f.check} {f.summary}")
    print(f"wrote {os.path.join(a.out, 'report.html')} and evidence.json")
    return 2 if a.fail_on_fail and bad else 0


if __name__ == "__main__":
    sys.exit(main())
