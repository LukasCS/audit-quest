"""Checks everything a visitor is told, against the real thing.

    python tools/see_it_run.py                                         every check of tools/check.sh in Python 3.12
                                                                       (Docker), then the demo report in Chrome
    python tools/see_it_run.py https://lukascs.github.io/audit-quest/  only the published report page

Needs Docker, Playwright and an installed Chrome. Exit code 1 when a check fails.
"""
import functools
import http.server
import json
import pathlib
import re
import subprocess
import sys
import threading

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
results = []


def check(name, good, detail=""):
    results.append(bool(good))
    print(("ok   " if good else "FAIL ") + name, detail, flush=True)


def checks_in_docker():
    ran = subprocess.run(["docker", "run", "--rm", "-v", f"{ROOT}:/src:ro", "-w", "/src",
                          "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
                          "python:3.12", "bash", "tools/check.sh"], capture_output=True, timeout=600)
    said = ran.stdout.decode("utf-8", "replace") + ran.stderr.decode("utf-8", "replace")
    tests = re.search(r"Ran (\d+) tests", said)
    check("tools/check.sh passes in Python 3.12 (unit tests, bad and good scans, demo page up to date, self scan)",
          ran.returncode == 0 and "all 8 checks passed" in said, f"{tests.group(1) if tests else '?'} unit tests")
    if ran.returncode:
        print(said[-2000:])
    check("the bad scan fails 27 checks and the good scan passes 31 of 32, as the check script says",
          "exit code 2 with 27 failed checks" in said and "31 of 32 checks pass" in said)


def evidence():
    data = json.loads((ROOT / "docs" / "evidence.json").read_text(encoding="utf-8"))
    ids = sorted(f["check"] for f in data["findings"])
    check("the evidence file holds the 32 checks of the README, 16 on the repository and 16 on the cloud",
          len(ids) == 32 and sum(i.startswith("R") for i in ids) == 16 and sum(i.startswith("C") for i in ids) == 16)


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def page_checks(p, url):
    browser = p.chromium.launch(channel="chrome", headless=True)
    page = browser.new_page(viewport={"width": 1200, "height": 1400})
    problems = []
    page.on("pageerror", lambda e: problems.append(str(e)))
    page.goto(url)
    page.wait_for_selector("#t1")
    soc = page.locator("#t0 tbody tr")
    iso = page.locator("#t1 tbody tr")
    check("the report lists 12 SOC 2 criteria and 21 ISO 27001 controls, as the README says", soc.count() == 12 and iso.count() == 21,
          f"{soc.count()} and {iso.count()}")
    check("in the made-up bad scan no control passes", page.locator("#t0 tr[data-status=pass], #t1 tr[data-status=pass]").count() == 0)
    fails = page.locator("#t0 tbody tr[data-status=fail]").count()
    page.locator("input[data-table=t0][value=fail]").uncheck()
    hidden = page.evaluate("[...document.querySelectorAll('#t0 tbody tr')].filter(r => r.hidden).length")
    check("unticking 'fail' hides exactly the failing SOC 2 rows", fails > 0 and hidden == fails, f"{fails} failing, {hidden} hidden")
    page.locator("input[data-table=t0][value=fail]").check()
    check("ticking it again shows them again", page.evaluate("[...document.querySelectorAll('#t0 tbody tr')].filter(r => r.hidden).length") == 0)
    body = page.locator("body").text_content()
    check("no secret appears on the page: matches are shown redacted", not re.search(r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|BEGIN [A-Z ]*PRIVATE KEY", body))
    if not url.startswith("https"):
        page.screenshot(path=ROOT / "docs" / "report.png")
    page.set_viewport_size({"width": 390, "height": 800})
    check("the page has no script errors", not problems, "; ".join(problems))
    browser.close()


def main():
    url = sys.argv[1] if len(sys.argv) > 1 else None
    static = None
    try:
        with sync_playwright() as p:
            if not url:
                checks_in_docker()
                evidence()
                static = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(ROOT / "docs")))
                threading.Thread(target=static.serve_forever, daemon=True).start()
            page_checks(p, url or f"http://127.0.0.1:{static.server_address[1]}/")
    finally:
        if static:
            static.shutdown()
    print(sum(results), "of", len(results))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
