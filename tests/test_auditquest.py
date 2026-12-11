import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import make_fixtures  # noqa: E402
from auditquest import __main__ as cli  # noqa: E402
from auditquest.cloud_checks import ConfigError, scan_cloud  # noqa: E402
from auditquest.controls import CHECKS, FRAMEWORKS  # noqa: E402
from auditquest.mapping import NO_EVIDENCE, control_status, map_findings  # noqa: E402
from auditquest.model import FAIL, NA, PASS, WARN  # noqa: E402
from auditquest.repo_checks import scan_repo  # noqa: E402
from auditquest.report import build, to_html  # noqa: E402
from auditquest.secrets import entropy, scan_line  # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def statuses(findings):
    return {f.check: f.status for f in findings}


class Fixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.fake = make_fixtures.main(cls.tmp.name)
        cls.good, _ = scan_repo(os.path.join(cls.tmp.name, "repo-good"))
        cls.bad, cls.bad_info = scan_repo(os.path.join(cls.tmp.name, "repo-bad"))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()


class RepoChecks(Fixtures):
    def test_good_repo_passes_everything_but_signing(self):
        want = {c: PASS for c in CHECKS if c.startswith("R")}
        want["R16"] = WARN  # fixture commits cannot be signed
        self.assertEqual(statuses(self.good), want)

    def test_bad_repo_fails_or_warns_on_every_check(self):
        want = {"R01": FAIL, "R02": FAIL, "R03": FAIL, "R04": FAIL, "R05": FAIL, "R06": FAIL, "R07": WARN,
                "R08": FAIL, "R09": FAIL, "R10": FAIL, "R11": WARN, "R12": FAIL, "R13": FAIL, "R14": FAIL,
                "R15": FAIL, "R16": WARN}
        self.assertEqual(statuses(self.bad), want)

    def test_history_finds_a_secret_that_was_removed(self):
        now = next(f for f in self.bad if f.check == "R01")
        then = next(f for f in self.bad if f.check == "R02")
        self.assertFalse(any("settings.py" in e.where for e in now.evidence))
        self.assertTrue(any("settings.py" in e.where and "GitHub token" in e.detail for e in then.evidence))

    def test_each_kind_of_secret_is_found(self):
        kinds = {e.detail.split(":")[0] for e in next(f for f in self.bad if f.check == "R01").evidence}
        self.assertEqual(kinds, {"AWS access key id", "Slack token", "hard-coded secret value", "private key"})

    def test_secrets_never_appear_in_the_output(self):
        data = build(self.bad, map_findings(self.bad), [{"kind": "repo", "name": "bad", **self.bad_info}], "fixed")
        text = json.dumps(data) + to_html(data)
        for secret in self.fake.values():
            self.assertNotIn(secret, text)
            self.assertNotIn(secret[4:], text)

    def test_tls_and_container_details(self):
        tls = next(f for f in self.bad if f.check == "R14")
        self.assertEqual(sorted(e.where.split(":")[0] for e in tls.evidence), [".github/workflows/deploy.yml", "app.py", "client.js"])
        docker = next(f for f in self.bad if f.check == "R13")
        self.assertIn("node:latest", docker.evidence[0].detail)
        self.assertIn("root", docker.evidence[0].detail)

    def test_ignore_marker_is_listed_but_not_counted(self):
        with tempfile.TemporaryDirectory() as d:
            off = "requests.get(url, verify" + "=False)"
            write(os.path.join(d, "a.py"), off + "  # auditquest" + ":ignore\n" + off + "\n")
            tls = next(f for f in scan_repo(d)[0] if f.check == "R14")
            self.assertEqual(tls.status, FAIL)
            self.assertEqual(tls.summary, "TLS checks are switched off in 1 place(s) (1 marked line(s) not counted)")
            self.assertEqual([e.where for e in tls.evidence], ["a.py:2", "a.py:1"])

    def test_folder_without_git(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "LICENSE"), "MIT\n")
            s = statuses(scan_repo(d)[0])
            self.assertEqual(s["R02"], NA)
            self.assertEqual(s["R16"], NA)
            self.assertEqual(s["R15"], PASS)


class Secrets(unittest.TestCase):
    def test_patterns(self):
        aws = "AK" + "IA" + "Z7Q4M2X9B1C8D3E5"
        self.assertEqual(scan_line(f"key = {aws}")[0][0], "AWS access key id")
        self.assertEqual(scan_line("-----BEGIN " + "OPENSSH PRIVATE KEY-----")[0][0], "private key")

    def test_placeholders_and_low_entropy_values_are_ignored(self):
        self.assertEqual(scan_line('password = "changeme-please-now"'), [])
        self.assertEqual(scan_line('api_key = "${API_KEY_FROM_ENV}"'), [])
        self.assertEqual(scan_line('secret = "aaaaaaaaaaaaaaaa"'), [])
        self.assertEqual(len(scan_line('client_secret = "' + "q8Rz1LmV" + '0xT3pK9wNc2Y"')), 1)

    def test_redaction_keeps_four_characters(self):
        token = "gh" + "p_" + "A" * 18 + "b9" * 9
        (kind, shown), = scan_line(token)
        self.assertTrue(shown.startswith(token[:4] + "…"))
        self.assertNotIn(token[4:], shown)

    def test_entropy(self):
        self.assertEqual(entropy("aaaa"), 0)
        self.assertAlmostEqual(entropy("ab"), 1.0)


class CloudChecks(unittest.TestCase):
    def test_good_sample_passes(self):
        findings, info = scan_cloud(os.path.join(SAMPLES, "cloud-good.json"))
        self.assertEqual(set(statuses(findings).values()), {PASS})
        self.assertEqual(len(findings), 16)
        self.assertEqual(info["generated_at"], "2026-12-01")

    def test_bad_sample_fails_or_warns_on_every_check(self):
        s = statuses(scan_cloud(os.path.join(SAMPLES, "cloud-bad.json"))[0])
        self.assertTrue(all(v in (FAIL, WARN) for v in s.values()), s)
        self.assertEqual([c for c, v in s.items() if v == WARN], ["C04", "C07"])

    def test_ages_count_from_generated_at(self):
        findings = scan_cloud(os.path.join(SAMPLES, "cloud-bad.json"))[0]
        keys = next(f for f in findings if f.check == "C03")
        self.assertEqual({e.where: e.detail for e in keys.evidence},
                         {"user diego key key-diego-1": "447 days old", "user old-contractor key key-oc-1": "346 days old"})

    def test_admin_port_ranges(self):
        findings = scan_cloud(os.path.join(SAMPLES, "cloud-bad.json"))[0]
        fw = next(f for f in findings if f.check == "C12")
        self.assertEqual(sorted(e.detail for e in fw.evidence),
                         ["RDP (port 3389) open to 0.0.0.0/0", "RDP (port 3389) open to ::/0", "SSH (port 22) open to 0.0.0.0/0"])

    def _write(self, d, obj):
        p = os.path.join(d, "c.json")
        with open(p, "w") as fh:
            fh.write(obj if isinstance(obj, str) else json.dumps(obj))
        return p

    def test_missing_sections_are_not_applicable(self):
        with tempfile.TemporaryDirectory() as d:
            s = statuses(scan_cloud(self._write(d, {"generated_at": "2026-01-01"}))[0])
            self.assertEqual(set(s.values()), {NA})

    def test_bad_files_give_clear_errors(self):
        with tempfile.TemporaryDirectory() as d:
            for body, msg in [("{", "not valid JSON"), ({"account": "x"}, "generated_at is required"),
                              ({"generated_at": "yesterday"}, "not a date"), ({"generated_at": "2026-01-01", "buckets": {}}, "must be a list")]:
                with self.assertRaises(ConfigError) as cm:
                    scan_cloud(self._write(d, body))
                self.assertIn(msg, str(cm.exception))


class Mapping(unittest.TestCase):
    def test_control_status(self):
        self.assertEqual(control_status([]), NO_EVIDENCE)
        self.assertEqual(control_status([NA, NA]), NO_EVIDENCE)
        self.assertEqual(control_status([PASS, NA]), PASS)
        self.assertEqual(control_status([PASS, WARN]), WARN)
        self.assertEqual(control_status([WARN, FAIL, PASS]), FAIL)

    def test_every_check_maps_to_known_controls_and_every_control_has_a_check(self):
        used = set()
        for _, (_, m) in CHECKS.items():
            for fw, ids in m.items():
                for i in ids:
                    self.assertIn(i, FRAMEWORKS[fw])
                    used.add((fw, i))
        self.assertEqual(used, {(fw, i) for fw, cat in FRAMEWORKS.items() for i in cat})

    def test_counts_add_up(self):
        findings = scan_cloud(os.path.join(SAMPLES, "cloud-bad.json"))[0]
        for fw, block in map_findings(findings).items():
            self.assertEqual(sum(block["counts"].values()), len(FRAMEWORKS[fw]))


class Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


class Report(unittest.TestCase):
    def test_file_names_are_escaped(self):
        with tempfile.TemporaryDirectory() as d:
            name = '<img src=x onerror="alert(1)">.pem'
            write(os.path.join(d, name), "x\n")
            findings, info = scan_repo(d)
            html = to_html(build(findings, map_findings(findings), [{"kind": "repo", "name": "<b>x</b>", **info}], "fixed"))
            p = Parser()
            p.feed(html)
            self.assertNotIn("img", [t for t, _ in p.tags])
            self.assertNotIn("<b>x</b>", html)
            self.assertIn("&lt;b&gt;x&lt;/b&gt;", html)
            self.assertIn(name, "".join(p.text))

    def test_cli_writes_both_files_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = cli.main(["--cloud", os.path.join(SAMPLES, "cloud-bad.json"), "--out", d, "--fail-on-fail"])
            self.assertEqual(code, 2)
            self.assertIn("ISO 27001:", out.getvalue())
            self.assertTrue(os.path.exists(os.path.join(d, "report.html")))
            data = json.loads(read(os.path.join(d, "evidence.json")))
            self.assertEqual(len(data["findings"]), 16)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["--cloud", os.path.join(SAMPLES, "cloud-good.json"), "--out", d, "--fail-on-fail"]), 0)
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main(["--cloud", os.path.join(d, "missing.json"), "--out", d]), 1)

    def test_same_input_gives_the_same_output(self):
        with tempfile.TemporaryDirectory() as d:
            args = ["--cloud", os.path.join(SAMPLES, "cloud-bad.json"), "--stamp", "fixed"]
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(args + ["--out", os.path.join(d, "a")])
                cli.main(args + ["--out", os.path.join(d, "b")])
            for f in ("report.html", "evidence.json"):
                self.assertEqual(read(os.path.join(d, "a", f)), read(os.path.join(d, "b", f)))


if __name__ == "__main__":
    unittest.main()
