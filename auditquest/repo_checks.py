"""Checks that read a code repository on disk (and its git history, when it has one)."""

import os
import re
import subprocess
from pathlib import Path

from .model import Finding, PASS, FAIL, WARN, NA
from .secrets import scan_line

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".tox", "target"}
MAX_BYTES = 1_000_000
IGNORE = "auditquest:ignore"
KEY_FILE = re.compile(r"(^|/)(\.env(\.[\w-]+)?|id_rsa|id_dsa|id_ecdsa|id_ed25519|[^/]+\.pem|[^/]+\.key|[^/]+\.p12|[^/]+\.pfx|credentials\.json)$")
ENV_OK = re.compile(r"\.env\.(example|sample|template|dist)$")

LOCKS = {
    "package.json": ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lockb"],
    "go.mod": ["go.sum"],
    "Cargo.toml": ["Cargo.lock"],
    "Gemfile": ["Gemfile.lock"],
    "pyproject.toml": ["poetry.lock", "uv.lock", "pdm.lock", "requirements.txt", "requirements.lock"],
    "Pipfile": ["Pipfile.lock"],
    "composer.json": ["composer.lock"],
    "mix.exs": ["mix.lock"],
}


class Repo:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.files = sorted(self._walk())
        self.is_git = (self.root / ".git").exists() and self._git("rev-parse", "--git-dir") is not None

    def _walk(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for f in filenames:
                p = Path(dirpath, f)
                if p.is_file() and not p.is_symlink():
                    yield p.relative_to(self.root).as_posix()

    def text(self, rel):
        p = self.root / rel
        try:
            if p.stat().st_size > MAX_BYTES:
                return None
            data = p.read_bytes()
        except OSError:
            return None
        if b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", errors="replace")

    def find(self, *names):
        """Files whose path (case-insensitive) equals one of names."""
        low = {n.lower() for n in names}
        return [f for f in self.files if f.lower() in low]

    def _git(self, *args):
        try:
            out = subprocess.run(["git", "-C", str(self.root), *args], capture_output=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if out.returncode != 0:
            return None
        return out.stdout.decode("utf-8", errors="replace")

    def tracked(self):
        if not self.is_git:
            return set(self.files)
        out = self._git("ls-files")
        return set(out.splitlines()) if out is not None else set(self.files)

    def workflows(self):
        return [f for f in self.files if re.match(r"\.github/workflows/[^/]+\.ya?ml$", f)]


def _note_skipped(f, skipped):
    """Lines marked auditquest:ignore are not checked, but they are listed, so a reviewer sees them."""
    for where in skipped:
        f.add(where, "matches, but not counted: the line is marked auditquest:ignore")
    if skipped:
        f.summary += f" ({len(skipped)} marked line(s) not counted)"


def r01_secrets_now(repo):
    f = Finding("R01", PASS, "")
    skipped = []
    for rel in repo.files:
        if ENV_OK.search(rel):
            continue
        t = repo.text(rel)
        if t is None:
            continue
        for n, line in enumerate(t.splitlines(), 1):
            if IGNORE in line:
                if scan_line(line):
                    skipped.append(f"{rel}:{n}")
                continue
            for kind, shown in scan_line(line):
                f.add(f"{rel}:{n}", f"{kind}: {shown}")
    f.status = FAIL if f.evidence else PASS
    found = len(f.evidence)
    f.summary = f"{found} possible secret(s) in the current files" if found else f"No secret patterns in {len(repo.files)} files"
    _note_skipped(f, skipped)
    return f


def r02_secrets_history(repo):
    f = Finding("R02", NA, "Not a git repository")
    if not repo.is_git:
        return f
    log = repo._git("log", "--all", "-p", "--no-color", "--format=commit %H", "--unified=0")
    if log is None:
        f.summary = "Could not read the git history"
        return f
    commit = path = None
    commits = 0
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line[7:19]
            commits += 1
        elif line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("+") and not line.startswith("+++"):
            for kind, shown in scan_line(line[1:]):
                f.add(f"commit {commit} {path}", f"{kind}: {shown}")
    f.status = FAIL if f.evidence else PASS
    f.summary = (f"{len(f.evidence)} possible secret(s) added somewhere in {commits} commits"
                 if f.evidence else f"No secret patterns in the lines added by {commits} commits")
    return f


def r03_key_files(repo):
    f = Finding("R03", PASS, "")
    for rel in sorted(repo.tracked()):
        if KEY_FILE.search(rel) and not ENV_OK.search(rel):
            f.add(rel, "committed file that usually holds keys or environment secrets")
    f.status = FAIL if f.evidence else PASS
    f.summary = f"{len(f.evidence)} key or .env file(s) are committed" if f.evidence else "No key or .env files are committed"
    return f


def r04_gitignore(repo):
    f = Finding("R04", FAIL, "")
    t = repo.text(".gitignore") if ".gitignore" in repo.files else None
    if t is None:
        f.summary = "No .gitignore at the top of the repository"
        return f
    lines = [l.strip() for l in t.splitlines() if l.strip() and not l.startswith("#")]
    env = any(re.fullmatch(r"/?\.env(\*|\.\*|\.local)?|\*\.env|/?\.env\*", l) for l in lines)
    keys = any(l in ("*.pem", "*.key", "/*.pem", "*.p12") for l in lines)
    f.add(".gitignore", f"ignores .env: {'yes' if env else 'no'}; ignores key files (*.pem or *.key): {'yes' if keys else 'no'}")
    f.status = PASS if env and keys else WARN if env or keys else FAIL
    f.summary = {PASS: ".gitignore covers .env and key files", WARN: ".gitignore covers only one of .env and key files",
                 FAIL: ".gitignore covers neither .env nor key files"}[f.status]
    return f


def r05_security_policy(repo):
    f = Finding("R05", FAIL, "No SECURITY.md")
    hits = repo.find("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
    for h in hits:
        t = repo.text(h) or ""
        contact = re.search(r"(@|https?://|report)", t, re.I)
        f.add(h, f"{len(t.split())} words; says how to report: {'yes' if contact else 'no'}")
        f.status = PASS if contact else WARN
        f.summary = "Security policy found" if contact else "Security policy found but it gives no way to report"
    return f


def r06_codeowners(repo):
    f = Finding("R06", FAIL, "No CODEOWNERS file")
    for h in repo.find("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"):
        rules = [l for l in (repo.text(h) or "").splitlines() if l.strip() and not l.lstrip().startswith("#")]
        f.add(h, f"{len(rules)} ownership rule(s)")
        f.status = PASS if rules else WARN
        f.summary = f"CODEOWNERS has {len(rules)} rule(s)" if rules else "CODEOWNERS is empty"
    return f


def _workflow_triggers(text):
    m = re.search(r"(?m)^on:\s*(.*)$", text) or re.search(r"(?m)^['\"]?on['\"]?:\s*(.*)$", text)
    if not m:
        return set()
    head = m.group(1)
    block = text[m.end():]
    found = set(re.findall(r"\b(push|pull_request|pull_request_target|schedule|workflow_dispatch|merge_group)\b", head))
    for line in block.splitlines():
        if line and not line.startswith((" ", "\t")):
            break
        found.update(re.findall(r"^\s{2}(push|pull_request|pull_request_target|schedule|workflow_dispatch|merge_group)\b", line))
    return found


def r07_ci(repo):
    f = Finding("R07", FAIL, "No CI workflow found")
    other = [x for x in repo.files if x in (".gitlab-ci.yml", ".circleci/config.yml", "Jenkinsfile", "azure-pipelines.yml", ".travis.yml")]
    for w in repo.workflows():
        trig = _workflow_triggers(repo.text(w) or "")
        f.add(w, "runs on: " + (", ".join(sorted(trig)) or "nothing that a change triggers"))
    for o in other:
        f.add(o, "CI configuration")
    change = any(("push" in e.detail or "pull_request" in e.detail) for e in f.evidence) or bool(other)
    if f.evidence:
        f.status = PASS if change else WARN
        f.summary = f"{len(f.evidence)} CI configuration file(s)" + ("" if change else ", none triggered by a push or pull request")
    return f


TEST_FILE = re.compile(r"(^|/)(tests?|__tests__|spec)/|(_test\.go|_test\.py|\.test\.[cm]?[jt]sx?|\.spec\.[cm]?[jt]sx?|_spec\.rb|Test\.java|Tests?\.cs)$|(^|/)test_[^/]+\.py$")


def r08_tests(repo):
    tests = [x for x in repo.files if TEST_FILE.search(x)]
    f = Finding("R08", PASS if tests else FAIL, f"{len(tests)} file(s) in test folders or named as tests" if tests else "No test files found")
    for t in tests[:10]:
        f.add(t, "test file or test data")
    if len(tests) > 10:
        f.add("…", f"{len(tests) - 10} more")
    return f


def r09_dependency_updates(repo):
    f = Finding("R09", FAIL, "No Dependabot or Renovate configuration")
    for h in repo.find(".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json"):
        f.add(h, "dependency update configuration")
        f.status = PASS
        f.summary = "Automatic dependency updates are configured"
    return f


def r10_lockfiles(repo):
    f = Finding("R10", NA, "No dependency manifests found")
    present = set(repo.files)
    missing = 0
    for rel in repo.files:
        name = rel.rsplit("/", 1)[-1]
        if name not in LOCKS:
            continue
        folder = rel[: -len(name)]
        locks = [folder + l for l in LOCKS[name] if folder + l in present]
        if name == "package.json" and not locks:
            pkg = repo.text(rel) or ""
            if '"dependencies"' not in pkg and '"devDependencies"' not in pkg:
                f.add(rel, "no dependencies, no lock file needed")
                continue
        if locks:
            f.add(rel, "locked by " + ", ".join(locks))
        else:
            f.add(rel, "no lock file next to it")
            missing += 1
    if f.evidence:
        f.status = FAIL if missing else PASS
        f.summary = f"{missing} of {len(f.evidence)} manifest(s) have no lock file" if missing else f"All {len(f.evidence)} manifest(s) are locked"
    return f


USES = re.compile(r"""(?m)^\s*-?\s*uses:\s*['"]?([^'"\s#]+)""")


def r11_pinned_actions(repo):
    f = Finding("R11", NA, "No CI workflows that use actions")
    loose = 0
    total = 0
    for w in repo.workflows():
        for n, line in enumerate((repo.text(w) or "").splitlines(), 1):
            m = USES.match(line)
            if not m:
                continue
            ref = m.group(1)
            if ref.startswith(("./", "docker://")):
                continue
            total += 1
            pinned = re.search(r"@[0-9a-f]{40}$", ref) is not None
            if not pinned:
                loose += 1
                f.add(f"{w}:{n}", f"{ref} is pinned to a tag or branch, which its owner can move")
    if total:
        f.status = PASS if loose == 0 else WARN
        f.summary = f"{loose} of {total} action reference(s) are not pinned to a commit" if loose else f"All {total} action reference(s) are pinned to a commit"
    return f


def r12_workflow_permissions(repo):
    f = Finding("R12", NA, "No CI workflows")
    flows = repo.workflows()
    bad = 0
    worst = PASS
    for w in flows:
        t = repo.text(w) or ""
        if re.search(r"(?m)^\s*permissions:\s*write-all\b", t):
            f.add(w, "grants write-all")
            bad += 1
            worst = FAIL
        elif re.search(r"(?m)^\s*permissions:", t):
            f.add(w, "declares its permissions")
        else:
            f.add(w, "does not declare permissions, so it gets the repository default")
            bad += 1
            worst = WARN if worst == PASS else worst
    if flows:
        f.status = worst
        f.summary = f"{bad} of {len(flows)} workflow(s) do not limit their permissions" if bad else "Every workflow declares its permissions"
    return f


def r13_containers(repo):
    f = Finding("R13", NA, "No Dockerfiles")
    files = [x for x in repo.files if re.search(r"(^|/)(Dockerfile|Containerfile)(\.[\w.-]+)?$", x)]
    problems = 0
    for d in files:
        t = repo.text(d) or ""
        froms = re.findall(r"(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", t)
        users = re.findall(r"(?im)^\s*USER\s+(\S+)", t)
        last_user = users[-1] if users else None
        root = last_user is None or last_user in ("root", "0", "0:0")
        loose = [x for x in froms if x.lower() != "scratch" and "@sha256:" not in x and (":" not in x.split("/")[-1] or x.endswith(":latest"))]
        detail = [f"final user: {last_user or 'root (no USER line)'}"]
        if loose:
            detail.append("unpinned base image: " + ", ".join(loose))
        f.add(d, "; ".join(detail))
        if root or loose:
            problems += 1
    if files:
        f.status = PASS if problems == 0 else FAIL
        f.summary = f"{problems} of {len(files)} Dockerfile(s) run as root or use an unpinned base image" if problems else "Every Dockerfile runs as a non-root user from a pinned image"
    return f


TLS_OFF = [
    (re.compile(r"verify\s*=\s*False"), "requests call with verify=False"),  # auditquest:ignore
    (re.compile(r"rejectUnauthorized\s*:\s*false"), "Node TLS with rejectUnauthorized: false"),  # auditquest:ignore
    (re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"), "NODE_TLS_REJECT_UNAUTHORIZED=0"),  # auditquest:ignore
    (re.compile(r"InsecureSkipVerify\s*:\s*true"), "Go TLS with InsecureSkipVerify: true"),  # auditquest:ignore
    (re.compile(r"ssl\._create_unverified_context|CERT_NONE"), "Python TLS without certificate checks"),  # auditquest:ignore
    (re.compile(r"\bcurl\b[^\n]*\s(-k|--insecure)\b"), "curl with --insecure"),  # auditquest:ignore
]
CODE_EXT = re.compile(r"\.(py|js|mjs|cjs|ts|tsx|jsx|go|rb|java|kt|cs|php|sh|ya?ml|tf|ex|exs|rs)$|(^|/)Dockerfile")


def r14_tls(repo):
    f = Finding("R14", PASS, "")
    scanned = 0
    skipped = []
    for rel in repo.files:
        if not CODE_EXT.search(rel):
            continue
        t = repo.text(rel)
        if t is None:
            continue
        scanned += 1
        for n, line in enumerate(t.splitlines(), 1):
            if IGNORE in line:
                if any(rx.search(line) for rx, _ in TLS_OFF):
                    skipped.append(f"{rel}:{n}")
                continue
            for rx, what in TLS_OFF:
                if rx.search(line):
                    f.add(f"{rel}:{n}", what)
    f.status = FAIL if f.evidence else PASS
    found = len(f.evidence)
    f.summary = f"TLS checks are switched off in {found} place(s)" if found else f"No switched-off TLS checks in {scanned} code file(s)"
    _note_skipped(f, skipped)
    return f


def r15_license(repo):
    hits = [x for x in repo.files if re.fullmatch(r"(LICEN[CS]E|COPYING)(\.\w+)?", x, re.I)]
    f = Finding("R15", PASS if hits else FAIL, "License file found" if hits else "No license file")
    for h in hits:
        first = next((l.strip() for l in (repo.text(h) or "").splitlines() if l.strip()), "")
        f.add(h, first[:80])
    return f


def r16_signed(repo):
    f = Finding("R16", NA, "Not a git repository")
    if not repo.is_git:
        return f
    out = repo._git("log", "--format=%G?", "-n", "500")
    if out is None:
        f.summary = "Could not read the git history"
        return f
    marks = [l for l in out.splitlines() if l]
    signed = sum(1 for m in marks if m != "N")
    f.add("git log", f"{signed} of {len(marks)} recent commit(s) carry a signature")
    f.status = PASS if marks and signed == len(marks) else WARN
    f.summary = f"{signed} of {len(marks)} commit(s) are signed"
    return f


ALL = [r01_secrets_now, r02_secrets_history, r03_key_files, r04_gitignore, r05_security_policy,
       r06_codeowners, r07_ci, r08_tests, r09_dependency_updates, r10_lockfiles, r11_pinned_actions,
       r12_workflow_permissions, r13_containers, r14_tls, r15_license, r16_signed]


def scan_repo(path):
    repo = Repo(path)
    return [check(repo) for check in ALL], {"files": len(repo.files), "git": repo.is_git}
