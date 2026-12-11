"""Builds two small git repositories to test Audit Quest against:

  repo-good  follows every repository check (except signed commits)
  repo-bad   breaks every repository check

The fake credentials in repo-bad are made up at run time from a fixed seed, so
no credential-shaped string is stored in this project's own files.

  python3 tools/make_fixtures.py OUT_DIR
"""

import os
import random
import shutil
import string
import subprocess
import sys

RNG = random.Random(22)


def fake(prefix, n, alphabet):
    return prefix + "".join(RNG.choice(alphabet) for _ in range(n))


UP = string.ascii_uppercase + string.digits
ANY = string.ascii_letters + string.digits
FAKE = {
    "aws": fake("AK" + "IA", 16, UP),
    "github": fake("gh" + "p_", 36, ANY),
    "password": fake("", 24, ANY + "!#%"),
    "slack": fake("xo" + "xb-", 30, ANY),
}
SHA40 = "0123456789abcdef" * 2 + "01234567"


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def git(root, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
               GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
               GIT_AUTHOR_DATE="2026-11-01T12:00:00Z", GIT_COMMITTER_DATE="2026-11-01T12:00:00Z")
    subprocess.run(["git", "-C", root, "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, env=env)


def good(root):
    write(root, "README.md", "# Good service\n")
    write(root, "LICENSE", "MIT License\n\nCopyright (c) 2026 Example\n")
    write(root, "SECURITY.md", "# Security\n\nReport a vulnerability to security@example.invalid. We answer within 3 days.\n")
    write(root, ".github/CODEOWNERS", "* @example/maintainers\n/infra/ @example/platform\n")
    write(root, ".github/dependabot.yml", "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    schedule:\n      interval: weekly\n")
    write(root, ".github/workflows/ci.yml",
          "name: ci\non:\n  push:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
          f"    steps:\n      - uses: actions/checkout@{SHA40}\n      - uses: actions/setup-node@{SHA40}\n      - run: npm ci && npm test\n")
    write(root, ".gitignore", "node_modules/\n.env\n*.pem\n*.key\n")
    write(root, ".env.example", "DATABASE_URL=postgres://user:changeme@localhost/app\n")
    write(root, "package.json", '{\n  "name": "good",\n  "dependencies": { "express": "4.21.2" }\n}\n')
    write(root, "package-lock.json", '{\n  "name": "good",\n  "lockfileVersion": 3\n}\n')
    write(root, "src/server.js", "const https = require('https');\nhttps.get('https://example.invalid', (res) => res.resume());\n")
    write(root, "test/server.test.js", "require('node:test')('starts', () => {});\n")
    write(root, "Dockerfile", f"FROM node:22-slim@sha256:{SHA40}{SHA40[:24]}\nWORKDIR /app\nCOPY . .\nUSER node\nCMD [\"node\", \"src/server.js\"]\n")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "first version")
    write(root, "src/server.js", "const https = require('https');\nhttps.get('https://example.invalid', (res) => res.resume());\n// health check\n")
    git(root, "commit", "-q", "-am", "add a comment")


def bad(root):
    write(root, "README.md", "# Bad service\n")
    write(root, "settings.py", f'GITHUB_TOKEN = "{FAKE["github"]}"\n')
    git(root, "init", "-q", "-b", "main")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "first version")
    # The token is removed again, so only the history still has it.
    write(root, "settings.py", "import os\nGITHUB_TOKEN = os.environ['GITHUB_TOKEN']\n")
    write(root, "app.py", f'import requests\n\nAWS_KEY = "{FAKE["aws"]}"\nrequests.get("https://example.invalid", verify=False)\n')  # auditquest:ignore
    write(root, "client.js", f"const opts = {{ rejectUnauthorized: false }};\nconst slack = '{FAKE['slack']}';\n")  # auditquest:ignore
    write(root, ".env", f'DB_PASSWORD="{FAKE["password"]}"\n')
    write(root, "deploy.pem", "-----BEGIN " + "RSA PRIVATE KEY-----\nnot a real key\n-----END RSA PRIVATE KEY-----\n")
    write(root, "go.mod", "module example.invalid/bad\n\ngo 1.22\n\nrequire github.com/gorilla/mux v1.8.1\n")
    write(root, "Dockerfile", "FROM node:latest\nCOPY . .\nCMD [\"node\", \"client.js\"]\n")
    write(root, ".github/workflows/deploy.yml",
          "name: deploy\non: workflow_dispatch\npermissions: write-all\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n"
          "    steps:\n      - uses: actions/checkout@v4\n      - uses: some-owner/deploy-action@main\n      - run: curl -k https://example.invalid/hook\n")  # auditquest:ignore
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "more code")


def main(out):
    for name, build in (("repo-good", good), ("repo-bad", bad)):
        root = os.path.join(out, name)
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)
        build(root)
    return FAKE


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "fixtures")
    print("fixtures written")
