# Audit Quest

Audit Quest scans a code repository and a description of a cloud account,
collects evidence, and maps it to SOC 2 and ISO/IEC 27001:2022 controls. It
writes the result as a JSON evidence file and as a single HTML report page.

It uses only the Python standard library and git. It does not call any cloud
API: the cloud side reads a JSON file that describes the account (format in
[samples/README.md](samples/README.md)). The two cloud files in `samples/` are
made-up examples, not a real account.

Demo report (made-up bad repository and bad cloud file): `docs/index.html`.

## What it checks

32 checks: 16 on the repository and 16 on the cloud description.

| Check | What it looks at | SOC 2 | ISO 27001 |
|---|---|---|---|
| R01 | Secret patterns in the current files (AWS, GitHub, Slack, Stripe, Google keys, private keys, high-randomness `password = "..."` values) | CC6.1 | 5.17, 8.12 |
| R02 | The same patterns in every line ever added in the git history | CC6.1 | 5.17, 8.12 |
| R03 | Committed `.env`, `*.pem`, `*.key`, `id_rsa` and similar files | CC6.1 | 5.17, 8.12 |
| R04 | `.gitignore` covers `.env` and key files | CC6.1 | 8.12 |
| R05 | `SECURITY.md` says how to report a vulnerability | CC2.3 | 5.24, 8.8 |
| R06 | `CODEOWNERS` names reviewers | CC8.1 | 8.4, 8.32 |
| R07 | A CI workflow runs on pushes or pull requests | CC8.1 | 8.29, 8.32 |
| R08 | Test files exist | CC8.1 | 8.25, 8.29 |
| R09 | Dependabot or Renovate is configured | CC7.1 | 8.8 |
| R10 | Every dependency manifest has a lock file | CC8.1 | 8.9, 8.25 |
| R11 | GitHub Actions are pinned to a commit, not a tag or branch | CC9.2 | 5.21 |
| R12 | Workflows declare limited token permissions | CC6.3 | 8.2 |
| R13 | Dockerfiles end with a non-root `USER` and pin their base image | CC6.8 | 8.2, 8.9 |
| R14 | Code does not switch off TLS certificate checks | CC6.7 | 8.20, 8.24 |
| R15 | A license file exists | | 5.32 |
| R16 | Commits are signed | CC8.1 | 8.4 |
| C01 | Root account has MFA and no access keys | CC6.1 | 8.2, 8.5 |
| C02 | Console users have MFA | CC6.1 | 8.5 |
| C03 | Active access keys are 90 days old or younger | CC6.1 | 5.17 |
| C04 | No user inactive for more than 90 days | CC6.2 | 5.18 |
| C05 | Administrator rights only through groups, 3 people or fewer | CC6.3 | 8.2 |
| C06 | Password policy minimum length 14 or more | CC6.1 | 5.17 |
| C07 | Audit trail on, in all regions, with tamper evidence | CC7.2 | 8.15 |
| C08 | Threat detection on and alerting someone | CC7.2 | 8.16 |
| C09 | Storage buckets block public access | CC6.1, CC6.6 | 5.15, 8.3 |
| C10 | Storage buckets encrypted at rest | CC6.1 | 8.24 |
| C11 | Storage buckets keep old versions | A1.2 | 8.13 |
| C12 | No firewall rule opens SSH (22) or RDP (3389) to `0.0.0.0/0` or `::/0` | CC6.6 | 8.20 |
| C13 | Databases encrypted at rest | CC6.1 | 8.24 |
| C14 | Databases keep backups 7 days or more | A1.2 | 8.13 |
| C15 | Databases not reachable from the internet | CC6.6 | 8.3, 8.20 |
| C16 | Encryption keys rotate automatically | CC6.1 | 8.24 |

The report covers 12 SOC 2 criteria and 21 ISO 27001 Annex A controls, which
are the ones at least one check maps to. A control shows **fail** if any of its
checks failed, **warning** if one warned, **pass** if every check that applied
passed, and **no evidence** if none applied.

Limits, stated plainly:

- The mapping is my reading of the control texts. It is not an auditor's
  opinion, and passing every check does not make a system compliant. Most
  controls also need policies, people and procedures that no scanner sees.
- Secret detection uses patterns and a randomness score, so it can miss
  secrets and can flag harmless strings. Matches are stored redacted (first 4
  characters and the length), so the report never repeats a secret.
- A line that ends with the comment `auditquest:ignore` is not counted by R01
  and R14, but it is still listed in the evidence so a reviewer sees it.
- Branch protection and other settings that live on the GitHub website are not
  checked, because the scan reads only files on disk.

## Use

```
python3 -m auditquest --repo path/to/repo --cloud samples/cloud-good.json --out out
python3 -m auditquest --repo . --fail-on-fail     # exit code 2 when any check fails, for CI
```

It prints one line per framework and one line per failed check, and writes
`out/evidence.json` and `out/report.html`. The report page needs no server and
no network; its only script is the status filter on the control tables.

## Measured

Run on 2026-12-11 in the `python:3.12` Docker image on a Windows laptop.

`tools/check.sh` builds two small test repositories with `tools/make_fixtures.py`
(`repo-good` follows every repository check, `repo-bad` breaks every one; its
made-up credentials are generated at run time, so none is stored in this
project) and checks the results:

```
ok   unit tests: Ran 24 tests in 0.098s
ok   bad repository and bad cloud file: exit code 2 with 27 failed checks
ok   bad scan: no control passes
ok   good repository and good cloud file: 31 of 32 checks pass, R16 (signed commits) warns
ok   demo page in docs/ matches a fresh scan
ok   no fixture secret appears in the reports
ok   this repository: no secrets in files or history, no key files
ok   this repository: no failed check (SOC 2: 6 pass, 1 warning, 0 fail, 5 no evidence ISO 27001: 12 pass, 1 warning, 0 fail, 8 no evidence )
all 8 checks passed
```

On the bad repository plus `samples/cloud-bad.json`: SOC 2 shows 0 pass, 2
warning and 10 fail; ISO 27001 shows 0 pass, 3 warning and 18 fail. R02 finds a
GitHub token that was committed and then deleted, which R01 no longer sees.

On this repository itself, the one warning is R16 (commits are not signed). The
workflow's actions are pinned to commit hashes, so R11 passes.

## See it run

`python tools/see_it_run.py` (needs Docker, Playwright and Chrome) runs `tools/check.sh` in the `python:3.12`
image, then opens the demo report in Chrome: 12 SOC 2 rows and 21 ISO 27001 rows, no passing control in the bad
scan, unticking "fail" hides exactly the 10 failing SOC 2 rows, no secret on the page, no script errors. On
2026-12-11 on a Windows laptop: 9 of 9. It also runs on every push in GitHub Actions, which then publishes the
demo report. `python tools/see_it_run.py https://lukascs.github.io/audit-quest/` checks the published page.

![The demo report](docs/report.png)

## Files

- `auditquest/repo_checks.py`: the 16 repository checks.
- `auditquest/cloud_checks.py`: the 16 cloud checks and the file loader.
- `auditquest/secrets.py`: secret patterns, randomness score, redaction.
- `auditquest/controls.py`: the control lists and the check-to-control mapping.
- `auditquest/mapping.py`: turns check results into control statuses.
- `auditquest/report.py`: the JSON and HTML output.
- `tests/test_auditquest.py`: unit tests.
- `tools/make_fixtures.py`, `tools/make_demo.sh`, `tools/check.sh`: test repositories, demo report, all checks.

## License

MIT, see `LICENSE`.
