"""Finds strings that look like credentials. Matches are redacted before they
are stored, so the report never repeats a secret."""

import math
import re

PATTERNS = [
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Stripe live secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
]

# name = "value" style assignments, judged by the value's randomness
ASSIGN = re.compile(
    r"""(?ix)
    (?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)
    [A-Za-z0-9_]* \s* [:=] \s* (['"])([^'"\s]{12,})\1
    """
)

PLACEHOLDER = re.compile(r"(?i)(example|changeme|change_me|placeholder|your[_-]|dummy|xxxx|\$\{|<|%\(|\{\{|redacted|test)")


def entropy(s):
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def redact(s):
    return f"{s[:4]}… ({len(s)} characters)"


def scan_line(line):
    """Returns a list of (kind, redacted match) found in one line of text."""
    found = []
    for kind, rx in PATTERNS:
        for m in rx.finditer(line):
            found.append((kind, redact(m.group(0))))
    for m in ASSIGN.finditer(line):
        value = m.group(2)
        if PLACEHOLDER.search(value) or entropy(value) < 3.5:
            continue
        if any(rx.search(value) for _, rx in PATTERNS):
            continue  # already reported above
        found.append(("hard-coded secret value", redact(value)))
    return found
