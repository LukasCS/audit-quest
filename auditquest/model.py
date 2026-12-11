"""Small data types shared by the checks and the report."""

from dataclasses import dataclass, field, asdict

PASS = "pass"
FAIL = "fail"
WARN = "warn"
NA = "n/a"
STATUSES = (PASS, FAIL, WARN, NA)


@dataclass
class Evidence:
    where: str          # file path, "file:line", commit, or cloud resource
    detail: str         # what was seen there


@dataclass
class Finding:
    check: str          # check id, e.g. "R01"
    status: str         # one of STATUSES
    summary: str        # one sentence
    evidence: list = field(default_factory=list)

    def add(self, where, detail):
        self.evidence.append(Evidence(str(where), str(detail)))
        return self

    def to_dict(self):
        return asdict(self)
