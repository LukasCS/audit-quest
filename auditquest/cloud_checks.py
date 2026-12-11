"""Checks that read a cloud account description file.

Audit Quest does not call any cloud API. It reads a JSON file that describes an
account (users, audit trail, storage, firewall rules, databases, keys), in the
format documented in samples/README.md. Every age is measured from the file's
generated_at time, so the same file always gives the same result.
"""

import json
from datetime import date, datetime

from .model import Finding, PASS, FAIL, WARN, NA

ADMIN_POLICY = "AdministratorAccess"
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
ANYWHERE = {"0.0.0.0/0", "::/0"}


class ConfigError(ValueError):
    pass


def _day(s, where):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).date() if "T" in str(s) else date.fromisoformat(str(s))
    except ValueError as e:
        raise ConfigError(f"{where}: {s!r} is not a date (use YYYY-MM-DD)") from e


def load(path):
    with open(path, encoding="utf-8") as fh:
        try:
            cfg = json.load(fh)
        except json.JSONDecodeError as e:
            raise ConfigError(f"{path} is not valid JSON: {e}") from e
    if not isinstance(cfg, dict):
        raise ConfigError(f"{path}: the top level must be an object")
    if "generated_at" not in cfg:
        raise ConfigError(f"{path}: generated_at is required (the day the description was taken)")
    cfg["_today"] = _day(cfg["generated_at"], "generated_at")
    return cfg


def _section(cfg, name, check, kind=list):
    v = cfg.get(name)
    if v is None:
        return None
    if not isinstance(v, kind):
        raise ConfigError(f"{name} must be a {'list' if kind is list else 'object'}")
    return v


def _na(check, what):
    return Finding(check, NA, f"The file has no {what}")


def c01_root_mfa(cfg):
    iam = _section(cfg, "iam", "C01", dict)
    if not iam or "root" not in iam:
        return _na("C01", "iam.root section")
    root = iam["root"]
    f = Finding("C01", PASS if root.get("mfa") else FAIL, "Root account has MFA" if root.get("mfa") else "Root account has no MFA")
    f.add("iam.root", f"mfa: {bool(root.get('mfa'))}; access keys: {root.get('access_keys', 0)}")
    if root.get("access_keys"):
        f.status = FAIL
        f.summary += ", and it has access keys"
    return f


def _users(cfg):
    iam = cfg.get("iam") or {}
    return iam.get("users")


def c02_user_mfa(cfg):
    users = _users(cfg)
    if users is None:
        return _na("C02", "iam.users section")
    f = Finding("C02", PASS, "")
    console = [u for u in users if u.get("console")]
    for u in console:
        if not u.get("mfa"):
            f.add(f"user {u.get('name')}", "can sign in to the console without MFA")
    f.status = FAIL if f.evidence else PASS
    f.summary = (f"{len(f.evidence)} of {len(console)} console user(s) have no MFA" if f.evidence
                 else f"All {len(console)} console user(s) have MFA")
    return f


def c03_key_age(cfg):
    users = _users(cfg)
    if users is None:
        return _na("C03", "iam.users section")
    f = Finding("C03", PASS, "")
    total = 0
    for u in users:
        for k in u.get("access_keys", []):
            if k.get("active", True) is False:
                continue
            total += 1
            age = (cfg["_today"] - _day(k["created"], f"user {u.get('name')} key {k.get('id')}")).days
            if age > 90:
                f.add(f"user {u.get('name')} key {k.get('id')}", f"{age} days old")
    f.status = FAIL if f.evidence else PASS
    f.summary = f"{len(f.evidence)} of {total} active access key(s) are older than 90 days" if f.evidence else f"All {total} active access key(s) are 90 days old or younger"
    return f


def c04_inactive(cfg):
    users = _users(cfg)
    if users is None:
        return _na("C04", "iam.users section")
    f = Finding("C04", PASS, "")
    for u in users:
        last = u.get("last_activity")
        if last is None:
            f.add(f"user {u.get('name')}", "has never been active")
            continue
        idle = (cfg["_today"] - _day(last, f"user {u.get('name')} last_activity")).days
        if idle > 90:
            f.add(f"user {u.get('name')}", f"inactive for {idle} days")
    f.status = WARN if f.evidence else PASS
    f.summary = f"{len(f.evidence)} of {len(users)} user(s) look unused" if f.evidence else f"All {len(users)} user(s) were active in the last 90 days"
    return f


def c05_admins(cfg):
    users = _users(cfg)
    if users is None:
        return _na("C05", "iam.users section")
    groups = {g.get("name"): g.get("policies", []) for g in (cfg.get("iam") or {}).get("groups", [])}
    f = Finding("C05", PASS, "")
    direct = 0
    admins = 0
    for u in users:
        via = [g for g in u.get("groups", []) if ADMIN_POLICY in groups.get(g, [])]
        if ADMIN_POLICY in u.get("policies", []):
            direct += 1
            admins += 1
            f.add(f"user {u.get('name')}", "has administrator rights attached directly")
        elif via:
            admins += 1
            f.add(f"user {u.get('name')}", "is an administrator through group " + ", ".join(via))
    if direct:
        f.status = FAIL
        f.summary = f"{direct} user(s) have administrator rights attached directly"
    elif admins > 3:
        f.status = WARN
        f.summary = f"{admins} administrators; more than 3 is a lot to review"
    else:
        f.summary = f"{admins} administrator(s), all through groups"
    return f


def c06_password_policy(cfg):
    iam = cfg.get("iam") or {}
    if "password_policy" not in iam:
        return _na("C06", "iam.password_policy section")
    n = int(iam["password_policy"].get("min_length", 0))
    f = Finding("C06", PASS if n >= 14 else FAIL, f"Minimum password length is {n}")
    f.add("iam.password_policy", f"min_length: {n}")
    return f


def c07_audit_trail(cfg):
    trails = _section(cfg, "audit_trail", "C07")
    if trails is None:
        return _na("C07", "audit_trail section")
    f = Finding("C07", FAIL, "No audit trail is recording")
    good = False
    for t in trails:
        parts = [f"recording: {bool(t.get('logging'))}", f"all regions: {bool(t.get('multi_region'))}", f"tamper-evident: {bool(t.get('log_validation'))}"]
        f.add(f"trail {t.get('name')}", "; ".join(parts))
        if t.get("logging") and t.get("multi_region") and t.get("log_validation"):
            good = True
    if good:
        f.status, f.summary = PASS, "An audit trail records every region with tamper evidence"
    elif any(t.get("logging") for t in trails):
        f.status, f.summary = WARN, "An audit trail records, but not every region or without tamper evidence"
    return f


def c08_threat_detection(cfg):
    td = _section(cfg, "threat_detection", "C08", dict)
    if td is None:
        return _na("C08", "threat_detection section")
    on = bool(td.get("enabled"))
    alerts = td.get("alerts_to")
    f = Finding("C08", PASS if on and alerts else WARN if on else FAIL,
                "Threat detection is on and alerts someone" if on and alerts else "Threat detection is on but alerts nobody" if on else "Threat detection is off")
    f.add("threat_detection", f"enabled: {on}; alerts to: {alerts or 'nobody'}")
    return f


def _each(cfg, name, check, what, test, ok_text, bad_text):
    items = _section(cfg, name, check)
    if items is None:
        return _na(check, f"{name} section")
    f = Finding(check, PASS, "")
    for it in items:
        problem = test(it)
        if problem:
            f.add(f"{what} {it.get('name') or it.get('id')}", problem)
    f.status = FAIL if f.evidence else PASS
    f.summary = bad_text.format(bad=len(f.evidence), n=len(items)) if f.evidence else ok_text.format(n=len(items))
    return f


def c09_bucket_public(cfg):
    return _each(cfg, "buckets", "C09", "bucket", lambda b: None if b.get("block_public_access") else "public access is not blocked",
                 "All {n} bucket(s) block public access", "{bad} of {n} bucket(s) do not block public access")


def c10_bucket_encryption(cfg):
    return _each(cfg, "buckets", "C10", "bucket", lambda b: None if b.get("encryption") else "no encryption at rest",
                 "All {n} bucket(s) are encrypted at rest", "{bad} of {n} bucket(s) are not encrypted at rest")


def c11_bucket_versioning(cfg):
    return _each(cfg, "buckets", "C11", "bucket", lambda b: None if b.get("versioning") else "versioning is off",
                 "All {n} bucket(s) keep old versions", "{bad} of {n} bucket(s) do not keep old versions")


def _ports(rule):
    if "port" in rule:
        return int(rule["port"]), int(rule["port"])
    return int(rule.get("from_port", 0)), int(rule.get("to_port", 65535))


def c12_admin_ports(cfg):
    groups = _section(cfg, "firewall_rules", "C12")
    if groups is None:
        return _na("C12", "firewall_rules section")
    f = Finding("C12", PASS, "")
    for g in groups:
        for r in g.get("ingress", []):
            if r.get("source") not in ANYWHERE:
                continue
            lo, hi = _ports(r)
            for p, name in ADMIN_PORTS.items():
                if lo <= p <= hi:
                    f.add(f"firewall {g.get('id') or g.get('name')}", f"{name} (port {p}) open to {r.get('source')}")
    f.status = FAIL if f.evidence else PASS
    f.summary = f"{len(f.evidence)} rule(s) open SSH or RDP to the internet" if f.evidence else f"None of {len(groups)} firewall rule set(s) open SSH or RDP to the internet"
    return f


def c13_db_encryption(cfg):
    return _each(cfg, "databases", "C13", "database", lambda d: None if d.get("encrypted") else "not encrypted at rest",
                 "All {n} database(s) are encrypted at rest", "{bad} of {n} database(s) are not encrypted at rest")


def c14_db_backups(cfg):
    return _each(cfg, "databases", "C14", "database",
                 lambda d: None if int(d.get("backup_retention_days", 0)) >= 7 else f"keeps backups for {int(d.get('backup_retention_days', 0))} day(s)",
                 "All {n} database(s) keep backups for 7 days or more", "{bad} of {n} database(s) keep backups for less than 7 days")


def c15_db_public(cfg):
    return _each(cfg, "databases", "C15", "database", lambda d: "reachable from the internet" if d.get("public") else None,
                 "None of {n} database(s) are reachable from the internet", "{bad} of {n} database(s) are reachable from the internet")


def c16_key_rotation(cfg):
    return _each(cfg, "keys", "C16", "key", lambda k: None if k.get("rotation") else "automatic rotation is off",
                 "All {n} key(s) rotate automatically", "{bad} of {n} key(s) do not rotate automatically")


ALL = [c01_root_mfa, c02_user_mfa, c03_key_age, c04_inactive, c05_admins, c06_password_policy, c07_audit_trail,
       c08_threat_detection, c09_bucket_public, c10_bucket_encryption, c11_bucket_versioning, c12_admin_ports,
       c13_db_encryption, c14_db_backups, c15_db_public, c16_key_rotation]


def scan_cloud(path):
    cfg = load(path)
    return [check(cfg) for check in ALL], {"account": cfg.get("account", "unnamed"), "generated_at": str(cfg["_today"])}
