"""The controls Audit Quest maps evidence to, and which check supports which control.

Control names are short descriptions written for this tool. The mapping is the
author's reading of the control texts; it is not an auditor's opinion, and most
controls also need policies, people and procedures that no scanner can see.
"""

SOC2 = {
    "CC2.3": "Communicates with external parties about matters that affect internal control",
    "CC6.1": "Logical access security over software, infrastructure and data, including credentials and encryption at rest",
    "CC6.2": "Registers, authorizes and removes users and their access",
    "CC6.3": "Grants access by role and least privilege",
    "CC6.6": "Protects the system boundary against threats from outside",
    "CC6.7": "Restricts and protects data in transmission",
    "CC6.8": "Prevents or detects unauthorized or malicious software",
    "CC7.1": "Detects configuration changes and new vulnerabilities",
    "CC7.2": "Monitors system components for anomalies and security events",
    "CC8.1": "Authorizes, tests and approves changes before they reach production",
    "CC9.2": "Assesses and manages risk from vendors and business partners",
    "A1.2": "Backs up data and keeps recovery infrastructure",
}

ISO27001 = {
    "5.15": "Access control",
    "5.17": "Authentication information",
    "5.18": "Access rights",
    "5.21": "Managing information security in the ICT supply chain",
    "5.24": "Information security incident management planning and preparation",
    "5.32": "Intellectual property rights",
    "8.2": "Privileged access rights",
    "8.3": "Information access restriction",
    "8.4": "Access to source code",
    "8.5": "Secure authentication",
    "8.8": "Management of technical vulnerabilities",
    "8.9": "Configuration management",
    "8.12": "Data leakage prevention",
    "8.13": "Information backup",
    "8.15": "Logging",
    "8.16": "Monitoring activities",
    "8.20": "Networks security",
    "8.24": "Use of cryptography",
    "8.25": "Secure development life cycle",
    "8.29": "Security testing in development and acceptance",
    "8.32": "Change management",
}

FRAMEWORKS = {
    "SOC 2": SOC2,
    "ISO 27001": ISO27001,
}

# check id -> (title, {framework: [control ids]})
CHECKS = {
    # Repository checks
    "R01": ("No secrets in the current files", {"SOC 2": ["CC6.1"], "ISO 27001": ["5.17", "8.12"]}),
    "R02": ("No secrets in the git history", {"SOC 2": ["CC6.1"], "ISO 27001": ["5.17", "8.12"]}),
    "R03": ("No key files or .env files committed", {"SOC 2": ["CC6.1"], "ISO 27001": ["5.17", "8.12"]}),
    "R04": (".gitignore keeps .env and key files out", {"SOC 2": ["CC6.1"], "ISO 27001": ["8.12"]}),
    "R05": ("Security policy tells people how to report a vulnerability", {"SOC 2": ["CC2.3"], "ISO 27001": ["5.24", "8.8"]}),
    "R06": ("CODEOWNERS names who reviews changes", {"SOC 2": ["CC8.1"], "ISO 27001": ["8.4", "8.32"]}),
    "R07": ("A CI workflow runs on pushes or pull requests", {"SOC 2": ["CC8.1"], "ISO 27001": ["8.29", "8.32"]}),
    "R08": ("Automated tests exist", {"SOC 2": ["CC8.1"], "ISO 27001": ["8.25", "8.29"]}),
    "R09": ("Automatic dependency updates are configured", {"SOC 2": ["CC7.1"], "ISO 27001": ["8.8"]}),
    "R10": ("Every dependency manifest has a lock file", {"SOC 2": ["CC8.1"], "ISO 27001": ["8.9", "8.25"]}),
    "R11": ("Third-party CI actions are pinned to a commit", {"SOC 2": ["CC9.2"], "ISO 27001": ["5.21"]}),
    "R12": ("CI workflows limit their token permissions", {"SOC 2": ["CC6.3"], "ISO 27001": ["8.2"]}),
    "R13": ("Containers run as a non-root user from a pinned image", {"SOC 2": ["CC6.8"], "ISO 27001": ["8.2", "8.9"]}),
    "R14": ("TLS certificate checks are not switched off in code", {"SOC 2": ["CC6.7"], "ISO 27001": ["8.20", "8.24"]}),
    "R15": ("A license file states the terms of use", {"ISO 27001": ["5.32"]}),
    "R16": ("Commits are signed", {"SOC 2": ["CC8.1"], "ISO 27001": ["8.4"]}),
    # Cloud configuration checks
    "C01": ("The root account has MFA", {"SOC 2": ["CC6.1"], "ISO 27001": ["8.2", "8.5"]}),
    "C02": ("Every user who can sign in to the console has MFA", {"SOC 2": ["CC6.1"], "ISO 27001": ["8.5"]}),
    "C03": ("Access keys are younger than 90 days", {"SOC 2": ["CC6.1"], "ISO 27001": ["5.17"]}),
    "C04": ("No user has been inactive for more than 90 days", {"SOC 2": ["CC6.2"], "ISO 27001": ["5.18"]}),
    "C05": ("Administrator rights go to few people, through groups", {"SOC 2": ["CC6.3"], "ISO 27001": ["8.2"]}),
    "C06": ("The password policy asks for 14 or more characters", {"SOC 2": ["CC6.1"], "ISO 27001": ["5.17"]}),
    "C07": ("An audit trail records activity in every region and is tamper-evident", {"SOC 2": ["CC7.2"], "ISO 27001": ["8.15"]}),
    "C08": ("Threat detection and alerting are on", {"SOC 2": ["CC7.2"], "ISO 27001": ["8.16"]}),
    "C09": ("Storage buckets block public access", {"SOC 2": ["CC6.1", "CC6.6"], "ISO 27001": ["5.15", "8.3"]}),
    "C10": ("Storage buckets are encrypted at rest", {"SOC 2": ["CC6.1"], "ISO 27001": ["8.24"]}),
    "C11": ("Storage buckets keep old versions", {"SOC 2": ["A1.2"], "ISO 27001": ["8.13"]}),
    "C12": ("No firewall rule opens SSH or RDP to the whole internet", {"SOC 2": ["CC6.6"], "ISO 27001": ["8.20"]}),
    "C13": ("Databases are encrypted at rest", {"SOC 2": ["CC6.1"], "ISO 27001": ["8.24"]}),
    "C14": ("Databases keep backups for 7 days or more", {"SOC 2": ["A1.2"], "ISO 27001": ["8.13"]}),
    "C15": ("Databases are not reachable from the internet", {"SOC 2": ["CC6.6"], "ISO 27001": ["8.3", "8.20"]}),
    "C16": ("Encryption keys rotate automatically", {"SOC 2": ["CC6.1"], "ISO 27001": ["8.24"]}),
}


def controls_for(check_id):
    return CHECKS[check_id][1]


def title(check_id):
    return CHECKS[check_id][0]
