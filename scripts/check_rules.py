#!/usr/bin/env python3
"""Preflight for proxy-rules rule sets.

Checks every *.list file in the repo root for:
- syntax errors (rule type, field count, domain shape, CIDR validity,
  no-resolve only on IP rules)
- exact duplicates (error within a file and across files)
- subsumption: a broader rule covering a narrower one
  (warning within a file = harmless redundancy,
   error across files = the same traffic would match two policies)
- overlapping IP ranges across files (error)

Exit code 1 on any error, 0 otherwise. Warnings do not fail the run.
"""
import ipaddress
import re
import sys
from pathlib import Path

DOMAIN_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}
IP_TYPES = {"IP-CIDR", "IP-CIDR6"}
OTHER_TYPES = {"IP-ASN", "USER-AGENT", "URL-REGEX", "PROCESS-NAME",
               "DEST-PORT", "SRC-PORT", "PROTOCOL", "GEOIP"}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_*-]+\.)*[a-z0-9-]+$", re.I)


class Rule:
    def __init__(self, file, lineno, raw):
        self.file, self.lineno, self.raw = file, lineno, raw
        parts = [p.strip() for p in raw.split(",")]
        self.type = parts[0].upper() if parts else ""
        self.value = parts[1].lower() if len(parts) > 1 else ""
        self.options = [p.lower() for p in parts[2:]]
        self.network = None

    def where(self):
        return f"{self.file}:{self.lineno}"


def check_syntax(rule, errors):
    if rule.type not in DOMAIN_TYPES | IP_TYPES | OTHER_TYPES:
        errors.append(f"{rule.where()} unknown rule type: {rule.raw}")
        return
    if not rule.value:
        errors.append(f"{rule.where()} missing value: {rule.raw}")
        return
    if "no-resolve" in rule.options and rule.type not in IP_TYPES:
        errors.append(f"{rule.where()} no-resolve only fits IP rules: {rule.raw}")
    if rule.type in ("DOMAIN", "DOMAIN-SUFFIX"):
        if not DOMAIN_RE.match(rule.value) or "." not in rule.value:
            errors.append(f"{rule.where()} bad domain: {rule.raw}")
    if rule.type in IP_TYPES:
        try:
            rule.network = ipaddress.ip_network(rule.value, strict=False)
        except ValueError:
            errors.append(f"{rule.where()} bad CIDR: {rule.raw}")
        else:
            want_v6 = rule.type == "IP-CIDR6"
            if (rule.network.version == 6) != want_v6:
                errors.append(f"{rule.where()} CIDR version mismatch: {rule.raw}")


def covers(a, b):
    """True if rule a matches everything rule b matches (domain rules)."""
    if a.type == "DOMAIN-KEYWORD" and b.type in DOMAIN_TYPES:
        return a.value in b.value
    if a.type == "DOMAIN-SUFFIX" and b.type in ("DOMAIN", "DOMAIN-SUFFIX"):
        return b.value == a.value or b.value.endswith("." + a.value)
    return False


def main(root="."):
    files = sorted(Path(root).glob("*.list"))
    if not files:
        print("no *.list files found")
        return 1
    rules, errors, warnings = [], [], []
    for f in files:
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            r = Rule(f.name, i, line)
            check_syntax(r, errors)
            rules.append(r)

    seen = {}
    for r in rules:
        key = (r.type, r.value)
        if key in seen:
            errors.append(f"duplicate {r.type},{r.value}: "
                          f"{seen[key].where()} and {r.where()}")
        else:
            seen[key] = r

    for a in rules:
        for b in rules:
            if a is b or (a.type, a.value) == (b.type, b.value):
                continue
            same_file = a.file == b.file
            if covers(a, b):
                msg = (f"{a.type},{a.value} ({a.where()}) already covers "
                       f"{b.type},{b.value} ({b.where()})")
                if same_file:
                    warnings.append("redundant: " + msg)
                else:
                    errors.append("cross-file conflict: " + msg)
            if (a.network and b.network and not same_file
                    and a.network.version == b.network.version
                    and a.network.overlaps(b.network)):
                errors.append(f"cross-file IP overlap: {a.value} ({a.where()}) "
                              f"vs {b.value} ({b.where()})")

    # De-duplicate symmetric IP-overlap reports.
    errors = sorted(set(errors))
    for w in sorted(set(warnings)):
        print("WARN  " + w)
    for e in errors:
        print("ERROR " + e)
    print(f"{len(rules)} rules in {len(files)} files: "
          f"{len(errors)} errors, {len(set(warnings))} warnings")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
    
