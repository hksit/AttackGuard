"""Common model for hardening checks and the Essential Eight maturity calculation.

Status values:
  PASS    meets the requirement
  FAIL    does not meet it
  WARN    partly meets it / could not be fully confirmed automatically
  MANUAL  cannot be checked on this machine; a person must confirm (e.g. MFA on cloud services)
  NA      does not apply here (e.g. Office macros when Office is not installed)
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

E8 = [
    ("patch_apps", "Patch applications"),
    ("patch_os", "Patch operating systems"),
    ("mfa", "Multi-factor authentication"),
    ("admin", "Restrict administrative privileges"),
    ("app_control", "Application control"),
    ("macros", "Restrict Microsoft Office macros"),
    ("app_hardening", "User application hardening"),
    ("backups", "Regular backups"),
]
E8_NAMES = dict(E8)
OTHER = {"os_hardening": "ASD system hardening (ISM / hardening guides)"}

REFS = {
    "e8": "https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight",
    "ism": "https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/ism",
    "win": "https://www.cyber.gov.au/business-government/protecting-devices-systems/hardening-systems-applications/system-hardening/hardening-microsoft-windows-10-and-windows-11-workstations",
    "office": "https://www.cyber.gov.au/business-government/protecting-devices-systems/hardening-systems-applications/system-hardening/hardening-microsoft-365-office-2021-office-2019-and-office-2016",
    "linux": "https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/ism/cyber-security-guidelines/guidelines-system-hardening",
}


@dataclass
class Check:
    id: str
    strategy: str          # an E8 key, or "os_hardening"
    level: int | None      # Essential Eight maturity level the requirement belongs to (1-3); None = general hardening
    title: str
    status: str
    evidence: str = ""
    fix: str = ""
    fix_id: str = ""       # id of an automatic fix (attackguard harden --fix <id>)
    ref: str = "e8"

    def to_dict(self):
        d = asdict(self)
        d["ref_url"] = REFS.get(self.ref, self.ref)
        return d


@dataclass
class Result:
    platform: str
    host: str
    role: str                       # workstation | server
    generated: str
    checks: list = field(default_factory=list)

    def add(self, *a, **k):
        c = Check(*a, **k)
        self.checks.append(c)
        return c

    def maturity(self):
        """Indicative maturity per strategy: the highest level whose automated checks all pass.
        MANUAL items do not lower the level, but are listed as needing confirmation."""
        out = {}
        for key, name in E8:
            cs = [c for c in self.checks if c.strategy == key]
            level, unverified = 0, False
            for lv in (1, 2, 3):
                at = [c for c in cs if c.level == lv and c.status != "NA"]
                auto = [c for c in at if c.status != "MANUAL"]
                need = [c for c in cs if c.level is not None and c.level <= lv and c.status not in ("NA", "MANUAL")]
                if any(c.status in ("FAIL", "WARN") for c in need):
                    break
                if not auto:  # nothing at this level can be verified on this machine
                    unverified = True
                    break
                level = lv
            if not [c for c in cs if c.status not in ("NA", "MANUAL")]:
                level = None  # nothing could be checked automatically
            out[key] = {
                "name": name, "level": level, "unverified_above": unverified,
                "fail": sum(c.status == "FAIL" for c in cs), "warn": sum(c.status == "WARN" for c in cs),
                "pass": sum(c.status == "PASS" for c in cs), "manual": sum(c.status == "MANUAL" for c in cs),
            }
        return out

    def to_dict(self):
        return {"platform": self.platform, "host": self.host, "role": self.role, "generated": self.generated,
                "framework": "ASD Essential Eight maturity model (November 2023) + ASD/ISM system hardening",
                "maturity": self.maturity(), "checks": [c.to_dict() for c in self.checks]}
