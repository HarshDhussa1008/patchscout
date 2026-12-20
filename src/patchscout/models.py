"""Plain data classes shared by every module."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def severity_rank(sev: str) -> int:
    """Lower number = more severe. Unknown strings sort last."""
    sev = (sev or "UNKNOWN").upper()
    if sev == "MODERATE":  # GitHub/OSV wording
        sev = "MEDIUM"
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER) - 1


@dataclass
class App:
    name: str
    version: str
    publisher: str = ""
    source: str = ""            # windows-registry, windows-appx, windows-file, macos-app, dpkg, rpm, snap, flatpak, brew, brew-cask, pypi, npm, bundled
    identifier: str = ""        # bundle id / package name / registry key
    location: str = ""
    os_package: bool = False    # managed by the Linux distro's package manager
    source_package: str = ""    # Debian/RPM source package (used for OSV)
    binaries: List[str] = field(default_factory=list)  # binary packages grouped under a source package
    ecosystem: str = ""         # OSV ecosystem of a language package: "PyPI" or "npm"
    bundled_in: str = ""        # for a library found inside an app: that app's name

    @property
    def key(self) -> str:
        return f"{self.source}|{self.identifier or self.name}|{self.version}"


@dataclass
class Vuln:
    id: str
    severity: str = "UNKNOWN"
    score: Optional[float] = None
    summary: str = ""
    url: str = ""
    published: str = ""
    known_exploited: bool = False   # listed in CISA KEV
    aliases: List[str] = field(default_factory=list)
    source: str = ""                # nvd / osv
    newer_version: str = ""         # a released version newer than the installed one, per this CVE


@dataclass
class Release:
    latest_version: str
    source: str
    url: str = ""


@dataclass
class AppFinding:
    app: App
    vulns: List[Vuln] = field(default_factory=list)
    latest: Optional[Release] = None
    outdated: Optional[bool] = None
    cpe: str = ""                  # vendor:product used for the NVD lookup
    match_confidence: str = ""     # catalog / heuristic / exact (OSV) / ""
    identity_source: str = ""      # winget / homebrew-cask / homebrew-formula
    identity_id: str = ""          # e.g. Google.Chrome, google-chrome
    identity_method: str = ""      # product-code / bundle-id / app-name / display-name / brew
    assessed: bool = True          # False: no reliable identity, vulnerabilities not checked
    version_used: str = ""         # version actually compared, when it differs from the raw one
    errors: List[str] = field(default_factory=list)

    @property
    def worst_severity(self) -> str:
        if not self.vulns:
            return ""
        return min((v.severity for v in self.vulns), key=severity_rank)

    @property
    def known_exploited(self) -> bool:
        return any(v.known_exploited for v in self.vulns)

    def severity_counts(self) -> Dict[str, int]:
        counts = {s: 0 for s in SEVERITY_ORDER}
        for v in self.vulns:
            sev = SEVERITY_ORDER[severity_rank(v.severity)]
            counts[sev] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["worst_severity"] = self.worst_severity
        d["known_exploited"] = self.known_exploited
        return d


@dataclass
class HostInfo:
    hostname: str
    os_name: str
    os_version: str
    arch: str
    user: str = ""


@dataclass
class ScanResult:
    host: HostInfo
    started_at: str
    finished_at: str
    findings: List[AppFinding]
    sources_used: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    tool_version: str = ""
    coverage_gaps: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_version": self.tool_version,
            "host": asdict(self.host),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "sources_used": self.sources_used,
            "warnings": self.warnings,
            "coverage_gaps": self.coverage_gaps,
            "findings": [f.to_dict() for f in self.findings],
        }
