"""OSV.dev for Linux distribution packages (Debian, Ubuntu, Rocky, AlmaLinux)
and language packages (PyPI, npm).

OSV knows exactly which package versions fix which advisory, so for these
packages it is far more precise than CPE matching.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import cmp_to_key
from typing import Dict, List, Optional, Tuple

from patchscout.http import HttpClient
from patchscout.models import App, Vuln
from patchscout.version import compare

BATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{}"
BATCH_SIZE = 1000


def ecosystem_from_os_release(rel: Dict[str, str]) -> Optional[str]:
    os_id = rel.get("ID", "").lower()
    version_id = rel.get("VERSION_ID", "")
    if not version_id:
        return None
    if os_id == "debian":
        return f"Debian:{version_id.split('.')[0]}"
    if os_id == "ubuntu":
        lts = ":LTS" if "LTS" in rel.get("VERSION", "") else ""
        return f"Ubuntu:{version_id}{lts}"
    if os_id == "rocky":
        return f"Rocky Linux:{version_id.split('.')[0]}"
    if os_id == "almalinux":
        return f"AlmaLinux:{version_id.split('.')[0]}"
    return None


_WORDS = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "IMPORTANT": "HIGH", "MEDIUM": "MEDIUM",
          "MODERATE": "MEDIUM", "LOW": "LOW", "NEGLIGIBLE": "LOW", "UNIMPORTANT": "LOW"}

# CVSS v3.x base-score weights (FIRST specification)
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (i // 10000 + 1) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["C"][m["I"]]) * (1 - _W["C"][m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        exploit = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
        if impact <= 0:
            return 0.0
        raw = 1.08 * (impact + exploit) if scope_changed else impact + exploit
        return _roundup(min(raw, 10))
    except (KeyError, ValueError):
        return None


def score_to_severity(score: Optional[float]) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW" if score > 0 else "UNKNOWN"


def severity_of(detail: dict) -> Tuple[str, Optional[float]]:
    """(severity, cvss score). Prefers the distro's own priority, which
    reflects how the issue affects that distro, over generic CVSS."""
    entries = detail.get("severity") or []
    score = None
    for e in entries:
        if e.get("type") == "CVSS_V3" and score is None:
            score = cvss3_base_score(e.get("score", ""))
    for e in entries:
        word = _WORDS.get(str(e.get("score", "")).upper())
        if e.get("type") not in ("CVSS_V2", "CVSS_V3", "CVSS_V4") and word:
            return word, score
    for container in [detail.get("database_specific") or {}] + [
        (a.get("ecosystem_specific") or {}) for a in detail.get("affected", []) or []
    ]:
        word = _WORDS.get(str(container.get("severity", "")).upper())
        if word:
            return word, score
    return score_to_severity(score), score


class OsvSource:
    TTL = 86400
    DETAIL_TTL = 7 * 86400

    def __init__(self, http: HttpClient, ecosystem: str, detail_limit: int = 3000):
        self.http = http
        self.ecosystem = ecosystem
        self.detail_limit = detail_limit
        self._fixed: Dict[str, List[Tuple[str, str]]] = {}   # vuln id -> [(package, fixed version)]

    def query(self, apps: List[App]) -> Dict[str, List[Vuln]]:
        """Return {app.key: [Vuln]} for the given OS packages."""
        ids_by_app: Dict[str, List[str]] = {}
        for i in range(0, len(apps), BATCH_SIZE):
            chunk = apps[i : i + BATCH_SIZE]
            body = {
                "queries": [
                    {
                        "package": {"name": a.source_package or a.name, "ecosystem": self.ecosystem},
                        "version": a.version,
                    }
                    for a in chunk
                ]
            }
            data = self.http.post_json(BATCH_URL, body, ttl=self.TTL) or {}
            for app, res in zip(chunk, data.get("results", [])):
                ids = [v["id"] for v in (res or {}).get("vulns", []) or []]
                if ids:
                    ids_by_app[app.key] = ids

        # fetch each distinct advisory once, in parallel, up to the budget
        unique = list(dict.fromkeys(v for ids in ids_by_app.values() for v in ids))
        to_fetch = unique[: self.detail_limit]
        details: Dict[str, Vuln] = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            for vuln in pool.map(self._detail, to_fetch):
                details[vuln.id] = vuln
        for vid in unique[self.detail_limit :]:
            details[vid] = Vuln(id=vid, url=f"https://osv.dev/vulnerability/{vid}", source="osv")
        out: Dict[str, List[Vuln]] = {}
        by_key = {a.key: a for a in apps}
        for key, ids in ids_by_app.items():
            app = by_key[key]
            vulns = [details[v] for v in ids]
            if app.ecosystem:  # language packages: say which release fixes each advisory
                vulns = [replace(v, newer_version=self.fixed_version(v.id, app)) for v in vulns]
            out[key] = vulns
        return out

    def fixed_version(self, vid: str, app: App) -> str:
        """Lowest version that fixes `vid` and is newer than the installed one."""
        name = (app.source_package or app.name).lower()
        cands = [f for pkg, f in self._fixed.get(vid, []) if pkg == name and compare(f, app.version) > 0]
        return min(cands, key=cmp_to_key(compare)) if cands else ""

    def _detail(self, vid: str) -> Vuln:
        try:
            d = self.http.get_json(VULN_URL.format(vid), ttl=self.DETAIL_TTL, allow_404=True) or {}
        except Exception:
            d = {}
        aliases = d.get("aliases", []) or []
        severity, score = severity_of(d)
        fixed = []
        for aff in d.get("affected", []) or []:
            pkg = str((aff.get("package") or {}).get("name") or "").lower()
            for rng in aff.get("ranges", []) or []:
                for ev in rng.get("events", []) or []:
                    if ev.get("fixed"):
                        fixed.append((pkg, str(ev["fixed"])))
        self._fixed[vid] = fixed
        return Vuln(
            id=vid,
            severity=severity,
            score=score,
            summary=(d.get("summary") or d.get("details") or "")[:400],
            url=f"https://osv.dev/vulnerability/{vid}",
            published=(d.get("published") or "")[:10],
            aliases=aliases,
            source="osv",
        )
