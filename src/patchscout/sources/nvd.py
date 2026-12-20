"""NIST National Vulnerability Database (API 2.0).

Flow per application:
  1. vendor:product comes from the catalog, or from a CPE dictionary keyword
     search scored against the app name (heuristic, lower confidence).
  2. All CVEs for the product are fetched with
     virtualMatchString=cpe:2.3:a:vendor:product (cached per product, so
     every installed version shares one download).
  3. Each CVE's configuration is evaluated locally against the installed
     version (exact versions and version ranges).

  Why not put the version in virtualMatchString? Tested against the live
  API: NVD then only matches criteria that name that exact version and
  misses the common "all versions before X" ranges (7-Zip 23.01 came back
  with 0 affected CVEs instead of 15).

Rate limits: 5 requests / 30 s without an API key, 50 with one. Get a free
key at https://nvd.nist.gov/developers/request-an-api-key
"""

from __future__ import annotations

import re
import sys
from typing import Any, Dict, List, Optional, Tuple

from patchscout import version as ver
from patchscout.http import HttpClient
from patchscout.models import App, Vuln

CVES_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPES_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
HOST = "services.nvd.nist.gov"

_CPE_SPLIT = re.compile(r"(?<!\\):")
_NOISE_WORDS = {
    "x64", "x86", "64", "32", "bit", "64-bit", "32-bit", "the", "for", "and",
    "inc", "llc", "ltd", "corporation", "corp", "version", "edition", "desktop",
    "client", "app", "en", "us", "en-us",
}


_GENERIC_WORDS = {
    "agent", "service", "services", "sensor", "tool", "tools", "utility", "manager",
    "launcher", "helper", "plugin", "extension", "add", "addin", "suite", "studio",
    "server", "runtime", "windows", "mac", "macos", "pro", "free", "community",
}


def split_cpe(cpe: str) -> List[str]:
    return _CPE_SPLIT.split(cpe)


def unescape(part: str) -> str:
    return part.replace("\\", "")


def escape(value: str) -> str:
    return re.sub(r"([^A-Za-z0-9._\-])", r"\\\1", value)


def name_tokens(text: str) -> set:
    text = re.sub(r"\(.*?\)", " ", text.lower())
    text = re.sub(r"\b\d+(\.\d+)*\b", " ", text)      # drop embedded versions
    toks = set(re.split(r"[^a-z0-9+]+", text))
    return {t for t in toks if t and t not in _NOISE_WORDS}


def _date_like(version: str) -> bool:
    """'202107-1', '2025-01-13', '20230101': versions that are really dates."""
    parts = ver.numeric_parts(version)
    return bool(parts) and parts[0] >= 1990


def _comparable(a: str, b: str) -> bool:
    # A product whose versions are dates (Terraform Enterprise "v202107-1")
    # cannot be compared with one that uses normal versions ("1.15.8").
    return _date_like(a) == _date_like(b)


def version_matches(match: Dict[str, Any], cpe_version: str, installed: str) -> bool:
    """Does an NVD cpeMatch entry cover the installed version?

    "-" (version not applicable) and a bare "*" with no range bounds are
    treated as NOT matching: in practice they are vague, mostly very old
    records that would flag every installed version forever.
    """
    cpe_version = unescape(cpe_version)
    if cpe_version == "-" or not cpe_version:
        return False
    if cpe_version != "*":
        return _comparable(cpe_version, installed) and ver.compare(cpe_version, installed) == 0
    if not any(k in match for k in ("versionStartIncluding", "versionStartExcluding",
                                    "versionEndIncluding", "versionEndExcluding")):
        return False
    checks = [
        ("versionStartIncluding", lambda c: c >= 0),
        ("versionStartExcluding", lambda c: c > 0),
        ("versionEndIncluding", lambda c: c <= 0),
        ("versionEndExcluding", lambda c: c < 0),
    ]
    for key, ok in checks:
        bound = match.get(key)
        if bound is None:
            continue
        if not _comparable(installed, bound) or not ok(ver.compare(installed, bound)):
            return False
    return True


# Operating-system CPEs ("cpe:2.3:o:vendor:product") that count as the host
# platform when a CVE only applies "running on" a given OS.
PLATFORM_CPES = {
    "windows": {("microsoft", "windows")},
    "macos": {("apple", "macos"), ("apple", "mac_os_x"), ("apple", "mac_os")},
    "linux": {("linux", "linux_kernel")},
}


def current_platform() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _platform_ok(conf: Dict[str, Any], platform: str) -> bool:
    """For AND configurations ("app X running on OS Y"), check that one of the
    non-vulnerable OS criteria is the host OS. Unknown shapes count as OK."""
    if (conf.get("operator") or "").upper() != "AND":
        return True
    os_criteria = []
    for node in conf.get("nodes", []) or []:
        for m in node.get("cpeMatch", []) or []:
            parts = split_cpe(m.get("criteria", ""))
            if not m.get("vulnerable") and len(parts) > 4 and parts[2] == "o":
                os_criteria.append((unescape(parts[3]).lower(), unescape(parts[4]).lower()))
    if not os_criteria:
        return True
    wanted = PLATFORM_CPES.get(platform, set())
    return any(c in wanted or c[1].startswith(platform) for c in os_criteria)


def _affecting_matches(cve: Dict[str, Any], vendor: str, product: str, installed: str, platform: str):
    platform = platform or current_platform()
    for conf in cve.get("configurations", []) or []:
        if not _platform_ok(conf, platform):
            continue
        for node in conf.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                if not m.get("vulnerable"):
                    continue
                parts = split_cpe(m.get("criteria", ""))
                if len(parts) < 6:
                    continue
                if unescape(parts[3]).lower() != unescape(vendor).lower():
                    continue
                if unescape(parts[4]).lower() != unescape(product).lower():
                    continue
                if version_matches(m, parts[5], installed):
                    yield m


def cve_affects(cve: Dict[str, Any], vendor: str, product: str, installed: str,
                platform: str = "") -> bool:
    return any(True for _ in _affecting_matches(cve, vendor, product, installed, platform))


def newest_known_version(cve: Dict[str, Any], vendor: str, product: str, installed: str,
                         platform: str = "") -> str:
    """Highest range end in the matches affecting `installed`. That version
    was really released, so if it is newer than the installed one, a newer
    release exists even when the release feeds have not caught up."""
    best = ""
    for m in _affecting_matches(cve, vendor, product, installed, platform):
        for key in ("versionEndExcluding", "versionEndIncluding"):
            b = m.get(key)
            if b and _comparable(b, installed) and ver.compare(b, installed) > 0:
                if not best or ver.compare(b, best) > 0:
                    best = b
    return best


def parse_cve(cve: Dict[str, Any]) -> Vuln:
    desc = next(
        (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
    )
    severity, score = "UNKNOWN", None
    metrics = cve.get("metrics", {}) or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        m = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = m.get("cvssData", {})
        score = data.get("baseScore")
        severity = (data.get("baseSeverity") or m.get("baseSeverity") or "UNKNOWN").upper()
        break
    return Vuln(
        id=cve.get("id", ""),
        severity=severity,
        score=score,
        summary=desc[:400],
        url=f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
        published=(cve.get("published") or "")[:10],
        known_exploited=bool(cve.get("cisaExploitAdd")),
        source="nvd",
    )


class NvdSource:
    CPE_TTL = 30 * 86400
    CVE_TTL = 86400

    def __init__(self, http: HttpClient, api_key: str = "", heuristic: bool = True):
        self.http = http
        self.api_key = api_key
        self.heuristic = heuristic
        http.set_min_interval(HOST, 0.7 if api_key else 6.2)

    def _get(self, url: str, params: Dict[str, Any], ttl: float) -> Any:
        headers = {"apiKey": self.api_key} if self.api_key else {}
        return self.http.get_json(url, params=params, headers=headers, ttl=ttl)

    def guess_product(self, app: App) -> Optional[Tuple[str, str]]:
        """Find vendor:product in the CPE dictionary for an uncatalogued app.

        NVD's keyword search needs every word to appear, so "Wazuh Agent"
        finds nothing; a second search drops generic words like "agent"."""
        tokens = name_tokens(app.name)
        if not tokens:
            return None
        found = self._guess(tokens, app)
        core = tokens - _GENERIC_WORDS
        if not found and core and core != tokens:
            found = self._guess(core, app)
        return found

    def _guess(self, tokens: set, app: App) -> Optional[Tuple[str, str]]:
        data = self._get(
            CPES_URL,
            {"keywordSearch": " ".join(sorted(tokens)), "resultsPerPage": 100},
            self.CPE_TTL,
        ) or {}
        pub_tokens = name_tokens(app.publisher)
        best: Tuple[float, Optional[Tuple[str, str]]] = (0.0, None)
        seen = set()
        for p in data.get("products", []):
            cpe = p.get("cpe", {})
            if cpe.get("deprecated"):
                continue
            parts = split_cpe(cpe.get("cpeName", ""))
            if len(parts) < 6 or parts[2] != "a":
                continue
            vendor, product = parts[3], parts[4]
            if (vendor, product) in seen:
                continue
            seen.add((vendor, product))
            ptoks = name_tokens(unescape(product).replace("_", " "))
            if not ptoks:
                continue
            # A product name with words the app's name lacks is a different,
            # more specific product: "Claude" must not become "claude_code".
            if ptoks - tokens:
                continue
            overlap = len(tokens & ptoks) / len(tokens | ptoks)
            vtoks = name_tokens(unescape(vendor).replace("_", " "))
            if vtoks & (pub_tokens | tokens):
                overlap += 0.25
            if overlap > best[0]:
                best = (overlap, (vendor, product))
        return best[1] if best[0] >= 0.6 else None

    def vulns_for(self, vendor: str, product: str, installed: str) -> List[Vuln]:
        installed = ver.clean(installed)
        if not installed:
            return []
        match = f"cpe:2.3:a:{vendor}:{product}"
        vulns: List[Vuln] = []
        start, total = 0, 1
        while start < total:
            data = self._get(
                CVES_URL,
                {"virtualMatchString": match, "resultsPerPage": 2000, "startIndex": start},
                self.CVE_TTL,
            ) or {}
            items = data.get("vulnerabilities", [])
            total = data.get("totalResults", 0)
            for item in items:
                cve = item.get("cve", {})
                if cve.get("vulnStatus") == "Rejected":
                    continue
                if cve_affects(cve, vendor, product, installed):
                    v = parse_cve(cve)
                    v.newer_version = newest_known_version(cve, vendor, product, installed)
                    vulns.append(v)
            if not items:
                break
            start += len(items)
        return vulns
