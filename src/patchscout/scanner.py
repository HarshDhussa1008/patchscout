"""Orchestrates one scan: inventory -> vulnerabilities -> latest releases."""

from __future__ import annotations

import logging
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from patchscout import __version__, catalog
from patchscout import version as ver
from patchscout.http import Cache, HttpClient
from patchscout.inventory import apply_excludes, collect, host_info
from patchscout.models import App, AppFinding, Release, ScanResult
from patchscout.sources.nvd import NvdSource
from patchscout.sources.osv import OsvSource, ecosystem_from_os_release
from patchscout.sources.releases import ReleaseSource

log = logging.getLogger("patchscout")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def scan(
    cfg: Dict[str, Any],
    offline: bool = False,
    apps: Optional[List[App]] = None,
    http: Optional[HttpClient] = None,
    progress: Optional[Callable[[str], None]] = None,
    index=None,
) -> ScanResult:
    say = progress or (lambda msg: log.info(msg))
    g, inv, src = cfg["general"], cfg["inventory"], cfg["sources"]
    started = _now()
    host = host_info(g["include_hostname"], g["include_username"])
    warnings: List[str] = []
    coverage: List[dict] = []

    if apps is None:
        say("Collecting installed applications...")
        apps = collect(inv["include_os_packages"], inv["include_system_apps"],
                       inv.get("file_scan", True), coverage)
    apps = apply_excludes(apps, inv.get("exclude", []))
    say(f"Found {len(apps)} applications/packages")

    findings = {a.key: AppFinding(app=a) for a in apps}
    sources_used: List[str] = []

    if not offline:
        http = http or HttpClient(Cache(g["cache_file"]), ca_bundle=g["ca_bundle"])

        # 1) OSV for Linux distro packages (one batch call, precise)
        os_pkgs = [a for a in apps if a.os_package]
        if os_pkgs and src["osv"] and sys.platform.startswith("linux"):
            from patchscout.inventory.linux import os_release

            eco = ecosystem_from_os_release(os_release())
            if eco:
                say(f"Querying OSV.dev for {len(os_pkgs)} {eco} packages...")
                try:
                    res = OsvSource(http, eco, src["osv_detail_limit"]).query(os_pkgs)
                    for key, vulns in res.items():
                        findings[key].vulns.extend(vulns)
                        findings[key].match_confidence = "exact"
                    sources_used.append("osv.dev")
                except Exception as e:  # keep going with other sources
                    warnings.append(f"OSV lookup failed: {e}")
            else:
                warnings.append("OSV: this Linux distribution is not supported yet")

        # 2) Identify desktop apps by strong identifiers (winget / Homebrew)
        if index is None and cfg.get("identity", {}).get("enabled", True):
            from patchscout.identity import load_index

            index = load_index(cfg, http)
            if index:
                sources_used.append("identity-index")
            else:
                warnings.append("Identity index unavailable: falling back to name matching")

        # Distro packages are left to OSV: the distro back-ports fixes, so
        # comparing them with upstream releases or NVD ranges is misleading.
        targets = []
        for a in apps:
            if a.os_package:
                continue
            ident = index.resolve(a) if index else None
            targets.append((a, ident, catalog.lookup(a, ident)))
        if src["max_apps"]:
            # catalogued first, then identified, then the rest
            targets.sort(key=lambda t: (t[2] is None, t[1] is None))
            targets = targets[: src["max_apps"]]

        nvd = NvdSource(http, src["nvd_api_key"], src["heuristic_cpe"]) if src["nvd"] else None
        rel = ReleaseSource(http, heuristic=src.get("guess_unresolved", False)) if src["releases"] else None
        if nvd:
            sources_used.append("nvd")
            if not src["nvd_api_key"]:
                warnings.append(
                    "No NVD API key: lookups are throttled to 5 requests/30s. "
                    "Set NVD_API_KEY for a ~10x faster scan."
                )
        if rel:
            sources_used += ["homebrew", "repology"]

        say(f"Checking {len(targets)} applications for CVEs and newer releases...")

        def work(item):
            app, ident, entry = item
            f = findings[app.key]
            if ident:
                f.identity_source, f.identity_id, f.identity_method = ident.source, ident.id, ident.method
            numbered_line = bool(ident and ident.source == "winget" and re.search(r"\.\d+(\.\d+)?$", ident.id))
            is_python = bool((entry and entry.cpe == "python:python")
                             or (ident and ident.id.lower().startswith("python.")))
            version = ver.effective_version(app.name, app.version, python=is_python)
            if version != app.version:
                f.version_used = version
            if nvd:
                try:
                    vp = None
                    if entry and entry.cpe == "-":
                        pass                       # known product that NVD does not track
                    elif entry and entry.cpe:
                        vendor, product = entry.cpe.split(":", 1)
                        vp, f.match_confidence = (vendor, product), "catalog"
                    elif nvd.heuristic and (ident or src.get("guess_unresolved")):
                        # an identified app is guessed from its canonical name and publisher
                        probe = App(ident.name, app.version, ident.publisher or app.publisher) if ident else app
                        vp = nvd.guess_product(probe)
                        if vp:
                            f.match_confidence = "heuristic"
                    if vp:
                        f.cpe = f"{vp[0]}:{vp[1]}"
                        f.vulns.extend(nvd.vulns_for(vp[0], vp[1], version))
                    else:
                        f.assessed = False
                except Exception as e:
                    f.errors.append(f"nvd: {e}")
            if rel:
                try:
                    if ident and ident.latest:
                        url = (f"https://winstall.app/apps/{ident.id}" if ident.source == "winget"
                               else f"https://formulae.brew.sh/cask/{ident.id}")
                        f.latest = Release(ident.latest, ident.source, url)
                    elif ident and ident.source == "homebrew-formula":
                        f.latest = rel.formula(ident.id)
                    else:
                        f.latest = rel.latest(app, entry)
                    if f.latest and is_python:
                        f.latest.latest_version = ver.decode_python_msi(f.latest.latest_version)
                except Exception as e:
                    f.errors.append(f"releases: {e}")
            # NVD fix data can prove a newer release exists even when the
            # release feed lags (or the identity points at a stale package).
            newer = ""
            for v in f.vulns:
                if v.newer_version and (not newer or ver.compare(v.newer_version, newer) > 0):
                    newer = v.newer_version
            if newer and f.latest and numbered_line:
                # side-by-side lines (Python.Python.3.11): a fix on another line
                # (3.13.x) is not this package's latest version
                if ver.numeric_parts(newer)[:2] != ver.numeric_parts(version)[:2]:
                    newer = ""
            if newer and (not f.latest or ver.compare(newer, f.latest.latest_version) > 0):
                f.latest = Release(newer, "nvd-fix-data", f"https://nvd.nist.gov/vuln/search?query={f.cpe}")
            if f.latest:
                f.outdated = ver.is_outdated(version, f.latest.latest_version)
            return app

        done = 0
        with ThreadPoolExecutor(max_workers=max(1, int(g["workers"]))) as pool:
            for app in pool.map(work, targets):
                done += 1
                if done % 10 == 0 or done == len(targets):
                    say(f"  {done}/{len(targets)} checked (last: {app.name})")

    return ScanResult(
        host=host,
        started_at=started,
        finished_at=_now(),
        findings=list(findings.values()),
        sources_used=sources_used,
        warnings=warnings,
        tool_version=__version__,
        coverage_gaps=coverage,
    )
