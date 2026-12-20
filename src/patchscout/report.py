"""Turn a ScanResult into a summary plus JSON / CSV / Markdown / HTML files
and a Microsoft Teams Adaptive Card."""

from __future__ import annotations

import csv
import glob
import html
import io
import json
import os
import re
from datetime import datetime
from typing import Any, Dict, List

from patchscout.models import SEVERITY_ORDER, AppFinding, ScanResult, severity_rank

SOURCE_LABELS = {
    "winget": "winget",
    "homebrew-cask": "Homebrew",
    "homebrew-formula": "Homebrew",
    "repology": "Repology",
    # not a release feed: a version NVD says fixes the installed version's CVEs
    "nvd-fix-data": "NVD fixed version (newer releases may exist)",
    "osv-fix": "OSV fixed version (newer releases may exist)",
}

SEV_COLORS = {"CRITICAL": "#7b0000", "HIGH": "#d13438", "MEDIUM": "#ca5010", "LOW": "#986f0b", "UNKNOWN": "#605e5c"}


def _visible(f: AppFinding, min_severity: str):
    limit = severity_rank(min_severity)
    if min_severity.upper() == "LOW":
        limit = severity_rank("UNKNOWN")      # lowest threshold shows everything
    return [v for v in f.vulns if severity_rank(v.severity) <= limit or v.known_exploited]


def _unique_names(names) -> List[str]:
    """'TallyPrime', 'TallyPrime' -> 'TallyPrime (2 installs)'."""
    counts: Dict[str, int] = {}
    for n in names:
        counts[n] = counts.get(n, 0) + 1
    return [n if c == 1 else f"{n} ({c} installs)" for n, c in sorted(counts.items(), key=lambda x: x[0].lower())]


def _shown_name(f: AppFinding) -> str:
    """'urllib3' -> 'urllib3 (PyPI)', so libraries are not mistaken for apps."""
    return f"{f.app.name} ({f.app.ecosystem})" if f.app.ecosystem else f.app.name


def _shown_version(f: AppFinding) -> str:
    if f.version_used and f.version_used != f.app.version:
        return f"{f.version_used} ({f.app.version})"
    return f.app.version


def where_label(location: str) -> str:
    """Short, human label for where a pip/npm package lives."""
    labels = []
    for loc in [x.strip() for x in location.split(" | ") if x.strip()]:
        norm = loc.replace("\\", "/")
        m = re.search(r"/(pipx/venvs|pipx|uv/tools|envs)/([^/]+)/", norm)
        npm = re.match(r"(.*node_modules)(?: \((.+)\))?$", loc)
        if m:
            kind = {"pipx/venvs": "pipx", "pipx": "pipx", "uv/tools": "uv tool", "envs": "conda env"}[m.group(1)]
            labels.append(f"{kind} {m.group(2)}")
        elif npm:
            labels.append(f"npm -g {npm.group(2)}" if npm.group(2) else "npm -g")
        else:
            v = re.search(r"[Pp]ython(?:core-)?(\d)\.?(\d+)", norm)
            user = "/Roaming/Python/" in norm or "/.local/lib/" in norm or "/Library/Python/" in norm
            labels.append((f"Python {v.group(1)}.{v.group(2)}" if v else loc) + (" (user)" if user else ""))
    labels = list(dict.fromkeys(labels))
    return ", ".join(labels[:3]) + (f" +{len(labels) - 3} more" if len(labels) > 3 else "")


def _vuln_row(name, versions, findings, vulns, latest, where=""):
    per = {s: 0 for s in SEVERITY_ORDER}
    for v in vulns:
        per[SEVERITY_ORDER[severity_rank(v.severity)]] += 1
    top = sorted(vulns, key=lambda v: (not v.known_exploited, severity_rank(v.severity), -(v.score or 0)))
    f = findings[0]
    return {
        "name": name,
        "version": versions,
        "source": f.app.source,
        "latest": latest,
        "where": where,
        "counts": per,
        "total": len(vulns),
        "worst": min((v.severity for v in vulns), key=severity_rank),
        "known_exploited": any(v.known_exploited for v in vulns),
        "confidence": f.match_confidence,
        "top_vulns": [
            {"id": v.id, "severity": v.severity, "score": v.score, "url": v.url, "kev": v.known_exploited}
            for v in top[:3]
        ],
    }


def _latest_cell(f: AppFinding) -> str:
    if f.latest:
        latest = f.latest.latest_version
        if f.vulns and not f.outdated:
            # e.g. Python 3.11.9: the last installer of that line; fixes only in newer lines
            return f"{latest} (no newer release on this line)"
        return latest
    return "distro" if f.app.os_package else ""


def summarize(result: ScanResult, min_severity: str = "LOW", top_n: int = 15) -> Dict[str, Any]:
    from functools import cmp_to_key

    from patchscout.version import compare

    counts = {s: 0 for s in SEVERITY_ORDER}
    unique_ids, kev_ids = set(), set()
    risky, risky_pkgs, risky_bundled = [], [], []
    libs: Dict[tuple, List[AppFinding]] = {}
    inside: Dict[str, List[AppFinding]] = {}
    for f in result.findings:
        if f.app.bundled_in:
            inside.setdefault(f.app.name.lower(), []).append(f)
            continue
        if f.app.ecosystem:
            libs.setdefault((f.app.ecosystem, f.app.name.lower()), []).append(f)
            continue
        vulns = _visible(f, min_severity)
        if vulns:
            risky.append(_vuln_row(f.app.name, _shown_version(f), [f], vulns, _latest_cell(f)))
    # one row per library, however many environments carry a copy
    for (eco, _), group in libs.items():
        group = [f for f in group if _visible(f, min_severity)]   # only the copies that are affected
        if not group:
            continue
        vulns = list({v.id: v for f in group for v in _visible(f, min_severity)}.values())
        group.sort(key=cmp_to_key(lambda x, y: compare(x.app.version, y.app.version)))
        versions = ", ".join(dict.fromkeys(f.app.version for f in group))
        fixes = [f.latest.latest_version for f in group if f.latest]
        latest = max(fixes, key=cmp_to_key(compare)) if fixes else ""
        if latest and compare(latest, group[-1].app.version) <= 0:
            latest = f"{latest} (no fix listed yet for {group[-1].app.version})"
        where = where_label(" | ".join(f.app.location for f in group if f.app.location))
        risky_pkgs.append(_vuln_row(f"{group[0].app.name} ({eco})", versions, group, vulns, latest, where))
    # libraries inside apps: one row per library, listing the apps that ship it
    for _, group in inside.items():
        group = [f for f in group if _visible(f, min_severity)]
        if not group:
            continue
        vulns = list({v.id: v for f in group for v in _visible(f, min_severity)}.values())
        group.sort(key=cmp_to_key(lambda x, y: compare(x.app.version, y.app.version)))
        versions = ", ".join(dict.fromkeys(
            f.app.version + (f" ({f.app.binaries[0]})" if f.app.binaries else "") for f in group))
        fixes = [f.latest.latest_version for f in group if f.latest]
        latest = max(fixes, key=cmp_to_key(compare)) if fixes else ""
        newest = group[-1].app.version
        if latest and compare(latest, newest) <= 0:
            latest = f"{latest} (no fix listed yet for {newest})"
        hosts = list(dict.fromkeys(f"{f.app.bundled_in}: {f.app.version}" if len({g.app.version for g in group}) > 1
                                   else f.app.bundled_in for f in group))
        where = ", ".join(hosts[:4]) + (f" +{len(hosts) - 4} more" if len(hosts) > 4 else "")
        name = "Electron" if group[0].app.name == "electron" else group[0].app.name
        risky_bundled.append(_vuln_row(name, versions, group, vulns, latest, where))
    for row in risky + risky_pkgs + risky_bundled:
        for sev, n in row["counts"].items():
            counts[sev] += n
    for f in result.findings:
        for v in _visible(f, min_severity):
            unique_ids.add(v.id)
            if v.known_exploited:
                kev_ids.add(v.id)
    order = lambda r: (not r["known_exploited"], severity_rank(r["worst"]), -r["total"], r["name"].lower())
    risky.sort(key=order)
    risky_pkgs.sort(key=order)
    risky_bundled.sort(key=order)

    outdated = sorted(
        (
            {
                "name": _shown_name(f),
                "version": _shown_version(f),
                "latest": f.latest.latest_version,
                "latest_source": SOURCE_LABELS.get(f.latest.source, f.latest.source),
                "url": f.latest.url,
                "confidence": f.match_confidence or ("catalog" if f.latest else ""),
            }
            for f in result.findings
            if f.outdated and f.latest and not f.app.ecosystem and not f.app.bundled_in  # libraries: own tables
        ),
        key=lambda r: r["name"].lower(),
    )
    unassessed = [f for f in result.findings
                  if not f.app.os_package and not f.app.ecosystem and not f.app.bundled_in and not f.assessed]
    not_assessed = _unique_names(f.app.name for f in unassessed if not f.identity_id)
    no_cve_product = _unique_names(f.app.name for f in unassessed if f.identity_id)
    identified = sum(1 for f in result.findings if f.identity_id)
    return {
        "host": result.host.hostname,
        "os": f"{result.host.os_name} {result.host.os_version}".strip(),
        "generated": result.finished_at,
        "apps_scanned": sum(1 for f in result.findings if not f.app.ecosystem and not f.app.bundled_in),
        "bundled_scanned": sum(len(g) for g in inside.values()),
        "bundled_with_vulns": len(risky_bundled),
        "risky_bundled": risky_bundled[:top_n],
        "packages_scanned": len(libs),
        "apps_with_vulns": len(risky),
        "packages_with_vulns": len(risky_pkgs),
        "unique_vulns": len(unique_ids),
        "known_exploited": len(kev_ids),
        "severity_counts": counts,
        "outdated_count": len(outdated),
        "risky_apps": risky[:top_n],
        "risky_apps_total": len(risky),
        "risky_packages": risky_pkgs[:top_n],
        "outdated_apps": outdated[:top_n],
        "identified": identified,
        "not_assessed_count": len(unassessed),
        "not_assessed_apps": not_assessed[: top_n * 3],
        "not_assessed_unidentified": len(not_assessed),
        "no_cve_product_apps": no_cve_product[: top_n * 3],
        "no_cve_product_count": len(no_cve_product),
        "coverage_gaps": getattr(result, "coverage_gaps", [])[: top_n * 2],
        "coverage_gap_count": len(getattr(result, "coverage_gaps", [])),
        "warnings": result.warnings,
        "sources": result.sources_used,
        "min_severity": min_severity,
    }


def has_findings(summary: Dict[str, Any]) -> bool:
    return bool(summary["apps_with_vulns"] or summary["outdated_count"] or summary.get("packages_with_vulns")
                or summary.get("bundled_with_vulns"))


def headline(s: Dict[str, Any]) -> str:
    c = s["severity_counts"]
    return (
        f"{s['host']}: {s['apps_with_vulns']} vulnerable apps"
        + (f", {s['packages_with_vulns']} vulnerable pip/npm packages" if s.get("packages_with_vulns") else "")
        + (f", {s['bundled_with_vulns']} vulnerable libraries inside apps" if s.get("bundled_with_vulns") else "")
        + f" ({c['CRITICAL']} critical, {c['HIGH']} high, {s['known_exploited']} actively exploited), "
        f"{s['outdated_count']} outdated apps, {s['apps_scanned']} apps"
        + (f" and {s['packages_scanned']} packages" if s.get("packages_scanned") else "") + " scanned"
    )


def _not_assessed_groups(s: Dict[str, Any]):
    groups = []
    if s.get("not_assessed_unidentified", len(s.get("not_assessed_apps", []))):
        groups.append(("Could not be identified", s.get("not_assessed_apps", []),
                       s.get("not_assessed_unidentified", len(s.get("not_assessed_apps", [])))))
    if s.get("no_cve_product_count"):
        groups.append(("Identified, but not tracked in NVD", s["no_cve_product_apps"], s["no_cve_product_count"]))
    return groups


# ---------------------------------------------------------------- markdown
def _md(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(s: Dict[str, Any]) -> str:
    c = s["severity_counts"]
    out = [
        f"# PatchScout report: {s['host']}",
        "",
        f"*{s['os']} · generated {s['generated']} · sources: {', '.join(s['sources']) or 'offline'}*",
        "",
        "| Apps scanned | Vulnerable apps | Packages scanned | Vulnerable packages | Vulnerable libraries in apps "
        "| Critical | High | Medium | Low | Unrated | Actively exploited (KEV) | Outdated apps |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
        f"| {s['apps_scanned']} | {s['apps_with_vulns']} | {s.get('packages_scanned', 0)} | {s.get('packages_with_vulns', 0)} | "
        f"{s.get('bundled_with_vulns', 0)} | "
        f"{c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | {c['LOW']} | {c['UNKNOWN']} | {s['known_exploited']} | {s['outdated_count']} |",
        "",
    ]
    if s["risky_apps"]:
        out += [
            f"## Top vulnerable applications ({len(s['risky_apps'])} of {s['risky_apps_total']})",
            "",
            "| Application | Installed | Latest | C/H/M/L | KEV | Top CVEs | Match |",
            "|---|---|---|---|---|---|---|",
        ]
        for r in s["risky_apps"]:
            k = r["counts"]
            cves = ", ".join(f"[{v['id']}]({v['url']})" for v in r["top_vulns"])
            out.append(
                f"| {_md(r['name'])} | {_md(r['version'])} | {_md(r['latest'] or '?')} | "
                f"{k['CRITICAL']}/{k['HIGH']}/{k['MEDIUM']}/{k['LOW']} | "
                f"{'YES' if r['known_exploited'] else ''} | {cves} | {r['confidence']} |"
            )
        out.append("")
    if s.get("risky_packages"):
        out += [
            f"## Vulnerable pip/npm packages ({len(s['risky_packages'])} of {s['packages_with_vulns']})",
            "",
            "| Package | Installed | Fixed in | C/H/M/L | Where | Top advisories |",
            "|---|---|---|---|---|---|",
        ]
        for r in s["risky_packages"]:
            k = r["counts"]
            ids = ", ".join(f"[{v['id']}]({v['url']})" for v in r["top_vulns"])
            out.append(
                f"| {_md(r['name'])} | {_md(r['version'])} | {_md(r['latest'] or '?')} | "
                f"{k['CRITICAL']}/{k['HIGH']}/{k['MEDIUM']}/{k['LOW']} | {_md(r['where'])} | {ids} |"
            )
        out.append("")
    if s.get("risky_bundled"):
        out += [
            f"## Vulnerable libraries inside apps ({len(s['risky_bundled'])} of {s['bundled_with_vulns']})",
            "",
            "Apps ship their own copies of these; updating Windows or the browser does not fix them. Update the app.",
            "",
            "| Library | Version | Fixed in | C/H/M/L | Inside | Top CVEs |",
            "|---|---|---|---|---|---|",
        ]
        for r in s["risky_bundled"]:
            k = r["counts"]
            ids = ", ".join(f"[{v['id']}]({v['url']})" for v in r["top_vulns"])
            out.append(
                f"| {_md(r['name'])} | {_md(r['version'])} | {_md(r['latest'] or '?')} | "
                f"{k['CRITICAL']}/{k['HIGH']}/{k['MEDIUM']}/{k['LOW']} | {_md(r['where'])} | {ids} |"
            )
        out.append("")
    if s["outdated_apps"]:
        out += [
            f"## Outdated applications ({len(s['outdated_apps'])} of {s['outdated_count']})",
            "",
            "| Application | Installed | Latest | Source |",
            "|---|---|---|---|",
        ]
        for r in s["outdated_apps"]:
            out.append(f"| {_md(r['name'])} | {_md(r['version'])} | **{_md(r['latest'])}** | {r['latest_source']} |")
        out.append("")
    if not has_findings(s):
        out += ["No known vulnerabilities or outdated applications found.", ""]
    if s.get("not_assessed_count"):
        out += [f"## Not assessed ({s['not_assessed_count']})", ""]
        for label, names, total in _not_assessed_groups(s):
            more = total - len(names)
            out.append(f"- **{label}:** " + ", ".join(_md(n) for n in names)
                       + (f" and {more} more" if more > 0 else ""))
        out.append("")
    if s.get("coverage_gap_count"):
        out += [f"## Coverage gaps ({s['coverage_gap_count']})", "",
                "Programs found running or on disk that no installer record explains, so they were not checked:", ""]
        for g in s["coverage_gaps"]:
            label = " ".join(x for x in (g["product"], g["version"]) if x)
            out.append(f"- `{g['path']}`" + (f" ({_md(label)})" if label else "") + f": {g['reason']}")
        more = s["coverage_gap_count"] - len(s["coverage_gaps"])
        out += ([f"- and {more} more (see the JSON report)"] if more > 0 else []) + [""]
    if s["warnings"]:
        out += ["## Notes", ""] + [f"- {w}" for w in s["warnings"]] + [""]
    out.append("*Matches marked `heuristic` were guessed from the app name and may be wrong.*")
    return "\n".join(out) + "\n"


# -------------------------------------------------------------------- html
def to_html(s: Dict[str, Any]) -> str:
    e = html.escape
    c = s["severity_counts"]
    td = 'style="padding:6px 10px;border-bottom:1px solid #e1dfdd;text-align:left;vertical-align:top"'
    th = 'style="padding:6px 10px;border-bottom:2px solid #8a8886;text-align:left;background:#f3f2f1"'

    def tile(label, value, color="#323130"):
        return (
            f'<td style="padding:10px 16px;text-align:center">'
            f'<div style="font-size:24px;font-weight:600;color:{color}">{value}</div>'
            f'<div style="font-size:12px;color:#605e5c">{e(label)}</div></td>'
        )

    parts = [
        '<!DOCTYPE html><html><body style="font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#323130;max-width:960px">',
        f'<h2 style="margin-bottom:4px">PatchScout report: {e(s["host"])}</h2>',
        f'<div style="color:#605e5c;font-size:13px">{e(s["os"])} · generated {e(s["generated"])}</div>',
        '<table style="border-collapse:collapse;margin:16px 0"><tr>',
        tile("Apps scanned", s["apps_scanned"]),
        tile("Vulnerable apps", s["apps_with_vulns"]),
        tile("Vulnerable packages", s.get("packages_with_vulns", 0)),
        tile("Vulnerable libraries in apps", s.get("bundled_with_vulns", 0)),
        tile("Critical", c["CRITICAL"], SEV_COLORS["CRITICAL"]),
        tile("High", c["HIGH"], SEV_COLORS["HIGH"]),
        tile("Medium", c["MEDIUM"], SEV_COLORS["MEDIUM"]),
        tile("Actively exploited", s["known_exploited"], SEV_COLORS["CRITICAL"]),
        tile("Outdated", s["outdated_count"]),
        "</tr></table>",
    ]
    if s["risky_apps"]:
        parts.append(f'<h3>Top vulnerable applications ({len(s["risky_apps"])} of {s["risky_apps_total"]})</h3>')
        parts.append(f'<table style="border-collapse:collapse;font-size:13px;width:100%"><tr>'
                     f'<th {th}>Application</th><th {th}>Installed</th><th {th}>Latest</th>'
                     f'<th {th}>Worst</th><th {th}>C/H/M/L</th><th {th}>Top CVEs</th></tr>')
        for r in s["risky_apps"]:
            k = r["counts"]
            cves = "<br>".join(
                f'<a href="{e(v["url"])}">{e(v["id"])}</a>' + (" <b>(KEV)</b>" if v["kev"] else "")
                for v in r["top_vulns"]
            )
            name = e(r["name"]) + (' <span style="color:#a19f9d">(heuristic)</span>' if r["confidence"] == "heuristic" else "")
            parts.append(
                f'<tr><td {td}><b>{name}</b></td><td {td}>{e(r["version"])}</td><td {td}>{e(r["latest"] or "?")}</td>'
                f'<td {td}><span style="color:{SEV_COLORS.get(r["worst"], "#323130")};font-weight:600">{e(r["worst"])}</span></td>'
                f'<td {td}>{k["CRITICAL"]}/{k["HIGH"]}/{k["MEDIUM"]}/{k["LOW"]}</td><td {td}>{cves}</td></tr>'
            )
        parts.append("</table>")
    if s.get("risky_packages"):
        parts.append(f'<h3>Vulnerable pip/npm packages ({len(s["risky_packages"])} of {s["packages_with_vulns"]})</h3>')
        parts.append(f'<table style="border-collapse:collapse;font-size:13px;width:100%"><tr>'
                     f'<th {th}>Package</th><th {th}>Installed</th><th {th}>Fixed in</th>'
                     f'<th {th}>C/H/M/L</th><th {th}>Where</th><th {th}>Top advisories</th></tr>')
        for r in s["risky_packages"]:
            k = r["counts"]
            ids = "<br>".join(f'<a href="{e(v["url"])}">{e(v["id"])}</a>' for v in r["top_vulns"])
            parts.append(
                f'<tr><td {td}><b>{e(r["name"])}</b></td><td {td}>{e(r["version"])}</td><td {td}>{e(r["latest"] or "?")}</td>'
                f'<td {td}>{k["CRITICAL"]}/{k["HIGH"]}/{k["MEDIUM"]}/{k["LOW"]}</td><td {td}>{e(r["where"])}</td><td {td}>{ids}</td></tr>'
            )
        parts.append("</table>")
    if s.get("risky_bundled"):
        parts.append(f'<h3>Vulnerable libraries inside apps ({len(s["risky_bundled"])} of {s["bundled_with_vulns"]})</h3>'
                     '<p style="font-size:13px">Apps ship their own copies of these; updating Windows or the browser '
                     'does not fix them. Update the app.</p>')
        parts.append(f'<table style="border-collapse:collapse;font-size:13px;width:100%"><tr>'
                     f'<th {th}>Library</th><th {th}>Version</th><th {th}>Fixed in</th>'
                     f'<th {th}>C/H/M/L</th><th {th}>Inside</th><th {th}>Top CVEs</th></tr>')
        for r in s["risky_bundled"]:
            k = r["counts"]
            ids = "<br>".join(f'<a href="{e(v["url"])}">{e(v["id"])}</a>' for v in r["top_vulns"])
            parts.append(
                f'<tr><td {td}><b>{e(r["name"])}</b></td><td {td}>{e(r["version"])}</td><td {td}>{e(r["latest"] or "?")}</td>'
                f'<td {td}>{k["CRITICAL"]}/{k["HIGH"]}/{k["MEDIUM"]}/{k["LOW"]}</td><td {td}>{e(r["where"])}</td><td {td}>{ids}</td></tr>'
            )
        parts.append("</table>")
    if s["outdated_apps"]:
        parts.append(f'<h3>Outdated applications ({len(s["outdated_apps"])} of {s["outdated_count"]})</h3>')
        parts.append(f'<table style="border-collapse:collapse;font-size:13px"><tr><th {th}>Application</th>'
                     f'<th {th}>Installed</th><th {th}>Latest</th><th {th}>Source</th></tr>')
        for r in s["outdated_apps"]:
            parts.append(
                f'<tr><td {td}>{e(r["name"])}</td><td {td}>{e(r["version"])}</td>'
                f'<td {td}><b>{e(r["latest"])}</b></td><td {td}>{e(r["latest_source"])}</td></tr>'
            )
        parts.append("</table>")
    if not has_findings(s):
        parts.append("<p>No known vulnerabilities or outdated applications found.</p>")
    if s.get("not_assessed_count"):
        parts.append(f'<h3>Not assessed ({s["not_assessed_count"]})</h3><ul style="font-size:13px;color:#605e5c">')
        for label, names, total in _not_assessed_groups(s):
            more = total - len(names)
            parts.append(f"<li><b>{e(label)}:</b> " + e(", ".join(names)) + (f" and {more} more" if more > 0 else "") + "</li>")
        parts.append("</ul>")
    if s.get("coverage_gap_count"):
        parts.append(f'<h3>Coverage gaps ({s["coverage_gap_count"]})</h3><p style="font-size:13px">'
                     "Programs found running or on disk that no installer record explains, so they were not checked:</p>"
                     '<ul style="font-size:13px;color:#605e5c">')
        for g in s["coverage_gaps"]:
            label = " ".join(x for x in (g["product"], g["version"]) if x)
            parts.append(f"<li><code>{e(g['path'])}</code>" + (f" ({e(label)})" if label else "") + f": {e(g['reason'])}</li>")
        more = s["coverage_gap_count"] - len(s["coverage_gaps"])
        parts.append((f"<li>and {more} more (see the JSON report)</li>" if more > 0 else "") + "</ul>")
    if s["warnings"]:
        parts.append("<h3>Notes</h3><ul>" + "".join(f"<li>{e(w)}</li>" for w in s["warnings"]) + "</ul>")
    parts.append('<p style="color:#a19f9d;font-size:12px">Generated by PatchScout. '
                 'Full inventory attached as JSON/CSV.</p></body></html>')
    return "".join(parts)


# ------------------------------------------------------------------- teams
def to_teams_card(s: Dict[str, Any], max_rows: int = 10) -> Dict[str, Any]:
    """Message payload for a Teams *Workflows* webhook ("When a Teams webhook
    request is received"), which accepts Adaptive Cards."""
    c = s["severity_counts"]
    body: List[Dict[str, Any]] = [
        {"type": "TextBlock", "size": "Large", "weight": "Bolder", "text": f"PatchScout: {s['host']}"},
        {"type": "TextBlock", "isSubtle": True, "spacing": "None", "wrap": True,
         "text": f"{s['os']} · {s['generated']}"},
        {"type": "FactSet", "facts": [
            {"title": "Apps scanned", "value": str(s["apps_scanned"])},
            {"title": "Vulnerable apps", "value": str(s["apps_with_vulns"])},
            *([{"title": "Vulnerable libraries inside apps", "value": f"{s['bundled_with_vulns']} of {s['bundled_scanned']}"}]
              if s.get("bundled_scanned") else []),
            *([{"title": "Vulnerable pip/npm packages", "value": f"{s['packages_with_vulns']} of {s['packages_scanned']}"}]
              if s.get("packages_scanned") else []),
            {"title": "Critical / High", "value": f"{c['CRITICAL']} / {c['HIGH']}"},
            {"title": "Actively exploited (KEV)", "value": str(s["known_exploited"])},
            {"title": "Outdated apps", "value": str(s["outdated_count"])},
            {"title": "Not assessed", "value": str(s.get("not_assessed_count", 0))},
            *([{"title": "Coverage gaps", "value": str(s["coverage_gap_count"])}] if s.get("coverage_gap_count") else []),
        ]},
    ]
    if s["risky_apps"]:
        body.append({"type": "TextBlock", "weight": "Bolder", "text": "Top vulnerable applications", "spacing": "Medium"})
        for r in s["risky_apps"][:max_rows]:
            k = r["counts"]
            cves = ", ".join(f"[{v['id']}]({v['url']})" for v in r["top_vulns"][:2])
            latest = f" → {r['latest']}" if r["latest"] else ""
            kev = " · ⚠️ actively exploited" if r["known_exploited"] else ""
            body.append({
                "type": "TextBlock", "wrap": True, "spacing": "Small",
                "text": f"**{r['name']}** {r['version']}{latest} · {k['CRITICAL']}C/{k['HIGH']}H/{k['MEDIUM']}M{kev} · {cves}",
            })
    if s.get("risky_packages"):
        body.append({"type": "TextBlock", "weight": "Bolder", "text": "Vulnerable pip/npm packages", "spacing": "Medium"})
        lines = [f"- **{r['name']}** {r['version']} → {r['latest'] or '?'} ({r['where']})" for r in s["risky_packages"][:max_rows]]
        more = s["packages_with_vulns"] - len(lines)
        if more > 0:
            lines.append(f"- … and {more} more")
        body.append({"type": "TextBlock", "wrap": True, "text": "\n".join(lines)})
    if s.get("risky_bundled"):
        body.append({"type": "TextBlock", "weight": "Bolder", "text": "Vulnerable libraries inside apps", "spacing": "Medium"})
        lines = [f"- **{r['name']}** {r['version']} → {r['latest'] or '?'} (inside {r['where']})"
                 for r in s["risky_bundled"][:max_rows]]
        body.append({"type": "TextBlock", "wrap": True, "text": "\n".join(lines)})
    if s["outdated_apps"]:
        body.append({"type": "TextBlock", "weight": "Bolder", "text": "Updates available", "spacing": "Medium"})
        lines = [f"- {r['name']}: {r['version']} → **{r['latest']}**" for r in s["outdated_apps"][:max_rows]]
        more = s["outdated_count"] - len(lines)
        if more > 0:
            lines.append(f"- … and {more} more")
        body.append({"type": "TextBlock", "wrap": True, "text": "\n".join(lines)})
    if not has_findings(s):
        body.append({"type": "TextBlock", "text": "✅ No known vulnerabilities or outdated applications."})
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.4",
                "msteams": {"width": "Full"},
                "body": body,
            },
        }],
    }


# ------------------------------------------------------------------- files
def inventory_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["name", "version", "publisher", "source", "latest", "outdated",
                "vuln_count", "worst_severity", "known_exploited", "cpe", "match",
                "identity", "identity_method", "assessed", "vuln_ids"])
    for f in sorted(result.findings, key=lambda f: f.app.name.lower()):
        w.writerow([
            f.app.name, f.app.version, f.app.publisher, f.app.source,
            f.latest.latest_version if f.latest else "",
            "" if f.outdated is None else ("yes" if f.outdated else "no"),
            len(f.vulns), f.worst_severity, "yes" if f.known_exploited else "",
            f.cpe, f.match_confidence,
            f"{f.identity_source}:{f.identity_id}" if f.identity_id else "", f.identity_method,
            "yes" if f.assessed else "no", " ".join(v.id for v in f.vulns),
        ])
    return buf.getvalue()


def write_reports(result: ScanResult, summary: Dict[str, Any], out_dir: str, keep: int = 30) -> Dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    host = re.sub(r"[^A-Za-z0-9_.-]", "_", result.host.hostname)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = os.path.join(out_dir, f"patchscout-{host}-{stamp}")
    files = {
        "json": base + ".json",
        "csv": base + "-inventory.csv",
        "md": base + ".md",
        "html": base + ".html",
    }
    with open(files["json"], "w", encoding="utf-8") as fh:
        json.dump({"summary": summary, "scan": result.to_dict()}, fh, indent=2)
    with open(files["csv"], "w", encoding="utf-8", newline="") as fh:
        fh.write(inventory_csv(result))
    with open(files["md"], "w", encoding="utf-8") as fh:
        fh.write(to_markdown(summary))
    with open(files["html"], "w", encoding="utf-8") as fh:
        fh.write(to_html(summary))
    if keep:
        runs = sorted(glob.glob(os.path.join(out_dir, f"patchscout-{host}-*.json")))
        for old in runs[:-keep]:
            for path in glob.glob(old[: -len(".json")] + "*"):
                try:
                    os.remove(path)
                except OSError:
                    pass
    return files
