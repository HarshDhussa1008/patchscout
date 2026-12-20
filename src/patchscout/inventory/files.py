"""Find software that no installer recorded, and report what still can't be explained.

Windows only for now. One PowerShell call gathers candidate .exe files from:
  * running processes (what is actually in use),
  * Start Menu and Desktop shortcuts (what users launch),
  * the usual places for zip/portable apps (%LOCALAPPDATA%\\Programs, Downloads,
    C:\\Tools, ~\\Tools, ~\\bin, ~\\Desktop),
and reads the version resource (ProductName, ProductVersion, CompanyName) of each.

Each candidate is then:
  * ignored when it is part of Windows or explained by an inventoried app
    (under its install folder, or the product name matches);
  * added as an App (source "windows-file") when it sits in a user-writable
    place and carries a product name and version: a portable app;
  * otherwise reported as a coverage gap: programs under Program Files with
    no installer record, and running programs with no version information.
"""

from __future__ import annotations

import json
import logging
import ntpath  # Windows path rules, so the logic is testable on any OS
import os
import re
from typing import Dict, Iterable, List, Optional, Tuple

from patchscout.identity import normalize_name
from patchscout.models import App

log = logging.getLogger(__name__)

PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$found = @{}
function Add-Candidate($p, $how) {
  if (-not $p -or $p -notlike '*.exe') { return }
  $k = $p.ToLower()
  if ($found.ContainsKey($k)) { if ($how -eq 'running') { $found[$k].Running = $true }; return }
  $found[$k] = [pscustomobject]@{ Path = $p; Running = ($how -eq 'running'); Via = $how }
}
Get-CimInstance Win32_Process | ForEach-Object { Add-Candidate $_.ExecutablePath 'running' }
$sh = New-Object -ComObject WScript.Shell
$lnkDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs",
             "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
             "$env:PUBLIC\Desktop", "$env:USERPROFILE\Desktop")
Get-ChildItem -LiteralPath $lnkDirs -Recurse -Filter *.lnk | ForEach-Object {
  Add-Candidate $sh.CreateShortcut($_.FullName).TargetPath 'shortcut' }
$exeDirs = @("$env:LOCALAPPDATA\Programs", "$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop",
             "$env:USERPROFILE\Tools", "$env:USERPROFILE\bin", "C:\Tools")
Get-ChildItem -LiteralPath $exeDirs -Recurse -Depth 2 -Filter *.exe | Select-Object -First 3000 |
  ForEach-Object { Add-Candidate $_.FullName 'folder' }
$out = foreach ($c in $found.Values) {
  $v = (Get-Item -LiteralPath $c.Path).VersionInfo
  if (-not $v) { continue }
  [pscustomobject]@{ Path = $c.Path; Running = $c.Running; Via = $c.Via;
    ProductName = $v.ProductName; ProductVersion = $v.ProductVersion; FileVersion = $v.FileVersion;
    CompanyName = $v.CompanyName; FileDescription = $v.FileDescription }
}
@($out) | ConvertTo-Json -Compress
"""

# Helpers that ship inside a product rather than being products themselves.
_HELPER_RE = re.compile(
    r"(^|\\)(unins\d*|uninst(all)?\w*|update(r)?|setup|install(er)?|crashpad_handler|crashreporter"
    r"|squirrel|elevate|helper|notification_helper|maintenanceservice)\.exe$", re.I)


# Files of Windows itself that live outside %WINDIR% (SDKs, WSL, drivers).
_OS_PRODUCT_RE = re.compile(r"windows.{0,3} operating system", re.I)


def _norm_path(p: str) -> str:
    return ntpath.normcase(ntpath.normpath(p)).rstrip("\\/") if p else ""


def _clean_version(v: str) -> str:
    v = (v or "").strip().replace(", ", ".").replace(",", ".")
    m = re.match(r"\d+(\.\d+)*([.-]?[A-Za-z0-9]+)?", v)
    return m.group(0) if m else ""


def _windows_dirs(env: Dict[str, str]) -> Dict[str, List[str]]:
    env = {k.upper(): v for k, v in env.items()}  # os.environ upper-cases keys on Windows

    def p(*names):
        return [_norm_path(env[n.upper()]) for n in names if env.get(n.upper())]

    windir = p("WINDIR", "SystemRoot")
    program_files = p("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData")
    return {
        "system": windir + [ntpath.join(d, "windowsapps") for d in program_files],
        "managed": program_files,
    }


def _under(path: str, roots: Iterable[str]) -> bool:
    return any(r and (path == r or path.startswith(r + "\\")) for r in roots)


def classify(records: Iterable[Dict[str, object]], apps: List[App],
             env: Optional[Dict[str, str]] = None) -> Tuple[List[App], List[Dict[str, str]]]:
    """Split file records into new portable Apps and coverage gaps."""
    env = dict(os.environ if env is None else env)
    dirs = _windows_dirs(env)
    locations = [_norm_path(a.location) for a in apps if a.location and len(a.location) > 3]
    names = [n for n in (normalize_name(a.name) for a in apps) if len(n) >= 3]

    def explained_by_name(product: str) -> bool:
        n = normalize_name(product)
        if len(n) < 3:
            return False
        return any(a == n or a.startswith(n + " ") or n.startswith(a + " ") for a in names)

    # PatchScout's own launcher and interpreter
    own = {"patchscout.exe", "patchscout-script.exe"}
    new_apps: Dict[Tuple[str, str], App] = {}
    gaps: Dict[str, Dict[str, str]] = {}
    for r in records:
        raw = str(r.get("Path") or "")
        path = _norm_path(raw)
        if not path or _under(path, dirs["system"]) or _HELPER_RE.search(path):
            continue
        if _under(path, locations):
            continue
        if ntpath.basename(path) in own:
            continue
        product = str(r.get("ProductName") or r.get("FileDescription") or "").strip()
        if _OS_PRODUCT_RE.search(product):
            continue
        version = _clean_version(str(r.get("ProductVersion") or "")) or _clean_version(str(r.get("FileVersion") or ""))
        if product and explained_by_name(product):
            continue
        running = bool(r.get("Running"))
        if not product or not version:
            if running:
                gaps.setdefault(path, {"path": raw, "product": product, "version": version,
                                       "reason": "running, no product/version information"})
            continue
        if _under(path, dirs["managed"]):
            gaps.setdefault(path, {"path": raw, "product": product, "version": version,
                                   "reason": "under Program Files, no installer record"})
            continue
        key = (product.lower(), re.sub(r"(\.0)+$", "", version))  # 3.0.5 and 3.0.5.0 are one app
        if key not in new_apps:
            new_apps[key] = App(
                name=product,
                version=version,
                publisher=str(r.get("CompanyName") or "").strip(),
                source="windows-file",
                identifier=raw,
                location=ntpath.dirname(raw),
            )
    return list(new_apps.values()), sorted(gaps.values(), key=lambda g: g["path"].lower())


def windows_file_records(runner=None) -> List[Dict[str, object]]:
    import subprocess

    runner = runner or subprocess.run
    try:
        out = runner(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", PS_SCRIPT],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as e:
        log.info("File discovery unavailable: %s", e)
        return []
    if out.returncode != 0 or not out.stdout.strip():
        return []
    try:
        data = json.loads(out.stdout)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    return [d for d in data if isinstance(d, dict)]


def discover(apps: List[App], runner=None, env=None) -> Tuple[List[App], List[Dict[str, str]]]:
    return classify(windows_file_records(runner), apps, env)
