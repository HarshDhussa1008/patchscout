"""Windows inventory from the registry Uninstall keys (what "Apps & features"
shows: per-machine 64/32-bit and per-user installs) plus MSIX/Appx packages."""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from patchscout.models import App

log = logging.getLogger(__name__)

UNINSTALL_PATHS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
]

SKIP_RELEASE_TYPES = {"update", "hotfix", "security update", "service pack"}

# A reader yields (subkey_name, {value_name: value}) for a hive/path.
Reader = Callable[[str, str], Iterable[Tuple[str, Dict[str, object]]]]


def _winreg_reader(hive: str, path: str) -> Iterable[Tuple[str, Dict[str, object]]]:
    import winreg  # type: ignore[import-not-found]

    root = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}[hive]
    try:
        key = winreg.OpenKey(root, path)
    except OSError:
        return
    with key:
        index = 0
        while True:
            try:
                sub_name = winreg.EnumKey(key, index)
            except OSError:
                break
            index += 1
            try:
                with winreg.OpenKey(key, sub_name) as sub:
                    values: Dict[str, object] = {}
                    j = 0
                    while True:
                        try:
                            name, data, _ = winreg.EnumValue(sub, j)
                        except OSError:
                            break
                        values[name] = data
                        j += 1
                yield sub_name, values
            except OSError:
                continue


def entries_to_apps(entries: Iterable[Tuple[str, str, Dict[str, object]]]) -> List[App]:
    """Turn (hive, subkey, values) tuples into App objects, skipping noise."""
    apps: List[App] = []
    for hive, sub_name, v in entries:
        name = str(v.get("DisplayName") or "").strip()
        if not name:
            continue
        if v.get("SystemComponent") in (1, "1"):
            continue
        if v.get("ParentKeyName"):           # patches attached to a parent product
            continue
        if str(v.get("ReleaseType") or "").lower() in SKIP_RELEASE_TYPES:
            continue
        apps.append(
            App(
                name=name,
                version=str(v.get("DisplayVersion") or "").strip(),
                publisher=str(v.get("Publisher") or "").strip(),
                source="windows-registry",
                identifier=f"{hive}\\{sub_name}",
                location=str(v.get("InstallLocation") or "").strip(),
            )
        )
    return apps


def collect(reader: Reader = _winreg_reader) -> List[App]:
    def all_entries():
        for hive, path in UNINSTALL_PATHS:
            for sub_name, values in reader(hive, path):
                yield hive, sub_name, values

    apps = entries_to_apps(all_entries())
    if reader is _winreg_reader:  # tests inject a reader and skip the PowerShell call
        apps += collect_appx(reader)
    return apps


# ---------------------------------------------------------------- MSIX / Appx
# Store-style installs (Claude, new Teams, Windows Terminal, ...) never appear
# under the Uninstall keys. They are listed by Get-AppxPackage; when PowerShell
# is unavailable we fall back to the per-user AppModel repository in the registry.

APPX_PS = (
    "[Console]::OutputEncoding = [Text.Encoding]::UTF8; "
    "Get-AppxPackage | Select-Object Name,Version,Publisher,PackageFamilyName,"
    "PackageFullName,IsFramework,IsResourcePackage,NonRemovable,InstallLocation,"
    "@{n='SignatureKind';e={\"$($_.SignatureKind)\"}} | ConvertTo-Json -Compress"
)
APPX_REPO = (
    r"Software\Classes\Local Settings\Software\Microsoft\Windows"
    r"\CurrentVersion\AppModel\Repository\Packages"
)

# Microsoft packages are mostly inbox components (Calculator, Photos, codecs,
# runtimes). Keep only the ones that are separately updated products.
MICROSOFT_APPX_KEEP = {
    "msteams", "microsoftteams", "microsoft.windowsterminal", "microsoft.powertoys",
    "microsoft.powershell", "microsoft.companyportal", "microsoft.outlookforwindows",
    "microsoft.desktopappinstaller", "microsoft.windowsnotepad", "microsoft.paint",
    "microsoft.remotedesktop", "microsoft.windowsapp",
    "microsoft.todos", "microsoft.whiteboard", "microsoft.powerautomatedesktop",
}
_RUNTIME_RE = re.compile(r"vclibs|\.net\.|ui\.xaml|winappruntime|windowsappruntime|directx|framework", re.I)


def _publisher_display(publisher: str) -> str:
    """'CN=Anthropic, PBC, O=Anthropic, PBC, L=San Francisco, ...' -> 'Anthropic, PBC'."""
    for field in ("O", "CN"):
        m = re.search(rf"(?:^|,\s*){field}=(\"[^\"]*\"|.*?)(?=,\s*[A-Z]{{1,2}}=|$)", publisher or "")
        if m:
            return m.group(1).strip('"').strip()
    return (publisher or "").strip()


def _is_microsoft(name: str, publisher: str) -> bool:
    pub = _publisher_display(publisher).lower()
    return pub.startswith("microsoft") or name.lower().startswith(("microsoft", "windows."))


def _manifest_names(install_location: str) -> Tuple[str, str]:
    """DisplayName / PublisherDisplayName from AppxManifest.xml, if readable and literal."""
    if not install_location:
        return "", ""
    path = os.path.join(install_location, "AppxManifest.xml")
    try:
        with open(path, "rb") as fh:
            text = fh.read(256 * 1024).decode("utf-8", "replace")
    except OSError:
        return "", ""

    def tag(t):
        m = re.search(rf"<(?:\w+:)?{t}>([^<]*)</", text)
        v = (m.group(1).strip() if m else "")
        return "" if v.startswith("ms-resource:") else v

    return tag("DisplayName"), tag("PublisherDisplayName")


def pretty_package_name(name: str) -> str:
    """'Microsoft.WindowsTerminal' -> 'Windows Terminal'; 'Clipchamp.Clipchamp' -> 'Clipchamp'."""
    last = name.rsplit(".", 1)[-1] if "." in name else name
    last = re.sub(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", last)
    return last.strip() or name


def appx_to_apps(packages: Iterable[Dict[str, object]], manifest_reader=_manifest_names) -> List[App]:
    """Turn Get-AppxPackage records into Apps, dropping runtimes and inbox components."""
    apps: List[App] = []
    seen = set()
    for p in packages:
        name = str(p.get("Name") or "")
        family = str(p.get("PackageFamilyName") or "")
        publisher = str(p.get("Publisher") or "")
        if not name or not family or family.lower() in seen:
            continue
        if p.get("IsFramework") or p.get("IsResourcePackage") or p.get("NonRemovable"):
            continue
        if str(p.get("SignatureKind") or "").lower() == "system":
            continue
        if _RUNTIME_RE.search(name):
            continue
        if _is_microsoft(name, publisher) and name.lower() not in MICROSOFT_APPX_KEEP:
            continue
        seen.add(family.lower())
        location = str(p.get("InstallLocation") or "")
        display, pub_display = manifest_reader(location)
        apps.append(
            App(
                name=display or pretty_package_name(name),
                version=str(p.get("Version") or ""),
                publisher=pub_display or _publisher_display(publisher),
                source="windows-appx",
                identifier=family,
                location=location,
            )
        )
    return apps


def parse_full_name(full_name: str) -> Dict[str, str]:
    """'Claude_1.2.3.0_x64__pzs8sxrjxfjjc' -> Name, Version, PackageFamilyName."""
    parts = full_name.split("_")
    if len(parts) != 5:
        return {}
    name, version, _arch, resource, pub_id = parts
    return {
        "Name": name,
        "Version": version,
        "PackageFamilyName": f"{name}_{pub_id}",
        "IsResourcePackage": bool(resource),  # e.g. "split.scale-125" language/scale packs
    }


def _appx_from_powershell(runner=None) -> Optional[List[Dict[str, object]]]:
    import subprocess

    runner = runner or subprocess.run
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        out = runner(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", APPX_PS],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90, creationflags=flags,
        )
    except (OSError, subprocess.SubprocessError) as e:
        log.info("Get-AppxPackage unavailable: %s", e)
        return None
    if out.returncode != 0 or not out.stdout.strip():
        log.info("Get-AppxPackage failed (%s): %s", out.returncode, (out.stderr or "")[:200])
        return None
    try:
        data = json.loads(out.stdout)
    except ValueError:
        return None
    return [data] if isinstance(data, dict) else list(data)


def _appx_from_registry(reader: Reader) -> List[Dict[str, object]]:
    pkgs = []
    for full_name, values in reader("HKCU", APPX_REPO):
        rec = parse_full_name(full_name)
        if not rec:
            continue
        rec["InstallLocation"] = str(values.get("PackageRootFolder") or "")
        pkgs.append(rec)
    return pkgs


def collect_appx(reader: Reader = _winreg_reader, runner=None) -> List[App]:
    pkgs = _appx_from_powershell(runner)
    if pkgs is None:
        pkgs = _appx_from_registry(reader)
    return appx_to_apps(pkgs)
