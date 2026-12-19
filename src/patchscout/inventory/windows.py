"""Windows inventory from the registry Uninstall keys (what "Apps & features"
shows). Covers per-machine 64/32-bit installs and per-user installs."""

from __future__ import annotations

from typing import Callable, Dict, Iterable, List, Tuple

from patchscout.models import App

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

    return entries_to_apps(all_entries())
