"""macOS inventory: .app bundles (Info.plist) plus Homebrew formulae/casks."""

from __future__ import annotations

import glob
import os
import plistlib
import shutil
import subprocess
from typing import List, Optional

from patchscout.models import App

APP_DIRS = ["/Applications", os.path.expanduser("~/Applications")]
SYSTEM_APP_DIR = "/System/Applications"


def read_bundle(app_path: str) -> Optional[App]:
    plist_path = os.path.join(app_path, "Contents", "Info.plist")
    try:
        with open(plist_path, "rb") as fh:
            info = plistlib.load(fh)
    except Exception:
        return None
    name = (
        info.get("CFBundleDisplayName")
        or info.get("CFBundleName")
        or os.path.splitext(os.path.basename(app_path))[0]
    )
    version = info.get("CFBundleShortVersionString") or info.get("CFBundleVersion") or ""
    bundle_id = info.get("CFBundleIdentifier", "")
    publisher = ""
    if bundle_id.count(".") >= 2:               # com.google.Chrome -> google
        publisher = bundle_id.split(".")[1]
    return App(
        name=str(name).strip(),
        version=str(version).strip(),
        publisher=publisher,
        source="macos-app",
        identifier=bundle_id,
        location=app_path,
    )


def _bundles(directory: str) -> List[str]:
    # top level plus one level of folders (e.g. /Applications/Utilities)
    return sorted(
        set(glob.glob(os.path.join(directory, "*.app")))
        | set(glob.glob(os.path.join(directory, "*", "*.app")))
    )


def parse_brew_versions(output: str, cask: bool) -> List[App]:
    apps = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        apps.append(
            App(
                name=parts[0],
                version=parts[-1],
                source="brew-cask" if cask else "brew",
                identifier=parts[0],
            )
        )
    return apps


def _brew() -> List[App]:
    brew = shutil.which("brew")
    if not brew:
        return []
    apps: List[App] = []
    for cask in (False, True):
        cmd = [brew, "list", "--versions"] + (["--cask"] if cask else ["--formula"])
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
        except Exception:
            continue
        apps.extend(parse_brew_versions(out, cask))
    return apps


def collect(include_system_apps: bool = False) -> List[App]:
    dirs = APP_DIRS + ([SYSTEM_APP_DIR] if include_system_apps else [])
    apps: List[App] = []
    for d in dirs:
        for path in _bundles(d):
            app = read_bundle(path)
            if app:
                apps.append(app)
    # Casks usually duplicate a .app bundle, keep them only when no bundle matched
    bundle_names = {a.name.lower().replace(" ", "-") for a in apps}
    for b in _brew():
        if b.source == "brew-cask" and b.name.lower() in bundle_names:
            continue
        apps.append(b)
    return apps
