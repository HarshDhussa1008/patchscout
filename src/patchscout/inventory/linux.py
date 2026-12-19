"""Linux inventory: dpkg / rpm packages, snaps and flatpaks."""

from __future__ import annotations

import shutil
import subprocess
from typing import Dict, List

from patchscout.models import App


def os_release(path: str = "/etc/os-release") -> Dict[str, str]:
    data: Dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if "=" in line:
                    k, v = line.rstrip("\n").split("=", 1)
                    data[k] = v.strip().strip('"')
    except OSError:
        pass
    return data


def _run(cmd: List[str]) -> str:
    if not shutil.which(cmd[0]):
        return ""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=180).stdout
    except Exception:
        return ""


def parse_dpkg(output: str) -> List[App]:
    apps = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        name, version, source, status = parts[:4]
        maintainer = parts[4] if len(parts) > 4 else ""
        if "installed" not in status.split():
            continue
        src = (source or name).split(" ")[0]       # "foo (1.2-3)" -> "foo"
        apps.append(
            App(name=name, version=version, publisher=maintainer, source="dpkg",
                identifier=name, os_package=True, source_package=src)
        )
    return apps


def parse_rpm(output: str) -> List[App]:
    apps = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) < 3 or parts[0] == "gpg-pubkey":
            continue
        name, version, srpm = parts[:3]
        vendor = parts[3] if len(parts) > 3 else ""
        # foo-1.2-3.el9.src.rpm -> foo
        src = srpm.rsplit("-", 2)[0] if srpm and srpm != "(none)" else name
        apps.append(
            App(name=name, version=version, publisher="" if vendor == "(none)" else vendor,
                source="rpm", identifier=name, os_package=True, source_package=src)
        )
    return apps


def parse_snap(output: str) -> List[App]:
    apps = []
    for line in output.splitlines()[1:]:          # skip header
        parts = line.split()
        if len(parts) >= 2:
            pub = parts[4] if len(parts) > 4 else ""
            apps.append(App(name=parts[0], version=parts[1], publisher=pub.rstrip("✓*"),
                            source="snap", identifier=parts[0]))
    return apps


def parse_flatpak(output: str) -> List[App]:
    apps = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0]:
            apps.append(App(name=parts[0], version=parts[2], source="flatpak",
                            identifier=parts[1]))
    return apps


def collect(include_os_packages: bool = True) -> List[App]:
    apps: List[App] = []
    if include_os_packages:
        apps += parse_dpkg(_run([
            "dpkg-query", "-W", "-f",
            "${Package}\t${Version}\t${Source}\t${Status}\t${Maintainer}\n",
        ]))
        if not apps:
            apps += parse_rpm(_run([
                "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{VENDOR}\n",
            ]))
    apps += parse_snap(_run(["snap", "list"]))
    apps += parse_flatpak(_run(["flatpak", "list", "--app", "--columns=name,application,version"]))
    return apps
