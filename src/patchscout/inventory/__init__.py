"""Collect installed applications for the current operating system."""

from __future__ import annotations

import getpass
import platform
import re
import socket
import sys
from typing import Dict, Iterable, List, Optional

from patchscout.models import App, HostInfo


def host_info(include_hostname: bool = True, include_username: bool = False) -> HostInfo:
    system = platform.system()
    os_name, os_version = system, platform.release()
    if system == "Darwin":
        os_name, os_version = "macOS", platform.mac_ver()[0]
    elif system == "Windows":
        os_name, os_version = "Windows", f"{platform.release()} ({platform.version()})"
    elif system == "Linux":
        from patchscout.inventory.linux import os_release

        rel = os_release()
        os_name = rel.get("NAME", "Linux")
        os_version = rel.get("VERSION", rel.get("VERSION_ID", platform.release()))
    user = ""
    if include_username:
        try:
            user = getpass.getuser()
        except Exception:
            user = ""
    return HostInfo(
        hostname=socket.gethostname() if include_hostname else "redacted",
        os_name=os_name,
        os_version=os_version,
        arch=platform.machine(),
        user=user,
    )


def collect(include_os_packages: bool = True, include_system_apps: bool = False,
            file_scan: bool = True, coverage: Optional[List[Dict[str, str]]] = None,
            language_packages: bool = True, bundled_libraries: bool = True,
            bundled_budget: float = 120) -> List[App]:
    """Collect installed apps. On Windows, file_scan adds portable apps found on
    disk; programs that still can't be explained are appended to `coverage`."""
    if sys.platform.startswith("win"):
        from patchscout.inventory import files, windows

        apps = windows.collect()
        if file_scan:
            found, gaps = files.discover(apps)
            apps += found
            if coverage is not None:
                coverage.extend(gaps)
    elif sys.platform == "darwin":
        from patchscout.inventory import macos

        apps = macos.collect(include_system_apps=include_system_apps)
    else:
        from patchscout.inventory import linux

        apps = linux.collect(include_os_packages=include_os_packages)
    if language_packages:
        from patchscout.inventory import langpkgs

        try:
            apps += langpkgs.collect()
        except Exception as e:  # never lose the app inventory over this
            import logging

            logging.getLogger(__name__).warning("pip/npm inventory failed: %s", e)
    if bundled_libraries:
        from patchscout.inventory import bundled

        try:
            apps += bundled.collect(apps, bundled_budget)
        except Exception as e:  # never lose the app inventory over this
            import logging

            logging.getLogger(__name__).warning("bundled-library scan failed: %s", e)
    return group_os_packages(dedupe(apps))


def dedupe(apps: Iterable[App]) -> List[App]:
    seen: Dict[tuple, App] = {}
    for a in apps:
        if not a.name or not a.name.strip():
            continue
        k = (a.name.strip().lower(), a.version.strip(), a.ecosystem, a.bundled_in)
        if k not in seen:
            seen[k] = a
        elif a.ecosystem and a.location and a.location not in seen[k].location.split(" | "):
            # the same library version in several environments: remember them all
            seen[k].location = " | ".join(filter(None, [seen[k].location, a.location]))
    return sorted(seen.values(), key=lambda a: a.name.lower())


def group_os_packages(apps: List[App]) -> List[App]:
    """Collapse distro binary packages into one entry per source package
    ("binutils", "binutils-common", ... -> "binutils"). Vulnerabilities are
    tracked per source package, so this removes duplicate report rows."""
    groups: Dict[tuple, App] = {}
    out: List[App] = []
    for a in apps:
        if not a.os_package:
            out.append(a)
            continue
        src = a.source_package or a.name
        k = (a.source, src, a.version)
        if k not in groups:
            groups[k] = App(name=src, version=a.version, publisher=a.publisher, source=a.source,
                            identifier=src, os_package=True, source_package=src, binaries=[])
            out.append(groups[k])
        groups[k].binaries.append(a.name)
    return sorted(out, key=lambda a: a.name.lower())


def apply_excludes(apps: List[App], patterns: List[str]) -> List[App]:
    regs = [re.compile(p, re.IGNORECASE) for p in patterns]
    return [a for a in apps if not any(r.search(a.name) for r in regs)]
