"""Libraries bundled inside applications.

Apps often ship their own copy of common libraries, and an operating system
or browser update does not fix those copies. This module finds:

  * Electron apps (Slack, Teams classic, Discord, VS Code, Postman, ...): the
    Electron version, plus the Chromium version it embeds, read from the
    app's main executable ("Electron/33.2.0", "Chrome/130.0.6723.118") or
    from Electron Framework's Info.plist on macOS;
  * native libraries by file name: OpenSSL, curl, zlib, SQLite, libpng,
    expat and libxml2. The version comes from the text the library embeds
    ("OpenSSL 3.0.13 30 Jan 2024", "libcurl/8.5.0", "inflate 1.3 Copyright")
    or, on Windows, from the file's version resource.

It only looks inside application folders (Program Files, per-user app
folders, Store app folders, /Applications, /opt), never at libraries the
operating system's package manager owns, and stops after a time budget.
"""

from __future__ import annotations

import os
import plistlib
import re
import sys
import time
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from patchscout.models import App

LIB_EXT = r"(?:\.dll|\.so(?:\.[\d.]+)?|(?:\.[\d.]+)?\.dylib)$"

# name shown, file-name pattern, embedded-text pattern (group 1 = version), NVD product
LIBRARIES: List[Tuple[str, "re.Pattern", Optional[bytes], str]] = [
    ("OpenSSL", re.compile(r"^(libcrypto|libeay32|libssl|ssleay32)([-_.][\w.-]*)?" + LIB_EXT, re.I),
     rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)[ -]", "openssl:openssl"),
    ("curl", re.compile(r"^(lib)?curl([-_.][\w.-]*)?" + LIB_EXT, re.I), rb"libcurl/(\d+\.\d+\.\d+)", "haxx:curl"),
    ("zlib", re.compile(r"^(zlib1?|zlibwapi|libz)([-_.][\w.-]*)?" + LIB_EXT, re.I),
     rb"inflate (\d+\.\d+(?:\.\d+)*) Copyright", "zlib:zlib"),
    ("SQLite", re.compile(r"^(lib)?sqlite3([-_.][\w.-]*)?" + LIB_EXT, re.I), None, "sqlite:sqlite"),
    ("libpng", re.compile(r"^libpng\d*([-_.][\w.-]*)?" + LIB_EXT, re.I), rb"libpng version (\d+\.\d+\.\d+)", "libpng:libpng"),
    ("expat", re.compile(r"^(lib)?expat\w*([-_.][\w.-]*)?" + LIB_EXT, re.I), rb"expat_(\d+\.\d+\.\d+)", "libexpat_project:libexpat"),
    ("libxml2", re.compile(r"^libxml2([-_.][\w.-]*)?" + LIB_EXT, re.I), None, "xmlsoft:libxml2"),
]
# Unix builds of some libraries embed no version text; their real file name carries it
FILENAME_VERSION = {"libxml2": re.compile(r"^libxml2\.so\.(2\.\d+\.\d+)$|^libxml2\.(2\.\d+\.\d+)\.dylib$")}
CPE_BY_NAME = {name: cpe for name, _, _, cpe in LIBRARIES}

SKIP_DIRS = {"windowsapps", "windows defender", "windows defender advanced threat protection", "windowspowershell",
             "user data", "cache", "caches", "temp", "tmp", "crashdumps", "node_modules", "site-packages",
             "packages", "__pycache__", ".git", "installer", "package cache", "assembly", "winsxs"}

MAX_LIB_BYTES = 64 * 1024 * 1024
_VERSION_RE = re.compile(r"^\d+(\.\d+){1,3}[a-z]?$")


# ------------------------------------------------------------------ readers
def pe_version(data: bytes) -> str:
    """ProductVersion (else FileVersion) string from a PE version resource."""
    for key in ("ProductVersion", "FileVersion"):
        m = re.search(key.encode("utf-16-le") + rb"\x00\x00(?:\x00\x00)?((?:[^\x00]\x00){1,40})", data)
        if m:
            v = m.group(1).decode("utf-16-le", "replace").strip().replace(", ", ".").replace(",", ".")
            v = re.split(r"[\s(]", v)[0]
            if re.match(r"^\d+(\.\d+)+[a-z]?$", v):
                # 2.11.0.0 -> 2.11.0, keep 1.1.1w
                return re.sub(r"^(\d+\.\d+\.\d+)\.0$", r"\1", v)
    return ""


def library_version(path: str, signature: Optional[bytes], lib: str = "") -> str:
    fn = FILENAME_VERSION.get(lib)
    if fn:
        m = fn.match(os.path.basename(os.path.realpath(path)))
        if m:
            return m.group(1) or m.group(2)
    try:
        if os.path.getsize(path) > MAX_LIB_BYTES:
            return ""
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return ""
    if signature:
        m = re.search(signature, data)
        if m:
            return m.group(1).decode("ascii", "replace")
    return pe_version(data) if data[:2] == b"MZ" else ""


def find_in_file_from_end(path: str, patterns: Dict[str, bytes], chunk: int = 16 * 1024 * 1024) -> Dict[str, str]:
    """Search a large binary from its end (Electron's strings sit near the end)."""
    found: Dict[str, str] = {}
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            end = size
            while end > 0 and len(found) < len(patterns):
                start = max(0, end - chunk)
                fh.seek(start)
                data = fh.read(end - start + 128)       # overlap the next chunk boundary
                for key, pat in patterns.items():
                    if key not in found:
                        m = re.search(pat, data)
                        if m:
                            found[key] = m.group(1).decode("ascii", "replace")
                end = start
    except OSError:
        pass
    return found


ELECTRON_PATTERNS = {"electron": rb"Electron/(\d+\.\d+\.\d+(?:-[\w.]+)?)", "chrome": rb"Chrome/(\d+\.\d+\.\d+\.\d+)"}


def electron_version(app_dir: str, names: List[str]) -> Tuple[str, str]:
    """(electron, chromium) versions for an Electron app folder, or ('', '')."""
    exes = []
    for n in names:
        p = os.path.join(app_dir, n)
        if n.lower().endswith(".exe") or ("." not in n and os.path.isfile(p)):
            try:
                exes.append((os.path.getsize(p), p))
            except OSError:
                pass
    if not exes:
        return "", ""
    main = max(exes)[1]
    found = find_in_file_from_end(main, ELECTRON_PATTERNS)
    if not found.get("electron") and "version" in names:
        try:
            with open(os.path.join(app_dir, "version"), encoding="ascii", errors="replace") as fh:
                v = fh.read(40).strip()
            if re.match(r"^\d+\.\d+\.\d+$", v):
                found["electron"] = v
        except OSError:
            pass
    return found.get("electron", ""), found.get("chrome", "")


def _is_electron_dir(names: List[str]) -> bool:
    low = {n.lower() for n in names}
    return "resources" in low and "icudtl.dat" in low and bool(low & {"v8_context_snapshot.bin", "snapshot_blob.bin"})


# --------------------------------------------------------------------- walk
def default_roots(platform: str = sys.platform, env: Optional[Dict[str, str]] = None) -> List[Tuple[str, int]]:
    """(folder, max depth) pairs to search."""
    e = {k.upper(): v for k, v in (os.environ if env is None else env).items()}
    home = e.get("HOME") or e.get("USERPROFILE") or os.path.expanduser("~")
    if platform.startswith("win"):
        roots = [(e.get("PROGRAMFILES", ""), 6), (e.get("PROGRAMFILES(X86)", ""), 6),
                 (os.path.join(e.get("LOCALAPPDATA", ""), "Programs"), 6),
                 (e.get("LOCALAPPDATA", ""), 3)]                 # Squirrel apps: %LOCALAPPDATA%\slack\app-4.41.105
    elif platform == "darwin":
        roots = [("/Applications", 6), (os.path.join(home, "Applications"), 6)]
    else:
        roots = [("/opt", 6), (os.path.join(home, ".local", "share"), 4)]
    seen, out = set(), []
    for r, depth in roots:
        if r and os.path.isdir(r) and os.path.normcase(r) not in seen:
            seen.add(os.path.normcase(r))
            out.append((r, depth))
    return out


def _walk(root: str, max_depth: int, deadline: float) -> Iterator[Tuple[str, List[str]]]:
    """(folder, entry names) for every folder under root, breadth first."""
    queue = [(root, 0)]
    while queue:
        if time.monotonic() >= deadline:
            return
        folder, depth = queue.pop(0)
        try:
            with os.scandir(folder) as it:
                entries = list(it)
        except OSError:
            continue
        yield folder, [x.name for x in entries]
        if depth >= max_depth:
            continue
        for x in entries:
            try:
                if x.is_dir(follow_symlinks=False) and x.name.lower() not in SKIP_DIRS:
                    queue.append((x.path, depth + 1))
            except OSError:
                continue


_ARCH_DIR = re.compile(r"^(mingw|ucrt|clang)(32|64)$|^(x|win|lib|amd|arm)(32|64|86)$|^x86_64$|^bin\d*$", re.I)


def _host(path: str, apps: List[App], root: str) -> str:
    """Name of the app that ships `path`: the inventoried app with the longest
    matching install folder, else the first folder below the search root."""
    p = os.path.normcase(os.path.normpath(path))
    best, best_len = "", 0
    for a in apps:
        loc = os.path.normcase(os.path.normpath(a.location)) if a.location and len(a.location) > 3 else ""
        if loc and (p == loc or p.startswith(loc + os.sep)) and len(loc) > best_len:
            best, best_len = a.name, len(loc)
    if best:
        return best
    rel = os.path.relpath(path, root).split(os.sep)
    for part in rel:
        if part.lower().endswith(".app"):
            return part[:-4]
    if not rel or rel[0] in (".", ".."):
        return os.path.basename(path)
    # "Python\Python311\DLLs", "Amazon\AWSCLIV2": the second folder names the product better
    if len(rel) >= 3 and re.search(r"\d", rel[1]) and not _ARCH_DIR.match(rel[1]):
        return rel[1]
    return rel[0]


def scan_folders(roots: Iterable[Tuple[str, int]], apps: List[App], budget_seconds: float = 120) -> List[App]:
    deadline = time.monotonic() + budget_seconds
    found: Dict[tuple, App] = {}
    electron_dirs = set()
    for root, depth in roots:
        for folder, names in _walk(root, depth, deadline):
            norm = os.path.normcase(folder)
            if any(norm.startswith(d + os.sep) for d in electron_dirs):
                continue                                   # Chromium's own copies inside an Electron app
            host = None
            if _is_electron_dir(names):
                electron_dirs.add(norm)
                ev, cv = electron_version(folder, names)
                if ev:
                    host = _host(folder, apps, root)
                    found.setdefault(("electron", ev, host), App(
                        name="electron", version=ev, source="bundled", identifier=folder, location=folder,
                        ecosystem="npm", bundled_in=host, binaries=[f"Chromium {cv}"] if cv else []))
                continue
            if folder.endswith("Electron Framework.framework"):
                plist = os.path.join(folder, "Resources", "Info.plist")
                try:
                    with open(plist, "rb") as fh:
                        ev = str(plistlib.load(fh).get("CFBundleVersion", ""))
                except (OSError, ValueError, plistlib.InvalidFileException):
                    ev = ""
                if ev:
                    host = _host(folder, apps, root)
                    found.setdefault(("electron", ev, host), App(
                        name="electron", version=ev, source="bundled", identifier=folder, location=folder,
                        ecosystem="npm", bundled_in=host))
                continue
            for n in names:
                for lib, name_re, sig, _cpe in LIBRARIES:
                    if not name_re.match(n):
                        continue
                    path = os.path.join(folder, n)
                    if os.path.islink(path):        # libfoo.so -> libfoo.so.1.2.3: read the real file once
                        break
                    version = library_version(path, sig, lib)
                    if not version or not _VERSION_RE.match(version):
                        break
                    host = host or _host(folder, apps, root)
                    if host.lower().startswith(lib.lower()):
                        break                    # the library's own install ("OpenSSL 3.6.5 (64-bit)"), already an app
                    # libssl + libcrypto in one folder are one OpenSSL
                    found.setdefault((lib, version, os.path.normcase(folder)), App(
                        name=lib, version=version, source="bundled", identifier=path, location=folder,
                        bundled_in=host))
                    break
    return sorted(found.values(), key=lambda a: (a.name.lower(), a.bundled_in.lower()))


def collect(apps: List[App], budget_seconds: float = 120, platform: str = sys.platform) -> List[App]:
    roots = default_roots(platform)
    # Store apps live in WindowsApps, which cannot be listed: search each one's own folder
    roots += [(a.location, 4) for a in apps if a.source == "windows-appx" and a.location and os.path.isdir(a.location)]
    return scan_folders(roots, apps, budget_seconds)
