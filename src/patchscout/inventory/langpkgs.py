"""Python (pip) and Node.js (npm) packages installed outside projects.

Packages are read straight from disk, without running pip or npm:
  * Python: *.dist-info / *.egg-info folders in each site-packages folder
    (python.org installs, the Python install manager, Store Python, user
    site-packages, pipx and uv tools, conda, Homebrew, /usr/local);
  * npm: package.json files under the global node_modules folders (npm -g,
    nvm, fnm, Homebrew), including the dependencies each global tool ships.

Linux distro Python/Node packages (/usr/lib/python3/dist-packages, Debian
node-* packages) are left to the dpkg/rpm inventory, which OSV checks with
the distro's own fix data. Project virtualenvs and node_modules folders
inside source trees are not scanned yet.
"""

from __future__ import annotations

import glob
import json
import logging
import os
import re
import sys
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from patchscout.models import App

log = logging.getLogger(__name__)

PYPI, NPM = "PyPI", "npm"


def canonical_pypi(name: str) -> str:
    """PEP 503 normalised name: 'Foo_Bar.baz' -> 'foo-bar-baz'."""
    return re.sub(r"[-_.]+", "-", name).lower()


# ------------------------------------------------------------------ locations
def _expand(patterns: Iterable[str], env: Dict[str, str]) -> List[str]:
    out: List[str] = []
    for pat in patterns:
        missing = [v for v in re.findall(r"\{(\w+)\}", pat) if not env.get(v)]
        if missing:
            continue
        for p in sorted(os.path.normpath(g) for g in glob.glob(pat.format(**env))):
            if os.path.isdir(p) and p not in out:
                out.append(p)
    return out


def _env(env: Optional[Dict[str, str]]) -> Dict[str, str]:
    e = {k.upper(): v for k, v in (os.environ if env is None else env).items()}
    e.setdefault("HOME", os.path.expanduser("~"))
    e.setdefault("USERPROFILE", e["HOME"])
    return e


def python_site_dirs(platform: str = sys.platform, env: Optional[Dict[str, str]] = None,
                     include_running: bool = True) -> List[str]:
    e = _env(env)
    if platform.startswith("win"):
        pats = [
            r"{LOCALAPPDATA}\Programs\Python\Python*\Lib\site-packages",
            r"{LOCALAPPDATA}\Python\pythoncore-*\Lib\site-packages",       # Python install manager
            r"{LOCALAPPDATA}\Packages\PythonSoftwareFoundation.Python.*\LocalCache\local-packages\Python*\site-packages",
            r"{APPDATA}\Python\Python*\site-packages",                       # pip install --user
            r"{PROGRAMFILES}\Python*\Lib\site-packages",
            r"{SYSTEMDRIVE}\Python*\Lib\site-packages",
            r"{USERPROFILE}\pipx\venvs\*\Lib\site-packages",
            r"{APPDATA}\uv\tools\*\Lib\site-packages",
            r"{USERPROFILE}\anaconda3\Lib\site-packages",
            r"{USERPROFILE}\miniconda3\Lib\site-packages",
            r"{USERPROFILE}\anaconda3\envs\*\Lib\site-packages",
            r"{USERPROFILE}\miniconda3\envs\*\Lib\site-packages",
        ]
    else:
        pats = [
            "{HOME}/.local/lib/python*/site-packages",                     # pip install --user
            "/usr/local/lib/python*/site-packages",
            "/usr/local/lib/python*/dist-packages",                        # sudo pip on Debian/Ubuntu
            "{HOME}/.local/pipx/venvs/*/lib/python*/site-packages",
            "{HOME}/.local/share/pipx/venvs/*/lib/python*/site-packages",
            "{HOME}/.local/share/uv/tools/*/lib/python*/site-packages",
            "{HOME}/anaconda3/lib/python*/site-packages",
            "{HOME}/miniconda3/lib/python*/site-packages",
            "{HOME}/anaconda3/envs/*/lib/python*/site-packages",
            "{HOME}/miniconda3/envs/*/lib/python*/site-packages",
        ]
        if platform == "darwin":
            pats += [
                "/Library/Frameworks/Python.framework/Versions/*/lib/python*/site-packages",
                "/opt/homebrew/lib/python*/site-packages",
                "{HOME}/Library/Python/*/lib/python/site-packages",
            ]
    dirs = _expand(pats, e)
    if include_running:
        import site
        import sysconfig

        extra = {sysconfig.get_paths().get("purelib"), sysconfig.get_paths().get("platlib")}
        try:
            extra.add(site.getusersitepackages())
        except Exception:
            pass
        for d in sorted(p for p in extra if p and os.path.isdir(p)):
            # never the distro's own folder: dpkg/rpm already own those packages
            if not d.startswith("/usr/lib/") and d not in dirs:
                dirs.append(d)
    return dirs


def npm_roots(platform: str = sys.platform, env: Optional[Dict[str, str]] = None) -> List[Tuple[str, bool]]:
    """(node_modules folder, scan nested dependencies?) pairs."""
    e = _env(env)
    win = platform.startswith("win")
    if win:
        pats = [r"{APPDATA}\npm\node_modules", r"{APPDATA}\nvm\v*\node_modules",
                r"{LOCALAPPDATA}\nvm\v*\node_modules", r"{PROGRAMFILES}\nodejs\node_modules"]
    else:
        pats = ["/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules",
                "{HOME}/.npm-global/lib/node_modules", "{HOME}/.nvm/versions/node/*/lib/node_modules",
                "{HOME}/.local/share/fnm/node-versions/*/installation/lib/node_modules",
                "{HOME}/.volta/tools/image/packages/*/lib/node_modules"]
    dirs = _expand(pats, e)
    # wherever `node` on PATH lives (/opt/node22, a custom prefix), and npm's configured prefix
    import shutil

    prefixes = [e.get("NPM_CONFIG_PREFIX", "")]
    node = shutil.which("node", path=e.get("PATH"))
    if node:
        bindir = os.path.dirname(os.path.realpath(node))
        prefixes.append(bindir if win else os.path.dirname(bindir))
    for pre in filter(None, prefixes):
        nm = os.path.join(pre, "node_modules") if win else os.path.join(pre, "lib", "node_modules")
        if os.path.isdir(nm) and nm not in dirs:
            dirs.append(nm)
    return [(d, True) for d in dirs]


# npm and corepack ship with Node.js and are updated with it: list them, but
# not the hundreds of dependencies bundled inside them.
_BUNDLED_WITH_NODE = {"npm", "corepack"}


def _read_metadata(path: str) -> Tuple[str, str]:
    name = version = ""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    break                      # end of headers
                if line.startswith("Name:") and not name:
                    name = line[5:].strip()
                elif line.startswith("Version:") and not version:
                    version = line[8:].strip()
    except OSError:
        pass
    return name, version


def python_packages(site_dir: str) -> List[App]:
    apps = []
    try:
        entries = sorted(os.listdir(site_dir))
    except OSError:
        return apps
    for entry in entries:
        full = os.path.join(site_dir, entry)
        if entry.endswith(".dist-info"):
            name, version = _read_metadata(os.path.join(full, "METADATA"))
        elif entry.endswith(".egg-info"):
            meta = os.path.join(full, "PKG-INFO") if os.path.isdir(full) else full
            name, version = _read_metadata(meta)
        else:
            continue
        if not name or not version:
            m = re.match(r"(.+?)-(\d[^-]*?)(-py.*)?\.(dist|egg)-info$", entry)
            if not m:
                continue
            name, version = name or m.group(1), version or m.group(2)
        apps.append(App(name=canonical_pypi(name), version=version, source="pypi",
                        identifier=canonical_pypi(name), location=site_dir, ecosystem=PYPI))
    return apps


def _is_link(path: str) -> bool:
    isjunction = getattr(os.path, "isjunction", lambda p: False)
    return os.path.islink(path) or isjunction(path)


def _package_dirs(node_modules: str) -> Iterator[str]:
    try:
        entries = sorted(os.listdir(node_modules))
    except OSError:
        return
    for entry in entries:
        if entry.startswith("."):
            continue
        full = os.path.join(node_modules, entry)
        if entry.startswith("@"):
            try:
                for sub in sorted(os.listdir(full)):
                    yield os.path.join(full, sub)
            except OSError:
                continue
        else:
            yield full


def npm_packages(root: str, nested: bool = True, limit: int = 20000) -> List[App]:
    """Packages under a global node_modules folder; nested dependencies are
    attributed to the global tool that ships them."""
    apps: List[App] = []
    stack = [(root, "")]
    while stack and len(apps) < limit:
        folder, top = stack.pop()
        for pkg in _package_dirs(folder):
            if _is_link(pkg):          # `npm link` targets live in source trees
                continue
            try:
                with open(os.path.join(pkg, "package.json"), encoding="utf-8") as fh:
                    meta = json.load(fh)
            except (OSError, ValueError):
                continue
            name, version = str(meta.get("name") or ""), str(meta.get("version") or "")
            if not name or not version:
                continue
            owner = top or name
            apps.append(App(name=name, version=version, source="npm", identifier=name,
                            location=f"{root} ({owner})" if owner != name else root, ecosystem=NPM))
            if nested and not (not top and name in _BUNDLED_WITH_NODE):
                child = os.path.join(pkg, "node_modules")
                if os.path.isdir(child):
                    stack.append((child, owner))
    return apps


def collect(platform: str = sys.platform, env: Optional[Dict[str, str]] = None) -> List[App]:
    apps: List[App] = []
    for d in python_site_dirs(platform, env):
        apps += python_packages(d)
    for root, nested in npm_roots(platform, env):
        apps += npm_packages(root, nested)
    log.debug("Found %d pip/npm packages (before de-duplication)", len(apps))
    return apps
