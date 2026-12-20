"""Resolve an installed app to a canonical product identity.

Instead of guessing from free-text display names, resolution uses strong
identifiers first and checks them against community-maintained data
(see tools/build_identity_index.py):

  Windows: ARP ProductCode (the Uninstall registry key name)  -> winget package
           normalised DisplayName + Publisher               -> winget package
  macOS:   bundle ID (CFBundleIdentifier)                    -> Homebrew cask
           .app bundle name                                  -> Homebrew cask
  Homebrew: the cask token / formula name itself

An app that matches nothing is reported as "not assessed" rather than guessed.
"""

from __future__ import annotations

import gzip
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from typing import Dict, List, Optional

from patchscout.models import App
from patchscout.version import numeric_parts

log = logging.getLogger("patchscout")

BUNDLED_INDEX = os.path.join(os.path.dirname(__file__), "data", "identity-index.json.gz")

_ARCH = r"x64|x86|x86_64|amd64|arm64|aarch64|win64|win32|64-bit|32-bit|64 bit|32 bit|64bit|32bit"
_NOISE = re.compile(rf"\b({_ARCH}|[a-z]{{2}}-[a-z]{{2}}|version|edition)\b")
_CORP = {"inc", "llc", "ltd", "gmbh", "corp", "corporation", "co", "limited", "software",
         "technologies", "foundation", "the", "team", "project", "ag", "sa", "bv", "srl", "s", "a"}


def normalize_name(name: str) -> str:
    """'7-Zip 23.01 (x64)' -> '7 zip'; 'Microsoft Visual Studio Code (User)' -> 'microsoft visual studio code'."""
    s = name.lower()
    s = re.sub(r"\(.*?\)|\[.*?\]", " ", s)
    s = re.sub(r"\bv?\d+(\.\d+)+\w*\b", " ", s)          # embedded versions
    s = _NOISE.sub(" ", s)
    s = re.sub(r"[^a-z0-9+#]+", " ", s)
    return " ".join(s.split())


def publisher_tokens(publisher: str) -> set:
    toks = set(re.split(r"[^a-z0-9]+", publisher.lower()))
    return {t for t in toks if len(t) > 1 and t not in _CORP}


@dataclass
class Identity:
    source: str          # "winget" | "homebrew-cask" | "homebrew-formula"
    id: str              # PackageIdentifier / cask token
    name: str            # canonical product name
    publisher: str = ""
    latest: str = ""     # latest version known to the index
    method: str = ""     # product-code | package-family | bundle-id | app-name | display-name | brew


class IdentityIndex:
    def __init__(self, data: dict):
        self.generated = data.get("generated", "")
        self.winget: Dict[str, list] = {}
        self._by_code: Dict[str, List[str]] = {}
        self._by_name: Dict[str, List[str]] = {}
        for row in data.get("winget", []):
            pid, name, pub, latest, latest_dv, dnames, dpubs, codes = row
            self.winget[pid] = row
            for code in codes:
                self._by_code.setdefault(code.lower(), []).append(pid)
            for n in {name, *dnames}:
                key = normalize_name(n)
                # "Java(TM) SE Development Kit 21" is also findable as
                # "java se development kit"; version affinity then picks 21.
                for k in {key, re.sub(r"\s+\d+$", "", key)}:
                    if k:
                        self._by_name.setdefault(k, []).append(pid)
        # MSIX PackageFamilyName (lower-case) -> winget id
        self._by_family: Dict[str, str] = {
            k.lower(): v for k, v in (data.get("winget_family_names") or {}).items() if v in self.winget
        }
        self.casks: Dict[str, list] = {}
        self._by_bundle: Dict[str, List[str]] = {}
        self._by_app: Dict[str, List[str]] = {}
        for row in data.get("casks", []):
            token, name, latest, apps, bundle_ids = row
            self.casks[token] = row
            for b in bundle_ids:
                self._by_bundle.setdefault(b.lower(), []).append(token)
            for a in apps:
                self._by_app.setdefault(a.lower(), []).append(token)

    # ---------------------------------------------------------- loading
    @classmethod
    def load(cls, path: str = BUNDLED_INDEX) -> Optional["IdentityIndex"]:
        try:
            with gzip.open(path, "rb") as fh:
                return cls(json.loads(fh.read()))
        except (OSError, ValueError) as e:
            log.warning("Could not read identity index %s: %s", path, e)
            return None

    # ------------------------------------------------------- resolution
    def _winget_identity(self, pid: str, method: str) -> Identity:
        _, name, pub, latest, latest_dv, *_ = self.winget[pid]
        # Prefer the version as Apps & features shows it, so it compares
        # like-for-like with the installed DisplayVersion.
        return Identity("winget", pid, name, pub, latest_dv or latest, method)

    def _cask_identity(self, token: str, method: str) -> Identity:
        _, name, latest, _apps, _b = self.casks[token]
        return Identity("homebrew-cask", token, name, "", latest, method)

    def _pick_winget(self, candidates: List[str], app: App) -> Optional[str]:
        """Choose among packages sharing a name/code; require publisher
        agreement when both sides name one."""
        cands = list(dict.fromkeys(candidates))
        app_pub = publisher_tokens(app.publisher)

        def pub_overlap(pid):
            row = self.winget[pid]
            return len(app_pub & publisher_tokens(" ".join([row[2], *row[6]], )))

        if app_pub:
            scored = [(pub_overlap(p), p) for p in cands]
            best = max(s for s, _ in scored)
            if best == 0:
                return None
            cands = [p for s, p in scored if s == best]
        # Side-by-side packages (Python.Python.3.11 / 3.12, Oracle.JDK.17 / 21):
        # prefer the one whose version line matches what is installed.
        installed = numeric_parts(app.version)[:2]

        def version_affinity(pid):
            # only version-numbered packages (Python.Python.3.12, Oracle.JDK.21);
            # installer variants (.Inno, .EXE, .MSI) of one product must not win
            # just because an abandoned variant is stuck at the installed version
            if not re.search(r"\.\d+(\.\d+)?$", pid):
                return 0
            row = self.winget[pid]
            latest = numeric_parts(row[4] or row[3])
            n = 0
            for a, b in zip(installed, latest):
                if a != b:
                    break
                n += 1
            return n

        # Version-numbered packages (PostgreSQL.PostgreSQL.17, Oracle.JDK.21)
        # only count when their version line matches the installed one;
        # picking "PostgreSQL 9" for an installed 17 would be worse than nothing.
        if installed:
            numbered = [p for p in cands if re.search(r"\.\d+(\.\d+)?$", p)]
            unmatched = [p for p in numbered if version_affinity(p) == 0]
            cands = [p for p in cands if p not in unmatched]
            if not cands:
                return None
        # then the stable channel over Beta/Dev/EXE variants: fewest id segments, then shortest
        cands.sort(key=lambda p: (-version_affinity(p), p.count("."), len(p), p.lower()))
        return cands[0]

    def resolve(self, app: App) -> Optional[Identity]:
        if app.source == "brew-cask" and app.name in self.casks:
            return self._cask_identity(app.name, "brew")
        if app.source == "brew":
            return Identity("homebrew-formula", app.name, app.name, "", "", "brew")

        if app.source == "windows-appx":
            pid = self._by_family.get(app.identifier.lower())
            if pid:
                return self._winget_identity(pid, "package-family")
        if app.source in ("windows-registry", "windows-appx", "windows-file"):
            key = app.identifier.split("\\", 1)[-1].lower()
            if app.source == "windows-registry" and key in self._by_code:
                pid = self._pick_winget(self._by_code[key], App(app.name, app.version))  # code is strong: skip publisher gate
                if pid:
                    return self._winget_identity(pid, "product-code")
            norm = normalize_name(app.name)
            # "PostgreSQL 17", "PowerShell 7-x64", "AWS CLI v2": retry without a trailing major version
            for key in dict.fromkeys([norm, re.sub(r"\s+v?\d+$", "", norm)]):
                if key in self._by_name:
                    pid = self._pick_winget(self._by_name[key], app)
                    if pid:
                        return self._winget_identity(pid, "display-name")
            return None

        if app.source == "macos-app":
            if app.identifier and app.identifier.lower() in self._by_bundle:
                tokens = sorted(set(self._by_bundle[app.identifier.lower()]), key=lambda t: (t.count("@"), len(t)))
                return self._cask_identity(tokens[0], "bundle-id")
            bundle = os.path.basename(app.location or "")
            bundle = bundle[:-4] if bundle.endswith(".app") else bundle or app.name
            if bundle.lower() in self._by_app:
                tokens = sorted(set(self._by_app[bundle.lower()]), key=lambda t: (t.count("@"), len(t)))
                return self._cask_identity(tokens[0], "app-name")
        return None


def load_index(cfg: dict, http=None) -> Optional[IdentityIndex]:
    """Use a recently downloaded index if configured, else the bundled one."""
    ident = cfg.get("identity", {})
    url = ident.get("index_url") or ""
    cache_path = os.path.expanduser(ident.get("cache_path") or "")
    max_age = float(ident.get("refresh_days", 7)) * 86400
    if url and cache_path and http is not None:
        fresh = os.path.exists(cache_path) and time.time() - os.path.getmtime(cache_path) < max_age
        if not fresh:
            try:
                blob = http.get_bytes(url)
                json.loads(gzip.decompress(blob))          # validate before replacing
                os.makedirs(os.path.dirname(cache_path), exist_ok=True)
                tmp = cache_path + ".tmp"
                with open(tmp, "wb") as fh:
                    fh.write(blob)
                os.replace(tmp, cache_path)
                log.info("Updated identity index from %s", url)
            except Exception as e:
                log.warning("Identity index download failed (%s); using the local copy", e)
        if os.path.exists(cache_path):
            idx = IdentityIndex.load(cache_path)
            if idx:
                return idx
    return IdentityIndex.load(BUNDLED_INDEX)
