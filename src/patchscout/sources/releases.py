"""Latest-release lookups.

  * Homebrew cask / formula JSON API (formulae.brew.sh): good, fast data for
    most desktop apps on every OS, not only macOS.
  * Repology (repology.org): aggregates 300+ package repositories; we take
    the version Repology marks "newest".
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Optional

from patchscout import version as ver
from patchscout.catalog import CatalogEntry
from patchscout.http import HttpClient
from patchscout.models import App, Release

CASK_URL = "https://formulae.brew.sh/api/cask/{}.json"
FORMULA_URL = "https://formulae.brew.sh/api/formula/{}.json"
REPOLOGY_URL = "https://repology.org/api/v1/project/{}"


def slug(name: str) -> str:
    s = re.sub(r"\(.*?\)", "", name.lower())
    s = re.sub(r"\b(x64|x86|64-bit|32-bit)\b", "", s)
    s = re.sub(r"\b\d+(\.\d+)+\b", "", s)            # embedded versions
    s = re.sub(r"[^a-z0-9+]+", "-", s).strip("-")
    return s


class ReleaseSource:
    TTL = 86400

    def __init__(self, http: HttpClient, heuristic: bool = True):
        self.http = http
        self.heuristic = heuristic
        http.set_min_interval("repology.org", 1.1)

    def cask(self, token: str) -> Optional[Release]:
        d = self.http.get_json(CASK_URL.format(token), ttl=self.TTL, allow_404=True)
        if not d or not d.get("version") or d.get("version") == "latest":
            return None
        return Release(ver.clean(d["version"]), "homebrew-cask", d.get("homepage") or "")

    def formula(self, name: str) -> Optional[Release]:
        d = self.http.get_json(FORMULA_URL.format(name), ttl=self.TTL, allow_404=True)
        stable = ((d or {}).get("versions") or {}).get("stable")
        if not stable:
            return None
        return Release(stable, "homebrew-formula", d.get("homepage") or "")

    def repology(self, project: str) -> Optional[Release]:
        d = self.http.get_json(REPOLOGY_URL.format(project), ttl=self.TTL, allow_404=True)
        if not d:
            return None
        newest = [p.get("version") for p in d if p.get("status") == "newest" and p.get("version")]
        if not newest:
            return None
        version = Counter(newest).most_common(1)[0][0]
        return Release(version, "repology", f"https://repology.org/project/{project}/versions")

    def latest(self, app: App, entry: Optional[CatalogEntry]) -> Optional[Release]:
        if entry:
            if entry.cask and (rel := self.cask(entry.cask)):
                return rel
            if entry.formula and (rel := self.formula(entry.formula)):
                return rel
            if entry.repology and (rel := self.repology(entry.repology)):
                return rel
            return None
        if app.source == "brew":
            return self.formula(app.name)
        if app.source == "brew-cask":
            return self.cask(app.name)
        if not self.heuristic:
            return None
        s = slug(app.name)
        if not s or len(s) < 3:
            return None
        return self.cask(s) or self.repology(s)
