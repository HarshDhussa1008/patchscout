#!/usr/bin/env python3
"""Build PatchScout's software identity index.

The index maps what installers leave on a machine to a canonical product:

  winget  (Windows): the Apps & features DisplayName / Publisher / ProductCode
          that each winget-pkgs manifest declares -> winget PackageIdentifier
  casks   (macOS):   .app bundle names and bundle IDs that each Homebrew cask
          installs -> cask token

Both are community-maintained, open datasets. Laptops never read them raw
(winget-pkgs is ~850k files, cask.json ~20 MB); they download this compact,
gzipped index instead (~2 MB), rebuilt weekly by CI.

Build-time requirement only: PyYAML (pip install pyyaml).

Usage:
  git clone --depth 1 https://github.com/microsoft/winget-pkgs
  curl -o cask.json https://formulae.brew.sh/api/cask.json
  python tools/build_identity_index.py --winget winget-pkgs --casks cask.json \
      --out src/patchscout/data/identity-index.json.gz
"""

from __future__ import annotations

import argparse
import collections
import gzip
import json
import os
import re
import sys
from datetime import datetime, timezone
from functools import cmp_to_key

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from patchscout.version import compare  # noqa: E402

try:
    Loader = yaml.CSafeLoader
except AttributeError:  # pragma: no cover
    Loader = yaml.SafeLoader

VERSIONS_PER_PACKAGE = 3          # ProductCodes change per MSI version
_BUNDLE_PREF = re.compile(r"Preferences/([A-Za-z0-9][\w.-]+\.[\w.-]+)\.plist$")
_BUNDLE_ID = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9_-]+){2,}$")


def _load(path: str):
    with open(path, encoding="utf-8-sig") as fh:
        try:
            return yaml.load(fh, Loader=Loader) or {}
        except yaml.YAMLError:
            return {}


def _family_names(doc: dict):
    """MSIX PackageFamilyNames ("Claude_pzs8sxrjxfjjc") from an installer manifest."""
    names = set()
    if doc.get("PackageFamilyName"):
        names.add(str(doc["PackageFamilyName"]))
    for inst in doc.get("Installers") or []:
        if inst.get("PackageFamilyName"):
            names.add(str(inst["PackageFamilyName"]))
    return names


def _arp_entries(doc: dict):
    """AppsAndFeaturesEntries + ProductCodes from an installer/singleton manifest."""
    entries, codes = [], set()
    if doc.get("ProductCode"):
        codes.add(str(doc["ProductCode"]))
    entries += doc.get("AppsAndFeaturesEntries") or []
    for inst in doc.get("Installers") or []:
        if inst.get("ProductCode"):
            codes.add(str(inst["ProductCode"]))
        entries += inst.get("AppsAndFeaturesEntries") or []
    for e in entries:
        if e.get("ProductCode"):
            codes.add(str(e["ProductCode"]))
    return entries, codes


def build_winget(root: str):
    manifests = os.path.join(root, "manifests")
    # package dir -> version -> [files]
    tree = collections.defaultdict(lambda: collections.defaultdict(list))
    for dirpath, _dirs, files in os.walk(manifests):
        yamls = [f for f in files if f.endswith(".yaml")]
        if not yamls:
            continue
        pkg_dir, version = os.path.split(dirpath)
        tree[pkg_dir][version] += [os.path.join(dirpath, f) for f in yamls]

    out = []
    family_names = {}
    for pkg_dir, versions in tree.items():
        order = sorted(versions, key=cmp_to_key(compare), reverse=True)
        pkg_id = name = publisher = ""
        latest = order[0]
        latest_dv = ""
        display_names, display_pubs, codes = set(), set(), set()
        fallback_name = fallback_pub = ""
        pfns = set()
        for i, v in enumerate(order[:VERSIONS_PER_PACKAGE]):
            for path in versions[v]:
                doc = _load(path)
                kind = doc.get("ManifestType", "")
                pkg_id = pkg_id or str(doc.get("PackageIdentifier") or "")
                if i == 0 and kind in ("defaultLocale", "singleton"):
                    name = str(doc.get("PackageName") or "")
                    publisher = str(doc.get("Publisher") or "")
                elif i == 0 and kind == "locale" and doc.get("PackageName") and not fallback_name:
                    fallback_name = str(doc["PackageName"])
                    fallback_pub = str(doc.get("Publisher") or "")
                if kind not in ("installer", "singleton"):
                    continue
                entries, c = _arp_entries(doc)
                codes |= c
                for fam in _family_names(doc):
                    pfns.add(fam)
                for e in entries:
                    if e.get("DisplayName"):
                        display_names.add(str(e["DisplayName"]))
                    if e.get("Publisher"):
                        display_pubs.add(str(e["Publisher"]))
                    if i == 0 and e.get("DisplayVersion") and not latest_dv:
                        latest_dv = str(e["DisplayVersion"])
        if not name:
            name, publisher = fallback_name, fallback_pub
        if pkg_id and name:
            for fam in pfns:
                family_names.setdefault(fam.lower(), pkg_id)
        if not pkg_id or not name:
            continue
        out.append([
            pkg_id, name, publisher, latest, latest_dv,
            sorted(display_names - {name}), sorted(display_pubs - {publisher}),
            sorted(codes, key=str.lower),
        ])
    out.sort(key=lambda r: r[0].lower())
    return out, dict(sorted(family_names.items()))


def build_casks(path: str):
    with open(path, encoding="utf-8") as fh:
        casks = json.load(fh)
    out = []
    for c in casks:
        if c.get("deprecated") or c.get("disabled"):
            continue
        apps, bundle_ids = set(), set()
        for art in c.get("artifacts") or []:
            for app in art.get("app") or []:
                if isinstance(app, str) and app.endswith(".app"):
                    apps.add(os.path.basename(app)[:-4])
            for key in ("uninstall", "zap"):
                for step in art.get(key) or []:
                    if not isinstance(step, dict):
                        continue
                    for q in _as_list(step.get("quit")) + _as_list(step.get("signal")):
                        if isinstance(q, str) and _BUNDLE_ID.match(q):
                            bundle_ids.add(q)
                    for t in _as_list(step.get("trash")):
                        m = _BUNDLE_PREF.search(t) if isinstance(t, str) else None
                        if m and "*" not in m.group(1):
                            bundle_ids.add(m.group(1))
        version = str(c.get("version") or "")
        out.append([
            c["token"], (c.get("name") or [c["token"]])[0],
            "" if version == "latest" else version.split(",")[0],
            sorted(apps), sorted(bundle_ids),
        ])
    return out


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, list):
        out = []
        for x in v:
            out += x if isinstance(x, list) else [x]
        return out
    return [v]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--winget", help="path to a winget-pkgs checkout")
    ap.add_argument("--casks", help="path to Homebrew cask.json")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    index = {
        "schema": 1,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "winget_fields": ["id", "name", "publisher", "latest", "latest_display_version",
                          "display_names", "display_publishers", "product_codes"],
        "cask_fields": ["token", "name", "latest", "apps", "bundle_ids"],
        "winget": [],
        # separate key so older agents, which unpack winget rows by position, keep working
        "winget_family_names": {},
        "casks": build_casks(args.casks) if args.casks else [],
    }
    if args.winget:
        index["winget"], index["winget_family_names"] = build_winget(args.winget)
    raw = json.dumps(index, separators=(",", ":"), ensure_ascii=False).encode()
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with gzip.open(args.out, "wb", compresslevel=9) as fh:
        fh.write(raw)
    print(f"winget packages: {len(index['winget'])} ({len(index['winget_family_names'])} MSIX family names), casks: {len(index['casks'])}, "
          f"{len(raw)/1e6:.1f} MB raw, {os.path.getsize(args.out)/1e6:.2f} MB gzipped -> {args.out}")


if __name__ == "__main__":
    main()
