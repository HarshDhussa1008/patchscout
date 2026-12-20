import copy
import json
import os
import tempfile
import unittest

from patchscout import report
from patchscout.config import DEFAULTS
from patchscout.inventory import dedupe, langpkgs
from patchscout.models import App
from patchscout.scanner import scan

from tests.fake_index import fake_index
from tests.fakes import FakeHttp


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


class CollectTests(unittest.TestCase):
    def test_python_site_packages(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "Requests-2.31.0.dist-info", "METADATA"),
                  "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n\nName: not-this\n")
            write(os.path.join(d, "PyYAML-6.0.1.dist-info", "METADATA"), "Name: PyYAML\nVersion: 6.0.1\n")
            write(os.path.join(d, "six-1.16.0-py3.11.egg-info", "PKG-INFO"), "Name: six\nVersion: 1.16.0\n")
            write(os.path.join(d, "broken_pkg-0.3.dist-info", "RECORD"), "")       # no METADATA: use folder name
            write(os.path.join(d, "requests", "__init__.py"), "")
            apps = langpkgs.python_packages(d)
        self.assertEqual(sorted((a.name, a.version, a.ecosystem) for a in apps),
                         [("broken-pkg", "0.3", "PyPI"), ("pyyaml", "6.0.1", "PyPI"),
                          ("requests", "2.31.0", "PyPI"), ("six", "1.16.0", "PyPI")])

    def test_npm_global_tree(self):
        with tempfile.TemporaryDirectory() as root:
            pj = lambda name, ver: json.dumps({"name": name, "version": ver})
            write(os.path.join(root, "@angular", "cli", "package.json"), pj("@angular/cli", "17.0.0"))
            write(os.path.join(root, "@angular", "cli", "node_modules", "semver", "package.json"), pj("semver", "7.5.1"))
            write(os.path.join(root, "@angular", "cli", "node_modules", "semver", "node_modules", "lru-cache", "package.json"),
                  pj("lru-cache", "6.0.0"))
            write(os.path.join(root, "npm", "package.json"), pj("npm", "10.9.0"))
            write(os.path.join(root, "npm", "node_modules", "ip", "package.json"), pj("ip", "2.0.0"))  # bundled with Node
            write(os.path.join(root, ".bin", "x"), "")
            write(os.path.join(root, "nopkg", "index.js"), "")
            apps = langpkgs.npm_packages(root)
        got = sorted((a.name, a.version, a.location.replace(root, "ROOT")) for a in apps)
        self.assertEqual(got, [("@angular/cli", "17.0.0", "ROOT"), ("lru-cache", "6.0.0", "ROOT (@angular/cli)"),
                               ("npm", "10.9.0", "ROOT"), ("semver", "7.5.1", "ROOT (@angular/cli)")])
        self.assertTrue(all(a.source == "npm" and a.ecosystem == "npm" for a in apps))

    def test_locations(self):
        with tempfile.TemporaryDirectory() as home:
            site = os.path.join(home, ".local", "lib", "python3.12", "site-packages")
            os.makedirs(site)
            nvm = os.path.join(home, ".nvm", "versions", "node", "v20.11.0", "lib", "node_modules")
            os.makedirs(nvm)
            env = {"HOME": home, "PATH": ""}
            dirs = langpkgs.python_site_dirs("linux", env, include_running=False)
            self.assertEqual(dirs[0], os.path.normpath(site))
            self.assertFalse(any(d.startswith("/usr/lib/") for d in dirs))
            self.assertIn((os.path.normpath(nvm), True), langpkgs.npm_roots("linux", env))

    def test_dedupe_keeps_ecosystems_apart(self):
        apps = [App("requests", "2.31.0", source="pypi", ecosystem="PyPI"),
                App("requests", "2.31.0", source="pypi", ecosystem="PyPI", location="other"),
                App("requests", "2.31.0", source="npm", ecosystem="npm")]
        self.assertEqual(len(dedupe(apps)), 2)


class ScanTests(unittest.TestCase):
    def test_osv_for_language_packages(self):
        def batch(url, params, body):
            res = []
            for q in body["queries"]:
                pkg = q["package"]
                if (pkg["name"], pkg["ecosystem"]) == ("urllib3", "PyPI") and q["version"].startswith("1."):
                    res.append({"vulns": [{"id": "GHSA-aaaa"}, {"id": "GHSA-bbbb"}]})
                elif (pkg["name"], pkg["ecosystem"]) == ("lodash", "npm"):
                    res.append({"vulns": [{"id": "GHSA-cccc"}]})
                else:
                    res.append({})
            return {"results": res}

        def detail(pkg, fixed, score="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"):
            return {"summary": "x", "severity": [{"type": "CVSS_V3", "score": score}],
                    "affected": [{"package": {"name": pkg, "ecosystem": "PyPI"},
                                  "ranges": [{"type": "ECOSYSTEM",
                                              "events": [{"introduced": "0"}] + [{"fixed": f} for f in fixed]}]}]}

        http = FakeHttp([
            (r"querybatch", batch),
            (r"vulns/GHSA-aaaa", detail("urllib3", ["1.26.18", "2.0.7"])),
            (r"vulns/GHSA-bbbb", detail("urllib3", ["1.26.19"])),
            (r"vulns/GHSA-cccc", detail("lodash", ["4.17.21"])),
        ])
        cfg = copy.deepcopy(DEFAULTS)
        cfg["general"]["cache_file"] = ""
        cfg["sources"]["nvd"] = cfg["sources"]["releases"] = False
        apps = [App("urllib3", "1.26.5", source="pypi", identifier="urllib3", ecosystem="PyPI",
                    location=r"C:\Users\me\pipx\venvs\httpie\Lib\site-packages"),
                App("urllib3", "1.26.4", source="pypi", identifier="urllib3", ecosystem="PyPI",
                    location=r"C:\Users\me\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages"),
                App("urllib3", "2.8.0", source="pypi", identifier="urllib3", ecosystem="PyPI", location="/x/fixed"),
                App("lodash", "4.17.15", source="npm", identifier="lodash", ecosystem="npm"),
                App("six", "1.16.0", source="pypi", identifier="six", ecosystem="PyPI")]
        r = scan(cfg, apps=apps, http=http, index=fake_index())
        by = {f.app.name: f for f in r.findings if f.app.version != "2.8.0"}
        self.assertEqual(len(by["urllib3"].vulns), 2)
        self.assertEqual(by["urllib3"].latest.latest_version, "1.26.19")   # fixes both, same line first
        self.assertEqual(by["lodash"].latest.latest_version, "4.17.21")
        self.assertEqual((by["six"].vulns, by["six"].latest, by["six"].assessed), ([], None, True))
        self.assertFalse(any("cves/2.0" in c[1] for c in http.calls))      # no NVD lookups for libraries
        s = report.summarize(r, "LOW", 10)
        self.assertEqual(s["risky_apps"], [])
        rows = {x["name"]: x for x in s["risky_packages"]}
        self.assertEqual(set(rows), {"urllib3 (PyPI)", "lodash (npm)"})     # one row for both urllib3 copies
        self.assertEqual(rows["urllib3 (PyPI)"]["version"], "1.26.4, 1.26.5")
        self.assertEqual(rows["urllib3 (PyPI)"]["total"], 2)                 # advisories counted once
        self.assertEqual(rows["urllib3 (PyPI)"]["where"], "Python 3.14, pipx httpie")
        self.assertEqual((s["apps_scanned"], s["packages_scanned"], s["packages_with_vulns"], s["outdated_count"]), (0, 3, 2, 0))
        self.assertNotIn("2.8.0", rows["urllib3 (PyPI)"]["version"])         # the fixed copy is not listed
        self.assertEqual(s["not_assessed_count"], 0)
        md = report.to_markdown(s)
        self.assertIn("## Vulnerable pip/npm packages (2 of 2)", md)
        self.assertIn("2 vulnerable pip/npm packages", report.headline(s))
        self.assertIn("urllib3 (PyPI)", report.to_html(s))
        self.assertIn("urllib3 (PyPI)", json.dumps(report.to_teams_card(s)))

    def test_where_label(self):
        self.assertEqual(report.where_label(
            r"C:\Users\me\AppData\Roaming\Python\Python311\site-packages | /home/me/.local/share/uv/tools/litellm/lib/python3.13/site-packages"
            " | C:\\Users\\me\\AppData\\Roaming\\npm\\node_modules (@angular/cli) | /opt/node22/lib/node_modules"),
            "Python 3.11 (user), uv tool litellm, npm -g @angular/cli +1 more")
