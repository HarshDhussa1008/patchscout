import copy
import json
import os
import tempfile
import unittest

from patchscout import report
from patchscout.config import DEFAULTS
from patchscout.models import App
from patchscout.notify.email import build_message
from patchscout.scanner import scan

from tests.fake_index import fake_index
from tests.fakes import FakeHttp, nvd_cve


def fake_http():
    def cves(url, params, body):
        if params["virtualMatchString"].endswith(":google:chrome") or ":google:chrome:" in params["virtualMatchString"]:
            return {"totalResults": 1, "vulnerabilities": [
                nvd_cve("CVE-2026-1111", "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "CRITICAL", 9.6,
                        kev=True, versionEndExcluding="131.0")]}
        return {"totalResults": 0, "vulnerabilities": []}

    return FakeHttp([
        (r"cves/2\.0", cves),
        (r"cpes/2\.0", {"products": []}),
        (r"cask/google-chrome\.json", {"version": "131.0.6778.205"}),
        (r"cask/slack\.json", {"version": "4.41.105"}),
    ])


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.cfg = copy.deepcopy(DEFAULTS)
        self.cfg["general"]["cache_file"] = ""
        self.cfg["sources"]["nvd_api_key"] = "test"
        self.apps = [
            App("Google Chrome", "120.0.6099.130", "Google LLC", "windows-registry"),
            App("Slack", "4.41.105", source="macos-app", identifier="com.tinyspeck.slackmacgap"),
            App("Internal Tool", "1.0", source="windows-registry"),
        ]

    def test_scan_summary_and_outputs(self):
        result = scan(self.cfg, apps=self.apps, http=fake_http(), progress=lambda m: None, index=fake_index())
        by_name = {f.app.name: f for f in result.findings}
        chrome = by_name["Google Chrome"]
        self.assertEqual([v.id for v in chrome.vulns], ["CVE-2026-1111"])
        self.assertTrue(chrome.outdated)
        self.assertEqual(chrome.match_confidence, "catalog")
        self.assertFalse(by_name["Slack"].outdated)
        self.assertEqual(by_name["Internal Tool"].vulns, [])
        self.assertFalse(by_name["Internal Tool"].assessed)          # unidentified: not guessed
        self.assertEqual((chrome.identity_id, chrome.identity_method), ("Google.Chrome", "display-name"))
        self.assertEqual(by_name["Slack"].identity_method, "bundle-id")

        s = report.summarize(result)
        self.assertEqual((s["apps_with_vulns"], s["known_exploited"], s["outdated_count"]), (1, 1, 1))
        self.assertEqual(s["severity_counts"]["CRITICAL"], 1)
        self.assertIn("Google Chrome", report.to_markdown(s))
        self.assertEqual(s["not_assessed_apps"], ["Internal Tool"])
        self.assertEqual(report._unique_names(["TallyPrime", "b", "TallyPrime"]), ["b", "TallyPrime (2 installs)"])
        self.assertIn("Not assessed (1)", report.to_markdown(s))
        self.assertIn("CVE-2026-1111", report.to_html(s))

        card = report.to_teams_card(s)
        content = card["attachments"][0]["content"]
        self.assertEqual(content["type"], "AdaptiveCard")
        self.assertLess(len(json.dumps(card)), 28_000)          # Teams card size limit

        with tempfile.TemporaryDirectory() as d:
            files = report.write_reports(result, s, d)
            self.assertTrue(all(os.path.exists(p) for p in files.values()))
            with open(files["csv"]) as fh:
                self.assertIn("CVE-2026-1111", fh.read())

        mail_cfg = dict(self.cfg["notify"]["email"], to=["sec@example.com"], **{"from": "bot@example.com"})
        msg = build_message(s, mail_cfg)
        self.assertIn("1 critical", msg["Subject"])

    def test_identified_app_gets_heuristic_cpe_from_canonical_name(self):
        seen = []

        def cpes(url, params, body):
            seen.append(params["keywordSearch"])
            return {"products": [{"cpe": {"cpeName": "cpe:2.3:a:acme:widget_studio:2.0:*:*:*:*:*:*:*"}}]}

        http = FakeHttp([(r"cpes/2\.0", cpes), (r"cves/2\.0", {"totalResults": 0, "vulnerabilities": []})])
        # raw ARP name is messy; the canonical winget name is used for the CPE search
        apps = [App("WidgetStudio Setup v2 (64bit)", "2.1", "Acme Inc.", "windows-registry", identifier="HKLM\\Acme.WidgetStudio")]
        apps[0].name = "Widget Studio"   # display-name match
        result = scan(self.cfg, apps=apps, http=http, progress=lambda m: None, index=fake_index())
        f = result.findings[0]
        self.assertEqual((f.identity_id, f.cpe, f.match_confidence), ("Acme.WidgetStudio", "acme:widget_studio", "heuristic"))
        self.assertTrue(f.outdated)
        self.assertEqual(seen, ["studio widget"])

    def test_stale_latest_is_corrected_by_nvd_fix_data(self):
        cve = nvd_cve("CVE-2026-0042", "cpe:2.3:a:foxit:pdf_reader:*:*:*:*:*:*:*:*", "HIGH", 7.8,
                      versionEndIncluding="2026.2.0.39747")
        http = FakeHttp([(r"cves/2\.0", {"totalResults": 1, "vulnerabilities": [cve]})])
        stale = {"winget": [["Foxit.FoxitReader", "Foxit PDF Reader", "Foxit", "2025.2.0.33046", "", [], [], []]], "casks": []}
        from patchscout.identity import IdentityIndex
        apps = [App("Foxit PDF Reader", "2025.2.0.33046", "Foxit", "windows-registry", identifier="HKLM\\x")]
        f = scan(self.cfg, apps=apps, http=http, progress=lambda m: None, index=IdentityIndex(stale)).findings[0]
        self.assertEqual((f.latest.latest_version, f.latest.source, f.outdated), ("2026.2.0.39747", "nvd-fix-data", True))
        from patchscout.models import ScanResult, HostInfo
        r = ScanResult(HostInfo("h", "Windows", "11", "AMD64"), "", "", [f])
        self.assertIn("NVD fixed version (newer releases may exist)", report.to_markdown(report.summarize(r)))

    def test_python_versions_are_decoded(self):
        seen = []

        def cves(url, params, body):
            seen.append(1)
            return {"totalResults": 1, "vulnerabilities": [
                nvd_cve("CVE-2026-0101", "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", versionStartIncluding="3.14.0",
                        versionEndExcluding="3.14.5")]}

        http = FakeHttp([(r"cves/2\.0", cves)])
        apps = [App("Python 3.14.6", "3.14-64", "Python Software Foundation", "windows-registry", identifier="HKLM\\a"),
                App("Python 3.14.6 (64-bit)", "3.14.6150.0", "Python Software Foundation", "windows-registry", identifier="HKLM\\b")]
        for f in scan(self.cfg, apps=apps, http=http, progress=lambda m: None, index=fake_index()).findings:
            self.assertEqual(f.version_used, "3.14.6")
            self.assertEqual(f.vulns, [])      # fixed in 3.14.5: 3.14.6 is not affected

    def test_known_untracked_products_are_not_guessed(self):
        http = FakeHttp([(r"cpes/2\.0", {"products": [{"cpe": {"cpeName": "cpe:2.3:a:python:python:3.0:*:*:*:*:*:*:*"}}]})])
        apps = [App("Python Launcher", "3.14.6150.0", "Python Software Foundation", "windows-registry", identifier="HKLM\\l")]
        f = scan(self.cfg, apps=apps, http=http, progress=lambda m: None, index=fake_index()).findings[0]
        self.assertEqual((f.cpe, f.vulns, f.assessed), ("", [], False))

    def test_fix_on_another_version_line_is_not_the_latest(self):
        from patchscout.identity import IdentityIndex
        idx = IdentityIndex({"winget": [["Python.Python.3.11", "Python 3.11", "Python Software Foundation", "3.11.9", "3.11.9150.0", [], [], []]], "casks": []})
        cve = nvd_cve("CVE-2026-0102", "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", versionEndExcluding="3.13.14")
        http = FakeHttp([(r"cves/2\.0", {"totalResults": 1, "vulnerabilities": [cve]})])
        apps = [App("Python 3.11.9 (64-bit)", "3.11.9150.0", "Python Software Foundation", "windows-registry", identifier="HKLM\\p")]
        f = scan(self.cfg, apps=apps, http=http, progress=lambda m: None, index=idx).findings[0]
        self.assertEqual((f.latest.latest_version, f.outdated, len(f.vulns)), ("3.11.9", False, 1))

    def test_min_severity_hides_low(self):
        result = scan(self.cfg, apps=self.apps, http=fake_http(), progress=lambda m: None, index=fake_index())
        for f in result.findings:
            for v in f.vulns:
                v.severity, v.known_exploited = "LOW", False
        self.assertEqual(report.summarize(result, min_severity="HIGH")["apps_with_vulns"], 0)

    def test_offline(self):
        result = scan(self.cfg, offline=True, apps=self.apps, progress=lambda m: None, index=fake_index())
        self.assertEqual(len(result.findings), 3)
        self.assertEqual(result.sources_used, [])


if __name__ == "__main__":
    unittest.main()
