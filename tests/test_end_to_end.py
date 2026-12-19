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
