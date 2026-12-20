import unittest

from patchscout.catalog import lookup
from patchscout.models import App
from patchscout.sources.nvd import NvdSource, cve_affects, escape, name_tokens, newest_known_version, split_cpe
from patchscout.sources.osv import OsvSource, cvss3_base_score, ecosystem_from_os_release, severity_of
from patchscout.sources.releases import ReleaseSource, slug

from tests.fakes import FakeHttp, nvd_cve

CHROME = "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"


class NvdTests(unittest.TestCase):
    def test_cpe_helpers(self):
        self.assertEqual(split_cpe(r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.1:*")[4], r"notepad\+\+")
        self.assertEqual(escape("6.3.0 (44805)"), r"6.3.0\ \(44805\)")
        self.assertEqual(name_tokens("Mozilla Firefox (x64 en-US) 133.0"), {"mozilla", "firefox"})

    def test_version_ranges(self):
        cve = nvd_cve("CVE-1", CHROME, versionEndExcluding="120.0.6099.129")["cve"]
        self.assertTrue(cve_affects(cve, "google", "chrome", "119.0.6045.199"))
        self.assertFalse(cve_affects(cve, "google", "chrome", "120.0.6099.130"))
        self.assertFalse(cve_affects(cve, "mozilla", "firefox", "1.0"))
        exact = nvd_cve("CVE-2", "cpe:2.3:a:google:chrome:119.0.1:*:*:*:*:*:*:*")["cve"]
        self.assertTrue(cve_affects(exact, "google", "chrome", "119.0.1"))
        self.assertFalse(cve_affects(exact, "google", "chrome", "119.0.2"))
        rng = nvd_cve("CVE-3", CHROME, versionStartIncluding="100", versionEndIncluding="110")["cve"]
        self.assertTrue(cve_affects(rng, "google", "chrome", "110"))
        self.assertFalse(cve_affects(rng, "google", "chrome", "99.9"))
        vague = nvd_cve("CVE-4", "cpe:2.3:a:google:chrome:-:*:*:*:*:*:*:*")["cve"]
        self.assertFalse(cve_affects(vague, "google", "chrome", "120.0"))
        unbounded = nvd_cve("CVE-5", CHROME)["cve"]
        self.assertFalse(cve_affects(unbounded, "google", "chrome", "120.0"))

    def test_date_style_bounds_are_not_compared(self):
        # Terraform Enterprise uses "v202107-1": never matches Terraform 1.15.8
        tfe = nvd_cve("CVE-7", "cpe:2.3:a:hashicorp:terraform:*:*:*:*:*:*:*:*", versionEndExcluding="202107-1")["cve"]
        self.assertFalse(cve_affects(tfe, "hashicorp", "terraform", "1.15.8"))
        dated = nvd_cve("CVE-8", "cpe:2.3:a:ffmpeg:ffmpeg:*:*:*:*:*:*:*:*", versionEndExcluding="2025-01-13")["cve"]
        self.assertFalse(cve_affects(dated, "ffmpeg", "ffmpeg", "9.1"))
        # year-style versions on both sides still compare (Foxit 2025.x vs 2026.x)
        foxit = nvd_cve("CVE-9", "cpe:2.3:a:foxit:pdf_reader:*:*:*:*:*:*:*:*", versionEndIncluding="2026.2.0.39747")["cve"]
        self.assertTrue(cve_affects(foxit, "foxit", "pdf_reader", "2025.2.0.33046"))

    def test_newest_known_version(self):
        foxit = nvd_cve("CVE-9", "cpe:2.3:a:foxit:pdf_reader:*:*:*:*:*:*:*:*", versionEndIncluding="2026.2.0.39747")["cve"]
        self.assertEqual(newest_known_version(foxit, "foxit", "pdf_reader", "2025.2.0.33046"), "2026.2.0.39747")
        cur = nvd_cve("CVE-10", "cpe:2.3:a:ffmpeg:ffmpeg:*:*:*:*:*:*:*:*", versionEndIncluding="9.1")["cve"]
        self.assertEqual(newest_known_version(cur, "ffmpeg", "ffmpeg", "9.1"), "")   # "up to 9.1" proves nothing newer

    def test_guess_rejects_more_specific_products(self):
        data = {"products": [{"cpe": {"cpeName": "cpe:2.3:a:anthropic:claude_code:2.1.0:*:*:*:*:*:*:*"}}]}
        nvd = NvdSource(FakeHttp([(r"cpes/2\.0", data)]))
        self.assertIsNone(nvd.guess_product(App("Claude", "1.0", "Anthropic, PBC")))
        self.assertEqual(nvd.guess_product(App("Claude Code", "2.1.0", "Anthropic PBC")), ("anthropic", "claude_code"))

    def test_guess_retries_without_generic_words(self):
        def cpes(url, params, body):
            if params["keywordSearch"] == "wazuh":
                return {"products": [{"cpe": {"cpeName": "cpe:2.3:a:wazuh:wazuh:4.0:*:*:*:*:*:*:*"}}]}
            return {"products": []}          # "agent wazuh": no title has both words
        nvd = NvdSource(FakeHttp([(r"cpes/2\.0", cpes)]))
        self.assertEqual(nvd.guess_product(App("Wazuh Agent", "4.12.0", "Wazuh, Inc.")), ("wazuh", "wazuh"))

    def test_platform_specific_cves(self):
        cve = nvd_cve("CVE-6", CHROME, versionEndExcluding="152.0")["cve"]
        cve["configurations"][0]["operator"] = "AND"
        cve["configurations"][0]["nodes"].append(
            {"operator": "OR", "cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:google:android:-:*:*:*:*:*:*:*"}]})
        self.assertFalse(cve_affects(cve, "google", "chrome", "120.0", platform="windows"))
        cve["configurations"][0]["nodes"][1]["cpeMatch"].append(
            {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"})
        self.assertTrue(cve_affects(cve, "google", "chrome", "120.0", platform="windows"))
        self.assertFalse(cve_affects(cve, "google", "chrome", "120.0", platform="macos"))

    def test_vulns_for_filters_and_parses(self):
        data = {
            "totalResults": 3,
            "vulnerabilities": [
                nvd_cve("CVE-2026-0001", CHROME, "CRITICAL", 9.8, kev=True, versionEndExcluding="121.0"),
                nvd_cve("CVE-2026-0002", CHROME, versionEndExcluding="100.0"),  # already fixed
                nvd_cve("CVE-2026-0003", CHROME, "MEDIUM", 5.0, versionEndExcluding="121.0"),
            ],
        }
        http = FakeHttp([(r"cves/2\.0", data)])
        vulns = NvdSource(http).vulns_for("google", "chrome", "120.0.6099.130")
        self.assertEqual([v.id for v in vulns], ["CVE-2026-0001", "CVE-2026-0003"])
        self.assertTrue(vulns[0].known_exploited)
        self.assertEqual((vulns[0].severity, vulns[0].score), ("CRITICAL", 9.8))
        params = http.calls[0][2]
        self.assertEqual(params["virtualMatchString"], "cpe:2.3:a:google:chrome")

    def test_guess_product(self):
        data = {"products": [
            {"cpe": {"cpeName": "cpe:2.3:a:foo:foo_toolkit:1.0:*:*:*:*:*:*:*"}},
            {"cpe": {"cpeName": "cpe:2.3:a:acme:widget_studio:2.0:*:*:*:*:*:*:*"}},
            {"cpe": {"cpeName": "cpe:2.3:a:old:widget_studio:1.0:*:*:*:*:*:*:*", "deprecated": True}},
        ]}
        nvd = NvdSource(FakeHttp([(r"cpes/2\.0", data)]))
        self.assertEqual(nvd.guess_product(App("Widget Studio (x64)", "2.1", "Acme Inc.")), ("acme", "widget_studio"))
        self.assertIsNone(nvd.guess_product(App("Totally Different", "1.0")))


class OsvTests(unittest.TestCase):
    def test_ecosystem(self):
        self.assertEqual(ecosystem_from_os_release({"ID": "ubuntu", "VERSION_ID": "24.04", "VERSION": "24.04.1 LTS"}), "Ubuntu:24.04:LTS")
        self.assertEqual(ecosystem_from_os_release({"ID": "debian", "VERSION_ID": "12"}), "Debian:12")
        self.assertIsNone(ecosystem_from_os_release({"ID": "arch"}))

    def test_query(self):
        apps = [App("libssl3t64", "3.0.13-0ubuntu3.1", source="dpkg", os_package=True, source_package="openssl"),
                App("bash", "5.2", source="dpkg", os_package=True, source_package="bash")]

        def batch(url, params, body):
            self.assertEqual(body["queries"][0]["package"], {"name": "openssl", "ecosystem": "Ubuntu:24.04:LTS"})
            return {"results": [{"vulns": [{"id": "UBUNTU-CVE-2024-1"}]}, {}]}

        http = FakeHttp([
            (r"querybatch", batch),
            (r"vulns/UBUNTU-CVE-2024-1", {"id": "UBUNTU-CVE-2024-1", "summary": "openssl bug",
                                           "aliases": ["CVE-2024-1"], "database_specific": {"severity": "medium"}}),
        ])
        res = OsvSource(http, "Ubuntu:24.04:LTS").query(apps)
        self.assertEqual(list(res), [apps[0].key])
        v = res[apps[0].key][0]
        self.assertEqual((v.severity, v.aliases), ("MEDIUM", ["CVE-2024-1"]))


class SeverityTests(unittest.TestCase):
    def test_cvss3(self):
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N"), 3.4)
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8)
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertIsNone(cvss3_base_score("garbage"))

    def test_distro_priority_wins(self):
        d = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
                          {"type": "Ubuntu", "score": "medium"}]}
        self.assertEqual(severity_of(d), ("MEDIUM", 7.8))
        self.assertEqual(severity_of({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}), ("CRITICAL", 9.8))
        self.assertEqual(severity_of({}), ("UNKNOWN", None))


class ReleaseTests(unittest.TestCase):
    def test_slug(self):
        self.assertEqual(slug("Mozilla Firefox (x64 en-US)"), "mozilla-firefox")
        self.assertEqual(slug("Notepad++ 8.6.2 (64-bit)"), "notepad++")

    def test_catalog_cask(self):
        http = FakeHttp([(r"cask/google-chrome\.json", {"version": "131.0.6778.205", "homepage": "https://www.google.com/chrome/"})])
        app = App("Google Chrome", "120.0")
        rel = ReleaseSource(http).latest(app, lookup(app))
        self.assertEqual((rel.latest_version, rel.source), ("131.0.6778.205", "homebrew-cask"))

    def test_repology_fallback(self):
        http = FakeHttp([(r"repology\.org/api/v1/project/7zip", [
            {"repo": "a", "version": "24.09", "status": "newest"},
            {"repo": "b", "version": "24.09", "status": "newest"},
            {"repo": "c", "version": "23.01", "status": "outdated"},
        ])])
        app = App("7-Zip 23.01 (x64)", "23.01")
        self.assertEqual(ReleaseSource(http).latest(app, lookup(app)).latest_version, "24.09")

    def test_unknown_app_heuristic(self):
        http = FakeHttp([])  # every lookup 404s
        self.assertIsNone(ReleaseSource(http).latest(App("Internal Tool", "1.0"), None))

    def test_catalog_lookup(self):
        self.assertEqual(lookup(App("Notepad++ (64-bit x64)", "8.6")).cpe, r"notepad-plus-plus:notepad\+\+")
        self.assertEqual(lookup(App("google-chrome-stable", "1", source="dpkg")).cask, "google-chrome")
        self.assertIsNone(lookup(App("Internal Tool", "1.0")))
        # the Outlook add-in is not Teams (false positives on a real laptop)
        self.assertIsNone(lookup(App("Microsoft Teams Meeting Add-in for Microsoft Office", "1.26.25904")))
        self.assertEqual(lookup(App("Claude", "1.0")).cpe, "-")
        self.assertEqual(lookup(App("Claude Code", "2.1.0")).cpe, "anthropic:claude_code")
        self.assertEqual(lookup(App("Microsoft Teams", "25.1")).cpe, "microsoft:teams")


if __name__ == "__main__":
    unittest.main()
