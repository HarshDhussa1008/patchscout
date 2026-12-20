import copy
import os
import plistlib
import tempfile
import unittest

from patchscout import report
from patchscout.config import DEFAULTS
from patchscout.inventory import bundled
from patchscout.models import App
from patchscout.scanner import scan

from tests.fake_index import fake_index
from tests.fakes import FakeHttp, nvd_cve


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data if isinstance(data, bytes) else data.encode())


def pe_with_version(version):
    u = lambda t: t.encode("utf-16-le")
    return b"MZ" + b"\x00" * 200 + u("ProductVersion") + b"\x00\x00" + u(version) + b"\x00\x00" + b"\x00" * 50


class ReaderTests(unittest.TestCase):
    def test_pe_version(self):
        self.assertEqual(bundled.pe_version(pe_with_version("2.11.0.0")), "2.11.0")
        self.assertEqual(bundled.pe_version(pe_with_version("1.1.1w")), "1.1.1w")
        self.assertEqual(bundled.pe_version(pe_with_version("3, 45, 1, 0")), "3.45.1")
        self.assertEqual(bundled.pe_version(b"MZ nothing here"), "")

    def test_find_from_end_across_chunks(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "app.exe")
            # the marker straddles a chunk boundary
            write(p, b"x" * 1000 + b"Chrome/130.0.6723.118\x00" + b"y" * 90 + b"Electron/33.2.0\x00" + b"z" * 37)
            got = bundled.find_in_file_from_end(p, bundled.ELECTRON_PATTERNS, chunk=64)
        self.assertEqual(got, {"electron": "33.2.0", "chrome": "130.0.6723.118"})


class ScanFolderTests(unittest.TestCase):
    def test_scan(self):
        with tempfile.TemporaryDirectory() as root:
            # Git for Windows style: several libraries in one folder
            git = os.path.join(root, "Git", "mingw64", "bin")
            write(os.path.join(git, "libcrypto-3-x64.dll"), b"MZ...OpenSSL 3.0.13 30 Jan 2024\x00")
            write(os.path.join(git, "libssl-3-x64.dll"), pe_with_version("3.0.13"))       # same OpenSSL
            write(os.path.join(git, "libcurl-4.dll"), b"MZ..libcurl/8.5.0\x00")
            write(os.path.join(git, "zlib1.dll"), b"MZ.. inflate 1.3 Copyright 1995-2023 Mark Adler\x00")
            write(os.path.join(git, "libexpat-1.dll"), pe_with_version("2.5.0.0"))
            write(os.path.join(git, "libpng16-16.dll"), b"MZ libpng version 1.6.40\n\x00")
            write(os.path.join(git, "sqlite3.dll"), pe_with_version("3.45.1"))
            write(os.path.join(git, "libsomething.dll"), b"MZ OpenSSL 9.9.9 \x00")   # not a known library name
            write(os.path.join(git, "libcurl-nover.dll"), b"MZ no version here")      # unknown version: skipped
            # the library's own installation is an app, not a bundled copy
            write(os.path.join(root, "OpenSSL-Win64", "bin", "libcrypto-3-x64.dll"), b"MZ OpenSSL 3.6.5 1 Jul 2026\x00")
            # an Electron app (Squirrel layout); Chromium's own files inside must be ignored
            slack = os.path.join(root, "slack", "app-4.41.105")
            for n in ("icudtl.dat", "v8_context_snapshot.bin", "ffmpeg.dll"):
                write(os.path.join(slack, n), b"")
            write(os.path.join(slack, "resources", "app.asar"), b"")
            write(os.path.join(slack, "resources", "libcrypto.dll"), b"MZ OpenSSL 1.0.2k 26 Jan 2017 \x00")
            write(os.path.join(slack, "slack.exe"), b"MZ" + b"a" * 5000 + b"Chrome/128.0.6613.36 Electron/32.1.0\x00")
            write(os.path.join(slack, "small.exe"), b"MZ Electron/1.0.0")
            # macOS bundle
            fw = os.path.join(root, "Postman.app", "Contents", "Frameworks", "Electron Framework.framework")
            write(os.path.join(fw, "Resources", "Info.plist"), plistlib.dumps({"CFBundleVersion": "31.0.2"}))
            apps = [App("Git", "2.44.0", "The Git Development Community", "windows-registry",
                        location=os.path.join(root, "Git")),
                    App("OpenSSL 3.6.5 (64-bit)", "3.6.5", "OpenSSL Win64 Installer Team", "windows-registry",
                        location=os.path.join(root, "OpenSSL-Win64"))]
            found = bundled.scan_folders([(root, 6)], apps, budget_seconds=30)
        got = sorted((a.name, a.version, a.bundled_in, a.ecosystem) for a in found)
        self.assertEqual(got, [
            ("OpenSSL", "3.0.13", "Git", ""),
            ("SQLite", "3.45.1", "Git", ""),
            ("curl", "8.5.0", "Git", ""),
            ("electron", "31.0.2", "Postman", "npm"),
            ("electron", "32.1.0", "slack", "npm"),
            ("expat", "2.5.0", "Git", ""),
            ("libpng", "1.6.40", "Git", ""),
            ("zlib", "1.3", "Git", ""),
        ])
        slack_app = next(a for a in found if a.bundled_in == "slack")
        self.assertEqual(slack_app.binaries, ["Chromium 128.0.6613.36"])

    def test_host_names_from_folders(self):
        root = os.path.join(os.sep, "pf")
        j = lambda *p: os.path.join(root, *p)
        self.assertEqual(bundled._host(j("Python", "Python311", "DLLs", "libcrypto-3.dll"), [], root), "Python311")
        self.assertEqual(bundled._host(j("Amazon", "AWSCLIV2", "libcrypto-3.dll"), [], root), "AWSCLIV2")
        self.assertEqual(bundled._host(j("Tool", "mingw64", "bin", "zlib1.dll"), [], root), "Tool")
        self.assertEqual(bundled._host(j("quickwork", "libcrypto.dll"), [], root), "quickwork")

    def test_time_budget(self):
        with tempfile.TemporaryDirectory() as root:
            write(os.path.join(root, "A", "zlib1.dll"), b"MZ inflate 1.2.11 Copyright\x00")
            self.assertEqual(bundled.scan_folders([(root, 6)], [], budget_seconds=-1), [])


class BundledScanTests(unittest.TestCase):
    def test_scan_and_report(self):
        def cves(url, params, body):
            if params["virtualMatchString"].endswith(":openssl:openssl"):
                return {"totalResults": 1, "vulnerabilities": [
                    nvd_cve("CVE-2024-5535", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "CRITICAL", 9.1,
                            versionStartIncluding="3.0.0", versionEndExcluding="3.0.15")]}
            return {"totalResults": 0, "vulnerabilities": []}

        def batch(url, params, body):
            return {"results": [{"vulns": [{"id": "GHSA-elec"}]} if q["package"]["name"] == "electron" else {}
                                for q in body["queries"]]}

        http = FakeHttp([
            (r"cves/2\.0", cves),
            (r"querybatch", batch),
            (r"vulns/GHSA-elec", {"summary": "x", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}],
                                  "affected": [{"package": {"name": "electron", "ecosystem": "npm"},
                                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "32.0.0"}, {"fixed": "32.2.1"}]}]}]}),
        ])
        cfg = copy.deepcopy(DEFAULTS)
        cfg["general"]["cache_file"] = ""
        cfg["sources"]["nvd_api_key"] = "test"
        apps = [
            App("OpenSSL", "3.0.13", source="bundled", identifier="C:/Git/libcrypto.dll", bundled_in="Git"),
            App("OpenSSL", "3.0.13", source="bundled", identifier="C:/Py/libcrypto.dll", bundled_in="Python 3.11.9 (64-bit)"),
            App("zlib", "1.3.1", source="bundled", identifier="C:/Git/zlib1.dll", bundled_in="Git"),
            App("electron", "32.1.0", source="bundled", identifier="C:/slack", ecosystem="npm", bundled_in="Slack",
                binaries=["Chromium 128.0.6613.36"]),
        ]
        r = scan(cfg, apps=apps, http=http, index=fake_index())
        s = report.summarize(r, "LOW", 10)
        rows = {x["name"]: x for x in s["risky_bundled"]}
        self.assertEqual(set(rows), {"OpenSSL", "Electron"})
        self.assertEqual(rows["OpenSSL"]["latest"], "3.0.15")
        self.assertEqual(rows["OpenSSL"]["where"], "Git, Python 3.11.9 (64-bit)")
        self.assertEqual(rows["Electron"]["where"], "Slack")
        self.assertEqual(rows["Electron"]["version"], "32.1.0 (Chromium 128.0.6613.36)")
        self.assertEqual(rows["Electron"]["latest"], "32.2.1")
        self.assertEqual((s["risky_apps"], s["risky_packages"], s["outdated_apps"], s["not_assessed_count"]), ([], [], [], 0))
        self.assertEqual((s["bundled_scanned"], s["bundled_with_vulns"]), (4, 2))
        self.assertFalse(any("cask" in c[1] or "repology" in c[1] for c in http.calls))
        md = report.to_markdown(s)
        self.assertIn("## Vulnerable libraries inside apps (2 of 2)", md)
        self.assertIn("2 vulnerable libraries inside apps", report.headline(s))
        self.assertIn("Electron", report.to_html(s))

    def test_no_fix_listed_and_host_versions(self):
        from patchscout.models import AppFinding, HostInfo, Release, ScanResult, Vuln

        def finding(version, host, fix):
            f = AppFinding(App("SQLite", version, source="bundled", identifier=host, bundled_in=host),
                           vulns=[Vuln(f"CVE-{version}", "HIGH")])
            f.latest = Release(fix, "nvd-fix-data") if fix else None
            return f

        r = ScanResult(HostInfo("h", "Windows", "11", "AMD64"), "t0", "t1",
                       [finding("3.45.1", "Python311", "3.54.1"), finding("3.54.1", "opengrep", "")])
        row = report.summarize(r, "LOW", 10)["risky_bundled"][0]
        self.assertEqual(row["latest"], "3.54.1 (no fix listed yet for 3.54.1)")
        self.assertEqual(row["where"], "Python311: 3.45.1, opengrep: 3.54.1")
