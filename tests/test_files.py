import unittest

from patchscout.inventory import files
from patchscout.models import App
from patchscout.report import summarize, to_html, to_markdown

ENV = {"WINDIR": r"C:\Windows", "ProgramFiles": r"C:\Program Files",
       "ProgramFiles(x86)": r"C:\Program Files (x86)", "ProgramData": r"C:\ProgramData"}


def rec(path, product="", version="", company="", running=False):
    return {"Path": path, "ProductName": product, "ProductVersion": version, "CompanyName": company, "Running": running}


class ClassifyTests(unittest.TestCase):
    def setUp(self):
        self.apps = [
            App("Google Chrome", "131.0", "Google LLC", "windows-registry", location=r"C:\Program Files\Google\Chrome\Application"),
            App("Python 3.11.9 (64-bit)", "3.11.9150.0", "Python Software Foundation", "windows-registry"),
        ]

    def run_classify(self, records):
        new, gaps = files.classify(records, self.apps, ENV)
        # os.environ upper-cases its keys on Windows; the result must not change
        self.assertEqual((new, gaps), files.classify(records, self.apps, {k.upper(): v for k, v in ENV.items()}))
        return new, gaps

    def test_classify(self):
        records = [
            rec(r"C:\Windows\System32\svchost.exe", "Microsoft Windows", "10.0", running=True),            # OS
            rec(r"C:\Program Files\Google\Chrome\Application\chrome.exe", "Google Chrome", "131.0", running=True),  # install folder
            rec(r"C:\Users\me\AppData\Local\Programs\Python\Python311\python.exe", "Python", "3.11.9", running=True),  # name match
            rec(r"C:\Tools\putty.exe", "PuTTY suite", "0.81.0.0", "Simon Tatham"),                       # portable
            rec(r"C:\Users\me\Downloads\code\Code.exe", "Visual Studio Code", "1.95.3", "Microsoft Corporation", True),
            rec(r"C:\Users\me\Downloads\code\unins000.exe", "Visual Studio Code", "1.95.3"),                # helper
            rec(r"C:\Program Files\Acme\acme.exe", "Acme Agent", "5.1", running=True),                   # gap: no record
            rec(r"C:\Users\me\Desktop\mystery.exe", running=True),                                       # gap: no version info
            rec(r"C:\Users\me\Desktop\notrunning.exe"),                                                  # ignored
            rec(r"C:\Program Files (x86)\Windows Kits\10\wpr.exe", "Microsoft\u00ae Windows\u00ae Operating System", "10.0", running=True),
            rec(r"C:\Python\Scripts\patchscout.exe", running=True),                                    # ourselves
            rec(r"C:\Tools\wsl\wsl.exe", "Windows Subsystem for Linux", "3.0.5.0"),
            rec(r"C:\Tools\wsl\wslg.exe", "Windows Subsystem for Linux", "3.0.5"),                  # same app
            rec(r"C:\Program Files\WindowsApps\Claude_1.0_x64__abc\claude.exe", "Claude", "1.0", running=True),  # appx
        ]
        new, gaps = self.run_classify(records)
        self.assertEqual(sorted((a.name, a.version, a.source) for a in new),
                         [("PuTTY suite", "0.81.0.0", "windows-file"), ("Visual Studio Code", "1.95.3", "windows-file"),
                          ("Windows Subsystem for Linux", "3.0.5.0", "windows-file")])
        self.assertEqual([(g["product"], g["reason"].split(",")[0]) for g in gaps],
                         [("Acme Agent", "under Program Files"), ("", "running")])

    def test_real_laptop_noise(self):
        """Cases from a real Windows 11 laptop: all of these belong to inventoried apps."""
        self.apps = [
            App("CrowdStrike Windows Sensor", "8.12.21608.0", "CrowdStrike, Inc.", "windows-registry"),
            App("TallyPrime", "Series A 7.1.0 Build 29327", "Tally Solutions Pvt. Ltd.", "windows-registry"),
            App("Microsoft 365 Apps for enterprise - en-us", "16.0.20527.20288", "Microsoft Corporation", "windows-registry"),
            App("Claude", "19.39161.4.0", "Anthropic", "windows-appx", identifier="Claude_pzs8sxrjxfjjc"),
            App("Microsoft Visual Studio Code (User)", "1.151.1", "Microsoft Corporation", "windows-registry"),
        ]
        records = [
            rec(r"C:\Program Files (x86)\Windows Kits\10\App Certification Kit\appcertui.exe", "Windows App Certification Kit", "10.0.26100.8249", "Microsoft Corporation", True),
            rec(r"C:\Program Files\Common Files\Microsoft Shared\ClickToRun\AppVShNotify.exe", "Microsoft Office", "16.0.20625.20044", "Microsoft Corporation", True),
            rec(r"C:\Program Files\CrowdStrike\CsFalconUIHost.exe", "CrowdStrike Falcon Sensor", "8.12.21608.0", "CrowdStrike, Inc.", True),
            rec(r"C:\Users\me\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude-NativeHost\19.39161.4\chrome-native-host.exe", running=True),
            rec(r"C:\TallyPrime\tally.exe", "Tally", "1.1.7.2.1", "Tally Solutions Pvt. Ltd."),
            # same product, other release line: a second, older copy worth reporting
            rec(r"C:\Users\me\Downloads\VSCode\Code.exe", "Visual Studio Code", "1.127.0", "Microsoft Corporation"),
            # downloaded installers are not installed software
            rec(r"C:\Users\me\Downloads\Claude Setup.exe", "Claude", "1.0.0.0", "Anthropic, PBC"),
            rec(r"C:\Users\me\Downloads\OllamaSetup.exe", "Ollama", "0.24.0", "Ollama"),
            rec(r"C:\Users\me\Downloads\VSCodeUserSetup-x64-1.127.0.exe", "Visual Studio Code", "1.127.0", "Microsoft Corporation"),
            dict(rec(r"C:\Users\me\Downloads\tool.exe", "Tool", "2.0"), FileDescription="Tool Installer"),
            # same product and line: the installed copy
            rec(r"C:\Users\me\Desktop\Code.exe", "Visual Studio Code", "1.151.1", "Microsoft Corporation"),
            # a Microsoft tool that is not part of any listed app still counts
            rec(r"C:\Tools\procexp.exe", "Process Explorer", "17.06", "Sysinternals - www.sysinternals.com"),
        ]
        new, gaps = self.run_classify(records)
        self.assertEqual(gaps, [])
        self.assertEqual(sorted((a.name, a.version) for a in new),
                         [("Process Explorer", "17.06"), ("Visual Studio Code", "1.127.0")])

    def test_version_cleanup(self):
        self.assertEqual(files._clean_version("1, 2, 3, 4"), "1.2.3.4")
        self.assertEqual(files._clean_version("6.3.5 (build 44805)"), "6.3.5")
        self.assertEqual(files._clean_version(""), "")

    def test_powershell_output_parsing(self):
        import json
        import subprocess

        one = lambda *a, **k: subprocess.CompletedProcess(a, 0, json.dumps(rec(r"C:\Tools\x.exe", "X", "1")), "")
        self.assertEqual(len(files.windows_file_records(one)), 1)

        def missing(*a, **k):
            raise FileNotFoundError

        self.assertEqual(files.windows_file_records(missing), [])


class ReportTests(unittest.TestCase):
    def test_gaps_in_reports(self):
        from patchscout.models import HostInfo, ScanResult

        r = ScanResult(HostInfo("h", "Windows", "11", "AMD64"), "t0", "t1", [],
                       coverage_gaps=[{"path": r"C:\Program Files\Acme\acme.exe", "product": "Acme Agent",
                                       "version": "5.1", "reason": "under Program Files, no installer record"}])
        s = summarize(r, "LOW", 10)
        self.assertEqual(s["coverage_gap_count"], 1)
        self.assertIn("Coverage gaps (1)", to_markdown(s))
        self.assertIn("acme.exe", to_html(s))
        self.assertEqual(r.to_dict()["coverage_gaps"][0]["product"], "Acme Agent")
