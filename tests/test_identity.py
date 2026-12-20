import gzip
import json
import os
import tempfile
import unittest

from patchscout import catalog
from patchscout.identity import BUNDLED_INDEX, IdentityIndex, load_index, normalize_name, publisher_tokens
from patchscout.models import App

from tests.fake_index import DATA, fake_index


class NormalizeTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_name("7-Zip 23.01 (x64)"), "7 zip")
        self.assertEqual(normalize_name("Microsoft Visual Studio Code (User)"), "microsoft visual studio code")
        self.assertEqual(normalize_name("Mozilla Firefox (x64 en-US)"), "mozilla firefox")
        self.assertEqual(normalize_name("Notepad++ 8.6.2 64-bit"), "notepad++")
        self.assertEqual(publisher_tokens("Google LLC"), {"google"})


class ResolveTests(unittest.TestCase):
    def setUp(self):
        self.idx = fake_index()

    def win(self, name, publisher="", key="X"):
        return App(name, "1.0", publisher, "windows-registry", identifier=f"HKLM\\{key}")

    def test_product_code_wins(self):
        i = self.idx.resolve(self.win("Something odd", key="{chrome-msi-1}"))
        self.assertEqual((i.id, i.method), ("Google.Chrome", "product-code"))
        i = self.idx.resolve(self.win("7-Zip 23.01 (x64)", "Igor Pavlov", key="7-Zip"))
        self.assertEqual((i.id, i.method, i.latest), ("7zip.7zip", "product-code", "24.09"))

    def test_display_name_prefers_stable_channel(self):
        i = self.idx.resolve(self.win("Google Chrome", "Google LLC"))
        self.assertEqual((i.id, i.method), ("Google.Chrome", "display-name"))

    def test_side_by_side_versions(self):
        data = {"winget": [
            ["Python.Python.3.11", "Python 3.11", "Python Software Foundation", "3.11.9", "", [], [], []],
            ["Python.Python.3.12", "Python 3.12", "Python Software Foundation", "3.12.8", "", [], [], []],
            ["Oracle.JDK.17", "Java(TM) SE Development Kit 17", "Oracle Corporation", "17.0.12.0", "", [], [], []],
            ["Oracle.JDK.21", "Java(TM) SE Development Kit 21", "Oracle Corporation", "21.0.5.0", "", [], [], []],
            ["PostgreSQL.PostgreSQL.16", "PostgreSQL 16", "PostgreSQL Global Development Group", "16.9", "", [], [], []],
            ["PostgreSQL.PostgreSQL.17", "PostgreSQL 17", "PostgreSQL Global Development Group", "17.5", "", [], [], []],
        ], "casks": []}
        idx = IdentityIndex(data)
        app = App("Python 3.12.1 (64-bit)", "3.12.1150.0", "Python Software Foundation", "windows-registry", identifier="HKLM\\{X}")
        self.assertEqual(idx.resolve(app).id, "Python.Python.3.12")
        jdk = App("Java(TM) SE Development Kit 21.0.2 (64-bit)", "21.0.2.0", "Oracle Corporation", "windows-registry", identifier="HKLM\\{Y}")
        self.assertEqual(idx.resolve(jdk).id, "Oracle.JDK.21")
        pg = App("PostgreSQL 17", "17.2", "", "windows-registry", identifier="HKLM\\PostgreSQL 17")
        self.assertEqual(idx.resolve(pg).id, "PostgreSQL.PostgreSQL.17")
        pg18 = App("PostgreSQL 18", "18.1", "", "windows-registry", identifier="HKLM\\PostgreSQL 18")
        self.assertIsNone(idx.resolve(pg18))          # no 18 package: refuse rather than pick 16 or 17

    def test_installer_variants_do_not_win_on_version(self):
        # Foxit.FoxitReader.Inno is an abandoned variant stuck at the installed version
        data = {"winget": [
            ["Foxit.FoxitReader", "Foxit PDF Reader", "Foxit Software Inc.", "2026.2.2.39862", "", [], [], []],
            ["Foxit.FoxitReader.Inno", "Foxit PDF Reader", "Foxit Software Inc.", "2025.2.0.33046", "", [], [], []],
        ], "casks": []}
        app = App("Foxit PDF Reader", "2025.2.0.33046", "Foxit Software Inc.", "windows-registry", identifier="HKLM\\{F}")
        self.assertEqual(IdentityIndex(data).resolve(app).id, "Foxit.FoxitReader")

    def test_publisher_must_agree(self):
        self.assertIsNone(self.idx.resolve(self.win("Notepad", "Totally Unrelated Ltd")))
        self.assertEqual(self.idx.resolve(self.win("Notepad", "Other Corp")).id, "Other.Notepad")
        self.assertEqual(self.idx.resolve(self.win("Notepad", "")).id, "Other.Notepad")  # no publisher to contradict

    def test_unknown(self):
        self.assertIsNone(self.idx.resolve(self.win("Internal Tool", "Example Corp")))

    def test_macos(self):
        zoom = App("zoom.us", "6.3.0 (44805)", source="macos-app", identifier="us.zoom.xos", location="/Applications/zoom.us.app")
        self.assertEqual((self.idx.resolve(zoom).id, self.idx.resolve(zoom).method), ("zoom", "bundle-id"))
        chrome = App("Chrome", "120", source="macos-app", identifier="com.example.unknown", location="/Applications/Google Chrome.app")
        self.assertEqual(self.idx.resolve(chrome).method, "app-name")
        self.assertEqual(self.idx.resolve(App("slack", "4.4", source="brew-cask")).method, "brew")

    def test_catalog_lookup_by_identity(self):
        i = self.idx.resolve(self.win("Something odd", key="{chrome-msi-1}"))
        self.assertEqual(catalog.lookup(App("Something odd", "1"), i).cpe, "google:chrome")
        zoom = self.idx.resolve(App("zoom.us", "6", source="macos-app", identifier="us.zoom.xos"))
        self.assertEqual(catalog.lookup(App("zoom.us", "6"), zoom).cpe, "zoom:meetings")


class LoadTests(unittest.TestCase):
    def test_bundled_index_is_valid(self):
        idx = IdentityIndex.load(BUNDLED_INDEX)
        self.assertIsNotNone(idx)
        self.assertGreater(len(idx.winget), 1000)
        self.assertGreater(len(idx.casks), 1000)
        self.assertEqual(idx.resolve(App("Google Chrome", "1", "Google LLC", "windows-registry", identifier="HKLM\\x")).id, "Google.Chrome")

    def test_new_outlook_is_not_classic_outlook(self):
        app = App("Outlook for Windows", "1.2026.1207.200", "Microsoft Corporation", "windows-appx")
        self.assertEqual(catalog.lookup(app).cpe, "-")

    def test_appx_package_family(self):
        idx = fake_index()
        claude = App("Claude", "19.28495.1.0", "Anthropic, PBC", "windows-appx", identifier="Claude_pzs8sxrjxfjjc")
        ident = idx.resolve(claude)
        self.assertEqual((ident.id, ident.method, ident.latest), ("Anthropic.Claude", "package-family", "19.28495.1"))
        # unknown family: fall back to the display name, never to product codes
        other = App("Widget Studio", "3.0.0.0", "Acme Inc.", "windows-appx", identifier="WidgetStudio_abc123")
        self.assertEqual(idx.resolve(other).method, "display-name")
        self.assertIsNone(idx.resolve(App("Meeting App", "1", "", "windows-appx", identifier="ZoomUMX")))

    def test_catalog_casks_exist(self):
        idx = IdentityIndex.load(BUNDLED_INDEX)
        missing = [e.cask for e in catalog.CATALOG if e.cask and e.cask not in idx.casks]
        self.assertEqual(missing, [], "catalog points at casks Homebrew no longer has")

    def test_download_and_fallback(self):
        blob = gzip.compress(json.dumps(DATA).encode())

        class Http:
            calls = 0

            def get_bytes(self, url):
                Http.calls += 1
                if url.endswith("broken"):
                    raise OSError("offline")
                return blob

        with tempfile.TemporaryDirectory() as d:
            cache = os.path.join(d, "idx.json.gz")
            cfg = {"identity": {"index_url": "https://example.invalid/idx", "cache_path": cache, "refresh_days": 7}}
            idx = load_index(cfg, Http())
            self.assertEqual(len(idx.winget), len(DATA["winget"]))
            load_index(cfg, Http())                      # fresh cache: no second download
            self.assertEqual(Http.calls, 1)
            cfg2 = {"identity": {"index_url": "https://example.invalid/broken", "cache_path": os.path.join(d, "none.gz")}}
            self.assertGreater(len(load_index(cfg2, Http()).winget), 1000)   # falls back to bundled copy


if __name__ == "__main__":
    unittest.main()
