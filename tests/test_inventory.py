import os
import plistlib
import tempfile
import unittest

from patchscout.inventory import apply_excludes, dedupe, group_os_packages
from patchscout.inventory import linux, macos, windows
from patchscout.models import App


class WindowsTests(unittest.TestCase):
    def test_registry_entries(self):
        def reader(hive, path):
            if hive == "HKLM" and "WOW6432Node" not in path:
                yield "{CHROME}", {"DisplayName": "Google Chrome", "DisplayVersion": "120.0.6099.130", "Publisher": "Google LLC"}
                yield "KB123", {"DisplayName": "Update for Foo (KB123)", "ParentKeyName": "Foo"}
                yield "Hidden", {"DisplayName": "Hidden thing", "SystemComponent": 1}
                yield "Hotfix", {"DisplayName": "Some Hotfix", "ReleaseType": "Hotfix"}
                yield "Empty", {"DisplayVersion": "1.0"}
            if hive == "HKCU":
                yield "Zoom", {"DisplayName": "Zoom Workplace", "DisplayVersion": "6.3.0 (44805)"}

        apps = windows.collect(reader=reader)
        self.assertEqual([a.name for a in apps], ["Google Chrome", "Zoom Workplace"])
        self.assertEqual(apps[0].publisher, "Google LLC")
        self.assertEqual(apps[1].identifier, "HKCU\\Zoom")


class MacTests(unittest.TestCase):
    def test_read_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            app = os.path.join(d, "Slack.app")
            os.makedirs(os.path.join(app, "Contents"))
            with open(os.path.join(app, "Contents", "Info.plist"), "wb") as fh:
                plistlib.dump({"CFBundleName": "Slack", "CFBundleShortVersionString": "4.41.97",
                               "CFBundleIdentifier": "com.tinyspeck.slackmacgap"}, fh)
            a = macos.read_bundle(app)
            self.assertEqual((a.name, a.version, a.publisher), ("Slack", "4.41.97", "tinyspeck"))
            self.assertIsNone(macos.read_bundle(os.path.join(d, "Missing.app")))

    def test_brew(self):
        apps = macos.parse_brew_versions("git 2.47.1\nopenssl@3 3.4.0 3.3.2\n", cask=False)
        self.assertEqual([(a.name, a.version) for a in apps], [("git", "2.47.1"), ("openssl@3", "3.3.2")])


class LinuxTests(unittest.TestCase):
    def test_dpkg(self):
        out = (
            "openssl\t3.0.13-0ubuntu3.4\t\tinstall ok installed\tUbuntu Devs\n"
            "libssl3t64\t3.0.13-0ubuntu3.4\topenssl\tinstall ok installed\tUbuntu Devs\n"
            "removed\t1.0\t\tdeinstall ok config-files\tX\n"
            "libfoo\t1.0-1\tfoo (1.0-1)\tinstall ok installed\tX\n"
        )
        apps = linux.parse_dpkg(out)
        self.assertEqual([a.name for a in apps], ["openssl", "libssl3t64", "libfoo"])
        self.assertEqual(apps[1].source_package, "openssl")
        self.assertEqual(apps[2].source_package, "foo")
        self.assertTrue(all(a.os_package for a in apps))

    def test_rpm(self):
        apps = linux.parse_rpm("curl\t7.76.1-29.el9\tcurl-7.76.1-29.el9.src.rpm\tRocky\ngpg-pubkey\t1-1\t(none)\t(none)\n")
        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0].source_package, "curl")

    def test_snap_flatpak(self):
        snaps = linux.parse_snap("Name Version Rev Tracking Publisher Notes\nfirefox 133.0 5000 latest/stable mozilla✓ -\n")
        self.assertEqual((snaps[0].name, snaps[0].version, snaps[0].publisher), ("firefox", "133.0", "mozilla"))
        flats = linux.parse_flatpak("GIMP\torg.gimp.GIMP\t2.10.38\n")
        self.assertEqual(flats[0].identifier, "org.gimp.GIMP")

    def test_os_release(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write('NAME="Ubuntu"\nVERSION_ID="24.04"\nVERSION="24.04.1 LTS (Noble Numbat)"\nID=ubuntu\n')
        try:
            self.assertEqual(linux.os_release(fh.name)["ID"], "ubuntu")
        finally:
            os.remove(fh.name)


class CommonTests(unittest.TestCase):
    def test_group_os_packages(self):
        apps = [App("binutils", "2.42-4", source="dpkg", os_package=True, source_package="binutils"),
                App("binutils-common", "2.42-4", source="dpkg", os_package=True, source_package="binutils"),
                App("Slack", "4.4", source="snap")]
        out = group_os_packages(apps)
        self.assertEqual([a.name for a in out], ["binutils", "Slack"])
        self.assertEqual(out[0].binaries, ["binutils", "binutils-common"])

    def test_dedupe_and_excludes(self):
        apps = [App("B", "1"), App("a", "1"), App("A", "1"), App(" ", "1"),
                App("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "14.0")]
        apps = dedupe(apps)
        self.assertEqual([a.name for a in apps], ["a", "B", "Microsoft Visual C++ 2015-2022 Redistributable (x64)"])
        from patchscout.config import DEFAULTS
        self.assertEqual([a.name for a in apply_excludes(apps, DEFAULTS["inventory"]["exclude"])], ["a", "B"])


if __name__ == "__main__":
    unittest.main()
