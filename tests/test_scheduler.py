import os
import plistlib
import unittest

from patchscout import scheduler


class SchedulerTests(unittest.TestCase):
    def test_wrapper_passes_global_flags_first(self):
        src = scheduler.wrapper_source("/etc/patchscout.toml")
        expected = ["--quiet", "--config", os.path.abspath("/etc/patchscout.toml"), "scan", "--notify"]
        self.assertIn(repr(expected), src)
        compile(src, "run_scan.py", "exec")

    def test_launchd_plist_is_valid(self):
        data = plistlib.loads(scheduler.launchd_plist(12).encode())
        self.assertEqual(data["StartInterval"], 12 * 3600)
        self.assertEqual(data["Label"], scheduler.LAUNCHD_LABEL)

    def test_systemd_and_cron(self):
        service, timer = scheduler.systemd_units(6)
        self.assertIn("OnUnitActiveSec=6h", timer)
        self.assertIn("ExecStart=", service)
        self.assertIn("*/6", scheduler._cron_line(6))
        self.assertIn("# patchscout", scheduler._cron_line(24))

    def test_dry_run_changes_nothing(self):
        import os
        existed = os.path.exists(scheduler.WRAPPER)
        steps = scheduler.install(24, None, dry_run=True)
        self.assertTrue(steps)
        self.assertEqual(os.path.exists(scheduler.WRAPPER), existed)


if __name__ == "__main__":
    unittest.main()
