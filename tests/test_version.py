import unittest

from patchscout.version import clean, compare, decode_python_msi, effective_version, is_outdated


class VersionTests(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(clean("1:2.38.1-1ubuntu1.2"), "2.38.1")
        self.assertEqual(clean("3.137ubuntu1"), "3.137")
        self.assertEqual(clean("1.2.3+dfsg-2"), "1.2.3")
        self.assertEqual(clean("v1.2.3"), "1.2.3")
        self.assertEqual(clean("6.3.0,44805"), "6.3.0")
        self.assertEqual(clean("2.4.1.el9"), "2.4.1")

    def test_compare(self):
        self.assertEqual(compare("120.0.6099.130", "120.0.6099.71"), 1)
        self.assertEqual(compare("1.2", "1.2.0"), 0)
        self.assertEqual(compare("2.0.0-beta1", "2.0.0"), -1)
        self.assertEqual(compare("2.0.0-rc1", "2.0.0-beta3"), 1)
        self.assertEqual(compare("1.1.1w", "1.1.1v"), 1)
        self.assertEqual(compare("1.1.1w", "1.1.1"), 1)
        self.assertEqual(compare("23.01", "24.08"), -1)

    def test_is_outdated(self):
        self.assertTrue(is_outdated("119.0.1", "120.0"))
        self.assertFalse(is_outdated("120.0", "120.0"))
        self.assertFalse(is_outdated("6.3.0 (44805)", "6.3.0.44805"))  # build-number noise
        self.assertIsNone(is_outdated("", "1.0"))
        self.assertIsNone(is_outdated("latest", "1.0"))


    def test_python_registry_versions(self):
        # seen on a real Windows laptop
        self.assertEqual(decode_python_msi("3.14.6150.0"), "3.14.6")
        self.assertEqual(decode_python_msi("3.11.9150.0"), "3.11.9")
        self.assertEqual(decode_python_msi("3.14.6"), "3.14.6")
        self.assertEqual(effective_version("Python 3.14.6", "3.14-64", python=True), "3.14.6")
        self.assertEqual(effective_version("Python 3.11.9 (64-bit)", "3.11.9150.0", python=True), "3.11.9")
        self.assertEqual(effective_version("Ollama version 0.40.22", "0.40.22"), "0.40.22")
        self.assertEqual(effective_version("Snagit 2024", "24.1.0"), "24.1.0")   # unrelated number in name


if __name__ == "__main__":
    unittest.main()
