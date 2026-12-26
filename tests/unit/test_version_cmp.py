import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.engine.matcher import calc_cvss_v3_base_score
from patchmon.engine.version_cmp import compare_versions, is_version_less_than


class TestVersionComparison(unittest.TestCase):
    def test_debian_tilde_and_backport(self) -> None:
        self.assertTrue(is_version_less_than("3.0.11-1~deb12u1", "3.0.11-1~deb12u2", "Debian:12"))
        self.assertFalse(is_version_less_than("3.0.11-1~deb12u2", "3.0.11-1~deb12u2", "Debian:12"))
        self.assertTrue(is_version_less_than("1.0~rc1", "1.0", "Debian:12"))
        self.assertEqual(compare_versions("1:1.0-1", "2.0-1", "Ubuntu:22.04:LTS"), 1)

    def test_ubuntu_security_suffix(self) -> None:
        self.assertTrue(is_version_less_than("3.0.2-0ubuntu1.17", "3.0.2-0ubuntu1.18", "Ubuntu:22.04:LTS"))
        self.assertFalse(is_version_less_than("3.0.2-0ubuntu1.19", "3.0.2-0ubuntu1.18", "Ubuntu:22.04:LTS"))

    def test_rpm_versions(self) -> None:
        self.assertTrue(is_version_less_than("7.76.1-26.el9", "7.76.1-29.el9", "Rocky Linux:9"))
        self.assertFalse(is_version_less_than("7.76.1-29.el9_4", "7.76.1-29.el9", "Rocky Linux:9"))

    def test_pypi_and_semver(self) -> None:
        self.assertTrue(is_version_less_than("2.31.0", "2.32.0", "PyPI"))
        self.assertFalse(is_version_less_than("2.32.2", "2.32.0", "PyPI"))
        self.assertTrue(is_version_less_than("4.17.20", "4.17.21", "npm"))
        self.assertTrue(is_version_less_than("v0.22.0", "v0.23.0", "Go"))
        self.assertTrue(is_version_less_than("8.13.0-r0", "8.14.0-r0", "Alpine:v3.21"))
        self.assertFalse(is_version_less_than("8.14.0-r0", "8.14.0-r0", "Alpine:v3.21"))
        self.assertEqual(calc_cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(calc_cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"), 7.3)
        self.assertEqual(calc_cvss_v3_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:L"), 8.9)
        self.assertIsNone(calc_cvss_v3_base_score("CVSS:4.0/AV:L"))


if __name__ == "__main__":
    unittest.main()
