import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.engine.matcher import match_debian_findings
from patchmon.feeds.debian_tracker import parse_debian_tracker_for_packages
from patchmon.models import PackageCategory, PackageItem, PatchStatus


class TestDebianTracker(unittest.TestCase):
    def test_backport_and_unpatched_detection(self) -> None:
        raw_tracker = {
            "openssl": {
                "CVE-2024-0001": {
                    "description": "Patched backport CVE",
                    "releases": {
                        "bookworm": {
                            "status": "resolved",
                            "fixed_version": "3.0.11-1~deb12u2",
                            "urgency": "high",
                        }
                    },
                },
                "CVE-2025-9999": {
                    "description": "Active unpatched CVE",
                    "releases": {
                        "bookworm": {
                            "status": "open",
                            "urgency": "high",
                        }
                    },
                },
                "CVE-2025-8888": {
                    "description": "Ignored minor issue",
                    "releases": {
                        "bookworm": {
                            "status": "open",
                            "nodsa": "Minor issue",
                            "nodsa_reason": "ignored",
                            "urgency": "low",
                        }
                    },
                },
            }
        }
        parsed = parse_debian_tracker_for_packages(raw_tracker, "bookworm", {"openssl"})
        pkg = PackageItem(
            category=PackageCategory.OS,
            ecosystem="Debian:12",
            name="libssl3",
            source_name="openssl",
            installed_version="3.0.11-1~deb12u2",
        )
        findings = match_debian_findings([pkg], parsed, False, {}, {})
        by_cve = {f.vulnerability.vuln_id: f for f in findings}

        # Patched backport must NOT trigger a false positive
        self.assertNotIn("CVE-2024-0001", by_cve)
        # Active open CVE without fixed_version must be flagged as UNPATCHED
        self.assertEqual(by_cve["CVE-2025-9999"].patch_status, PatchStatus.UNPATCHED)
        self.assertEqual(
            by_cve["CVE-2025-9999"].vendor_url,
            "https://security-tracker.debian.org/tracker/CVE-2025-9999",
        )
        # no-DSA ignored must be classified as WONT_FIX
        self.assertEqual(by_cve["CVE-2025-8888"].patch_status, PatchStatus.WONT_FIX)

    def test_container_debian_dedup_and_unimportant(self) -> None:
        from patchmon.feeds.debian_tracker import debian_codename_from_ecosystem

        self.assertEqual(debian_codename_from_ecosystem("Debian:12"), "bookworm")
        self.assertEqual(debian_codename_from_ecosystem("Debian:13"), "trixie")
        self.assertIsNone(debian_codename_from_ecosystem("Alpine:v3.21"))

        raw_tracker = {
            "glibc": {
                "CVE-2026-10001": {
                    "description": "High glibc bug",
                    "releases": {"bookworm": {"status": "open", "urgency": "high"}},
                },
                "CVE-2026-10002": {
                    "description": "Minor unimportant bug",
                    "releases": {"bookworm": {"status": "open", "urgency": "unimportant"}},
                },
            }
        }
        parsed = parse_debian_tracker_for_packages(raw_tracker, "bookworm", {"glibc"})
        pkgs = [
            PackageItem(category=PackageCategory.OS, ecosystem="Debian:12", name="libc-bin", source_name="glibc", installed_version="2.36-9+deb12u14", location_path="docker://db-1/var/lib/dpkg/status"),
            PackageItem(category=PackageCategory.OS, ecosystem="Debian:12", name="libc6", source_name="glibc", installed_version="2.36-9+deb12u14", location_path="docker://db-1/var/lib/dpkg/status"),
            PackageItem(category=PackageCategory.OS, ecosystem="Debian:12", name="libc6", source_name="glibc", installed_version="2.36-9+deb12u14", location_path="docker://db-2/var/lib/dpkg/status"),
        ]
        # Default skips docker://
        self.assertEqual(match_debian_findings(pkgs, parsed, False, {}, {}), [])
        # include_docker=True deduplicates across sub-packages AND duplicate containers
        findings = match_debian_findings(pkgs, parsed, False, {}, {}, include_docker=True)
        by_cve = {f.vulnerability.vuln_id: f for f in findings}
        self.assertEqual(len(findings), 2)
        self.assertEqual(by_cve["CVE-2026-10001"].patch_status, PatchStatus.UNPATCHED)
        self.assertEqual(by_cve["CVE-2026-10002"].patch_status, PatchStatus.WONT_FIX)


if __name__ == "__main__":
    unittest.main()
