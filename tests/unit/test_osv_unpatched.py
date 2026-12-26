import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.feeds.osv_client import extract_osv_package_impact


class TestOsvUnpatched(unittest.TestCase):
    def test_unpatched_osv_range_without_fixed_event(self) -> None:
        doc = {
            "id": "GHSA-aaaa-bbbb-cccc",
            "aliases": ["CVE-2026-4444"],
            "summary": "Zero-day in sample-lib",
            "database_specific": {"severity": "CRITICAL"},
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "sample-lib"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "1.0.0"}],
                        }
                    ],
                }
            ],
        }
        impact = extract_osv_package_impact(doc, "PyPI", "sample_lib")
        self.assertEqual(impact["vuln_id"], "CVE-2026-4444")
        self.assertIn("GHSA-aaaa-bbbb-cccc", impact["aliases"])
        self.assertTrue(impact["is_unpatched"])
        self.assertIsNone(impact["fixed_version"])
        self.assertEqual(impact["osv_url"], "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc")

    def test_os_ecosystem_requires_exact_release_and_canonicalizes_prefixed_cves(self) -> None:
        doc = {
            "id": "UBUNTU-CVE-2026-0007",
            "aliases": ["GHSA-abcd-efgh-ijkl", "CVE-2026-0007"],
            "affected": [
                {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "curl"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
                {"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "curl"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]},
            ],
        }
        impact = extract_osv_package_impact(doc, "Ubuntu:22.04:LTS", "curl")
        self.assertEqual(impact["vuln_id"], "CVE-2026-0007")
        self.assertTrue(impact["is_unpatched"])
        self.assertTrue(impact["has_matching_affected"])
        other_release = extract_osv_package_impact(doc, "Ubuntu:20.04:LTS", "curl")
        self.assertFalse(other_release["has_matching_affected"])
        self.assertEqual(impact["aliases"], ["GHSA-abcd-efgh-ijkl"])

    def test_non_cve_advisory_id_is_not_canonicalized_as_cve(self) -> None:
        impact = extract_osv_package_impact(
            {
                "id": "GHSA-aaaa-bbbb-cccc",
                "aliases": ["PYSEC-2026-1", "RUSTSEC-2026-1"],
                "affected": [{
                    "package": {"ecosystem": "PyPI", "name": "sample-lib"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1"}]}],
                }],
            },
            "PyPI",
            "sample-lib",
        )
        self.assertEqual(impact["vuln_id"], "GHSA-aaaa-bbbb-cccc")
        self.assertEqual(impact["aliases"], ["PYSEC-2026-1", "RUSTSEC-2026-1"])

    def test_patched_osv_range(self) -> None:
        doc = {
            "id": "GHSA-1111-2222-3333",
            "aliases": ["CVE-2025-5555"],
            "database_specific": {"severity": "HIGH"},
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "lodash"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "0"}, {"fixed": "4.17.21"}],
                        }
                    ],
                }
            ],
        }
        impact = extract_osv_package_impact(doc, "npm", "lodash", "4.17.20")
        self.assertFalse(impact["is_unpatched"])
        self.assertTrue(impact["is_affected_version"])
        self.assertEqual(impact["fixed_version"], "4.17.21")

    def test_version_outside_osv_range_is_not_reported_affected(self) -> None:
        doc = {
            "id": "CVE-2026-9000",
            "affected": [{
                "package": {"ecosystem": "Alpine:v3.21", "name": "curl"},
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "8.8.0"}, {"fixed": "8.14.0-r0"}
                ]}],
            }],
        }
        fixed = extract_osv_package_impact(doc, "Alpine:v3.21", "curl", "8.14.0-r0")
        vulnerable = extract_osv_package_impact(doc, "Alpine:v3.21", "curl", "8.13.0-r0")
        self.assertFalse(fixed["is_affected_version"])
        self.assertFalse(fixed["is_unpatched"])
        self.assertTrue(vulnerable["is_affected_version"])
        self.assertFalse(vulnerable["is_unpatched"])
        self.assertEqual(vulnerable["fixed_version"], "8.14.0-r0")
        just_fixed = extract_osv_package_impact(doc, "Alpine:v3.21", "curl", "8.14.0-r0")
        self.assertFalse(just_fixed["is_affected_version"])
        self.assertFalse(just_fixed["is_unpatched"])
        self.assertIsNone(just_fixed["fixed_version"])


if __name__ == "__main__":
    unittest.main()
