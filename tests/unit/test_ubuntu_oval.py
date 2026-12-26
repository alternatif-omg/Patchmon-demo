import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.engine.matcher import match_ubuntu_findings
from patchmon.feeds.ubuntu_tracker import (
    _classify_ubuntu_comment,
    extract_kernel_api_status,
    extract_usn_notice_fixes,
    merge_usn_fixes_into_oval,
    parse_ubuntu_cve_oval_xml,
    parse_ubuntu_usn_oval_xml,
)
from patchmon.models import PackageCategory, PackageItem, PatchStatus, Severity


SAMPLE_OVAL = b"""<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                  xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
  <definitions>
    <definition id="oval:com.ubuntu.jammy:def:1" class="vulnerability">
      <metadata>
        <title>CVE-2025-1111 on Ubuntu 22.04 LTS (jammy) - high.</title>
        <reference source="CVE" ref_id="CVE-2025-1111" ref_url="https://ubuntu.com/security/CVE-2025-1111"/>
        <description>Unpatched curl flaw.</description>
        <advisory><severity>High</severity></advisory>
      </metadata>
      <criteria>
        <criterion test_ref="oval:com.ubuntu.jammy:tst:1" comment="curl package in jammy is affected and needs fixing."/>
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.jammy:def:2" class="vulnerability">
      <metadata>
        <title>CVE-2024-2222 on Ubuntu 22.04 LTS (jammy) - medium.</title>
        <reference source="CVE" ref_id="CVE-2024-2222" ref_url="https://ubuntu.com/security/CVE-2024-2222"/>
        <description>Patched curl flaw.</description>
        <advisory><severity>Medium</severity></advisory>
      </metadata>
      <criteria>
        <criterion test_ref="oval:com.ubuntu.jammy:tst:2" comment="curl package in jammy was vulnerable but has been fixed."/>
      </criteria>
    </definition>
  </definitions>
  <tests>
    <linux-def:dpkginfo_test id="oval:com.ubuntu.jammy:tst:1" version="1" check="at least one" comment="needed">
      <linux-def:object object_ref="oval:com.ubuntu.jammy:obj:1"/>
    </linux-def:dpkginfo_test>
    <linux-def:dpkginfo_test id="oval:com.ubuntu.jammy:tst:2" version="1" check="at least one" comment="fixed">
      <linux-def:object object_ref="oval:com.ubuntu.jammy:obj:1"/>
      <linux-def:state state_ref="oval:com.ubuntu.jammy:ste:2"/>
    </linux-def:dpkginfo_test>
  </tests>
  <objects>
    <linux-def:dpkginfo_object id="oval:com.ubuntu.jammy:obj:1" version="1">
      <linux-def:name>curl</linux-def:name>
    </linux-def:dpkginfo_object>
  </objects>
  <states>
    <linux-def:dpkginfo_state id="oval:com.ubuntu.jammy:ste:2" version="1">
      <linux-def:evr datatype="debian_evr_string" operation="less than">0:7.81.0-1ubuntu1.18</linux-def:evr>
    </linux-def:dpkginfo_state>
  </states>
</oval_definitions>
"""

VAR_REF_OVAL = b"""<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                  xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
  <definitions>
    <definition id="def:var" class="vulnerability">
      <metadata><title>CVE-2025-3333 variable package</title>
        <reference source="CVE" ref_id="CVE-2025-3333"/>
        <description>Variable package fixed in the selected release.</description>
      </metadata>
      <criteria operator="OR">
        <criterion test_ref="test:curl" comment="curl was vulnerable but has been fixed."/>
        <criterion test_ref="test:other-kernel" comment="linux-image-other was vulnerable but has been fixed."/>
      </criteria>
    </definition>
    <definition id="def:wrong-and" class="vulnerability">
      <metadata><title>CVE-2025-4444 mismatched package AND</title>
        <reference source="CVE" ref_id="CVE-2025-4444"/>
      </metadata>
      <criteria operator="AND">
        <criterion test_ref="test:curl" comment="curl is affected and needs fixing."/>
        <criterion test_ref="test:other-kernel" comment="kernel is affected and needs fixing."/>
      </criteria>
    </definition>
  </definitions>
  <tests>
    <linux-def:dpkginfo_test id="test:common"><linux-def:object object_ref="obj:curl"/></linux-def:dpkginfo_test>
    <linux-def:dpkginfo_test id="test:curl"><linux-def:object object_ref="obj:curl"/><linux-def:state state_ref="state:curl"/></linux-def:dpkginfo_test>
    <linux-def:dpkginfo_test id="test:other-kernel"><linux-def:object object_ref="obj:other"/><linux-def:state state_ref="state:other"/></linux-def:dpkginfo_test>
  </tests>
  <objects>
    <linux-def:dpkginfo_object id="obj:curl"><linux-def:name var_ref="var:pkg"/></linux-def:dpkginfo_object>
    <linux-def:dpkginfo_object id="obj:other"><linux-def:name>linux-image-other</linux-def:name></linux-def:dpkginfo_object>
  </objects>
  <states>
    <linux-def:dpkginfo_state id="state:curl"><linux-def:evr>0:8.0-1ubuntu2</linux-def:evr></linux-def:dpkginfo_state>
    <linux-def:dpkginfo_state id="state:other"><linux-def:evr>6.8.0-1</linux-def:evr></linux-def:dpkginfo_state>
  </states>
  <variables>
    <constant_variable id="var:pkg"><value>curl</value><value>curl-doc</value></constant_variable>
  </variables>
</oval_definitions>
"""


class TestUbuntuOval(unittest.TestCase):
    def test_oval_unpatched_and_patched(self) -> None:
        parsed, total_defs = parse_ubuntu_cve_oval_xml(SAMPLE_OVAL, target_packages={"curl"})
        self.assertEqual(total_defs, 2)

        pkg = PackageItem(
            category=PackageCategory.OS,
            ecosystem="Ubuntu:22.04:LTS",
            name="curl",
            source_name="curl",
            installed_version="7.81.0-1ubuntu1.16",
            candidate_version="7.81.0-1ubuntu1.18",
            is_upgradable=True,
        )
        findings = match_ubuntu_findings([pkg], parsed, False, {}, {})
        by_cve = {f.vulnerability.vuln_id: f for f in findings}

        self.assertEqual(by_cve["CVE-2025-1111"].patch_status, PatchStatus.UNPATCHED)
        self.assertEqual(by_cve["CVE-2025-1111"].vendor_url, "https://ubuntu.com/security/CVE-2025-1111")
        self.assertEqual(by_cve["CVE-2024-2222"].patch_status, PatchStatus.PATCHED_AVAILABLE)
        self.assertEqual(by_cve["CVE-2024-2222"].fixed_version, "0:7.81.0-1ubuntu1.18")

    def test_short_cve_ids_are_not_accepted(self) -> None:
        oval = SAMPLE_OVAL.replace(b"CVE-2025-1111", b"CVE-2025-111")
        parsed, _ = parse_ubuntu_cve_oval_xml(oval, target_packages={"curl"})
        self.assertIn("CVE-2024-2222", {item["vuln_id"] for items in parsed.values() for item in items})
        self.assertNotIn("CVE-2025-111", {item["vuln_id"] for items in parsed.values() for item in items})

    def test_ubuntu_matcher_excludes_container_packages(self) -> None:
        pkg = PackageItem(
            category=PackageCategory.OS,
            ecosystem="Ubuntu:22.04:LTS",
            name="curl",
            installed_version="7.81.0-1ubuntu1.16",
            location_path="docker://container-a/var/lib/dpkg/status",
        )
        parsed, _ = parse_ubuntu_cve_oval_xml(SAMPLE_OVAL, target_packages={"curl"})
        self.assertEqual(match_ubuntu_findings([pkg], parsed, False, {}, {}), [])

    def test_might_be_affected_is_under_investigation(self) -> None:
        self.assertEqual(
            _classify_ubuntu_comment("curl might be affected and may need fixing.")[0],
            "needs-triage",
        )
        self.assertEqual(
            _classify_ubuntu_comment("curl is affected and needs fixing.")[0],
            "needed",
        )

    def test_var_ref_and_package_criteria_filter(self) -> None:
        parsed, total_defs = parse_ubuntu_cve_oval_xml(VAR_REF_OVAL, target_packages={"curl"})
        self.assertEqual(total_defs, 2)
        self.assertEqual(set(parsed), {"curl"})
        self.assertEqual([item["vuln_id"] for item in parsed["curl"]], ["CVE-2025-3333"])
        self.assertEqual(parsed["curl"][0]["fixed_version"], "0:8.0-1ubuntu2")
        self.assertEqual(parsed["curl"][0]["status"], "fixed")

    def test_var_ref_includes_all_binary_packages(self) -> None:
        parsed, _ = parse_ubuntu_cve_oval_xml(VAR_REF_OVAL, target_packages={"curl-doc"})
        self.assertEqual(set(parsed), {"curl-doc"})
        self.assertEqual([item["vuln_id"] for item in parsed["curl-doc"]], ["CVE-2025-3333"])

    def test_or_keeps_selected_kernel_flavor_only(self) -> None:
        parsed, _ = parse_ubuntu_cve_oval_xml(
            VAR_REF_OVAL, target_packages={"linux-image-other"}
        )
        self.assertEqual(set(parsed), {"linux-image-other"})
        self.assertEqual([item["vuln_id"] for item in parsed["linux-image-other"]], ["CVE-2025-3333"])

    def test_kernel_status_uses_only_the_active_linux_image_abi(self) -> None:
        oval = b'''<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">
          <definitions><definition id="k" class="vulnerability"><metadata>
            <title>CVE-2026-1111 Linux kernel CVE</title>
            <reference source="CVE" ref_id="CVE-2026-1111"/>
          </metadata><criteria operator="OR">
            <criteria operator="AND">
              <criterion test_ref="t-generic" comment="Is kernel 'linux' running?"/>
              <criterion test_ref="t-fixed-generic" comment="'linux' kernel in noble was vulnerable but has been fixed (note: '6.8.0-149.149')."/>
            </criteria>
            <criteria operator="AND">
              <criterion test_ref="t-aws" comment="Is kernel 'linux-aws' running?"/>
              <criterion test_ref="t-fixed-aws" comment="'linux-aws' kernel in noble was vulnerable but has been fixed (note: '6.8.0-1069.74')."/>
            </criteria>
          </criteria></definition></definitions>
        </oval_definitions>'''
        oval = oval.replace(b"t-aws", b"t-aws-614").replace(
            b"linux-aws' running", b"linux-aws-6.14' running"
        ).replace(b"'linux-aws' kernel", b"'linux-aws-6.14' kernel")
        target = {"linux-image-6.8.0-149-generic", "linux-image-6.8.0-1069-aws-6.14"}
        parsed, _ = parse_ubuntu_cve_oval_xml(oval, target, running_kernel="6.8.0-149-generic")
        self.assertEqual(set(parsed), {"linux-image-6.8.0-149-generic"})
        self.assertEqual(parsed["linux-image-6.8.0-149-generic"][0]["fixed_version"], "6.8.0-149.149")

    def test_dirty_wrap_standalone_uname_test_and_arch_filter(self) -> None:
        oval = b"""<?xml version="1.0" encoding="UTF-8"?>
        <oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                          xmlns:unix-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#unix">
          <definitions>
            <definition id="oval:com.ubuntu.noble:def:20261459300000000" class="vulnerability">
              <metadata>
                <title>CVE-2026-145930 on Ubuntu 24.04 LTS (noble) - high</title>
                <reference source="CVE" ref_id="CVE-2026-145930" ref_url="https://www.cve.org/CVERecord?id=CVE-2026-145930"/>
                <description>Dirty Wrap kTLS plaintext ring wrap vulnerability.</description>
                <advisory>
                  <severity>High</severity>
                  <public_date>2026-12-16T00:00:00Z</public_date>
                  <cve href="https://ubuntu.com/security/CVE-2026-145930" priority="high" cvss_score="8.5" cvss_vector="CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N">CVE-2026-145930</cve>
                </advisory>
              </metadata>
              <criteria>
                <criteria operator="OR">
                  <criterion test_ref="tst:linux" comment="Is kernel 'linux' running?"/>
                  <criterion test_ref="tst:linux-aws" comment="Is kernel 'linux-aws' running?"/>
                  <criterion test_ref="tst:riscv" comment="Is kernel 'linux-riscv' running?"/>
                </criteria>
              </criteria>
            </definition>
            <definition id="oval:com.ubuntu.noble:def:201245420000000" class="vulnerability">
              <metadata>
                <title>CVE-2012-4542 on Ubuntu 24.04 LTS (noble) - low</title>
                <reference source="CVE" ref_id="CVE-2012-4542"/>
                <advisory>
                  <severity>Low</severity>
                  <cve href="https://ubuntu.com/security/CVE-2012-4542" priority="low">CVE-2012-4542</cve>
                </advisory>
              </metadata>
              <criteria>
                <criteria operator="OR">
                  <criterion test_ref="tst:linux" comment="Is kernel 'linux' running?"/>
                </criteria>
              </criteria>
            </definition>
            <definition id="oval:com.ubuntu.noble:def:99990001" class="vulnerability">
              <metadata>
                <title>CVE-2026-99991 riscv only</title>
                <reference source="CVE" ref_id="CVE-2026-99991"/>
                <advisory><severity>High</severity><cve priority="high" cvss_score="7.8">CVE-2026-99991</cve></advisory>
              </metadata>
              <criteria>
                <criterion test_ref="tst:riscv" comment="Is kernel 'linux-riscv' running?"/>
              </criteria>
            </definition>
          </definitions>
          <tests>
            <unix-def:uname_test id="tst:linux" comment="Is kernel 'linux' running?"><unix-def:state state_ref="ste:linux"/></unix-def:uname_test>
            <unix-def:uname_test id="tst:linux-aws" comment="Is kernel 'linux-aws' running?"><unix-def:state state_ref="ste:aws"/></unix-def:uname_test>
            <unix-def:uname_test id="tst:riscv" comment="Is kernel 'linux-riscv' running?"><unix-def:state state_ref="ste:riscv"/></unix-def:uname_test>
          </tests>
          <states>
            <unix-def:uname_state id="ste:linux"><unix-def:os_release operation="pattern match">6\\.8\\.0\\-\\d+(\\-generic)</unix-def:os_release></unix-def:uname_state>
            <unix-def:uname_state id="ste:aws"><unix-def:os_release operation="pattern match">7\\.0\\.0\\-\\d+(\\-aws)</unix-def:os_release></unix-def:uname_state>
            <unix-def:uname_state id="ste:riscv"><unix-def:machine_class>riscv64</unix-def:machine_class><unix-def:os_release operation="pattern match">6\\.8\\.0\\-\\d+(\\-generic)</unix-def:os_release></unix-def:uname_state>
          </states>
        </oval_definitions>
        """
        # Noble generic x86_64
        pkg_noble = PackageItem(
            category=PackageCategory.OS,
            ecosystem="Ubuntu:24.04:LTS",
            name="linux-image-6.8.0-149-generic",
            source_name="linux-signed",
            installed_version="6.8.0-149.149",
        )
        parsed_noble, _ = parse_ubuntu_cve_oval_xml(
            oval,
            target_packages={pkg_noble.name},
            running_kernel="6.8.0-149-generic",
            running_arch="x86_64",
        )
        findings_noble = match_ubuntu_findings([pkg_noble], parsed_noble, False, {}, {})
        by_cve = {f.vulnerability.vuln_id: f for f in findings_noble}
        self.assertIn("CVE-2026-145930", by_cve)
        self.assertEqual(by_cve["CVE-2026-145930"].patch_status, PatchStatus.UNPATCHED)
        self.assertEqual(by_cve["CVE-2026-145930"].vulnerability.severity, Severity.HIGH)
        self.assertEqual(by_cve["CVE-2026-145930"].vulnerability.cvss_score, 8.5)
        self.assertEqual(by_cve["CVE-2026-145930"].vulnerability.cvss_version, "4.0")
        self.assertEqual(by_cve["CVE-2026-145930"].vendor_url, "https://ubuntu.com/security/CVE-2026-145930")
        # Low-priority standalone kernel CVE must be WONT_FIX (deferred), not UNPATCHED noise
        self.assertEqual(by_cve["CVE-2012-4542"].patch_status, PatchStatus.WONT_FIX)
        # riscv64 machine_class must NOT match x86_64
        self.assertNotIn("CVE-2026-99991", by_cve)

        # Resolute aws x86_64
        pkg_aws = PackageItem(
            category=PackageCategory.OS,
            ecosystem="Ubuntu:26.04:LTS",
            name="linux-image-7.0.0-1021-aws",
            source_name="linux-signed-aws",
            installed_version="7.0.0-1021.22",
        )
        parsed_aws, _ = parse_ubuntu_cve_oval_xml(
            oval,
            target_packages={pkg_aws.name},
            running_kernel="7.0.0-1021-aws",
            running_arch="x86_64",
        )
        findings_aws = match_ubuntu_findings([pkg_aws], parsed_aws, False, {}, {})
        self.assertEqual([f.vulnerability.vuln_id for f in findings_aws], ["CVE-2026-145930"])
        self.assertEqual(findings_aws[0].patch_status, PatchStatus.UNPATCHED)

    def test_source_package_dedup_negligible_and_reboot_pending_kernel(self) -> None:
        oval = b"""<?xml version="1.0" encoding="UTF-8"?>
        <oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                          xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
          <definitions>
            <definition id="def:glibc" class="vulnerability">
              <metadata>
                <title>CVE-2016-20013 negligible glibc</title>
                <reference source="CVE" ref_id="CVE-2016-20013"/>
                <advisory>
                  <severity>Negligible</severity>
                  <cve href="https://ubuntu.com/security/CVE-2016-20013" priority="negligible" cvss_score="7.5" cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H">CVE-2016-20013</cve>
                </advisory>
              </metadata>
              <criteria>
                <criterion test_ref="tst:glibc" comment="glibc source package in noble, might be affected and may need fixing."/>
              </criteria>
            </definition>
            <definition id="def:kfixed" class="vulnerability">
              <metadata>
                <title>CVE-2026-63825 kernel fixed</title>
                <reference source="CVE" ref_id="CVE-2026-63825"/>
                <advisory><severity>Critical</severity><cve priority="critical" cvss_score="9.1">CVE-2026-63825</cve></advisory>
              </metadata>
              <criteria operator="AND">
                <criterion test_ref="tst:krun" comment="Is kernel 'linux' running?"/>
                <criterion test_ref="tst:kver" comment="'linux' kernel in noble was vulnerable but has been fixed (note: '6.8.0-151.151')."/>
              </criteria>
            </definition>
          </definitions>
          <tests>
            <linux-def:dpkginfo_test id="tst:glibc"><linux-def:object object_ref="obj:glibc"/></linux-def:dpkginfo_test>
          </tests>
          <objects>
            <linux-def:dpkginfo_object id="obj:glibc"><linux-def:name var_ref="var:glibc"/></linux-def:dpkginfo_object>
          </objects>
          <variables>
            <constant_variable id="var:glibc"><value>libc-bin</value><value>libc-dev-bin</value><value>locales</value></constant_variable>
          </variables>
        </oval_definitions>
        """
        pkgs = [
            PackageItem(category=PackageCategory.OS, ecosystem="Ubuntu:24.04:LTS", name="libc-bin", source_name="glibc", installed_version="2.39-0ubuntu8.13"),
            PackageItem(category=PackageCategory.OS, ecosystem="Ubuntu:24.04:LTS", name="libc-dev-bin", source_name="glibc", installed_version="2.39-0ubuntu8.13"),
            PackageItem(category=PackageCategory.OS, ecosystem="Ubuntu:24.04:LTS", name="locales", source_name="glibc", installed_version="2.39-0ubuntu8.13"),
            PackageItem(category=PackageCategory.OS, ecosystem="Ubuntu:24.04:LTS", name="linux-image-6.8.0-149-generic", source_name="linux-signed", installed_version="6.8.0-149.149"),
            PackageItem(category=PackageCategory.OS, ecosystem="Ubuntu:24.04:LTS", name="linux-image-6.8.0-155-generic", source_name="linux-signed", installed_version="6.8.0-155.155"),
        ]
        parsed, _ = parse_ubuntu_cve_oval_xml(
            oval,
            target_packages={p.name for p in pkgs},
            running_kernel="6.8.0-149-generic",
            running_arch="x86_64",
        )
        nvd_map = {"CVE-2016-20013": {"severity": "HIGH", "cvss_score": 7.5}}
        findings = match_ubuntu_findings(pkgs, parsed, False, nvd_map, {})
        glibc_findings = [f for f in findings if f.vulnerability.vuln_id == "CVE-2016-20013"]
        # 3 sibling binaries from source 'glibc' collapse into 1 finding
        self.assertEqual(len(glibc_findings), 1)
        self.assertEqual(glibc_findings[0].patch_status, PatchStatus.WONT_FIX)
        # Canonical 'negligible' is not inflated to HIGH by NVD
        self.assertEqual(glibc_findings[0].vulnerability.severity, Severity.LOW)

        kernel_findings = [f for f in findings if f.vulnerability.vuln_id == "CVE-2026-63825"]
        self.assertEqual(len(kernel_findings), 1)
        self.assertEqual(kernel_findings[0].patch_status, PatchStatus.PATCHED_AVAILABLE)
        self.assertIn("reboot", kernel_findings[0].remediation_cmd or "")
        self.assertEqual(kernel_findings[0].vulnerability.cvss_score, 9.1)

    def test_multiarch_suffix_matches_oval_package_name(self) -> None:
        oval = b"""<?xml version="1.0" encoding="UTF-8"?>
        <oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                          xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
          <definitions>
            <definition id="def:krb5" class="vulnerability">
              <metadata>
                <title>CVE-2026-131918 krb5</title>
                <reference source="CVE" ref_id="CVE-2026-131918"/>
                <advisory><severity>Medium</severity><cve priority="medium" cvss_score="5.3">CVE-2026-131918</cve></advisory>
              </metadata>
              <criteria>
                <criterion test_ref="tst:krb5" comment="krb5 source package in noble, was vulnerable but has been fixed."/>
              </criteria>
            </definition>
          </definitions>
          <tests>
            <linux-def:dpkginfo_test id="tst:krb5">
              <linux-def:object object_ref="obj:krb5"/>
              <linux-def:state state_ref="ste:krb5"/>
            </linux-def:dpkginfo_test>
          </tests>
          <objects>
            <linux-def:dpkginfo_object id="obj:krb5"><linux-def:name var_ref="var:krb5"/></linux-def:dpkginfo_object>
          </objects>
          <states>
            <linux-def:dpkginfo_state id="ste:krb5"><linux-def:evr>1.20.1-6ubuntu2.13</linux-def:evr></linux-def:dpkginfo_state>
          </states>
          <variables>
            <constant_variable id="var:krb5"><value>libkrb5-3</value></constant_variable>
          </variables>
        </oval_definitions>
        """
        pkg = PackageItem(
            category=PackageCategory.OS,
            ecosystem="Ubuntu:24.04:LTS",
            name="libkrb5-3:amd64",
            source_name="krb5",
            installed_version="1.20.1-6ubuntu2.12",
        )
        parsed, _ = parse_ubuntu_cve_oval_xml(oval, target_packages={pkg.name})
        self.assertIn("libkrb5-3", parsed)
        findings = match_ubuntu_findings([pkg], parsed, False, {}, {})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].vulnerability.vuln_id, "CVE-2026-131918")
        self.assertEqual(findings[0].fixed_version, "1.20.1-6ubuntu2.13")

    def test_usn_oval_overlay_and_esm_labeling(self) -> None:
        cve_oval = b"""<?xml version="1.0" encoding="UTF-8"?>
        <oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                          xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
          <definitions>
            <definition id="def:jq" class="vulnerability">
              <metadata>
                <title>CVE-2026-40612 jq</title>
                <reference source="CVE" ref_id="CVE-2026-40612"/>
                <advisory><severity>Medium</severity><cve priority="medium" cvss_score="5.4">CVE-2026-40612</cve></advisory>
              </metadata>
              <criteria>
                <criterion test_ref="tst:jq" comment="jq source package in noble, might be affected and may need fixing."/>
              </criteria>
            </definition>
          </definitions>
          <tests><linux-def:dpkginfo_test id="tst:jq"><linux-def:object object_ref="obj:jq"/></linux-def:dpkginfo_test></tests>
          <objects><linux-def:dpkginfo_object id="obj:jq"><linux-def:name>jq</linux-def:name></linux-def:dpkginfo_object></objects>
        </oval_definitions>
        """
        usn_oval = b"""<?xml version="1.0" encoding="UTF-8"?>
        <oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                          xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
          <definitions>
            <definition id="oval:com.ubuntu.noble:def:978220000000" class="patch">
              <metadata>
                <title>USN-9782-2 -- jq vulnerabilities</title>
                <reference source="USN" ref_id="USN-9782-2" ref_url="https://ubuntu.com/security/notices/USN-9782-2"/>
                <reference source="CVE" ref_id="CVE-2026-40612"/>
                <advisory>
                  <issued date="2026-12-21T14:53:19Z"/>
                  <cve href="https://ubuntu.com/security/CVE-2026-40612" priority="medium" cvss_score="5.4" cvss_vector="CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N">CVE-2026-40612</cve>
                </advisory>
              </metadata>
              <criteria>
                <criterion test_ref="tst:usn:jq" comment="jq package version is less than 1.7.1-3ubuntu0.24.04.4"/>
              </criteria>
            </definition>
            <definition id="oval:com.ubuntu.noble:def:999990000000" class="patch">
              <metadata>
                <title>USN-9999-1 -- pip ESM</title>
                <reference source="USN" ref_id="USN-9999-1" ref_url="https://ubuntu.com/security/notices/USN-9999-1"/>
                <reference source="CVE" ref_id="CVE-2025-66418"/>
                <advisory><cve href="https://ubuntu.com/security/CVE-2025-66418" priority="medium">CVE-2025-66418</cve></advisory>
              </metadata>
              <criteria>
                <criterion test_ref="tst:usn:pip" comment="pip ESM fix"/>
              </criteria>
            </definition>
          </definitions>
          <tests>
            <linux-def:dpkginfo_test id="tst:usn:jq"><linux-def:object object_ref="obj:jq"/><linux-def:state state_ref="ste:jq"/></linux-def:dpkginfo_test>
            <linux-def:dpkginfo_test id="tst:usn:pip"><linux-def:object object_ref="obj:pip"/><linux-def:state state_ref="ste:pip"/></linux-def:dpkginfo_test>
          </tests>
          <objects>
            <linux-def:dpkginfo_object id="obj:jq"><linux-def:name var_ref="var:jq"/></linux-def:dpkginfo_object>
            <linux-def:dpkginfo_object id="obj:pip"><linux-def:name>python3-pip-whl</linux-def:name></linux-def:dpkginfo_object>
          </objects>
          <states>
            <linux-def:dpkginfo_state id="ste:jq"><linux-def:evr>1.7.1-3ubuntu0.24.04.4</linux-def:evr></linux-def:dpkginfo_state>
            <linux-def:dpkginfo_state id="ste:pip"><linux-def:evr>24.0+dfsg-1ubuntu1.3+esm1</linux-def:evr></linux-def:dpkginfo_state>
          </states>
          <variables>
            <constant_variable id="var:jq"><value>jq</value><value>libjq1</value></constant_variable>
          </variables>
        </oval_definitions>
        """
        pkgs = [
            PackageItem(category=PackageCategory.OS, ecosystem="Ubuntu:24.04:LTS", name="jq", source_name="jq", installed_version="1.7.1-3ubuntu0.24.04.3", candidate_version="1.7.1-3ubuntu0.24.04.4", is_upgradable=True),
            PackageItem(category=PackageCategory.OS, ecosystem="Ubuntu:24.04:LTS", name="python3-pip-whl", source_name="python-pip", installed_version="24.0+dfsg-1ubuntu1.3"),
        ]
        target = {p.name for p in pkgs}
        cve_matches, _ = parse_ubuntu_cve_oval_xml(cve_oval, target_packages=target)
        usn_fixes, usn_defs = parse_ubuntu_usn_oval_xml(usn_oval, target_packages=target)
        self.assertEqual(usn_defs, 2)
        merged = merge_usn_fixes_into_oval(cve_matches, usn_fixes)
        findings = match_ubuntu_findings(pkgs, merged, False, {}, {})
        by_cve = {f.vulnerability.vuln_id: f for f in findings}

        self.assertEqual(by_cve["CVE-2026-40612"].patch_status, PatchStatus.PATCHED_AVAILABLE)
        self.assertEqual(by_cve["CVE-2026-40612"].fixed_version, "1.7.1-3ubuntu0.24.04.4")
        self.assertEqual(by_cve["CVE-2026-40612"].vendor_advisory_id, "USN-9782-2")
        self.assertEqual(by_cve["CVE-2026-40612"].vendor_status_raw, "fixed")

        self.assertEqual(by_cve["CVE-2025-66418"].patch_status, PatchStatus.PATCHED_UPSTREAM_ONLY)
        self.assertEqual(by_cve["CVE-2025-66418"].vendor_status_raw, "fixed_esm")
        self.assertIn("Ubuntu Pro (ESM)", by_cve["CVE-2025-66418"].vendor_status_note or "")
        self.assertIn("pro attach", by_cve["CVE-2025-66418"].remediation_cmd or "")

    def test_fase3_usn_json_fallback_kernel_pending_and_peripheral_tagging(self) -> None:
        from patchmon.engine.matcher import classify_kernel_subsystem

        # 1. Canonical USN notice JSON extraction
        notice_doc = {
            "id": "USN-9782-2",
            "summary": "Several security issues were fixed in jq.",
            "published": "2026-12-21T14:53:19Z",
            "cves_ids": ["CVE-2026-40612"],
            "release_packages": {
                "noble": [
                    {"name": "jq", "version": "1.7.1-3ubuntu0.24.04.4", "is_source": True},
                    {"name": "jq", "version": "1.7.1-3ubuntu0.24.04.4", "is_source": False, "pocket": "security"},
                ]
            },
        }
        fixes = extract_usn_notice_fixes(notice_doc, "noble", target_packages={"jq"})
        self.assertIn(("jq", "CVE-2026-40612"), fixes)
        self.assertEqual(fixes[("jq", "CVE-2026-40612")]["fixed_version"], "1.7.1-3ubuntu0.24.04.4")
        self.assertEqual(fixes[("jq", "CVE-2026-40612")]["vendor_advisory_id"], "USN-9782-2")
        self.assertFalse(fixes[("jq", "CVE-2026-40612")]["is_esm"])

        # 2. Kernel API pending vs needed classification
        api_pending = {
            "packages": [
                {"name": "linux", "statuses": [{"release_codename": "noble", "status": "pending", "description": "6.8.0-163.163"}]}
            ]
        }
        self.assertEqual(extract_kernel_api_status(api_pending, "noble", "linux")[0], "pending")
        self.assertEqual(extract_kernel_api_status(api_pending, "noble", "linux")[1], "6.8.0-163.163")

        api_needed = {
            "mitigation": "sudo sysctl -w kernel.unprivileged_userns_clone=0",
            "packages": [
                {"name": "linux-aws", "statuses": [{"release_codename": "resolute", "status": "needed", "description": ""}]}
            ],
        }
        res_needed = extract_kernel_api_status(api_needed, "resolute", "linux-aws")
        self.assertEqual(res_needed[0], "needed")
        self.assertIn("Mitigasi resmi Canonical:", res_needed[2])
        self.assertIn("kernel.unprivileged_userns_clone=0", res_needed[2])

        # 3. Peripheral kernel subsystem tagging must NEVER tag core server/container subsystems
        self.assertEqual(classify_kernel_subsystem("android: binder: stop use-after-free"), "android_binder")
        self.assertEqual(classify_kernel_subsystem("drm/amdgpu: reject malformed cs"), "gpu_drm")
        self.assertIsNone(classify_kernel_subsystem("tls: set the copy cursor before cloning plaintext"))
        self.assertIsNone(classify_kernel_subsystem("ext4: guard against EA inode corruption"))

        pkg = PackageItem(
            category=PackageCategory.OS,
            ecosystem="Ubuntu:24.04:LTS",
            name="linux-image-6.8.0-149-generic",
            source_name="linux-signed",
            installed_version="6.8.0-149.149",
        )
        oval_map = {
            pkg.name: [
                {
                    "vuln_id": "CVE-2022-50240",
                    "description": "In the Linux kernel: android: binder: stop race",
                    "severity": "HIGH",
                    "status": "needed",
                    "fixed_version": None,
                },
                {
                    "vuln_id": "CVE-2026-145930",
                    "description": "In the Linux kernel: tls: set the copy cursor before cloning plaintext",
                    "severity": "HIGH",
                    "status": "needed",
                    "fixed_version": None,
                },
            ]
        }
        findings = match_ubuntu_findings([pkg], oval_map, False, {}, {})
        by_cve = {f.vulnerability.vuln_id: f for f in findings}
        self.assertEqual(by_cve["CVE-2022-50240"].vendor_status_raw, "needed_peripheral:android_binder")
        self.assertEqual(by_cve["CVE-2026-145930"].vendor_status_raw, "needed")

        # 4. enrich_kernel_pending_statuses must filter by loaded_modules & sort numerically so CVE-2026-145930 beats shorter string IDs
        import asyncio
        import tempfile
        from patchmon.feeds.http_client import CachedFeedFetcher
        from patchmon.feeds.ubuntu_tracker import UbuntuTrackerFeed

        with tempfile.TemporaryDirectory() as tmp_ub:
            fetcher = CachedFeedFetcher(cache_dir=tmp_ub)
            feed = UbuntuTrackerFeed(fetcher, "https://security-metadata.canonical.com/oval", "https://ubuntu.com/security")
            looked_up: list[str] = []

            async def _fake_detail(cve_id: str):
                looked_up.append(cve_id)
                return {
                    "mitigation": "echo 'install tls /bin/false' | sudo tee /etc/modprobe.d/dirtywrap.conf",
                    "packages": [{"name": "linux", "statuses": [{"release_codename": "noble", "status": "needed", "description": ""}]}],
                }

            feed.fetch_cve_detail = _fake_detail  # type: ignore[method-assign]
            oval_rich = {
                pkg.name: [
                    {"vuln_id": "CVE-2026-9999", "description": "In the Linux kernel: android: binder: foo", "severity": "HIGH", "status": "needed", "fixed_version": None},
                    {"vuln_id": "CVE-2026-53284", "description": "In the Linux kernel: btrfs: bar", "severity": "HIGH", "status": "needed", "fixed_version": None},
                    {"vuln_id": "CVE-2026-145930", "description": "In the Linux kernel: tls: set the copy cursor", "severity": "HIGH", "status": "needed", "fixed_version": None},
                ]
            }
            asyncio.run(feed.enrich_kernel_pending_statuses(oval_rich, "noble", "6.8.0-149-generic", max_lookups=1, loaded_modules=["tls"]))
            self.assertEqual(looked_up, ["CVE-2026-145930"])
            self.assertIn("Mitigasi resmi Canonical:", oval_rich[pkg.name][2]["status_note"])


if __name__ == "__main__":
    unittest.main()
