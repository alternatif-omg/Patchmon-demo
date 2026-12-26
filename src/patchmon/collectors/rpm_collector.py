"""RHEL / Rocky Linux / AlmaLinux (rpm + dnf) package collector."""

from __future__ import annotations

import re
from typing import Optional

from patchmon.collectors.base import BaseDistroAdapter, run_command
from patchmon.models import PackageCategory, PackageItem


def _source_name_from_srpm(srpm: str) -> Optional[str]:
    if not srpm or srpm == "(none)":
        return None
    # e.g. openssl-3.0.7-27.el9.src.rpm -> openssl
    m = re.match(r"^(.+?)-[^-]+-[^-]+\.src\.rpm$", srpm)
    return m.group(1) if m else srpm


def parse_rpm_qa_output(
    stdout: str,
    ecosystem: str,
    upgradable_map: Optional[dict[str, tuple[str, bool]]] = None,
) -> list[PackageItem]:
    upgradable_map = upgradable_map or {}
    packages: list[PackageItem] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        name, srpm, evr = parts[:3]
        if evr.startswith("0:"):
            evr = evr[2:]
        cand = upgradable_map.get(name)
        packages.append(
            PackageItem(
                category=PackageCategory.OS,
                ecosystem=ecosystem,
                name=name,
                source_name=_source_name_from_srpm(srpm) or name,
                installed_version=evr,
                candidate_version=cand[0] if cand else None,
                is_upgradable=cand is not None,
                is_security_update=cand[1] if cand else False,
            )
        )
    return packages


class RpmDistroAdapter(BaseDistroAdapter):
    """Distro adapter for RHEL, Rocky Linux, and AlmaLinux."""

    def get_upgradable_map(self) -> dict[str, tuple[str, bool]]:
        security_pkgs: set[str] = set()
        rc_sec, out_sec, _ = run_command(["dnf", "-q", "updateinfo", "list", "security", "--available"], timeout=45)
        if rc_sec == 0 and out_sec:
            for line in out_sec.splitlines():
                cols = line.split()
                if len(cols) >= 3:
                    pkg = cols[-1].rsplit(".", 1)[0].rsplit("-", 2)[0]
                    security_pkgs.add(pkg)

        rc, stdout, _ = run_command(["dnf", "-q", "check-update"], timeout=45)
        if rc not in (0, 100) or not stdout:
            return {}
        result: dict[str, tuple[str, bool]] = {}
        for line in stdout.splitlines():
            cols = line.split()
            if len(cols) < 3 or "." not in cols[0]:
                continue
            pkg_name = cols[0].rsplit(".", 1)[0]
            cand_ver = cols[1]
            result[pkg_name] = (cand_ver, pkg_name in security_pkgs)
        return result

    def _rpm_db_args(self) -> list[str]:
        if self.host_root:
            return ["--dbpath", f"{self.host_root}/var/lib/rpm"]
        return []

    def collect_packages(self) -> list[PackageItem]:
        rc, stdout, _ = run_command(
            ["rpm", *self._rpm_db_args(), "-qa", "--queryformat", "%{NAME}\t%{SOURCERPM}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"],
            timeout=30,
        )
        if rc != 0 or not stdout:
            return []
        upgradable_map = self.get_upgradable_map()
        return parse_rpm_qa_output(stdout, self.ecosystem, upgradable_map)

    def get_installed_kernels(self) -> list[str]:
        rc, stdout, _ = run_command(
            ["rpm", *self._rpm_db_args(), "-q", "kernel", "--queryformat", "%{VERSION}-%{RELEASE}\n"],
            timeout=15,
        )
        if rc != 0 or not stdout:
            return []
        return [line.strip() for line in stdout.splitlines() if line.strip() and "not installed" not in line]

    def build_upgrade_command(self, package_name: str) -> str:
        return f"sudo dnf upgrade -y {package_name}"
