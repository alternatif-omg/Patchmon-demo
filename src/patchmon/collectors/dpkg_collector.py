"""Debian/Ubuntu (dpkg + apt) package collector."""

from __future__ import annotations

import re
from typing import Optional

from patchmon.collectors.base import BaseDistroAdapter, run_command
from patchmon.models import PackageCategory, PackageItem


def parse_dpkg_query_output(
    stdout: str,
    ecosystem: str,
    upgradable_map: Optional[dict[str, tuple[str, bool]]] = None,
) -> list[PackageItem]:
    """Parse dpkg-query tab-separated output into PackageItem models."""
    upgradable_map = upgradable_map or {}
    packages: list[PackageItem] = []

    for line in stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        binary_pkg, source_field, source_ver, installed_ver, status = parts[:5]
        if "installed" not in status:
            continue

        # dpkg source:Package can be "openssl (3.0.2-0ubuntu1)" or empty
        source_name = source_field.split(" ", 1)[0].strip() if source_field.strip() else binary_pkg
        cand = upgradable_map.get(binary_pkg)
        candidate_version = cand[0] if cand else None
        is_security = cand[1] if cand else False

        packages.append(
            PackageItem(
                category=PackageCategory.OS,
                ecosystem=ecosystem,
                name=binary_pkg,
                source_name=source_name,
                installed_version=installed_ver.strip(),
                candidate_version=candidate_version,
                is_upgradable=candidate_version is not None,
                is_security_update=is_security,
                extra={"source_version": source_ver.strip()} if source_ver.strip() else {},
            )
        )
    return packages


def parse_apt_upgradable_output(stdout: str) -> dict[str, tuple[str, bool]]:
    """Parse `apt list --upgradable` output into {pkg: (candidate_ver, is_security)}."""
    result: dict[str, tuple[str, bool]] = {}
    pattern = re.compile(r"^([^\s/]+)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from:\s+([^\]]+)\]")
    for line in stdout.splitlines():
        m = pattern.match(line.strip())
        if not m:
            continue
        pkg_name, pocket, candidate_ver, _ = m.groups()
        is_security = "-security" in pocket.lower() or "security" in pocket.lower()
        result[pkg_name] = (candidate_ver, is_security)
    return result


class DpkgDistroAdapter(BaseDistroAdapter):
    """Distro adapter for Debian and Ubuntu systems."""

    def _dpkg_admindir_args(self) -> list[str]:
        if self.host_root:
            return [f"--admindir={self.host_root}/var/lib/dpkg"]
        return []

    def get_upgradable_map(self) -> dict[str, tuple[str, bool]]:
        if not self.host_root:
            rc, stdout, _ = run_command(["apt", "list", "--upgradable"], timeout=30)
            if rc == 0 and stdout:
                return parse_apt_upgradable_output(stdout)
            apt_cmd = ["apt-get", "-s", "-o", "Debug::NoLocking=true", "dist-upgrade"]
        else:
            apt_cmd = [
                "apt-get",
                "-s",
                "-o", f"Dir::State::status={self.host_root}/var/lib/dpkg/status",
                "-o", f"Dir::State::lists={self.host_root}/var/lib/apt/lists",
                "-o", f"Dir::Etc::sourcelist={self.host_root}/etc/apt/sources.list",
                "-o", f"Dir::Etc::sourceparts={self.host_root}/etc/apt/sources.list.d",
                "-o", "Debug::NoLocking=true",
                "dist-upgrade",
            ]

        rc2, stdout2, _ = run_command(apt_cmd, timeout=30)
        if rc2 != 0 or not stdout2:
            return {}
        result: dict[str, tuple[str, bool]] = {}
        inst_re = re.compile(r"^Inst\s+(\S+)\s+\[[^\]]+\]\s+\((\S+)\s+([^\)]+)\)")
        for line in stdout2.splitlines():
            m = inst_re.match(line.strip())
            if m:
                pkg, cand_ver, origin = m.groups()
                result[pkg] = (cand_ver, "security" in origin.lower())
        return result

    def collect_packages(self) -> list[PackageItem]:
        rc, stdout, _ = run_command(
            [
                "dpkg-query",
                *self._dpkg_admindir_args(),
                "-W",
                "-f=${binary:Package}\t${source:Package}\t${source:Version}\t${Version}\t${Status}\n",
            ],
            timeout=30,
        )
        if rc != 0 or not stdout:
            return []
        upgradable_map = self.get_upgradable_map()
        return parse_dpkg_query_output(stdout, self.ecosystem, upgradable_map)

    def get_installed_kernels(self) -> list[str]:
        rc, stdout, _ = run_command(
            [
                "dpkg-query",
                *self._dpkg_admindir_args(),
                "-W",
                "-f=${binary:Package}\t${Version}\t${Status}\n",
                "linux-image-*",
            ],
            timeout=15,
        )
        if rc != 0 or not stdout:
            return []
        versions: list[str] = []
        for line in stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 3 or "installed" not in parts[2]:
                continue
            pkg_name, ver = parts[0], parts[1]
            # Prefer concrete kernel image packages e.g. linux-image-6.8.0-45-generic
            m = re.match(r"^linux-image-(\d+\.\d+[^\s]*)$", pkg_name)
            if m:
                versions.append(m.group(1))
            elif pkg_name == "linux-image-amd64":
                versions.append(ver)
        return versions

    def build_upgrade_command(self, package_name: str) -> str:
        return f"sudo apt-get update && sudo apt-get install --only-upgrade {package_name}"
