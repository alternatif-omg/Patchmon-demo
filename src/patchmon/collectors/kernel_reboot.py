"""Kernel version and pending reboot detector."""

from __future__ import annotations

import platform
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from patchmon.collectors.base import BaseDistroAdapter, host_path, run_command
from patchmon.models import HostSnapshot


def _normalize_kernel_base(version_str: str) -> str:
    # Strip trailing arch/flavor suffix like -generic, -amd64, .x86_64
    cleaned = re.sub(r"-(generic|lowlatency|cloud-amd64|amd64|arm64|aws|azure|gcp).*$", "", version_str)
    cleaned = re.sub(r"\.(x86_64|aarch64|el\d+.*)$", "", cleaned)
    return cleaned


def _parse_kernel_tuple(version_str: str) -> tuple[int, ...]:
    nums = [int(n) for n in re.findall(r"\d+", version_str)]
    return tuple(nums)


def collect_loaded_modules(modules_file: Optional[Path] = None, host_root: str = "") -> list[str]:
    """Read active kernel module names from /proc/modules (read-only)."""
    mod_path = modules_file or host_path(host_root, "/proc/modules")
    try:
        if not mod_path.exists():
            return []
        mods: set[str] = set()
        for line in mod_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if parts:
                mods.add(parts[0].strip().lower().replace("-", "_"))
        return sorted(mods)
    except OSError:
        return []


def collect_kernel_and_reboot(
    os_info: dict,
    distro_adapter: Optional[BaseDistroAdapter] = None,
    previous_reboot_since: Optional[str] = None,
    reboot_required_file: Optional[Path] = None,
    reboot_pkgs_file: Optional[Path] = None,
    host_root: str = "",
) -> HostSnapshot:
    reboot_required_file = reboot_required_file or host_path(host_root, "/var/run/reboot-required")
    reboot_pkgs_file = reboot_pkgs_file or host_path(host_root, "/var/run/reboot-required.pkgs")
    kernel_running = platform.release()
    installed_kernels = distro_adapter.get_installed_kernels() if distro_adapter else []

    kernel_latest_installed: Optional[str] = None
    kernel_reboot_pending = False
    unique_kernels = sorted(set(installed_kernels), key=_parse_kernel_tuple, reverse=True)
    inactive_kernels: list[str] = []
    if unique_kernels:
        kernel_latest_installed = unique_kernels[0]
        running_base = _normalize_kernel_base(kernel_running)
        running_tuple = _parse_kernel_tuple(running_base)
        latest_base = _normalize_kernel_base(kernel_latest_installed)
        latest_tuple = _parse_kernel_tuple(latest_base)
        if latest_tuple > running_tuple:
            kernel_reboot_pending = True
        for k in unique_kernels:
            k_base = _normalize_kernel_base(k)
            if k_base == running_base:
                continue
            # Newer installed kernel awaiting reboot is tracked in kernel_latest_installed; older ones stay in inactive_kernels
            if kernel_reboot_pending and k == kernel_latest_installed:
                continue
            inactive_kernels.append(k)

    reboot_packages: list[str] = []
    reboot_required = kernel_reboot_pending

    if reboot_required_file.exists():
        reboot_required = True
        if reboot_pkgs_file.exists():
            reboot_packages = [
                line.strip()
                for line in reboot_pkgs_file.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip()
            ]
    elif str(os_info.get("os_id", "")).lower() in {"rhel", "rocky", "almalinux", "centos", "fedora"}:
        rc, _, _ = run_command(["needs-restarting", "-r"], timeout=15)
        if rc == 1:
            reboot_required = True

    now = datetime.now(timezone.utc)
    reboot_required_since: Optional[str] = None
    reboot_days_pending = 0
    if reboot_required:
        reboot_required_since = previous_reboot_since or now.strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            since_dt = datetime.fromisoformat(reboot_required_since.replace("Z", "+00:00"))
            reboot_days_pending = max(0, (now - since_dt).days)
        except ValueError:
            reboot_days_pending = 0

    return HostSnapshot(
        hostname=str(os_info["hostname"]),
        os_name=str(os_info["os_name"]),
        os_id=str(os_info["os_id"]),
        os_version=str(os_info["os_version"]),
        os_codename=os_info.get("os_codename"),
        arch=str(os_info["arch"]),
        kernel_running=kernel_running,
        kernel_latest_installed=kernel_latest_installed,
        kernel_reboot_pending=kernel_reboot_pending,
        installed_kernels=unique_kernels,
        inactive_kernels=inactive_kernels,
        loaded_modules=collect_loaded_modules(host_root=host_root),
        reboot_required=reboot_required,
        reboot_required_since=reboot_required_since,
        reboot_days_pending=reboot_days_pending,
        reboot_packages=reboot_packages,
        uptime_seconds=os_info.get("uptime_seconds"),
    )
