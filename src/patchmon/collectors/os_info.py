"""OS metadata collector (/etc/os-release, hostname, arch, uptime)."""

from __future__ import annotations

import os
import platform
import re
import socket
from pathlib import Path
from typing import Optional

from patchmon.collectors.base import host_path


def parse_os_release(content: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k.strip()] = v.strip().strip('"').strip("'")
    return data


def osv_os_ecosystem(os_id: str, os_version: str, os_name: str = "") -> str:
    """Map Linux distro ID + version to canonical OSV.dev ecosystem string."""
    os_id_l = os_id.lower()
    major = os_version.split(".", 1)[0]
    if os_id_l == "debian":
        return f"Debian:{major}" if major else "Debian"
    if os_id_l == "alpine":
        match = re.match(r"v?(\d+\.\d+)", os_version.strip())
        return f"Alpine:v{match.group(1)}" if match else "Alpine"
    if os_id_l == "ubuntu":
        # Ubuntu LTS releases (20.04, 22.04, 24.04, ...)
        parts = os_version.split(".")
        if len(parts) >= 2 and parts[0].isdigit() and int(parts[0]) % 2 == 0 and parts[1] == "04":
            return f"Ubuntu:{parts[0]}.{parts[1]}:LTS"
        return f"Ubuntu:{os_version}" if os_version else "Ubuntu"
    if os_id_l == "rocky":
        return f"Rocky Linux:{major}" if major else "Rocky Linux"
    if os_id_l == "almalinux":
        return f"AlmaLinux:{major}" if major else "AlmaLinux"
    if os_id_l in {"rhel", "redhat"}:
        return f"Red Hat:{major}" if major else "Red Hat"
    return os_name or os_id or "Linux"


def read_uptime_seconds(proc_uptime: Path = Path("/proc/uptime")) -> Optional[int]:
    try:
        if proc_uptime.exists():
            first = proc_uptime.read_text(encoding="utf-8").split()[0]
            return int(float(first))
    except Exception:
        pass
    return None


def collect_os_info(
    os_release_path: Optional[Path] = None,
    host_root: str = "",
) -> dict[str, str | int | None]:
    hostname = os.environ.get("PATCHMON_HOST_HOSTNAME", "").strip()
    if not hostname and host_root:
        etc_hostname = host_path(host_root, "/etc/hostname")
        if etc_hostname.exists():
            hostname = etc_hostname.read_text(encoding="utf-8", errors="replace").strip()
    if not hostname:
        hostname = socket.gethostname()

    arch = platform.machine() or "unknown"
    uptime = read_uptime_seconds(host_path(host_root, "/proc/uptime"))
    resolved_os_release = os_release_path or host_path(host_root, "/etc/os-release")

    if resolved_os_release.exists():
        parsed = parse_os_release(resolved_os_release.read_text(encoding="utf-8", errors="replace"))
        os_id = parsed.get("ID", "linux").lower()
        os_name = parsed.get("NAME", parsed.get("PRETTY_NAME", os_id))
        os_version = parsed.get("VERSION_ID", "")
        os_codename = parsed.get("VERSION_CODENAME") or parsed.get("UBUNTU_CODENAME")
    else:
        os_id = platform.system().lower()
        os_name = platform.system()
        os_version = platform.release()
        os_codename = None

    return {
        "hostname": hostname,
        "os_id": os_id,
        "os_name": os_name,
        "os_version": os_version,
        "os_codename": os_codename,
        "arch": arch,
        "uptime_seconds": uptime,
        "ecosystem": osv_os_ecosystem(os_id, os_version, os_name),
    }
