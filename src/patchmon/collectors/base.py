"""Base collector utilities and distro adapter interface."""

from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from patchmon.models import PackageItem


def host_path(host_root: str, abs_path: str) -> Path:
    """Resolve an absolute host path under optional PATCHMON_HOST_ROOT (for Docker agent)."""
    root = host_root.rstrip("/\\")
    if not root:
        return Path(abs_path)
    rel = abs_path.lstrip("/\\")
    return Path(root) / rel


def run_command(args: list[str], timeout: int = 30) -> tuple[int, str, str]:
    """Run a system command safely without raising on non-zero exits or missing binaries."""
    exe = shutil.which(args[0])
    if not exe:
        return 127, "", f"Command not found: {args[0]}"
    try:
        proc = subprocess.run(
            [exe, *args[1:]],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out: {' '.join(args)}"
    except Exception as exc:
        return 1, "", str(exc)


class BaseDistroAdapter(ABC):
    """Abstract adapter separating OS package inventory across Linux families."""

    def __init__(self, ecosystem: str, host_root: str = "") -> None:
        self.ecosystem = ecosystem
        self.host_root = host_root.rstrip("/\\")

    @abstractmethod
    def collect_packages(self) -> list[PackageItem]:
        """Return installed OS packages with optional candidate/upgradable info."""

    @abstractmethod
    def get_installed_kernels(self) -> list[str]:
        """Return installed kernel versions detected from OS packages."""

    def build_upgrade_command(self, package_name: str) -> Optional[str]:
        return None
