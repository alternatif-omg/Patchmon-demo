"""Language runtime version collector (Python, Node.js, Java, PHP, Go)."""

from __future__ import annotations

import re
import shutil
from typing import Optional

from patchmon.collectors.base import run_command
from patchmon.models import PackageCategory, PackageItem


def _extract_version(pattern: str, text: str) -> Optional[str]:
    m = re.search(pattern, text)
    return m.group(1) if m else None


def infer_runtimes_from_os_packages(os_packages: list[PackageItem]) -> list[PackageItem]:
    """Infer host runtime versions from OS packages when scanning a host filesystem from Docker."""
    runtimes: list[PackageItem] = []
    seen: set[str] = set()
    rules = [
        ("python", {"python3", "python3-minimal"}, r"^(\d+\.\d+\.\d+)", "python"),
        ("nodejs", {"nodejs"}, r"^(\d+\.\d+\.\d+)", "nodejs"),
        ("php", {"php-common", "php-cli", "php"}, r"^(?:\d+:)?(\d+\.\d+\.\d+)", "php"),
        ("go", {"golang-go", "golang"}, r"^(?:\d+:)?(\d+\.\d+(?:\.\d+)?)", "go"),
        ("java", {"openjdk-17-jre-headless", "openjdk-21-jre-headless", "openjdk-11-jre-headless", "openjdk-8-jre-headless"}, r"^(\d+)", "eclipse-temurin"),
        ("nginx", {"nginx", "nginx-core", "nginx-full", "nginx-light"}, r"^(?:\d+:)?(\d+\.\d+\.\d+)", "nginx"),
        ("apache", {"apache2", "apache2-bin"}, r"^(?:\d+:)?(\d+\.\d+\.\d+)", "apache"),
        ("postgresql", {"postgresql", "postgresql-17", "postgresql-16", "postgresql-15", "postgresql-14", "postgresql-13"}, r"^(?:\d+:)?(\d+(?:\.\d+)?)", "postgresql"),
        ("mariadb", {"mariadb-server"}, r"^(?:\d+:)?(\d+\.\d+(?:\.\d+)?)", "mariadb"),
        ("mysql", {"mysql-server"}, r"^(?:\d+:)?(\d+\.\d+(?:\.\d+)?)", "mysql"),
        ("redis", {"redis-server"}, r"^(?:\d+:)?(\d+\.\d+(?:\.\d+)?)", "redis"),
    ]
    by_name = {p.name: p for p in os_packages}
    for rt_name, pkg_names, regex, eol_slug in rules:
        if rt_name in seen:
            continue
        for pname in pkg_names:
            pkg = by_name.get(pname)
            if not pkg:
                continue
            ver = _extract_version(regex, pkg.installed_version)
            if rt_name == "java" and not ver:
                m_j = re.search(r"openjdk-(\d+)", pname)
                ver = m_j.group(1) if m_j else None
            if ver:
                seen.add(rt_name)
                runtimes.append(
                    PackageItem(
                        category=PackageCategory.RUNTIME,
                        ecosystem="Runtime",
                        name=rt_name,
                        installed_version=ver,
                        location_path=f"os-pkg:{pname}",
                        extra={"eol_slug": eol_slug, "normalized_version": ver},
                    )
                )
                break
    return runtimes


_DOCKER_RUNTIME_RULES: dict[str, tuple[str, str, str]] = {
    "php": ("php", "php", r"^(\d+\.\d+(?:\.\d+)?)"),
    "node": ("nodejs", "nodejs", r"^v?(\d+(?:\.\d+\.\d+)?)"),
    "nodejs": ("nodejs", "nodejs", r"^v?(\d+(?:\.\d+\.\d+)?)"),
    "python": ("python", "python", r"^(\d+\.\d+(?:\.\d+)?)"),
    "golang": ("go", "go", r"^(\d+\.\d+(?:\.\d+)?)"),
    "eclipse-temurin": ("java", "eclipse-temurin", r"^(\d+)"),
    "openjdk": ("java", "eclipse-temurin", r"^(\d+)"),
    "nginx": ("nginx", "nginx", r"^(\d+\.\d+(?:\.\d+)?)"),
    "httpd": ("apache", "apache", r"^(\d+\.\d+(?:\.\d+)?)"),
    "postgres": ("postgresql", "postgresql", r"^(\d+(?:\.\d+)?)"),
    "postgresql": ("postgresql", "postgresql", r"^(\d+(?:\.\d+)?)"),
    "mysql": ("mysql", "mysql", r"^(\d+\.\d+(?:\.\d+)?)"),
    "mariadb": ("mariadb", "mariadb", r"^(\d+\.\d+(?:\.\d+)?)"),
    "redis": ("redis", "redis", r"^(\d+\.\d+(?:\.\d+)?)"),
}


def infer_runtimes_from_docker_images(docker_images: list[PackageItem]) -> list[PackageItem]:
    """Extract language/service runtime versions from active official Docker images."""
    runtimes: list[PackageItem] = []
    seen_pairs: set[tuple[str, str]] = set()
    for pkg in docker_images:
        extra_dict = pkg.extra if isinstance(pkg.extra, dict) else {}
        if "running_containers" in extra_dict and not extra_dict["running_containers"]:
            continue
        short_name = pkg.name.rsplit("/", 1)[-1].split(":", 1)[0].lower()
        rule = _DOCKER_RUNTIME_RULES.get(short_name)
        if not rule:
            continue
        rt_name, eol_slug, regex = rule
        exact_ver = str(extra_dict.get("runtime_exact_version") or "").strip()
        ver = exact_ver or _extract_version(regex, str(pkg.installed_version or ""))
        if not ver or (rt_name, ver) in seen_pairs:
            continue
        seen_pairs.add((rt_name, ver))
        extra: dict[str, Any] = {
            "eol_slug": eol_slug,
            "normalized_version": ver,
            "source_kind": "docker_image",
        }
        if extra_dict.get("app_name"):
            extra["app_name"] = extra_dict["app_name"]
        if extra_dict.get("running_containers"):
            extra["running_containers"] = extra_dict["running_containers"]
        runtimes.append(
            PackageItem(
                category=PackageCategory.RUNTIME,
                ecosystem="Runtime",
                name=rt_name,
                installed_version=ver,
                location_path=f"docker-image:{pkg.name}:{pkg.installed_version}",
                extra=extra,
            )
        )
    return runtimes


def collect_runtimes(
    host_root: str = "",
    os_packages: Optional[list[PackageItem]] = None,
    docker_images: Optional[list[PackageItem]] = None,
) -> list[PackageItem]:
    """Detect installed language runtimes on host and from runtime Docker images."""
    docker_rts = infer_runtimes_from_docker_images(docker_images or [])
    if host_root:
        host_rts = infer_runtimes_from_os_packages(os_packages or [])
        seen = {(r.name, r.installed_version) for r in host_rts}
        return host_rts + [r for r in docker_rts if (r.name, r.installed_version) not in seen]

    runtimes: list[PackageItem] = []

    specs = [
        ("python", ["python3", "--version"], r"Python\s+(\d+\.\d+\.\d+)", "python"),
        ("nodejs", ["node", "--version"], r"v?(\d+\.\d+\.\d+)", "nodejs"),
        ("java", ["java", "-version"], r'version\s+"([^"]+)"', "eclipse-temurin"),
        ("php", ["php", "-v"], r"PHP\s+(\d+\.\d+\.\d+)", "php"),
        ("go", ["go", "version"], r"go(\d+\.\d+(?:\.\d+)?)", "go"),
    ]

    for name, cmd, regex, eol_slug in specs:
        exe = shutil.which(cmd[0])
        if not exe:
            continue
        rc, stdout, stderr = run_command(cmd, timeout=10)
        combined = f"{stdout}\n{stderr}"
        ver = _extract_version(regex, combined)
        if not ver:
            continue
        # Normalize Java legacy 1.8.0_xxx -> 8
        if name == "java" and ver.startswith("1."):
            parts = ver.split(".")
            if len(parts) >= 2:
                ver_display = parts[1]
            else:
                ver_display = ver
        else:
            ver_display = ver

        runtimes.append(
            PackageItem(
                category=PackageCategory.RUNTIME,
                ecosystem="Runtime",
                name=name,
                installed_version=ver,
                location_path=exe,
                extra={"eol_slug": eol_slug, "normalized_version": ver_display},
            )
        )

    seen_rt = {(r.name, r.installed_version) for r in runtimes}
    for dr in docker_rts:
        if (dr.name, dr.installed_version) not in seen_rt:
            seen_rt.add((dr.name, dr.installed_version))
            runtimes.append(dr)

    return runtimes
