"""Language package collectors (pip, npm, composer, Go modules)."""

from __future__ import annotations

import json
import os
import re
import shutil
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable

from patchmon.collectors.base import host_path, run_command
from patchmon.models import PackageCategory, PackageItem


def parse_pip_list_json(raw_json: str, location_path: str) -> list[PackageItem]:
    try:
        items = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    pkgs: list[PackageItem] = []
    for item in items:
        name = item.get("name")
        version = item.get("version")
        if name and version:
            pkgs.append(
                PackageItem(
                    category=PackageCategory.LANG_PKG,
                    ecosystem="PyPI",
                    name=name,
                    installed_version=str(version),
                    location_path=location_path,
                )
            )
    return pkgs


def parse_package_lock_text(raw_text: str, location_path: str) -> list[PackageItem]:
    try:
        data = json.loads(raw_text)
    except Exception:
        return []
    by_key: dict[tuple[str, str], PackageItem] = {}
    loc = location_path

    def _record(name: str, ver: str, is_dev: bool) -> None:
        key = (name, ver)
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = PackageItem(
                category=PackageCategory.LANG_PKG,
                ecosystem="npm",
                name=name,
                installed_version=ver,
                location_path=loc,
                extra={"is_dev": is_dev},
            )
        elif not is_dev and existing.extra.get("is_dev"):
            # Production usage wins if the same package/version appears in both prod and dev.
            existing.extra["is_dev"] = False

    # npm lockfile v2/v3
    packages_obj = data.get("packages")
    if isinstance(packages_obj, dict):
        for key, meta in packages_obj.items():
            if not key or not isinstance(meta, dict):
                continue
            ver = meta.get("version")
            if not ver:
                continue
            idx = key.rfind("node_modules/")
            name = key[idx + len("node_modules/"):] if idx != -1 else key
            if name:
                _record(name, str(ver), bool(meta.get("dev", False)))
    # npm lockfile v1 fallback
    elif isinstance(data.get("dependencies"), dict):
        def _walk(deps: dict) -> None:
            for name, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                ver = meta.get("version")
                if ver:
                    _record(name, str(ver), bool(meta.get("dev", False)))
                if isinstance(meta.get("dependencies"), dict):
                    _walk(meta["dependencies"])
        _walk(data["dependencies"])
    return list(by_key.values())


def parse_extended_lock_text(raw_text: str, location_path: str, filename: str) -> list[PackageItem]:
    """Parse common pinned package records from non-JSON ecosystem lockfiles."""
    ecosystem = {
        "pnpm-lock.yaml": "npm", "yarn.lock": "npm", "poetry.lock": "PyPI",
        "uv.lock": "PyPI", "Cargo.lock": "crates.io", "Gemfile.lock": "RubyGems",
    }.get(filename)
    if filename == "pom.xml":
        try:
            root = ET.fromstring(raw_text)
        except ET.ParseError:
            return []
        ns = {"m": root.tag.partition("}")[0].lstrip("{")} if "}" in root.tag else {}
        def find_text(el: ET.Element, name: str) -> str:
            child = el.find(f"m:{name}", ns) if ns else el.find(name)
            return (child.text or "").strip() if child is not None else ""
        return [PackageItem(category=PackageCategory.LANG_PKG, ecosystem="Maven", name=f"{find_text(d, 'groupId')}:{find_text(d, 'artifactId')}", installed_version=find_text(d, "version"), location_path=location_path)
                for d in root.iter() if d.tag.rsplit("}", 1)[-1] == "dependency" and find_text(d, "groupId") and find_text(d, "artifactId") and find_text(d, "version")]
    if not ecosystem:
        return []
    records: list[tuple[str, str]] = []
    if filename in {"poetry.lock", "uv.lock", "Cargo.lock"}:
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError:
            return []
        for p in data.get("package", []):
            if p.get("name") and p.get("version"):
                records.append((str(p["name"]), str(p["version"])))
    elif filename == "Gemfile.lock":
        in_specs = False
        for line in raw_text.splitlines():
            if line == "  specs:":
                in_specs = True
            elif in_specs:
                m = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)", line)
                if m: records.append((m.group(1), m.group(2)))
                elif line and not line.startswith("      ") and not line.startswith("    "):
                    in_specs = False
    elif filename == "yarn.lock":
        name = ""
        for line in raw_text.splitlines():
            if line and not line[0].isspace() and line.endswith(":"):
                name = line.strip().strip('"').split(",", 1)[0].rsplit("@", 1)[0]
            elif name and line.strip().startswith("version "):
                ver = line.strip().split(None, 1)[1].strip('"')
                records.append((name, ver)); name = ""
    else:
        name = ""
        for line in raw_text.splitlines():
            m = re.match(r"\s{2}([^\s:#]+):\s*$", line)
            if m: name = m.group(1)
            m = re.match(r"\s{4,}version:\s*['\"]?([^'\"\s]+)", line)
            if name and m:
                records.append((name, m.group(1))); name = ""
    return [PackageItem(category=PackageCategory.LANG_PKG, ecosystem=ecosystem, name=n, installed_version=v, location_path=location_path) for n, v in dict.fromkeys(records)]


def parse_package_lock_json(lock_path: Path) -> list[PackageItem]:
    try:
        return parse_package_lock_text(lock_path.read_text(encoding="utf-8", errors="replace"), str(lock_path))
    except Exception:
        return []


def parse_composer_lock_text(raw_text: str, location_path: str) -> list[PackageItem]:
    try:
        data = json.loads(raw_text)
    except Exception:
        return []
    by_key: dict[tuple[str, str], PackageItem] = {}
    for section, is_dev in (("packages", False), ("packages-dev", True)):
        for item in data.get(section, []) or []:
            name = item.get("name")
            ver = item.get("version")
            if name and ver:
                clean_ver = str(ver).lstrip("v")
                key = (name, clean_ver)
                existing = by_key.get(key)
                if existing is None:
                    by_key[key] = PackageItem(
                        category=PackageCategory.LANG_PKG,
                        ecosystem="Packagist",
                        name=name,
                        installed_version=clean_ver,
                        location_path=location_path,
                        extra={"is_dev": is_dev},
                    )
                elif not is_dev and existing.extra.get("is_dev"):
                    existing.extra["is_dev"] = False
    return list(by_key.values())


def parse_composer_lock_json(lock_path: Path) -> list[PackageItem]:
    try:
        return parse_composer_lock_text(lock_path.read_text(encoding="utf-8", errors="replace"), str(lock_path))
    except Exception:
        return []


def parse_go_mod_text(text: str, location_path: str) -> list[PackageItem]:
    pkgs: list[PackageItem] = []
    in_require_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require_block = True
            continue
        if in_require_block and line == ")":
            in_require_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_require_block:
            continue
        parts = line.split()
        if len(parts) >= 2:
            mod, ver = parts[0], parts[1]
            pkgs.append(
                PackageItem(
                    category=PackageCategory.LANG_PKG,
                    ecosystem="Go",
                    name=mod,
                    installed_version=ver,
                    location_path=location_path,
                )
            )
    return pkgs


def parse_go_mod(go_mod_path: Path) -> list[PackageItem]:
    try:
        return parse_go_mod_text(go_mod_path.read_text(encoding="utf-8", errors="replace"), str(go_mod_path))
    except Exception:
        return []


def _iter_project_files(
    scan_paths: Iterable[str],
    max_depth: int,
    exclude_dirs: set[str],
) -> Iterable[Path]:
    target_names = {"package-lock.json", "composer.lock", "go.mod", "requirements.txt", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "Cargo.lock", "Gemfile.lock", "pom.xml"}
    for base_str in scan_paths:
        base = Path(base_str)
        if not base.exists() or not base.is_dir():
            continue
        base_depth = len(base.parts)
        for root, dirs, files in os.walk(base, followlinks=False):
            root_path = Path(root)
            depth = len(root_path.parts) - base_depth
            dirs[:] = [
                d for d in dirs
                if d not in exclude_dirs and depth < max_depth
            ]
            # Detect Python venv inside project directories
            venv_py = root_path / "bin" / "python"
            if venv_py.exists() and (root_path / "pyvenv.cfg").exists():
                yield venv_py
            for fname in files:
                if fname in target_names:
                    yield root_path / fname


def parse_requirements_text(raw_text: str, location_path: str) -> list[PackageItem]:
    pkgs: list[PackageItem] = []
    pin_re = re.compile(r"^([A-Za-z0-9_.\-]+)\s*==\s*([^\s;#]+)")
    for line in raw_text.splitlines():
        m = pin_re.match(line.strip())
        if m:
            pkgs.append(
                PackageItem(
                    category=PackageCategory.LANG_PKG,
                    ecosystem="PyPI",
                    name=m.group(1),
                    installed_version=m.group(2),
                    location_path=location_path,
                )
            )
    return pkgs


def _parse_requirements_txt(req_path: Path) -> list[PackageItem]:
    try:
        return parse_requirements_text(req_path.read_text(encoding="utf-8", errors="replace"), str(req_path))
    except Exception:
        return []


def collect_language_packages(
    project_scan_paths: list[str],
    max_scan_depth: int = 3,
    exclude_dirs: list[str] | None = None,
    host_root: str = "",
    extra_scan_paths: Iterable[str] | None = None,
) -> list[PackageItem]:
    """Collect global and project-level pip, npm, composer, and Go module packages."""
    results: list[PackageItem] = []
    excl = set(exclude_dirs or ["node_modules", ".git", "__pycache__", "vendor"])
    root_prefix = host_root.rstrip("/\\")

    def _strip_host_prefix(p_str: str) -> str:
        if root_prefix and p_str.startswith(root_prefix):
            trimmed = p_str[len(root_prefix):].replace("\\", "/")
            return trimmed if trimmed.startswith("/") else f"/{trimmed}"
        return p_str

    # 1. Global pip packages (only when running directly on host)
    if not root_prefix and shutil.which("python3"):
        rc, out, _ = run_command(["python3", "-m", "pip", "list", "--format=json"], timeout=20)
        if rc == 0 and out:
            results.extend(parse_pip_list_json(out, "system:python3"))

    # 2. Global npm packages (only when running directly on host)
    if not root_prefix and shutil.which("npm"):
        rc, out, _ = run_command(["npm", "list", "-g", "--depth=0", "--json"], timeout=20)
        if rc == 0 and out:
            try:
                data = json.loads(out)
                for name, meta in (data.get("dependencies") or {}).items():
                    if isinstance(meta, dict) and meta.get("version"):
                        results.append(
                            PackageItem(
                                category=PackageCategory.LANG_PKG,
                                ecosystem="npm",
                                name=name,
                                installed_version=str(meta["version"]),
                                location_path="global:npm",
                            )
                        )
            except Exception:
                pass

    # 3. Project lockfiles & virtualenvs (deduplicated scan roots)
    combined_paths: list[str] = []
    seen_roots: set[str] = set()
    for p in list(project_scan_paths) + list(extra_scan_paths or []):
        p_norm = str(p).strip()
        if p_norm and p_norm not in seen_roots:
            seen_roots.add(p_norm)
            combined_paths.append(p_norm)
    effective_paths = [str(host_path(root_prefix, p)) for p in combined_paths] if root_prefix else combined_paths
    seen_files: set[str] = set()
    for path in _iter_project_files(effective_paths, max_scan_depth, excl):
        resolved_key = str(path.resolve()) if path.exists() else str(path)
        if resolved_key in seen_files:
            continue
        seen_files.add(resolved_key)
        if path.name == "package-lock.json":
            items = parse_package_lock_json(path)
        elif path.name == "composer.lock":
            items = parse_composer_lock_json(path)
        elif path.name == "go.mod":
            items = parse_go_mod(path)
        elif path.name == "requirements.txt":
            items = _parse_requirements_txt(path)
        elif path.name in {"pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "Cargo.lock", "Gemfile.lock", "pom.xml"}:
            try:
                items = parse_extended_lock_text(path.read_text(encoding="utf-8", errors="replace"), str(path), path.name)
            except OSError:
                items = []
        elif path.name == "python" and not root_prefix:
            rc, out, _ = run_command([str(path), "-m", "pip", "list", "--format=json"], timeout=20)
            items = parse_pip_list_json(out, str(path.parent.parent)) if (rc == 0 and out) else []
        else:
            items = []
        for it in items:
            it.location_path = _strip_host_prefix(it.location_path)
            results.append(it)

    return results
