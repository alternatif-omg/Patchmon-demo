"""Read-only proxy/vhost/project discovery and per-app topology builder."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Iterable

from patchmon.collectors.base import host_path
from patchmon.collectors.docker_collector import classify_component_role
from patchmon.models import EolRecord, FindingItem, HostSnapshot, PackageCategory, PackageItem, PatchStatus


_UNPATCHED_STATUSES = {
    PatchStatus.UNPATCHED.value,
    PatchStatus.EOL_NO_PATCH.value,
}

_EDGE_OS_KEYWORDS = ("nginx", "haproxy", "caddy", "apache2", "modsecurity", "libmodsecurity", "fail2ban", "ufw")
_VPN_OS_KEYWORDS = ("netbird", "tailscale", "wireguard", "coredns", "bind9", "unbound")
_DB_OS_KEYWORDS = ("postgresql", "mysql", "mariadb", "redis", "memcached", "mongodb")
_RUNTIME_OS_KEYWORDS = ("php", "python3", "nodejs", "golang", "openjdk")


def _infer_environment(name: str, working_dir: str = "", domains: Iterable[str] = ()) -> str:
    hay = f"{name} {working_dir} {' '.join(domains)}".lower()
    if "staging" in hay or "stg" in hay:
        return "staging"
    if "dev" in hay or "lab" in hay or "demo" in hay:
        return "dev"
    if "vpn" in hay or "infra" in hay or "office" in hay:
        return "infra"
    return "production"


def _clean_domain_tokens(raw_tokens: Iterable[str]) -> list[str]:
    out: list[str] = []
    for tok in raw_tokens:
        d = tok.strip().strip(";")
        if not d or d in {"_", "localhost", "127.0.0.1", "::1"} or d.startswith("~") or d.startswith("$"):
            continue
        if "." in d and re.match(r"^[A-Za-z0-9*._-]+$", d):
            if d not in out:
                out.append(d)
    return out


def parse_nginx_config_text(text: str) -> list[dict[str, Any]]:
    """Extract server blocks (domains, root paths, php-fpm, proxy_pass) from Nginx config text."""
    entries: list[dict[str, Any]] = []
    # Split loosely on `server {` blocks while still capturing top-level directives if present
    blocks = re.split(r"\bserver\s*\{", text)
    for idx, blk in enumerate(blocks):
        if idx == 0 and "server_name" not in blk:
            continue
        # Stop at matching-ish outer boundary only heuristically (first ~200 lines per block)
        chunk = "\n".join(blk.splitlines()[:200])
        names: list[str] = []
        for m in re.finditer(r"^\s*server_name\s+([^;]+);", chunk, re.MULTILINE):
            names.extend(_clean_domain_tokens(m.group(1).split()))
        roots = [m.group(1).strip() for m in re.finditer(r"^\s*root\s+([^;]+);", chunk, re.MULTILINE)]
        fastcgi = [m.group(1).strip() for m in re.finditer(r"^\s*fastcgi_pass\s+([^;]+);", chunk, re.MULTILINE)]
        proxies = [m.group(1).strip() for m in re.finditer(r"^\s*proxy_pass\s+([^;]+);", chunk, re.MULTILINE)]
        if names or roots or fastcgi or proxies:
            entries.append(
                {
                    "domains": names,
                    "roots": roots,
                    "fastcgi_pass": fastcgi,
                    "proxy_pass": proxies,
                }
            )
    return entries


def parse_caddyfile_text(text: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    site_re = re.compile(r"^([A-Za-z0-9*._,\s:/-]+)\s*\{", re.MULTILINE)
    for m in site_re.finditer(text):
        header = m.group(1)
        tokens = [t.replace("https://", "").replace("http://", "").split(":", 1)[0] for t in re.split(r"[\s,]+", header)]
        domains = _clean_domain_tokens(tokens)
        if domains:
            entries.append({"domains": domains, "roots": [], "fastcgi_pass": [], "proxy_pass": []})
    return entries


def discover_proxy_sites_and_paths(
    host_root: str = "",
    docker_containers: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Read host and bind-mounted Nginx/Caddy/LetsEncrypt configs read-only to discover domains & app paths."""
    sites: list[dict[str, Any]] = []
    extra_scan_paths: list[str] = []
    seen_files: set[str] = set()

    def _add_extra_path(p: str) -> None:
        p = p.strip()
        if p and p.startswith("/") and p not in extra_scan_paths:
            extra_scan_paths.append(p)

    candidate_files: list[tuple[Path, str, str]] = []  # (path_on_fs, app_hint, kind)

    for std_dir, kind in (
        ("/etc/nginx/sites-enabled", "nginx"),
        ("/etc/nginx/conf.d", "nginx"),
        ("/etc/caddy", "caddy"),
    ):
        dpath = host_path(host_root, std_dir)
        if dpath.exists() and dpath.is_dir():
            for child in sorted(dpath.iterdir()):
                if child.is_file():
                    candidate_files.append((child, "", kind))

    main_nginx = host_path(host_root, "/etc/nginx/nginx.conf")
    if main_nginx.is_file():
        candidate_files.append((main_nginx, "", "nginx"))

    le_dir = host_path(host_root, "/etc/letsencrypt/renewal")
    if le_dir.is_dir():
        for child in sorted(le_dir.iterdir()):
            if child.suffix == ".conf":
                dom = child.stem
                if "." in dom:
                    sites.append({"app_hint": "", "domains": [dom], "roots": [], "php_hints": [], "upstreams": [], "source": f"/etc/letsencrypt/renewal/{child.name}"})

    for c in docker_containers or []:
        wdir = str(c.get("working_dir") or "").strip()
        if wdir:
            _add_extra_path(wdir)
        app_hint = str(c.get("app_name") or "").strip()
        for m in c.get("mounts") or []:
            src = str(m.get("source") or "").strip()
            dst = str(m.get("destination") or "").strip()
            if not src:
                continue
            fs_src = host_path(host_root, src)
            if fs_src.is_file():
                low = (src + " " + dst).lower()
                if "caddyfile" in low:
                    candidate_files.append((fs_src, app_hint, "caddy"))
                elif src.endswith(".conf") or "nginx" in low or "proxy" in low:
                    candidate_files.append((fs_src, app_hint, "nginx"))
            elif fs_src.is_dir():
                if "letsencrypt/renewal" in src:
                    for child in sorted(fs_src.iterdir()):
                        if child.suffix == ".conf" and "." in child.stem:
                            sites.append(
                                {
                                    "app_hint": app_hint,
                                    "domains": [child.stem],
                                    "roots": [],
                                    "php_hints": [],
                                    "upstreams": [],
                                    "source": src,
                                }
                            )
                elif any(k in src.lower() for k in ("nginx", "caddy", "proxy")):
                    for child in sorted(fs_src.iterdir()):
                        if child.is_file() and (child.suffix == ".conf" or "caddyfile" in child.name.lower()):
                            kind = "caddy" if "caddyfile" in child.name.lower() else "nginx"
                            candidate_files.append((child, app_hint, kind))

    for fpath, app_hint, kind in candidate_files:
        key = str(fpath)
        if key in seen_files or not fpath.is_file():
            continue
        seen_files.add(key)
        try:
            if fpath.stat().st_size > 1_000_000:
                continue
            raw = fpath.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        parsed = parse_caddyfile_text(raw) if kind == "caddy" else parse_nginx_config_text(raw)
        for p in parsed:
            php_hints: list[str] = []
            for fcgi in p.get("fastcgi_pass") or []:
                m_php = re.search(r"php(\d+\.\d+)", fcgi, re.IGNORECASE)
                if m_php:
                    php_hints.append(f"PHP {m_php.group(1)}")
            for rt in p.get("roots") or []:
                if rt.startswith("/") and not rt.startswith("/usr/share"):
                    _add_extra_path(rt)
            sites.append(
                {
                    "app_hint": app_hint,
                    "domains": p.get("domains") or [],
                    "roots": p.get("roots") or [],
                    "php_hints": php_hints,
                    "upstreams": p.get("proxy_pass") or [],
                    "source": key,
                }
            )

    return sites, extra_scan_paths


def _infer_app_from_path(loc: str, known_apps: list[dict[str, Any]]) -> str:
    if not loc:
        return "OS Server"
    if loc.startswith("docker://"):
        cname = loc[len("docker://") :].split("/", 1)[0]
        for app in known_apps:
            if cname in app.get("_container_names", set()):
                return str(app["name"])
        return cname
    norm = loc.replace("\\", "/")
    for app in known_apps:
        wdir = str(app.get("working_dir") or "").rstrip("/")
        if wdir and norm.startswith(wdir + "/"):
            return str(app["name"])
    generic_names = {
        "package-lock.json", "composer.lock", "go.mod", "requirements.txt",
        "html", "app", "apps", "web", "backend", "frontend", "api", "src", "www",
        "srv", "current", "public", "dist", "build", "htdocs",
    }
    # /var/www/demo-app/composer.lock -> demo-app (skip generic container dirs)
    parts = [p for p in norm.split("/") if p]
    for idx, seg in enumerate(parts):
        if seg in {"www", "srv", "apps", "opt"} and idx + 1 < len(parts):
            cand = parts[idx + 1]
            if cand.lower() not in generic_names:
                return cand
    return "OS Server"


def classify_os_pkg_role(pkg_name: str) -> str:
    low = pkg_name.lower()
    if any(k in low for k in _EDGE_OS_KEYWORDS):
        return "Edge / LB / WAF"
    if any(k in low for k in _VPN_OS_KEYWORDS):
        return "VPN & DNS"
    if any(k in low for k in _DB_OS_KEYWORDS):
        return "Database & Cache"
    if any(k in low for k in _RUNTIME_OS_KEYWORDS):
        return "Aplikasi & Runtime"
    return "OS System"


def build_server_topology(
    snapshot: HostSnapshot,
    packages: list[PackageItem],
    findings: list[FindingItem],
    eol_records: list[EolRecord],
    docker_containers: list[dict[str, Any]] | None = None,
    proxy_sites: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build grouped per-app/domain & infrastructure-layer topology and annotate packages/findings."""
    apps_map: dict[str, dict[str, Any]] = {}
    eol_by_slug = {e.product_slug.lower(): e for e in eol_records}

    def _ensure_app(name: str, kind: str = "project", working_dir: str = "") -> dict[str, Any]:
        if name not in apps_map:
            apps_map[name] = {
                "name": name,
                "kind": kind,
                "working_dir": working_dir,
                "environment": _infer_environment(name, working_dir),
                "status": "host",
                "domains": [],
                "components": [],
                "lang_pkg_count": 0,
                "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "patched_avail": 0, "unpatched": 0},
                "_container_names": set(),
            }
        elif working_dir and not apps_map[name]["working_dir"]:
            apps_map[name]["working_dir"] = working_dir
        return apps_map[name]

    # 1. Group Docker Compose projects & containers
    standalone_db_components: list[dict[str, Any]] = []
    for c in docker_containers or []:
        cname = str(c.get("name") or "")
        role = str(c.get("role") or classify_component_role(cname, str(c.get("image") or "")))
        if role == "Monitoring" or cname in {"patchmon", "patchmon-agent"}:
            continue
        comp_obj = {
            "name": cname,
            "service": c.get("compose_service") or cname,
            "role": role,
            "image": c.get("image"),
            "version": c.get("tag") or "latest",
            "status": c.get("state") or "unknown",
            "os_pretty": c.get("os_pretty") or "",
            "ports": c.get("ports") or [],
            "cve_crit": 0,
            "cve_high": 0,
            "patched_avail": 0,
            "unpatched": 0,
            "eol_status": "",
            "patch_badge": "Aman" if c.get("state") == "running" else "Berhenti",
        }
        if not c.get("compose_project") and role == "Database & Cache":
            standalone_db_components.append(comp_obj)
            continue

        app_name = str(c.get("app_name") or cname or "docker-app")
        kind = "docker_compose" if c.get("compose_project") else "docker_container"
        app = _ensure_app(app_name, kind=kind, working_dir=str(c.get("working_dir") or ""))
        app["_container_names"].add(cname)
        if c.get("state") == "running":
            app["status"] = "running"
        elif app["status"] == "host":
            app["status"] = str(c.get("state") or "exited")

        for dom in c.get("domains") or []:
            if dom not in app["domains"]:
                app["domains"].append(dom)

        app["components"].append(comp_obj)

    # 2. Match discovered Nginx/Caddy/LetsEncrypt domains to Apps (or create web_folder app)
    for site in proxy_sites or []:
        domains = site.get("domains") or []
        hint = str(site.get("app_hint") or "").strip()
        roots = site.get("roots") or []
        php_hints = site.get("php_hints") or []
        target_app = None
        if hint and hint in apps_map:
            target_app = apps_map[hint]
        else:
            for app in apps_map.values():
                if any(r == app["working_dir"] or app["name"].lower() in r.lower() for r in roots):
                    target_app = app
                    break
        if target_app is None and (domains or roots):
            inferred = hint or (Path(roots[0]).name if roots else (domains[0].split(".")[0] if domains else "web-app"))
            target_app = _ensure_app(inferred, kind="web_vhost", working_dir=roots[0] if roots else "")
        if target_app:
            for dom in domains:
                if dom not in target_app["domains"]:
                    target_app["domains"].append(dom)
            for ph in php_hints:
                target_app["components"].append(
                    {
                        "name": ph.lower().replace(" ", "-"),
                        "service": ph,
                        "role": "Aplikasi & Runtime",
                        "image": ph,
                        "version": ph.replace("PHP ", ""),
                        "status": "host",
                        "os_pretty": "",
                        "ports": [],
                        "cve_crit": 0,
                        "cve_high": 0,
                        "patched_avail": 0,
                        "unpatched": 0,
                        "eol_status": (eol_by_slug["php"].eol_status if "php" in eol_by_slug else ""),
                        "patch_badge": "EOL" if ("php" in eol_by_slug and eol_by_slug["php"].is_eol) else "Terdeteksi",
                    }
                )

    # 3b. Tag common bare-metal infra services WITHOUT promoting them into Aplikasi cards.
    for svc_name, role in (
        ("haproxy", "Edge / LB / WAF"),
        ("apache2", "Edge / LB / WAF"),
        ("nginx", "Edge / LB / WAF"),
        ("systemd", "OS System"),
    ):
        for pkg in packages:
            if pkg.category == PackageCategory.OS and not pkg.location_path.startswith("docker://") and svc_name in pkg.name.lower():
                pkg.extra.setdefault("component_role", role)
                pkg.extra.setdefault("app_name", "OS Server")

    known_apps = list(apps_map.values())

    # 3. Assign app_name & component_role to every PackageItem
    ci_markers = ("github", "gitlab", "jenkins", "ci", "deploy", "compose", "dockerfile")
    for pkg in packages:
        loc_low = str(pkg.location_path or "").lower()
        if any(marker in loc_low for marker in ci_markers):
            pkg.extra["cicd"] = True
        if pkg.category == PackageCategory.LANG_PKG:
            app_name = str(pkg.extra.get("app_name") or _infer_app_from_path(pkg.location_path, known_apps))
            pkg.extra["app_name"] = app_name
            pkg.extra.setdefault("component_role", "Aplikasi & Runtime")
            if app_name != "OS Server":
                app_obj = _ensure_app(app_name, kind="project_folder")
                app_obj["lang_pkg_count"] += 1
        elif pkg.category == PackageCategory.RUNTIME:
            pkg.extra.setdefault("app_name", "OS Server")
            pkg.extra.setdefault("component_role", "Aplikasi & Runtime")
        elif pkg.category == PackageCategory.OS:
            role = classify_os_pkg_role(pkg.name)
            pkg.extra["component_role"] = role
            pkg.extra.setdefault("app_name", "OS Server")
            if pkg.location_path.startswith("docker://"):
                pkg.extra["container_os"] = True
        elif pkg.category == PackageCategory.DOCKER_IMAGE:
            pkg.extra.setdefault("component_role", classify_component_role(pkg.name))
            running_names = pkg.extra.get("running_containers") or []
            matched_app = "Docker"
            for app in known_apps:
                if any(rn in app.get("_container_names", set()) for rn in running_names):
                    matched_app = app["name"]
                    break
            pkg.extra.setdefault("app_name", matched_app)

    # 4. Aggregate findings into Apps & component badges
    findings_by_app_pkg: dict[tuple[str, str], list[FindingItem]] = {}
    for f in findings:
        app_name = str(f.package.extra.get("app_name") or "OS Server")
        comp_name = str(f.package.extra.get("component_name") or "")
        role = str(f.package.extra.get("component_role") or "OS System")
        f.package.extra["app_name"] = app_name
        f.package.extra["component_role"] = role
        if f.package.location_path.startswith("docker://"):
            f.package.extra["runtime"] = "Docker"
        is_patched_avail = f.patch_status == PatchStatus.PATCHED_AVAILABLE
        is_unpatched = f.patch_status.value in _UNPATCHED_STATUSES

        if app_name in apps_map:
            cnt = apps_map[app_name]["counts"]
            sev_key = f.vulnerability.severity.value.lower()
            if sev_key in cnt:
                cnt[sev_key] += 1
            if is_patched_avail:
                cnt["patched_avail"] += 1
            if is_unpatched:
                cnt["unpatched"] += 1
            for comp in apps_map[app_name]["components"]:
                if comp_name and comp.get("name") == comp_name:
                    if f.vulnerability.severity.value == "CRITICAL":
                        comp["cve_crit"] += 1
                    elif f.vulnerability.severity.value == "HIGH":
                        comp["cve_high"] += 1
                    if is_patched_avail:
                        comp["patched_avail"] += 1
                    if is_unpatched:
                        comp["unpatched"] += 1

        findings_by_app_pkg.setdefault((app_name, role), []).append(f)

    # Finalize component patch badges & infra layer rollups
    edge_components: list[dict[str, Any]] = []
    vpn_components: list[dict[str, Any]] = []
    db_components: list[dict[str, Any]] = [
        {
            "app_name": "Docker",
            "name": dc["name"],
            "version": dc["version"],
            "image": dc["image"],
            "status": dc["status"],
            "patch_badge": dc["patch_badge"],
            "domains": [],
        }
        for dc in standalone_db_components
    ]

    apps_out: list[dict[str, Any]] = []
    for app in apps_map.values():
        app.pop("_container_names", None)
        app["environment"] = _infer_environment(app["name"], app["working_dir"], app["domains"])
        for comp in app["components"]:
            if comp["unpatched"] > 0:
                comp["patch_badge"] = "Belum Ada Patch"
            elif comp["patched_avail"] > 0 or comp["cve_crit"] > 0 or comp["cve_high"] > 0:
                comp["patch_badge"] = "Perlu Patch"
            elif comp["eol_status"] == "eol":
                comp["patch_badge"] = "EOL"
            elif comp["status"] == "running":
                comp["patch_badge"] = "Aman"
            elif comp["status"] == "exited":
                comp["patch_badge"] = "Berhenti"

            layer_item = {
                "app_name": app["name"],
                "name": comp["name"],
                "version": comp["version"],
                "image": comp["image"],
                "status": comp["status"],
                "patch_badge": comp["patch_badge"],
                "domains": app["domains"],
            }
            if comp["role"] == "Edge / LB / WAF":
                edge_components.append(layer_item)
            elif comp["role"] == "VPN & DNS":
                vpn_components.append(layer_item)
            elif comp["role"] == "Database & Cache":
                db_components.append(layer_item)
        apps_out.append(app)

    # Also include host OS packages in Edge / DB / VPN layers (nginx, haproxy, postgres, netbird, etc.)
    for pkg in packages:
        if pkg.category == PackageCategory.OS and pkg.extra.get("component_role") in {
            "Edge / LB / WAF",
            "VPN & DNS",
            "Database & Cache",
        }:
            # Highlight key edge/db server packages (skip minor libraries)
            if any(pkg.name.startswith(p) for p in ("nginx", "haproxy", "caddy", "postgresql", "redis", "mariadb", "mysql", "netbird", "tailscale", "fail2ban")):
                item = {
                    "app_name": "Host OS",
                    "name": pkg.name,
                    "version": pkg.installed_version,
                    "image": pkg.candidate_version or "",
                    "status": "upgradable" if pkg.is_upgradable else "installed",
                    "patch_badge": "Perlu Update" if pkg.is_upgradable else "Terbaru",
                    "domains": [],
                }
                role = pkg.extra["component_role"]
                if role == "Edge / LB / WAF":
                    edge_components.append(item)
                elif role == "VPN & DNS":
                    vpn_components.append(item)
                elif role == "Database & Cache":
                    db_components.append(item)

    apps_out.sort(
        key=lambda a: (
            0 if a["status"] == "running" else (1 if a["status"] == "host" else 2),
            -(a["counts"]["critical"] + a["counts"]["high"] + a["counts"]["unpatched"]),
            a["name"].lower(),
        )
    )

    os_findings_patched = sum(
        1 for f in findings if f.package.category == PackageCategory.OS and f.patch_status == PatchStatus.PATCHED_AVAILABLE
    )
    os_findings_unpatched = sum(
        1 for f in findings if f.package.category == PackageCategory.OS and f.patch_status.value in _UNPATCHED_STATUSES
    )

    return {
        "apps": apps_out,
        "infra": {
            "edge_lb_waf": edge_components,
            "vpn_dns": vpn_components,
            "databases": db_components,
            "os_core": {
                "os_name": snapshot.os_name,
                "os_version": snapshot.os_version,
                "kernel_running": snapshot.kernel_running,
                "kernel_latest": snapshot.kernel_latest_installed or "",
                "reboot_required": snapshot.reboot_required,
                "upgradable_os_packages": sum(1 for p in packages if p.category == PackageCategory.OS and p.is_upgradable),
                "patched_avail": os_findings_patched,
                "unpatched": os_findings_unpatched,
            },
        },
    }
