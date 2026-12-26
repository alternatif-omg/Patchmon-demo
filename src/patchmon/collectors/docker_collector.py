"""Docker images, Compose projects, and running container collector (read-only socket + CLI)."""

from __future__ import annotations

import io
import json
import re
import shutil
import tarfile
from pathlib import Path
from typing import Any, Optional

import httpx

from patchmon.collectors.base import run_command
from patchmon.collectors.os_info import osv_os_ecosystem, parse_os_release
from patchmon.collectors.lang_pkg_collector import (
    parse_composer_lock_text,
    parse_go_mod_text,
    parse_package_lock_text,
    parse_extended_lock_text,
    parse_requirements_text,
)
from patchmon.models import PackageCategory, PackageItem


DOCKER_SOCK_PATH = "/var/run/docker.sock"

_ROLE_PATTERNS: list[tuple[str, tuple[str, ...]]] = [
    (
        "Edge / LB / WAF",
        (
            "nginx",
            "haproxy",
            "traefik",
            "caddy",
            "envoy",
            "modsecurity",
            "coraza",
            "waf",
            "cloudflared",
            "certbot",
            "crowdsec",
            "tenant-gate",
            "ingress",
        ),
    ),
    (
        "VPN & DNS",
        ("netbird", "tailscale", "wireguard", "coredns", "pihole", "unbound", "openvpn"),
    ),
    (
        "Database & Cache",
        ("postgres", "pgbackrest", "mysql", "mariadb", "redis", "valkey", "mongo", "memcached", "clickhouse"),
    ),
    (
        "Monitoring & Infra",
        ("prometheus", "grafana", "blackbox", "exporter", "infisical", "mailpit", "portainer", "watchtower"),
    ),
]


def classify_component_role(name: str, image: str = "") -> str:
    hay = f"{name} {image}".lower()
    for role, tokens in _ROLE_PATTERNS:
        if any(t in hay for t in tokens):
            return role
    return "Aplikasi & Runtime"


def _split_image_ref(image_ref: str) -> tuple[str, str]:
    ref = image_ref.split("@", 1)[0].strip()
    if not ref:
        return "<none>", "<none>"
    last_slash = ref.rfind("/")
    last_colon = ref.rfind(":")
    if last_colon > last_slash:
        return ref[:last_colon], ref[last_colon + 1 :]
    return ref, "latest"


def _extract_traefik_domains(labels: dict[str, str]) -> list[str]:
    domains: list[str] = []
    host_re = re.compile(r"Host\(([^)]+)\)", re.IGNORECASE)
    for k, v in labels.items():
        if "traefik.http.routers" in k and k.endswith(".rule") and isinstance(v, str):
            for m in host_re.finditer(v):
                for raw in re.findall(r"`([^`]+)`|\"([^\"]+)\"|'([^']+)'", m.group(1)):
                    dom = next((g for g in raw if g), "").strip()
                    if dom and dom not in domains:
                        domains.append(dom)
    return domains


def _format_size(size_bytes: Any) -> str:
    try:
        n = int(size_bytes)
    except Exception:
        return ""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n = n / 1024.0  # type: ignore[assignment]
    return ""


def _resolve_container_archive_target(current_path: str, linkname: str) -> str:
    if linkname.startswith("/"):
        raw = linkname
    else:
        parent = current_path.rsplit("/", 1)[0] if "/" in current_path else ""
        raw = f"{parent}/{linkname}" if parent else linkname
    parts: list[str] = []
    for seg in raw.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/" + "/".join(parts)


def _read_container_archive_text(
    client: httpx.Client,
    cid: str,
    path: str,
    max_bytes: int = 2_000_000,
    _max_hops: int = 5,
) -> Optional[str]:
    current_path = path
    for _ in range(_max_hops):
        try:
            with client.stream("GET", f"/containers/{cid}/archive", params={"path": current_path}, timeout=1.5) as resp:
                if resp.status_code != 200:
                    return None
                chunks: list[bytes] = []
                total = 0
                stream_limit = max(max_bytes, 16_384) + 16_384
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > stream_limit:
                        return None
                    chunks.append(chunk)
            payload = b"".join(chunks)
            symlink_target: Optional[str] = None
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
                for member in tf.getmembers():
                    if member.isfile() and member.size <= max_bytes:
                        f = tf.extractfile(member)
                        if f:
                            return f.read().decode("utf-8", errors="replace")
                    elif member.issym() and member.linkname:
                        symlink_target = _resolve_container_archive_target(current_path, member.linkname)
            if symlink_target and symlink_target != current_path:
                current_path = symlink_target
                continue
            return None
        except Exception:
            return None
    return None


_GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"
_KNOWN_GO_BINARIES: tuple[str, ...] = (
    "/usr/local/bin/gosu",
    "/usr/bin/infisical",
    "/coredns",
    "/usr/local/bin/coredns",
    "/usr/local/bin/cloudflared",
    "/usr/bin/caddy",
    "/usr/local/bin/caddy",
    "/usr/local/bin/traefik",
    "/usr/bin/traefik",
    "/whoami",
)


def _read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while offset < len(data):
        b = data[offset]
        offset += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, offset
        shift += 7
    return 0, offset


def parse_go_buildinfo_bytes(
    data: bytes,
    location_path: str,
    extra_base: Optional[dict[str, Any]] = None,
) -> list[PackageItem]:
    """Extract Go stdlib and embedded module versions from Go 1.18+ inline buildinfo bytes."""
    idx = data.find(_GO_BUILDINFO_MAGIC)
    if idx == -1 or idx + 32 > len(data):
        return []
    flags = data[idx + 15]
    if not (flags & 0x02):
        return []
    pos = idx + 32
    ver_len, pos = _read_uleb128(data, pos)
    if ver_len <= 0 or ver_len > 128 or pos + ver_len > len(data):
        return []
    go_ver = data[pos : pos + ver_len].decode("utf-8", errors="replace").strip()
    pos += ver_len
    mod_len, pos = _read_uleb128(data, pos)
    mod_text = ""
    if 0 < mod_len <= 512_000 and pos + mod_len <= len(data):
        mod_text = data[pos : pos + mod_len].decode("utf-8", errors="replace")

    pkgs: list[PackageItem] = []
    seen: set[tuple[str, str]] = set()
    base = dict(extra_base or {})
    if go_ver.startswith("go"):
        stdlib_ver = go_ver[2:]
        if stdlib_ver:
            seen.add(("stdlib", stdlib_ver))
            pkgs.append(
                PackageItem(
                    category=PackageCategory.LANG_PKG,
                    ecosystem="Go",
                    name="stdlib",
                    installed_version=stdlib_ver,
                    location_path=location_path,
                    extra=dict(base),
                )
            )
    for line in mod_text.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[0] in {"dep", "mod"}:
            mod_name, mod_ver = parts[1].strip(), parts[2].strip()
            if mod_name and mod_ver and mod_ver != "(devel)" and (mod_name, mod_ver) not in seen:
                seen.add((mod_name, mod_ver))
                pkgs.append(
                    PackageItem(
                        category=PackageCategory.LANG_PKG,
                        ecosystem="Go",
                        name=mod_name,
                        installed_version=mod_ver,
                        location_path=location_path,
                        extra=dict(base),
                    )
                )
    return pkgs


def _read_container_go_binary_packages(
    client: httpx.Client,
    cid: str,
    cname: str,
    image_ref: str,
    app_name: str,
    role: str,
    binary_path: str,
    max_stream_bytes: int = 200_000_000,
) -> list[PackageItem]:
    """Stream a container binary archive looking for inline Go buildinfo without buffering the full binary."""
    magic = _GO_BUILDINFO_MAGIC
    overlap = 64
    capture_needed = 262_144
    buf = b""
    captured = b""
    found = False
    total = 0
    try:
        with client.stream("GET", f"/containers/{cid}/archive", params={"path": binary_path}, timeout=8.0) as resp:
            if resp.status_code != 200:
                return []
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_stream_bytes:
                    break
                if found:
                    captured += chunk
                    if len(captured) >= capture_needed:
                        break
                    continue
                window = buf + chunk
                idx = window.find(magic)
                if idx != -1:
                    found = True
                    captured = window[idx:]
                    if len(captured) >= capture_needed:
                        break
                else:
                    buf = window[-overlap:]
    except Exception:
        return []
    if not found or not captured:
        return []
    return parse_go_buildinfo_bytes(
        captured,
        location_path=f"docker://{cname}{binary_path}",
        extra_base={
            "container_name": cname,
            "container_id": cid[:12],
            "container_image": image_ref,
            "app_name": app_name or cname,
            "component_name": cname,
            "component_role": role or "Aplikasi & Runtime",
            "binary_kind": "gobinary",
        },
    )


def _read_container_os_release(client: httpx.Client, cid: str) -> Optional[str]:
    for candidate in ("/etc/os-release", "/usr/lib/os-release"):
        txt = _read_container_archive_text(client, cid, candidate, max_bytes=32_768)
        if txt and "ID=" in txt:
            return txt
    alpine_ver = _read_container_archive_text(client, cid, "/etc/alpine-release", max_bytes=4096)
    if alpine_ver and alpine_ver.strip():
        ver = alpine_ver.strip().splitlines()[0].strip()
        return f'ID=alpine\nNAME="Alpine Linux"\nVERSION_ID="{ver}"\nPRETTY_NAME="Alpine Linux v{ver}"\n'
    return None


def parse_container_os_db(
    raw_db: str,
    os_kind: str,
    cname: str,
    cid: str,
    image_ref: str,
    app_name: str = "",
    role: str = "",
    ecosystem: str = "",
) -> list[PackageItem]:
    """Parse dpkg status or Alpine installed DB from a container without touching host state."""
    items: list[PackageItem] = []
    if os_kind == "dpkg":
        ecosystem = ecosystem or "Debian"
    elif os_kind == "apk":
        ecosystem = ecosystem or "Alpine"
    else:
        return items
    for stanza in re.split(r"\n\s*\n", raw_db):
        fields: dict[str, str] = {}
        for line in stanza.splitlines():
            if not line or line[0].isspace() or ":" not in line:
                continue
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()
        source_name = (fields.get("Source") or "").split(" ", 1)[0] or None
        if os_kind == "dpkg":
            name = fields.get("Package")
            version = fields.get("Version")
            if not name or not version or fields.get("Status") != "install ok installed":
                continue
        else:
            name = fields.get("P")
            version = fields.get("V")
            if not name or not version:
                continue
        items.append(
            PackageItem(
                category=PackageCategory.OS,
                ecosystem=ecosystem,
                name=name,
                source_name=source_name,
                installed_version=version,
                location_path=f"docker://{cname}/{'var/lib/dpkg/status' if os_kind == 'dpkg' else 'lib/apk/db/installed'}",
                extra={
                    "container_name": cname,
                    "container_id": cid[:12],
                    "container_image": image_ref,
                    "package_db": os_kind,
                    "app_name": app_name or cname,
                    "component_name": cname,
                    "component_role": role or "Aplikasi & Runtime",
                },
            )
        )
    return items


def _collect_from_socket(sock_path: str = DOCKER_SOCK_PATH) -> Optional[tuple[list[PackageItem], list[dict[str, Any]]]]:
    if not Path(sock_path).exists():
        return None
    try:
        transport = httpx.HTTPTransport(uds=sock_path)
        with httpx.Client(transport=transport, base_url="http://docker", timeout=6.0) as client:
            r_c = client.get("/containers/json", params={"all": "1"})
            if r_c.status_code != 200:
                return None
            raw_containers = r_c.json()
            r_i = client.get("/images/json")
            raw_images = r_i.json() if r_i.status_code == 200 else []

            containers: list[dict[str, Any]] = []
            running_by_image: dict[str, list[str]] = {}
            lang_items: list[PackageItem] = []

            for c in raw_containers:
                cid = str(c.get("Id") or "")
                names = c.get("Names") or []
                cname = str(names[0]).lstrip("/") if names else cid[:12]
                image_ref = str(c.get("Image") or "")
                repo, tag = _split_image_ref(image_ref)
                state = str(c.get("State") or "").lower()
                labels = c.get("Labels") or {}
                compose_proj = str(labels.get("com.docker.compose.project") or "").strip()
                compose_svc = str(labels.get("com.docker.compose.service") or "").strip()
                working_dir = str(labels.get("com.docker.compose.project.working_dir") or "").strip()
                mounts = [
                    {"source": str(m.get("Source") or ""), "destination": str(m.get("Destination") or "")}
                    for m in (c.get("Mounts") or [])
                    if m.get("Type") == "bind" and m.get("Source")
                ]
                ports = sorted(
                    {
                        int(p["PublicPort"])
                        for p in (c.get("Ports") or [])
                        if isinstance(p, dict) and p.get("PublicPort")
                    }
                )
                role = classify_component_role(cname, image_ref)
                domains = _extract_traefik_domains(labels)

                app_name = compose_proj or (cname.rsplit("-", 1)[0] if cname.endswith("-1") else cname)
                info = {
                    "id": cid[:12],
                    "name": cname,
                    "image": image_ref,
                    "repo": repo,
                    "tag": tag,
                    "state": state,
                    "status": str(c.get("Status") or state),
                    "compose_project": compose_proj,
                    "compose_service": compose_svc,
                    "working_dir": working_dir,
                    "app_name": app_name,
                    "role": role,
                    "mounts": mounts,
                    "ports": ports,
                    "domains": domains,
                    "os_pretty": "",
                }

                if state == "running":
                    running_by_image.setdefault(image_ref, []).append(cname)
                    if image_ref not in running_by_image or f"{repo}:{tag}" != image_ref:
                        running_by_image.setdefault(f"{repo}:{tag}", []).append(cname)

                    # Read-only manifest & OS peek inside running app/edge containers (skip patchmon itself)
                    if cname not in {"patchmon", "patchmon-agent"}:
                        os_rel = _read_container_os_release(client, cid)
                        container_os = parse_os_release(os_rel) if os_rel else {}
                        container_ecosystem = osv_os_ecosystem(
                            container_os.get("ID", ""), container_os.get("VERSION_ID", ""),
                            container_os.get("NAME", ""),
                        ) if container_os else ""
                        info["os_ecosystem"] = container_ecosystem
                        os_pkg_found = 0
                        for os_path, os_kind in (("/var/lib/dpkg/status", "dpkg"), ("/lib/apk/db/installed", "apk")):
                            raw_db = _read_container_archive_text(client, cid, os_path, max_bytes=2_000_000)
                            if not raw_db:
                                continue
                            parsed_os_pkgs = parse_container_os_db(
                                raw_db, os_kind, cname, cid, image_ref, app_name=app_name, role=role,
                                ecosystem=container_ecosystem or ("Debian" if os_kind == "dpkg" else "Alpine"),
                            )
                            os_pkg_found += len(parsed_os_pkgs)
                            lang_items.extend(parsed_os_pkgs)
                        info["os_pkg_count"] = os_pkg_found
                        info["os_scan_status"] = (
                            "ok" if (container_ecosystem and os_pkg_found > 0)
                            else ("unknown_os" if os_pkg_found > 0 else "distroless_or_minimal")
                        )
                        if os_rel:
                            m_pretty = re.search(r'^PRETTY_NAME="?(.*?)"?$', os_rel, re.MULTILINE)
                            if m_pretty:
                                info["os_pretty"] = m_pretty.group(1)

                        # Read-only Go buildinfo peek for common embedded infrastructure binaries
                        go_bins_found = 0
                        for bin_path in _KNOWN_GO_BINARIES:
                            go_pkgs = _read_container_go_binary_packages(
                                client, cid, cname, image_ref, app_name, role, bin_path
                            )
                            if go_pkgs:
                                lang_items.extend(go_pkgs)
                                go_bins_found += 1
                        info["go_binaries_scanned"] = go_bins_found

                        if role == "Aplikasi & Runtime":
                            workdir = ""
                            try:
                                r_ins = client.get(f"/containers/{cid}/json", timeout=1.5)
                                if r_ins.status_code == 200:
                                    cfg_obj = r_ins.json().get("Config") or {}
                                    workdir = str(cfg_obj.get("WorkingDir") or "").rstrip("/")
                                    for ev in cfg_obj.get("Env") or []:
                                        if "=" in str(ev):
                                            ek, evalid = str(ev).split("=", 1)
                                            if ek in {"PHP_VERSION", "PYTHON_VERSION", "NODE_VERSION", "GOLANG_VERSION"} and evalid.strip():
                                                info["runtime_exact_version"] = evalid.strip()
                                                break
                            except Exception:
                                pass
                            candidate_dirs = []
                            for d in (workdir, "/app", "/usr/src/app", "/var/www/html"):
                                if d and d not in candidate_dirs:
                                    candidate_dirs.append(d)

                            for d in candidate_dirs:
                                found_in_dir = False
                                for fname, parser in (
                                    ("package-lock.json", parse_package_lock_text),
                                    ("composer.lock", parse_composer_lock_text),
                                    ("requirements.txt", parse_requirements_text),
                                    ("go.mod", parse_go_mod_text),
                                    ("pnpm-lock.yaml", lambda text, loc: parse_extended_lock_text(text, loc, "pnpm-lock.yaml")),
                                    ("yarn.lock", lambda text, loc: parse_extended_lock_text(text, loc, "yarn.lock")),
                                    ("poetry.lock", lambda text, loc: parse_extended_lock_text(text, loc, "poetry.lock")),
                                    ("uv.lock", lambda text, loc: parse_extended_lock_text(text, loc, "uv.lock")),
                                    ("Cargo.lock", lambda text, loc: parse_extended_lock_text(text, loc, "Cargo.lock")),
                                    ("Gemfile.lock", lambda text, loc: parse_extended_lock_text(text, loc, "Gemfile.lock")),
                                    ("pom.xml", lambda text, loc: parse_extended_lock_text(text, loc, "pom.xml")),
                                ):
                                    fpath = f"{d}/{fname}"
                                    txt = _read_container_archive_text(client, cid, fpath)
                                    if txt:
                                        parsed = parser(txt, f"docker://{cname}{fpath}")
                                        for pkg in parsed:
                                            pkg.extra["app_name"] = app_name
                                            pkg.extra["component_name"] = cname
                                            pkg.extra["component_role"] = role
                                            pkg.extra["container_name"] = cname
                                            pkg.extra["container_id"] = cid[:12]
                                            pkg.extra["container_image"] = image_ref
                                        lang_items.extend(parsed)
                                        found_in_dir = True
                                if found_in_dir:
                                    break

                if state == "running":
                    containers.append(info)

            rt_ver_by_image: dict[str, str] = {}
            app_by_image: dict[str, str] = {}
            for cinfo in containers:
                im = str(cinfo.get("image") or "")
                if im and cinfo.get("runtime_exact_version"):
                    rt_ver_by_image[im] = str(cinfo["runtime_exact_version"])
                if im and cinfo.get("app_name") and im not in app_by_image:
                    app_by_image[im] = str(cinfo["app_name"])

            items: list[PackageItem] = []
            seen_refs: set[str] = set()
            for img in raw_images:
                tags = img.get("RepoTags") or []
                if not tags:
                    continue
                for full_ref in tags:
                    if not full_ref or full_ref == "<none>:<none>" or full_ref in seen_refs:
                        continue
                    if not running_by_image.get(full_ref):
                        continue
                    seen_refs.add(full_ref)
                    repo, tag = _split_image_ref(full_ref)
                    img_extra: dict[str, Any] = {
                        "image_id": str(img.get("Id") or ""),
                        "size": _format_size(img.get("Size")),
                        "running_containers": running_by_image.get(full_ref, []),
                        "component_role": classify_component_role(repo, full_ref),
                    }
                    if full_ref in rt_ver_by_image:
                        img_extra["runtime_exact_version"] = rt_ver_by_image[full_ref]
                    if full_ref in app_by_image:
                        img_extra["app_name"] = app_by_image[full_ref]
                    items.append(
                        PackageItem(
                            category=PackageCategory.DOCKER_IMAGE,
                            ecosystem="Docker",
                            name=repo,
                            installed_version=tag,
                            location_path=str(img.get("Id") or "")[:19],
                            extra=img_extra,
                        )
                    )
            items.extend(lang_items)
            return items, containers
    except Exception:
        return None


def collect_docker_inventory(sock_path: str = DOCKER_SOCK_PATH) -> tuple[list[PackageItem], list[dict[str, Any]]]:
    """Collect Docker images, containers, Compose groupings, and container manifests."""
    sock_res = _collect_from_socket(sock_path=sock_path)
    if sock_res is not None:
        return sock_res

    if not shutil.which("docker"):
        return [], []

    containers: list[dict[str, Any]] = []
    running_by_image: dict[str, list[str]] = {}
    rc_ps, out_ps, _ = run_command(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=15)
    if rc_ps == 0 and out_ps:
        for line in out_ps.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                c = json.loads(line)
            except json.JSONDecodeError:
                continue
            img = str(c.get("Image", ""))
            cname = str(c.get("Names", "")).lstrip("/")
            state = str(c.get("State", "")).lower()
            labels_raw = str(c.get("Labels", ""))
            lbl_map: dict[str, str] = {}
            for part in labels_raw.split(","):
                if "=" in part:
                    k, v = part.split("=", 1)
                    lbl_map[k.strip()] = v.strip()
            repo, tag = _split_image_ref(img)
            proj = lbl_map.get("com.docker.compose.project", "")
            app_name = proj or (cname.rsplit("-", 1)[0] if cname.endswith("-1") else cname)
            role = classify_component_role(cname, img)
            if state == "running" and img and cname:
                running_by_image.setdefault(img, []).append(cname)
                if f"{repo}:{tag}" != img:
                    running_by_image.setdefault(f"{repo}:{tag}", []).append(cname)
                containers.append(
                    {
                        "id": str(c.get("ID", ""))[:12],
                        "name": cname,
                        "image": img,
                        "repo": repo,
                        "tag": tag,
                        "state": state,
                        "status": str(c.get("Status", state)),
                        "compose_project": proj,
                        "compose_service": lbl_map.get("com.docker.compose.service", ""),
                        "working_dir": lbl_map.get("com.docker.compose.project.working_dir", ""),
                        "app_name": app_name,
                        "role": role,
                        "mounts": [],
                        "ports": [],
                        "domains": _extract_traefik_domains(lbl_map),
                        "os_pretty": "",
                    }
                )

    rc_img, out_img, _ = run_command(["docker", "images", "--no-trunc", "--format", "{{json .}}"], timeout=15)
    if rc_img != 0 or not out_img:
        return [], containers

    items: list[PackageItem] = []
    for line in out_img.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            img = json.loads(line)
        except json.JSONDecodeError:
            continue
        repo = img.get("Repository", "<none>")
        tag = img.get("Tag", "<none>")
        if repo == "<none>":
            continue
        full_ref = f"{repo}:{tag}"
        if not running_by_image.get(full_ref):
            continue
        items.append(
            PackageItem(
                category=PackageCategory.DOCKER_IMAGE,
                ecosystem="Docker",
                name=repo,
                installed_version=tag,
                location_path=img.get("ID", "")[:19],
                extra={
                    "image_id": img.get("ID", ""),
                    "size": img.get("Size", ""),
                    "created_since": img.get("CreatedSince", ""),
                    "running_containers": running_by_image.get(full_ref, []),
                    "component_role": classify_component_role(repo, full_ref),
                },
            )
        )
    return items, containers


def collect_docker_images() -> list[PackageItem]:
    """Backward-compatible wrapper returning Docker PackageItems."""
    items, _ = collect_docker_inventory()
    return items
