"""Unified multi-server data aggregation and live official-feed diagnostics."""

from __future__ import annotations

import html
import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

import httpx

from patchmon import __version__
from patchmon.config import PatchmonConfig
from patchmon.db import DatabaseManager, PatchmonRepository, utc_now_iso
from patchmon.engine.matcher import calc_cvss_v3_base_score
from patchmon.models import FeedSyncResult


UNPATCHED_STATUSES = {"unpatched", "eol_no_patch"}
PATCHED_STATUSES = {"patched_available", "patched_upstream_only"}
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

OFFICIAL_FEED_PROBES = (
    ("ubuntu_oval", "Canonical Ubuntu CVE OVAL", "https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2"),
    ("ubuntu_usn_oval", "Canonical Ubuntu USN OVAL", "https://security-metadata.canonical.com/oval/com.ubuntu.noble.usn.oval.xml.bz2"),
    ("debian_tracker", "Debian Security Tracker", "https://security-tracker.debian.org/tracker/"),
    ("osv", "OSV.dev API (Google / OpenSSF)", "https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q"),
    ("endoflife", "endoflife.date API", "https://endoflife.date/api/v1/products/ubuntu"),
    ("github_php_advisories", "GitHub Security Advisories (php/php-src)", "https://api.github.com/repos/php/php-src/security-advisories?per_page=1"),
    ("nginx_advisories", "Nginx Official Security Advisories", "https://nginx.org/en/security_advisories.html"),
    ("nodejs_secwg", "Node.js Security WG Advisories", "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json"),
    ("poc_github", "PoC-in-GitHub & Exploit-DB", "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/README.md"),
)
OPTIONAL_FEED_KEYS: set[str] = {"github_php_advisories", "nginx_advisories", "nodejs_secwg", "poc_github"}


def _summarize_cve_text(raw: str, max_len: int = 180) -> tuple[str, str]:
    clean = html.unescape(raw or "")
    clean = re.sub(r"\s+", " ", clean).strip()
    clean = re.sub(
        r"^In the Linux kernel,\s+the following vulnerability has been resolved:\s*",
        "",
        clean,
        flags=re.IGNORECASE,
    ).strip()
    if len(clean) <= max_len:
        return clean, clean
    cut = clean[:max_len]
    dot = cut.rfind(". ")
    if dot >= 80:
        return clean[: dot + 1], clean
    sp = cut.rfind(" ")
    short = (cut[:sp] if sp >= 60 else cut).rstrip(" ,;:") + "…"
    return short, clean


def _is_stale(last_seen_at: Optional[str], stale_hours: float = 36) -> bool:
    if not last_seen_at:
        return True
    try:
        dt = datetime.fromisoformat(str(last_seen_at).replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - dt) > timedelta(hours=stale_hours)
    except ValueError:
        return True


def classify_layer(role: str = "", category: str = "", pkg_name: str = "") -> tuple[str, str]:
    """Classify a component/finding into the v3 Ringkasan categories."""
    r = (role or "").lower()
    cat = (category or "").lower()
    n = (pkg_name or "").lower()
    if "database" in r or "cache" in r or any(k in n for k in ("postgres", "mysql", "mariadb", "redis", "mongo", "rabbit", "memcache", "clickhouse")):
        return "databases", "Database"
    if "edge" in r or "lb" in r or "waf" in r or any(k in n for k in ("nginx", "caddy", "haproxy", "apache")):
        return "proxy", "Proxy / LB"
    if cat in {"lang_pkg", "runtime", "docker_image"} or "aplikasi" in r or "runtime" in r:
        return "apps", "Aplikasi"
    return "os", "Sistem OS & Kernel"


def _vendor_link_label(url: str, data_source: str = "") -> str:
    low = (url or "").lower()
    ds = (data_source or "").lower()
    if "ubuntu.com" in low or ds == "ubuntu_oval":
        return "Ubuntu Security"
    if "debian.org" in low or ds == "debian_tracker":
        return "Debian Tracker"
    if "redhat.com" in low:
        return "Red Hat Security"
    if "osv.dev" in low or ds == "osv":
        return "OSV.dev"
    return "Tracker Resmi Vendor"


def _build_authoritative_links(f: dict[str, Any]) -> list[dict[str, str]]:
    links: list[dict[str, str]] = []
    ds = str(f.get("data_source") or "")
    v_url = f.get("vendor_url")
    if v_url:
        links.append({"label": _vendor_link_label(str(v_url), ds), "url": str(v_url), "kind": "vendor"})
    elif f.get("osv_url"):
        links.append({"label": "OSV.dev", "url": str(f["osv_url"]), "kind": "osv"})
    return links


_KEV_LOCAL_CACHE: tuple[str, float, dict[str, dict[str, str]]] = ("", -1.0, {})


def _load_local_kev_catalog(cache_dir: Optional[str | Path]) -> dict[str, dict[str, str]]:
    """Read locally downloaded cisa_kev.json indexed by uppercase CVE ID."""
    global _KEV_LOCAL_CACHE
    if not cache_dir:
        return {}
    kev_file = Path(cache_dir) / "cisa_kev.json"
    if not kev_file.exists():
        return {}
    try:
        mtime = kev_file.stat().st_mtime
    except OSError:
        return {}
    key = str(kev_file)
    if _KEV_LOCAL_CACHE[0] == key and _KEV_LOCAL_CACHE[1] == mtime:
        return _KEV_LOCAL_CACHE[2]
    try:
        raw = json.loads(kev_file.read_text(encoding="utf-8"))
        out: dict[str, dict[str, str]] = {}
        for row in raw.get("vulnerabilities") or []:
            cid = str(row.get("cveID") or "").strip().upper()
            if cid:
                out[cid] = {
                    "name": str(row.get("vulnerabilityName") or "").strip(),
                    "vendor_project": " / ".join(x for x in (row.get("vendorProject"), row.get("product")) if x),
                    "short_desc": str(row.get("shortDescription") or "").strip(),
                    "date_added": str(row.get("dateAdded") or "").strip(),
                    "due_date": str(row.get("dueDate") or "").strip(),
                    "required_action": str(row.get("requiredAction") or "").strip(),
                    "ransomware": str(row.get("knownRansomwareCampaignUse") or "").strip(),
                    "notes": str(row.get("notes") or "").strip(),
                }
        _KEV_LOCAL_CACHE = (key, mtime, out)
        return out
    except Exception:
        return {}


def attach_local_kev_details(records: list[dict[str, Any]], cache_dir: Optional[str | Path]) -> None:
    """Attach downloaded CISA KEV catalog metadata onto KEV findings/CVE rows."""
    kev_recs = [r for r in records if r and r.get("is_kev")]
    if not kev_recs:
        return
    catalog = _load_local_kev_catalog(cache_dir)
    for rec in kev_recs:
        vid = str(rec.get("vuln_id") or "").strip().upper()
        cached = catalog.get(vid) or {}
        rec["kev_info"] = {
            "name": cached.get("name") or "",
            "vendor_project": cached.get("vendor_project") or "",
            "short_desc": cached.get("short_desc") or "",
            "date_added": cached.get("date_added") or str(rec.get("kev_date_added") or "").strip(),
            "due_date": cached.get("due_date") or str(rec.get("kev_due_date") or "").strip(),
            "required_action": cached.get("required_action") or str(rec.get("kev_required_action") or "").strip(),
            "ransomware": cached.get("ransomware") or "",
            "notes": cached.get("notes") or "",
            "from_cache": bool(cached),
        }


def _normalize_finding(
    f: dict[str, Any],
    server_id: str,
    server_name: str,
    server_os: str,
    is_local: bool,
) -> dict[str, Any]:
    ps = str(f.get("patch_status") or "unknown").lower()
    bucket = "unpatched" if ps in UNPATCHED_STATUSES else ("patched" if ps in PATCHED_STATUSES else "investigation")
    if ps == "wont_fix":
        bucket = "investigation"

    app_name = str(f.get("app_name") or "").strip()
    role = str(f.get("component_role") or "").strip()
    pkg_name = str(f.get("package_name") or "")
    cat = str(f.get("category") or "")
    layer_type, layer_label = classify_layer(role, cat, pkg_name)
    runtime = "Docker" if ("docker" in str(f.get("ecosystem") or "").lower() or str(f.get("location_path") or "").startswith("docker://")) else "Host"

    if app_name and app_name != "OS Server":
        instance_name = app_name
        # Docker container base-image OS packages belong to the app container, not Host OS
        if runtime == "Docker" and layer_type == "os" and not app_name.endswith("-os"):
            layer_type, layer_label = "apps", "Aplikasi"
    elif layer_type == "proxy" or layer_type == "databases":
        instance_name = pkg_name
    else:
        os_slug = (server_os.split()[0].lower() if server_os else "linux") + "-os"
        instance_name = os_slug

    cvss = f.get("cvss_score")
    if (cvss is None or float(cvss or 0) == 0.0) and f.get("cvss_vector"):
        calc = calc_cvss_v3_base_score(str(f.get("cvss_vector")))
        if calc is not None:
            cvss = calc
    cvss_float = float(cvss) if cvss is not None else 0.0
    sev = str(f.get("severity") or "UNKNOWN").upper()
    if sev not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        if cvss_float >= 9.0:
            sev = "CRITICAL"
        elif cvss_float >= 7.0:
            sev = "HIGH"
        elif cvss_float >= 4.0:
            sev = "MEDIUM"
        else:
            sev = "LOW"

    fid_raw = f.get("id")
    identity_suffix = f":{f.get('installed_version')}" if cat == "lang_pkg" else ""
    drawer_key = f"local:{fid_raw}" if (is_local and fid_raw) else f"hub:{server_id}:{f.get('vuln_id')}:{pkg_name}:{instance_name}{identity_suffix}"
    source_pkg = str(f.get("source_name") or pkg_name).split(":", 1)[0].strip() or pkg_name
    is_kev = bool(f.get("is_kev"))
    is_eol = ps == "eol_no_patch"

    cicd = bool(f.get("cicd")) or str(f.get("component_role") or "").lower().startswith("cicd")
    f_extra = f.get("extra") if isinstance(f.get("extra"), dict) else {}
    is_dev = bool(f.get("is_dev") or f_extra.get("is_dev", False))
    vsr = str(f.get("vendor_status_raw") or f.get("data_source") or "")
    is_peripheral = vsr.startswith("needed_peripheral:")
    peripheral_label = vsr.split(":", 1)[1] if is_peripheral else ""
    raw_text = str(
        f.get("description")
        or f.get("summary")
        or f.get("vendor_status_note")
        or f"Kerentanan {f.get('vuln_id')} pada paket {pkg_name}."
    )
    short_summary, full_desc = _summarize_cve_text(raw_text)
    raw_refs = [r for r in (f.get("references") or []) if isinstance(r, dict) and r.get("url")]
    poc_links = [
        {"label": str(r.get("label") or "PoC Publik"), "url": str(r["url"])}
        for r in raw_refs
        if r.get("type") == "poc"
    ]
    return {
        "drawer_key": drawer_key,
        "local_finding_id": fid_raw if is_local else None,
        "fingerprint": str(f.get("fingerprint") or ""),
        "server_id": server_id,
        "server_name": server_name,
        "server_os": server_os,
        "layer_type": layer_type,
        "layer_label": layer_label,
        "instance_name": instance_name,
        "runtime": runtime,
        "cicd": cicd,
        "is_dev": is_dev,
        "is_peripheral": is_peripheral,
        "peripheral_label": peripheral_label,
        "vuln_id": str(f.get("vuln_id") or ""),
        "package_name": pkg_name,
        "source_name": source_pkg,
        "ecosystem": str(f.get("ecosystem") or ""),
        "installed_version": str(f.get("installed_version") or ""),
        "location_path": str(f.get("location_path") or ""),
        "category": cat,
        "data_source": str(f.get("data_source") or ""),
        "fixed_version": str(f.get("fixed_version") or "") or None,
        "patch_status": ps,
        "patch_bucket": bucket,
        "severity": sev,
        "cvss_score": cvss_float,
        "cvss_version": str(f.get("cvss_version") or "3.1"),
        "epss_score": f.get("epss_score"),
        "is_kev": is_kev,
        "kev_date_added": str(f.get("kev_date_added") or "").strip(),
        "kev_due_date": str(f.get("kev_due_date") or "").strip(),
        "kev_required_action": str(f.get("kev_required_action") or "").strip(),
        "has_poc": bool(poc_links),
        "poc_links": poc_links,
        "is_eol": is_eol,
        "vendor_priority": str(f.get("vendor_priority") or ""),
        "summary": short_summary,
        "description": full_desc,
        "has_long_description": len(full_desc) > len(short_summary),
        "vendor_status_raw": str(f.get("vendor_status_raw") or f.get("data_source") or ""),
        "vendor_status_note": str(f.get("vendor_status_note") or ""),
        "remediation_cmd": str(f.get("remediation_cmd") or "") or None,
        "sources": _build_authoritative_links(f),
        "all_links": _build_authoritative_links(f),
        "triage_status": str(f.get("triage_status") or "open"),
        "triage_note": str(f.get("triage_note") or ""),
    }


def _canonical_service_group(pkg_name: str, fallback: str = "") -> str:
    low = pkg_name.lower()
    if low.startswith(("apache2", "libapache2")):
        return "apache2"
    if low.startswith("nginx"):
        return "nginx"
    if low.startswith("postgresql"):
        return "postgresql"
    if low.startswith("mariadb"):
        return "mariadb"
    if low.startswith("mysql"):
        return "mysql"
    if low.startswith("redis"):
        return "redis"
    return fallback or pkg_name


def _normalize_up_to_date(
    p: dict[str, Any],
    server_id: str,
    server_name: str,
    server_os: str,
) -> dict[str, Any]:
    extra = p.get("extra") if isinstance(p.get("extra"), dict) else {}
    pkg_name = str(p.get("name") or "")
    role = str(p.get("component_role") or extra.get("component_role") or "")
    cat = str(p.get("category") or "")
    app_name = str(p.get("app_name") or extra.get("app_name") or "").strip()
    layer_type, layer_label = classify_layer(role, cat, pkg_name)
    if app_name and app_name != "OS Server":
        instance_name = app_name
    elif layer_type in {"proxy", "databases"}:
        instance_name = _canonical_service_group(pkg_name, str(extra.get("source_name") or ""))
    else:
        instance_name = (server_os.split()[0].lower() if server_os else "linux") + "-os"

    installed = str(p.get("installed_version") or "")
    latest = str(p.get("candidate_version") or installed)
    eco = str(p.get("ecosystem") or server_os)
    eco_low = eco.lower()
    if "ubuntu" in eco_low:
        src_label, src_url = "Ubuntu Security", "https://ubuntu.com/security/cves"
    elif "debian" in eco_low:
        src_label, src_url = "Debian Tracker", "https://security-tracker.debian.org/tracker/"
    elif "rocky" in eco_low or "red hat" in eco_low or "rhel" in eco_low:
        src_label, src_url = "Red Hat Security", "https://access.redhat.com/security/security-updates/cve"
    else:
        src_label, src_url = "OSV.dev", "https://osv.dev/"

    return {
        "server_id": server_id,
        "server_name": server_name,
        "server_os": server_os,
        "layer_type": layer_type,
        "layer_label": layer_label,
        "instance_name": instance_name,
        "runtime": "Docker" if str(p.get("location_path") or "").startswith("docker://") else "Host",
        "cicd": False,
        "package_name": pkg_name,
        "ecosystem": eco,
        "installed_version": installed,
        "latest_version": latest,
        "note": "Versi terbaru terpasang, tidak ditemukan CVE aktif.",
        "source_label": src_label,
        "source_url": src_url,
    }


def _build_server_layers(
    topology: Optional[dict[str, Any]],
    host: Optional[dict[str, Any]],
    eol_records: list[dict[str, Any]],
    findings_for_server: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    apps: list[dict[str, Any]] = []
    databases: list[dict[str, Any]] = []
    system: list[dict[str, Any]] = []

    eol_by_slug = {str(e.get("product_slug") or "").lower(): e for e in eol_records}

    def _inst_counts(inst_name: str) -> tuple[int, int]:
        unp = sum(1 for f in findings_for_server if f["instance_name"] == inst_name and f["patch_bucket"] == "unpatched")
        pat = sum(1 for f in findings_for_server if f["instance_name"] == inst_name and f["patch_bucket"] == "patched")
        return unp, pat

    seen_apps: set[str] = set()
    seen_dbs: set[str] = set()
    seen_sys: set[str] = set()

    if topology:
        for app in topology.get("apps") or []:
            aname = str(app.get("name") or "").strip()
            if not aname or aname in seen_apps:
                continue
            seen_apps.add(aname)
            doms = ", ".join(app.get("domains") or [])
            wdir = str(app.get("working_dir") or "")
            comps = app.get("components") or []
            tech_parts = [str(c.get("image") or c.get("service") or "") for c in comps[:2] if c.get("image") or c.get("service")]
            tech = " · ".join(tech_parts) or str(app.get("kind") or "Aplikasi")
            detail = " · ".join(x for x in (doms, wdir) if x) or f"{len(comps)} komponen"
            unp, pat = _inst_counts(aname)
            apps.append(
                {
                    "name": aname,
                    "tech": tech[:40],
                    "detail": detail[:90],
                    "unpatched": unp,
                    "patched": pat,
                    "eol_label": "",
                    "eol_warn": False,
                }
            )

        infra = topology.get("infra") or {}
        for db_item in infra.get("databases") or []:
            dname = str(db_item.get("name") or "").strip()
            if not dname or dname in seen_dbs:
                continue
            seen_dbs.add(dname)
            unp, pat = _inst_counts(dname)
            databases.append(
                {
                    "name": dname,
                    "tech": str(db_item.get("version") or "Database")[:36],
                    "detail": f"Sumber: {db_item.get('app_name') or 'Host OS'}",
                    "unpatched": unp,
                    "patched": pat,
                    "eol_label": "",
                    "eol_warn": False,
                }
            )
        for edge_item in (infra.get("edge_lb_waf") or []) + (infra.get("vpn_dns") or []):
            ename = str(edge_item.get("name") or "").strip()
            if not ename or ename in seen_sys:
                continue
            seen_sys.add(ename)
            doms = ", ".join(edge_item.get("domains") or [])
            unp, pat = _inst_counts(ename)
            system.append(
                {
                    "name": ename,
                    "tech": str(edge_item.get("version") or "Proxy")[:36],
                    "detail": doms or f"Sumber: {edge_item.get('app_name') or 'Host OS'}",
                    "unpatched": unp,
                    "patched": pat,
                    "eol_label": "",
                    "eol_warn": False,
                }
            )

    if host:
        os_name = str(host.get("os_name") or "Linux")
        os_ver = str(host.get("os_version") or "")
        os_inst = f"{os_name.split()[0].lower()}-os"
        if os_inst not in seen_sys:
            os_eol_rec = eol_by_slug.get(os_name.split()[0].lower())
            unp, pat = _inst_counts(os_inst)
            system.append(
                {
                    "name": os_inst,
                    "tech": f"{os_name} {os_ver}".strip(),
                    "detail": f"Kernel {host.get('kernel_running') or '-'}",
                    "unpatched": unp,
                    "patched": pat,
                    "eol_label": f"EOL {os_eol_rec.get('eol_date') or ''}".strip() if (os_eol_rec and os_eol_rec.get("is_eol")) else "",
                    "eol_warn": bool(os_eol_rec and os_eol_rec.get("is_eol")),
                }
            )

        # Runtime EOL items are surfaced on Sistem / Resume EOL panel, never as fake Aplikasi cards
    for e in eol_records:
        if e.get("product_type") == "runtime" and e.get("is_eol"):
            rname = str(e.get("display_name") or e.get("product_slug") or "runtime")
            if rname not in seen_sys:
                seen_sys.add(rname)
                system.append(
                    {
                        "name": rname,
                        "tech": f"v{e.get('installed_version') or ''}",
                        "detail": "Runtime melewati masa dukungan resmi vendor",
                        "unpatched": 0,
                        "patched": 0,
                        "eol_label": f"EOL {e.get('eol_date') or ''}".strip(),
                        "eol_warn": True,
                    }
                )

    return {"apps": apps, "databases": databases, "system": system}


_NON_APP_PSEUDO_NAMES = {
    "nginx",
    "apache2",
    "apache",
    "haproxy",
    "caddy",
    "systemd",
    "pm2",
    "php",
    "php-fpm",
    "ubuntu-os",
    "debian-os",
    "os server",
    "docker",
    "patchmon",
    "patchmon-agent",
}


def _is_real_app_name(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low or low in _NON_APP_PSEUDO_NAMES:
        return False
    if low.startswith(("php ", "nginx ", "apache", "postgres", "pg17-", "mariadb", "mysql", "redis", "ubuntu-", "debian-")):
        return False
    if "-restore-" in low or "pgbackrest" in low:
        return False
    return True


def build_application_map(
    servers: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    lb_groups: Optional[dict[str, list[str]]] = None,
) -> dict[str, Any]:
    """Build an automatic Aplikasi -> LB -> Server -> CVE graph from scanned facts only."""
    apps: dict[str, dict[str, Any]] = {}
    by_server = {str(s.get("id") or ""): s for s in servers}
    # Include apps with zero findings so an app is visible even when it is clean.
    for srv in servers:
        for layer_app in (srv.get("layers") or {}).get("apps", []):
            aname = str(layer_app.get("name") or "").strip()
            if not _is_real_app_name(aname):
                continue
            app = apps.setdefault(aname, {"id": aname, "name": aname, "lbas": [], "servers": [], "cves": []})
            app_topology = next(
                (entry for entry in (srv.get("topology") or {}).get("apps", []) if str(entry.get("name") or "").strip() == aname),
                {},
            )
            component = next((x for x in app["servers"] if x.get("server_id") == srv["id"]), None)
            if component is None:
                app["servers"].append(
                    {
                        "server_id": srv["id"],
                        "server_name": srv.get("name") or srv["id"],
                        "runtime": "Docker" if str(app_topology.get("kind") or "").startswith("docker") else "Host",
                        "cicd": bool(layer_app.get("has_cicd")),
                    }
                )
            else:
                component["cicd"] = bool(component.get("cicd") or layer_app.get("has_cicd"))
            for topo_component in app_topology.get("components", []):
                if topo_component.get("role") == "Edge / LB / WAF":
                    proxy_name = str(topo_component.get("name") or topo_component.get("service") or "").strip()
                    if proxy_name and proxy_name not in app["lbas"]:
                        app["lbas"].append(proxy_name)
    for f in findings:
        if not CVE_ID_RE.fullmatch(str(f.get("vuln_id") or "")):
            continue
        srv = by_server.get(str(f.get("server_id") or ""))
        if not srv:
            continue
        layer = str(f.get("layer_type") or "")
        if layer not in {"apps", "proxy"}:
            continue
        app_name = str(f.get("instance_name") or f.get("package_name") or "").strip()
        if layer == "proxy":
            if app_name not in apps:
                continue
            targets = [app_name]
        else:
            if not _is_real_app_name(app_name):
                continue
            targets = [app_name]
        for target in targets:
            app = apps.setdefault(target, {"id": target, "name": target, "lbas": [], "servers": [], "cves": []})
            if layer == "proxy" and app_name not in app["lbas"]:
                app["lbas"].append(app_name)
            server_component = next((x for x in app["servers"] if x.get("server_id") == srv["id"]), None)
            if server_component is None:
                server_component = {"server_id": srv["id"], "server_name": srv.get("name") or srv["id"], "runtime": f.get("runtime") or "Host", "cicd": bool(f.get("cicd"))}
                app["servers"].append(server_component)
            elif f.get("runtime") == "Docker":
                server_component["runtime"] = "Docker"
            server_component["cicd"] = bool(server_component.get("cicd") or f.get("cicd"))
            pkg_eco = str(f.get("ecosystem") or "")
            pkg_cat = str(f.get("category") or "")
            cve = {
                "vuln_id": f.get("vuln_id"),
                "package_name": f.get("package_name"),
                "package_names": [f.get("package_name")],
                "ecosystems": [pkg_eco] if pkg_eco else [],
                "categories": [pkg_cat] if pkg_cat else [],
                "package_versions": [f"{f.get('package_name')}@{f.get('installed_version') or 'unknown'}"],
                "severity": f.get("severity"),
                "cvss_score": f.get("cvss_score"),
                "patch_bucket": f.get("patch_bucket"),
                "drawer_key": f.get("drawer_key"),
                "drawer_keys": [f.get("drawer_key")],
                "server_id": srv["id"],
                "server_ids": [srv["id"]],
                "server_names": [srv.get("name") or srv["id"]],
            }
            duplicate = next((x for x in app["cves"] if x.get("vuln_id") == cve["vuln_id"]), None)
            if duplicate is None:
                app["cves"].append(cve)
            else:
                if cve["package_name"] not in duplicate["package_names"]:
                    duplicate["package_names"].append(cve["package_name"])
                if pkg_eco and pkg_eco not in duplicate.setdefault("ecosystems", []):
                    duplicate["ecosystems"].append(pkg_eco)
                if pkg_cat and pkg_cat not in duplicate.setdefault("categories", []):
                    duplicate["categories"].append(pkg_cat)
                for package_version in cve["package_versions"]:
                    if package_version not in duplicate["package_versions"]:
                        duplicate["package_versions"].append(package_version)
                duplicate["drawer_keys"].append(cve["drawer_key"])
                if srv["id"] not in duplicate["server_ids"]:
                    duplicate["server_ids"].append(srv["id"])
                    duplicate["server_names"].append(srv.get("name") or srv["id"])
                patch_rank = {"patched": 1, "investigation": 2, "unpatched": 3}
                if patch_rank.get(cve.get("patch_bucket"), 0) > patch_rank.get(duplicate.get("patch_bucket"), 0):
                    duplicate["patch_bucket"] = cve.get("patch_bucket")
                    duplicate["drawer_key"] = cve.get("drawer_key")
                if float(cve.get("cvss_score") or 0) > float(duplicate.get("cvss_score") or 0):
                    duplicate["cvss_score"] = cve["cvss_score"]
                    duplicate["severity"] = cve["severity"]
    known_app_names_lower = {a["name"].lower() for a in apps.values() if a.get("name")}
    for app in apps.values():
        srv_ids_for_app = {str(s.get("server_id") or "") for s in app["servers"] if s.get("server_id")}
        # Also detect Nginx/Caddy host reverse-proxy/LB sites linked by app_hint, root path, or domain
        for srv in servers:
            if str(srv.get("id") or "") not in srv_ids_for_app:
                continue
            for site in (srv.get("topology") or {}).get("proxy_sites") or []:
                if not (site.get("upstreams") or []):
                    continue
                hint = str(site.get("app_hint") or "").strip().lower()
                roots = [str(r or "").lower() for r in (site.get("roots") or [])]
                doms = [str(d or "").lower() for d in (site.get("domains") or [])]
                an_low = app["name"].lower()
                if hint == an_low or any(an_low in r for r in roots) or any(an_low in d for d in doms):
                    label = (site.get("domains") or [f"nginx-lb ({app['name']})"])[0]
                    if label not in app["lbas"]:
                        app["lbas"].append(label)
        for lb_name, member_ids in (lb_groups or {}).items():
            members_set = {str(m) for m in (member_ids or [])}
            if not (srv_ids_for_app & members_set):
                continue
            lb_low = str(lb_name).lower()
            if lb_low == app["name"].lower() or (
                lb_low not in known_app_names_lower and len(srv_ids_for_app & members_set) >= 2
            ):
                label = f"nginx-lb ({lb_name})"
                if label not in app["lbas"] and str(lb_name) not in app["lbas"]:
                    app["lbas"].append(label)
        app["cves"].sort(key=lambda c: -float(c.get("cvss_score") or 0))
        app["has_lb"] = bool(app["lbas"])
        if not app["servers"] and app["cves"]:
            app["servers"].append({"server_id": "", "server_name": "-", "runtime": "Host", "cicd": False})

        # Group CVEs by (stack_id, patch_bucket) so Topology graph stays compact instead of growing tall
        grp_buckets: dict[tuple[str, str], dict[str, Any]] = {}
        for c in app["cves"]:
            eco0 = (c.get("ecosystems") or [""])[0]
            cat0 = (c.get("categories") or [""])[0]
            pkg0 = c.get("package_name") or (c.get("package_names") or [""])[0]
            grp_layer = "proxy" if str(pkg0).lower() in {"nginx", "apache2", "haproxy", "caddy"} else "apps"
            st_id, st_title, _ = _classify_stack(
                {"ecosystem": eco0, "category": cat0, "source_name": pkg0, "package_name": pkg0},
                app["name"],
                grp_layer,
            )
            bucket = str(c.get("patch_bucket") or "patched")
            drawer_tab = "unpatched" if bucket == "unpatched" else "patched"
            gk = (st_id, bucket)
            g = grp_buckets.get(gk)
            if g is None:
                g = {
                    "id": f"{st_id}:{bucket}",
                    "stack_id": st_id,
                    "title": st_title,
                    "patch_bucket": bucket,
                    "pkg_key": f"pkg:{drawer_tab}:{app['name']}:{grp_layer}:{st_id}" if bucket in {"unpatched", "patched"} else c.get("drawer_key"),
                    "drawer_key": c.get("drawer_key"),
                    "severity": str(c.get("severity") or "HIGH"),
                    "cvss_score": float(c.get("cvss_score") or 0.0),
                    "cve_ids": [],
                    "package_names": [],
                    "ecosystems": [],
                    "categories": [],
                    "server_ids": [],
                    "server_names": [],
                    "sev_rank": 0,
                }
                grp_buckets[gk] = g
            if c.get("vuln_id") and c["vuln_id"] not in g["cve_ids"]:
                g["cve_ids"].append(c["vuln_id"])
            for pn in c.get("package_names") or []:
                if pn not in g["package_names"]:
                    g["package_names"].append(pn)
            for ec in c.get("ecosystems") or []:
                if ec and ec not in g["ecosystems"]:
                    g["ecosystems"].append(ec)
            for ct in c.get("categories") or []:
                if ct and ct not in g["categories"]:
                    g["categories"].append(ct)
            for sid2 in c.get("server_ids") or []:
                if sid2 not in g["server_ids"]:
                    g["server_ids"].append(sid2)
            for sn2 in c.get("server_names") or []:
                if sn2 not in g["server_names"]:
                    g["server_names"].append(sn2)
            sev_r = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(str(c.get("severity") or "").upper(), 0)
            if sev_r > g["sev_rank"]:
                g["sev_rank"] = sev_r
                g["severity"] = str(c.get("severity") or g["severity"]).upper()
            if float(c.get("cvss_score") or 0) > g["cvss_score"]:
                g["cvss_score"] = float(c.get("cvss_score") or 0)

        cve_groups = []
        for g in grp_buckets.values():
            g["cve_count"] = len(g.pop("cve_ids"))
            g.pop("sev_rank", None)
            cve_groups.append(g)
        cve_groups.sort(key=lambda g: (0 if g["patch_bucket"] == "unpatched" else 1, -float(g["cvss_score"] or 0), g["title"].lower()))
        app["cve_groups"] = cve_groups
    return {"apps": sorted(apps.values(), key=lambda a: a["name"].lower())}


def load_unified_state(repo: PatchmonRepository, stale_hours: int = 36) -> dict[str, Any]:
    """Load unified servers, findings, and up-to-date packages across local scan + Hub agents."""
    servers_out: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    all_up_to_date: list[dict[str, Any]] = []
    drawer_map: dict[str, dict[str, Any]] = {}

    hub_agents = repo.list_hub_fleet_overview()
    latest_local_scan = repo.get_latest_completed_scan()
    local_host = repo.get_host_snapshot(int(latest_local_scan["id"])) if latest_local_scan else None

    if hub_agents:
        for a in hub_agents:
            aid = str(a["agent_id"])
            is_local_self = str(a.get("environment") or "") == "hub"
            payload = repo.get_latest_hub_snapshot_payload(aid)
            host = (payload or {}).get("host") or (local_host if is_local_self else None)
            os_label = (
                f"{host.get('os_name', 'Linux')} {host.get('os_version', '')}".strip()
                if host
                else "Auto-detect saat agent lapor"
            )
            disp = str(a.get("display_name") or aid).replace(" (Server Utama)", "")
            has_snap = bool(a.get("snapshot_id"))
            # Agents emit heartbeats every 60s; >5m without heartbeat means the server/agent is offline.
            hb_offline = (not is_local_self) and _is_stale(a.get("last_seen_at"), 5 / 60)
            snap_stale = (not is_local_self) and _is_stale(a.get("last_seen_at"), stale_hours)
            if not has_snap:
                srv_status = "offline" if (a.get("last_seen_at") and hb_offline) else "pending"
            elif hb_offline:
                srv_status = "offline"
            elif snap_stale:
                srv_status = "stale"
            else:
                srv_status = "online"
            raw_findings = (payload or {}).get("findings") or []
            eol_records = (payload or {}).get("eol") or []
            topology = (payload or {}).get("topology")
            raw_latest = (payload or {}).get("up_to_date_packages") or []

            srv_findings: list[dict[str, Any]] = []
            for f in raw_findings:
                nf = _normalize_finding(f, aid, disp, os_label, is_local=is_local_self)
                srv_findings.append(nf)
                all_findings.append(nf)
                drawer_map[nf["drawer_key"]] = nf

            if is_local_self and latest_local_scan:
                raw_latest = repo.list_up_to_date_packages(int(latest_local_scan["id"]), limit=5000)

            for lp in raw_latest:
                all_up_to_date.append(_normalize_up_to_date(lp, aid, disp, os_label))

            layers = _build_server_layers(topology, host, eol_records, srv_findings)
            eol_count = sum(1 for e in eol_records if e.get("is_eol"))
            servers_out.append(
                {
                    "id": aid,
                    "agent_id": aid,
                    "name": disp,
                    "is_hub_self": is_local_self,
                    "os": os_label,
                    "kernel": str((host or {}).get("kernel_running") or "-"),
                    "kernel_latest": str((host or {}).get("kernel_latest_installed") or ""),
                    "inactive_kernels": list((host or {}).get("inactive_kernels") or []),
                    "status": srv_status,
                    "last_scan": str(a.get("last_seen_at") or "")[:16].replace("T", " ") or "Belum pernah lapor",
                    "reboot_required": bool((host or {}).get("reboot_required", False)),
                    "reboot_days_pending": int((host or {}).get("reboot_days_pending") or 0),
                    "eol_count": eol_count,
                    "unpatched_count": sum(1 for f in srv_findings if CVE_ID_RE.fullmatch(f["vuln_id"]) and f["patch_bucket"] == "unpatched"),
                    "patched_count": sum(1 for f in srv_findings if CVE_ID_RE.fullmatch(f["vuln_id"]) and f["patch_bucket"] == "patched"),
                    "eol_records": eol_records,
                    "topology": topology,
                    "layers": layers,
                    "last_push_status": str(a.get("last_push_status") or ""),
                    "last_push_error": str(a.get("last_push_error") or ""),
                    "agent_version": str(a.get("agent_version") or (payload or {}).get("agent_version") or ""),
                    "pending_action": str(a.get("pending_action") or ""),
                    "needs_agent_upgrade": (
                        not is_local_self
                        and bool(a.get("agent_version") or (payload or {}).get("agent_version"))
                        and str(a.get("agent_version") or (payload or {}).get("agent_version")) != __version__
                    ),
                    "has_snapshot": bool(a.get("snapshot_id")),
                    "total_packages": int(a.get("total_packages") or 0),
                }
            )
    elif latest_local_scan and local_host:
        sid = int(latest_local_scan["id"])
        hostname = str(local_host.get("hostname") or "local-server")
        os_label = f"{local_host.get('os_name', 'Linux')} {local_host.get('os_version', '')}".strip()
        raw_findings, _ = repo.query_findings(scan_id=sid, sort="cvss_desc", page=1, per_page=2000)
        eol_records = repo.list_eol_records(sid)
        topology = repo.get_scan_topology(sid)
        raw_latest = repo.list_up_to_date_packages(sid, limit=5000)

        srv_findings = []
        for f in raw_findings:
            nf = _normalize_finding(f, hostname, hostname, os_label, is_local=True)
            srv_findings.append(nf)
            all_findings.append(nf)
            drawer_map[nf["drawer_key"]] = nf

        for lp in raw_latest:
            all_up_to_date.append(_normalize_up_to_date(lp, hostname, hostname, os_label))

        layers = _build_server_layers(topology, local_host, eol_records, srv_findings)
        eol_count = sum(1 for e in eol_records if e.get("is_eol"))
        servers_out.append(
            {
                "id": hostname,
                "agent_id": hostname,
                "name": hostname,
                "is_hub_self": True,
                "os": os_label,
                "kernel": str(local_host.get("kernel_running") or "-"),
                "kernel_latest": str(local_host.get("kernel_latest_installed") or ""),
                "inactive_kernels": list(local_host.get("inactive_kernels") or []),
                "status": "online",
                "last_scan": str(latest_local_scan.get("started_at") or "")[:16].replace("T", " "),
                "reboot_required": bool(local_host.get("reboot_required", False)),
                "reboot_days_pending": int(local_host.get("reboot_days_pending") or 0),
                "eol_count": eol_count,
                "unpatched_count": sum(1 for f in srv_findings if CVE_ID_RE.fullmatch(f["vuln_id"]) and f["patch_bucket"] == "unpatched"),
                "patched_count": sum(1 for f in srv_findings if CVE_ID_RE.fullmatch(f["vuln_id"]) and f["patch_bucket"] == "patched"),
                "eol_records": eol_records,
                "topology": topology,
                "layers": layers,
                "has_snapshot": True,
                "total_packages": int(latest_local_scan.get("total_packages") or 0),
            }
        )

    preferred_sources = {"ubuntu_oval": 3, "debian_tracker": 3, "osv": 2}
    unique_findings: dict[tuple[str, ...], dict[str, Any]] = {}
    for finding in all_findings:
        identity = (
            finding["server_id"], finding["ecosystem"], finding["package_name"],
            finding["vuln_id"], finding["location_path"],
            finding["installed_version"] if finding["category"] == "lang_pkg" else "",
        )
        previous = unique_findings.get(identity)
        if previous is None or preferred_sources.get(finding["data_source"], 0) > preferred_sources.get(previous["data_source"], 0):
            unique_findings[identity] = finding
    all_findings = list(unique_findings.values())
    drawer_map = {finding["drawer_key"]: finding for finding in all_findings}

    all_findings.sort(
        key=lambda x: (
            -float(x["cvss_score"]),
            x["vuln_id"],
            x["server_name"],
        )
    )

    feed_health = repo.get_feed_health_summary()
    return {
        "servers": servers_out,
        "findings": all_findings,
        "up_to_date": all_up_to_date,
        "drawer_map": drawer_map,
        "feed_health": feed_health,
        "latest_local_scan": latest_local_scan,
        "application_map": build_application_map(servers_out, all_findings),
    }


def build_diagnosis_summary(data: dict[str, Any], stale_hours: int = 36) -> dict[str, Any]:
    """Summarize normalized findings without treating OVAL investigations as confirmed CVEs."""
    findings = data["findings"]
    cve_findings = [f for f in findings if CVE_ID_RE.fullmatch(str(f.get("vuln_id") or ""))]
    advisories = [f for f in findings if not CVE_ID_RE.fullmatch(str(f.get("vuln_id") or ""))]
    confirmed_unpatched = [f for f in cve_findings if f["patch_status"] in {"unpatched", "eol_no_patch"}]
    under_investigation = [f for f in cve_findings if f["patch_status"] == "under_investigation"]
    vendor_deferred = [f for f in cve_findings if f["patch_status"] == "wont_fix"]
    servers = []
    for server in data["servers"]:
        server_id = server["id"]
        server_findings = [f for f in findings if f["server_id"] == server_id]
        packages = {f["package_name"] for f in server_findings if f.get("package_name")}
        packages.update(p["package_name"] for p in data["up_to_date"] if p["server_id"] == server_id and p.get("package_name"))
        package_count = server.get("total_packages")
        if package_count is None:
            package_count = len(packages)
        servers.append({**server, "package_count": int(package_count), "finding_count": len(server_findings),
                        "confirmed_unpatched_count": sum(1 for f in confirmed_unpatched if f["server_id"] == server_id),
                        "under_investigation_count": sum(1 for f in under_investigation if f["server_id"] == server_id),
                        "vendor_deferred_count": sum(1 for f in vendor_deferred if f["server_id"] == server_id),
                        "advisory_count": sum(1 for f in advisories if f["server_id"] == server_id)})
    feed_health = dict(data["feed_health"])
    feeds = []
    for feed in feed_health.get("feeds", []):
        item = dict(feed)
        item["stale"] = _is_stale(item.get("last_synced_at"), stale_hours)
        feeds.append(item)
    feed_health["feeds"] = feeds
    feed_health["stale_count"] = sum(1 for feed in feeds if feed["stale"])
    ok_statuses = {"ok", "not_modified", "cached"}
    feed_health["ok_count"] = sum(
        1 for feed in feeds
        if str(feed.get("last_status") or "").lower() in ok_statuses and not feed["stale"]
    )
    required_feeds = [feed for feed in feeds if feed.get("feed_name") not in OPTIONAL_FEED_KEYS]
    feed_health["healthy"] = bool(feeds) and all(
        str(feed.get("last_status") or "").lower() in ok_statuses and not feed["stale"]
        for feed in required_feeds
    )
    feed_health["failed_count"] = sum(
        1 for feed in required_feeds
        if str(feed.get("last_status") or "").lower() not in ok_statuses or feed["stale"]
    )
    return {"servers": servers, "confirmed_unpatched": confirmed_unpatched,
            "under_investigation": under_investigation, "vendor_deferred": vendor_deferred,
            "advisories": advisories, "feed_health": feed_health,
            "latest_local_scan": data["latest_local_scan"]}


def _classify_stack(f: dict[str, Any], app_name: str, group_layer: str) -> tuple[str, str, str]:
    """Group multiple libraries by stack/ecosystem (PHP, npm, Go, OS) inside each app."""
    eco = str(f.get("ecosystem") or "").strip()
    eco_low = eco.lower()
    src = str(f.get("source_name") or f.get("package_name") or "").split(":", 1)[0].strip()
    src_low = src.lower()

    if app_name == "Sistem":
        parts = [p for p in eco.split(":") if p and p.upper() != "LTS"]
        distro_lbl = " ".join(parts[:2]) if parts else "Linux"
        slug = re.sub(r"[^a-z0-9._-]+", "-", distro_lbl.lower()).strip("-") or "linux"
        return slug, f"OS {distro_lbl}", eco or "Linux"

    if eco_low == "runtime" or str(f.get("category") or "").lower() == "runtime":
        rt_lbl = {"php": "PHP", "nodejs": "Node.js", "nginx": "Nginx", "go": "Go", "python": "Python"}.get(src_low, src.upper() if len(src) <= 3 else src.title())
        return f"rt-{src_low}", f"Runtime {rt_lbl}", "Runtime"

    if group_layer == "proxy" and any(k in src_low for k in ("nginx", "haproxy", "caddy", "apache")):
        return src_low, src, eco or "Proxy"

    if "packagist" in eco_low or "composer" in eco_low:
        return "php", "Library PHP (Composer)", "Packagist"
    if eco_low == "npm":
        return "npm", "Library Node.js (npm)", "npm"
    if eco_low == "go":
        return "go", "Library Go", "Go"
    if eco_low == "pypi":
        return "pypi", "Library Python (pip)", "PyPI"
    if eco_low in {"rubygems", "bundler"}:
        return "ruby", "Ruby (Bundler)", eco
    if eco_low in {"crates.io", "cargo"}:
        return "rust", "Rust (Cargo)", eco
    if eco_low == "maven":
        return "java", "Java (Maven)", eco

    parts = [p for p in eco.split(":") if p and p.upper() != "LTS"]
    distro_lbl = " ".join(parts[:2]) if parts else (eco or "Container")
    slug = re.sub(r"[^a-z0-9._-]+", "-", f"os-{distro_lbl.lower()}").strip("-") or "os"
    return slug, f"OS Container ({distro_lbl})", eco or "Container"


def _build_stack_remediation(
    stack_id: str,
    runtime: str,
    pkg_items: list[dict[str, Any]],
    fallback_cmd: Optional[str],
) -> Optional[str]:
    if not pkg_items:
        return fallback_cmd
    if len(pkg_items) == 1:
        return pkg_items[0].get("remediation_cmd") or fallback_cmd
    if runtime == "Docker":
        return "docker compose up -d --build"
    if stack_id == "npm":
        return "npm update " + " ".join(p["package_name"] for p in pkg_items[:20])
    if stack_id == "php":
        return "composer update " + " ".join(p["package_name"] for p in pkg_items[:20])
    if stack_id == "go":
        targets = [f"{p['package_name']}@{p['fixed_version']}" if p.get("fixed_version") else p["package_name"] for p in pkg_items[:15]]
        return "go get " + " ".join(targets)
    if stack_id == "pypi":
        targets = [f"'{p['package_name']}>={p['fixed_version']}'" if p.get("fixed_version") else p["package_name"] for p in pkg_items[:15]]
        return "pip install --upgrade " + " ".join(targets)
    apt_names = [
        p["package_name"]
        for p in pkg_items
        if not str(p.get("remediation_cmd") or "").lower().startswith("sudo reboot")
    ]
    if apt_names:
        return "sudo apt-get update && sudo apt-get install --only-upgrade " + " ".join(sorted(set(apt_names))[:20])
    return fallback_cmd


def _suggest_restart_cmd(source_pkg: str, runtime: str, app_name: str, has_reboot: bool) -> Optional[str]:
    low = source_pkg.lower()
    if has_reboot or low.startswith("linux"):
        return "sudo reboot"
    if runtime == "Docker":
        svc = app_name if app_name and app_name != "Sistem" else low
        return f"docker compose restart {svc}"
    if "nginx" in low:
        return "sudo nginx -t && sudo systemctl reload nginx"
    for svc in ("haproxy", "caddy", "apache2", "postgresql", "mysql", "mariadb", "redis"):
        if svc in low:
            return f"sudo systemctl restart {svc}"
    if "krb5" in low or "openssl" in low or "openssh" in low:
        return "sudo systemctl restart ssh"
    return None


def _build_pkg_ai_prompt(pkg: dict[str, Any], tab: str) -> str:
    """Build a compact Markdown prompt for pasting a package finding into an external AI."""
    sc = pkg["severity_counts"]
    sev_parts = [f"{sc[s]} {s}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if sc[s] > 0]
    srv_names = ", ".join(
        f"{s['server_name']}" + (f" ({s['os_name']})" if s.get("os_name") else "")
        for s in pkg.get("servers") or []
    ) or "-"
    lines = [
        f"# Analisis Kerentanan: {pkg['app_name']} -> {pkg['source_pkg']}",
        f"- Status Patch: {'Belum ada patch vendor/upstream' if tab == 'unpatched' else 'Sudah ada patch tersedia'}",
        f"- Kategori: {pkg.get('layer_label') or '-'} | Dampak: {', '.join(sev_parts) or '-'} (CVSS maks {pkg['max_cvss']:.1f})",
        f"- Server Terdampak ({len(pkg.get('servers') or [])}): {srv_names}",
        f"- Versi Terpasang: {pkg.get('version_now') or '-'}",
    ]
    if pkg.get("version_latest"):
        lines.append(f"- Versi Patch Tersedia: {pkg['version_latest']}")
    if pkg.get("is_exploited"):
        lines.append("- Peringatan: Tercatat di CISA KEV (dieksploitasi aktif)")
    if pkg.get("is_eol"):
        lines.append("- Status EOL: Cabang versi sudah berakhir dukungannya")

    pitems = pkg.get("pkg_items") or []
    if len(pitems) > 1:
        lines.append("\n## Paket dalam Stack Ini:")
        for it in pitems[:10]:
            ver_txt = it["installed_version"] or "-"
            if it.get("fixed_version"):
                ver_txt += f" -> {it['fixed_version']}"
            lines.append(f"- {it['package_name']} ({ver_txt}, {it['cve_count']} CVE)")
        if len(pitems) > 10:
            lines.append(f"- (+{len(pitems) - 10} paket lainnya)")

    cves = pkg.get("cves") or []
    if cves:
        lines.append(f"\n## Daftar CVE ({len(cves)} total):")
        for c in cves[:12]:
            meta = f"{c['severity']} CVSS {float(c['cvss_score']):.1f}"
            if c.get("epss_score") is not None:
                meta += f", EPSS {float(c['epss_score']) * 100:.1f}%"
            if c.get("is_kev"):
                meta += ", CISA KEV"
            lines.append(f"- {c['vuln_id']} [{meta}]")
            if c.get("summary"):
                lines.append(f"  Ringkasan: {str(c['summary'])[:220]}")
            if c.get("mitigation"):
                lines.append(f"  Mitigasi: {c['mitigation']}")
        if len(cves) > 12:
            lines.append(f"- (+{len(cves) - 12} CVE lainnya)")

    if tab != "unpatched":
        if pkg.get("remediation_update"):
            lines.append(f"\n## Saran Update di PatchMon:\n`{pkg['remediation_update']}`")
        if pkg.get("remediation_restart"):
            lines.append(f"Restart/Verifikasi: `{pkg['remediation_restart']}`")
        lines.append(
            "\nTolong bantu analisis: (1) apakah patch aman langsung diterapkan atau ada potensi breaking change, "
            "(2) langkah urutan update dan rollback yang aman di server di atas, dan (3) cara verifikasi pasca-update."
        )
    else:
        lines.append(
            "\nTolong bantu analisis: (1) apakah CVE di atas benar-benar berisiko pada skenario produksi umum, "
            "(2) mitigasi/workaround sementara paling efektif (konfigurasi, firewall, WAF, atau pembatasan fitur) sambil menunggu patch, "
            "dan (3) cara cek apakah server saya terdampak kondisi rentannya."
        )
    return "\n".join(lines)


def build_overview_ai_prompt(groups: list[dict[str, Any]], tab: str, server_filter: str) -> str:
    """Build a summary Markdown prompt from visible package groups on the Ringkasan tab."""
    scope = "Semua Server" if server_filter == "all" else server_filter
    tab_label = "Belum Ada Patch" if tab == "unpatched" else "Sudah Ada Patch"
    if not groups:
        return f"Tidak ada temuan pada tab {tab_label} (scope: {scope})."

    lines = [
        f"# Ringkasan Kerentanan PatchMon ({tab_label})",
        f"Scope Server: {scope}",
        "",
        "Berikut daftar aplikasi/stack dan paket terdampak yang sedang tampil di dashboard:",
    ]
    for ag in groups:
        lines.append(f"\n## {ag['app_name']} [{ag.get('layer_label') or '-'}]")
        for pkg in ag.get("packages") or []:
            sc = pkg["severity_counts"]
            sev_txt = ", ".join(f"{sc[s]} {s}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if sc[s] > 0)
            srv_txt = ", ".join(s["server_name"] for s in pkg.get("servers") or [])
            ver_txt = pkg.get("version_now") or "-"
            if pkg.get("version_latest"):
                ver_txt += f" -> {pkg['version_latest']}"
            flags = []
            if pkg.get("is_exploited"):
                flags.append("Exploited/KEV")
            if pkg.get("is_eol"):
                flags.append("EOL")
            flag_txt = f" [{', '.join(flags)}]" if flags else ""
            lines.append(
                f"- {pkg['source_pkg']}{flag_txt} | versi {ver_txt} | {sev_txt} (CVSS maks {pkg['max_cvss']:.1f}) | server: {srv_txt}"
            )
            cves = pkg.get("cves") or []
            if cves:
                cve_list = ", ".join(c["vuln_id"] for c in cves[:5])
                if len(cves) > 5:
                    cve_list += f" (+{len(cves) - 5} lainnya)"
                lines.append(f"  CVE: {cve_list}")
            if tab != "unpatched" and pkg.get("remediation_update"):
                lines.append(f"  Saran update: `{pkg['remediation_update']}`")
            elif tab == "unpatched":
                mits = [c["mitigation"] for c in cves if c.get("mitigation")]
                if mits:
                    lines.append(f"  Mitigasi tercatat: {mits[0]}")

    lines.append(
        "\nBerdasarkan daftar di atas, tolong: (1) urutkan prioritas mana yang paling berisiko untuk ditangani duluan, "
        "(2) tandai mana yang kemungkinan noise/low-risk vs perlu aksi segera, dan "
        "(3) berikan langkah mitigasi sementara atau rencana patching paling aman."
    )
    return "\n".join(lines)


def group_findings_by_package(
    findings: list[dict[str, Any]],
    servers: list[dict[str, Any]],
    lb_groups: Optional[dict[str, list[str]]] = None,
    server_filter: str = "all",
    tab: str = "unpatched",
) -> list[dict[str, Any]]:
    """Group findings into Aplikasi > Stack/Paket > Server with real LB progress."""
    server_meta = {s["id"]: s for s in servers}
    known_app_names_lower: set[str] = set()
    app_server_ids: dict[str, set[str]] = {}
    for s in servers:
        sid = str(s.get("id") or "")
        for la in (s.get("layers") or {}).get("apps") or []:
            an = str(la.get("name") or "").strip()
            if an and an not in {"OS Server", "Sistem"}:
                known_app_names_lower.add(an.lower())
                if sid:
                    app_server_ids.setdefault(an.lower(), set()).add(sid)
    for f in findings:
        inst = str(f.get("instance_name") or "").strip()
        srv_id = str(f.get("server_id") or "")
        if inst and inst != "OS Server" and not inst.endswith("-os"):
            known_app_names_lower.add(inst.lower())
            if srv_id:
                app_server_ids.setdefault(inst.lower(), set()).add(srv_id)

    def _match_lb_group(srv_id: str, app_name: str, group_layer: str) -> Optional[str]:
        if app_name == "Sistem" or not lb_groups:
            return None
        an_low = app_name.lower()
        for lb_name, member_ids in lb_groups.items():
            members_set = {str(m) for m in (member_ids or [])}
            if srv_id not in members_set:
                continue
            lb_low = str(lb_name).lower()
            # App-specific LB group matches only its target app; generic cluster groups match proxy or multi-node apps.
            if lb_low == an_low:
                return str(lb_name)
            if lb_low not in known_app_names_lower and (
                group_layer == "proxy" or len(app_server_ids.get(an_low, set()) & members_set) >= 2
            ):
                return str(lb_name)
        return None

    # Aggregate into rows keyed by (app_name, group_layer, stack_id)
    pkg_buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    for f in findings:
        raw_layer = str(f.get("layer_type") or "os")
        # Map into 3 clear categories: proxy (Proxy / LB), apps (Aplikasi), os (Sistem OS & Kernel)
        if raw_layer == "proxy":
            group_layer, group_label = "proxy", "Proxy / LB"
        elif raw_layer in {"apps", "databases"}:
            group_layer, group_label = "apps", "Aplikasi"
        else:
            group_layer, group_label = "os", "Sistem OS & Kernel"

        inst = str(f.get("instance_name") or "").strip()
        srv_id = str(f.get("server_id") or "")
        if not inst or inst == "OS Server" or inst.endswith("-os"):
            app_name = "Sistem"
        else:
            app_name = inst
            if group_layer == "os":
                group_layer, group_label = "apps", "Aplikasi"

        pkg_name = str(f.get("package_name") or "").split(":", 1)[0].strip()
        source_pkg = str(f.get("source_name") or pkg_name).split(":", 1)[0].strip()
        stack_id, stack_title, eco_disp = _classify_stack(f, app_name, group_layer)
        key = (app_name, group_layer, stack_id)
        pkg_entry = pkg_buckets.get(key)
        if pkg_entry is None:
            pkg_entry = {
                "pkg_key": f"pkg:{tab}:{app_name}:{group_layer}:{stack_id}",
                "tab": tab,
                "app_name": app_name,
                "layer_type": group_layer,
                "layer_label": group_label,
                "stack_id": stack_id,
                "source_pkg": stack_title,
                "ecosystem": eco_disp,
                "runtime": str(f.get("runtime") or "Host"),
                "is_exploited": False,
                "has_poc": False,
                "is_eol": False,
                "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "max_cvss": 0.0,
                "installed_versions": [],
                "fixed_versions": [],
                "remediation_update": None,
                "remediation_restart": None,
                "servers_map": {},
                "cves_map": {},
                "pkg_items_map": {},
                "lb_group_name": _match_lb_group(srv_id, app_name, group_layer),
            }
            pkg_buckets[key] = pkg_entry

        if f.get("is_kev"):
            pkg_entry["is_exploited"] = True
        if f.get("has_poc"):
            pkg_entry["has_poc"] = True
        if f.get("is_eol") or f.get("patch_status") == "eol_no_patch":
            pkg_entry["is_eol"] = True

        inst_v = str(f.get("installed_version") or "").strip()
        if inst_v and inst_v not in pkg_entry["installed_versions"]:
            pkg_entry["installed_versions"].append(inst_v)
        fix_v = str(f.get("fixed_version") or "").strip() if tab != "unpatched" else ""
        if fix_v and fix_v not in pkg_entry["fixed_versions"]:
            pkg_entry["fixed_versions"].append(fix_v)
        if tab != "unpatched" and f.get("remediation_cmd") and not pkg_entry["remediation_update"]:
            pkg_entry["remediation_update"] = str(f["remediation_cmd"])

        # Track individual package breakdown inside this stack group
        pitem_key = (source_pkg, pkg_name, inst_v)
        pitem = pkg_entry["pkg_items_map"].get(pitem_key)
        if pitem is None:
            pitem = {
                "source_pkg": source_pkg,
                "package_name": pkg_name,
                "installed_version": inst_v,
                "fixed_version": fix_v or None,
                "remediation_cmd": str(f.get("remediation_cmd") or "") if tab != "unpatched" else "",
                "cves": set(),
            }
            pkg_entry["pkg_items_map"][pitem_key] = pitem
        if fix_v and not pitem["fixed_version"]:
            pitem["fixed_version"] = fix_v
        if f.get("vuln_id"):
            pitem["cves"].add(str(f["vuln_id"]))

        # Per-server status inside this stack
        smeta = server_meta.get(srv_id) or {}
        srv_entry = pkg_entry["servers_map"].get(srv_id)
        if srv_entry is None:
            is_linux_pkg = source_pkg.lower().startswith("linux") or bool(smeta.get("reboot_required") and app_name == "Sistem")
            srv_has_reboot = bool(smeta.get("reboot_required")) and (is_linux_pkg or "reboot" in str(f.get("remediation_cmd") or "").lower())
            srv_entry = {
                "server_id": srv_id,
                "server_name": str(f.get("server_name") or srv_id),
                "server_os": str(f.get("server_os") or ""),
                "installed_version": inst_v,
                "fixed_version": fix_v or None,
                "reboot_required": srv_has_reboot if tab != "unpatched" else False,
                "reboot_pending_note": srv_has_reboot if tab == "unpatched" else False,
                "inactive_kernels": list(smeta.get("inactive_kernels") or []) if is_linux_pkg else [],
                "patched_done": f.get("patch_bucket") != "unpatched" and f.get("patch_bucket") != "patched",
                "has_unpatched": False,
                "has_patched_avail": False,
            }
            pkg_entry["servers_map"][srv_id] = srv_entry
        if f.get("patch_bucket") == "unpatched":
            srv_entry["has_unpatched"] = True
            srv_entry["patched_done"] = False
        elif f.get("patch_bucket") == "patched":
            srv_entry["has_patched_avail"] = True
            srv_entry["patched_done"] = False
        if fix_v and not srv_entry["fixed_version"]:
            srv_entry["fixed_version"] = fix_v

        # Unique CVE per package
        vid = str(f.get("vuln_id") or "")
        if vid and vid not in pkg_entry["cves_map"]:
            sev = str(f.get("severity") or "LOW").upper()
            if sev not in pkg_entry["severity_counts"]:
                sev = "LOW"
            pkg_entry["severity_counts"][sev] += 1
            cvss = float(f.get("cvss_score") or 0.0)
            if cvss > pkg_entry["max_cvss"]:
                pkg_entry["max_cvss"] = cvss
            vnote = str(f.get("vendor_status_note") or "").strip()
            kev_act = str(f.get("kev_required_action") or "").strip()
            mit_text = ""
            if "mitigasi resmi canonical:" in vnote.lower():
                mit_text = vnote
            elif bool(f.get("is_kev")) and kev_act:
                mit_text = f"CISA KEV: {kev_act}"
            elif bool(f.get("is_eol")):
                mit_text = str(f.get("remediation_cmd") or "").strip() or "EOL: cabang rilis sudah berhenti mendapat pembaruan vendor; migrasi versi."
            elif str(f.get("remediation_cmd") or "").strip():
                mit_text = str(f.get("remediation_cmd")).strip()

            pkg_entry["cves_map"][vid] = {
                "vuln_id": vid,
                "severity": sev,
                "cvss_score": cvss,
                "epss_score": f.get("epss_score"),
                "is_kev": bool(f.get("is_kev")),
                "has_poc": bool(f.get("has_poc")),
                "poc_links": list(f.get("poc_links") or []),
                "kev_date_added": str(f.get("kev_date_added") or ""),
                "kev_due_date": str(f.get("kev_due_date") or ""),
                "kev_required_action": kev_act,
                "is_eol": bool(f.get("is_eol")),
                "vendor_priority": str(f.get("vendor_priority") or ""),
                "patch_status": str(f.get("patch_status") or ""),
                "summary": str(f.get("summary") or ""),
                "description": str(f.get("description") or f.get("summary") or ""),
                "has_long_description": bool(f.get("has_long_description")),
                "mitigation": mit_text,
                "sources": list(f.get("sources") or []),
            }

    # Finalize package rows & group under Aplikasi
    app_groups_map: dict[str, dict[str, Any]] = {}
    for pkg in pkg_buckets.values():
        srvs = sorted(pkg.pop("servers_map").values(), key=lambda s: s["server_name"].lower())
        cves = sorted(
            pkg.pop("cves_map").values(),
            key=lambda c: (-int(c["is_kev"]), -float(c["cvss_score"]), c["vuln_id"]),
        )
        raw_pitems = list(pkg.pop("pkg_items_map").values())
        pkg_items = sorted(
            [
                {
                    "source_pkg": it["source_pkg"],
                    "package_name": it["package_name"],
                    "installed_version": it["installed_version"],
                    "fixed_version": it["fixed_version"],
                    "remediation_cmd": it["remediation_cmd"],
                    "cve_count": len(it["cves"]),
                }
                for it in raw_pitems
            ],
            key=lambda it: (-it["cve_count"], it["package_name"].lower()),
        )
        pkg["pkg_items"] = pkg_items
        pkg["pkg_count"] = len(pkg_items)
        pkg["servers"] = srvs
        pkg["cves"] = cves
        pkg["unique_cve_count"] = len(cves)
        pkg["version_now"] = " / ".join(pkg.pop("installed_versions")[:2]) or "-"
        fix_list = pkg.pop("fixed_versions")
        pkg["version_latest"] = fix_list[0] if (fix_list and len(pkg_items) == 1) else None
        if len(pkg_items) == 1:
            pkg["pkg_summary_line"] = pkg_items[0]["source_pkg"]
        else:
            names = [it["source_pkg"] for it in pkg_items[:3]]
            pkg["pkg_summary_line"] = ", ".join(names) + (f" (+{len(pkg_items) - 3} lainnya)" if len(pkg_items) > 3 else "")

        if tab != "unpatched":
            pkg["remediation_update"] = _build_stack_remediation(
                pkg["stack_id"], pkg["runtime"], pkg_items, pkg.get("remediation_update")
            )
            # Only emit `sudo apt ...` if there is a real update, and `sudo reboot` if reboot pending
            if pkg["remediation_update"] and str(pkg["remediation_update"]).startswith("sudo reboot"):
                pkg["remediation_update"] = None

        has_reboot = (tab != "unpatched") and any(s["reboot_required"] for s in srvs)
        if tab != "unpatched" and (pkg["remediation_update"] or has_reboot):
            pkg["remediation_restart"] = _suggest_restart_cmd(pkg["source_pkg"], pkg["runtime"], pkg["app_name"], has_reboot)

        # Dynamic explanation shown behind info icon `i` and in drawer
        sc = pkg["severity_counts"]
        sev_parts = [f"{sc[s]} {s.title()}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if sc[s] > 0]
        reasons: list[str] = []
        if pkg["is_exploited"]:
            reasons.append("Exploited: tercatat aktif dieksploitasi di CISA KEV")
        if pkg["has_poc"]:
            reasons.append("PoC Publik: kode PoC tersedia di PoC-in-GitHub / Exploit-DB")
        if pkg["is_eol"]:
            reasons.append("Tidak Ada Pembaruan (EOL): cabang versi sudah berakhir dukungannya")
        if has_reboot:
            reasons.append("Kernel baru sudah terpasang, server perlu reboot untuk mengaktifkannya")
        reasons.append(f"Isi paket: {', '.join(sev_parts)} (CVSS tertinggi {pkg['max_cvss']:.1f})")
        pkg["specific_mitigations"] = list(dict.fromkeys(c["mitigation"] for c in cves if c.get("mitigation")))[:4]
        cve_preview = ", ".join(c["vuln_id"] for c in cves[:5])
        if len(cves) > 5:
            cve_preview += f" (+{len(cves) - 5} lainnya)"
        pkg["cve_preview"] = cve_preview
        pkg["dynamic_reason"] = ". ".join(reasons) + "."

        # LB group progress (when app spans >=2 real servers via lb_groups or explicit shared app)
        lb_name = pkg.pop("lb_group_name", None)
        lb_info = None
        if server_filter == "all" and lb_name and lb_groups and lb_name in lb_groups:
            total_members = len(lb_groups[lb_name])
            pending_members = len(srvs)
            done_members = max(0, total_members - pending_members)
            if total_members >= 2:
                lb_info = {"label": f"Di balik LB ({lb_name})", "done": done_members, "total": total_members}
        pkg["lb_info"] = lb_info
        pkg["ai_prompt"] = _build_pkg_ai_prompt(pkg, tab)

        aname = pkg["app_name"]
        ag = app_groups_map.get(aname)
        if ag is None:
            ag = {
                "app_name": aname,
                "layer_type": pkg["layer_type"],
                "layer_label": pkg["layer_label"],
                "lb_info": lb_info,
                "packages": [],
            }
            app_groups_map[aname] = ag
        elif lb_info and not ag["lb_info"]:
            ag["lb_info"] = lb_info
        ag["packages"].append(pkg)

    def _pkg_sort_key(p: dict[str, Any]) -> tuple[Any, ...]:
        sc = p["severity_counts"]
        return (
            -int(p["is_exploited"]),
            -sc["CRITICAL"],
            -sc["HIGH"],
            -sc["MEDIUM"],
            -float(p["max_cvss"]),
            p["source_pkg"].lower(),
        )

    groups = list(app_groups_map.values())
    for ag in groups:
        ag["packages"].sort(key=_pkg_sort_key)
    groups.sort(
        key=lambda ag: (
            -max(int(p["is_exploited"]) for p in ag["packages"]),
            -max(p["severity_counts"]["CRITICAL"] for p in ag["packages"]),
            -max(p["severity_counts"]["HIGH"] for p in ag["packages"]),
            -max(float(p["max_cvss"]) for p in ag["packages"]),
            1 if ag["app_name"] == "Sistem" else 0,
            ag["app_name"].lower(),
        )
    )
    return groups


def group_up_to_date_by_stack(
    items: list[dict[str, Any]],
    servers: list[dict[str, Any]],
    q: str = "",
) -> list[dict[str, Any]]:
    """Group Sudah Paling Baru packages by Aplikasi > Stack > Server so 1000+ clean libs become ~10 rows."""
    ql = q.strip().lower()
    buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    for p in items:
        raw_layer = str(p.get("layer_type") or "os")
        if raw_layer == "proxy":
            group_layer, group_label = "proxy", "Proxy / LB"
        elif raw_layer in {"apps", "databases"}:
            group_layer, group_label = "apps", "Aplikasi"
        else:
            group_layer, group_label = "os", "Sistem OS & Kernel"

        inst = str(p.get("instance_name") or "").strip()
        if not inst or inst in {"OS Server", "Docker"} or inst.endswith("-os"):
            app_name = "Sistem" if group_layer == "os" or inst in {"", "OS Server"} or inst.endswith("-os") else inst
        else:
            app_name = inst
            if group_layer == "os":
                group_layer, group_label = "apps", "Aplikasi"

        stack_id, stack_title, eco_disp = _classify_stack(p, app_name, group_layer)
        if str(p.get("ecosystem") or "").lower() == "docker":
            stack_id, stack_title, eco_disp = "docker", "Container Docker", "Docker"
        elif group_layer == "proxy":
            fam = _canonical_service_group(str(p.get("package_name") or ""))
            if fam == "apache2":
                stack_id, stack_title, eco_disp = "apache2", "Apache HTTP Server", eco_disp
            elif fam == "nginx":
                stack_id, stack_title, eco_disp = "nginx", "Nginx Proxy & Modules", eco_disp

        key = (app_name, group_layer, stack_id)
        entry = buckets.get(key)
        if entry is None:
            entry = {
                "app_name": app_name,
                "layer_type": group_layer,
                "layer_label": group_label,
                "source_pkg": stack_title,
                "ecosystem": eco_disp,
                "pkg_names": [],
                "pkg_count": 0,
                "servers_map": {},
                "source_label": str(p.get("source_label") or "Tracker Resmi"),
                "source_url": str(p.get("source_url") or "https://ubuntu.com/security/cves"),
            }
            buckets[key] = entry

        pname = str(p.get("package_name") or "")
        entry["pkg_count"] += 1
        if pname and pname not in entry["pkg_names"]:
            if ql and ql in pname.lower():
                entry["pkg_names"].insert(0, pname)
                if len(entry["pkg_names"]) > 4:
                    entry["pkg_names"] = entry["pkg_names"][:4]
            elif len(entry["pkg_names"]) < 4:
                entry["pkg_names"].append(pname)
        sid = str(p.get("server_id") or "")
        if sid and sid not in entry["servers_map"]:
            entry["servers_map"][sid] = {
                "server_id": sid,
                "server_name": str(p.get("server_name") or sid),
                "server_os": str(p.get("server_os") or ""),
            }

    app_map: dict[str, dict[str, Any]] = {}
    for entry in buckets.values():
        names = entry.pop("pkg_names")
        extra = max(0, entry["pkg_count"] - len(names))
        entry["sample_line"] = ", ".join(names[:3]) + (f" (+{extra + max(0, len(names) - 3)} lainnya)" if (extra + max(0, len(names) - 3)) > 0 else "")
        entry["servers"] = sorted(entry.pop("servers_map").values(), key=lambda s: s["server_name"].lower())
        aname = entry["app_name"]
        ag = app_map.setdefault(aname, {"app_name": aname, "layer_type": entry["layer_type"], "layer_label": entry["layer_label"], "packages": []})
        ag["packages"].append(entry)

    groups = list(app_map.values())
    for ag in groups:
        ag["packages"].sort(key=lambda x: (
            0 if (ql and (ql in x["source_pkg"].lower() or ql in x["sample_line"].lower())) else 1,
            -x["pkg_count"],
            x["source_pkg"].lower(),
        ))
    if ql:
        def _latest_q_rank(ag: dict[str, Any]) -> tuple[Any, ...]:
            an = ag["app_name"].lower()
            app_score = 0 if an == ql or an.startswith(ql) else (1 if ql in an else 2)
            pkg_score = 0 if any(p["source_pkg"].lower().startswith(ql) or any(tok.startswith(ql) for tok in p["sample_line"].lower().split(", ")) for p in ag["packages"]) else 1
            os_penalty = 1 if (ag["layer_type"] == "os" or ag["app_name"] == "Sistem") else 0
            return (app_score, os_penalty, pkg_score, 1 if ag["app_name"] == "Sistem" else 0, an)
        groups.sort(key=_latest_q_rank)
    else:
        groups.sort(key=lambda ag: (1 if ag["app_name"] == "Sistem" else 0, ag["app_name"].lower()))
    return groups


def _build_eol_alerts(
    scoped_servers: list[dict[str, Any]],
    layer_type: str = "",
    ql: str = "",
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Collect active EOL alerts for Resume visibility and attach compact EOL pills to owning apps."""
    buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    app_eol_badges: dict[str, list[str]] = {}

    for srv in scoped_servers:
        sid = str(srv.get("id") or "")
        sname = str(srv.get("name") or sid)
        sos = str(srv.get("os") or "")
        topo_apps = (srv.get("topology") or {}).get("apps") or []
        for e in srv.get("eol_records") or []:
            if not e.get("is_eol"):
                continue
            slug = str(e.get("product_slug") or "").lower()
            disp = str(e.get("display_name") or slug.upper())
            ptype = str(e.get("product_type") or "runtime")
            inst_ver = str(e.get("installed_version") or e.get("cycle") or "")
            eol_date = str(e.get("eol_date") or "")
            latest_cycle = str(e.get("latest_in_cycle") or "")
            ref_url = str(e.get("reference_url") or f"https://endoflife.date/{slug}")

            matched_app = "Sistem"
            cycle_str = str(e.get("cycle") or "").lower()
            cand_matches: list[str] = []
            exact_cycle_match = ""
            for ta in topo_apps:
                comps = " ".join(
                    f"{c.get('name', '')} {c.get('service', '')} {c.get('image', '')}".lower()
                    for c in (ta.get("components") or [])
                )
                if slug and slug in comps:
                    cand = str(ta.get("name") or "")
                    if _is_real_app_name(cand):
                        cand_matches.append(cand)
                        if cycle_str and cycle_str in comps and not exact_cycle_match:
                            exact_cycle_match = cand
            if exact_cycle_match:
                matched_app = exact_cycle_match
            elif cand_matches:
                matched_app = cand_matches[0]

            elayer = "os" if ptype in {"os", "kernel"} else ("proxy" if slug in {"nginx", "apache"} else "apps")
            if matched_app != "Sistem":
                app_eol_badges.setdefault(matched_app, [])
                if disp not in app_eol_badges[matched_app]:
                    app_eol_badges[matched_app].append(disp)

            key = (matched_app, slug, str(e.get("cycle") or inst_ver))
            row = buckets.get(key)
            if row is None:
                row = {
                    "app_name": matched_app,
                    "layer_type": elayer,
                    "layer_label": "Proxy / LB" if elayer == "proxy" else ("Sistem OS & Kernel" if elayer == "os" else "Aplikasi & Runtime"),
                    "product_slug": slug,
                    "display_name": disp,
                    "installed_version": inst_ver,
                    "latest_in_cycle": latest_cycle,
                    "eol_date": eol_date,
                    "reference_url": ref_url,
                    "remediation_cmd": f"Upgrade {disp} ke rilis aktif yang didukung vendor"
                    + (f" (rilis terakhir cabang lama: {latest_cycle})" if latest_cycle else ""),
                    "servers": [],
                    "_server_ids": set(),
                }
                buckets[key] = row
            if sid and sid not in row["_server_ids"]:
                row["_server_ids"].add(sid)
                row["servers"].append({"server_id": sid, "server_name": sname, "server_os": sos})

    out: list[dict[str, Any]] = []
    for row in buckets.values():
        row.pop("_server_ids", None)
        if layer_type:
            if layer_type == "apps" and row["layer_type"] not in {"apps", "databases"}:
                continue
            elif layer_type != "apps" and row["layer_type"] != layer_type:
                continue
        if ql:
            srv_txt = " ".join(s["server_name"].lower() for s in row["servers"])
            if not (
                ql in row["display_name"].lower()
                or ql in row["product_slug"].lower()
                or ql in row["app_name"].lower()
                or ql in row["installed_version"].lower()
                or ql in srv_txt
            ):
                continue
        out.append(row)

    out.sort(key=lambda r: (1 if r["app_name"] == "Sistem" else 0, r["app_name"].lower(), r["display_name"].lower()))
    return out, app_eol_badges


def _matches_finding_search(f: dict[str, Any], ql: str) -> bool:
    if (
        ql in f["vuln_id"].lower()
        or ql in f["package_name"].lower()
        or ql in f.get("source_name", "").lower()
        or ql in f["instance_name"].lower()
        or ql in f["server_name"].lower()
    ):
        return True
    if len(ql) >= 4:
        return bool(re.search(rf"\b{re.escape(ql)}\b", f["summary"].lower()))
    return False


def filter_unified_dashboard(
    data: dict[str, Any],
    server_id: str = "all",
    tab: str = "unpatched",
    severity: str = "",
    layer_type: str = "",
    q: str = "",
    page: int = 1,
    per_page: int = 10,
    include_dev: bool = False,
    hide_peripheral: bool = False,
    show_all: bool = True,
    only_exploited: bool = False,
    lb_groups: Optional[dict[str, list[str]]] = None,
) -> dict[str, Any]:
    servers = data["servers"]
    valid_server = server_id if (server_id and server_id != "all" and any(s["id"] == server_id for s in servers)) else "all"
    scoped_servers = servers if valid_server == "all" else [s for s in servers if s["id"] == valid_server]
    scoped_findings_all = data["findings"] if valid_server == "all" else [f for f in data["findings"] if f["server_id"] == valid_server]
    dev_hidden_count = sum(
        1 for f in scoped_findings_all
        if f.get("is_dev") and CVE_ID_RE.fullmatch(str(f.get("vuln_id") or ""))
    )
    peripheral_count = sum(
        1 for f in scoped_findings_all
        if f.get("is_peripheral") and CVE_ID_RE.fullmatch(str(f.get("vuln_id") or ""))
    )
    scoped_findings = scoped_findings_all if include_dev else [f for f in scoped_findings_all if not f.get("is_dev")]
    if hide_peripheral:
        scoped_findings = [f for f in scoped_findings if not f.get("is_peripheral")]
    scoped_latest = data["up_to_date"] if valid_server == "all" else [p for p in data["up_to_date"] if p["server_id"] == valid_server]

    cve_findings = [f for f in scoped_findings if CVE_ID_RE.fullmatch(str(f.get("vuln_id") or ""))]
    unpatched_raw = [f for f in cve_findings if f["patch_bucket"] == "unpatched"]
    # Zero-day focus (default): HIGH/CRITICAL, truly unpatched (not pending), non-peripheral
    unpatched_zeroday = [
        f for f in unpatched_raw
        if (f["severity"] in {"CRITICAL", "HIGH"} or float(f.get("cvss_score") or 0) >= 7.0)
        and str(f.get("vendor_status_raw") or "").lower() != "pending"
        and not f.get("is_peripheral")
    ]
    narrowed_hidden_count = len(unpatched_raw) - len(unpatched_zeroday)
    unpatched_all = unpatched_raw if show_all else unpatched_zeroday
    patched_all = [f for f in cve_findings if f["patch_bucket"] == "patched"]

    active_tab = tab if tab in {"unpatched", "patched", "latest"} else "unpatched"
    ql = q.strip().lower()

    if active_tab == "latest":
        filtered = scoped_latest
        if layer_type:
            filtered = [p for p in filtered if p["layer_type"] == layer_type]
        if ql:
            filtered = [
                p
                for p in filtered
                if ql in p["package_name"].lower()
                or ql in p["instance_name"].lower()
                or ql in p["server_name"].lower()
            ]
    else:
        filtered = unpatched_all if active_tab == "unpatched" else patched_all
        if severity:
            filtered = [f for f in filtered if f["severity"] == severity.upper()]
        if layer_type:
            if layer_type == "apps":
                filtered = [f for f in filtered if f["layer_type"] in {"apps", "databases"}]
            else:
                filtered = [f for f in filtered if f["layer_type"] == layer_type]
        if only_exploited:
            filtered = [f for f in filtered if f.get("is_kev")]
        if ql:
            filtered = [f for f in filtered if _matches_finding_search(f, ql)]

    all_package_groups = (
        group_up_to_date_by_stack(filtered, scoped_servers, q=q)
        if active_tab == "latest"
        else group_findings_by_package(filtered, scoped_servers, lb_groups=lb_groups, server_filter=valid_server, tab=active_tab)
    )
    if ql and active_tab != "latest":
        all_package_groups.sort(
            key=lambda ag: (
                0 if ag["app_name"].lower() == ql or ag["app_name"].lower().startswith(ql) else (1 if ql in ag["app_name"].lower() else 2),
                1 if ag["app_name"] == "Sistem" or ag.get("layer_type") == "os" else 0,
                ag["app_name"].lower(),
            )
        )
    eol_alerts, app_eol_badges = _build_eol_alerts(scoped_servers, layer_type=layer_type, ql=ql)
    visible_eol_alerts = eol_alerts if (active_tab == "unpatched" or (active_tab == "patched" and bool(ql))) else []
    per_page = max(1, min(per_page, 100))
    # Paginate grouped stack rows while preserving their app headers
    flat_pkgs: list[tuple[dict[str, Any], dict[str, Any]]] = [
        (ag, p) for ag in all_package_groups for p in ag["packages"]
    ]
    pkg_total_items = len(flat_pkgs)
    pkg_total_pages = max(1, (pkg_total_items + per_page - 1) // per_page)
    pkg_cur_page = max(1, min(page, pkg_total_pages))
    pkg_start = (pkg_cur_page - 1) * per_page
    paged_pairs = flat_pkgs[pkg_start : pkg_start + per_page]
    paged_groups_map: dict[str, dict[str, Any]] = {}
    for ag, p in paged_pairs:
        aname = ag["app_name"]
        if aname not in paged_groups_map:
            paged_groups_map[aname] = {
                "app_name": aname,
                "layer_type": ag["layer_type"],
                "layer_label": ag["layer_label"],
                "lb_info": ag.get("lb_info"),
                "packages": [],
            }
        paged_groups_map[aname]["packages"].append(p)
    for ag in paged_groups_map.values():
        ag["eol_badges"] = app_eol_badges.get(ag["app_name"], [])
    package_groups = list(paged_groups_map.values())

    total_items = len(filtered)
    per_page = max(1, min(per_page, 100))
    total_pages = max(1, (total_items + per_page - 1) // per_page)
    cur_page = max(1, min(page, total_pages))
    start = (cur_page - 1) * per_page
    page_items = filtered[start : start + per_page]

    stats = {
        "unpatched_total": len(unpatched_all),
        "unpatched_crit": sum(1 for f in unpatched_all if f["severity"] == "CRITICAL"),
        "unpatched_high": sum(1 for f in unpatched_all if f["severity"] == "HIGH"),
        "max_unpatched_cvss": unpatched_all[0]["cvss_score"] if unpatched_all else 0.0,
        "patched_total": len(patched_all),
        "patched_high_crit": sum(1 for f in patched_all if f["severity"] in {"CRITICAL", "HIGH"}),
        "patched_med_low": sum(1 for f in patched_all if f["severity"] not in {"CRITICAL", "HIGH"}),
        "latest_total": len(scoped_latest),
        "servers_total": len(scoped_servers),
        "servers_online": sum(1 for s in scoped_servers if s["status"] == "online"),
        "reboot_count": sum(1 for s in scoped_servers if s["reboot_required"]),
        "eol_count": sum(int(s["eol_count"]) for s in scoped_servers),
    }

    return {
        "server_filter": valid_server,
        "selected_server": scoped_servers[0] if (valid_server != "all" and scoped_servers) else None,
        "tab": active_tab,
        "stats": stats,
        "dev_hidden_count": dev_hidden_count,
        "include_dev": include_dev,
        "peripheral_count": peripheral_count,
        "hide_peripheral": hide_peripheral,
        "narrowed_hidden_count": narrowed_hidden_count,
        "show_all": show_all,
        "only_exploited": only_exploited,
        "package_groups": package_groups,
        "eol_alerts": visible_eol_alerts,
        "ai_prompt": build_overview_ai_prompt(package_groups, active_tab, valid_server) if active_tab != "latest" else "",
        "pkg_total_items": pkg_total_items,
        "pkg_page": pkg_cur_page,
        "pkg_total_pages": pkg_total_pages,
        "pkg_start_num": pkg_start + 1 if pkg_total_items else 0,
        "pkg_end_num": min(pkg_start + per_page, pkg_total_items),
        "pkg_page_numbers": list(range(max(1, pkg_cur_page - 2), min(pkg_total_pages, pkg_cur_page + 2) + 1)),
        "items": page_items,
        "total_items": total_items,
        "page": cur_page,
        "per_page": per_page,
        "total_pages": total_pages,
        "start_num": start + 1 if total_items else 0,
        "end_num": min(start + per_page, total_items),
        "page_numbers": list(range(max(1, cur_page - 2), min(total_pages, cur_page + 2) + 1)),
    }


async def run_feed_diagnostics(config: PatchmonConfig, db: DatabaseManager) -> dict[str, Any]:
    """Probe relevant authoritative feeds from PC Admin and store status/latency."""
    kwargs: dict[str, Any] = {"timeout": min(config.feeds.http_timeout_seconds, 10), "follow_redirects": True}
    if config.feeds.proxy_url:
        kwargs["proxies"] = config.feeds.proxy_url

    results: list[dict[str, Any]] = []
    now_iso = utc_now_iso()
    async with httpx.AsyncClient(**kwargs) as client:
        for feed_key, display_name, url in OFFICIAL_FEED_PROBES:
            t0 = time.monotonic()
            ok = False
            err_msg: Optional[str] = None
            latency_ms = 0
            try:
                resp = await client.get(url)
                latency_ms = int((time.monotonic() - t0) * 1000)
                if resp.status_code < 400:
                    ok = True
                else:
                    err_msg = f"HTTP {resp.status_code} ({latency_ms} ms)"
            except Exception as exc:
                latency_ms = int((time.monotonic() - t0) * 1000)
                err_msg = str(exc)[:220]

            sync_res = FeedSyncResult(
                feed_name=feed_key,
                source_url=url,
                last_synced_at=now_iso,
                last_status="ok" if ok else "error",
                records_count=0,
                error_message=None if ok else err_msg,
            )
            with db.connect() as conn:
                PatchmonRepository(conn).upsert_feed_sync_state(sync_res)

            results.append(
                {
                    "feed_name": feed_key,
                    "display_name": display_name,
                    "source_url": url,
                    "ok": ok,
                    "optional": feed_key in OPTIONAL_FEED_KEYS,
                    "latency": f"{latency_ms} ms" if ok else "error",
                    "error_message": err_msg or "",
                    "last_synced_at": now_iso,
                }
            )

    healthy = all(r["ok"] for r in results if not r.get("optional"))
    return {"healthy": healthy, "results": results, "checked_at": now_iso}
