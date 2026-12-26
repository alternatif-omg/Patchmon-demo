"""Vulnerability matching, backport resolution, and unpatched CVE classification."""

from __future__ import annotations

import html
import math
import re
from typing import Any, Optional

from patchmon.engine.version_cmp import compare_versions, is_version_less_than
from patchmon.models import (
    AuthoritativeLink,
    EolRecord,
    FindingItem,
    PackageCategory,
    PackageItem,
    PatchStatus,
    Severity,
    VulnerabilityInfo,
)


def calc_cvss_v3_base_score(vector: Optional[str]) -> Optional[float]:
    """Compute FIRST.org CVSS v3.0/v3.1 Base Score deterministically from vector string."""
    if not vector or not str(vector).startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    parts: dict[str, str] = {}
    for seg in str(vector).split("/")[1:]:
        if ":" in seg:
            k, v = seg.split(":", 1)
            parts[k] = v
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}.get(parts.get("AV", ""))
    ac = {"L": 0.77, "H": 0.44}.get(parts.get("AC", ""))
    scope = parts.get("S", "")
    pr_map = {"N": 0.85, "L": 0.68 if scope == "C" else 0.62, "H": 0.50 if scope == "C" else 0.27}
    pr = pr_map.get(parts.get("PR", ""))
    ui = {"N": 0.85, "R": 0.62}.get(parts.get("UI", ""))
    c = {"H": 0.56, "L": 0.22, "N": 0.0}.get(parts.get("C", ""))
    i = {"H": 0.56, "L": 0.22, "N": 0.0}.get(parts.get("I", ""))
    a = {"H": 0.56, "L": 0.22, "N": 0.0}.get(parts.get("A", ""))
    if None in (av, ac, pr, ui, c, i, a) or scope not in {"U", "C"}:
        return None
    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0:
        return 0.0
    impact = (6.42 * iss) if scope == "U" else (7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15))
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
    return math.ceil(round(raw * 100000) / 10000.0) / 10.0


def _to_severity(val: Optional[str]) -> Severity:
    if not val:
        return Severity.UNKNOWN
    s = val.strip().upper()
    if s in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return Severity(s)
    if s == "MODERATE":
        return Severity.MEDIUM
    return Severity.UNKNOWN


def _build_lang_remediation(pkg: PackageItem, fixed_ver: Optional[str]) -> Optional[str]:
    if not fixed_ver:
        return None
    if pkg.location_path.startswith("docker://"):
        return "Rebuild/redeploy container dengan versi paket yang diperbaiki (docker compose up -d --build)"
    if pkg.ecosystem == "PyPI":
        return f"pip install --upgrade '{pkg.name}>={fixed_ver}'"
    if pkg.ecosystem == "npm":
        return f"npm install {pkg.name}@{fixed_ver}"
    if pkg.ecosystem == "Packagist":
        return f"composer require {pkg.name}:^{fixed_ver}"
    if pkg.ecosystem == "Go":
        return f"go get {pkg.name}@{fixed_ver}"
    return None


def _build_os_remediation(pkg: PackageItem) -> str:
    if pkg.location_path.startswith("docker://"):
        return "Rebuild/redeploy container dengan image yang diperbaiki (docker compose up -d --build)"
    eco_base = pkg.ecosystem.split(":", 1)[0].lower()
    if eco_base in {"debian", "ubuntu"}:
        return f"sudo apt-get update && sudo apt-get install --only-upgrade {pkg.name}"
    return f"sudo dnf upgrade -y {pkg.name}"


def _build_vuln_info(
    vuln_id: str,
    base_severity: str,
    summary: Optional[str],
    description: Optional[str],
    aliases: list[str],
    osv_url: Optional[str],
    references: list[dict[str, str]],
    nvd_map: dict[str, dict[str, Any]],
    epss_map: dict[str, tuple[float, float]],
    published_at: Optional[str] = None,
    modified_at: Optional[str] = None,
    cvss_vector: Optional[str] = None,
    base_cvss_score: Optional[float] = None,
    base_cvss_version: Optional[str] = None,
    vendor_priority: Optional[str] = None,
    kev_map: Optional[dict[str, dict[str, Any]]] = None,
) -> VulnerabilityInfo:
    nvd = nvd_map.get(vuln_id) or {}
    epss = epss_map.get(vuln_id)
    kev = (kev_map or {}).get(vuln_id.upper())

    if (vendor_priority or "").strip().lower() == "negligible":
        sev = Severity.LOW
    else:
        sev = _to_severity(nvd.get("severity") or base_severity)

    clean_summary = html.unescape(summary).strip() if summary else None
    clean_desc = html.unescape(description).strip() if description else None
    nvd_url = nvd.get("nvd_url")

    merged_refs: list[AuthoritativeLink] = []
    seen: set[str] = set()
    for r in [*references, *(nvd.get("references") or [])]:
        url = r.get("url")
        if url and url not in seen:
            seen.add(url)
            merged_refs.append(AuthoritativeLink(label=r.get("label", "Reference"), type=r.get("type", "reference"), url=url))

    cvss_score = nvd.get("cvss_score") if nvd.get("cvss_score") is not None else base_cvss_score
    eff_vector = nvd.get("cvss_vector") or cvss_vector
    if cvss_score is None and eff_vector:
        cvss_score = calc_cvss_v3_base_score(eff_vector)
    if sev == Severity.UNKNOWN and cvss_score is not None:
        if cvss_score >= 9.0:
            sev = Severity.CRITICAL
        elif cvss_score >= 7.0:
            sev = Severity.HIGH
        elif cvss_score >= 4.0:
            sev = Severity.MEDIUM
        elif cvss_score > 0:
            sev = Severity.LOW
    cvss_version = nvd.get("cvss_version") or base_cvss_version or ("3.1" if str(eff_vector or "").startswith("CVSS:3.1/") else ("3.0" if str(eff_vector or "").startswith("CVSS:3.0/") else None))

    return VulnerabilityInfo(
        vuln_id=vuln_id,
        aliases=aliases,
        summary=clean_summary,
        description=clean_desc,
        severity=sev,
        cvss_score=cvss_score,
        cvss_version=cvss_version,
        cvss_vector=nvd.get("cvss_vector") or cvss_vector,
        cwe_ids=nvd.get("cwe_ids") or [],
        is_kev=bool(kev),
        kev_date_added=kev.get("date_added") if kev else None,
        kev_due_date=kev.get("due_date") if kev else None,
        kev_required_action=kev.get("required_action") if kev else None,
        epss_score=epss[0] if epss else None,
        epss_percentile=epss[1] if epss else None,
        published_at=nvd.get("published_at") or published_at,
        modified_at=nvd.get("modified_at") or modified_at,
        nvd_url=nvd_url,
        cve_org_url=None,
        osv_url=osv_url,
        references=merged_refs,
    )


_KERNEL_PERIPHERAL_PATTERNS: tuple[tuple[str, str], ...] = (
    ("android_binder", r"\bandroid\s*:\s*binder\b|\bbinder_"),
    ("gpu_drm", r"\bdrm/(?:amdgpu|nouveau|i915|radeon|msm|xe|panfrost|vc4|lima|etnaviv|rockchip|exynos|mediatek|tidss|vmwgfx|vboxvideo)\b|\bamdkfd\b"),
    ("sound_alsa", r"\bASoC\s*:|\bALSA\s*:|\bsound/(?:soc|pci|usb|hda)\b"),
    ("wifi_wireless", r"\bwifi\s*:|\bmac80211\b|\bcfg80211\b|\biwlwifi\b|\bath(?:9k|10k|11k|12k)\b|\brtw8[89]\b|\bmt76\b|\bbrcmfmac\b"),
    ("bluetooth", r"\bbluetooth\s*:|\bbluez\b|\bbtusb\b|\bhci_(?:core|conn|event|sync)\b"),
    ("media_v4l2", r"\bmedia\s*:\s*(?:usb|pci|platform|i2c|v4l2|dvb|cec)\b|\bv4l2\b"),
    ("nfc", r"\bnfc\s*:\s*(?:pn533|nci|hci|llcp|digital|st-nci)\b"),
    ("floppy", r"\bfloppy\s*:"),
)


def classify_kernel_subsystem(description: str) -> Optional[str]:
    """Conservatively detect peripheral/non-server kernel drivers from CVE description."""
    text = (description or "")[:600]
    if not text:
        return None
    for label, pat in _KERNEL_PERIPHERAL_PATTERNS:
        if re.search(pat, text, re.IGNORECASE):
            return label
    return None


_CORE_KERNEL_SUBSYSTEMS = {
    "mm", "net", "ipv4", "ipv6", "tcp", "udp", "unix", "netfilter", "nf_tables",
    "gro", "skbuff", "core", "packet", "sock", "socket", "tls", "xfrm", "mptcp",
    "bridge", "veth", "netlink", "route", "inet", "crypto",
    "bpf", "ebpf", "io_uring", "fs", "vfs", "ext4", "overlayfs", "ovl", "proc", "sysfs",
    "sched", "kernel", "locking", "cgroup", "seccomp", "audit", "x86", "arm64", "kvm",
    "epoll", "pipe", "futex", "signal", "ptrace", "userns", "ipc", "shm",
    "virtio", "nvme", "scsi", "blk", "block", "dm",
}
_KERNEL_CHAIN_RE = re.compile(r"(?:resolved:\s*|^)((?:[A-Za-z0-9_./-]+\s*:\s*){1,4})", re.IGNORECASE)


def is_active_kernel_cve(description: str, loaded_modules: Optional[set[str]] = None) -> bool:
    """Return False when kernel CVE targets an unloaded hardware driver/module (e.g. ice, net: stmmac, net: ethernet: mediatek)."""
    if not loaded_modules:
        return True
    m = _KERNEL_CHAIN_RE.search((description or "")[:300])
    if not m:
        return True
    raw_chain = m.group(1)
    tokens: list[str] = []
    for part in raw_chain.split(":"):
        for seg in part.strip().split("/"):
            clean = seg.strip().lower().replace("-", "_")
            if clean:
                tokens.append(clean)
    if not tokens:
        return True
    leaf = tokens[-1]
    if leaf in _CORE_KERNEL_SUBSYSTEMS or any(t in loaded_modules for t in tokens):
        return True
    return False


def _has_unpatched_mitigation(f: FindingItem) -> bool:
    v = f.vulnerability
    if v.is_kev or f.patch_status == PatchStatus.EOL_NO_PATCH:
        return True
    note_low = str(f.vendor_status_note or "").lower()
    if "mitigasi resmi canonical:" in note_low or "mitigation:" in note_low:
        return True
    pkg_low = f.package.name.lower()
    src_low = (f.package.source_name or f.package.name).lower()
    is_host_kernel = (
        f.package.category == PackageCategory.OS
        and not f.package.location_path.startswith("docker://")
        and (pkg_low.startswith("linux-image-") or src_low.startswith("linux"))
    )
    # Non-kernel services/apps can still be mitigated via firewall/WAF/config even without a vendor patch
    return not is_host_kernel


def _effective_deb_installed_version(installed_version: str, source_name: str) -> str:
    """Extract embedded upstream source version when binary version differs (e.g. 2:2.11.0+samba4.22.11 -> 2:4.22.11)."""
    ver = str(installed_version or "").strip()
    src = str(source_name or "").strip()
    if not ver or not src or f"+{src}" not in ver:
        return ver
    m = re.search(rf"\+{re.escape(src)}([0-9][0-9A-Za-z.+~:_-]*)", ver)
    if not m:
        return ver
    epoch = f"{ver.split(':', 1)[0]}:" if ":" in ver and ver.split(":", 1)[0].isdigit() else ""
    return f"{epoch}{m.group(1)}"


def deduplicate_container_and_bind_findings(findings: list[FindingItem]) -> list[FindingItem]:
    """Suppress duplicate findings from bind-mounted host lockfiles and container OS+runtime overlaps."""
    deduped: list[FindingItem] = []
    seen_lang_app: dict[tuple[str, str, str, str, str], int] = {}
    container_os_cves: set[tuple[str, str]] = set()

    # Track container OS CVEs so upstream runtime doesn't double-report the exact same CVE unless EOL overrides
    prelim: list[FindingItem] = []
    for f in findings:
        loc = f.package.location_path or ""
        if f.package.category == PackageCategory.OS and loc.startswith("docker://"):
            cname = loc[len("docker://"):].split("/", 1)[0]
            if cname and f.package.name.lower() in {"nginx", "php", "nodejs", "node", "go", "golang"}:
                container_os_cves.add((cname, f.vulnerability.vuln_id.upper()))
        prelim.append(f)

    for f in prelim:
        p = f.package
        vid = f.vulnerability.vuln_id.upper()
        loc = p.location_path or ""
        if p.category == PackageCategory.LANG_PKG:
            app_name = str(p.extra.get("app_name") or "").strip().lower()
            key = (p.ecosystem.lower(), p.name.lower(), p.installed_version, vid, app_name)
            prev_idx = seen_lang_app.get(key)
            if prev_idx is not None:
                prev_loc = deduped[prev_idx].package.location_path or ""
                # Prefer container lockfile path when both docker:// and host bind-mount path exist for the same app
                if loc.startswith("docker://") and not prev_loc.startswith("docker://"):
                    if deduped[prev_idx].package.extra.get("cicd") and not p.extra.get("cicd"):
                        p.extra["cicd"] = True
                    deduped[prev_idx] = f
                continue
            seen_lang_app[key] = len(deduped)
        elif p.category == PackageCategory.RUNTIME and loc.startswith("docker-image:") and f.patch_status != PatchStatus.EOL_NO_PATCH:
            cnames = [str(c) for c in (p.extra.get("running_containers") or [])]
            if cnames and all((cn, vid) in container_os_cves for cn in cnames):
                continue
        deduped.append(f)
    return deduped


def apply_poc_links(findings: list[FindingItem], poc_map: dict[str, list[dict[str, str]]]) -> None:
    """Attach verified PoC-in-GitHub / Exploit-DB links onto finding references (distinct from CISA KEV)."""
    if not poc_map:
        return
    for f in findings:
        vid = f.vulnerability.vuln_id.upper()
        poc_items = poc_map.get(vid) or []
        if not poc_items:
            continue
        existing = {r.url for r in f.vulnerability.references}
        for item in poc_items:
            url = str(item.get("url") or "").strip()
            if url and url not in existing:
                existing.add(url)
                f.vulnerability.references.append(
                    AuthoritativeLink(label=str(item.get("label") or "PoC Publik"), type="poc", url=url)
                )


def filter_actionable_findings(
    findings: list[FindingItem],
    loaded_modules: Optional[list[str]] = None,
) -> list[FindingItem]:
    """Narrow scan findings to actionable production items (mitigable unpatched + high-value patched)."""
    mods_set = {m.strip().lower().replace("-", "_") for m in (loaded_modules or []) if m.strip()}
    kept: list[FindingItem] = []
    for f in findings:
        if f.package.extra.get("is_dev"):
            continue
        v = f.vulnerability
        vp = str(f.vendor_priority or "").strip().lower()
        vsr = str(f.vendor_status_raw or "").strip().lower()
        cvss = float(v.cvss_score or 0.0)
        epss = float(v.epss_score or 0.0)

        if not v.is_kev:
            if vsr.startswith("needed_peripheral:") or vp in {"unimportant", "negligible"}:
                continue
            pkg_low = f.package.name.lower()
            src_low = (f.package.source_name or f.package.name).lower()
            if mods_set and (pkg_low.startswith("linux-image-") or src_low.startswith("linux")):
                if not is_active_kernel_cve(v.description or v.summary or "", mods_set):
                    continue

        if f.patch_status in {PatchStatus.UNPATCHED, PatchStatus.EOL_NO_PATCH}:
            if vsr == "pending" and not v.is_kev:
                continue
            if not _has_unpatched_mitigation(f):
                continue
            if (
                v.is_kev
                or f.patch_status == PatchStatus.EOL_NO_PATCH
                or "mitigasi resmi canonical:" in str(f.vendor_status_note or "").lower()
                or v.severity == Severity.CRITICAL
                or vp == "critical"
                or cvss >= 9.0
                or ((v.severity == Severity.HIGH or vp == "high" or cvss >= 7.0) and epss >= 0.01)
            ):
                kept.append(f)
        elif f.patch_status in {PatchStatus.PATCHED_AVAILABLE, PatchStatus.PATCHED_UPSTREAM_ONLY}:
            if (
                v.is_kev
                or v.severity in {Severity.CRITICAL, Severity.HIGH}
                or vp in {"critical", "high"}
                or cvss >= 7.0
                or (v.severity == Severity.MEDIUM and epss >= 0.05)
            ):
                kept.append(f)
    return kept


def _strip_arch(name: str) -> str:
    return name.split(":", 1)[0].strip() if ":" in name else name.strip()


def _kernel_flavor_suffix(pkg_name: str) -> Optional[str]:
    m = re.match(r"^linux-image-(?:unsigned-)?\d+\.\d+\.\d+-\d+-(.+)$", pkg_name)
    return m.group(1).lower() if m else None


def _select_representative_packages(os_packages: list[PackageItem]) -> list[PackageItem]:
    """Order packages so canonical binary (name == source_name) is evaluated before sibling binaries."""
    return sorted(
        os_packages,
        key=lambda p: (
            0 if p.name == (p.source_name or p.name) else 1,
            len(p.name),
            p.name,
        ),
    )


def match_debian_findings(
    os_packages: list[PackageItem],
    tracker_by_src: dict[str, list[dict[str, Any]]],
    os_is_eol: bool,
    nvd_map: dict[str, dict[str, Any]],
    epss_map: dict[str, tuple[float, float]],
    include_docker: bool = False,
    kev_map: Optional[dict[str, dict[str, Any]]] = None,
) -> list[FindingItem]:
    findings: list[FindingItem] = []
    seen_source_cve: set[tuple[str, str, str, str]] = set()
    for pkg in _select_representative_packages(os_packages):
        is_docker = pkg.location_path.startswith("docker://")
        if is_docker and not include_docker:
            continue
        scope = pkg.ecosystem if is_docker else "host"
        src = _strip_arch(pkg.source_name or pkg.name)
        eff_installed_ver = _effective_deb_installed_version(pkg.installed_version, src)
        cves = tracker_by_src.get(src, [])
        for entry in cves:
            vuln_id = entry["vuln_id"]
            src_key = (scope, src, eff_installed_ver, vuln_id)
            if src_key in seen_source_cve:
                continue
            status = entry["status"]
            fixed_ver = entry.get("fixed_version")
            nodsa = entry.get("nodsa")
            nodsa_reason = entry.get("nodsa_reason")
            urgency_raw = str(entry.get("urgency_raw") or "").lower()

            if status == "resolved" and fixed_ver:
                if not is_version_less_than(eff_installed_ver, fixed_ver, pkg.ecosystem):
                    continue  # Patched! No false positive from backport.
                if pkg.candidate_version and compare_versions(pkg.candidate_version, fixed_ver, pkg.ecosystem) >= 0:
                    patch_status = PatchStatus.PATCHED_AVAILABLE
                elif pkg.is_upgradable:
                    patch_status = PatchStatus.PATCHED_AVAILABLE
                else:
                    patch_status = PatchStatus.PATCHED_UPSTREAM_ONLY
                remed_cmd = _build_os_remediation(pkg)
                note = None
            elif status == "undetermined":
                patch_status = PatchStatus.UNDER_INVESTIGATION
                remed_cmd = None
                note = "Debian Security Team sedang menginvestigasi dampak CVE pada rilis ini."
            elif nodsa or nodsa_reason in {"ignored", "postponed"} or urgency_raw == "unimportant":
                patch_status = PatchStatus.WONT_FIX
                remed_cmd = None
                note = f"Debian no-DSA: {nodsa or nodsa_reason or urgency_raw}"
            else:
                patch_status = PatchStatus.EOL_NO_PATCH if os_is_eol else PatchStatus.UNPATCHED
                remed_cmd = None
                note = "Belum ada patch resmi di Debian Security Tracker untuk rilis ini."

            vinfo = _build_vuln_info(
                vuln_id=vuln_id,
                base_severity=entry.get("severity", "UNKNOWN"),
                summary=entry.get("description"),
                description=entry.get("description"),
                aliases=[],
                osv_url=f"https://osv.dev/vulnerability/DEBIAN-{vuln_id}" if vuln_id.startswith("CVE-") else None,
                references=[],
                nvd_map=nvd_map,
                epss_map=epss_map,
                kev_map=kev_map,
            )
            f = FindingItem(
                package=pkg,
                vulnerability=vinfo,
                patch_status=patch_status,
                fixed_version=fixed_ver,
                data_source="debian_tracker",
                vendor_url=entry.get("vendor_url"),
                vendor_status_raw=status if not nodsa else f"{status} ({nodsa_reason or 'nodsa'})",
                vendor_status_note=note,
                vendor_priority=urgency_raw or entry.get("severity") or None,
                remediation_cmd=remed_cmd,
            )
            f.compute_fingerprint()
            seen_source_cve.add(src_key)
            findings.append(f)
    return findings


def match_ubuntu_findings(
    os_packages: list[PackageItem],
    oval_by_pkg: dict[str, list[dict[str, Any]]],
    os_is_eol: bool,
    nvd_map: dict[str, dict[str, Any]],
    epss_map: dict[str, tuple[float, float]],
    kev_map: Optional[dict[str, dict[str, Any]]] = None,
) -> list[FindingItem]:
    findings: list[FindingItem] = []
    seen_fp: set[str] = set()
    seen_source_cve: set[tuple[str, str, str]] = set()

    # Map installed linux-image-* packages by flavor to recognize already-installed newer kernels awaiting reboot
    installed_kernels_by_flavor: dict[str, list[PackageItem]] = {}
    for p in os_packages:
        if p.location_path.startswith("docker://"):
            continue
        flv = _kernel_flavor_suffix(p.name)
        if flv:
            installed_kernels_by_flavor.setdefault(flv, []).append(p)

    for pkg in _select_representative_packages(os_packages):
        if pkg.location_path.startswith("docker://"):
            continue
        pkg_base = _strip_arch(pkg.name)
        src_base = _strip_arch(pkg.source_name or pkg.name)
        candidates = list(oval_by_pkg.get(pkg.name) or [])
        if pkg_base != pkg.name:
            candidates.extend(oval_by_pkg.get(pkg_base) or [])
        if src_base and src_base not in {pkg.name, pkg_base}:
            candidates.extend(oval_by_pkg.get(src_base) or [])

        src = src_base
        pkg_kernel_flavor = _kernel_flavor_suffix(pkg_base)

        for entry in candidates:
            vuln_id = entry["vuln_id"]
            src_key = (src, pkg.installed_version, vuln_id)
            if src_key in seen_source_cve:
                continue

            status = entry["status"]
            fixed_ver = entry.get("fixed_version")
            is_esm = bool(entry.get("is_esm")) or (
                bool(fixed_ver) and bool(re.search(r"[+~]esm\d*", str(fixed_ver), re.IGNORECASE))
            )
            vendor_status_raw = status

            if status == "fixed" and not fixed_ver:
                continue
            if status == "fixed" and fixed_ver:
                if not is_version_less_than(pkg.installed_version, fixed_ver, pkg.ecosystem):
                    continue
                newer_installed_kernel: Optional[PackageItem] = None
                if pkg_kernel_flavor:
                    for other_k in installed_kernels_by_flavor.get(pkg_kernel_flavor, []):
                        if other_k.name != pkg.name and compare_versions(other_k.installed_version, fixed_ver, pkg.ecosystem) >= 0:
                            if newer_installed_kernel is None or compare_versions(
                                other_k.installed_version, newer_installed_kernel.installed_version, pkg.ecosystem
                            ) > 0:
                                newer_installed_kernel = other_k

                if newer_installed_kernel is not None:
                    patch_status = PatchStatus.PATCHED_AVAILABLE
                    remed_cmd = f"sudo reboot  # aktifkan kernel terpasang ({newer_installed_kernel.name})"
                    note = (
                        f"Perbaikan ({fixed_ver}) sudah terpasang di paket {newer_installed_kernel.name} "
                        f"({newer_installed_kernel.installed_version}); restart server diperlukan untuk mengaktifkannya."
                    )
                elif pkg.candidate_version and compare_versions(pkg.candidate_version, fixed_ver, pkg.ecosystem) >= 0:
                    patch_status = PatchStatus.PATCHED_AVAILABLE
                    remed_cmd = _build_os_remediation(pkg)
                    note = None
                elif is_esm:
                    patch_status = PatchStatus.PATCHED_UPSTREAM_ONLY
                    vendor_status_raw = "fixed_esm"
                    remed_cmd = f"sudo pro attach <TOKEN> && sudo apt-get update && sudo apt-get install --only-upgrade {pkg.name}"
                    note = f"Perbaikan ({fixed_ver}) hanya tersedia melalui Ubuntu Pro (ESM), bukan repositori apt standar."
                elif pkg.is_upgradable:
                    patch_status = PatchStatus.PATCHED_AVAILABLE
                    remed_cmd = _build_os_remediation(pkg)
                    note = None
                else:
                    patch_status = PatchStatus.PATCHED_UPSTREAM_ONLY
                    remed_cmd = _build_os_remediation(pkg)
                    note = None
            elif status in {"needed", "pending"}:
                patch_status = PatchStatus.EOL_NO_PATCH if os_is_eol else PatchStatus.UNPATCHED
                remed_cmd = None
                if status == "pending":
                    note = entry.get("status_note") or (
                        f"Canonical sedang menyiapkan perbaikan ({fixed_ver}). Belum tersedia di apt."
                        if fixed_ver else "Canonical sedang menyiapkan perbaikan (status: pending)."
                    )
                else:
                    note = entry.get("status_note") or "Ubuntu Security mengonfirmasi paket terdampak; belum ada versi perbaikan."
            elif status in {"unknown", "needs-triage"}:
                patch_status = PatchStatus.UNDER_INVESTIGATION
                remed_cmd = None
                note = entry.get("status_note") or "Ubuntu Security Team sedang melakukan triage."
            elif status in {"deferred", "ignored"}:
                patch_status = PatchStatus.WONT_FIX
                remed_cmd = None
                note = entry.get("status_note") or f"Ubuntu status: {status}."
            else:
                patch_status = PatchStatus.UNPATCHED
                remed_cmd = None
                note = entry.get("status_note")

            if pkg_kernel_flavor:
                periph = classify_kernel_subsystem(str(entry.get("description") or ""))
                if periph:
                    note = f"[Driver periferal: {periph}] {note or ''}".strip()
                    if vendor_status_raw == "needed":
                        vendor_status_raw = f"needed_peripheral:{periph}"

            vinfo = _build_vuln_info(
                vuln_id=vuln_id,
                base_severity=entry.get("severity", "UNKNOWN"),
                summary=entry.get("description"),
                description=entry.get("description"),
                aliases=[],
                osv_url=f"https://osv.dev/vulnerability/UBUNTU-{vuln_id}" if vuln_id.startswith("CVE-") else None,
                references=[],
                nvd_map=nvd_map,
                epss_map=epss_map,
                published_at=entry.get("published_at"),
                cvss_vector=entry.get("cvss_vector"),
                base_cvss_score=entry.get("cvss_score"),
                base_cvss_version=entry.get("cvss_version"),
                vendor_priority=entry.get("vendor_priority"),
                kev_map=kev_map,
            )
            f = FindingItem(
                package=pkg,
                vulnerability=vinfo,
                patch_status=patch_status,
                fixed_version=fixed_ver,
                data_source="ubuntu_oval",
                vendor_advisory_id=entry.get("vendor_advisory_id"),
                vendor_url=entry.get("vendor_url"),
                vendor_status_raw=vendor_status_raw,
                vendor_status_note=note,
                vendor_priority=entry.get("vendor_priority"),
                remediation_cmd=remed_cmd,
            )
            fp = f.compute_fingerprint()
            if fp not in seen_fp:
                seen_fp.add(fp)
                seen_source_cve.add(src_key)
                findings.append(f)
    return findings


def match_osv_findings(
    packages: list[PackageItem],
    osv_impacts_by_idx: dict[int, list[dict[str, Any]]],
    eol_by_slug: dict[str, EolRecord],
    nvd_map: dict[str, dict[str, Any]],
    epss_map: dict[str, tuple[float, float]],
    kev_map: Optional[dict[str, dict[str, Any]]] = None,
) -> list[FindingItem]:
    findings: list[FindingItem] = []
    seen_os_key: set[tuple[str, str, str, str]] = set()
    for idx, impacts in osv_impacts_by_idx.items():
        pkg = packages[idx]
        for imp in impacts:
            vuln_id = imp["vuln_id"]
            if pkg.category == PackageCategory.OS:
                dedup_key = (pkg.ecosystem, _strip_arch(pkg.source_name or pkg.name), pkg.installed_version, vuln_id)
                if dedup_key in seen_os_key:
                    continue
            fixed_ver = imp.get("fixed_version")
            is_unpatched = bool(imp.get("is_unpatched"))

            # Double-check version if fixed_version exists
            if fixed_ver and not is_unpatched and not imp.get("needs_investigation"):
                try:
                    if not is_version_less_than(pkg.installed_version, fixed_ver, pkg.ecosystem):
                        continue
                except Exception:
                    pass

            if imp.get("needs_investigation"):
                patch_status = PatchStatus.UNDER_INVESTIGATION
                remed_cmd = None
                note = "OSV.dev tidak memberikan batas versi yang cukup untuk memastikan dampak pada versi terpasang."
                raw_status = "needs_investigation"
            elif fixed_ver and not is_unpatched:
                try:
                    installed_before_fix = is_version_less_than(pkg.installed_version, fixed_ver, pkg.ecosystem)
                except Exception:
                    installed_before_fix = False
                if not installed_before_fix and not imp.get("needs_investigation"):
                    continue
                if not installed_before_fix:
                    patch_status = PatchStatus.UNDER_INVESTIGATION
                    remed_cmd = None
                    note = "Versi OSV tidak dapat dibandingkan dengan versi paket yang terpasang."
                    raw_status = "needs_investigation"
                elif pkg.category == PackageCategory.OS:
                    if pkg.candidate_version and compare_versions(pkg.candidate_version, fixed_ver, pkg.ecosystem) >= 0:
                        patch_status = PatchStatus.PATCHED_AVAILABLE
                    elif pkg.is_upgradable:
                        patch_status = PatchStatus.PATCHED_AVAILABLE
                    else:
                        patch_status = PatchStatus.PATCHED_UPSTREAM_ONLY
                    remed_cmd = _build_os_remediation(pkg)
                    note = None
                    raw_status = "fixed_available"
                else:
                    patch_status = PatchStatus.PATCHED_AVAILABLE
                    remed_cmd = _build_lang_remediation(pkg, fixed_ver)
                    note = None
                    raw_status = "fixed_available"
            elif imp.get("needs_investigation") or not imp.get("is_affected_version", True):
                patch_status = PatchStatus.UNDER_INVESTIGATION
                note = "OSV.dev tidak memberikan batas versi yang cukup untuk memastikan dampak pada versi terpasang."
                remed_cmd = None
                raw_status = "needs_investigation"
            else:
                os_eol = eol_by_slug.get(pkg.ecosystem.split(":", 1)[0].lower())
                if os_eol and os_eol.is_eol:
                    patch_status = PatchStatus.EOL_NO_PATCH
                    note = "Produk/OS telah EOL dan tidak ada versi perbaikan di OSV.dev."
                else:
                    patch_status = PatchStatus.UNPATCHED
                    note = "OSV.dev mencatat kerentanan aktif tanpa event versi perbaikan (fixed)."
                remed_cmd = None
                raw_status = "unpatched"

            vuln_id = imp["vuln_id"]
            vinfo = _build_vuln_info(
                vuln_id=vuln_id,
                base_severity=imp.get("severity", "UNKNOWN"),
                summary=imp.get("summary"),
                description=imp.get("description"),
                aliases=imp.get("aliases") or [],
                osv_url=imp.get("osv_url"),
                references=imp.get("references") or [],
                nvd_map=nvd_map,
                epss_map=epss_map,
                published_at=imp.get("published_at"),
                modified_at=imp.get("modified_at"),
                cvss_vector=imp.get("cvss_vector"),
                kev_map=kev_map,
            )
            f = FindingItem(
                package=pkg,
                vulnerability=vinfo,
                patch_status=patch_status,
                fixed_version=fixed_ver,
                data_source="osv",
                vendor_url=imp.get("osv_url"),
                vendor_status_raw=raw_status,
                vendor_status_note=note,
                remediation_cmd=remed_cmd,
            )
            f.compute_fingerprint()
            if pkg.category == PackageCategory.OS:
                seen_os_key.add((pkg.ecosystem, _strip_arch(pkg.source_name or pkg.name), pkg.installed_version, vuln_id))
            findings.append(f)
    return findings


RUNTIME_DISPLAY_NAMES: dict[str, str] = {
    "php": "PHP",
    "nginx": "Nginx",
    "postgresql": "PostgreSQL",
    "mariadb": "MariaDB",
    "mysql": "MySQL",
    "redis": "Redis",
    "apache": "Apache",
    "nodejs": "Node.js",
    "python": "Python",
    "go": "Go",
    "java": "Java",
}

_UPSTREAM_RUNTIME_CPE: dict[str, tuple[str, str]] = {
    "python": ("python", "python"),
}


async def collect_upstream_container_runtime_findings(
    nvd_client: Any,
    runtimes: list[PackageItem],
    os_packages: list[PackageItem],
    eol_by_slug: dict[str, EolRecord],
    nvd_map: dict[str, dict[str, Any]],
    epss_map: dict[str, tuple[float, float]],
    kev_map: Optional[dict[str, dict[str, Any]]] = None,
    upstream_feed: Any = None,
) -> list[FindingItem]:
    """Check official upstream advisories (php-src GHSA, nginx.org, nodejs security-wg, Go OSV) for Docker runtimes."""
    from patchmon.feeds.upstream_advisories import UpstreamRuntimeFeed

    feed = upstream_feed or UpstreamRuntimeFeed(nvd_client.fetcher)
    container_os_pkgs = [p for p in os_packages if p.location_path.startswith("docker://")]
    out: list[FindingItem] = []
    seen_rt: set[tuple[str, str, str]] = set()

    for rt in runtimes:
        extra = rt.extra if isinstance(rt.extra, dict) else {}
        if extra.get("source_kind") != "docker_image":
            continue
        rt_low = rt.name.lower()
        if rt_low not in {"php", "nginx", "nodejs", "go", "python"}:
            continue

        eol_slug = str(extra.get("eol_slug") or rt_low)
        ver_hint = str(extra.get("normalized_version") or rt.installed_version or "").strip()
        v_parts = [p for p in ver_hint.split(".") if p]
        cycle_2 = ".".join(v_parts[:2]) if len(v_parts) >= 2 else ""
        cycle_1 = v_parts[0] if v_parts else ""
        eol_rec = (
            (eol_by_slug.get(f"{eol_slug}:{cycle_2}") if cycle_2 else None)
            or (eol_by_slug.get(f"{eol_slug}:{cycle_1}") if cycle_1 else None)
            or eol_by_slug.get(eol_slug)
        )
        is_eol = bool(eol_rec and eol_rec.is_eol)

        containers = [str(c) for c in (extra.get("running_containers") or [])]
        covered_in_os = bool(
            containers
            and any(
                p.name.lower().startswith(rt_low)
                and any(p.location_path.startswith(f"docker://{c}/") for c in containers)
                for p in container_os_pkgs
            )
        )
        # Skip distro-packaged runtimes except EOL nginx containers whose Alpine/distro branch stopped patching
        if covered_in_os and not (rt_low == "nginx" and is_eol):
            continue

        exact_ver = str(rt.installed_version or "").strip()
        if exact_ver.count(".") < 2 and eol_rec and eol_rec.latest_in_cycle:
            cand_ver = str(eol_rec.latest_in_cycle).strip()
            if not cycle_2 or cand_ver.startswith(f"{cycle_2}.") or cand_ver == cycle_2:
                exact_ver = cand_ver
        if exact_ver.count(".") < 2:
            continue

        app_key = str(extra.get("app_name") or rt.location_path or "")
        if (rt_low, exact_ver, app_key) in seen_rt:
            continue
        seen_rt.add((rt_low, exact_ver, app_key))

        cve_items: list[dict[str, Any]] = []
        data_source = "upstream"
        if rt_low == "php":
            cve_items = await feed.fetch_php_advisories(exact_ver, location_hint=rt.location_path)
            data_source = "github_php_advisories"
        elif rt_low == "nginx":
            cve_items = await feed.fetch_nginx_advisories(exact_ver)
            data_source = "nginx_advisories"
        elif rt_low == "nodejs":
            cve_items = await feed.fetch_nodejs_advisories(exact_ver)
            data_source = "nodejs_secwg"
        elif rt_low == "go":
            cve_items = await feed.fetch_go_stdlib_advisories(exact_ver)
            data_source = "osv"
        elif rt_low in _UPSTREAM_RUNTIME_CPE:
            vendor, product = _UPSTREAM_RUNTIME_CPE[rt_low]
            cve_items = await nvd_client.fetch_cves_for_cpe(
                f"cpe:2.3:a:{vendor}:{product}:{exact_ver}:*:*:*:*:*:*:*", max_results=20
            )
            data_source = "nvd_cpe"

        if not cve_items:
            continue
        disp = RUNTIME_DISPLAY_NAMES.get(rt_low, rt.name.title())
        for item in cve_items:
            vid = str(item.get("vuln_id") or "")
            if not vid:
                continue
            sev = _to_severity(item.get("severity"))
            kev = (kev_map or {}).get(vid.upper())
            if sev not in {Severity.CRITICAL, Severity.HIGH} and not kev:
                continue
            fixed_ver = str(item.get("fixed_version") or "").strip() or None
            if is_eol:
                patch_status = PatchStatus.EOL_NO_PATCH
                remed_cmd = f"Perbarui base image Docker {disp} ke versi rilis aktif terbaru"
            elif fixed_ver:
                patch_status = PatchStatus.PATCHED_UPSTREAM_ONLY
                remed_cmd = f"Perbarui base image Docker {disp} ke >= {fixed_ver}"
            else:
                patch_status = PatchStatus.UNPATCHED
                remed_cmd = f"Periksa pembaruan image Docker {disp} / batasi eksposur layanan"

            vinfo = _build_vuln_info(
                vuln_id=vid,
                base_severity=str(item.get("severity") or "HIGH"),
                summary=(str(item.get("summary") or item.get("description") or "")[:240] or None),
                description=item.get("description") or item.get("summary"),
                aliases=item.get("aliases") or [],
                osv_url=item.get("osv_url") or item.get("url"),
                references=item.get("references") or [],
                nvd_map=nvd_map,
                epss_map=epss_map,
                published_at=item.get("published_at"),
                modified_at=item.get("modified_at"),
                cvss_vector=item.get("cvss_vector"),
                base_cvss_score=item.get("cvss_score"),
                base_cvss_version=item.get("cvss_version"),
                kev_map=kev_map,
            )
            rt_pkg = rt.model_copy(update={"installed_version": exact_ver})
            f = FindingItem(
                package=rt_pkg,
                vulnerability=vinfo,
                patch_status=patch_status,
                fixed_version=fixed_ver,
                data_source=data_source,
                vendor_url=item.get("url") or item.get("osv_url") or item.get("nvd_url"),
                vendor_status_raw="eol_upstream" if is_eol else "upstream_advisory",
                vendor_status_note=(
                    f"Rilis {disp} {exact_ver} cocok pada advisori resmi upstream ({data_source})"
                    + (" dan cabang versi sudah EOL." if is_eol else ".")
                ),
                remediation_cmd=remed_cmd,
            )
            f.compute_fingerprint()
            out.append(f)
    return out
