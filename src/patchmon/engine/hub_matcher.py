"""Centralized Hub-side CVE matching for raw agent inventory snapshots (schema_version >= 3)."""

from __future__ import annotations

import re
from typing import Any, Optional

from patchmon.config import PatchmonConfig
from patchmon.engine.matcher import (
    RUNTIME_DISPLAY_NAMES,
    apply_poc_links,
    collect_upstream_container_runtime_findings,
    deduplicate_container_and_bind_findings,
    filter_actionable_findings,
    match_debian_findings,
    match_osv_findings,
    match_ubuntu_findings,
)
from patchmon.feeds import (
    CachedFeedFetcher,
    DebianTrackerFeed,
    EolClient,
    KevEpssClient,
    OsvClient,
    UbuntuTrackerFeed,
)
from patchmon.feeds.nvd_client import NvdClient
from patchmon.feeds.debian_tracker import debian_codename_from_ecosystem
from patchmon.feeds.eol_client import OS_EOL_SLUGS, evaluate_eol_for_product
from patchmon.feeds.ubuntu_tracker import merge_usn_fixes_into_oval
from patchmon.models import (
    EolRecord,
    FeedSyncResult,
    FindingItem,
    PackageCategory,
    PackageItem,
    PatchStatus,
    Severity,
)


def _deserialize_packages(raw_packages: list[dict[str, Any]]) -> list[PackageItem]:
    items: list[PackageItem] = []
    for raw in raw_packages:
        if not isinstance(raw, dict) or not raw.get("name") or not raw.get("installed_version"):
            continue
        extra = dict(raw.get("extra") or {}) if isinstance(raw.get("extra"), dict) else {}
        if raw.get("app_name") and "app_name" not in extra:
            extra["app_name"] = raw["app_name"]
        if raw.get("component_role") and "component_role" not in extra:
            extra["component_role"] = raw["component_role"]
        try:
            cat = PackageCategory(str(raw.get("category") or "os"))
        except ValueError:
            cat = PackageCategory.OS
        items.append(
            PackageItem(
                category=cat,
                ecosystem=str(raw.get("ecosystem") or ""),
                name=str(raw.get("name")),
                source_name=raw.get("source_name"),
                installed_version=str(raw.get("installed_version")),
                candidate_version=raw.get("candidate_version"),
                is_upgradable=bool(raw.get("is_upgradable", False)),
                is_security_update=bool(raw.get("is_security_update", False)),
                location_path=str(raw.get("location_path") or ""),
                extra=extra,
            )
        )
    return items


def _serialize_finding(f: FindingItem) -> dict[str, Any]:
    v = f.vulnerability
    p = f.package
    return {
        "vuln_id": v.vuln_id,
        "aliases": v.aliases,
        "summary": v.summary,
        "description": v.description,
        "severity": v.severity.value,
        "cvss_score": v.cvss_score,
        "cvss_version": v.cvss_version,
        "cvss_vector": v.cvss_vector,
        "cwe_ids": v.cwe_ids,
        "is_kev": bool(v.is_kev),
        "kev_date_added": v.kev_date_added,
        "kev_due_date": v.kev_due_date,
        "kev_required_action": v.kev_required_action,
        "epss_score": v.epss_score,
        "epss_percentile": v.epss_percentile,
        "nvd_url": v.nvd_url,
        "cve_org_url": v.cve_org_url,
        "osv_url": v.osv_url,
        "references": [r.model_dump() for r in v.references],
        "fingerprint": f.fingerprint or f.compute_fingerprint(),
        "patch_status": f.patch_status.value,
        "fixed_version": f.fixed_version,
        "data_source": f.data_source,
        "vendor_advisory_id": f.vendor_advisory_id,
        "vendor_url": f.vendor_url,
        "vendor_status_raw": f.vendor_status_raw,
        "vendor_status_note": f.vendor_status_note,
        "vendor_priority": f.vendor_priority,
        "remediation_cmd": f.remediation_cmd,
        "category": p.category.value,
        "ecosystem": p.ecosystem,
        "package_name": p.name,
        "source_name": p.source_name,
        "installed_version": p.installed_version,
        "candidate_version": p.candidate_version,
        "is_upgradable": p.is_upgradable,
        "location_path": p.location_path,
        "app_name": str(p.extra.get("app_name") or ""),
        "component_role": str(p.extra.get("component_role") or ""),
        "is_dev": bool(p.extra.get("is_dev", False)),
        "extra": p.extra,
    }


def _infer_os_codename(host: dict[str, Any]) -> str:
    codename = str(host.get("os_codename") or "").strip().lower()
    if codename:
        return codename
    ver = str(host.get("os_version") or "").strip()
    os_id = str(host.get("os_id") or "").strip().lower()
    if os_id == "ubuntu":
        return {"20.04": "focal", "22.04": "jammy", "24.04": "noble", "26.04": "resolute"}.get(ver, "")
    if os_id == "debian":
        major = ver.split(".", 1)[0]
        return {"11": "bullseye", "12": "bookworm", "13": "trixie"}.get(major, "")
    return ""


async def match_inventory_on_hub(
    config: PatchmonConfig,
    payload: dict[str, Any],
    force_sync_feeds: bool = False,
) -> tuple[dict[str, Any], list[FeedSyncResult]]:
    """Match raw agent package inventory against Hub's cached vendor advisories."""
    host = payload.get("host") or {}
    scan = payload.get("scan") or {}
    all_packages = _deserialize_packages(payload.get("packages") or [])
    os_packages = [p for p in all_packages if p.category == PackageCategory.OS]
    host_os_packages = [p for p in os_packages if not p.location_path.startswith("docker://")]
    lang_packages = [p for p in all_packages if p.category == PackageCategory.LANG_PKG]
    runtimes = [p for p in all_packages if p.category == PackageCategory.RUNTIME]

    os_id = str(host.get("os_id") or "").lower()
    codename = _infer_os_codename(host)
    running_kernel = str(host.get("kernel_running") or "").strip() or None
    running_arch = str(host.get("arch") or "").strip() or None
    loaded_mods = list(host.get("loaded_modules") or [])

    fetcher = CachedFeedFetcher(
        cache_dir=config.feeds.cache_dir,
        timeout_seconds=config.feeds.http_timeout_seconds,
        proxy_url=config.feeds.proxy_url,
        refresh_interval_hours=config.feeds.refresh_interval_hours,
    )
    sync_states: list[FeedSyncResult] = []
    eol_records: list[EolRecord] = []

    eol_client = EolClient(fetcher, config.feeds.sources.endoflife_api_base_url)
    os_slug = OS_EOL_SLUGS.get(os_id)
    if os_slug and host.get("os_version"):
        data, sync_res = await eol_client.fetch_product(os_slug, force=force_sync_feeds)
        sync_states.append(sync_res)
        if data:
            rec = evaluate_eol_for_product("os", os_slug, str(host.get("os_name") or os_id), str(host["os_version"]), data)
            if rec:
                eol_records.append(rec)

    seen_rt_cycles: set[tuple[str, str]] = set()
    for rt in runtimes:
        slug = str((rt.extra or {}).get("eol_slug") or "")
        norm_ver = str((rt.extra or {}).get("normalized_version") or rt.installed_version)
        if not slug:
            continue
        rt_data, rt_sync = await eol_client.fetch_product(slug, force=force_sync_feeds)
        sync_states.append(rt_sync)
        if rt_data:
            disp_name = RUNTIME_DISPLAY_NAMES.get(rt.name.lower(), rt.name.title())
            rec = evaluate_eol_for_product("runtime", slug, disp_name, norm_ver, rt_data)
            if rec and (rec.product_slug, rec.cycle) not in seen_rt_cycles:
                seen_rt_cycles.add((rec.product_slug, rec.cycle))
                eol_records.append(rec)

    raw_os_matches: list[tuple[str, Any]] = []
    debian_container_by_codename: dict[str, list[PackageItem]] = {}
    for p in os_packages:
        if p.location_path.startswith("docker://"):
            dc = debian_codename_from_ecosystem(p.ecosystem)
            if dc:
                debian_container_by_codename.setdefault(dc, []).append(p)
    covered_debian_container_ids: set[int] = set()

    if (os_id == "debian" and codename and host_os_packages) or debian_container_by_codename:
        deb_feed = DebianTrackerFeed(fetcher, config.feeds.sources.debian_tracker_url)
        cache_path, deb_sync = await deb_feed.sync(force=force_sync_feeds)
        if cache_path:
            total_rec = 0
            if os_id == "debian" and codename and host_os_packages:
                src_pkgs = {(p.source_name or p.name).split(":", 1)[0] for p in host_os_packages}
                matched, total_rec = deb_feed.lookup_packages(cache_path, codename, src_pkgs)
                raw_os_matches.append(("debian", matched))
            for dc, c_pkgs in debian_container_by_codename.items():
                src_pkgs = {(p.source_name or p.name).split(":", 1)[0] for p in c_pkgs}
                matched_c, total_rec_c = deb_feed.lookup_packages(cache_path, dc, src_pkgs)
                total_rec = max(total_rec, total_rec_c)
                raw_os_matches.append(("debian_container", (c_pkgs, matched_c)))
                covered_debian_container_ids.update(id(p) for p in c_pkgs)
            deb_sync.records_count = total_rec
        sync_states.append(deb_sync)
    if os_id == "ubuntu" and codename and host_os_packages:
        ub_feed = UbuntuTrackerFeed(
            fetcher,
            config.feeds.sources.ubuntu_oval_base_url,
            config.feeds.sources.ubuntu_api_base_url,
        )
        cache_path, ub_sync = await ub_feed.sync(codename=codename, force=force_sync_feeds)
        if cache_path:
            target_names = (
                {p.name for p in host_os_packages}
                | {p.name.split(":", 1)[0] for p in host_os_packages}
                | {(p.source_name or p.name).split(":", 1)[0] for p in host_os_packages}
            )
            matched, total_defs = ub_feed.lookup_packages(
                cache_path, target_names, running_kernel=running_kernel, running_arch=running_arch
            )
            ub_sync.records_count = total_defs
            usn_path, usn_sync = await ub_feed.sync_usn(codename=codename, force=force_sync_feeds)
            if usn_path:
                try:
                    usn_fixes, usn_defs = ub_feed.lookup_usn_fixes(usn_path, target_names)
                    usn_sync.records_count = usn_defs
                    matched = merge_usn_fixes_into_oval(matched, usn_fixes)
                except Exception as exc:
                    usn_sync.last_status = "error"
                    usn_sync.error_message = str(exc)[:220]
            sync_states.append(usn_sync)
            try:
                matched = await ub_feed.enrich_missing_usn_fixes(matched, codename, target_names, max_notices=25)
            except Exception:
                pass
            try:
                matched = await ub_feed.enrich_kernel_pending_statuses(
                    matched,
                    codename,
                    running_kernel,
                    max_lookups=100,
                    loaded_modules=loaded_mods,
                )
            except Exception:
                pass
            raw_os_matches.append(("ubuntu", matched))
        sync_states.append(ub_sync)

    osv_client = OsvClient(fetcher, config.feeds.sources.osv_api_base_url)
    osv_impacts_lang: dict[int, list[dict[str, Any]]] = {}
    osv_impacts_os: dict[int, list[dict[str, Any]]] = {}
    has_host_tracker = any(k in {"debian", "ubuntu"} for k, _ in raw_os_matches)
    fallback_os_packages = [
        p for p in os_packages
        if (p.location_path.startswith("docker://") and id(p) not in covered_debian_container_ids)
        or os_id not in {"debian", "ubuntu"}
        or (p in host_os_packages and not has_host_tracker)
    ]
    if lang_packages:
        osv_impacts_lang, osv_sync = await osv_client.query_packages(lang_packages)
        sync_states.append(osv_sync)
    if fallback_os_packages:
        osv_impacts_os, osv_sync_os = await osv_client.query_packages(fallback_os_packages)
        sync_states.append(osv_sync_os)

    # Vendor-advisory-only by default; optional NVD/EPSS only if explicitly enabled in Hub config
    nvd_map: dict[str, dict[str, Any]] = {}
    epss_map: dict[str, tuple[float, float]] = {}
    kev_map: dict[str, dict[str, Any]] = {}
    candidate_cves: set[str] = set()
    for source_kind, pkg_map in raw_os_matches:
        if source_kind == "debian_container":
            _, pkg_map = pkg_map
        for entries in pkg_map.values():
            for e in entries:
                vid = str(e.get("vuln_id") or "")
                if re.fullmatch(r"CVE-\d{4}-\d{4,}", vid, re.IGNORECASE):
                    candidate_cves.add(vid)
    for impacts in [*osv_impacts_lang.values(), *osv_impacts_os.values()]:
        for imp in impacts:
            vid = str(imp.get("vuln_id") or "")
            if re.fullmatch(r"CVE-\d{4}-\d{4,}", vid, re.IGNORECASE):
                candidate_cves.add(vid)

    if candidate_cves and (config.feeds.enable_kev_enrichment or config.feeds.enable_epss_enrichment):
        kev_epss_client = KevEpssClient(
            fetcher, config.feeds.sources.epss_api_url, config.feeds.sources.cisa_kev_url
        )
        if config.feeds.enable_kev_enrichment:
            kev_map, kev_sync = await kev_epss_client.fetch_kev_map(force=force_sync_feeds)
            sync_states.append(kev_sync)
        if config.feeds.enable_epss_enrichment:
            epss_map, epss_sync = await kev_epss_client.fetch_epss_scores(sorted(candidate_cves), force=force_sync_feeds)
            sync_states.append(epss_sync)

    eol_by_slug: dict[str, EolRecord] = {}
    for e in eol_records:
        eol_by_slug.setdefault(e.product_slug, e)
        if e.cycle:
            eol_by_slug[f"{e.product_slug}:{e.cycle}"] = e
    os_eol_rec = eol_by_slug.get(OS_EOL_SLUGS.get(os_id, os_id))
    os_is_eol = bool(os_eol_rec and os_eol_rec.is_eol)

    findings: list[FindingItem] = []
    for source_kind, pkg_map in raw_os_matches:
        if source_kind == "debian":
            findings.extend(match_debian_findings(host_os_packages, pkg_map, os_is_eol, nvd_map, epss_map, kev_map=kev_map))
        elif source_kind == "debian_container":
            c_pkgs, c_map = pkg_map
            findings.extend(match_debian_findings(c_pkgs, c_map, False, nvd_map, epss_map, include_docker=True, kev_map=kev_map))
        elif source_kind == "ubuntu":
            findings.extend(match_ubuntu_findings(host_os_packages, pkg_map, os_is_eol, nvd_map, epss_map, kev_map=kev_map))
    if osv_impacts_os:
        findings.extend(match_osv_findings(fallback_os_packages, osv_impacts_os, eol_by_slug, nvd_map, epss_map, kev_map=kev_map))
    if osv_impacts_lang:
        findings.extend(match_osv_findings(lang_packages, osv_impacts_lang, eol_by_slug, nvd_map, epss_map, kev_map=kev_map))
    if runtimes:
        try:
            nvd_client = NvdClient(
                fetcher,
                config.feeds.sources.nvd_api_base_url,
                config.secrets.nvd_api_key,
            )
            findings.extend(
                await collect_upstream_container_runtime_findings(
                    nvd_client, runtimes, os_packages, eol_by_slug, nvd_map, epss_map, kev_map=kev_map
                )
            )
        except Exception:
            pass

    unique_findings: dict[str, FindingItem] = {}
    for finding in findings:
        unique_findings.setdefault(finding.compute_fingerprint(), finding)
    raw_findings = deduplicate_container_and_bind_findings(list(unique_findings.values()))
    vulnerable_keys = {(f.package.name, f.package.installed_version, f.package.location_path) for f in raw_findings}
    findings = filter_actionable_findings(raw_findings, loaded_modules=loaded_mods)
    if findings and config.feeds.enable_kev_enrichment:
        try:
            poc_client = KevEpssClient(
                fetcher,
                config.feeds.sources.epss_api_url,
                config.feeds.sources.cisa_kev_url,
            )
            poc_ids = [
                f.vulnerability.vuln_id
                for f in sorted(
                    findings,
                    key=lambda x: (
                        0 if x.patch_status in {PatchStatus.UNPATCHED, PatchStatus.EOL_NO_PATCH} else 1,
                        -x.vulnerability.severity.rank,
                    ),
                )
            ]
            poc_map, poc_sync = await poc_client.fetch_poc_map(
                poc_ids,
                force=force_sync_feeds,
            )
            apply_poc_links(findings, poc_map)
            sync_states.append(poc_sync)
        except Exception:
            pass
    serialized_findings = [_serialize_finding(f) for f in findings]
    up_to_date = [
        {
            "category": p.category.value,
            "ecosystem": p.ecosystem,
            "name": p.name,
            "installed_version": p.installed_version,
            "candidate_version": p.candidate_version,
            "location_path": p.location_path,
            "app_name": str(p.extra.get("app_name") or ""),
            "component_role": str(p.extra.get("component_role") or ""),
            "extra": p.extra,
        }
        for p in all_packages
        if (p.name, p.installed_version, p.location_path) not in vulnerable_keys and not p.is_upgradable
    ][:5000]

    # Merge evaluated OS/runtime EOLs with any additional runtime EOLs reported by the agent
    eol_out = [e.model_dump() for e in eol_records]
    seen_eol = {(str(e.get("product_slug") or ""), str(e.get("cycle") or "")) for e in eol_out}
    for agent_eol in list(payload.get("eol") or []):
        k = (str(agent_eol.get("product_slug") or ""), str(agent_eol.get("cycle") or ""))
        if k not in seen_eol:
            seen_eol.add(k)
            eol_out.append(agent_eol)
    summary = {
        "total_packages": len(all_packages),
        "upgradable_packages": sum(1 for p in all_packages if p.is_upgradable),
        "critical": sum(1 for f in findings if f.vulnerability.severity == Severity.CRITICAL),
        "high": sum(1 for f in findings if f.vulnerability.severity == Severity.HIGH),
        "medium": sum(1 for f in findings if f.vulnerability.severity == Severity.MEDIUM),
        "low": sum(1 for f in findings if f.vulnerability.severity == Severity.LOW),
        "unpatched": sum(
            1 for f in findings
            if re.fullmatch(r"CVE-\d{4}-\d{4,}", f.vulnerability.vuln_id, re.IGNORECASE)
            and f.patch_status in (PatchStatus.UNPATCHED, PatchStatus.EOL_NO_PATCH)
        ),
        "kev": sum(1 for f in findings if f.vulnerability.is_kev),
        "eol": sum(1 for e in eol_out if e.get("is_eol")),
        "new_findings": 0,
    }

    enriched = dict(payload)
    enriched["matched_on_hub"] = True
    enriched["scan"] = {**scan, "total_packages": summary["total_packages"], "upgradable_packages": summary["upgradable_packages"]}
    enriched["summary"] = summary
    enriched["findings"] = serialized_findings
    enriched["up_to_date_packages"] = up_to_date
    enriched["eol"] = eol_out
    enriched["feeds"] = [s.model_dump() for s in sync_states]
    return enriched, sync_states
