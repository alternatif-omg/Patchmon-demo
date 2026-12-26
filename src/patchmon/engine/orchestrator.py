"""Main scan pipeline orchestrator."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any, Callable, Optional

from patchmon.collectors import (
    DpkgDistroAdapter,
    RpmDistroAdapter,
    build_server_topology,
    collect_docker_inventory,
    collect_kernel_and_reboot,
    collect_language_packages,
    collect_os_info,
    collect_runtimes,
    discover_proxy_sites_and_paths,
)
from patchmon.config import PatchmonConfig
from patchmon.db import DatabaseManager, PatchmonRepository, utc_now_iso
from patchmon.engine.diff import DiffSummary, apply_scan_diff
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
from patchmon.feeds.ubuntu_tracker import merge_usn_fixes_into_oval
from patchmon.feeds.eol_client import OS_EOL_SLUGS, evaluate_eol_for_product
from patchmon.models import EolRecord, FindingItem, PackageCategory, PackageItem, PatchStatus


ProgressCallback = Callable[[str, int, str], None]
logger = logging.getLogger(__name__)


class ScanOrchestrator:
    """Executes end-to-end inventory, feed sync, CVE matching, diff, and alert evaluation."""

    def __init__(self, config: PatchmonConfig, db: DatabaseManager) -> None:
        self.config = config
        self.db = db

    def _emit(self, cb: Optional[ProgressCallback], stage: str, pct: int, msg: str) -> None:
        if cb:
            cb(stage, pct, msg)

    async def run_scan(
        self,
        trigger_type: str = "manual",
        offline: bool = False,
        force_sync_feeds: bool = False,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> tuple[int, dict[str, int], DiffSummary]:
        started_ms = time.monotonic()

        with self.db.connect() as conn:
            repo = PatchmonRepository(conn)
            running_id = repo.has_running_scan()
            if running_id is not None:
                raise RuntimeError(f"Scan #{running_id} sedang berjalan.")
            scan_id = repo.create_scan(trigger_type=trigger_type)
            prev_reboot_since = repo.get_last_reboot_since()
            prev_scan = repo.get_previous_completed_scan(scan_id)
            prev_findings_map = repo.get_findings_for_diff(prev_scan["id"]) if prev_scan else {}

        try:
            # 1. Collectors
            self._emit(progress_cb, "collect", 10, "Mengumpulkan informasi OS, kernel, dan status reboot...")
            host_root = self.config.scanner.host_root
            os_info = collect_os_info(host_root=host_root)
            os_id = str(os_info["os_id"]).lower()
            ecosystem = str(os_info["ecosystem"])

            distro_adapter = None
            if self.config.scanner.enable_os_packages:
                if os_id in {"debian", "ubuntu"}:
                    distro_adapter = DpkgDistroAdapter(ecosystem, host_root=host_root)
                elif os_id in {"rhel", "rocky", "almalinux", "centos"}:
                    distro_adapter = RpmDistroAdapter(ecosystem, host_root=host_root)

            snapshot = collect_kernel_and_reboot(
                os_info=os_info,
                distro_adapter=distro_adapter,
                previous_reboot_since=prev_reboot_since,
                host_root=host_root,
            )

            all_packages: list[PackageItem] = []
            if distro_adapter:
                self._emit(progress_cb, "collect", 22, "Menginventarisasi paket OS...")
                all_packages.extend(distro_adapter.collect_packages())

            docker_containers: list[dict[str, Any]] = []
            if self.config.scanner.enable_docker:
                self._emit(progress_cb, "collect", 28, "Memeriksa Docker images & container project...")
                docker_items, docker_containers = collect_docker_inventory()
                all_packages.extend(docker_items)

            proxy_sites, extra_scan_paths = discover_proxy_sites_and_paths(
                host_root=host_root,
                docker_containers=docker_containers,
            )

            if self.config.scanner.enable_runtimes:
                self._emit(progress_cb, "collect", 36, "Mendeteksi runtime dan paket bahasa (pip/npm/composer/go)...")
                os_pkgs_only = [p for p in all_packages if p.category == PackageCategory.OS]
                docker_imgs_only = [p for p in all_packages if p.category == PackageCategory.DOCKER_IMAGE]
                all_packages.extend(collect_runtimes(host_root=host_root, os_packages=os_pkgs_only, docker_images=docker_imgs_only))
                all_packages.extend(
                    collect_language_packages(
                        project_scan_paths=self.config.scanner.project_scan_paths,
                        max_scan_depth=self.config.scanner.max_scan_depth,
                        exclude_dirs=self.config.scanner.exclude_dirs,
                        host_root=host_root,
                        extra_scan_paths=extra_scan_paths,
                    )
                )

            # Remove exact duplicate package records while preserving collector order.
            unique_packages: dict[str, PackageItem] = {}
            for package in all_packages:
                key = (package.model_dump_json(exclude_none=False))
                unique_packages.setdefault(key, package)
            all_packages = list(unique_packages.values())
            os_packages = [p for p in all_packages if p.category == PackageCategory.OS]
            host_os_packages = [p for p in os_packages if not p.location_path.startswith("docker://")]
            lang_packages = [p for p in all_packages if p.category == PackageCategory.LANG_PKG]
            runtimes = [p for p in all_packages if p.category == PackageCategory.RUNTIME]

            # 2. EOL & Authoritative Feeds
            eol_records: list[EolRecord] = []
            raw_os_matches: list[tuple[str, dict[str, list[dict[str, Any]]]]] = []
            osv_impacts_lang: dict[int, list[dict[str, Any]]] = {}
            osv_impacts_os: dict[int, list[dict[str, Any]]] = {}
            fallback_os_packages: list[PackageItem] = []
            nvd_map: dict[str, dict[str, Any]] = {}
            epss_map: dict[str, tuple[float, float]] = {}
            kev_map: dict[str, dict[str, Any]] = {}

            if not offline:
                fetcher = CachedFeedFetcher(
                    cache_dir=self.config.feeds.cache_dir,
                    timeout_seconds=self.config.feeds.http_timeout_seconds,
                    proxy_url=self.config.feeds.proxy_url,
                    refresh_interval_hours=self.config.feeds.refresh_interval_hours,
                )

                self._emit(progress_cb, "feeds", 52, "Menyinkronkan data EOL & sumber resmi...")
                eol_client = EolClient(fetcher, self.config.feeds.sources.endoflife_api_base_url)
                eol_records = await self._collect_eol(eol_client, os_info, snapshot.kernel_running, runtimes, force_sync_feeds)

                # Distro Tracker (Priority 1 for OS packages + Debian Docker containers)
                self._emit(progress_cb, "feeds", 65, "Memeriksa Security Tracker resmi distro...")
                codename = str(os_info.get("os_codename") or "").lower()
                debian_container_by_codename: dict[str, list[PackageItem]] = {}
                for p in os_packages:
                    if p.location_path.startswith("docker://"):
                        dc = debian_codename_from_ecosystem(p.ecosystem)
                        if dc:
                            debian_container_by_codename.setdefault(dc, []).append(p)
                covered_debian_container_ids: set[int] = set()

                if (os_id == "debian" and codename and host_os_packages) or debian_container_by_codename:
                    deb_feed = DebianTrackerFeed(fetcher, self.config.feeds.sources.debian_tracker_url)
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
                            raw_os_matches.append(("debian_container", (c_pkgs, matched_c)))  # type: ignore[arg-type]
                            covered_debian_container_ids.update(id(p) for p in c_pkgs)
                        deb_sync.records_count = total_rec
                    self._save_feed_state(deb_sync)
                if os_id == "ubuntu" and codename and host_os_packages:
                    ub_feed = UbuntuTrackerFeed(
                        fetcher,
                        self.config.feeds.sources.ubuntu_oval_base_url,
                        self.config.feeds.sources.ubuntu_api_base_url,
                    )
                    cache_path, ub_sync = await ub_feed.sync(codename=codename, force=force_sync_feeds)
                    if cache_path:
                        target_names = (
                            {p.name for p in host_os_packages}
                            | {p.name.split(":", 1)[0] for p in host_os_packages}
                            | {(p.source_name or p.name).split(":", 1)[0] for p in host_os_packages}
                        )
                        matched, total_defs = ub_feed.lookup_packages(
                            cache_path,
                            target_names,
                            running_kernel=snapshot.kernel_running,
                            running_arch=snapshot.arch,
                        )
                        ub_sync.records_count = total_defs
                        # Overlay Canonical USN OVAL so recently patched USNs (e.g. jq/krb5) get fixed_version
                        usn_path, usn_sync = await ub_feed.sync_usn(codename=codename, force=force_sync_feeds)
                        if usn_path:
                            try:
                                usn_fixes, usn_defs = ub_feed.lookup_usn_fixes(usn_path, target_names)
                                usn_sync.records_count = usn_defs
                                matched = merge_usn_fixes_into_oval(matched, usn_fixes)
                            except Exception as exc:
                                usn_sync.last_status = "error"
                                usn_sync.error_message = str(exc)[:220]
                        self._save_feed_state(usn_sync)
                        # Fallback to Canonical notice JSON if CDN OVAL lags behind published USNs
                        try:
                            matched = await ub_feed.enrich_missing_usn_fixes(matched, codename, target_names, max_notices=25)
                        except Exception as exc:
                            logger.debug("USN JSON fallback failed: %s", exc)
                        # Distinguish 'pending' vs true 'needed' (+ mitigation notes) for active kernel CVEs
                        try:
                            matched = await ub_feed.enrich_kernel_pending_statuses(
                                matched,
                                codename,
                                snapshot.kernel_running,
                                max_lookups=100,
                                loaded_modules=snapshot.loaded_modules,
                            )
                        except Exception as exc:
                            logger.debug("Kernel pending enrichment failed: %s", exc)
                        raw_os_matches.append(("ubuntu", matched))
                    self._save_feed_state(ub_sync)

                # OSV.dev Batch for language packages (and fallback for RPM/Alpine/other OS)
                osv_client = OsvClient(fetcher, self.config.feeds.sources.osv_api_base_url)
                if lang_packages:
                    self._emit(progress_cb, "feeds", 75, "Memeriksa CVE paket bahasa lewat OSV.dev...")
                    osv_impacts_lang, osv_sync = await osv_client.query_packages(lang_packages)
                    self._save_feed_state(osv_sync)
                if os_packages:
                    # Ubuntu/Debian hosts and Debian containers use authoritative distro trackers;
                    # Alpine containers and RPM hosts use OSV.dev as fallback.
                    has_host_tracker = any(k in {"debian", "ubuntu"} for k, _ in raw_os_matches)
                    fallback_os_packages = [
                        p for p in os_packages
                        if (p.location_path.startswith("docker://") and id(p) not in covered_debian_container_ids)
                        or os_id not in {"debian", "ubuntu"}
                        or (p in host_os_packages and not has_host_tracker)
                    ]
                    if fallback_os_packages:
                        self._emit(progress_cb, "feeds", 78, "Memeriksa paket OS/container lewat OSV.dev...")
                        osv_impacts_os, osv_sync_os = await osv_client.query_packages(fallback_os_packages)
                        self._save_feed_state(osv_sync_os)

                # Collect candidate CVE IDs for NVD & EPSS lazy enrichment
                candidate_cves: set[str] = set()
                for source_kind, pkg_map in raw_os_matches:
                    if source_kind == "debian_container":
                        _, pkg_map = pkg_map  # type: ignore[misc]
                    for entries in pkg_map.values():
                        for e in entries:
                            if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(e.get("vuln_id", "")), re.IGNORECASE):
                                candidate_cves.add(e["vuln_id"])
                for impacts in [*osv_impacts_lang.values(), *osv_impacts_os.values()]:
                    for imp in impacts:
                        if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(imp.get("vuln_id", "")), re.IGNORECASE):
                            candidate_cves.add(imp["vuln_id"])

                if candidate_cves:
                    self._emit(progress_cb, "enrich", 84, f"Memperkaya {len(candidate_cves)} CVE dengan KEV & EPSS...")
                    if self.config.feeds.enable_kev_enrichment or self.config.feeds.enable_epss_enrichment:
                        kev_epss_client = KevEpssClient(
                            fetcher,
                            self.config.feeds.sources.epss_api_url,
                            self.config.feeds.sources.cisa_kev_url,
                        )
                        if self.config.feeds.enable_kev_enrichment:
                            kev_map, kev_sync = await kev_epss_client.fetch_kev_map(force=force_sync_feeds)
                            self._save_feed_state(kev_sync)
                        if self.config.feeds.enable_epss_enrichment:
                            epss_map, epss_sync = await kev_epss_client.fetch_epss_scores(sorted(candidate_cves), force=force_sync_feeds)
                            self._save_feed_state(epss_sync)

            # 3. Matching & Diff
            self._emit(progress_cb, "match", 90, "Mengkorelasikan temuan dan membandingkan riwayat scan...")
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
                    findings.extend(
                        match_debian_findings(host_os_packages, pkg_map, os_is_eol, nvd_map, epss_map, kev_map=kev_map)
                    )
                elif source_kind == "debian_container":
                    c_pkgs, c_map = pkg_map  # type: ignore[misc]
                    findings.extend(
                        match_debian_findings(c_pkgs, c_map, False, nvd_map, epss_map, include_docker=True, kev_map=kev_map)
                    )
                elif source_kind == "ubuntu":
                    findings.extend(
                        match_ubuntu_findings(host_os_packages, pkg_map, os_is_eol, nvd_map, epss_map, kev_map=kev_map)
                    )

            if osv_impacts_os:
                findings.extend(
                    match_osv_findings(fallback_os_packages, osv_impacts_os, eol_by_slug, nvd_map, epss_map, kev_map=kev_map)
                )
            if osv_impacts_lang:
                findings.extend(
                    match_osv_findings(lang_packages, osv_impacts_lang, eol_by_slug, nvd_map, epss_map, kev_map=kev_map)
                )
            if not offline and runtimes:
                try:
                    nvd_client = NvdClient(
                        fetcher,
                        self.config.feeds.sources.nvd_api_base_url,
                        self.config.secrets.nvd_api_key,
                    )
                    findings.extend(
                        await collect_upstream_container_runtime_findings(
                            nvd_client, runtimes, os_packages, eol_by_slug, nvd_map, epss_map, kev_map=kev_map
                        )
                    )
                except Exception as exc:
                    logger.debug("Upstream container runtime CPE check failed: %s", exc)

            # Feed order puts distro trackers before OSV; retain the authoritative duplicate.
            unique_findings: dict[str, FindingItem] = {}
            for finding in findings:
                fingerprint = finding.compute_fingerprint()
                unique_findings.setdefault(fingerprint, finding)
            findings = filter_actionable_findings(
                deduplicate_container_and_bind_findings(list(unique_findings.values())),
                loaded_modules=snapshot.loaded_modules,
            )

            topology = build_server_topology(
                snapshot=snapshot,
                packages=all_packages,
                findings=findings,
                eol_records=eol_records,
                docker_containers=docker_containers,
                proxy_sites=proxy_sites,
            )
            # Re-run bind-mount dedup now that topology resolved shared app_name on host vs container lockfiles.
            findings = deduplicate_container_and_bind_findings(findings)

            if not offline and findings and self.config.feeds.enable_kev_enrichment:
                try:
                    poc_client = KevEpssClient(
                        fetcher,
                        self.config.feeds.sources.epss_api_url,
                        self.config.feeds.sources.cisa_kev_url,
                    )
                    prioritized_ids = [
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
                        prioritized_ids,
                        force=force_sync_feeds,
                    )
                    apply_poc_links(findings, poc_map)
                    self._save_feed_state(poc_sync)
                except Exception as exc:
                    logger.debug("Public PoC lookup failed: %s", exc)

            now_iso = utc_now_iso()
            diff_summary = apply_scan_diff(
                current_findings=findings,
                previous_by_fingerprint=prev_findings_map,
                now_iso=now_iso,
                has_previous_scan=prev_scan is not None,
            )

            duration_ms = int((time.monotonic() - started_ms) * 1000)
            with self.db.connect() as conn:
                repo = PatchmonRepository(conn)
                counts = repo.save_scan_results(
                    scan_id=scan_id,
                    snapshot=snapshot,
                    packages=all_packages,
                    findings=findings,
                    eol_records=eol_records,
                    duration_ms=duration_ms,
                    topology=topology,
                )
                repo.prune_previous_scans(keep_scan_id=scan_id)
                repo.purge_old_scan_details(self.config.database.retention_days)

            # 4. Optional Alert Evaluation (non-blocking, safely isolated)
            if self.config.alerts.enabled:
                self._emit(progress_cb, "alerts", 95, "Mengevaluasi aturan alert opsional...")
                try:
                    from patchmon.alerts.evaluator import AlertEvaluator

                    evaluator = AlertEvaluator(self.config, self.db)
                    await evaluator.evaluate_and_dispatch(
                        scan_id=scan_id,
                        trigger_type=trigger_type,
                        snapshot=snapshot,
                        diff_summary=diff_summary,
                        eol_records=eol_records,
                    )
                except Exception:
                    pass

            # 5. Auto-register & update primary Hub host itself in fleet overview
            if self.config.hub_mode.role == "hub":
                try:
                    from patchmon.reports.exporter import build_agent_snapshot

                    with self.db.connect() as conn:
                        repo = PatchmonRepository(conn)
                        payload = build_agent_snapshot(repo, scan_id)
                        if payload:
                            raw_host = str((payload.get("host") or {}).get("hostname") or "hub-primary").strip()
                            safe_id = re.sub(r"[^A-Za-z0-9._-]+", "-", raw_host).strip("._-") or "hub-primary"
                            if not safe_id[0].isalnum():
                                safe_id = f"hub-{safe_id}"
                            safe_id = safe_id[:64]
                            repo.upsert_local_hub_self(safe_id, f"{raw_host} (Server Utama)")
                            repo.save_hub_snapshot(safe_id, "127.0.0.1 (hub)", payload)
                except Exception:
                    pass

            # 6. Optional Hub Push (when running in agent mode)
            if self.config.hub_mode.enabled and self.config.hub_mode.hub_url:
                self._emit(progress_cb, "hub", 98, "Mengirim snapshot ke central Hub...")
                try:
                    from patchmon.hub_client import push_snapshot_to_hub

                    ok, push_error = await push_snapshot_to_hub(self.config, self.db, scan_id)
                    if not ok:
                        logger.warning("Hub push failed for scan %s: %s", scan_id, push_error)
                except Exception as exc:
                    logger.exception("Hub push failed for scan %s: %s", scan_id, exc)

            self._emit(progress_cb, "done", 100, "Scan selesai.")
            return scan_id, counts, diff_summary

        except Exception as exc:
            duration_ms = int((time.monotonic() - started_ms) * 1000)
            with self.db.connect() as conn:
                PatchmonRepository(conn).fail_scan(scan_id, str(exc), duration_ms=duration_ms)
            raise

    def _save_feed_state(self, state: Any) -> None:
        with self.db.connect() as conn:
            PatchmonRepository(conn).upsert_feed_sync_state(state)

    async def _collect_eol(
        self,
        eol_client: EolClient,
        os_info: dict[str, Any],
        kernel_running: str,
        runtimes: list[PackageItem],
        force: bool,
    ) -> list[EolRecord]:
        records: list[EolRecord] = []
        os_id = str(os_info["os_id"]).lower()
        os_slug = OS_EOL_SLUGS.get(os_id)
        if os_slug and os_info.get("os_version"):
            data, sync_res = await eol_client.fetch_product(os_slug, force=force)
            self._save_feed_state(sync_res)
            if data:
                rec = evaluate_eol_for_product(
                    "os",
                    os_slug,
                    str(os_info["os_name"]),
                    str(os_info["os_version"]),
                    data,
                )
                if rec:
                    records.append(rec)

        # Kernel EOL only applies when the distro itself is not an active LTS.
        # endoflife.date tracks upstream mainline Linux and would otherwise flag supported LTS kernels.
        os_slug_rec = next((r for r in records if r.product_type == "os"), None)
        os_supported_lts = bool(os_slug_rec and not os_slug_rec.is_eol)
        k_parts = kernel_running.split("-")[0].split(".")
        if not os_supported_lts and len(k_parts) >= 2 and k_parts[0].isdigit() and k_parts[1].isdigit():
            k_cycle = f"{k_parts[0]}.{k_parts[1]}"
            k_data, k_sync = await eol_client.fetch_product("linux", force=force)
            self._save_feed_state(k_sync)
            if k_data:
                rec = evaluate_eol_for_product("kernel", "linux", "Linux Kernel", k_cycle, k_data)
                if rec:
                    records.append(rec)

        seen_rt_cycles: set[tuple[str, str]] = set()
        for rt in runtimes:
            slug = str((rt.extra or {}).get("eol_slug") or "")
            norm_ver = str((rt.extra or {}).get("normalized_version") or rt.installed_version)
            if not slug:
                continue
            rt_data, rt_sync = await eol_client.fetch_product(slug, force=force)
            self._save_feed_state(rt_sync)
            if rt_data:
                disp_name = RUNTIME_DISPLAY_NAMES.get(rt.name.lower(), rt.name.title())
                rec = evaluate_eol_for_product("runtime", slug, disp_name, norm_ver, rt_data)
                if rec and (rec.product_slug, rec.cycle) not in seen_rt_cycles:
                    seen_rt_cycles.add((rec.product_slug, rec.cycle))
                    records.append(rec)

        return records


def run_scan_sync(
    config: PatchmonConfig,
    db: DatabaseManager,
    trigger_type: str = "cli",
    offline: bool = False,
    force_sync_feeds: bool = False,
) -> tuple[int, dict[str, int], DiffSummary]:
    return asyncio.run(
        ScanOrchestrator(config, db).run_scan(
            trigger_type=trigger_type,
            offline=offline,
            force_sync_feeds=force_sync_feeds,
        )
    )
