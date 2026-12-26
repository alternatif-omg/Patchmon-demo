"""OSV.dev API client with batch query, local cache, and unpatched CVE range detection."""

from __future__ import annotations

import asyncio
import json
import re
from functools import cmp_to_key
from pathlib import Path
from typing import Any, Optional

from patchmon.feeds.http_client import CachedFeedFetcher
from patchmon.models import FeedSyncResult, PackageItem


def _osv_ecosystem(ecosystem: str, version: str = "") -> str:
    return ecosystem


def _canonical_cve(*ids: str) -> Optional[str]:
    for vuln_id in ids:
        match = re.search(r"CVE-\d{4}-\d{4,}", vuln_id, re.IGNORECASE)
        if match:
            return match.group(0).upper()
    return None


def _normalize_pkg_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem in {"npm", "Packagist"}:
        return name.lower()
    return name


def extract_osv_package_impact(
    vuln_doc: dict[str, Any],
    ecosystem: str,
    pkg_name: str,
    installed_version: Optional[str] = None,
) -> dict[str, Any]:
    """Inspect an OSV vulnerability record to determine fixed_version vs unpatched status."""
    def compare_versions(a: str, b: str, version_ecosystem: str) -> int:
        from patchmon.engine.version_cmp import compare_versions as compare
        return compare(a, b, version_ecosystem)

    norm_target = _normalize_pkg_name(ecosystem, pkg_name)
    eco_base = ecosystem.split(":", 1)[0].lower()
    exact_os_ecosystem = ecosystem.lower().split(":", 1)[0] in {"debian", "ubuntu", "alpine", "rocky linux", "almalinux", "red hat", "rhel", "centos"}

    fixed_versions: list[str] = []
    has_unpatched_range = False
    has_matching_affected = False
    has_affected_version = False
    needs_investigation = False

    for aff in vuln_doc.get("affected") or []:
        pkg = aff.get("package") or {}
        aff_eco = str(pkg.get("ecosystem") or "")
        aff_name = str(pkg.get("name") or "")
        if exact_os_ecosystem:
            if aff_eco.lower() != ecosystem.lower():
                continue
        elif aff_eco.split(":", 1)[0].lower() != eco_base:
            continue
        if _normalize_pkg_name(ecosystem, aff_name) != norm_target:
            continue

        has_matching_affected = True
        ranges = aff.get("ranges") or []
        explicit_versions = {str(v) for v in (aff.get("versions") or [])}
        if not ranges:
            if installed_version and explicit_versions:
                if installed_version in explicit_versions:
                    has_affected_version = True
                    has_unpatched_range = True
            elif not installed_version:
                has_unpatched_range = True
            else:
                needs_investigation = True
            continue

        for rng in ranges:
            if str(rng.get("type") or "").upper() == "GIT":
                continue
            events = rng.get("events") or []
            if installed_version and not events and not explicit_versions:
                needs_investigation = True
                continue
            if not installed_version:
                fixed_in_rng = [str(ev["fixed"]) for ev in events if "fixed" in ev]
                if fixed_in_rng:
                    fixed_versions.extend(fixed_in_rng)
                elif any("introduced" in ev for ev in events):
                    has_unpatched_range = True
                continue

            in_affected_range = any(
                compare_versions(installed_version, version, ecosystem) == 0
                for version in explicit_versions
            )
            for event in events:
                if "introduced" in event:
                    introduced = str(event["introduced"])
                    try:
                        in_affected_range = introduced == "0" or compare_versions(installed_version, introduced, ecosystem) >= 0
                    except Exception:
                        in_affected_range = False
                        needs_investigation = True
                elif "fixed" in event:
                    fixed = str(event["fixed"])
                    try:
                        in_affected_range = in_affected_range and compare_versions(installed_version, fixed, ecosystem) < 0
                    except Exception:
                        in_affected_range = False
                        needs_investigation = True
                    if in_affected_range:
                        has_affected_version = True
                        fixed_versions.append(fixed)
                    has_closed_range = True
                    in_affected_range = False
                elif "last_affected" in event:
                    try:
                        in_affected_range = in_affected_range and compare_versions(installed_version, str(event["last_affected"]), ecosystem) <= 0
                    except Exception:
                        in_affected_range = False
                        needs_investigation = True
                    if in_affected_range:
                        has_affected_version = True
                        has_unpatched_range = True
                    in_affected_range = False
            if in_affected_range:
                has_affected_version = True
                has_unpatched_range = True

    osv_id = str(vuln_doc.get("id") or "")
    aliases = [str(a) for a in (vuln_doc.get("aliases") or [])]
    canonical_cve = _canonical_cve(osv_id, *aliases) or osv_id
    all_aliases = [a for a in [osv_id, *aliases] if a and a != canonical_cve and not _canonical_cve(a)]

    # Severity parsing from database_specific or severity[] CVSS vector
    severity = "UNKNOWN"
    db_spec = vuln_doc.get("database_specific") or {}
    if isinstance(db_spec.get("severity"), str):
        sev_s = db_spec["severity"].upper()
        if sev_s in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            severity = sev_s
        elif sev_s == "MODERATE":
            severity = "MEDIUM"

    cvss_vector = None
    for sev_obj in vuln_doc.get("severity") or []:
        if sev_obj.get("score"):
            cvss_vector = str(sev_obj["score"])
            break

    references = []
    for ref in vuln_doc.get("references") or []:
        url = ref.get("url")
        if url:
            references.append({"label": ref.get("type", "Reference"), "type": "reference", "url": url})

    return {
        "osv_id": osv_id,
        "vuln_id": canonical_cve,
        "aliases": all_aliases,
        "summary": vuln_doc.get("summary"),
        "description": vuln_doc.get("details"),
        "severity": severity,
        "cvss_vector": cvss_vector,
        "published_at": vuln_doc.get("published"),
        "modified_at": vuln_doc.get("modified"),
        "osv_url": f"https://osv.dev/vulnerability/{osv_id}" if osv_id else None,
        "references": references,
        "has_matching_affected": has_matching_affected,
        "is_affected_version": (has_affected_version or needs_investigation) if installed_version else has_unpatched_range or bool(fixed_versions),
        "needs_investigation": needs_investigation,
        "fixed_version": sorted(
            fixed_versions,
            key=cmp_to_key(lambda left, right: compare_versions(left, right, ecosystem)),
        )[0] if fixed_versions else None,
        "is_unpatched": has_unpatched_range,
    }


class OsvClient:
    """Client for OSV.dev `/v1/querybatch` and `/v1/vulns/{id}` with disk cache."""

    def __init__(self, fetcher: CachedFeedFetcher, api_base_url: str) -> None:
        self.fetcher = fetcher
        self.api_base_url = api_base_url.rstrip("/")
        self.vuln_cache_dir = Path(fetcher.cache_dir) / "osv_vulns"
        self.vuln_cache_dir.mkdir(parents=True, exist_ok=True)

    async def query_packages(
        self, packages: list[PackageItem], chunk_size: int = 500
    ) -> tuple[dict[int, list[dict[str, Any]]], FeedSyncResult]:
        """Batch-query OSV.dev for packages and return {pkg_index: [impact_dict, ...]}."""
        if not packages:
            return {}, FeedSyncResult(feed_name="osv", source_url=f"{self.api_base_url}/querybatch", last_status="ok", records_count=0)

        pkg_vuln_refs: dict[int, list[tuple[str, str]]] = {}
        unique_vulns: dict[str, str] = {}

        try:
            async with self.fetcher.build_client() as client:
                for start in range(0, len(packages), chunk_size):
                    batch = packages[start: start + chunk_size]
                    queries = [
                        {
                            "package": {
                                "ecosystem": _osv_ecosystem(p.ecosystem, p.installed_version),
                                "name": p.source_name or p.name,
                            },
                            "version": p.installed_version,
                        }
                        for p in batch
                    ]
                    resp = await client.post(
                        f"{self.api_base_url}/querybatch",
                        json={"queries": queries},
                    )
                    resp.raise_for_status()
                    results = (resp.json() or {}).get("results") or []
                    for offset, res in enumerate(results):
                        idx = start + offset
                        vulns = res.get("vulns") or []
                        if vulns:
                            refs = []
                            for v in vulns:
                                vid = str(v.get("id") or "")
                                mod = str(v.get("modified") or "")
                                if vid:
                                    refs.append((vid, mod))
                                    unique_vulns[vid] = mod
                            if refs:
                                pkg_vuln_refs[idx] = refs

                # Fetch full details for matched OSV IDs (concurrently bounded, using disk cache)
                vuln_docs = await self._fetch_vuln_details(client, unique_vulns)
        except Exception as exc:
            return {}, FeedSyncResult(
                feed_name="osv",
                source_url=f"{self.api_base_url}/querybatch",
                last_status="error",
                error_message=str(exc),
            )

        out: dict[int, list[dict[str, Any]]] = {}
        for idx, refs in pkg_vuln_refs.items():
            pkg = packages[idx]
            impacts: list[dict[str, Any]] = []
            for vid, _ in refs:
                doc = vuln_docs.get(vid)
                if not doc:
                    continue
                impact = extract_osv_package_impact(
                    doc, _osv_ecosystem(pkg.ecosystem, pkg.installed_version),
                    pkg.source_name or pkg.name, pkg.installed_version,
                )
                if (impact["has_matching_affected"] and impact["is_affected_version"]) or impact["needs_investigation"]:
                    impacts.append(impact)
            if impacts:
                out[idx] = impacts

        return out, FeedSyncResult(
            feed_name="osv",
            source_url=f"{self.api_base_url}/querybatch",
            last_status="ok",
            records_count=len(unique_vulns),
        )

    async def _fetch_vuln_details(
        self, client: Any, vuln_modified_map: dict[str, str]
    ) -> dict[str, dict[str, Any]]:
        docs: dict[str, dict[str, Any]] = {}
        to_fetch: list[str] = []

        for vid, expected_mod in vuln_modified_map.items():
            safe_name = re.sub(r"[^A-Za-z0-9_.\-]", "_", vid)
            cache_file = self.vuln_cache_dir / f"{safe_name}.json"
            if cache_file.exists():
                try:
                    cached = json.loads(cache_file.read_text(encoding="utf-8"))
                    if not expected_mod or cached.get("modified") == expected_mod:
                        docs[vid] = cached
                        continue
                except Exception:
                    pass
            to_fetch.append(vid)

        sem = asyncio.Semaphore(10)

        async def _get_one(vid: str) -> None:
            async with sem:
                try:
                    r = await client.get(f"{self.api_base_url}/vulns/{vid}")
                    r.raise_for_status()
                    doc = r.json()
                    docs[vid] = doc
                    safe_name = re.sub(r"[^A-Za-z0-9_.\-]", "_", vid)
                    (self.vuln_cache_dir / f"{safe_name}.json").write_text(
                        json.dumps(doc), encoding="utf-8"
                    )
                except Exception:
                    pass

        if to_fetch:
            await asyncio.gather(*(_get_one(vid) for vid in to_fetch))
        return docs
