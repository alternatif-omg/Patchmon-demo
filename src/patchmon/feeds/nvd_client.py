"""NVD (NIST) API v2.0 lazy enrichment client."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any, Optional

from patchmon.feeds.http_client import CachedFeedFetcher
from patchmon.models import FeedSyncResult


def _extract_nvd_cve_fields(cve: dict[str, Any]) -> Optional[dict[str, Any]]:
    cve_id = cve.get("id")
    if not cve_id:
        return None
    desc = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break

    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    cvss_vector: Optional[str] = None
    severity = "UNKNOWN"
    metrics = cve.get("metrics") or {}
    for metric_key, ver_label in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(metric_key) or []
        if entries:
            primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            cdata = primary.get("cvssData") or {}
            cvss_score = cdata.get("baseScore")
            cvss_version = ver_label
            cvss_vector = cdata.get("vectorString")
            sev = str(cdata.get("baseSeverity") or primary.get("baseSeverity") or "").upper()
            if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                severity = sev
            break

    cwes: list[str] = []
    for w in cve.get("weaknesses") or []:
        for wd in w.get("description") or []:
            val = wd.get("value", "")
            if val.startswith("CWE-"):
                cwes.append(val)

    refs = []
    for r in (cve.get("references") or [])[:8]:
        if r.get("url"):
            refs.append({"label": "NVD Reference", "type": "reference", "url": r["url"]})

    return {
        "vuln_id": cve_id,
        "description": desc,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "cvss_vector": cvss_vector,
        "cwe_ids": sorted(set(cwes)),
        "published_at": cve.get("published"),
        "modified_at": cve.get("lastModified"),
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "cve_org_url": f"https://www.cve.org/CVERecord?id={cve_id}",
        "references": refs,
    }


def parse_nvd_cve_item(nvd_json: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Extract CVSS, severity, CWEs, description, and references from NVD API 2.0 JSON."""
    vulns = nvd_json.get("vulnerabilities") or []
    if not vulns:
        return None
    return _extract_nvd_cve_fields((vulns[0] or {}).get("cve") or {})


def parse_nvd_cpe_cves(nvd_json: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract list of parsed CVEs from an NVD API 2.0 cpeName response."""
    out: list[dict[str, Any]] = []
    for item in nvd_json.get("vulnerabilities") or []:
        parsed = _extract_nvd_cve_fields((item or {}).get("cve") or {})
        if parsed:
            out.append(parsed)
    return out


class NvdClient:
    """Lazy-enriches matched CVEs via NVD API 2.0 with local 24-hour disk cache."""

    def __init__(self, fetcher: CachedFeedFetcher, api_base_url: str, api_key: str = "") -> None:
        self.fetcher = fetcher
        self.api_base_url = api_base_url.rstrip("/")
        self.api_key = api_key.strip()
        self.cache_dir = Path(fetcher.cache_dir) / "nvd"
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    async def enrich_cves(
        self, cve_ids: list[str], max_remote_fetches: int = 25
    ) -> tuple[dict[str, dict[str, Any]], FeedSyncResult]:
        """Return cached or freshly fetched NVD metadata for canonical CVE IDs."""
        canonical_cves = sorted({c for c in cve_ids if re.match(r"^CVE-\d{4}-\d+$", c)})
        results: dict[str, dict[str, Any]] = {}
        to_fetch: list[str] = []
        now = time.time()

        for cve_id in canonical_cves:
            cfile = self.cache_dir / f"{cve_id}.json"
            if cfile.exists() and (now - cfile.stat().st_mtime) < 24 * 3600:
                try:
                    parsed = json.loads(cfile.read_text(encoding="utf-8"))
                    if parsed:
                        results[cve_id] = parsed
                        continue
                except Exception:
                    pass
            to_fetch.append(cve_id)

        if not to_fetch:
            return results, FeedSyncResult(
                feed_name="nvd", source_url=self.api_base_url, last_status="cached", records_count=len(results)
            )

        # Respect NVD rate limits (slower without API key)
        batch = to_fetch[:max_remote_fetches]
        delay = 0.7 if self.api_key else 1.5
        headers = {"apiKey": self.api_key} if self.api_key else {}
        fetched_count = 0
        last_error: Optional[str] = None

        async with self.fetcher.build_client() as client:
            for cve_id in batch:
                try:
                    resp = await client.get(
                        self.api_base_url, params={"cveId": cve_id}, headers=headers
                    )
                    if resp.status_code == 403 or resp.status_code == 429:
                        last_error = f"NVD rate limit HTTP {resp.status_code}"
                        break
                    resp.raise_for_status()
                    parsed = parse_nvd_cve_item(resp.json())
                    if parsed:
                        results[cve_id] = parsed
                        (self.cache_dir / f"{cve_id}.json").write_text(
                            json.dumps(parsed), encoding="utf-8"
                        )
                        fetched_count += 1
                except Exception as exc:
                    last_error = str(exc)
                await asyncio.sleep(delay)

        status = "ok" if not last_error else ("partial" if fetched_count > 0 or results else "error")
        return results, FeedSyncResult(
            feed_name="nvd",
            source_url=self.api_base_url,
            last_status=status,
            records_count=len(results),
            error_message=last_error,
        )

    async def fetch_cves_for_cpe(self, cpe_name: str, max_results: int = 20) -> list[dict[str, Any]]:
        """Query NVD API 2.0 by exact CPE 2.3 string with 24-hour disk cache."""
        key = hashlib.sha256(cpe_name.encode("utf-8")).hexdigest()[:16]
        cfile = self.cache_dir / f"cpe_{key}.json"
        now = time.time()
        if cfile.exists() and (now - cfile.stat().st_mtime) < 24 * 3600:
            try:
                cached = json.loads(cfile.read_text(encoding="utf-8"))
                if isinstance(cached, list):
                    return cached
            except Exception:
                pass

        headers = {"apiKey": self.api_key} if self.api_key else {}
        try:
            async with self.fetcher.build_client() as client:
                resp = await client.get(
                    self.api_base_url,
                    params={"cpeName": cpe_name, "resultsPerPage": max_results},
                    headers=headers,
                )
                if resp.status_code >= 400:
                    return []
                parsed = parse_nvd_cpe_cves(resp.json())
                cfile.write_text(json.dumps(parsed), encoding="utf-8")
                return parsed
        except Exception:
            return []
