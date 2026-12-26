"""Red Hat Security Data CSAF/VEX client (for RHEL / Rocky / AlmaLinux support)."""

from __future__ import annotations

import json
from typing import Any, Optional

from patchmon.feeds.http_client import CachedFeedFetcher


def parse_redhat_csaf_vex(csaf_doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract fixed and unpatched package statuses from a Red Hat CSAF v2 VEX document."""
    results: list[dict[str, Any]] = []
    vulns = csaf_doc.get("vulnerabilities") or []
    for v in vulns:
        cve_id = v.get("cve")
        if not cve_id:
            continue
        pstatus = v.get("product_status") or {}
        for status_key, mapped_status in (
            ("fixed", "fixed"),
            ("known_affected", "unpatched"),
            ("under_investigation", "under_investigation"),
            ("known_not_affected", "not_affected"),
        ):
            if mapped_status == "not_affected":
                continue
            for prod_id in pstatus.get(status_key, []) or []:
                results.append(
                    {
                        "vuln_id": cve_id,
                        "product_id": prod_id,
                        "status": mapped_status,
                        "vendor_url": f"https://access.redhat.com/security/cve/{cve_id}",
                    }
                )
    return results


class RedHatCsafFeed:
    """Queries Red Hat Security Data API for CSAF/VEX records."""

    def __init__(self, fetcher: CachedFeedFetcher, csaf_base_url: str) -> None:
        self.fetcher = fetcher
        self.csaf_base_url = csaf_base_url.rstrip("/")

    async def fetch_cve_vex(self, cve_id: str) -> Optional[dict[str, Any]]:
        year = cve_id.split("-")[1] if "-" in cve_id else ""
        if not year.isdigit():
            return None
        url = f"{self.csaf_base_url}/{year}/{cve_id.lower()}.json"
        cache_file, res = await self.fetcher.fetch_to_file(
            feed_name=f"redhat_vex_{cve_id}",
            url=url,
            cache_filename=f"redhat_vex/{cve_id}.json",
            max_age_seconds=24 * 3600,
        )
        if not cache_file or res.last_status == "error":
            return None
        try:
            return json.loads(cache_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return None
