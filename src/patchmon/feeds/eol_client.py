"""endoflife.date API v1 client and cycle matcher."""

from __future__ import annotations

import json
from datetime import date, datetime
from typing import Any, Optional

from patchmon.feeds.http_client import CachedFeedFetcher
from patchmon.models import EolRecord, FeedSyncResult


OS_EOL_SLUGS: dict[str, str] = {
    "ubuntu": "ubuntu",
    "debian": "debian",
    "rocky": "rocky-linux",
    "almalinux": "almalinux",
    "rhel": "rhel",
    "centos": "centos",
}


def _match_cycle(installed_version: str, releases: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Find best matching release cycle from endoflife.date releases list."""
    v = installed_version.strip().lstrip("v")
    parts = v.split(".")
    candidates = [v]
    if len(parts) >= 2:
        candidates.append(f"{parts[0]}.{parts[1]}")
    if parts and parts[0]:
        candidates.append(parts[0])

    by_name = {str(r.get("name") or "").lower(): r for r in releases}
    for cand in candidates:
        if cand.lower() in by_name:
            return by_name[cand.lower()]
    return None


def evaluate_eol_for_product(
    product_type: str,
    product_slug: str,
    display_label: str,
    installed_version: str,
    product_json: dict[str, Any],
    warning_days: int = 90,
    today: Optional[date] = None,
) -> Optional[EolRecord]:
    """Evaluate EOL status from an endoflife.date API v1 product JSON payload."""
    today = today or date.today()
    result = product_json.get("result") or {}
    releases = result.get("releases") or []
    if not releases:
        return None

    rel = _match_cycle(installed_version, releases)
    if not rel:
        return None

    cycle = str(rel.get("name") or installed_version)
    eol_from = rel.get("eolFrom")
    extended_from = rel.get("eoesFrom") or rel.get("eoasFrom")
    is_eol_flag = bool(rel.get("isEol", False))
    latest_obj = rel.get("latest") or {}
    latest_in_cycle = latest_obj.get("name") if isinstance(latest_obj, dict) else None

    days_to_eol: Optional[int] = None
    if eol_from:
        try:
            eol_dt = datetime.strptime(str(eol_from), "%Y-%m-%d").date()
            days_to_eol = (eol_dt - today).days
            if days_to_eol < 0:
                is_eol_flag = True
        except ValueError:
            pass

    if is_eol_flag:
        eol_status = "eol"
    elif days_to_eol is not None and days_to_eol <= warning_days:
        eol_status = "approaching_eol"
    else:
        eol_status = "supported"

    return EolRecord(
        product_type=product_type,
        product_slug=product_slug,
        display_name=f"{display_label} {cycle}",
        installed_version=installed_version,
        cycle=cycle,
        latest_in_cycle=str(latest_in_cycle) if latest_in_cycle else None,
        eol_date=str(eol_from) if eol_from else None,
        extended_eol_date=str(extended_from) if extended_from else None,
        is_eol=is_eol_flag,
        days_to_eol=days_to_eol,
        eol_status=eol_status,
        reference_url=f"https://endoflife.date/{product_slug}",
    )


class EolClient:
    """Fetches product lifecycle data from endoflife.date API v1."""

    def __init__(self, fetcher: CachedFeedFetcher, api_base_url: str) -> None:
        self.fetcher = fetcher
        self.api_base_url = api_base_url.rstrip("/")

    async def fetch_product(self, slug: str, force: bool = False) -> tuple[Optional[dict[str, Any]], FeedSyncResult]:
        url = f"{self.api_base_url}/products/{slug}"
        cache_file, res = await self.fetcher.fetch_to_file(
            feed_name=f"endoflife_{slug}",
            url=url,
            cache_filename=f"endoflife/{slug}.json",
            force=force,
            max_age_seconds=24 * 3600,
        )
        if not cache_file or not cache_file.exists():
            return None, res
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8", errors="replace"))
            return data, res
        except Exception as exc:
            res.last_status = "error"
            res.error_message = str(exc)
            return None, res
