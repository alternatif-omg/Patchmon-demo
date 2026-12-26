"""Debian Security Tracker JSON client and parser."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from patchmon.feeds.http_client import CachedFeedFetcher
from patchmon.models import FeedSyncResult


DEBIAN_CODENAME_BY_MAJOR: dict[str, str] = {
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
    "14": "forky",
}


def debian_codename_from_ecosystem(ecosystem: str) -> Optional[str]:
    """Map 'Debian:12' -> 'bookworm', returning None for non-Debian or unversioned strings."""
    parts = (ecosystem or "").split(":", 1)
    if len(parts) != 2 or parts[0].strip().lower() != "debian":
        return None
    major = parts[1].strip().split(".", 1)[0]
    return DEBIAN_CODENAME_BY_MAJOR.get(major)


def _map_debian_urgency(urgency: str) -> str:
    u = (urgency or "").lower()
    if "critical" in u:
        return "CRITICAL"
    if "high" in u:
        return "HIGH"
    if "medium" in u:
        return "MEDIUM"
    if "low" in u or "unimportant" in u:
        return "LOW"
    return "UNKNOWN"


def parse_debian_tracker_for_packages(
    raw_data: dict[str, Any],
    release_codename: str,
    target_source_packages: set[str],
) -> dict[str, list[dict[str, Any]]]:
    """Extract CVE entries from Debian Security Tracker JSON for installed source packages."""
    matches: dict[str, list[dict[str, Any]]] = {}
    codename = release_codename.lower()

    for src_pkg in target_source_packages:
        pkg_cves = raw_data.get(src_pkg)
        if not isinstance(pkg_cves, dict):
            continue
        entries: list[dict[str, Any]] = []
        for cve_id, info in pkg_cves.items():
            if not isinstance(info, dict):
                continue
            releases = info.get("releases") or {}
            rel_info = releases.get(codename)
            if not isinstance(rel_info, dict):
                continue

            status = str(rel_info.get("status") or "").lower()
            fixed_version = rel_info.get("fixed_version")
            nodsa = rel_info.get("nodsa")
            nodsa_reason = rel_info.get("nodsa_reason")
            urgency = str(rel_info.get("urgency") or "")

            entries.append(
                {
                    "vuln_id": cve_id,
                    "source_package": src_pkg,
                    "description": info.get("description") or "",
                    "status": status,  # 'resolved', 'open', 'undetermined'
                    "fixed_version": str(fixed_version) if fixed_version else None,
                    "nodsa": nodsa,
                    "nodsa_reason": nodsa_reason,
                    "severity": _map_debian_urgency(urgency),
                    "urgency_raw": urgency,
                    "debianbug": info.get("debianbug"),
                    "vendor_url": f"https://security-tracker.debian.org/tracker/{cve_id}",
                }
            )
        if entries:
            matches[src_pkg] = entries
    return matches


class DebianTrackerFeed:
    """Syncs and queries Debian Security Tracker JSON snapshot."""

    def __init__(self, fetcher: CachedFeedFetcher, tracker_url: str) -> None:
        self.fetcher = fetcher
        self.tracker_url = tracker_url

    async def sync(self, force: bool = False) -> tuple[Optional[Path], FeedSyncResult]:
        return await self.fetcher.fetch_to_file(
            feed_name="debian_tracker",
            url=self.tracker_url,
            cache_filename="debian_security_tracker.json",
            force=force,
        )

    def lookup_packages(
        self,
        cache_path: Path,
        release_codename: str,
        source_packages: set[str],
    ) -> tuple[dict[str, list[dict[str, Any]]], int]:
        raw_data = json.loads(cache_path.read_text(encoding="utf-8", errors="replace"))
        total_pkgs = len(raw_data) if isinstance(raw_data, dict) else 0
        parsed = parse_debian_tracker_for_packages(raw_data, release_codename, source_packages)
        return parsed, total_pkgs
