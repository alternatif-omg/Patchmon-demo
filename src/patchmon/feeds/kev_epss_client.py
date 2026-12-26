"""CISA KEV and FIRST EPSS API client with local caching."""

from __future__ import annotations

import asyncio
import csv
import json
import re
import time
from typing import Any, Optional

from patchmon.feeds.http_client import CachedFeedFetcher
from patchmon.models import FeedSyncResult


DEFAULT_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
DEFAULT_POC_GITHUB_BASE = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master"
DEFAULT_EXPLOITDB_CSV_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
_ANY_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


class KevEpssClient:
    """Fetches CISA KEV catalog and FIRST EPSS scores with local disk cache."""

    def __init__(
        self,
        fetcher: CachedFeedFetcher,
        epss_url: str,
        kev_url: str = DEFAULT_KEV_URL,
    ) -> None:
        self.fetcher = fetcher
        self.epss_url = epss_url
        self.kev_url = kev_url or DEFAULT_KEV_URL

    async def fetch_kev_map(
        self, force: bool = False
    ) -> tuple[dict[str, dict[str, Any]], FeedSyncResult]:
        """Download or load cached CISA KEV JSON indexed by CVE ID."""
        cache_path, sync_res = await self.fetcher.fetch_to_file(
            feed_name="cisa_kev",
            url=self.kev_url,
            cache_filename="cisa_kev.json",
            force=force,
            fallback_urls=[KEV_MIRROR_URL] if self.kev_url != KEV_MIRROR_URL else None,
        )
        kev_map: dict[str, dict[str, Any]] = {}
        if cache_path and cache_path.exists():
            try:
                raw = json.loads(cache_path.read_text(encoding="utf-8"))
                for row in raw.get("vulnerabilities") or []:
                    cid = str(row.get("cveID") or "").strip().upper()
                    if cid:
                        kev_map[cid] = {
                            "date_added": row.get("dateAdded"),
                            "due_date": row.get("dueDate"),
                            "required_action": row.get("requiredAction"),
                        }
                sync_res.records_count = len(kev_map)
            except Exception as exc:
                sync_res.last_status = "error"
                sync_res.error_message = str(exc)[:220]
        return kev_map, sync_res

    def _load_epss_cache(self) -> dict[str, dict[str, Any]]:
        cache_file = self.fetcher.cache_dir / "epss_cache.json"
        if not cache_file.exists():
            return {}
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_epss_cache(self, cache: dict[str, dict[str, Any]]) -> None:
        cache_file = self.fetcher.cache_dir / "epss_cache.json"
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache), encoding="utf-8")
        tmp.replace(cache_file)

    async def fetch_epss_scores(
        self, cve_ids: list[str], force: bool = False
    ) -> tuple[dict[str, tuple[float, float]], FeedSyncResult]:
        canonical = sorted({c.upper() for c in cve_ids if CVE_RE.match(c)})
        if not canonical:
            return {}, FeedSyncResult(feed_name="epss", source_url=self.epss_url, last_status="ok", records_count=0)

        cache = self._load_epss_cache()
        now = time.time()
        ttl = self.fetcher.refresh_interval_seconds
        scores: dict[str, tuple[float, float]] = {}
        missing: list[str] = []

        for cid in canonical:
            entry = cache.get(cid)
            if (
                not force
                and isinstance(entry, dict)
                and entry.get("epss") is not None
                and (now - float(entry.get("ts") or 0)) < ttl
            ):
                scores[cid] = (float(entry["epss"]), float(entry.get("percentile") or 0.0))
            else:
                missing.append(cid)

        if not missing:
            return scores, FeedSyncResult(
                feed_name="epss", source_url=self.epss_url, last_status="cached", records_count=len(scores)
            )

        try:
            async with self.fetcher.build_client() as client:
                for start in range(0, len(missing), 100):
                    chunk = missing[start: start + 100]
                    resp = await client.get(self.epss_url, params={"cve": ",".join(chunk)})
                    resp.raise_for_status()
                    for row in (resp.json() or {}).get("data") or []:
                        cid = str(row.get("cve") or "").upper()
                        if cid and row.get("epss") is not None:
                            epss_val = float(row["epss"])
                            pct_val = float(row.get("percentile") or 0.0)
                            scores[cid] = (epss_val, pct_val)
                            cache[cid] = {"epss": epss_val, "percentile": pct_val, "ts": now}
            self._save_epss_cache(cache)
            return scores, FeedSyncResult(
                feed_name="epss", source_url=self.epss_url, last_status="ok", records_count=len(scores)
            )
        except Exception as exc:
            # Graceful fallback to any previously cached EPSS scores (even if expired)
            for cid in missing:
                entry = cache.get(cid)
                if isinstance(entry, dict) and entry.get("epss") is not None:
                    scores[cid] = (float(entry["epss"]), float(entry.get("percentile") or 0.0))
            return scores, FeedSyncResult(
                feed_name="epss",
                source_url=self.epss_url,
                last_status="cached" if scores else "error",
                records_count=len(scores),
                error_message=str(exc),
            )

    def _load_json_cache(self, filename: str) -> dict[str, Any]:
        cache_file = self.fetcher.cache_dir / filename
        if not cache_file.exists():
            return {}
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_json_cache(self, filename: str, cache: dict[str, Any]) -> None:
        cache_file = self.fetcher.cache_dir / filename
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache), encoding="utf-8")
        tmp.replace(cache_file)

    async def _fetch_exploitdb_index(self, force: bool = False) -> dict[str, list[dict[str, str]]]:
        """Build cached CVE -> Exploit-DB URL list from official Exploit-DB CSV mirror."""
        path, _ = await self.fetcher.fetch_to_file(
            feed_name="exploitdb",
            url=DEFAULT_EXPLOITDB_CSV_URL,
            cache_filename="exploitdb_exploits.csv",
            force=force,
        )
        index: dict[str, list[dict[str, str]]] = {}
        if not path or not path.exists():
            return index
        try:
            with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    eid = str(row.get("id") or "").strip()
                    codes = str(row.get("codes") or "")
                    if not eid or "CVE-" not in codes.upper():
                        continue
                    url = f"https://www.exploit-db.com/exploits/{eid}"
                    for cve in _ANY_CVE_RE.findall(codes):
                        cid = cve.upper()
                        lst = index.setdefault(cid, [])
                        if len(lst) < 2 and all(x["url"] != url for x in lst):
                            lst.append({"label": f"Exploit-DB #{eid}", "type": "poc", "url": url})
        except Exception:
            return {}
        return index

    async def fetch_poc_map(
        self, cve_ids: list[str], force: bool = False
    ) -> tuple[dict[str, list[dict[str, str]]], FeedSyncResult]:
        """Lookup public PoC links from nomi-sec/PoC-in-GitHub and Exploit-DB (distinct from CISA KEV)."""
        canonical = list(dict.fromkeys(c.upper() for c in cve_ids if CVE_RE.match(c)))
        if not canonical:
            return {}, FeedSyncResult(feed_name="poc_github", source_url=DEFAULT_POC_GITHUB_BASE, last_status="ok", records_count=0)

        edb_index = await self._fetch_exploitdb_index(force=force)
        cache = self._load_json_cache("poc_github_cache.json")
        now = time.time()
        ttl = self.fetcher.refresh_interval_seconds
        poc_map: dict[str, list[dict[str, str]]] = {}
        missing: list[str] = []

        for cid in canonical:
            entry = cache.get(cid)
            if not force and isinstance(entry, dict) and (now - float(entry.get("ts") or 0)) < ttl:
                links = list(entry.get("links") or [])
                if links:
                    poc_map[cid] = links
            else:
                missing.append(cid)

        if missing:
            sem = asyncio.Semaphore(12)

            async def _probe(client: Any, cid: str) -> None:
                year = cid.split("-")[1]
                url = f"{DEFAULT_POC_GITHUB_BASE}/{year}/{cid}.json"
                async with sem:
                    try:
                        resp = await client.get(url)
                        if resp.status_code == 200:
                            rows = resp.json()
                            if isinstance(rows, list):
                                rows.sort(key=lambda r: int(r.get("stargazers_count") or 0), reverse=True)
                                links = []
                                seen_u: set[str] = set()
                                for r in rows:
                                    u = str(r.get("html_url") or "").strip()
                                    name = str(r.get("full_name") or "").strip()
                                    if u and u not in seen_u:
                                        seen_u.add(u)
                                        links.append({"label": f"PoC GitHub ({name})" if name else "PoC GitHub", "type": "poc", "url": u})
                                    if len(links) >= 3:
                                        break
                                cache[cid] = {"links": links, "ts": now}
                                if links:
                                    poc_map[cid] = links
                                return
                        if resp.status_code == 404:
                            cache[cid] = {"links": [], "ts": now}
                    except Exception:
                        old = cache.get(cid)
                        if isinstance(old, dict) and old.get("links"):
                            poc_map[cid] = list(old["links"])

            try:
                async with self.fetcher.build_client() as client:
                    await asyncio.gather(*[_probe(client, cid) for cid in missing[:300]])
                self._save_json_cache("poc_github_cache.json", cache)
            except Exception:
                pass

        for cid in canonical:
            edb_links = edb_index.get(cid) or []
            if edb_links:
                existing = poc_map.setdefault(cid, [])
                seen_u = {x["url"] for x in existing}
                for item in edb_links:
                    if item["url"] not in seen_u:
                        existing.append(item)

        return poc_map, FeedSyncResult(
            feed_name="poc_github",
            source_url=DEFAULT_POC_GITHUB_BASE,
            last_status="ok",
            records_count=len(poc_map),
        )
