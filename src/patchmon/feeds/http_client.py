"""Shared async HTTP client with ETag / Last-Modified local caching."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Optional

import httpx

from patchmon import __version__
from patchmon.models import FeedSyncResult


class CachedFeedFetcher:
    """Downloads and caches external feeds using HTTP conditional requests."""

    def __init__(
        self,
        cache_dir: str | Path,
        timeout_seconds: int = 30,
        proxy_url: Optional[str] = None,
        refresh_interval_hours: int = 6,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout_seconds = timeout_seconds
        self.proxy_url = proxy_url
        self.refresh_interval_seconds = max(refresh_interval_hours, 1) * 3600

    def _client_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(self.timeout_seconds),
            "follow_redirects": True,
            "headers": {"User-Agent": f"patchmon/{__version__} (Linux Security Monitor)"},
        }
        if self.proxy_url:
            kwargs["proxies"] = self.proxy_url
        return kwargs

    def build_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(**self._client_kwargs())

    def _meta_path(self, cache_file: Path) -> Path:
        return cache_file.with_suffix(cache_file.suffix + ".meta.json")

    def read_meta(self, cache_file: Path) -> dict[str, Any]:
        meta_file = self._meta_path(cache_file)
        if not meta_file.exists():
            return {}
        try:
            return json.loads(meta_file.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def write_meta(self, cache_file: Path, meta: dict[str, Any]) -> None:
        meta_file = self._meta_path(cache_file)
        meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    def is_fresh(self, cache_file: Path, max_age_seconds: Optional[int] = None) -> bool:
        if not cache_file.exists():
            return False
        meta = self.read_meta(cache_file)
        fetched_at = float(meta.get("fetched_epoch", 0))
        ttl = max_age_seconds if max_age_seconds is not None else self.refresh_interval_seconds
        return (time.time() - fetched_at) < ttl

    async def fetch_to_file(
        self,
        feed_name: str,
        url: str,
        cache_filename: str,
        force: bool = False,
        max_age_seconds: Optional[int] = None,
        fallback_urls: Optional[list[str]] = None,
    ) -> tuple[Optional[Path], FeedSyncResult]:
        """Download URL to cache_dir with ETag/If-Modified-Since and graceful cache fallback."""
        cache_file = self.cache_dir / cache_filename
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        meta = self.read_meta(cache_file)

        if not force and self.is_fresh(cache_file, max_age_seconds=max_age_seconds):
            return cache_file, FeedSyncResult(
                feed_name=feed_name,
                source_url=url,
                etag=meta.get("etag"),
                last_modified=meta.get("last_modified"),
                last_status="cached",
            )

        urls_to_try = [url, *(fallback_urls or [])]
        last_error = ""

        async with self.build_client() as client:
            for candidate_url in urls_to_try:
                headers: dict[str, str] = {}
                if not force and cache_file.exists():
                    if meta.get("etag"):
                        headers["If-None-Match"] = meta["etag"]
                    if meta.get("last_modified"):
                        headers["If-Modified-Since"] = meta["last_modified"]
                try:
                    resp = await client.get(candidate_url, headers=headers)
                    if resp.status_code == 304 and cache_file.exists():
                        meta["fetched_epoch"] = time.time()
                        self.write_meta(cache_file, meta)
                        return cache_file, FeedSyncResult(
                            feed_name=feed_name,
                            source_url=candidate_url,
                            etag=meta.get("etag"),
                            last_modified=meta.get("last_modified"),
                            last_status="not_modified",
                        )
                    resp.raise_for_status()
                    tmp_file = cache_file.with_suffix(cache_file.suffix + ".tmp")
                    tmp_file.write_bytes(resp.content)
                    tmp_file.replace(cache_file)

                    new_meta = {
                        "etag": resp.headers.get("ETag"),
                        "last_modified": resp.headers.get("Last-Modified"),
                        "fetched_epoch": time.time(),
                        "source_url": candidate_url,
                    }
                    self.write_meta(cache_file, new_meta)
                    return cache_file, FeedSyncResult(
                        feed_name=feed_name,
                        source_url=candidate_url,
                        etag=new_meta["etag"],
                        last_modified=new_meta["last_modified"],
                        last_status="ok",
                    )
                except Exception as exc:
                    last_error = f"{candidate_url}: {exc}"

        if cache_file.exists():
            return cache_file, FeedSyncResult(
                feed_name=feed_name,
                source_url=url,
                etag=meta.get("etag"),
                last_modified=meta.get("last_modified"),
                last_status="stale_cache",
                error_message=last_error,
            )

        return None, FeedSyncResult(
            feed_name=feed_name,
            source_url=url,
            last_status="error",
            error_message=last_error,
        )
