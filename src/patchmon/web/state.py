"""Background scan execution state and SSE event broadcasting."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Optional

from patchmon.config import PatchmonConfig
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.engine.orchestrator import ScanOrchestrator


class ScanTaskManager:
    """Tracks active scan progress for UI Server-Sent Events (SSE)."""

    def __init__(self, config: PatchmonConfig, db: DatabaseManager) -> None:
        self.config = config
        self.db = db
        self.active_task: Optional[asyncio.Task] = None
        self.latest_progress: dict[str, Any] = {"stage": "idle", "percent": 0, "message": "Siap"}
        self.active_scan_id: Optional[int] = None

    def is_running(self) -> bool:
        return self.active_task is not None and not self.active_task.done()

    def trigger_scan(self, sync_feeds_first: bool = False) -> int:
        if self.is_running():
            raise RuntimeError("Scan sedang berjalan.")
        with self.db.connect() as conn:
            running = PatchmonRepository(conn).has_running_scan()
            if running is not None:
                raise RuntimeError(f"Scan #{running} sedang berjalan.")

        self.latest_progress = {"stage": "starting", "percent": 2, "message": "Memulai scan..."}

        async def _runner() -> None:
            orch = ScanOrchestrator(self.config, self.db)

            def _cb(stage: str, pct: int, msg: str) -> None:
                self.latest_progress = {"stage": stage, "percent": pct, "message": msg}

            try:
                scan_id, _, _ = await orch.run_scan(
                    trigger_type="manual",
                    force_sync_feeds=sync_feeds_first,
                    progress_cb=_cb,
                )
                self.active_scan_id = scan_id
                self.latest_progress = {"stage": "done", "percent": 100, "message": f"Scan #{scan_id} selesai."}
            except Exception as exc:
                self.latest_progress = {"stage": "error", "percent": 100, "message": f"Scan gagal: {exc}"}

        self.active_task = asyncio.create_task(_runner())
        return self.active_scan_id or 0

    def get_status_json(self) -> str:
        return json.dumps({**self.latest_progress, "running": self.is_running()})
