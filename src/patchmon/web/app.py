"""FastAPI application factory with security headers and background alert-queue flusher."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Optional
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles

from patchmon import __version__
from patchmon.alerts.evaluator import AlertEvaluator
from patchmon.config import PatchmonConfig, hydrate_secrets_from_db
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.reports.exporter import ReportExporter
from patchmon.web.auth import LoginRateLimiter
from patchmon.web.routes_api import ingest_router, router as api_router
from patchmon.web.routes_ui import router as ui_router
from patchmon.web.state import ScanTaskManager


STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(config: PatchmonConfig, db: Optional[DatabaseManager] = None) -> FastAPI:
    db_mgr = db or DatabaseManager(config.database.path)
    db_mgr.init_db()
    hydrate_secrets_from_db(config, db_mgr)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stop_event = asyncio.Event()

        async def _alert_flush_loop() -> None:
            while not stop_event.is_set():
                try:
                    if config.alerts.enabled:
                        await AlertEvaluator(config, db_mgr).flush_due_queue()
                    if config.reports.weekly_email_enabled and config.alerts.email.enabled:
                        try:
                            tz = ZoneInfo(config.alerts.schedule.timezone or "Asia/Jakarta")
                        except Exception:
                            tz = ZoneInfo("Asia/Jakarta")
                        now_local = datetime.now(tz)
                        today_s = now_local.strftime("%Y-%m-%d")
                        wday_ok = now_local.strftime("%a").lower() == str(config.reports.weekly_day or "Mon").strip()[:3].lower()
                        time_ok = now_local.strftime("%H:%M") >= str(config.reports.weekly_time or "07:00").strip()
                        if wday_ok and time_ok:
                            with db_mgr.connect() as conn:
                                last_sent = str(PatchmonRepository(conn).get_setting("last_weekly_report_date", "") or "")
                            if last_sent != today_s:
                                ok, _ = await ReportExporter(db_mgr).send_weekly_email(config)
                                if ok:
                                    with db_mgr.connect() as conn:
                                        PatchmonRepository(conn).set_setting("last_weekly_report_date", today_s)
                except Exception:
                    pass
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=60.0)
                except asyncio.TimeoutError:
                    continue

        flusher_task = asyncio.create_task(_alert_flush_loop())
        try:
            yield
        finally:
            stop_event.set()
            flusher_task.cancel()
            try:
                await flusher_task
            except asyncio.CancelledError:
                pass

    app = FastAPI(
        title="patchmon — Server Patch & CVE Monitor",
        version=__version__,
        docs_url="/api/v1/docs",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.config = config
    app.state.db = db_mgr
    app.state.rate_limiter = LoginRateLimiter(config.server.login_rate_limit_per_min)
    app.state.scan_mgr = ScanTaskManager(config, db_mgr)

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none';"
        )
        if not request.url.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(ingest_router)
    app.include_router(api_router)
    app.include_router(ui_router)
    return app


def create_ingest_app(config: PatchmonConfig, db: Optional[DatabaseManager] = None) -> FastAPI:
    """Minimal isolated ASGI app exposing ONLY /api/v1/hub/ingest and /api/v1/health for VPN/LAN agents."""
    db_mgr = db or DatabaseManager(config.database.path)
    db_mgr.init_db()
    hydrate_secrets_from_db(config, db_mgr)

    app = FastAPI(
        title="patchmon Hub Ingest",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.config = config
    app.state.db = db_mgr

    @app.middleware("http")
    async def ingest_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    app.include_router(ingest_router)
    return app
