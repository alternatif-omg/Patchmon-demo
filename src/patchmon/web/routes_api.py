"""REST API v1 endpoints (`/api/v1/*`)."""

from __future__ import annotations

import asyncio
import hmac
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse

from patchmon import __version__
from patchmon.alerts.email_smtp import send_email_message
from patchmon.alerts.telegram import send_telegram_message
from patchmon.alerts.templates import (
    DEFAULT_EMAIL_HTML_TEMPLATE,
    DEFAULT_TELEGRAM_HTML_TEMPLATE,
    render_notification_template,
)
from patchmon.config import PatchmonConfig, save_runtime_config_yaml
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.reports.exporter import ReportExporter, build_agent_snapshot
from patchmon.security import generate_token, hash_password, sha256_hex, verify_password
from patchmon.web.auth import (
    DEFAULT_ADMIN_USERNAME,
    SESSION_COOKIE_NAME,
    authenticate_user,
    parse_json_or_form,
    require_admin_session,
    require_api_session,
    verify_csrf,
)
from patchmon.web.dashboard_data import run_feed_diagnostics


router = APIRouter(prefix="/api/v1", tags=["api"])
ingest_router = APIRouter(prefix="/api/v1", tags=["hub-ingest"])


def _db(request: Request) -> DatabaseManager:
    return request.app.state.db


def _cfg(request: Request) -> PatchmonConfig:
    return request.app.state.config


async def _require_csrf_json(request: Request, session: dict[str, Any]) -> dict[str, Any]:
    body = await parse_json_or_form(request)
    token = request.headers.get("X-CSRF-Token") or body.get("csrf_token")
    verify_csrf(session, token)
    return body


@ingest_router.get("/health")
async def health(request: Request) -> dict[str, Any]:
    try:
        with _db(request).connect() as conn:
            conn.execute("SELECT 1").fetchone()
        return {"status": "ok", "version": __version__, "database": "ok"}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"DB error: {exc}")


# ------------------------------------------------------------------
# Authentication
# ------------------------------------------------------------------
@router.post("/auth/login")
async def api_login(request: Request, response: Response) -> dict[str, Any]:
    body = await parse_json_or_form(request)
    username = str(body.get("username") or "").strip() or DEFAULT_ADMIN_USERNAME
    password = str(body.get("password") or "")
    client_ip = request.client.host if request.client else "127.0.0.1"

    limiter = request.app.state.rate_limiter
    if not limiter.check_and_record(client_ip):
        raise HTTPException(status_code=429, detail="Terlalu banyak percobaan login. Coba lagi dalam 1 menit.")

    sess = authenticate_user(_db(request), _cfg(request), username, password, client_ip)
    if not sess:
        raise HTTPException(status_code=401, detail="Password tidak cocok.")

    limiter.reset(client_ip)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=sess["raw_token"],
        httponly=True,
        samesite="strict",
        max_age=_cfg(request).server.session_ttl_hours * 3600,
    )
    return {
        "authenticated": True,
        "username": sess["username"],
        "role": sess["role"],
        "csrf_token": sess["csrf_token"],
        "expires_at": sess["expires_at"],
    }


@router.post("/auth/logout")
async def api_logout(
    request: Request,
    response: Response,
    session: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    await _require_csrf_json(request, session)
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if raw_token:
        with _db(request).connect() as conn:
            PatchmonRepository(conn).delete_session(sha256_hex(raw_token))
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"logged_out": True}


@router.post("/auth/change-password")
async def api_change_password(
    request: Request,
    session: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    body = await _require_csrf_json(request, session)
    cur_pw = str(body.get("current_password") or "")
    new_pw = str(body.get("new_password") or "")
    if len(new_pw) < 8:
        raise HTTPException(status_code=400, detail="Password baru minimal 8 karakter.")

    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        user = repo.get_user_by_id(int(session["user_id"]))
        if not user or not verify_password(cur_pw, user["password_hash"]):
            raise HTTPException(status_code=400, detail="Password saat ini salah.")
        repo.update_user_password(int(user["id"]), hash_password(new_pw))
    return {"changed": True}


# ------------------------------------------------------------------
# Overview & Trends
# ------------------------------------------------------------------
@router.get("/overview")
async def api_overview(
    request: Request,
    scan_id: Optional[int] = Query(default=None),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        scan = repo.get_scan(scan_id) if scan_id else repo.get_latest_completed_scan()
        if not scan:
            return {"has_scan": False, "scan": None, "host": None, "feeds": repo.list_feed_sync_states()}
        sid = int(scan["id"])
        host = repo.get_host_snapshot(sid)
        top_urgent, _ = repo.query_findings(scan_id=sid, sort="severity_desc", page=1, per_page=6)
        eol = repo.list_eol_records(sid)
        feeds = repo.list_feed_sync_states()
    return {
        "has_scan": True,
        "scan": scan,
        "host": host,
        "top_urgent": top_urgent,
        "eol": eol,
        "feeds": feeds,
    }


@router.get("/trends")
async def api_trends(
    request: Request,
    days: int = Query(default=30, ge=1, le=365),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        points = PatchmonRepository(conn).get_trends(days=days)
    return {"days": days, "points": points}


# ------------------------------------------------------------------
# Scans & Live Progress
# ------------------------------------------------------------------
@router.get("/scans")
async def api_list_scans(
    request: Request,
    limit: int = Query(default=30, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        scans = PatchmonRepository(conn).list_scans(limit=limit, offset=offset)
    return {"scans": scans}


@router.post("/scans/trigger")
async def api_trigger_scan(
    request: Request,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    body = await _require_csrf_json(request, session)
    sync_first = bool(body.get("sync_feeds_first", False))
    try:
        request.app.state.scan_mgr.trigger_scan(sync_feeds_first=sync_first)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return {"started": True, "status": "running"}


@router.get("/scans/{scan_id}/stream")
async def api_scan_stream(
    request: Request,
    scan_id: int,
    _: dict[str, Any] = Depends(require_api_session),
) -> StreamingResponse:
    mgr = request.app.state.scan_mgr

    async def event_gen():
        for _ in range(120):
            payload = mgr.get_status_json()
            yield f"data: {payload}\n\n"
            if not mgr.is_running():
                break
            await asyncio.sleep(1.0)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@router.get("/scans/{scan_id}")
async def api_get_scan(
    request: Request,
    scan_id: int,
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        scan = repo.get_scan(scan_id)
        if not scan:
            raise HTTPException(status_code=404, detail="Scan tidak ditemukan.")
        host = repo.get_host_snapshot(scan_id)
    return {"scan": scan, "host": host}


@router.get("/scans/{scan_id}/diff")
async def api_scan_diff(
    request: Request,
    scan_id: int,
    compare_to: Optional[int] = Query(default=None),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        cur_scan = repo.get_scan(scan_id)
        if not cur_scan:
            raise HTTPException(status_code=404, detail="Scan tidak ditemukan.")
        prev_scan = repo.get_scan(compare_to) if compare_to else repo.get_previous_completed_scan(scan_id)
        cur_map = repo.get_findings_for_diff(scan_id)
        prev_map = repo.get_findings_for_diff(int(prev_scan["id"])) if prev_scan else {}

    added = [v for fp, v in cur_map.items() if fp not in prev_map]
    resolved = [v for fp, v in prev_map.items() if fp not in cur_map]
    status_changed = [
        {"current": v, "previous_status": prev_map[fp]["patch_status"]}
        for fp, v in cur_map.items()
        if fp in prev_map and prev_map[fp]["patch_status"] != v["patch_status"]
    ]
    return {
        "scan_id": scan_id,
        "compare_to": prev_scan["id"] if prev_scan else None,
        "added_count": len(added),
        "resolved_count": len(resolved),
        "status_changed_count": len(status_changed),
        "added": added[:100],
        "resolved": resolved[:100],
        "status_changed": status_changed[:100],
    }


# ------------------------------------------------------------------
# Findings & Triage
# ------------------------------------------------------------------
@router.get("/findings")
async def api_findings(
    request: Request,
    scan_id: Optional[int] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    patch_status: Optional[str] = Query(default=None),
    is_new_only: Optional[bool] = Query(default=None),
    ecosystem: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    triage_status: Optional[str] = Query(default=None),
    include_triaged: bool = Query(default=True),
    q: Optional[str] = Query(default=None),
    sort: str = Query(default="severity_desc"),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=50, ge=1, le=500),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        target_scan = repo.get_scan(scan_id) if scan_id else repo.get_latest_completed_scan()
        if not target_scan:
            return {"scan_id": None, "total": 0, "items": []}
        items, total = repo.query_findings(
            scan_id=int(target_scan["id"]),
            severity=severity,
            patch_status=patch_status,
            is_new_only=is_new_only,
            ecosystem=ecosystem,
            data_source=source,
            triage_status=triage_status,
            include_triaged=include_triaged,
            q=q,
            sort=sort,
            page=page,
            per_page=per_page,
        )
    return {"scan_id": target_scan["id"], "total": total, "page": page, "per_page": per_page, "items": items}


@router.get("/findings/{finding_id}")
async def api_finding_detail(
    request: Request,
    finding_id: int,
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        item = PatchmonRepository(conn).get_finding_detail(finding_id)
    if not item:
        raise HTTPException(status_code=404, detail="Temuan tidak ditemukan.")
    return item


@router.patch("/findings/{fingerprint}/triage")
async def api_triage_finding(
    request: Request,
    fingerprint: str,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    body = await _require_csrf_json(request, session)
    new_status = str(body.get("status") or "open")
    if new_status not in {"open", "acknowledged", "accepted_risk", "false_positive"}:
        raise HTTPException(status_code=400, detail="Status triage tidak valid.")
    with _db(request).connect() as conn:
        PatchmonRepository(conn).upsert_triage(
            fingerprint=fingerprint,
            status=new_status,
            note=body.get("note"),
            expires_at=body.get("expires_at"),
            user_id=int(session["user_id"]),
        )
    return {"fingerprint": fingerprint, "status": new_status}


# ------------------------------------------------------------------
# Inventory & EOL
# ------------------------------------------------------------------
@router.get("/inventory/packages")
async def api_inventory_packages(
    request: Request,
    scan_id: Optional[int] = Query(default=None),
    category: Optional[str] = Query(default=None),
    ecosystem: Optional[str] = Query(default=None),
    upgradable_only: bool = Query(default=False),
    q: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        target_scan = repo.get_scan(scan_id) if scan_id else repo.get_latest_completed_scan()
        if not target_scan:
            return {"total": 0, "items": []}
        items, total = repo.list_packages(
            scan_id=int(target_scan["id"]),
            category=category,
            ecosystem=ecosystem,
            upgradable_only=upgradable_only,
            q=q,
            limit=limit,
            offset=offset,
        )
    return {"scan_id": target_scan["id"], "total": total, "items": items}


@router.get("/inventory/runtimes")
async def api_inventory_runtimes(
    request: Request,
    scan_id: Optional[int] = Query(default=None),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        target_scan = repo.get_scan(scan_id) if scan_id else repo.get_latest_completed_scan()
        if not target_scan:
            return {"items": [], "eol": []}
        sid = int(target_scan["id"])
        items, _ = repo.list_packages(scan_id=sid, category="runtime", limit=200)
        eol = repo.list_eol_records(sid)
    return {"scan_id": sid, "items": items, "eol": eol}


@router.get("/inventory/containers")
async def api_inventory_containers(
    request: Request,
    scan_id: Optional[int] = Query(default=None),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        target_scan = repo.get_scan(scan_id) if scan_id else repo.get_latest_completed_scan()
        if not target_scan:
            return {"items": []}
        items, _ = repo.list_packages(scan_id=int(target_scan["id"]), category="docker_image", limit=500)
    return {"scan_id": target_scan["id"], "items": items}


@router.get("/eol")
async def api_eol(
    request: Request,
    scan_id: Optional[int] = Query(default=None),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        target_scan = repo.get_scan(scan_id) if scan_id else repo.get_latest_completed_scan()
        if not target_scan:
            return {"items": []}
        items = repo.list_eol_records(int(target_scan["id"]))
    return {"scan_id": target_scan["id"], "items": items}


# ------------------------------------------------------------------
# Reports, Feeds, Alerts & Settings
# ------------------------------------------------------------------
@router.get("/reports/export")
async def api_export_report(
    request: Request,
    format: str = Query(default="html", pattern="^(pdf|html|csv|json)$"),
    scan_id: Optional[int] = Query(default=None),
    include_unpatched_only: bool = Query(default=False),
    _: dict[str, Any] = Depends(require_api_session),
) -> Response:
    exporter = ReportExporter(_db(request))
    try:
        if format == "json":
            body, fname = exporter.render_json(scan_id)
            media = "application/json"
        elif format == "csv":
            body, fname = exporter.render_csv(scan_id, include_unpatched_only)
            media = "text/csv; charset=utf-8"
        elif format == "pdf":
            body_bytes, fname = exporter.render_pdf(scan_id, include_unpatched_only)
            return Response(
                content=body_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="{fname}"'},
            )
        else:
            body, fname = exporter.render_html(scan_id, include_unpatched_only)
            media = "text/html; charset=utf-8"
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.post("/reports/send-weekly")
async def api_send_weekly_report(
    request: Request,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    body = await _require_csrf_json(request, session)
    scan_id = body.get("scan_id")
    ok, err = await ReportExporter(_db(request)).send_weekly_email(_cfg(request), scan_id=scan_id)
    if not ok:
        raise HTTPException(status_code=400, detail=err or "Gagal mengirim email laporan.")
    return {"sent": True}


@router.get("/feeds/status")
async def api_feeds_status(
    request: Request,
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        feeds = PatchmonRepository(conn).list_feed_sync_states()
    return {"feeds": feeds}


@router.get("/feeds/health")
async def api_feeds_health(
    request: Request,
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        return PatchmonRepository(conn).get_feed_health_summary()


@router.post("/feeds/diagnose")
async def api_feeds_diagnose(
    request: Request,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    await _require_csrf_json(request, session)
    return await run_feed_diagnostics(_cfg(request), _db(request))


@router.post("/feeds/sync")
async def api_feeds_sync(
    request: Request,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    await _require_csrf_json(request, session)
    try:
        request.app.state.scan_mgr.trigger_scan(sync_feeds_first=True)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    return {"started": True}


@router.get("/alerts/history")
async def api_alerts_history(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    channel: Optional[str] = Query(default=None),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        history = repo.list_alert_history(limit=limit, channel=channel)
        queue = repo.list_pending_alert_queue()
    return {"history": history, "pending_queue": queue}


@router.post("/alerts/test")
async def api_alerts_test(
    request: Request,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    body = await _require_csrf_json(request, session)
    channel = str(body.get("channel") or "")
    cfg = _cfg(request)
    sample_ctx = {
        "server_name": "contoh-server",
        "instance_name": "Aplikasi: sample-app",
        "cve_id": "CVE-2026-0001",
        "severity": "CRITICAL",
        "cvss_score": "9.8",
        "package": "nginx (1.24.0)",
        "patch_status": "Belum Ada Patch · Ada Info Mitigasi (Uji Coba)",
        "mitigation": "Batasi akses endpoint rentan via firewall/WAF; upgrade nginx segera setelah patch vendor tersedia.",
        "source_url": "https://ubuntu.com/security/cves",
        "scan_time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }
    if channel == "telegram":
        tpl = cfg.alerts.telegram.html_template.strip() or DEFAULT_TELEGRAM_HTML_TEMPLATE
        tg_text = render_notification_template(tpl, sample_ctx, is_telegram=True)
        ok, err = await send_telegram_message(
            bot_token=cfg.secrets.telegram_bot_token,
            chat_id=cfg.alerts.telegram.chat_id,
            text=tg_text,
            proxy_url=cfg.feeds.proxy_url,
            thread_id=cfg.alerts.telegram.thread_id,
        )
    elif channel == "email":
        tpl = cfg.alerts.email.html_template.strip() or DEFAULT_EMAIL_HTML_TEMPLATE
        html_body = render_notification_template(tpl, sample_ctx, is_telegram=False)
        ok, err = await send_email_message(
            cfg=cfg.alerts.email,
            password=cfg.secrets.smtp_password,
            subject="[patchmon] Tes Koneksi Email SMTP",
            text_body="Konfigurasi SMTP patchmon berhasil terhubung.",
            html_body=html_body,
        )
    else:
        raise HTTPException(status_code=400, detail="Channel harus 'telegram' atau 'email'.")
    if not ok:
        raise HTTPException(status_code=400, detail=err or "Gagal mengirim pesan tes.")
    return {"sent": True, "channel": channel}


@router.post("/alerts/mute")
async def api_alerts_mute(
    request: Request,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    body = await _require_csrf_json(request, session)
    hours = body.get("hours")
    muted_until = body.get("muted_until")
    if hours is not None:
        h = int(hours)
        muted_until = (datetime.now(timezone.utc) + timedelta(hours=h)).strftime("%Y-%m-%dT%H:%M:%SZ") if h > 0 else None
    cfg = _cfg(request)
    cfg.alerts.anti_spam.muted_until = muted_until
    try:
        save_runtime_config_yaml(cfg)
    except Exception:
        pass
    return {"muted_until": muted_until}


@router.get("/settings")
async def api_get_settings(
    request: Request,
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    cfg = _cfg(request)
    return cfg.model_dump(exclude={"secrets"})


@router.put("/settings")
async def api_update_settings(
    request: Request,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    body = await _require_csrf_json(request, session)
    cfg = _cfg(request)
    if "alerts" in body and isinstance(body["alerts"], dict):
        from patchmon.config import AlertsConfig

        cfg.alerts = AlertsConfig(**{**cfg.alerts.model_dump(), **body["alerts"]})
    if "reports" in body and isinstance(body["reports"], dict):
        from patchmon.config import ReportsConfig

        cfg.reports = ReportsConfig(**{**cfg.reports.model_dump(), **body["reports"]})
    if "scanner" in body and isinstance(body["scanner"], dict):
        from patchmon.config import ScannerConfig

        cfg.scanner = ScannerConfig(**{**cfg.scanner.model_dump(), **body["scanner"]})

    try:
        save_runtime_config_yaml(cfg)
    except Exception:
        pass
    return cfg.model_dump(exclude={"secrets"})


@router.get("/agent/snapshot")
async def api_agent_snapshot(
    request: Request,
    scan_id: Optional[int] = Query(default=None),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        target = repo.get_scan(scan_id) if scan_id else repo.get_latest_completed_scan()
        if not target:
            raise HTTPException(status_code=404, detail="Belum ada hasil scan.")
        snap = build_agent_snapshot(repo, int(target["id"]))
    return snap or {}


# ------------------------------------------------------------------
# Multi-Server Hub Mode API
# ------------------------------------------------------------------
async def _authenticate_ingest_agent(
    request: Request,
    agent_id_hint: str = "",
    hostname: str = "",
    allow_enrollment: bool = True,
) -> tuple[dict[str, Any], str]:
    auth_hdr = (request.headers.get("Authorization") or "").strip()
    if not auth_hdr.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Bearer token wajib disertakan.")

    raw_token = auth_hdr[7:].strip()
    token_hash = sha256_hex(raw_token)
    agent_id = (request.headers.get("X-Agent-Id") or agent_id_hint or hostname).strip()
    if not agent_id:
        raise HTTPException(status_code=401, detail="X-Agent-Id atau host.hostname wajib disertakan.")

    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        agent = repo.get_hub_agent(agent_id)
        if agent:
            if (
                not agent["is_active"]
                or not agent["token_hash"]
                or not hmac.compare_digest(token_hash, str(agent["token_hash"]))
            ):
                raise HTTPException(status_code=403, detail="Token agent tidak valid.")
        elif allow_enrollment:
            enrolled = repo.consume_hub_enrollment(token_hash, agent_id, hostname or agent_id)
            if enrolled:
                agent = enrolled
            else:
                by_tok = repo.get_hub_agent_by_token_hash(token_hash)
                base_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", agent_id).strip("._-")
                if by_tok and base_slug and str(by_tok["agent_id"]).startswith(base_slug):
                    agent = by_tok
                else:
                    raise HTTPException(status_code=403, detail="Agent tidak terdaftar atau token tidak valid.")
        else:
            by_tok = repo.get_hub_agent_by_token_hash(token_hash)
            if by_tok and hmac.compare_digest(token_hash, str(by_tok["token_hash"])):
                agent = by_tok
            else:
                raise HTTPException(status_code=403, detail="Token agent tidak valid.")

    client_ip = request.client.host if request.client else ""
    return agent, client_ip


@ingest_router.post("/hub/ingest")
async def api_hub_ingest(request: Request) -> dict[str, Any]:
    """Receive snapshot push from remote server agent and return queued Hub command."""
    auth_hdr = (request.headers.get("Authorization") or "").strip()
    if not auth_hdr.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Bearer token wajib disertakan.")

    body = await parse_json_or_form(request)
    if not isinstance(body.get("host"), dict) or not isinstance(body.get("scan"), dict):
        raise HTTPException(status_code=422, detail="Format snapshot JSON tidak valid.")

    hostname = str((body.get("host") or {}).get("hostname") or "").strip()
    agent, client_ip = await _authenticate_ingest_agent(request, hostname=hostname, allow_enrollment=True)
    resolved_id = str(agent["agent_id"])

    # schema_version >= 3: centralize vendor-advisory matching on PC Admin/Hub
    schema_ver = int(body.get("schema_version") or 2)
    matched_on_hub = False
    if schema_ver >= 3 and isinstance(body.get("packages"), list):
        from patchmon.engine.hub_matcher import match_inventory_on_hub

        body, sync_states = await match_inventory_on_hub(_cfg(request), body)
        matched_on_hub = True
        if sync_states:
            with _db(request).connect() as conn:
                repo = PatchmonRepository(conn)
                for st in sync_states:
                    repo.upsert_feed_sync_state(st)

    with _db(request).connect() as conn:
        repo = PatchmonRepository(conn)
        snapshot_id = repo.save_hub_snapshot(agent_id=resolved_id, client_ip=client_ip, snapshot_payload=body)

    return {
        "accepted": True,
        "agent_id": resolved_id,
        "hub_snapshot_id": snapshot_id,
        "matched_on_hub": matched_on_hub,
        "pending_action": None,
        "target_version": __version__,
    }


@ingest_router.post("/hub/heartbeat")
async def api_hub_heartbeat(request: Request) -> dict[str, Any]:
    """Two-way safe heartbeat: agent reports version & polls pending Hub command ('scan'/'upgrade')."""
    body = await parse_json_or_form(request)
    agent, client_ip = await _authenticate_ingest_agent(
        request,
        agent_id_hint=str(body.get("agent_id") or ""),
        hostname=str(body.get("hostname") or ""),
        allow_enrollment=False,
    )
    resolved_id = str(agent["agent_id"])
    agent_ver = str(body.get("agent_version") or "").strip()
    with _db(request).connect() as conn:
        pending_action = PatchmonRepository(conn).record_agent_heartbeat(
            resolved_id, client_ip, agent_version=agent_ver, current_app_version=__version__
        )
    return {
        "ok": True,
        "agent_id": resolved_id,
        "pending_action": pending_action,
        "target_version": __version__,
    }


@router.get("/hub/fleet")
async def api_hub_fleet(
    request: Request,
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        agents = PatchmonRepository(conn).list_hub_fleet_overview()
    return {"agents": agents}


@router.post("/hub/agents")
async def api_hub_register_agent(
    request: Request,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    body = await _require_csrf_json(request, session)
    agent_id = str(body.get("agent_id") or "").strip()
    display_name = str(body.get("display_name") or agent_id).strip()
    environment = str(body.get("environment") or "production").strip()
    raw_token = generate_token(32)

    if agent_id:
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._\-]{1,63}$", agent_id):
            raise HTTPException(status_code=400, detail="agent_id harus 2-64 karakter alfanumerik, titik, strip, atau garis bawah.")
        with _db(request).connect() as conn:
            PatchmonRepository(conn).register_hub_agent(
                agent_id=agent_id,
                display_name=display_name or agent_id,
                token_hash=sha256_hex(raw_token),
                environment=environment,
            )
        return {
            "agent_id": agent_id,
            "auto_detect": False,
            "display_name": display_name or agent_id,
            "environment": environment,
            "token": raw_token,
        }

    with _db(request).connect() as conn:
        PatchmonRepository(conn).create_hub_enrollment(
            token_hash=sha256_hex(raw_token),
            environment=environment,
            display_name=display_name,
        )
    return {
        "agent_id": None,
        "auto_detect": True,
        "display_name": display_name,
        "environment": environment,
        "token": raw_token,
    }


@router.delete("/hub/agents/{agent_id}")
async def api_hub_delete_agent(
    request: Request,
    agent_id: str,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    await _require_csrf_json(request, session)
    with _db(request).connect() as conn:
        PatchmonRepository(conn).delete_hub_agent(agent_id)
    return {"deleted": True, "agent_id": agent_id}


@router.post("/hub/agents/{agent_id}/scan")
async def api_hub_queue_agent_scan(
    request: Request,
    agent_id: str,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    await _require_csrf_json(request, session)
    target = None if agent_id == "all" else agent_id
    with _db(request).connect() as conn:
        queued = PatchmonRepository(conn).queue_agent_action(target, "scan")
    return {"queued": queued, "action": "scan", "agent_id": agent_id}


@router.post("/hub/agents/{agent_id}/upgrade")
async def api_hub_queue_agent_upgrade(
    request: Request,
    agent_id: str,
    session: dict[str, Any] = Depends(require_admin_session),
) -> dict[str, Any]:
    await _require_csrf_json(request, session)
    target = None if agent_id == "all" else agent_id
    with _db(request).connect() as conn:
        queued = PatchmonRepository(conn).queue_agent_action(target, "upgrade")
    return {"queued": queued, "action": "upgrade", "agent_id": agent_id}


@router.get("/hub/agents/{agent_id}/snapshot")
async def api_hub_agent_snapshot(
    request: Request,
    agent_id: str,
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        snap = PatchmonRepository(conn).get_latest_hub_snapshot_payload(agent_id)
    if not snap:
        raise HTTPException(status_code=404, detail="Belum ada snapshot untuk agent ini.")
    return snap


@router.get("/hub/findings")
async def api_hub_findings(
    request: Request,
    q: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    patch_status: Optional[str] = Query(default=None),
    _: dict[str, Any] = Depends(require_api_session),
) -> dict[str, Any]:
    with _db(request).connect() as conn:
        items = PatchmonRepository(conn).search_hub_findings(
            q=q, severity=severity, patch_status=patch_status
        )
    return {"total": len(items), "items": items}
