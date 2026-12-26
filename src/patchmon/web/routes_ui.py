"""HTML UI routes rendered with Jinja2 + HTMX (patchmon v2.2 clean 4-menu design)."""

from __future__ import annotations

import re
import secrets
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from patchmon import __version__
from patchmon.alerts.email_smtp import normalize_smtp_password, parse_recipient_list, send_email_message
from patchmon.alerts.telegram import normalize_bot_token
from patchmon.alerts.templates import (
    DEFAULT_EMAIL_HTML_TEMPLATE,
    DEFAULT_TELEGRAM_HTML_TEMPLATE,
    TEMPLATE_VARIABLES,
)
from patchmon.config import save_runtime_config_yaml
from patchmon.db import PatchmonRepository
from patchmon.security import generate_token, hash_password, sha256_hex, verify_password
from patchmon.web.auth import (
    DEFAULT_ADMIN_USERNAME,
    SESSION_COOKIE_NAME,
    authenticate_user,
    get_current_session,
    is_admin,
    is_using_default_password,
    parse_json_or_form,
    require_admin_html,
    verify_csrf,
)
from patchmon.web.dashboard_data import (
    OFFICIAL_FEED_PROBES,
    OPTIONAL_FEED_KEYS,
    attach_local_kev_details,
    build_application_map,
    filter_unified_dashboard,
    group_findings_by_package,
    load_unified_state,
)


TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

TIME_OPTIONS = [f"{h:02d}:{m:02d}" for h in range(24) for m in (0, 30)]

router = APIRouter(tags=["ui"])


def _base_ctx(request: Request, session: dict[str, Any], active_nav: str) -> tuple[dict[str, Any], dict[str, Any]]:
    cfg = request.app.state.config
    with request.app.state.db.connect() as conn:
        repo = PatchmonRepository(conn)
        unified = load_unified_state(repo, stale_hours=cfg.hub_mode.stale_hours)

    nav_unpatched = sum(
        1 for f in unified["findings"]
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", f["vuln_id"], re.IGNORECASE)
        and f["patch_status"] in {"unpatched", "eol_no_patch"}
    )
    ctx = {
        "request": request,
        "session": session,
        "csrf_token": session["csrf_token"],
        "active_nav": active_nav,
        "app_version": __version__,
        "server_port": cfg.server.port,
        "scan": unified["latest_local_scan"],
        "nav_unpatched_count": nav_unpatched,
        "nav_servers_count": len(unified["servers"]),
        "feed_health": unified["feed_health"],
        "scan_running": request.app.state.scan_mgr.is_running(),
        "alerts_enabled": cfg.alerts.enabled,
        "is_admin": is_admin(session),
    }
    return ctx, unified


def _build_feed_rows(feed_health: dict[str, Any]) -> list[dict[str, Any]]:
    existing = {str(f.get("feed_name") or ""): f for f in (feed_health.get("feeds") or [])}
    ok_statuses = {"ok", "not_modified", "cached"}
    rows: list[dict[str, Any]] = []
    for key, display_name, url in OFFICIAL_FEED_PROBES:
        rec = existing.get(key)
        if rec:
            st = str(rec.get("last_status") or "").lower()
            rows.append(
                {
                    "display_name": display_name,
                    "source_url": str(rec.get("source_url") or url),
                    "ok": st in ok_statuses,
                    "optional": key in OPTIONAL_FEED_KEYS,
                    "last_synced_at": str(rec.get("last_synced_at") or "")[:16].replace("T", " "),
                    "error_message": str(rec.get("error_message") or ""),
                }
            )
        else:
            rows.append(
                {
                    "display_name": display_name,
                    "source_url": url,
                    "ok": True,
                    "optional": key in OPTIONAL_FEED_KEYS,
                    "last_synced_at": "Belum dicek",
                    "error_message": "",
                }
            )
    return rows


# ------------------------------------------------------------------
# Login (Password-Only) & Logout
# ------------------------------------------------------------------
def _has_viewer_accounts(request: Request) -> bool:
    with request.app.state.db.connect() as conn:
        repo = PatchmonRepository(conn)
        return any(str(u.get("role") or "").lower() == "viewer" for u in repo.list_users()) or bool(repo.list_invitations())


@router.get("/login", response_class=HTMLResponse)
async def login_page(
    request: Request,
    error: Optional[str] = None,
    activated: Optional[str] = None,
    email: Optional[str] = None,
) -> Response:
    if get_current_session(request):
        return RedirectResponse(url="/", status_code=302)
    is_default = is_using_default_password(request.app.state.db)
    is_local_host = str(request.url.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}
    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "error": error,
            "is_default_password": is_default,
            "has_viewers": _has_viewer_accounts(request),
            "is_local_host": is_local_host,
            "activated": activated,
            "prefill_email": (email or "").strip(),
            "app_version": __version__,
        },
    )


@router.post("/login")
async def login_submit(request: Request) -> Response:
    form = await parse_json_or_form(request)
    ident = str(form.get("email") or form.get("username") or "").strip()
    password = str(form.get("password") or "")
    client_ip = request.client.host if request.client else "127.0.0.1"
    is_default = is_using_default_password(request.app.state.db)
    has_viewers = _has_viewer_accounts(request)
    is_local_host = str(request.url.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}

    limiter = request.app.state.rate_limiter
    if not limiter.check_and_record(client_ip):
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "error": "Terlalu banyak percobaan login. Tunggu 1 menit.",
                "is_default_password": is_default,
                "has_viewers": has_viewers,
                "is_local_host": is_local_host,
                "prefill_email": ident,
                "app_version": __version__,
            },
            status_code=429,
        )

    sess = authenticate_user(request.app.state.db, request.app.state.config, ident, password, client_ip)
    if not sess:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "error": "Password atau email tidak cocok.",
                "is_default_password": is_default,
                "has_viewers": has_viewers,
                "is_local_host": is_local_host,
                "prefill_email": ident,
                "app_version": __version__,
            },
            status_code=401,
        )

    limiter.reset(client_ip)
    resp = RedirectResponse(url="/", status_code=302)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=sess["raw_token"],
        httponly=True,
        samesite="strict",
        max_age=request.app.state.config.server.session_ttl_hours * 3600,
    )
    return resp


@router.get("/diagnosis", response_class=HTMLResponse)
async def diagnosis_page(request: Request) -> Response:
    if not get_current_session(request):
        return RedirectResponse(url="/login", status_code=302)
    return RedirectResponse(url="/", status_code=302)


@router.get("/topology", response_class=HTMLResponse)
async def topology_page(request: Request, app: str = Query(default="all")) -> Response:
    sess = get_current_session(request)
    if not sess:
        return RedirectResponse(url="/login", status_code=302)
    ctx, unified = _base_ctx(request, sess, "topology")
    app_map = build_application_map(unified["servers"], unified["findings"], lb_groups=request.app.state.config.hub_mode.lb_groups)
    apps = app_map.get("apps") or []
    selected = next((a for a in apps if a["id"] == app), None)
    if selected is None and apps:
        selected = apps[0]
        app = selected["id"]
    ctx.update(
        {
            "application_map": app_map,
            "selected_app": selected,
            "selected_app_id": app,
            "graph_servers": unified["servers"],
        }
    )
    return templates.TemplateResponse(request, "topology.html", ctx)


@router.get("/invite/{token}", response_class=HTMLResponse)
async def invite_activate_page(request: Request, token: str) -> Response:
    with request.app.state.db.connect() as conn:
        invite = PatchmonRepository(conn).get_pending_invitation(sha256_hex(token))
    if not invite:
        return HTMLResponse("Undangan tidak valid, sudah dipakai, atau kedaluwarsa.", status_code=404)
    return templates.TemplateResponse(
        request,
        "invite.html",
        {"invite": invite, "token": token, "error": None, "app_version": __version__},
    )


@router.post("/invite/{token}", response_class=HTMLResponse)
async def invite_activate_submit(request: Request, token: str) -> Response:
    form = await parse_json_or_form(request)
    password = str(form.get("password") or "")
    confirm = str(form.get("confirm_password") or "")
    with request.app.state.db.connect() as conn:
        repo = PatchmonRepository(conn)
        invite = repo.get_pending_invitation(sha256_hex(token))
        if not invite:
            return HTMLResponse("Undangan tidak valid atau kedaluwarsa.", status_code=404)
        if len(password) < 8 or password != confirm:
            return templates.TemplateResponse(
                request,
                "invite.html",
                {
                    "invite": invite,
                    "token": token,
                    "error": "Password minimal 8 karakter dan konfirmasi harus sama.",
                    "app_version": __version__,
                },
                status_code=400,
            )
        if repo.get_user_by_email(invite["email"]):
            return HTMLResponse("Akun untuk email ini sudah aktif.", status_code=409)
        if repo.user_exists(str(invite["email"])):
            return HTMLResponse("Akun untuk email ini sudah aktif.", status_code=409)
        user_id = repo.create_user(
            username=str(invite["email"]),
            password_hash=hash_password(password),
            role=str(invite.get("role") or "viewer"),
            email=str(invite["email"]),
        )
        repo.consume_invitation(int(invite["id"]), user_id)
        invited_email = str(invite["email"])

    client_ip = request.client.host if request.client else "127.0.0.1"
    sess = authenticate_user(request.app.state.db, request.app.state.config, invited_email, password, client_ip)
    resp = RedirectResponse(url="/" if sess else f"/login?activated=1", status_code=302)
    if sess:
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=sess["raw_token"],
            httponly=True,
            samesite="strict",
            max_age=request.app.state.config.server.session_ttl_hours * 3600,
        )
    return resp


@router.post("/logout")
async def logout_submit(request: Request) -> Response:
    sess = get_current_session(request)
    if sess:
        form = await parse_json_or_form(request)
        verify_csrf(sess, form.get("csrf_token") or request.headers.get("X-CSRF-Token"))
        raw = request.cookies.get(SESSION_COOKIE_NAME)
        if raw:
            with request.app.state.db.connect() as conn:
                PatchmonRepository(conn).delete_session(sha256_hex(raw))
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie(SESSION_COOKIE_NAME)
    return resp


@router.get("/account", response_class=HTMLResponse)
async def account_page(request: Request, saved: Optional[str] = None, error: Optional[str] = None) -> Response:
    sess = get_current_session(request)
    if not sess:
        return RedirectResponse(url="/login", status_code=302)
    ctx, _ = _base_ctx(request, sess, "account")
    ctx.update({"saved": saved, "error": error})
    return templates.TemplateResponse(request, "account.html", ctx)


@router.post("/account/password")
async def account_password_submit(request: Request) -> Response:
    sess = get_current_session(request)
    if not sess:
        return RedirectResponse(url="/login", status_code=302)
    form = await parse_json_or_form(request)
    verify_csrf(sess, form.get("csrf_token") or request.headers.get("X-CSRF-Token"))
    cur_pw = str(form.get("current_password") or "")
    new_pw = str(form.get("new_password") or "")
    confirm_pw = str(form.get("confirm_password") or "")
    if len(new_pw) < 8:
        return RedirectResponse(url="/account?error=Password+baru+minimal+8+karakter", status_code=302)
    if new_pw != confirm_pw:
        return RedirectResponse(url="/account?error=Konfirmasi+password+tidak+cocok", status_code=302)
    with request.app.state.db.connect() as conn:
        repo = PatchmonRepository(conn)
        user = repo.get_user_by_id(int(sess["user_id"]))
        if not user or not verify_password(cur_pw, user["password_hash"]):
            return RedirectResponse(url="/account?error=Password+saat+ini+salah", status_code=302)
        repo.update_user_password(int(user["id"]), hash_password(new_pw))
    return RedirectResponse(url="/account?saved=Password+berhasil+diubah", status_code=302)


# ------------------------------------------------------------------
# Menu 1: Ringkasan & Temuan CVE Terpadu (Default '/')
# ------------------------------------------------------------------
def _parse_bool_query(val: Any, default: bool = False) -> bool:
    if val is None:
        return default
    s = str(val).strip().lower()
    if s == "":
        return default
    return s in {"1", "true", "yes", "on"}


@router.get("/", response_class=HTMLResponse)
async def overview_page(
    request: Request,
    server: str = Query(default="all"),
    tab: str = Query(default="unpatched"),
    severity: str = Query(default=""),
    layer: str = Query(default=""),
    q: str = Query(default=""),
    include_dev: str = Query(default=""),
    hide_peripheral: str = Query(default=""),
    show_all: str = Query(default="1"),
    exploited: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=10, ge=1, le=100),
) -> Response:
    sess = get_current_session(request)
    if not sess:
        return RedirectResponse(url="/login", status_code=302)

    inc_dev_b = _parse_bool_query(include_dev, False)
    hide_periph_b = _parse_bool_query(hide_peripheral, False)
    show_all_b = _parse_bool_query(show_all, True)
    exploited_b = _parse_bool_query(exploited, False)

    ctx, unified = _base_ctx(request, sess, "overview")
    cfg = request.app.state.config
    vm = filter_unified_dashboard(
        unified,
        server_id=server,
        tab=tab,
        severity=severity,
        layer_type=layer,
        q=q,
        page=page,
        per_page=per_page,
        include_dev=inc_dev_b,
        hide_peripheral=hide_periph_b,
        show_all=show_all_b,
        only_exploited=exploited_b,
        lb_groups=cfg.hub_mode.lb_groups,
    )
    ctx.update(
        {
            "servers": unified["servers"],
            "vm": vm,
            "filters": {
                "severity": severity,
                "layer": layer,
                "q": q,
                "include_dev": inc_dev_b,
                "hide_peripheral": hide_periph_b,
                "show_all": show_all_b,
                "exploited": exploited_b,
            },
        }
    )
    if request.headers.get("HX-Request") == "true":
        return templates.TemplateResponse(request, "partials/finding_table.html", ctx)
    return templates.TemplateResponse(request, "overview.html", ctx)


# ------------------------------------------------------------------
# Drawer & Scan Status Partials
# ------------------------------------------------------------------
@router.get("/partials/drawer", response_class=HTMLResponse)
async def unified_drawer(request: Request, key: str = Query(...)) -> Response:
    sess = get_current_session(request)
    if not sess:
        return Response(status_code=401)
    cfg = request.app.state.config
    with request.app.state.db.connect() as conn:
        unified = load_unified_state(PatchmonRepository(conn), stale_hours=cfg.hub_mode.stale_hours)
    if key.startswith("pkg:"):
        parts = key.split(":", 2)
        tab_name = parts[1] if len(parts) > 1 else "unpatched"
        bucket_findings = [f for f in unified["findings"] if f["patch_bucket"] == tab_name]
        groups = group_findings_by_package(
            bucket_findings,
            unified["servers"],
            lb_groups=cfg.hub_mode.lb_groups,
            tab=tab_name,
        )
        pkg = next((p for g in groups for p in g["packages"] if p["pkg_key"] == key), None)
        if not pkg:
            return HTMLResponse("<div style='padding:16px;'>Paket tidak ditemukan.</div>", status_code=404)
        attach_local_kev_details(pkg["cves"], cfg.feeds.cache_dir)
        return templates.TemplateResponse(
            request,
            "partials/finding_detail_drawer.html",
            {"pkg": pkg, "item": None, "csrf_token": sess["csrf_token"], "is_admin": is_admin(sess)},
        )
    item = unified["drawer_map"].get(key)
    if not item:
        return HTMLResponse("<div style='padding:16px;'>Temuan tidak ditemukan.</div>", status_code=404)
    attach_local_kev_details([item], cfg.feeds.cache_dir)
    return templates.TemplateResponse(
        request,
        "partials/finding_detail_drawer.html",
        {"pkg": None, "item": item, "csrf_token": sess["csrf_token"], "is_admin": is_admin(sess)},
    )


@router.get("/partials/findings/{finding_id}", response_class=HTMLResponse)
async def finding_drawer_legacy(request: Request, finding_id: int) -> Response:
    sess = get_current_session(request)
    if not sess:
        return Response(status_code=401)
    cfg = request.app.state.config
    with request.app.state.db.connect() as conn:
        unified = load_unified_state(PatchmonRepository(conn), stale_hours=cfg.hub_mode.stale_hours)
    item = unified["drawer_map"].get(f"local:{finding_id}")
    if not item:
        return HTMLResponse("<div style='padding:16px;'>Temuan tidak ditemukan.</div>", status_code=404)
    attach_local_kev_details([item], cfg.feeds.cache_dir)
    return templates.TemplateResponse(
        request,
        "partials/finding_detail_drawer.html",
        {"item": item, "csrf_token": sess["csrf_token"]},
    )


@router.post("/partials/findings/{fingerprint}/triage", response_class=HTMLResponse)
async def finding_triage_submit(request: Request, fingerprint: str) -> Response:
    sess = get_current_session(request)
    if not sess:
        return Response(status_code=401)
    if not is_admin(sess):
        return HTMLResponse("Akses ditolak (403): khusus Admin.", status_code=403)
    form = await parse_json_or_form(request)
    verify_csrf(sess, form.get("csrf_token") or request.headers.get("X-CSRF-Token"))
    new_status = str(form.get("status") or "open")
    note = str(form.get("note") or "").strip() or None
    finding_id = int(form.get("finding_id") or 0)
    with request.app.state.db.connect() as conn:
        repo = PatchmonRepository(conn)
        repo.upsert_triage(fingerprint, new_status, note, None, int(sess["user_id"]))
        unified = load_unified_state(repo, stale_hours=request.app.state.config.hub_mode.stale_hours)
    item = unified["drawer_map"].get(f"local:{finding_id}") if finding_id else None
    if item:
        return templates.TemplateResponse(
            request,
            "partials/finding_detail_drawer.html",
            {"item": item, "csrf_token": sess["csrf_token"], "saved_msg": "Catatan penanganan disimpan."},
        )
    return HTMLResponse("<div class='badge b-ok'>Disimpan</div>")


@router.get("/partials/scan-status", response_class=HTMLResponse)
async def scan_status_partial(request: Request) -> Response:
    sess = get_current_session(request)
    if not sess:
        return Response(status_code=401)
    mgr = request.app.state.scan_mgr
    return templates.TemplateResponse(
        request,
        "partials/scan_progress.html",
        {
            "running": mgr.is_running(),
            "progress": mgr.latest_progress,
            "csrf_token": sess["csrf_token"],
        },
    )


@router.post("/partials/scan-trigger", response_class=HTMLResponse)
async def scan_trigger_partial(request: Request) -> Response:
    sess = get_current_session(request)
    if not sess:
        return Response(status_code=401)
    if not is_admin(sess):
        return HTMLResponse("Akses ditolak (403): khusus Admin.", status_code=403)
    form = await parse_json_or_form(request)
    verify_csrf(sess, form.get("csrf_token") or request.headers.get("X-CSRF-Token"))
    mgr = request.app.state.scan_mgr
    try:
        mgr.trigger_scan(sync_feeds_first=True)
    except RuntimeError:
        pass
    with request.app.state.db.connect() as conn:
        PatchmonRepository(conn).queue_agent_action(None, "scan")
    return templates.TemplateResponse(
        request,
        "partials/scan_progress.html",
        {
            "running": mgr.is_running(),
            "progress": mgr.latest_progress,
            "csrf_token": sess["csrf_token"],
        },
    )


# ------------------------------------------------------------------
# Menu 2: Daftar Server & Pengelompokan (Auto-Detect + Agent ID/Token)
# ------------------------------------------------------------------
_AGENT_FLASH_TTL_SECONDS = 300.0


def _pending_agent_store(app: Any) -> dict[str, dict[str, Any]]:
    store = getattr(app.state, "pending_agent_tokens", None)
    if not isinstance(store, dict):
        store = {}
        app.state.pending_agent_tokens = store
    now = time.monotonic()
    for fid in [k for k, v in store.items() if now - float(v.get("ts", 0.0)) > _AGENT_FLASH_TTL_SECONDS]:
        store.pop(fid, None)
    return store


def _store_agent_flash(app: Any, session_key: str, agent_id: str, display_name: str, token: str) -> str:
    store = _pending_agent_store(app)
    flash_id = secrets.token_urlsafe(12)
    store[flash_id] = {
        "session_key": session_key,
        "agent_id": agent_id,
        "display_name": display_name,
        "token": token,
        "ts": time.monotonic(),
    }
    return flash_id


def _get_agent_flash(app: Any, session_key: str, flash_id: Optional[str]) -> Optional[dict[str, Any]]:
    if not flash_id:
        return None
    entry = _pending_agent_store(app).get(flash_id)
    if not entry or entry.get("session_key") != session_key:
        return None
    return entry


def _clear_agent_flash_for_agent(app: Any, agent_id: str) -> None:
    store = _pending_agent_store(app)
    for fid in [k for k, v in store.items() if v.get("agent_id") == agent_id]:
        store.pop(fid, None)


@router.get("/servers", response_class=HTMLResponse)
async def servers_page(request: Request, flash: Optional[str] = None) -> Response:
    denied = require_admin_html(request)
    if denied:
        return denied
    sess = get_current_session(request)
    assert sess is not None

    ctx, unified = _base_ctx(request, sess, "servers")
    hm = request.app.state.config.hub_mode
    with request.app.state.db.connect() as conn:
        saved_ingest_url = str(PatchmonRepository(conn).get_setting("hub_ingest_url", "") or "").strip().rstrip("/")

    scheme = "https" if (hm.ingest_tls_cert and hm.ingest_tls_key) else "http"
    host_hint = hm.ingest_host if (hm.ingest_host and hm.ingest_host != "0.0.0.0") else "<IP_HUB>"
    hub_ingest_url_hint = saved_ingest_url or f"{scheme}://{host_hint}:{hm.ingest_port}"

    created_agent = _get_agent_flash(request.app, str(sess.get("csrf_token") or ""), flash)
    docker_agent_cmd = ""
    if created_agent:
        aid = created_agent["agent_id"]
        tok = created_agent["token"]
        docker_agent_cmd = (
            "docker run -d --name patchmon-agent --restart unless-stopped "
            "--label com.centurylinklabs.watchtower.enable=true "
            "-v /:/host:ro -v /var/run/docker.sock:/var/run/docker.sock:ro -v patchmon_agent_data:/data "
            f"-e HUB={hub_ingest_url_hint} -e ID={aid} -e TOKEN={tok} "
            "ghcr.io/alternatif-omg/patchmon-demo:latest && "
            "(docker ps -a --format '{{.Names}}' | grep -qx patchmon-watchtower || "
            "docker run -d --name patchmon-watchtower --restart unless-stopped "
            "-e DOCKER_API_VERSION=1.44 -e TZ=Asia/Jakarta "
            "-v /var/run/docker.sock:/var/run/docker.sock "
            "containrrr/watchtower --label-enable --cleanup --schedule \"0 0 3 * * *\" patchmon-agent)"
        )

    ctx.update(
        {
            "servers": unified["servers"],
            "saved_hub_url": saved_ingest_url,
            "hub_ingest_url_hint": hub_ingest_url_hint,
            "suggested_agent_id": f"srv-{secrets.token_hex(3)}",
            "created_agent": created_agent,
            "docker_agent_cmd": docker_agent_cmd,
        }
    )
    return templates.TemplateResponse(request, "servers.html", ctx)


@router.post("/servers/agents")
async def servers_agent_action(request: Request) -> Response:
    sess = get_current_session(request)
    if not sess:
        return RedirectResponse(url="/login", status_code=302)
    if not is_admin(sess):
        return Response(status_code=403)

    form = await parse_json_or_form(request)
    verify_csrf(sess, form.get("csrf_token") or request.headers.get("X-CSRF-Token"))
    action = str(form.get("action") or "create")

    if action == "delete":
        agent_id = str(form.get("agent_id") or "").strip()
        if agent_id:
            with request.app.state.db.connect() as conn:
                PatchmonRepository(conn).delete_hub_agent(agent_id)
            _clear_agent_flash_for_agent(request.app, agent_id)
        return RedirectResponse(url="/servers", status_code=302)

    if action in {"scan", "upgrade"}:
        agent_id = str(form.get("agent_id") or "").strip()
        if agent_id:
            with request.app.state.db.connect() as conn:
                PatchmonRepository(conn).queue_agent_action(None if agent_id == "all" else agent_id, action)
        return RedirectResponse(url="/servers", status_code=302)

    agent_id = str(form.get("agent_id") or "").strip() or f"srv-{secrets.token_hex(3)}"
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._\-]{1,63}$", agent_id):
        return RedirectResponse(url="/servers", status_code=302)

    if action == "rotate":
        with request.app.state.db.connect() as conn:
            repo = PatchmonRepository(conn)
            existing = repo.get_hub_agent(agent_id)
            if not existing:
                return RedirectResponse(url="/servers", status_code=302)
            display_name = str(existing.get("display_name") or "").strip() or agent_id
            env_name = str(existing.get("environment") or "auto")
            raw_token = generate_token(32)
            repo.register_hub_agent(
                agent_id=agent_id,
                display_name=display_name,
                token_hash=sha256_hex(raw_token),
                environment=env_name,
            )
    else:
        hub_ingest_inline = str(form.get("hub_ingest_url") or form.get("hub_public_url") or "").strip().rstrip("/")
        if hub_ingest_inline and "<" not in hub_ingest_inline:
            with request.app.state.db.connect() as conn:
                PatchmonRepository(conn).set_setting("hub_ingest_url", hub_ingest_inline)

        display_name = str(form.get("display_name") or "").strip() or agent_id
        raw_token = generate_token(32)
        with request.app.state.db.connect() as conn:
            PatchmonRepository(conn).register_hub_agent(
                agent_id=agent_id,
                display_name=display_name,
                token_hash=sha256_hex(raw_token),
                environment="auto",
            )

    flash_id = _store_agent_flash(
        request.app,
        str(sess.get("csrf_token") or ""),
        agent_id=agent_id,
        display_name=display_name,
        token=raw_token,
    )
    return RedirectResponse(url=f"/servers?flash={quote(flash_id)}", status_code=302)


# ------------------------------------------------------------------
# Menu 3: Notifikasi (Email Multi-Penerima & Telegram + HTML Template)
# ------------------------------------------------------------------
@router.get("/notifications", response_class=HTMLResponse)
async def notifications_page(request: Request, saved: Optional[str] = None, error: Optional[str] = None) -> Response:
    denied = require_admin_html(request)
    if denied:
        return denied
    sess = get_current_session(request)
    assert sess is not None

    ctx, _ = _base_ctx(request, sess, "notifications")
    cfg = request.app.state.config
    ctx.update(
        {
            "cfg": cfg,
            "time_options": TIME_OPTIONS,
            "template_vars": TEMPLATE_VARIABLES,
            "email_template": cfg.alerts.email.html_template.strip() or DEFAULT_EMAIL_HTML_TEMPLATE,
            "telegram_template": cfg.alerts.telegram.html_template.strip() or DEFAULT_TELEGRAM_HTML_TEMPLATE,
            "default_email_template": DEFAULT_EMAIL_HTML_TEMPLATE,
            "default_telegram_template": DEFAULT_TELEGRAM_HTML_TEMPLATE,
            "has_smtp_password": bool(cfg.secrets.smtp_password),
            "has_telegram_token": bool(cfg.secrets.telegram_bot_token),
            "saved": saved,
            "error": error,
        }
    )
    return templates.TemplateResponse(request, "notifications.html", ctx)


@router.post("/notifications")
async def notifications_submit(request: Request) -> Response:
    sess = get_current_session(request)
    if not sess:
        return RedirectResponse(url="/login", status_code=302)
    if not is_admin(sess):
        return Response(status_code=403)

    form = await parse_json_or_form(request)
    verify_csrf(sess, form.get("csrf_token") or request.headers.get("X-CSRF-Token"))
    section = str(form.get("section") or "")
    cfg = request.app.state.config

    if section == "policy":
        cfg.alerts.enabled = form.get("alerts_enabled") == "on"
        try:
            cfg.alerts.rules.min_cvss = float(form.get("min_cvss") or 7.0)
        except ValueError:
            pass
        cfg.alerts.schedule.delivery_mode = "daily_window"
        cfg.alerts.schedule.daily_send_time = str(form.get("daily_send_time") or "08:00")
        try:
            cfg.alerts.anti_spam.max_alerts_per_day_per_channel = max(1, int(form.get("max_alerts_per_day") or 5))
        except ValueError:
            pass
        cfg.alerts.rules.alert_on_unpatched_high = form.get("alert_on_unpatched_high") == "on"
        cfg.alerts.rules.alert_on_patch_newly_released = form.get("alert_on_patch_newly_released") == "on"
        cfg.alerts.schedule.weekdays_only = form.get("weekdays_only") == "on"
        cfg.alerts.schedule.quiet_hours.enabled = form.get("quiet_hours_enabled") == "on"
        cfg.alerts.schedule.quiet_hours.start = str(form.get("quiet_start") or "22:00")
        cfg.alerts.schedule.quiet_hours.end = str(form.get("quiet_end") or "07:00")
        cfg.alerts.schedule.quiet_hours.bypass_for_critical = form.get("bypass_for_critical") == "on"
        cfg.reports.weekly_email_enabled = form.get("weekly_email_enabled") == "on"
        wday = str(form.get("weekly_day") or "Mon").strip()[:3].title()
        if wday in {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}:
            cfg.reports.weekly_day = wday
        wtime = str(form.get("weekly_time") or "07:00").strip()
        if ":" in wtime:
            cfg.reports.weekly_time = wtime[:5]
        wfmt = str(form.get("weekly_attachment_format") or "pdf").strip().lower()
        if wfmt in {"pdf", "csv", "html"}:
            cfg.reports.weekly_attachment_format = wfmt
        save_runtime_config_yaml(cfg)
        return RedirectResponse(url="/notifications?saved=Aturan+pengiriman+notifikasi+tersimpan", status_code=302)

    if section == "email":
        cfg.alerts.email.smtp_host = str(form.get("smtp_host") or "").strip()
        try:
            cfg.alerts.email.smtp_port = int(form.get("smtp_port") or 587)
        except ValueError:
            pass
        enc = str(form.get("smtp_encryption") or "starttls").lower()
        cfg.alerts.email.use_ssl = enc == "ssl"
        cfg.alerts.email.use_starttls = enc != "ssl"
        cfg.alerts.email.from_address = str(form.get("from_address") or "").strip()
        cfg.alerts.email.username = str(form.get("smtp_username") or "").strip() or cfg.alerts.email.from_address
        cfg.alerts.email.to_addresses = parse_recipient_list(str(form.get("to_addresses") or ""))
        cfg.alerts.email.enabled = bool(
            cfg.alerts.email.smtp_host and cfg.alerts.email.from_address and cfg.alerts.email.to_addresses
        )
        smtp_pw = normalize_smtp_password(str(form.get("smtp_password") or ""))
        if smtp_pw:
            with request.app.state.db.connect() as conn:
                PatchmonRepository(conn).set_setting("secret_smtp_password", smtp_pw)
            cfg.secrets.smtp_password = smtp_pw
        save_runtime_config_yaml(cfg)
        return RedirectResponse(url="/notifications?saved=Konfigurasi+Email+SMTP+tersimpan", status_code=302)

    if section == "telegram":
        cfg.alerts.telegram.chat_id = str(form.get("telegram_chat_id") or "").strip()
        cfg.alerts.telegram.thread_id = str(form.get("telegram_thread_id") or "").strip()
        cfg.alerts.telegram.enabled = bool(cfg.alerts.telegram.chat_id)
        tg_tok = normalize_bot_token(str(form.get("telegram_bot_token") or ""))
        if tg_tok:
            with request.app.state.db.connect() as conn:
                PatchmonRepository(conn).set_setting("secret_telegram_bot_token", tg_tok)
            cfg.secrets.telegram_bot_token = tg_tok
        save_runtime_config_yaml(cfg)
        return RedirectResponse(url="/notifications?saved=Konfigurasi+Telegram+tersimpan", status_code=302)

    if section == "template":
        cfg.alerts.email.html_template = str(form.get("email_html_template") or "").strip()
        cfg.alerts.telegram.html_template = str(form.get("telegram_html_template") or "").strip()
        save_runtime_config_yaml(cfg)
        return RedirectResponse(url="/notifications?saved=Template+HTML+notifikasi+tersimpan", status_code=302)

    return RedirectResponse(url="/notifications", status_code=302)


# ------------------------------------------------------------------
# Menu 4: Pengaturan (Jadwal Scan, Diagnosis Sumber Resmi, Password)
# ------------------------------------------------------------------
@router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, saved: Optional[str] = None, error: Optional[str] = None) -> Response:
    denied = require_admin_html(request)
    if denied:
        return denied
    sess = get_current_session(request)
    assert sess is not None

    ctx, _ = _base_ctx(request, sess, "settings")
    with request.app.state.db.connect() as conn:
        repo = PatchmonRepository(conn)
        users = repo.list_users()
        invitations = repo.list_invitations()
        hub_public_url = str(repo.get_setting("hub_public_url", "") or request.app.state.config.hub_mode.public_url or "")
    ctx.update(
        {
            "cfg": request.app.state.config,
            "time_options": TIME_OPTIONS,
            "feed_rows": _build_feed_rows(ctx["feed_health"]),
            "is_default_password": is_using_default_password(request.app.state.db),
            "users": users,
            "invitations": invitations,
            "hub_public_url": hub_public_url,
            "saved": saved,
            "error": error,
        }
    )
    return templates.TemplateResponse(request, "settings.html", ctx)


@router.post("/settings")
async def settings_submit(request: Request) -> Response:
    sess = get_current_session(request)
    if not sess:
        return RedirectResponse(url="/login", status_code=302)
    if not is_admin(sess):
        return Response(status_code=403)

    form = await parse_json_or_form(request)
    verify_csrf(sess, form.get("csrf_token") or request.headers.get("X-CSRF-Token"))
    section = str(form.get("section") or "")
    cfg = request.app.state.config

    if section == "invite":
        email = str(form.get("email") or "").strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            return RedirectResponse(url="/settings?error=Format+email+tidak+valid", status_code=302)
        with request.app.state.db.connect() as conn:
            repo = PatchmonRepository(conn)
            if repo.get_user_by_email(email):
                return RedirectResponse(url="/settings?error=Email+sudah+terdaftar", status_code=302)
            raw_token = generate_token(32)
            from datetime import datetime, timedelta, timezone

            expires = (datetime.now(timezone.utc) + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
            repo.create_invitation(email, "viewer", sha256_hex(raw_token), expires, int(sess["user_id"]))
            hub_url = str(repo.get_setting("hub_public_url", "") or cfg.hub_mode.public_url or "").strip().rstrip("/")
        invite_url = f"{hub_url}/invite/{raw_token}" if hub_url else f"/invite/{raw_token}"
        invite_mail_cfg = cfg.alerts.email.model_copy(update={"to_addresses": [email]})
        ok, err = await send_email_message(
            cfg=invite_mail_cfg,
            password=cfg.secrets.smtp_password,
            subject="[patchmon] Undangan akses dashboard privat",
            text_body=f"Anda diundang melihat dashboard patchmon (Read-Only). Buka tautan berikut dalam 24 jam: {invite_url}",
            html_body=f"<p>Anda diundang melihat dashboard patchmon (Read-Only).</p><p><a href='{invite_url}'>{invite_url}</a></p><p>Tautan berlaku 24 jam.</p>",
        )
        if not ok:
            # SMTP belum aktif: tetap tampilkan tautan invite sekali saja ke Admin yang mengundang.
            ctx, _ = _base_ctx(request, sess, "settings")
            ctx.update({"email": email, "invite_url": invite_url, "smtp_error": err})
            return templates.TemplateResponse(request, "invite_link.html", ctx)
        return RedirectResponse(url="/settings?saved=Undangan+email+terkirim", status_code=302)

    if section == "invite_revoke":
        invite_id = int(form.get("invite_id") or 0)
        if invite_id:
            with request.app.state.db.connect() as conn:
                PatchmonRepository(conn).revoke_invitation(invite_id)
        return RedirectResponse(url="/settings?saved=Undangan+dicabut", status_code=302)

    if section == "user_revoke":
        user_id = int(form.get("user_id") or 0)
        if user_id and user_id != int(sess["user_id"]):
            with request.app.state.db.connect() as conn:
                PatchmonRepository(conn).conn.execute("UPDATE users SET is_active = 0 WHERE id = ?", (user_id,))
        return RedirectResponse(url="/settings?saved=Akses+user+dicabut", status_code=302)

    if section == "viewer_access":
        hub_url = str(form.get("hub_public_url") or "").strip().rstrip("/")
        cfg.hub_mode.public_url = hub_url
        with request.app.state.db.connect() as conn:
            PatchmonRepository(conn).set_setting("hub_public_url", hub_url)
        save_runtime_config_yaml(cfg)
        return RedirectResponse(url="/settings?saved=Alamat+privat+Hub+tersimpan", status_code=302)

    if section == "scanner":
        cfg.scanner.schedule_enabled = form.get("schedule_enabled") == "on"
        cfg.scanner.schedule_frequency = str(form.get("schedule_frequency") or "daily")
        cfg.scanner.schedule_cron_hint = str(form.get("schedule_cron_hint") or "08:00")
        raw_days = form.get("schedule_days")
        if isinstance(raw_days, list):
            cfg.scanner.schedule_days = [str(d) for d in raw_days if d]
        elif isinstance(raw_days, str) and raw_days:
            cfg.scanner.schedule_days = [raw_days]
        else:
            cfg.scanner.schedule_days = []
        save_runtime_config_yaml(cfg)
        return RedirectResponse(url="/settings?saved=Jadwal+scan+otomatis+tersimpan", status_code=302)

    if section == "password":
        cur_pw = str(form.get("current_password") or "")
        new_pw = str(form.get("new_password") or "")
        confirm_pw = str(form.get("confirm_password") or "")
        if len(new_pw) < 8:
            return RedirectResponse(url="/settings?error=Password+baru+minimal+8+karakter", status_code=302)
        if confirm_pw and new_pw != confirm_pw:
            return RedirectResponse(url="/settings?error=Konfirmasi+password+baru+tidak+cocok", status_code=302)
        with request.app.state.db.connect() as conn:
            repo = PatchmonRepository(conn)
            user = repo.get_user_by_id(int(sess["user_id"]))
            if not user or not verify_password(cur_pw, user["password_hash"]):
                return RedirectResponse(url="/settings?error=Password+saat+ini+salah", status_code=302)
            repo.update_user_password(int(user["id"]), hash_password(new_pw))
        return RedirectResponse(url="/settings?saved=Password+berhasil+diubah", status_code=302)

    return RedirectResponse(url="/settings", status_code=302)


# ------------------------------------------------------------------
# Redirects for Legacy Routes (Zero Broken Links)
# ------------------------------------------------------------------
@router.get("/findings")
async def legacy_findings_redirect() -> Response:
    return RedirectResponse(url="/", status_code=302)


@router.get("/fleet")
async def legacy_fleet_redirect() -> Response:
    return RedirectResponse(url="/servers", status_code=302)


@router.get("/fleet/{agent_id}")
async def legacy_fleet_detail_redirect(agent_id: str) -> Response:
    return RedirectResponse(url=f"/?server={agent_id}", status_code=302)


@router.get("/inventory")
async def legacy_inventory_redirect() -> Response:
    return RedirectResponse(url="/servers", status_code=302)


@router.get("/history")
async def legacy_history_redirect() -> Response:
    return RedirectResponse(url="/", status_code=302)
