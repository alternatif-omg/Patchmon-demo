"""Session authentication, CSRF verification, and login rate limiting."""

from __future__ import annotations

import hmac
import json
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import parse_qs

from fastapi import HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse

from patchmon.config import PatchmonConfig
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.security import generate_token, sha256_hex, verify_password


SESSION_COOKIE_NAME = "patchmon_session"
DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "admin123"


def is_using_default_password(db: DatabaseManager) -> bool:
    """Return True if the primary admin account still uses the initial default password."""
    with db.connect() as conn:
        user = PatchmonRepository(conn).get_user_by_username(DEFAULT_ADMIN_USERNAME)
        if not user:
            return False
        return verify_password(DEFAULT_ADMIN_PASSWORD, str(user["password_hash"]))


class LoginRateLimiter:
    """Simple sliding-window per-IP rate limiter for login attempts."""

    def __init__(self, max_attempts_per_min: int = 5) -> None:
        self.max_attempts = max(1, max_attempts_per_min)
        self._attempts: dict[str, list[float]] = defaultdict(list)

    def check_and_record(self, client_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        recent = [t for t in self._attempts[client_ip] if t >= cutoff]
        self._attempts[client_ip] = recent
        if len(recent) >= self.max_attempts:
            return False
        recent.append(now)
        return True

    def reset(self, client_ip: str) -> None:
        self._attempts.pop(client_ip, None)


async def parse_json_or_form(request: Request) -> dict[str, Any]:
    """Parse JSON or application/x-www-form-urlencoded request body without external multipart dependency."""
    ctype = (request.headers.get("content-type") or "").lower()
    raw = await request.body()
    if not raw:
        return {}
    if "application/json" in ctype:
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    parsed = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True)
    return {k: (v[0] if len(v) == 1 else v) for k, v in parsed.items()}


def authenticate_user(
    db: DatabaseManager,
    config: PatchmonConfig,
    username: str,
    password: str,
    client_ip: str = "127.0.0.1",
) -> Optional[dict[str, Any]]:
    """Validate credentials and create a new session in SQLite.

    Empty identifier logs in as the local admin (password-only mode); an email
    identifier resolves an invited viewer account.
    """
    ident = (username or "").strip()
    with db.connect() as conn:
        repo = PatchmonRepository(conn)
        user = repo.get_user_by_email(ident) if "@" in ident else repo.get_user_by_username(ident or DEFAULT_ADMIN_USERNAME)
        if not user or not verify_password(password, user["password_hash"]):
            return None

        raw_token = generate_token(32)
        token_hash = sha256_hex(raw_token)
        csrf_token = generate_token(24)
        expires_at = (
            datetime.now(timezone.utc) + timedelta(hours=config.server.session_ttl_hours)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        repo.cleanup_expired_sessions()
        repo.create_session(
            token_hash=token_hash,
            user_id=int(user["id"]),
            csrf_token=csrf_token,
            expires_at=expires_at,
            client_ip=client_ip,
        )
        repo.touch_user_login(int(user["id"]))

    return {
        "raw_token": raw_token,
        "csrf_token": csrf_token,
        "user_id": int(user["id"]),
        "username": user["username"],
        "email": user.get("email") or "",
        "role": user["role"],
        "expires_at": expires_at,
    }


def get_current_session(request: Request) -> Optional[dict[str, Any]]:
    """Resolve authenticated session from cookie."""
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        return None
    db: DatabaseManager = request.app.state.db
    token_hash = sha256_hex(raw_token)
    with db.connect() as conn:
        return PatchmonRepository(conn).get_session(token_hash)


def require_api_session(request: Request) -> dict[str, Any]:
    sess = get_current_session(request)
    if not sess:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    return sess


def is_admin(session: Optional[dict[str, Any]]) -> bool:
    return bool(session and str(session.get("role") or "").lower() == "admin")


def require_admin_session(request: Request) -> dict[str, Any]:
    sess = require_api_session(request)
    if not is_admin(sess):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return sess


def require_admin_html(request: Request) -> Optional[Response]:
    sess = get_current_session(request)
    if not sess:
        return RedirectResponse(url="/login", status_code=302)
    if not is_admin(sess):
        return HTMLResponse("Akses ditolak (403): khusus Admin.", status_code=403)
    return None


def verify_csrf(session: dict[str, Any], provided_token: Optional[str]) -> None:
    expected = str(session.get("csrf_token") or "")
    if not provided_token or not expected or not hmac.compare_digest(expected, provided_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid CSRF token")
