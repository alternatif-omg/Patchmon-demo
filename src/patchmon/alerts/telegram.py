"""Optional Telegram Bot API alert sender (supports multiple comma-separated chat IDs & HTML template)."""

from __future__ import annotations

import html
import re
from typing import Any, Optional

import httpx


def normalize_bot_token(raw: str) -> str:
    """Trim whitespace/quotes and accidental leading 'bot' prefix from Telegram BotFather tokens."""
    cleaned = str(raw or "").strip().strip("'\"")
    cleaned = re.sub(r"^bot(?=\d+:)", "", cleaned, flags=re.IGNORECASE)
    return cleaned


def parse_chat_ids(raw: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for part in str(raw or "").split(","):
        cid = part.strip()
        if cid and cid not in seen:
            seen.add(cid)
            out.append(cid)
    return out


async def send_telegram_message(
    bot_token: str,
    chat_id: str,
    text: str,
    timeout_seconds: int = 15,
    proxy_url: Optional[str] = None,
    thread_id: str = "",
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> tuple[bool, Optional[str]]:
    """Send an HTML-formatted message via Telegram Bot API to one or more chat IDs."""
    token = normalize_bot_token(bot_token)
    chat_ids = parse_chat_ids(chat_id)
    if not token or not chat_ids:
        return False, "Telegram bot_token atau chat_id belum dikonfigurasi."
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    kwargs: dict[str, Any] = {"timeout": timeout_seconds}
    if proxy_url:
        kwargs["proxies"] = proxy_url
    if transport is not None:
        kwargs["transport"] = transport
    errors: list[str] = []
    sent_count = 0
    try:
        async with httpx.AsyncClient(**kwargs) as client:
            for cid in chat_ids:
                payload: dict[str, Any] = {
                    "chat_id": cid,
                    "text": text[:4096],
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                }
                if thread_id and str(thread_id).strip().isdigit():
                    payload["message_thread_id"] = int(str(thread_id).strip())
                try:
                    resp = await client.post(url, json=payload)
                    try:
                        data = resp.json()
                    except Exception:
                        data = {}
                    if resp.status_code >= 400 or not data.get("ok"):
                        desc = data.get("description") or f"HTTP {resp.status_code}"
                        errors.append(f"{cid}: {desc}")
                    else:
                        sent_count += 1
                except Exception as exc:
                    safe_err = str(exc).replace(token, "<TOKEN>")
                    errors.append(f"{cid}: {safe_err}")
        if sent_count > 0 and not errors:
            return True, None
        if sent_count > 0:
            return True, "; ".join(errors)
        return False, "; ".join(errors) or "Gagal mengirim pesan Telegram."
    except Exception as exc:
        return False, str(exc).replace(token, "<TOKEN>")


def escape_tg_html(val: str) -> str:
    return html.escape(val, quote=False)
