"""Optional SMTP email alert and weekly report sender (supports comma-separated recipients & HTML body)."""

from __future__ import annotations

import asyncio
import re
import smtplib
from email.message import EmailMessage
from typing import Iterable, Optional

from patchmon.config import EmailAlertConfig


_APP_PW_GROUPED_RE = re.compile(r"^[A-Za-z0-9]{4}(?:\s+[A-Za-z0-9]{4}){3}$")


def normalize_smtp_password(raw: str) -> str:
    """Normalize pasted Google App Passwords (e.g. 'abcd efgh ijkl mnop' -> 'abcdefghijklmnop')."""
    cleaned = str(raw or "").replace("\u00a0", " ").strip()
    if _APP_PW_GROUPED_RE.fullmatch(cleaned):
        return re.sub(r"\s+", "", cleaned)
    return cleaned


def parse_recipient_list(raw_recipients: Iterable[str] | str) -> list[str]:
    """Normalize comma-separated or list email recipients into clean unique addresses."""
    items: list[str] = []
    seen: set[str] = set()
    sources = [raw_recipients] if isinstance(raw_recipients, str) else list(raw_recipients)
    for entry in sources:
        for part in str(entry or "").split(","):
            addr = part.strip()
            if addr and addr.lower() not in seen:
                seen.add(addr.lower())
                items.append(addr)
    return items


def _send_smtp_blocking(
    cfg: EmailAlertConfig,
    password: str,
    subject: str,
    text_body: str,
    html_body: Optional[str] = None,
    attachment: Optional[tuple[str, bytes, str]] = None,
) -> tuple[bool, Optional[str]]:
    recipients = parse_recipient_list(cfg.to_addresses)
    if not cfg.smtp_host or not cfg.from_address or not recipients:
        return False, "Konfigurasi SMTP host, from_address, atau email tujuan belum lengkap."

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = cfg.from_address
    msg["To"] = ", ".join(recipients)
    msg.set_content(text_body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    if attachment:
        filename, content_bytes, mime = attachment
        maintype, _, subtype = mime.partition("/")
        msg.add_attachment(content_bytes, maintype=maintype, subtype=subtype or "octet-stream", filename=filename)

    smtp_user = (cfg.username or "").strip() or (cfg.from_address or "").strip()
    clean_pw = normalize_smtp_password(password)

    try:
        if cfg.use_ssl:
            with smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=20) as server:
                if smtp_user and clean_pw:
                    server.login(smtp_user, clean_pw)
                server.send_message(msg)
        else:
            with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=20) as server:
                if cfg.use_starttls:
                    server.starttls()
                if smtp_user and clean_pw:
                    server.login(smtp_user, clean_pw)
                server.send_message(msg)
        return True, None
    except smtplib.SMTPAuthenticationError as exc:
        detail = exc.smtp_error.decode("utf-8", errors="replace") if isinstance(exc.smtp_error, bytes) else str(exc.smtp_error)
        return False, f"Login SMTP ditolak ({exc.smtp_code}): periksa Username lengkap dan App Password. Detail: {detail[:180]}"
    except smtplib.SMTPServerDisconnected:
        return False, "Koneksi SMTP diputus server (biasanya karena Username/App Password salah atau port/enkripsi tidak cocok)."
    except Exception as exc:
        return False, str(exc)


async def send_email_message(
    cfg: EmailAlertConfig,
    password: str,
    subject: str,
    text_body: str,
    html_body: Optional[str] = None,
    attachment: Optional[tuple[str, bytes, str]] = None,
) -> tuple[bool, Optional[str]]:
    return await asyncio.to_thread(
        _send_smtp_blocking,
        cfg,
        password,
        subject,
        text_body,
        html_body,
        attachment,
    )
