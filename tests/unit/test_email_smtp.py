from __future__ import annotations

import asyncio
import base64
import json
import socket
import sys
import threading
import unittest
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.alerts.email_smtp import _send_smtp_blocking, normalize_smtp_password
from patchmon.alerts.telegram import normalize_bot_token, send_telegram_message
from patchmon.config import EmailAlertConfig


class _LocalMockSmtpServer:
    """Minimal RFC 5321 local mock SMTP server verifying AUTH PLAIN/LOGIN and DATA without internet."""

    def __init__(self, expected_user: str, expected_pw: str) -> None:
        self.expected_user = expected_user
        self.expected_pw = expected_pw
        self.messages: list[dict[str, object]] = []
        self.auth_attempts: list[tuple[str, str]] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port = int(self._sock.getsockname()[1])
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop:
            try:
                self._sock.settimeout(0.2)
                conn, _ = self._sock.accept()
            except OSError:
                continue
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        with conn:
            fh = conn.makefile("rwb", buffering=0)
            fh.write(b"220 mock.smtp.local ESMTP\r\n")
            mail_from = ""
            rcpt_to: list[str] = []
            while True:
                raw = fh.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                up = line.upper()
                if up.startswith("EHLO ") or up.startswith("HELO "):
                    fh.write(b"250-mock.smtp.local\r\n250 AUTH PLAIN LOGIN\r\n")
                elif up.startswith("AUTH PLAIN "):
                    token = line.split(" ", 2)[2]
                    parts = base64.b64decode(token).split(b"\x00")
                    user = parts[1].decode() if len(parts) > 2 else ""
                    pw = parts[2].decode() if len(parts) > 2 else ""
                    self.auth_attempts.append((user, pw))
                    if user == self.expected_user and pw == self.expected_pw:
                        fh.write(b"235 2.7.0 Authentication successful\r\n")
                    else:
                        fh.write(b"535 5.7.8 Username and Password not accepted\r\n")
                elif up.startswith("AUTH LOGIN"):
                    parts = line.split(" ", 2)
                    if len(parts) == 3:
                        user = base64.b64decode(parts[2]).decode()
                    else:
                        fh.write(b"334 VXNlcm5hbWU6\r\n")
                        user = base64.b64decode(fh.readline().strip()).decode()
                    fh.write(b"334 UGFzc3dvcmQ6\r\n")
                    pw = base64.b64decode(fh.readline().strip()).decode()
                    self.auth_attempts.append((user, pw))
                    if user == self.expected_user and pw == self.expected_pw:
                        fh.write(b"235 2.7.0 Authentication successful\r\n")
                    else:
                        fh.write(b"535 5.7.8 Username and Password not accepted\r\n")
                elif up.startswith("MAIL FROM:"):
                    mail_from = line[10:].strip("<> ")
                    fh.write(b"250 Ok\r\n")
                elif up.startswith("RCPT TO:"):
                    rcpt_to.append(line[8:].strip("<> "))
                    fh.write(b"250 Ok\r\n")
                elif up == "DATA":
                    fh.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    chunks: list[bytes] = []
                    while True:
                        d = fh.readline()
                        if not d or d in (b".\r\n", b".\n"):
                            break
                        chunks.append(d)
                    self.messages.append({"from": mail_from, "to": rcpt_to, "body": b"".join(chunks).decode("utf-8", errors="replace")})
                    fh.write(b"250 2.0.0 Queued\r\n")
                elif up == "QUIT":
                    fh.write(b"221 Bye\r\n")
                    break
                else:
                    fh.write(b"250 Ok\r\n")

    def close(self) -> None:
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


class TestEmailSmtp(unittest.TestCase):
    def test_app_password_spaces_stripped_and_username_falls_back_to_from(self) -> None:
        self.assertEqual(normalize_smtp_password("  abcd efgh ijkl mnop  "), "abcdefghijklmnop")
        self.assertEqual(normalize_smtp_password("regular-pw with-space"), "regular-pw with-space")

        srv = _LocalMockSmtpServer(expected_user="tester@example.local", expected_pw="abcdefghijklmnop")
        try:
            cfg = EmailAlertConfig(
                enabled=True,
                smtp_host="127.0.0.1",
                smtp_port=srv.port,
                use_starttls=False,
                use_ssl=False,
                username="",
                from_address="tester@example.local",
                to_addresses=["dest@example.local"],
            )
            ok, err = _send_smtp_blocking(
                cfg,
                "abcd efgh ijkl mnop",
                "[patchmon] Mock Test",
                "Isi teks uji",
                "<b>Isi HTML uji</b>",
            )
            self.assertTrue(ok, msg=err)
            self.assertIsNone(err)
            self.assertEqual(srv.auth_attempts, [("tester@example.local", "abcdefghijklmnop")])
            self.assertEqual(len(srv.messages), 1)
            self.assertIn("[patchmon] Mock Test", str(srv.messages[0]["body"]))
            self.assertIn("Isi HTML uji", str(srv.messages[0]["body"]))
        finally:
            srv.close()

    def test_bad_credentials_return_clear_535_error(self) -> None:
        srv = _LocalMockSmtpServer(expected_user="tester@example.local", expected_pw="abcdefghijklmnop")
        try:
            cfg = EmailAlertConfig(
                enabled=True,
                smtp_host="127.0.0.1",
                smtp_port=srv.port,
                use_starttls=False,
                use_ssl=False,
                username="",
                from_address="tester@example.local",
                to_addresses=["dest@example.local"],
            )
            ok, err = _send_smtp_blocking(cfg, "wrongpassword", "Subj", "Body")
            self.assertFalse(ok)
            self.assertIn("535", err or "")
        finally:
            srv.close()


class TestTelegramAlerts(unittest.TestCase):
    def test_telegram_normalizes_token_sends_and_never_leaks_token_on_error(self) -> None:
        self.assertEqual(normalize_bot_token("  bot123456:AAH_TEST  "), "123456:AAH_TEST")
        captured: list[dict[str, object]] = []

        def handler_ok(req: httpx.Request) -> httpx.Response:
            captured.append({"url": str(req.url), "body": json.loads(req.content)})
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})

        ok, err = asyncio.run(
            send_telegram_message(
                bot_token="bot123456:AAH_SECRET",
                chat_id="-100999",
                text="<b>Tes Alert</b>",
                thread_id="42",
                transport=httpx.MockTransport(handler_ok),
            )
        )
        self.assertTrue(ok, msg=err)
        self.assertIsNone(err)
        self.assertEqual(captured[0]["url"], "https://api.telegram.org/bot123456:AAH_SECRET/sendMessage")
        self.assertEqual(captured[0]["body"]["message_thread_id"], 42)

        def handler_err(req: httpx.Request) -> httpx.Response:
            return httpx.Response(400, json={"ok": False, "description": "Bad Request: chat not found"})

        ok2, err2 = asyncio.run(
            send_telegram_message(
                bot_token="123456:AAH_SECRET",
                chat_id="-100000",
                text="halo",
                transport=httpx.MockTransport(handler_err),
            )
        )
        self.assertFalse(ok2)
        self.assertIn("chat not found", err2 or "")
        self.assertNotIn("AAH_SECRET", err2 or "")


class TestWeeklyFleetReport(unittest.TestCase):
    def test_weekly_email_uses_inline_fleet_summary_and_pdf_default(self) -> None:
        import tempfile
        from email import message_from_string
        from unittest.mock import patch
        from patchmon.config import PatchmonConfig, SecretsConfig
        from patchmon.db import DatabaseManager
        from patchmon.reports.exporter import ReportExporter

        srv = _LocalMockSmtpServer(expected_user="ops@example.local", expected_pw="secret123")
        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                db = DatabaseManager(str(Path(tmpdir) / "test.db"))
                db.init_db()
                cfg = PatchmonConfig(secrets=SecretsConfig(smtp_password="secret123"))
                cfg.alerts.email = EmailAlertConfig(
                    enabled=True,
                    smtp_host="127.0.0.1",
                    smtp_port=srv.port,
                    use_starttls=False,
                    use_ssl=False,
                    username="ops@example.local",
                    from_address="ops@example.local",
                    to_addresses=["boss@example.local"],
                )
                fake_unified = {
                    "servers": [
                        {
                            "id": "hub-self",
                            "name": "app-srv-01",
                            "os": "Ubuntu 24.04",
                            "status": "online",
                            "reboot_required": False,
                            "reboot_days_pending": 0,
                            "eol_count": 1,
                            "last_scan": "2026-12-25 09:20",
                            "eol_records": [
                                {"is_eol": True, "product_slug": "php", "display_name": "PHP 7.4", "installed_version": "7.4.33", "cycle": "7.4", "eol_date": "2022-11-28"}
                            ],
                        }
                    ],
                    "findings": [
                        {
                            "server_id": "hub-self",
                            "server_name": "app-srv-01",
                            "server_os": "Ubuntu 24.04",
                            "vuln_id": "CVE-2026-9999",
                            "package_name": "nginx",
                            "source_name": "nginx",
                            "ecosystem": "deb",
                            "installed_version": "1.24.0",
                            "fixed_version": "",
                            "severity": "CRITICAL",
                            "cvss_score": 9.8,
                            "patch_bucket": "unpatched",
                            "patch_status": "unpatched",
                            "is_kev": True,
                            "has_poc": True,
                            "vendor_status_note": "Mitigasi resmi Canonical: Batasi akses admin via firewall",
                            "remediation_cmd": "",
                            "instance_name": "demo-laravel",
                            "layer_type": "proxy",
                            "summary": "Critical nginx issue",
                            "is_dev": False,
                            "is_peripheral": False,
                        }
                    ],
                    "up_to_date": [],
                }
                with patch("patchmon.web.dashboard_data.load_unified_state", return_value=fake_unified):
                    ok, err = asyncio.run(ReportExporter(db).send_weekly_email(cfg))
                self.assertTrue(ok, msg=err)
                self.assertEqual(len(srv.messages), 1)
                msg = message_from_string(str(srv.messages[0]["body"]))
                html_parts = [p.get_payload(decode=True).decode("utf-8", "replace") for p in msg.walk() if p.get_content_type() == "text/html"]
                self.assertTrue(any("Sinkron dengan Dashboard" in h and "Batasi akses admin via firewall" in h and "demo-laravel" in h and "2026-12-25" in h and "2026-01-01" not in h for h in html_parts))
                atts = [p for p in msg.walk() if p.get_filename()]
                self.assertEqual(len(atts), 1)
                self.assertEqual(atts[0].get_filename(), "patchmon-ringkasan-mingguan-2026-12-25.pdf")
                self.assertTrue(atts[0].get_payload(decode=True).startswith(b"%PDF-1.4"))
            finally:
                srv.close()


if __name__ == "__main__":
    unittest.main()
