import json
from pathlib import Path
import sys
import tempfile
import unittest

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.config import PatchmonConfig, ServerConfig
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.models import (
    EolRecord,
    FindingItem,
    HostSnapshot,
    PackageCategory,
    PackageItem,
    PatchStatus,
    Severity,
    VulnerabilityInfo,
)
from patchmon.security import hash_password
from patchmon.web.app import create_app


class TestWebAndPipeline(unittest.TestCase):
    def test_loopback_enforcement(self) -> None:
        with self.assertRaises(ValueError):
            ServerConfig(host="0.0.0.0")
        cfg_ok = ServerConfig(host="127.0.0.1")
        self.assertEqual(cfg_ok.host, "127.0.0.1")

    def test_end_to_end_dashboard_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "patchmon.db")
            db.init_db()
            cfg = PatchmonConfig()
            cfg.database.path = str(Path(tmp) / "patchmon.db")
            cfg.feeds.cache_dir = tmp
            (Path(tmp) / "cisa_kev.json").write_text(
                json.dumps(
                    {
                        "vulnerabilities": [
                            {
                                "cveID": "CVE-2026-9001",
                                "vendorProject": "OpenSSL",
                                "product": "libssl3",
                                "vulnerabilityName": "OpenSSL Buffer Test KEV",
                                "dateAdded": "2026-12-01",
                                "dueDate": "2026-12-15",
                                "shortDescription": "Buffer test short desc.",
                                "requiredAction": "Apply vendor mitigations immediately.",
                                "knownRansomwareCampaignUse": "Known",
                                "notes": "https://ubuntu.com/security/CVE-2026-9001",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            with db.connect() as conn:
                repo = PatchmonRepository(conn)
                repo.create_user("admin", hash_password("SecretPass123"))
                scan_id = repo.create_scan("cli")
                snap = HostSnapshot(
                    hostname="prod-app-01",
                    os_name="Ubuntu",
                    os_id="ubuntu",
                    os_version="22.04",
                    os_codename="jammy",
                    arch="x86_64",
                    kernel_running="5.15.0-119-generic",
                    kernel_latest_installed="5.15.0-124-generic",
                    kernel_reboot_pending=True,
                    reboot_required=True,
                    reboot_required_since="2026-04-01T00:00:00Z",
                    reboot_days_pending=9,
                    reboot_packages=["linux-image-5.15.0-124-generic"],
                )
                pkg = PackageItem(
                    category=PackageCategory.OS,
                    ecosystem="Ubuntu:22.04:LTS",
                    name="libssl3",
                    source_name="openssl",
                    installed_version="3.0.2-0ubuntu1.16",
                )
                vuln = VulnerabilityInfo(
                    vuln_id="CVE-2026-9001",
                    severity=Severity.CRITICAL,
                    cvss_score=9.8,
                    is_kev=True,
                    nvd_url="https://nvd.nist.gov/vuln/detail/CVE-2026-9001",
                    cve_org_url="https://www.cve.org/CVERecord?id=CVE-2026-9001",
                )
                finding = FindingItem(
                    package=pkg,
                    vulnerability=vuln,
                    patch_status=PatchStatus.UNPATCHED,
                    data_source="ubuntu_oval",
                    vendor_url="https://ubuntu.com/security/CVE-2026-9001",
                    vendor_status_raw="needed",
                    vendor_status_note="Belum ada patch resmi.",
                    is_new_in_scan=True,
                )
                finding.compute_fingerprint()
                eol = EolRecord(
                    product_type="os",
                    product_slug="ubuntu",
                    display_name="Ubuntu 22.04",
                    installed_version="22.04",
                    cycle="22.04",
                    eol_date="2027-04-01",
                    is_eol=False,
                    days_to_eol=100,
                    eol_status="supported",
                    reference_url="https://endoflife.date/ubuntu",
                )
                repo.save_scan_results(scan_id, snap, [pkg], [finding], [eol], duration_ms=1200)

            app = create_app(cfg, db)
            with TestClient(app) as client:
                # Unauthenticated API must return 401
                self.assertEqual(client.get("/api/v1/overview").status_code, 401)

                # Login page: password-only (no username field) + security reminder when using default password
                r_login_page = client.get("/login")
                self.assertEqual(r_login_page.status_code, 200)
                self.assertNotIn('name="username"', r_login_page.text)
                self.assertIn('name="password"', r_login_page.text)

                # Password-only API login
                r_login = client.post(
                    "/api/v1/auth/login",
                    json={"password": "SecretPass123"},
                )
                self.assertEqual(r_login.status_code, 200)
                csrf = r_login.json()["csrf_token"]

                # Overview & new v4 package grouping UI
                r_ov = client.get("/")
                self.assertEqual(r_ov.status_code, 200)
                self.assertIn("CVE-2026-9001", r_ov.text)
                self.assertIn("openssl", r_ov.text)
                self.assertIn("Exploited", r_ov.text)
                self.assertIn("Proxy / LB", r_ov.text)
                self.assertIn("theme-icon-moon", r_ov.text)
                self.assertIn("theme-icon-sun", r_ov.text)
                self.assertNotIn("Akses Server", r_ov.text)
                self.assertNotIn("Belum dipetakan", r_ov.text)
                self.assertNotIn("Sumber Resmi Terhubung", r_ov.text)
                self.assertNotIn("Urutan:", r_ov.text)
                self.assertIn("Sudah Paling Baru", r_ov.text)
                self.assertIn("Salin Prompt AI", r_ov.text)
                self.assertIn("ov-ai-prompt", r_ov.text)
                self.assertIn("CVE-2026-9001", r_ov.text)
                r_pkg_drw = client.get("/partials/drawer?key=pkg:unpatched:Sistem:os:ubuntu-22.04")
                self.assertEqual(r_pkg_drw.status_code, 200)
                self.assertIn("Daftar CVE dalam Paket Ini", r_pkg_drw.text)
                self.assertIn("CVE-2026-9001", r_pkg_drw.text)
                self.assertIn("Salin Prompt AI", r_pkg_drw.text)
                self.assertIn("CISA KEV", r_pkg_drw.text)
                self.assertIn('id="kev-pkg-1" hidden', r_pkg_drw.text)
                self.assertIn("OpenSSL Buffer Test KEV", r_pkg_drw.text)
                self.assertIn("Apply vendor mitigations immediately.", r_pkg_drw.text)
                self.assertEqual(client.get("/static/img/patchmon-logo.svg").status_code, 200)
                self.assertIn("patchmon-logo.svg", r_ov.text)
                r_topo = client.get("/topology")
                self.assertEqual(r_topo.status_code, 200)
                self.assertIn("Peta Aplikasi Otomatis", r_topo.text)
                self.assertEqual(client.get("/?tab=latest").status_code, 200)
                r_empty_search = client.get("/?q=tidak-ada-paket-xyz&exploited=&severity=&layer=&include_dev=&hide_peripheral=&show_all=")
                self.assertEqual(r_empty_search.status_code, 200)
                self.assertIn("Tidak ada paket terdampak CVE yang cocok", r_empty_search.text)
                r_srv = client.get("/servers")
                self.assertEqual(r_srv.status_code, 200)
                self.assertNotIn("Salin CLI", r_srv.text)
                r_notifications = client.get("/notifications")
                self.assertEqual(r_notifications.status_code, 200)
                self.assertIn("Live Preview", r_notifications.text)
                self.assertIn("['{' + '{severity}' + '}']", r_notifications.text)
                self.assertNotIn("Akun Saya", r_notifications.text)

                # UI-saved SMTP password (with copy-paste spaces, blank username, no per-card toggle) & Telegram Bot Token persist to DB
                from unit.test_email_smtp import _LocalMockSmtpServer

                mock_smtp = _LocalMockSmtpServer(expected_user="demo-sender@example.local", expected_pw="abcdefghijklmnop")
                try:
                    r_save_em = client.post(
                        "/notifications",
                        data={
                            "csrf_token": csrf,
                            "section": "email",
                            "smtp_host": "127.0.0.1",
                            "smtp_port": str(mock_smtp.port),
                            "smtp_encryption": "starttls",
                            "smtp_username": "",
                            "from_address": "demo-sender@example.local",
                            "smtp_password": "abcd efgh ijkl mnop",
                            "to_addresses": "demo-dest@example.local",
                        },
                    )
                    self.assertEqual(r_save_em.status_code, 200)
                    self.assertTrue(cfg.alerts.email.enabled)
                    self.assertEqual(cfg.alerts.email.username, "demo-sender@example.local")
                    self.assertEqual(cfg.secrets.smtp_password, "abcdefghijklmnop")
                    self.assertNotIn("abcdefghijklmnop", client.get("/notifications").text)

                    # Full WebUI test-send flow (use_starttls=False so plain mock SMTP completes DATA)
                    cfg.alerts.email.use_starttls = False
                    r_test_em = client.post(
                        "/api/v1/alerts/test",
                        headers={"X-CSRF-Token": csrf},
                        json={"channel": "email"},
                    )
                    self.assertEqual(r_test_em.status_code, 200, msg=r_test_em.text)
                    self.assertEqual(len(mock_smtp.messages), 1)
                finally:
                    mock_smtp.close()

                r_save_tg = client.post(
                    "/notifications",
                    data={
                        "csrf_token": csrf,
                        "section": "telegram",
                        "telegram_chat_id": "-100999888",
                        "telegram_bot_token": "999888:TGSECRET",
                    },
                )
                self.assertEqual(r_save_tg.status_code, 200)
                self.assertTrue(cfg.alerts.telegram.enabled)
                self.assertEqual(cfg.secrets.telegram_bot_token, "999888:TGSECRET")
                self.assertNotIn("999888:TGSECRET", client.get("/notifications").text)

                cfg_restarted = PatchmonConfig()
                cfg_restarted.database.path = cfg.database.path
                create_app(cfg_restarted, db)
                self.assertEqual(cfg_restarted.secrets.smtp_password, "abcdefghijklmnop")
                self.assertEqual(cfg_restarted.secrets.telegram_bot_token, "999888:TGSECRET")
                r_diagnosis = client.get("/diagnosis", follow_redirects=False)
                self.assertEqual(r_diagnosis.status_code, 302)
                self.assertNotIn('href="/diagnosis"', r_ov.text)
                r_topology = client.get("/topology")
                self.assertEqual(r_topology.status_code, 200)
                self.assertNotIn("Semua Aplikasi", r_topology.text)
                self.assertNotIn("Cannot read properties of null", r_topology.text)
                r_settings = client.get("/settings")
                self.assertEqual(r_settings.status_code, 200)
                self.assertNotIn("NVD API 2.0", r_settings.text)
                # Legacy routes redirect cleanly
                self.assertEqual(client.get("/findings", follow_redirects=False).status_code, 302)
                self.assertEqual(client.get("/fleet", follow_redirects=False).status_code, 302)
                self.assertEqual(client.get("/inventory", follow_redirects=False).status_code, 302)
                self.assertEqual(client.get("/history", follow_redirects=False).status_code, 302)

                # Feed health endpoint
                self.assertEqual(client.get("/api/v1/feeds/health").status_code, 200)

                # API findings & detail
                r_find = client.get("/api/v1/findings?patch_status=unpatched")
                self.assertEqual(r_find.status_code, 200)
                self.assertEqual(r_find.json()["total"], 1)
                fid = r_find.json()["items"][0]["id"]
                fp = r_find.json()["items"][0]["fingerprint"]

                # CSRF required on mutation
                self.assertEqual(
                    client.patch(f"/api/v1/findings/{fp}/triage", json={"status": "acknowledged"}).status_code,
                    403,
                )
                r_triage = client.patch(
                    f"/api/v1/findings/{fp}/triage",
                    headers={"X-CSRF-Token": csrf},
                    json={"status": "acknowledged", "note": "Mitigated via WAF"},
                )
                self.assertEqual(r_triage.status_code, 200)

                # Exports
                self.assertEqual(client.get("/api/v1/reports/export?format=html").status_code, 200)
                self.assertEqual(client.get("/api/v1/reports/export?format=csv").status_code, 200)
                self.assertEqual(client.get("/api/v1/reports/export?format=json").status_code, 200)
                r_pdf = client.get("/api/v1/reports/export?format=pdf")
                self.assertEqual(r_pdf.status_code, 200)
                self.assertTrue(r_pdf.content.startswith(b"%PDF-"))
                self.assertEqual(client.get(f"/partials/findings/{fid}").status_code, 200)

                # Agent create -> flash token display survives reload & rotate works
                r_add = client.post(
                    "/servers/agents",
                    data={
                        "csrf_token": csrf,
                        "action": "create",
                        "hub_public_url": "http://203.0.113.10:8443",
                        "agent_id": "ec2-test-01",
                        "display_name": "AWS Lab",
                    },
                    follow_redirects=False,
                )
                self.assertEqual(r_add.status_code, 302)
                loc1 = r_add.headers["location"]
                self.assertIn("/servers?flash=", loc1)
                r_flash1 = client.get(loc1)
                self.assertEqual(r_flash1.status_code, 200)
                self.assertIn("ec2-test-01", r_flash1.text)
                self.assertIn("Siap Dihubungkan", r_flash1.text)
                self.assertNotIn("patchmon join", r_flash1.text)
                self.assertIn("-e HUB=http://203.0.113.10:8443 -e ID=ec2-test-01 -e TOKEN=", r_flash1.text)
                self.assertIn("docker run -d --name patchmon-agent", r_flash1.text)
                # Refreshing the flash URL within TTL still displays the commands
                self.assertIn("Siap Dihubungkan", client.get(loc1).text)
                # Plain /servers omits the ephemeral token box
                r_plain = client.get("/servers")
                self.assertNotIn("Siap Dihubungkan", r_plain.text)
                self.assertIn("Buat Ulang Token", r_plain.text)

                # Rotate token preserves display_name and issues a new flash command
                r_rot = client.post(
                    "/servers/agents",
                    data={"csrf_token": csrf, "action": "rotate", "agent_id": "ec2-test-01"},
                    follow_redirects=False,
                )
                self.assertEqual(r_rot.status_code, 302)
                loc2 = r_rot.headers["location"]
                self.assertNotEqual(loc1, loc2)
                r_flash2 = client.get(loc2)
                self.assertIn("AWS Lab", r_flash2.text)
                self.assertIn("-e HUB=http://203.0.113.10:8443 -e ID=ec2-test-01 -e TOKEN=", r_flash2.text)
                self.assertNotIn("patchmon join", r_flash2.text)

                # Delete agent clears flash
                r_del = client.post(
                    "/servers/agents",
                    data={"csrf_token": csrf, "action": "delete", "agent_id": "ec2-test-01"},
                    follow_redirects=False,
                )
                self.assertEqual(r_del.status_code, 302)
                self.assertNotIn("Siap Dihubungkan", client.get(loc2).text)

    def test_invite_viewer_rbac_and_privacy(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "patchmon.db")
            db.init_db()
            cfg = PatchmonConfig()
            cfg.database.path = str(Path(tmp) / "patchmon.db")
            cfg.feeds.cache_dir = tmp
            (Path(tmp) / "cisa_kev.json").write_text(
                json.dumps(
                    {
                        "vulnerabilities": [
                            {
                                "cveID": "CVE-2026-9001",
                                "vendorProject": "OpenSSL",
                                "product": "libssl3",
                                "vulnerabilityName": "OpenSSL Buffer Test KEV",
                                "dateAdded": "2026-12-01",
                                "dueDate": "2026-12-15",
                                "shortDescription": "Buffer test short desc.",
                                "requiredAction": "Apply vendor mitigations immediately.",
                                "knownRansomwareCampaignUse": "Known",
                                "notes": "https://ubuntu.com/security/CVE-2026-9001",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with db.connect() as conn:
                repo = PatchmonRepository(conn)
                repo.create_user("admin", hash_password("SecretPass123"))
            app = create_app(cfg, db)
            with TestClient(app) as admin:
                r = admin.post("/api/v1/auth/login", json={"password": "SecretPass123"})
                csrf = r.json()["csrf_token"]
                with patch("patchmon.web.routes_ui.send_email_message", return_value=(True, None)):
                    r_inv = admin.post(
                        "/settings",
                        data={"csrf_token": csrf, "section": "invite", "email": "viewer@example.id"},
                        follow_redirects=False,
                    )
                self.assertEqual(r_inv.status_code, 302)
                with db.connect() as conn:
                    invite = PatchmonRepository(conn).list_invitations()[0]
                self.assertEqual(invite["email"], "viewer@example.id")

                # Invalid invite token is rejected.
                self.assertEqual(admin.get("/invite/not-a-real-token").status_code, 404)

                # Create a valid token and activate through the public invite page.
                from patchmon.security import generate_token, sha256_hex
                from datetime import datetime, timedelta, timezone
                raw = generate_token(32)
                expires = (datetime.now(timezone.utc) + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
                with db.connect() as conn:
                    PatchmonRepository(conn).create_invitation("viewer2@example.id", "viewer", sha256_hex(raw), expires, 1)
                r_get = admin.get(f"/invite/{raw}")
                self.assertEqual(r_get.status_code, 200)
                self.assertIn("viewer2@example.id", r_get.text)
                r_bad = admin.post(f"/invite/{raw}", data={"password": "short", "confirm_password": "short"})
                self.assertEqual(r_bad.status_code, 400)
                r_act = admin.post(f"/invite/{raw}", data={"password": "ViewerPass123", "confirm_password": "ViewerPass123"}, follow_redirects=False)
                self.assertEqual(r_act.status_code, 302)
                self.assertEqual(r_act.headers.get("location"), "/")
                self.assertTrue(r_act.cookies.get("patchmon_session"))
                # Reusing the same token must fail.
                self.assertEqual(admin.post(f"/invite/{raw}", data={"password": "ViewerPass123", "confirm_password": "ViewerPass123"}).status_code, 404)

            with TestClient(app) as viewer:
                r_vpn_login = viewer.get("http://100.64.0.10:28080/login")
                self.assertNotIn("Masuk sebagai Admin Lokal", r_vpn_login.text)
                self.assertIn("Akses Tim (Read-Only)", r_vpn_login.text)
                self.assertIn('name="email"', r_vpn_login.text)
                self.assertNotIn("margin-bottom:12px;display:none;", r_vpn_login.text)
                r_local_login = viewer.get("http://127.0.0.1:8089/login")
                self.assertIn("margin-bottom:12px;display:none;", r_local_login.text)
                r_v = viewer.post("/login", data={"email": "viewer2@example.id", "password": "ViewerPass123"}, follow_redirects=False)
                self.assertEqual(r_v.status_code, 302)
                # Viewer can read Ringkasan, Peta Aplikasi & own Account page.
                self.assertEqual(viewer.get("/").status_code, 200)
                self.assertEqual(viewer.get("/topology").status_code, 200)
                self.assertEqual(viewer.get("/account").status_code, 200)
                # Viewer cannot access System routes or mutations.
                for path in ("/servers", "/notifications", "/settings"):
                    self.assertEqual(viewer.get(path).status_code, 403)
                self.assertEqual(viewer.post("/partials/scan-trigger", data={}).status_code, 403)
                # Admin remains able to access System pages and /servers ingest URL stays isolated from /settings invite URL.
                with TestClient(app) as admin2:
                    csrf2 = admin2.post("/api/v1/auth/login", json={"password": "SecretPass123"}).json()["csrf_token"]
                    admin2.post("/settings", data={"csrf_token": csrf2, "section": "viewer_access", "hub_public_url": "http://100.64.0.10:28080"})
                    r_ag = admin2.post("/servers/agents", data={"csrf_token": csrf2, "action": "create", "hub_ingest_url": "https://203.0.113.10:8443", "agent_id": "srv-iso"}, follow_redirects=True)
                    self.assertEqual(r_ag.status_code, 200)
                    self.assertIn("com.centurylinklabs.watchtower.enable=true", r_ag.text)
                    self.assertIn("patchmon-watchtower", r_ag.text)
                    self.assertIn("TZ=Asia/Jakarta", r_ag.text)
                    self.assertIn("--label-enable --cleanup --schedule", r_ag.text)
                    self.assertIn("https://203.0.113.10:8443", r_ag.text)
                    self.assertIn("http://100.64.0.10:28080", admin2.get("/settings").text)
                    self.assertEqual(admin2.get("/settings").status_code, 200)

    def test_default_password_reminder_and_autoprune(self) -> None:
        from patchmon.alerts.email_smtp import parse_recipient_list
        from patchmon.alerts.templates import DEFAULT_EMAIL_HTML_TEMPLATE, render_notification_template

        # Comma-separated multi-email parsing
        parsed = parse_recipient_list("a@ex.com, b@ex.com, a@ex.com , , c@ex.com")
        self.assertEqual(parsed, ["a@ex.com", "b@ex.com", "c@ex.com"])

        # Safe HTML template rendering
        html_out = render_notification_template(
            DEFAULT_EMAIL_HTML_TEMPLATE,
            {"server_name": "vps-app-01", "cve_id": "CVE-2026-1", "severity": "CRITICAL", "cvss_score": "9.8"},
        )
        self.assertIn("vps-app-01", html_out)
        self.assertIn("CVE-2026-1", html_out)

        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "patchmon.db")
            db.init_db()
            cfg = PatchmonConfig()
            cfg.database.path = str(Path(tmp) / "patchmon.db")
            cfg.feeds.cache_dir = tmp
            (Path(tmp) / "cisa_kev.json").write_text(
                json.dumps(
                    {
                        "vulnerabilities": [
                            {
                                "cveID": "CVE-2026-9001",
                                "vendorProject": "OpenSSL",
                                "product": "libssl3",
                                "vulnerabilityName": "OpenSSL Buffer Test KEV",
                                "dateAdded": "2026-12-01",
                                "dueDate": "2026-12-15",
                                "shortDescription": "Buffer test short desc.",
                                "requiredAction": "Apply vendor mitigations immediately.",
                                "knownRansomwareCampaignUse": "Known",
                                "notes": "https://ubuntu.com/security/CVE-2026-9001",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            with db.connect() as conn:
                repo = PatchmonRepository(conn)
                repo.create_user("admin", hash_password("admin123"))
                # Create two scans and verify prune_previous_scans removes old one
                s1 = repo.create_scan("cli")
                snap = HostSnapshot(hostname="h1", os_name="Ubuntu", os_id="ubuntu", os_version="24.04", arch="x86_64", kernel_running="6.8.0")
                repo.save_scan_results(s1, snap, [], [], [], 100)
                s2 = repo.create_scan("cli")
                repo.save_scan_results(s2, snap, [], [], [], 100)
                removed = repo.prune_previous_scans(s2)
                self.assertEqual(removed, 1)
                self.assertIsNone(repo.get_scan(s1))
                self.assertIsNotNone(repo.get_scan(s2))

            app = create_app(cfg, db)
            with TestClient(app) as client:
                # Login page shows default admin123 warning
                r_lp = client.get("/login")
                self.assertEqual(r_lp.status_code, 200)
                self.assertIn("admin123", r_lp.text)
                self.assertNotIn('name="username"', r_lp.text)

                # Login with password-only admin123
                r_login = client.post("/api/v1/auth/login", json={"password": "admin123"})
                self.assertEqual(r_login.status_code, 200)
                csrf = r_login.json()["csrf_token"]

                # Settings also warns until changed
                self.assertIn("admin123", client.get("/settings").text)

                # Change password
                r_ch = client.post(
                    "/api/v1/auth/change-password",
                    headers={"X-CSRF-Token": csrf},
                    json={"current_password": "admin123", "new_password": "NewStrongPassword99!"},
                )
                self.assertEqual(r_ch.status_code, 200)
                self.assertNotIn("admin123", client.get("/settings").text)


if __name__ == "__main__":
    unittest.main()
