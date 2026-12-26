import asyncio
from datetime import datetime, timezone
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.alerts.evaluator import AlertEvaluator
from patchmon.config import PatchmonConfig
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.engine.diff import apply_scan_diff
from patchmon.models import (
    FindingItem,
    HostSnapshot,
    PackageCategory,
    PackageItem,
    PatchStatus,
    Severity,
    VulnerabilityInfo,
)


def _sample_finding(
    vuln_id: str,
    sev: Severity,
    patch_status: PatchStatus,
    is_kev: bool = False,
    pkg_name: str = "openssl",
    remediation_cmd: str | None = None,
    vendor_status_note: str | None = None,
) -> FindingItem:
    pkg = PackageItem(
        category=PackageCategory.OS,
        ecosystem="Ubuntu:22.04:LTS",
        name=pkg_name,
        source_name=pkg_name,
        installed_version="3.0.2-0ubuntu1.16",
    )
    vuln = VulnerabilityInfo(
        vuln_id=vuln_id,
        severity=sev,
        is_kev=is_kev,
        nvd_url=f"https://nvd.nist.gov/vuln/detail/{vuln_id}",
    )
    f = FindingItem(
        package=pkg,
        vulnerability=vuln,
        patch_status=patch_status,
        fixed_version="3.0.2-0ubuntu1.18" if patch_status == PatchStatus.PATCHED_AVAILABLE else None,
        remediation_cmd=remediation_cmd,
        vendor_status_note=vendor_status_note,
        data_source="ubuntu_oval",
        vendor_url=f"https://ubuntu.com/security/{vuln_id}",
    )
    f.compute_fingerprint()
    return f


class TestDiffAndAntiSpamAlerts(unittest.TestCase):
    def test_diff_detects_new_and_patch_released(self) -> None:
        f_old = _sample_finding("CVE-2025-0001", Severity.HIGH, PatchStatus.UNPATCHED)
        f_new = _sample_finding("CVE-2026-0002", Severity.CRITICAL, PatchStatus.UNPATCHED, is_kev=True)
        f_old_now_patched = _sample_finding("CVE-2025-0001", Severity.HIGH, PatchStatus.PATCHED_AVAILABLE)

        prev_map = {
            f_old.fingerprint: {
                "fingerprint": f_old.fingerprint,
                "patch_status": PatchStatus.UNPATCHED.value,
                "first_seen_at": "2026-04-01T00:00:00Z",
            }
        }
        diff = apply_scan_diff([f_old_now_patched, f_new], prev_map, "2026-04-02T00:00:00Z", has_previous_scan=True)
        self.assertEqual(len(diff.new_findings), 1)
        self.assertEqual(diff.new_findings[0].vulnerability.vuln_id, "CVE-2026-0002")
        self.assertEqual(len(diff.patch_released_findings), 1)
        self.assertEqual(f_old_now_patched.prev_patch_status, PatchStatus.UNPATCHED.value)

    def test_alerts_disabled_by_default_and_quiet_hours_queue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "test.db")
            db.init_db()
            cfg = PatchmonConfig()
            self.assertFalse(cfg.alerts.enabled)

            snap = HostSnapshot(
                hostname="srv-01",
                os_name="Ubuntu",
                os_id="ubuntu",
                os_version="22.04",
                arch="x86_64",
                kernel_running="5.15.0-100-generic",
            )
            f_high = _sample_finding("CVE-2026-1000", Severity.HIGH, PatchStatus.UNPATCHED, is_kev=False)
            diff = apply_scan_diff([f_high], {}, "2026-04-02T00:00:00Z", has_previous_scan=False)

            ev = AlertEvaluator(cfg, db)
            res_off = asyncio.run(ev.evaluate_and_dispatch(None, "scheduled", snap, diff, []))
            self.assertEqual(res_off["status"], "disabled")

            # Enable alerts with quiet hours & daily window: 23:30 Asia/Jakarta = 16:30 UTC
            cfg.alerts.enabled = True
            cfg.alerts.telegram.enabled = True
            cfg.alerts.telegram.chat_id = "12345"
            quiet_utc = datetime(2026, 4, 2, 16, 30, tzinfo=timezone.utc)
            res_queued = asyncio.run(ev.evaluate_and_dispatch(None, "scheduled", snap, diff, [], now_utc=quiet_utc))
            self.assertEqual(res_queued["status"], "queued")
            self.assertEqual(res_queued["count"], 1)

            with db.connect() as conn:
                pending = PatchmonRepository(conn).list_pending_alert_queue()
                self.assertEqual(len(pending), 1)

    def test_multi_item_digest_renders_html_email_table(self) -> None:
        from unittest.mock import AsyncMock, patch

        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "test.db")
            db.init_db()
            cfg = PatchmonConfig()
            cfg.alerts.enabled = True
            cfg.alerts.email.enabled = True
            cfg.alerts.email.smtp_host = "127.0.0.1"
            cfg.alerts.email.from_address = "from@example.local"
            cfg.alerts.email.to_addresses = ["to@example.local"]
            cfg.alerts.schedule.delivery_mode = "digest_per_scan"
            cfg.alerts.schedule.quiet_hours.enabled = False

            findings = [
                _sample_finding(f"CVE-2026-100{i}", Severity.HIGH, PatchStatus.PATCHED_AVAILABLE)
                for i in range(6)
            ]
            snap = HostSnapshot(
                hostname="srv-multi",
                os_name="Ubuntu",
                os_id="ubuntu",
                os_version="24.04",
                arch="x86_64",
                kernel_running="6.8.0-100-generic",
            )
            diff = apply_scan_diff(findings, {}, "2026-04-02T00:00:00Z", has_previous_scan=True)
            ev = AlertEvaluator(cfg, db)
            mock_send = AsyncMock(return_value=(True, None))
            with patch("patchmon.alerts.evaluator.send_email_message", mock_send):
                res = asyncio.run(
                    ev.evaluate_and_dispatch(
                        None,
                        "scheduled",
                        snap,
                        diff,
                        [],
                        now_utc=datetime(2026, 4, 2, 3, 0, tzinfo=timezone.utc),
                    )
                )
            self.assertEqual(res["status"], "dispatched")
            html_sent = mock_send.call_args.kwargs["html_body"]
            self.assertIn("6 temuan baru perlu perhatian", html_sent)
            self.assertIn("dan 1 temuan lainnya", html_sent)
            self.assertIn("<table", html_sent)
            self.assertIn("Sudah Ada Patch", html_sent)
            self.assertIn("Mitigasi:", html_sent)

    def test_notifications_distinguish_patch_status_and_include_mitigation(self) -> None:
        from unittest.mock import AsyncMock, patch

        with tempfile.TemporaryDirectory() as tmp:
            db = DatabaseManager(Path(tmp) / "test.db")
            db.init_db()
            cfg = PatchmonConfig()
            cfg.alerts.enabled = True
            cfg.alerts.email.enabled = True
            cfg.alerts.email.smtp_host = "127.0.0.1"
            cfg.alerts.email.from_address = "from@example.local"
            cfg.alerts.email.to_addresses = ["to@example.local"]
            cfg.alerts.telegram.enabled = True
            cfg.alerts.telegram.chat_id = "12345"
            cfg.secrets.telegram_bot_token = "123:abc"
            cfg.alerts.schedule.delivery_mode = "digest_per_scan"
            cfg.alerts.schedule.quiet_hours.enabled = False

            f_patched = _sample_finding(
                "CVE-2026-2001",
                Severity.HIGH,
                PatchStatus.PATCHED_AVAILABLE,
                pkg_name="openssl",
                remediation_cmd="sudo apt update && sudo apt install --only-upgrade -y openssl",
            )
            f_unpatched = _sample_finding(
                "CVE-2026-2002",
                Severity.CRITICAL,
                PatchStatus.UNPATCHED,
                pkg_name="nginx",
                vendor_status_note="Mitigasi Resmi Canonical: Nonaktifkan modul HTTP/3 di nginx.conf",
            )
            snap = HostSnapshot(
                hostname="srv-mit",
                os_name="Ubuntu",
                os_id="ubuntu",
                os_version="24.04",
                arch="x86_64",
                kernel_running="6.8.0-100-generic",
            )
            ev = AlertEvaluator(cfg, db)

            # 1) Multi-item (1 patched + 1 unpatched with mitigation) -> Email + Telegram
            diff_multi = apply_scan_diff([f_patched, f_unpatched], {}, "2026-04-02T00:00:00Z", has_previous_scan=True)
            mock_email = AsyncMock(return_value=(True, None))
            mock_tg = AsyncMock(return_value=(True, None))
            with patch("patchmon.alerts.evaluator.send_email_message", mock_email), patch(
                "patchmon.alerts.evaluator.send_telegram_message", mock_tg
            ):
                res = asyncio.run(
                    ev.evaluate_and_dispatch(
                        None,
                        "scheduled",
                        snap,
                        diff_multi,
                        [],
                        now_utc=datetime(2026, 4, 2, 3, 0, tzinfo=timezone.utc),
                    )
                )
            self.assertEqual(res["status"], "dispatched")
            html_multi = mock_email.call_args.kwargs["html_body"]
            self.assertIn("Sudah Ada Patch", html_multi)
            self.assertIn("Belum Ada Patch · Ada Info Mitigasi", html_multi)
            self.assertIn("sudo apt install --only-upgrade -y openssl", html_multi)
            self.assertIn("Nonaktifkan modul HTTP/3", html_multi)
            tg_multi = mock_tg.call_args.kwargs["text"]
            self.assertIn("Sudah Ada Patch", tg_multi)
            self.assertIn("Belum Ada Patch · Ada Info Mitigasi", tg_multi)
            self.assertIn("Mitigasi: <code>sudo apt update", tg_multi)
            self.assertIn("Nonaktifkan modul HTTP/3", tg_multi)

            # 2) Single-item unpatched with Canonical mitigation -> uses default HTML templates
            f_unpatched2 = _sample_finding(
                "CVE-2026-2003",
                Severity.CRITICAL,
                PatchStatus.UNPATCHED,
                pkg_name="nginx",
                vendor_status_note="Mitigasi Resmi Canonical: Batasi endpoint /admin",
            )
            diff_single = apply_scan_diff([f_unpatched2], {}, "2026-04-03T00:00:00Z", has_previous_scan=True)
            mock_email2 = AsyncMock(return_value=(True, None))
            mock_tg2 = AsyncMock(return_value=(True, None))
            with patch("patchmon.alerts.evaluator.send_email_message", mock_email2), patch(
                "patchmon.alerts.evaluator.send_telegram_message", mock_tg2
            ):
                res2 = asyncio.run(
                    ev.evaluate_and_dispatch(
                        None,
                        "scheduled",
                        snap,
                        diff_single,
                        [],
                        now_utc=datetime(2026, 4, 3, 3, 0, tzinfo=timezone.utc),
                    )
                )
            self.assertEqual(res2["status"], "dispatched")
            self.assertIn("Belum Ada Patch · Ada Info Mitigasi", mock_email2.call_args.kwargs["html_body"])
            self.assertIn("Batasi endpoint /admin", mock_email2.call_args.kwargs["html_body"])
            self.assertIn("Belum Ada Patch · Ada Info Mitigasi", mock_tg2.call_args.kwargs["text"])
            self.assertIn("Batasi endpoint /admin", mock_tg2.call_args.kwargs["text"])


if __name__ == "__main__":
    unittest.main()
