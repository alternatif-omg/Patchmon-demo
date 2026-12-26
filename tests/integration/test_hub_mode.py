import asyncio
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.config import PatchmonConfig
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.hub_client import push_snapshot_to_hub
from patchmon.models import (
    FindingItem,
    HostSnapshot,
    PackageCategory,
    PackageItem,
    PatchStatus,
    Severity,
    VulnerabilityInfo,
)
from patchmon.security import hash_password
from patchmon.web.app import create_app, create_ingest_app


def _make_snapshot_payload(hostname: str, cve_id: str | None, patch_status: str = "unpatched") -> dict:
    findings = []
    cnt_crit = 0
    cnt_unp = 0
    cnt_kev = 0
    if cve_id:
        cnt_crit = 1
        cnt_unp = 1 if patch_status == "unpatched" else 0
        cnt_kev = 1
        findings.append(
            {
                "vuln_id": cve_id,
                "package_name": "libssl3",
                "ecosystem": "Ubuntu:22.04:LTS",
                "installed_version": "3.0.2-0ubuntu1.16",
                "fixed_version": None if patch_status == "unpatched" else "3.0.2-0ubuntu1.18",
                "patch_status": patch_status,
                "severity": "CRITICAL",
                "cvss_score": 9.8,
                "is_kev": True,
                "vendor_url": f"https://ubuntu.com/security/{cve_id}",
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            }
        )
    return {
        "schema_version": 1,
        "agent_version": "0.1.0",
        "scan": {"started_at": "2026-12-18T02:00:00Z", "total_packages": 210, "upgradable_packages": 3},
        "host": {
            "hostname": hostname,
            "os_name": "Ubuntu",
            "os_version": "22.04",
            "arch": "x86_64",
            "kernel_running": "5.15.0-119-generic",
            "reboot_required": hostname == "prod-web-01",
            "reboot_days_pending": 9 if hostname == "prod-web-01" else 0,
        },
        "summary": {
            "total_packages": 210,
            "upgradable_packages": 3,
            "critical": cnt_crit,
            "high": 0,
            "medium": 0,
            "low": 0,
            "unpatched": cnt_unp,
            "kev": cnt_kev,
            "eol": 0,
        },
        "findings": findings,
        "upgradable_packages": [],
        "eol": [],
    }


class TestHubMode(unittest.TestCase):
    def test_isolated_ingest_and_multi_server_fleet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hub_db = DatabaseManager(Path(tmp) / "hub.db")
            hub_db.init_db()
            hub_cfg = PatchmonConfig()
            hub_cfg.database.path = str(Path(tmp) / "hub.db")
            hub_cfg.hub_mode.role = "hub"
            hub_cfg.hub_mode.ingest_host = "10.8.0.1"
            hub_cfg.hub_mode.ingest_port = 8443

            with hub_db.connect() as conn:
                PatchmonRepository(conn).create_user("admin", hash_password("HubAdminPass123"))

            admin_app = create_app(hub_cfg, hub_db)
            ingest_app = create_ingest_app(hub_cfg, hub_db)

            # 1. Verify isolated ingest app exposes ONLY ingest & health (no UI/settings/docs)
            with TestClient(ingest_app) as ing_client:
                self.assertEqual(ing_client.get("/api/v1/health").status_code, 200)
                self.assertEqual(ing_client.get("/").status_code, 404)
                self.assertEqual(ing_client.get("/fleet").status_code, 404)
                self.assertEqual(ing_client.get("/api/v1/settings").status_code, 404)
                self.assertEqual(ing_client.get("/api/v1/docs").status_code, 404)

            # 2. Register 3 servers via Admin UI/API
            with TestClient(admin_app) as adm_client:
                r_login = adm_client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin", "password": "HubAdminPass123"},
                )
                self.assertEqual(r_login.status_code, 200)
                csrf = r_login.json()["csrf_token"]

                tokens = {}
                for aid, dname, env in (
                    ("prod-web-01", "Production Web 01", "production"),
                    ("prod-web-02", "Production Web 02", "production"),
                    ("prod-db-01", "Production DB 01", "database"),
                ):
                    r_reg = adm_client.post(
                        "/api/v1/hub/agents",
                        headers={"X-CSRF-Token": csrf},
                        json={"agent_id": aid, "display_name": dname, "environment": env},
                    )
                    self.assertEqual(r_reg.status_code, 200)
                    tokens[aid] = r_reg.json()["token"]

            # 3. Verify strict per-agent auth on ingest app
            with TestClient(ingest_app) as ing_client:
                # Missing auth -> 401
                self.assertEqual(ing_client.post("/api/v1/hub/ingest", json={}).status_code, 401)
                # Wrong token -> 403
                self.assertEqual(
                    ing_client.post(
                        "/api/v1/hub/ingest",
                        headers={"X-Agent-Id": "prod-web-01", "Authorization": "Bearer wrong-token"},
                        json=_make_snapshot_payload("prod-web-01", "CVE-2026-9999"),
                    ).status_code,
                    403,
                )
                # Cross-agent token spoofing attempt (web-01 token used for db-01) -> 403
                self.assertEqual(
                    ing_client.post(
                        "/api/v1/hub/ingest",
                        headers={"X-Agent-Id": "prod-db-01", "Authorization": f"Bearer {tokens['prod-web-01']}"},
                        json=_make_snapshot_payload("prod-db-01", "CVE-2026-9999"),
                    ).status_code,
                    403,
                )

                # Valid pushes from all 3 servers
                for aid, cve in (
                    ("prod-web-01", "CVE-2026-9999"),
                    ("prod-web-02", None),
                    ("prod-db-01", "CVE-2026-9999"),
                ):
                    r_ok = ing_client.post(
                        "/api/v1/hub/ingest",
                        headers={"X-Agent-Id": aid, "Authorization": f"Bearer {tokens[aid]}"},
                        json=_make_snapshot_payload(aid, cve),
                    )
                    self.assertEqual(r_ok.status_code, 200)
                    self.assertTrue(r_ok.json()["accepted"])

            # 4. Verify Fleet dashboard, cross-server CVE search, and per-server detail
            with TestClient(admin_app) as adm_client:
                adm_client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin", "password": "HubAdminPass123"},
                )
                r_fleet = adm_client.get("/api/v1/hub/fleet")
                self.assertEqual(r_fleet.status_code, 200)
                self.assertEqual(len(r_fleet.json()["agents"]), 3)

                r_cross = adm_client.get("/api/v1/hub/findings?q=CVE-2026-9999")
                self.assertEqual(r_cross.status_code, 200)
                self.assertEqual(r_cross.json()["total"], 2)

                r_ui_fleet = adm_client.get("/servers")
                self.assertEqual(r_ui_fleet.status_code, 200)
                self.assertIn("Production Web 01", r_ui_fleet.text)
                self.assertIn("Production DB 01", r_ui_fleet.text)

                r_ui_detail = adm_client.get("/?server=prod-web-01")
                self.assertEqual(r_ui_detail.status_code, 200)
                self.assertIn("CVE-2026-9999", r_ui_detail.text)

                r_topo = adm_client.get("/topology")
                self.assertEqual(r_topo.status_code, 200)
                self.assertIn("Peta Aplikasi Otomatis", r_topo.text)

            # 5. Test push_snapshot_to_hub client helper directly against ingest_app
            agent_db = DatabaseManager(Path(tmp) / "agent.db")
            agent_db.init_db()
            with agent_db.connect() as conn:
                repo = PatchmonRepository(conn)
                sid = repo.create_scan("scheduled")
                snap = HostSnapshot(
                    hostname="prod-web-02",
                    os_name="Ubuntu",
                    os_id="ubuntu",
                    os_version="22.04",
                    arch="x86_64",
                    kernel_running="5.15.0-119-generic",
                )
                pkg = PackageItem(
                    category=PackageCategory.OS,
                    ecosystem="Ubuntu:22.04:LTS",
                    name="curl",
                    installed_version="7.81.0-1",
                )
                vuln = VulnerabilityInfo(vuln_id="CVE-2026-7777", severity=Severity.HIGH)
                f = FindingItem(
                    package=pkg,
                    vulnerability=vuln,
                    patch_status=PatchStatus.UNPATCHED,
                    data_source="ubuntu_oval",
                )
                f.compute_fingerprint()
                repo.save_scan_results(sid, snap, [pkg], [f], [], 500)

            agent_cfg = PatchmonConfig()
            agent_cfg.hub_mode.enabled = True
            agent_cfg.hub_mode.role = "agent"
            agent_cfg.hub_mode.hub_url = "https://10.8.0.1:8443"
            agent_cfg.hub_mode.agent_id = "prod-web-02"
            agent_cfg.secrets.hub_api_token = tokens["prod-web-02"]

            orig_async_client = httpx.AsyncClient

            def _mock_client(**kwargs):
                kwargs.pop("verify", None)
                kwargs.pop("proxies", None)
                return orig_async_client(transport=httpx.ASGITransport(app=ingest_app), **kwargs)

            with patch("patchmon.hub_client.httpx.AsyncClient", side_effect=_mock_client):
                ok, err = asyncio.run(push_snapshot_to_hub(agent_cfg, agent_db, sid))
            self.assertTrue(ok, msg=f"push_snapshot_to_hub failed: {err}")

            with hub_db.connect() as conn:
                hits = PatchmonRepository(conn).search_hub_findings(q="CVE-2026-7777")
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["agent_id"], "prod-web-02")

    def test_auto_enrollment_and_local_hub_self(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hub_db = DatabaseManager(Path(tmp) / "hub.db")
            hub_db.init_db()
            hub_cfg = PatchmonConfig()
            hub_cfg.database.path = str(Path(tmp) / "hub.db")
            hub_cfg.hub_mode.role = "hub"

            with hub_db.connect() as conn:
                repo = PatchmonRepository(conn)
                repo.create_user("admin", hash_password("HubAdminPass123"))
                repo.upsert_local_hub_self("vm-main-hub", "vm-main-hub (Server Utama)")

            admin_app = create_app(hub_cfg, hub_db)
            ingest_app = create_ingest_app(hub_cfg, hub_db)

            with TestClient(admin_app) as adm_client:
                r_login = adm_client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin", "password": "HubAdminPass123"},
                )
                csrf = r_login.json()["csrf_token"]
                # Register WITHOUT agent_id -> auto-detect enrollment token
                r_enr = adm_client.post(
                    "/api/v1/hub/agents",
                    headers={"X-CSRF-Token": csrf},
                    json={"display_name": "", "environment": "production"},
                )
                self.assertEqual(r_enr.status_code, 200)
                self.assertTrue(r_enr.json()["auto_detect"])
                enr_token = r_enr.json()["token"]

            with TestClient(ingest_app) as ing_client:
                # Hub self record (empty token_hash) cannot be spoofed over HTTP
                r_spoof = ing_client.post(
                    "/api/v1/hub/ingest",
                    headers={"X-Agent-Id": "vm-main-hub", "Authorization": f"Bearer {enr_token}"},
                    json=_make_snapshot_payload("vm-main-hub", None),
                )
                self.assertEqual(r_spoof.status_code, 403)

                # New remote host auto-enrolls using hostname
                r_auto = ing_client.post(
                    "/api/v1/hub/ingest",
                    headers={"X-Agent-Id": "edge-node-99", "Authorization": f"Bearer {enr_token}"},
                    json=_make_snapshot_payload("edge-node-99", "CVE-2026-5555"),
                )
                self.assertEqual(r_auto.status_code, 200)
                self.assertEqual(r_auto.json()["agent_id"], "edge-node-99")

                # Single-use token cannot enroll a second unrelated machine
                r_reuse = ing_client.post(
                    "/api/v1/hub/ingest",
                    headers={"X-Agent-Id": "rogue-node", "Authorization": f"Bearer {enr_token}"},
                    json=_make_snapshot_payload("rogue-node", None),
                )
                self.assertEqual(r_reuse.status_code, 403)

            with TestClient(admin_app) as adm_client:
                adm_client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin", "password": "HubAdminPass123"},
                )
                agents = adm_client.get("/api/v1/hub/fleet").json()["agents"]
                ids = [a["agent_id"] for a in agents]
                self.assertEqual(ids[0], "vm-main-hub")
                self.assertIn("edge-node-99", ids)

    def test_raw_inventory_schema_v3_matches_on_hub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hub_db = DatabaseManager(Path(tmp) / "hub.db")
            hub_db.init_db()
            hub_cfg = PatchmonConfig()
            hub_cfg.database.path = str(Path(tmp) / "hub.db")
            hub_cfg.hub_mode.role = "hub"

            with hub_db.connect() as conn:
                PatchmonRepository(conn).create_user("admin", hash_password("HubAdminPass123"))

            admin_app = create_app(hub_cfg, hub_db)
            ingest_app = create_ingest_app(hub_cfg, hub_db)

            with TestClient(admin_app) as adm_client:
                csrf = adm_client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin", "password": "HubAdminPass123"},
                ).json()["csrf_token"]
                token = adm_client.post(
                    "/api/v1/hub/agents",
                    headers={"X-CSRF-Token": csrf},
                    json={"agent_id": "offline-srv-01", "display_name": "Offline Server", "environment": "production"},
                ).json()["token"]

                settings_html = adm_client.get("/settings").text
                self.assertNotIn("<th>Situs</th>", settings_html)
                self.assertNotIn("Buka &nearr;", settings_html)
                topo_html = adm_client.get("/topology").text
                self.assertNotIn("Tanpa setup manual", topo_html)
                self.assertNotIn("CVE Berbeda", topo_html)

            async def _fake_match(cfg, payload, force_sync_feeds=False):
                enriched = dict(payload)
                enriched["matched_on_hub"] = True
                enriched["findings"] = [
                    {
                        "vuln_id": "CVE-2026-145930",
                        "package_name": "linux-image-6.8.0-149-generic",
                        "ecosystem": "Ubuntu:24.04:LTS",
                        "installed_version": "6.8.0-149.149",
                        "fixed_version": None,
                        "patch_status": "unpatched",
                        "severity": "HIGH",
                        "cvss_score": 8.5,
                        "data_source": "ubuntu_oval",
                        "is_dev": False,
                    }
                ]
                enriched["summary"] = {
                    "total_packages": 1,
                    "upgradable_packages": 0,
                    "critical": 0,
                    "high": 1,
                    "medium": 0,
                    "low": 0,
                    "unpatched": 1,
                    "kev": 0,
                    "eol": 0,
                }
                enriched["up_to_date_packages"] = []
                enriched["eol"] = []
                return enriched, []

            raw_v3_payload = {
                "schema_version": 3,
                "agent_version": "0.5.2",
                "scan": {"started_at": "2026-12-22T07:00:00Z"},
                "host": {"hostname": "offline-srv-01", "os_name": "Ubuntu", "os_id": "ubuntu", "os_version": "24.04", "arch": "x86_64", "kernel_running": "6.8.0-149-generic"},
                "packages": [
                    {"category": "os", "ecosystem": "Ubuntu:24.04:LTS", "name": "linux-image-6.8.0-149-generic", "source_name": "linux-signed", "installed_version": "6.8.0-149.149"},
                ],
                "eol": [],
            }

            with patch("patchmon.engine.hub_matcher.match_inventory_on_hub", side_effect=_fake_match):
                with TestClient(ingest_app) as ing_client:
                    r = ing_client.post(
                        "/api/v1/hub/ingest",
                        headers={"X-Agent-Id": "offline-srv-01", "Authorization": f"Bearer {token}"},
                        json=raw_v3_payload,
                    )
                    self.assertEqual(r.status_code, 200)
                    self.assertTrue(r.json()["accepted"])
                    self.assertTrue(r.json()["matched_on_hub"])

            with hub_db.connect() as conn:
                hits = PatchmonRepository(conn).search_hub_findings(q="CVE-2026-145930")
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["agent_id"], "offline-srv-01")

    def test_two_way_hub_heartbeat_and_queued_scan(self) -> None:
        from patchmon import __version__

        with tempfile.TemporaryDirectory() as tmp:
            hub_db = DatabaseManager(Path(tmp) / "hub.db")
            hub_db.init_db()
            hub_cfg = PatchmonConfig()
            hub_cfg.database.path = str(Path(tmp) / "hub.db")
            hub_cfg.hub_mode.role = "hub"

            with hub_db.connect() as conn:
                PatchmonRepository(conn).create_user("admin", hash_password("HubAdminPass123"))

            admin_app = create_app(hub_cfg, hub_db)
            ingest_app = create_ingest_app(hub_cfg, hub_db)

            with TestClient(admin_app) as adm_client:
                csrf = adm_client.post(
                    "/api/v1/auth/login",
                    json={"username": "admin", "password": "HubAdminPass123"},
                ).json()["csrf_token"]
                tok = adm_client.post(
                    "/api/v1/hub/agents",
                    headers={"X-CSRF-Token": csrf},
                    json={"agent_id": "remote-node-01", "display_name": "Remote Node"},
                ).json()["token"]
                r_q = adm_client.post(
                    "/api/v1/hub/agents/remote-node-01/scan",
                    headers={"X-CSRF-Token": csrf},
                )
                self.assertEqual(r_q.status_code, 200)
                self.assertEqual(r_q.json()["queued"], 1)

            with TestClient(ingest_app) as ing_client:
                hb1 = ing_client.post(
                    "/api/v1/hub/heartbeat",
                    headers={"X-Agent-Id": "remote-node-01", "Authorization": f"Bearer {tok}"},
                    json={"agent_version": "0.7.0"},
                )
                self.assertEqual(hb1.status_code, 200)
                self.assertEqual(hb1.json()["pending_action"], "scan")
                self.assertEqual(hb1.json()["target_version"], __version__)

                hb2 = ing_client.post(
                    "/api/v1/hub/heartbeat",
                    headers={"X-Agent-Id": "remote-node-01", "Authorization": f"Bearer {tok}"},
                    json={"agent_version": "0.7.0"},
                )
                self.assertEqual(hb2.status_code, 200)
                self.assertIsNone(hb2.json()["pending_action"])

            # Verify missed heartbeat (>5 minutes) marks remote agent offline even within 36h stale_hours
            from datetime import datetime, timedelta, timezone
            from patchmon.web.dashboard_data import load_unified_state
            with hub_db.connect() as conn:
                repo = PatchmonRepository(conn)
                repo.save_hub_snapshot("remote-node-01", "10.8.0.2", {
                    "schema_version": 2,
                    "host": {"hostname": "remote-node-01", "os_name": "Ubuntu", "os_version": "24.04", "kernel_running": "6.8.0-100-generic"},
                    "scan": {"total_packages": 1},
                    "summary": {},
                    "findings": [],
                })
                st_live = load_unified_state(repo, stale_hours=36)
                by_id = {s["id"]: s for s in st_live["servers"]}
                self.assertEqual(by_id["remote-node-01"]["status"], "online")

                old_ts = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
                conn.execute("UPDATE hub_agents SET last_seen_at=? WHERE agent_id=?", (old_ts, "remote-node-01"))
                conn.commit()
                st_dead = load_unified_state(repo, stale_hours=36)
                by_id_dead = {s["id"]: s for s in st_dead["servers"]}
                self.assertEqual(by_id_dead["remote-node-01"]["status"], "offline")


if __name__ == "__main__":
    unittest.main()
