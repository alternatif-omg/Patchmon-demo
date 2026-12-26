from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.collectors.service_topology import (
    build_server_topology,
    discover_proxy_sites_and_paths,
    parse_nginx_config_text,
)
from patchmon.db import DatabaseManager, PatchmonRepository
from patchmon.web.dashboard_data import build_application_map, build_diagnosis_summary
from patchmon.models import (
    FindingItem,
    HostSnapshot,
    PackageCategory,
    PackageItem,
    PatchStatus,
    Severity,
    VulnerabilityInfo,
)


class TestTopologyAndPatchBuckets(unittest.TestCase):
    def test_diagnosis_keeps_advisories_and_deferred_cves_separate(self) -> None:
        findings = [
            {"vuln_id": "CVE-2026-12000", "server_id": "s", "server_name": "S", "package_name": "pkg", "patch_status": "unpatched", "patch_bucket": "unpatched"},
            {"vuln_id": "CVE-2026-12001", "server_id": "s", "server_name": "S", "package_name": "other", "patch_status": "wont_fix", "patch_bucket": "investigation"},
            {"vuln_id": "DLA-6000-1", "server_id": "s", "server_name": "S", "package_name": "pkg", "patch_status": "unpatched", "patch_bucket": "unpatched"},
        ]
        data = {
            "findings": findings,
            "servers": [{"id": "s", "name": "S", "total_packages": 8}],
            "up_to_date": [],
            "feed_health": {"healthy": True, "total": 1, "ok_count": 1, "feeds": [
                {"feed_name": "osv", "last_status": "ok", "last_synced_at": "2000-01-01T00:00:00Z"},
            ]},
            "latest_local_scan": {},
        }
        result = build_diagnosis_summary(data, stale_hours=1)
        self.assertEqual([f["vuln_id"] for f in result["confirmed_unpatched"]], ["CVE-2026-12000"])
        self.assertEqual([f["vuln_id"] for f in result["vendor_deferred"]], ["CVE-2026-12001"])
        self.assertEqual([f["vuln_id"] for f in result["advisories"]], ["DLA-6000-1"])
        self.assertTrue(result["feed_health"]["feeds"][0]["stale"])
        self.assertFalse(result["feed_health"]["healthy"])
        self.assertEqual(result["servers"][0]["package_count"], 8)

    def test_application_map_deduplicates_by_cve_but_keeps_servers(self) -> None:
        servers = [{
            "id": "server-a", "name": "Server A",
            "layers": {"apps": [{"name": "office-lab", "has_cicd": True}]},
            "topology": {"apps": [{"name": "office-lab", "kind": "docker_compose", "components": [{"name": "nginx", "role": "Edge / LB / WAF"}]}]},
        }, {
            "id": "server-b", "name": "Server B",
            "layers": {"apps": [{"name": "office-lab", "has_cicd": False}]},
            "topology": {"apps": [{"name": "office-lab", "kind": "project", "components": []}]},
        }]
        findings = [{
            "vuln_id": "CVE-2026-12345", "server_id": sid, "layer_type": "apps",
            "instance_name": "office-lab", "package_name": pkg, "severity": "HIGH",
            "cvss_score": 8.0, "patch_bucket": "unpatched", "runtime": runtime,
            "cicd": False, "drawer_key": f"hub:{sid}:{pkg}", "location_path": f"docker://{sid}/status",
        } for sid, pkg, runtime in (("server-a", "curl", "Docker"), ("server-b", "curl", "Host"), ("server-b", "openssl", "Host"))]
        app = build_application_map(servers, findings)["apps"][0]
        self.assertEqual(len(app["cves"]), 1)
        self.assertEqual(set(app["cves"][0]["server_ids"]), {"server-a", "server-b"})
        self.assertEqual(set(app["cves"][0]["package_names"]), {"curl", "openssl"})
        self.assertEqual({s["runtime"] for s in app["servers"]}, {"Docker", "Host"})
        self.assertTrue(all(s["cicd"] for s in app["servers"] if s["server_id"] == "server-a"))
        self.assertEqual(app["lbas"], ["nginx"])

    def test_nginx_and_compose_topology_grouping(self) -> None:
        nginx_conf = """
        server {
            listen 443 ssl;
            server_name demo.lab.local;
            root /var/www/demo-app;
            fastcgi_pass unix:/run/php/php8.1-fpm.sock;
        }
        server {
            listen 443 ssl;
            server_name api.lab.local;
            root /var/www/api-app;
            fastcgi_pass unix:/run/php/php8.2-fpm.sock;
        }
        """
        parsed = parse_nginx_config_text(nginx_conf)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["domains"], ["demo.lab.local"])
        self.assertEqual(parsed[1]["domains"], ["api.lab.local"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf_file = root / "srv" / "vpn" / "nginx.conf"
            conf_file.parent.mkdir(parents=True)
            conf_file.write_text(nginx_conf, encoding="utf-8")

            containers = [
                {
                    "name": "demo-nginx-1",
                    "image": "nginx:1.27-alpine",
                    "repo": "nginx",
                    "tag": "1.27-alpine",
                    "state": "running",
                    "compose_project": "demo-app",
                    "compose_service": "nginx",
                    "working_dir": "/srv/demo-app",
                    "app_name": "demo-app",
                    "role": "Edge / LB / WAF",
                    "mounts": [{"source": "/srv/vpn/nginx.conf", "destination": "/etc/nginx/nginx.conf"}],
                    "ports": [443],
                    "domains": [],
                    "os_pretty": "Alpine Linux 3.20",
                },
                {
                    "name": "api-db-1",
                    "image": "postgres:16.15",
                    "repo": "postgres",
                    "tag": "16.15",
                    "state": "running",
                    "compose_project": "api-app",
                    "compose_service": "db",
                    "working_dir": "/srv/api-app",
                    "app_name": "api-app",
                    "role": "Database & Cache",
                    "mounts": [],
                    "ports": [],
                    "domains": [],
                    "os_pretty": "",
                },
            ]

            sites, extra_paths = discover_proxy_sites_and_paths(host_root=str(root), docker_containers=containers)
            self.assertIn("/srv/demo-app", extra_paths)
            self.assertIn("/var/www/demo-app", extra_paths)
            self.assertTrue(any("demo.lab.local" in s["domains"] for s in sites))

            snap = HostSnapshot(
                hostname="vm-prod",
                os_name="Ubuntu",
                os_id="ubuntu",
                os_version="24.04",
                arch="x86_64",
                kernel_running="6.8.0-149-generic",
            )
            p_nginx = PackageItem(
                category=PackageCategory.OS,
                ecosystem="Ubuntu:24.04:LTS",
                name="nginx",
                installed_version="1.24.0-1",
                is_upgradable=True,
            )
            p_demo_pkg = PackageItem(
                category=PackageCategory.LANG_PKG,
                ecosystem="Packagist",
                name="laravel/framework",
                installed_version="10.0.0",
                location_path="/srv/demo-app/composer.lock",
            )
            p_api_pkg = PackageItem(
                category=PackageCategory.LANG_PKG,
                ecosystem="npm",
                name="next",
                installed_version="14.0.0",
                location_path="/srv/api-app/package-lock.json",
            )
            f_patched = FindingItem(
                package=p_demo_pkg,
                vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-1001", severity=Severity.HIGH),
                patch_status=PatchStatus.PATCHED_AVAILABLE,
                fixed_version="10.48.0",
                data_source="osv",
            )
            f_patched.compute_fingerprint()
            f_unpatched = FindingItem(
                package=p_api_pkg,
                vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-2002", severity=Severity.CRITICAL),
                patch_status=PatchStatus.UNPATCHED,
                data_source="osv",
            )
            f_unpatched.compute_fingerprint()

            topo = build_server_topology(
                snapshot=snap,
                packages=[p_nginx, p_demo_pkg, p_api_pkg],
                findings=[f_patched, f_unpatched],
                eol_records=[],
                docker_containers=containers,
                proxy_sites=sites,
            )
            apps_by_name = {a["name"]: a for a in topo["apps"]}
            self.assertIn("demo-app", apps_by_name)
            self.assertIn("api-app", apps_by_name)
            self.assertEqual(apps_by_name["demo-app"]["counts"]["patched_avail"], 1)
            self.assertEqual(apps_by_name["api-app"]["counts"]["unpatched"], 1)
            self.assertEqual(p_demo_pkg.extra["app_name"], "demo-app")
            self.assertEqual(p_api_pkg.extra["app_name"], "api-app")

            # Verify DB persistence & patch_bucket + app_name SQL filtering
            db = DatabaseManager(root / "topo.db")
            db.init_db()
            with db.connect() as conn:
                repo = PatchmonRepository(conn)
                sid = repo.create_scan("manual")
                repo.save_scan_results(
                    sid,
                    snap,
                    [p_nginx, p_demo_pkg, p_api_pkg],
                    [f_patched, f_unpatched],
                    [],
                    120,
                    topology=topo,
                )
                loaded_topo = repo.get_scan_topology(sid)
                self.assertIsNotNone(loaded_topo)
                patched_rows, cnt_p = repo.query_findings(sid, patch_status="patched_group")
                self.assertEqual(cnt_p, 1)
                self.assertEqual(patched_rows[0]["app_name"], "demo-app")

                unp_rows, cnt_u = repo.query_findings(sid, patch_status="unpatched_group", app_name="api-app")
                self.assertEqual(cnt_u, 1)
                self.assertEqual(unp_rows[0]["vuln_id"], "CVE-2026-2002")

    def test_lb_groups_only_tags_lb_apps_and_links_application_map(self) -> None:
        from patchmon.collectors.service_topology import _infer_app_from_path
        from patchmon.web.dashboard_data import _normalize_finding, group_findings_by_package

        self.assertEqual(_infer_app_from_path("/opt/apps/demo-laravel/composer.lock", []), "demo-laravel")
        self.assertEqual(_infer_app_from_path("/var/srv/billing/go.mod", []), "billing")

        servers = [
            {"id": "vps-1", "name": "vps-1", "os": "Ubuntu 24.04", "status": "online", "reboot_required": False, "inactive_kernels": [], "eol_count": 0, "layers": {"apps": [{"name": "demo-laravel"}, {"name": "infisical"}]}},
            {"id": "aws-1", "name": "aws-1", "os": "Ubuntu 26.04", "status": "online", "reboot_required": False, "inactive_kernels": [], "eol_count": 0, "layers": {"apps": [{"name": "demo-laravel"}]}},
        ]
        f_dl_1 = _normalize_finding({"id": 1, "vuln_id": "CVE-2020-36326", "category": "lang_pkg", "package_name": "phpmailer/phpmailer", "ecosystem": "Packagist", "installed_version": "6.4.0", "fixed_version": "6.4.1", "app_name": "demo-laravel", "severity": "CRITICAL", "cvss_score": 9.8, "patch_status": "patched_available"}, "vps-1", "vps-1", "Ubuntu 24.04", False)
        f_dl_2 = _normalize_finding({"id": 2, "vuln_id": "CVE-2020-36326", "category": "lang_pkg", "package_name": "phpmailer/phpmailer", "ecosystem": "Packagist", "installed_version": "6.4.0", "fixed_version": "6.4.1", "app_name": "demo-laravel", "severity": "CRITICAL", "cvss_score": 9.8, "patch_status": "patched_available"}, "aws-1", "aws-1", "Ubuntu 26.04", False)
        f_inf = _normalize_finding({"id": 3, "vuln_id": "CVE-2025-11111", "category": "os", "package_name": "samba", "ecosystem": "Debian:13", "installed_version": "4.0", "fixed_version": "4.1", "app_name": "infisical", "severity": "HIGH", "cvss_score": 7.5, "patch_status": "patched_available"}, "vps-1", "vps-1", "Ubuntu 24.04", False)

        groups = group_findings_by_package([f_dl_1, f_dl_2, f_inf], servers, lb_groups={"demo-laravel": ["vps-1", "aws-1"]}, tab="patched")
        by_app = {g["app_name"]: g for g in groups}
        self.assertEqual(by_app["demo-laravel"]["lb_info"], {"label": "Di balik LB (demo-laravel)", "done": 0, "total": 2})
        self.assertIsNone(by_app["infisical"]["lb_info"])

        app_map = {a["name"]: a for a in build_application_map(servers, [f_dl_1, f_dl_2, f_inf], lb_groups={"demo-laravel": ["vps-1", "aws-1"]})["apps"]}
        self.assertTrue(app_map["demo-laravel"]["has_lb"])
        self.assertEqual(app_map["demo-laravel"]["lbas"], ["nginx-lb (demo-laravel)"])
        self.assertFalse(app_map["infisical"]["has_lb"])
        self.assertEqual(app_map["demo-laravel"]["cves"][0]["ecosystems"], ["Packagist"])

        # Pseudo infra names (nginx, apache2, systemd, PHP 7.4, ubuntu-os) must never appear as Aplikasi cards
        srv_noise = [{
            "id": "s1", "name": "s1",
            "layers": {"apps": [{"name": "demo-laravel"}, {"name": "nginx"}, {"name": "PHP 7.4"}, {"name": "systemd"}]},
            "topology": {"apps": []},
        }]
        f_noise = [
            _normalize_finding({"id": 4, "vuln_id": "CVE-2026-9001", "package_name": "nginx", "ecosystem": "Alpine:v3.17", "installed_version": "1.24.0", "app_name": "nginx", "component_role": "Edge / LB / WAF", "severity": "HIGH", "cvss_score": 7.5, "patch_status": "patched_available"}, "s1", "s1", "Ubuntu 24.04", False),
            _normalize_finding({"id": 5, "vuln_id": "CVE-2026-9002", "category": "lang_pkg", "package_name": "laravel/framework", "ecosystem": "Packagist", "installed_version": "8.0.0", "app_name": "demo-laravel", "severity": "HIGH", "cvss_score": 7.5, "patch_status": "patched_available"}, "s1", "s1", "Ubuntu 24.04", False),
        ]
        cleaned_apps = {a["name"] for a in build_application_map(srv_noise, f_noise)["apps"]}
        self.assertEqual(cleaned_apps, {"demo-laravel"})
        dl_app = build_application_map(srv_noise, f_noise)["apps"][0]
        self.assertEqual(len(dl_app["cve_groups"]), 1)
        self.assertEqual(dl_app["cve_groups"][0]["pkg_key"], "pkg:patched:demo-laravel:apps:php")
        self.assertEqual(dl_app["cve_groups"][0]["cve_count"], 1)


if __name__ == "__main__":
    unittest.main()
