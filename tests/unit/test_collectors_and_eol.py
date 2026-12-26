import io
from datetime import date
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from patchmon.collectors.dpkg_collector import parse_apt_upgradable_output, parse_dpkg_query_output
from patchmon.collectors.docker_collector import (
    _read_container_os_release,
    _resolve_container_archive_target,
    parse_container_os_db,
)
from patchmon.collectors.kernel_reboot import collect_kernel_and_reboot
from patchmon.collectors.lang_pkg_collector import (
    collect_language_packages,
    parse_composer_lock_json,
    parse_go_mod,
    parse_package_lock_json,
)
from patchmon.collectors.os_info import collect_os_info, osv_os_ecosystem, parse_os_release
from patchmon.collectors.runtime_collector import infer_runtimes_from_os_packages
from patchmon.feeds.eol_client import evaluate_eol_for_product
from patchmon.models import PackageCategory, PackageItem


class TestCollectorsAndEol(unittest.TestCase):
    def test_os_release_and_ecosystem(self) -> None:
        parsed = parse_os_release('NAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\nVERSION_CODENAME=jammy\n')
        self.assertEqual(parsed["ID"], "ubuntu")
        self.assertEqual(osv_os_ecosystem("ubuntu", "22.04"), "Ubuntu:22.04:LTS")
        self.assertEqual(osv_os_ecosystem("debian", "12"), "Debian:12")
        self.assertEqual(osv_os_ecosystem("rocky", "9.4"), "Rocky Linux:9")

    def test_container_os_packages_use_container_release_ecosystem(self) -> None:
        raw = "Package: curl\nStatus: install ok installed\nVersion: 8.0-1\n\n"
        packages = parse_container_os_db(
            raw, "dpkg", "app", "abcdef1234567890", "ubuntu:24.04",
            ecosystem=osv_os_ecosystem("ubuntu", "24.04"),
        )
        self.assertEqual(packages[0].ecosystem, "Ubuntu:24.04:LTS")

    def test_dpkg_and_apt_parsers(self) -> None:
        apt_out = (
            "Listing...\n"
            "libssl3/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.16]\n"
        )
        upg = parse_apt_upgradable_output(apt_out)
        self.assertEqual(upg["libssl3"], ("3.0.2-0ubuntu1.18", True))

        dpkg_out = "libssl3\topenssl (3.0.2-0ubuntu1.16)\t3.0.2-0ubuntu1.16\t3.0.2-0ubuntu1.16\tinstall ok installed\n"
        pkgs = parse_dpkg_query_output(dpkg_out, "Ubuntu:22.04:LTS", upg)
        self.assertEqual(len(pkgs), 1)
        self.assertEqual(pkgs[0].source_name, "openssl")
        self.assertTrue(pkgs[0].is_upgradable)
        self.assertTrue(pkgs[0].is_security_update)

    def test_lang_lockfile_parsers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_lock = Path(tmp) / "package-lock.json"
            p_lock.write_text(
                json.dumps({"packages": {"": {}, "node_modules/lodash": {"version": "4.17.20"}}}),
                encoding="utf-8",
            )
            c_lock = Path(tmp) / "composer.lock"
            c_lock.write_text(
                json.dumps({"packages": [{"name": "monolog/monolog", "version": "v2.9.1"}]}),
                encoding="utf-8",
            )
            g_mod = Path(tmp) / "go.mod"
            g_mod.write_text("module example.com/app\nrequire (\n\tgolang.org/x/net v0.21.0\n)\n", encoding="utf-8")

            npm_pkgs = parse_package_lock_json(p_lock)
            php_pkgs = parse_composer_lock_json(c_lock)
            go_pkgs = parse_go_mod(g_mod)

            self.assertEqual(npm_pkgs[0].name, "lodash")
            self.assertEqual(php_pkgs[0].installed_version, "2.9.1")
            self.assertEqual(go_pkgs[0].name, "golang.org/x/net")

    def test_eol_evaluator(self) -> None:
        payload = {
            "result": {
                "releases": [
                    {
                        "name": "3.8",
                        "eolFrom": "2024-10-07",
                        "isEol": True,
                        "latest": {"name": "3.8.20"},
                    },
                    {
                        "name": "3.12",
                        "eolFrom": "2028-10-31",
                        "isEol": False,
                        "latest": {"name": "3.12.7"},
                    },
                ]
            }
        }
        rec_old = evaluate_eol_for_product("runtime", "python", "Python", "3.8.10", payload, today=date(2026, 12, 1))
        self.assertIsNotNone(rec_old)
        self.assertTrue(rec_old.is_eol)
        self.assertEqual(rec_old.eol_status, "eol")

        rec_new = evaluate_eol_for_product("runtime", "python", "Python", "3.12.4", payload, today=date(2026, 12, 1))
        self.assertIsNotNone(rec_new)
        self.assertFalse(rec_new.is_eol)
        self.assertEqual(rec_new.eol_status, "supported")

    def test_docker_host_root_collectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir(parents=True)
            (root / "proc").mkdir(parents=True)
            (root / "var" / "run").mkdir(parents=True)
            (root / "srv" / "myapp").mkdir(parents=True)

            (root / "etc" / "os-release").write_text(
                'NAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\nVERSION_CODENAME=jammy\n',
                encoding="utf-8",
            )
            (root / "etc" / "hostname").write_text("office-web-05\n", encoding="utf-8")
            (root / "proc" / "uptime").write_text("12345.67 89.0\n", encoding="utf-8")
            (root / "var" / "run" / "reboot-required").write_text("*** System restart required ***\n", encoding="utf-8")
            (root / "var" / "run" / "reboot-required.pkgs").write_text("linux-image-5.15.0-124-generic\n", encoding="utf-8")
            (root / "srv" / "myapp" / "requirements.txt").write_text("fastapi==0.110.0\n", encoding="utf-8")

            os_info = collect_os_info(host_root=str(root))
            self.assertEqual(os_info["hostname"], "office-web-05")
            self.assertEqual(os_info["os_id"], "ubuntu")
            self.assertEqual(os_info["ecosystem"], "Ubuntu:22.04:LTS")

            snap = collect_kernel_and_reboot(os_info=os_info, host_root=str(root))
            self.assertTrue(snap.reboot_required)
            self.assertIn("linux-image-5.15.0-124-generic", snap.reboot_packages)

            lang_pkgs = collect_language_packages(["/srv"], max_scan_depth=3, host_root=str(root))
            self.assertEqual(len(lang_pkgs), 1)
            self.assertEqual(lang_pkgs[0].name, "fastapi")
            self.assertTrue(lang_pkgs[0].location_path.replace("\\", "/").startswith("/srv/"))

            inferred = infer_runtimes_from_os_packages(
                [
                    PackageItem(
                        category=PackageCategory.OS,
                        ecosystem="Ubuntu:22.04:LTS",
                        name="python3",
                        installed_version="3.10.12-1~22.04",
                    ),
                    PackageItem(
                        category=PackageCategory.OS,
                        ecosystem="Ubuntu:22.04:LTS",
                        name="nodejs",
                        installed_version="18.19.1+dfsg-1",
                    ),
                ]
            )
            by_rt = {r.name: r.installed_version for r in inferred}
            self.assertEqual(by_rt["python"], "3.10.12")
            self.assertEqual(by_rt["nodejs"], "18.19.1")

            from patchmon.collectors.runtime_collector import infer_runtimes_from_docker_images
            docker_rts = infer_runtimes_from_docker_images([
                PackageItem(category=PackageCategory.DOCKER_IMAGE, ecosystem="Docker", name="php", installed_version="7.4-cli-bullseye", extra={"app_name": "demo-laravel", "running_containers": ["demo-laravel-web-1"]}),
                PackageItem(category=PackageCategory.DOCKER_IMAGE, ecosystem="Docker", name="golang", installed_version="1.22-alpine", extra={"running_containers": []}),
                PackageItem(category=PackageCategory.DOCKER_IMAGE, ecosystem="Docker", name="nginx", installed_version="1.24-alpine"),
            ])
            self.assertEqual([(r.name, r.installed_version, r.extra.get("eol_slug")) for r in docker_rts], [("php", "7.4", "php"), ("nginx", "1.24", "nginx")])

            from unittest.mock import patch
            from patchmon.collectors import docker_collector
            fake_ps = "\n".join([
                '{"ID":"111","Names":"demo-laravel-web-1","Image":"php:7.4-cli-bullseye","State":"running","Status":"Up","Labels":"com.docker.compose.project=demo-laravel"}',
                '{"ID":"222","Names":"old-restore-job","Image":"golang:1.22-alpine","State":"exited","Status":"Exited (0)","Labels":""}',
            ])
            fake_imgs = "\n".join([
                '{"ID":"sha256:aaa","Repository":"php","Tag":"7.4-cli-bullseye","Size":"400MB","CreatedSince":"2 years ago"}',
                '{"ID":"sha256:bbb","Repository":"golang","Tag":"1.22-alpine","Size":"250MB","CreatedSince":"1 year ago"}',
            ])
            with patch.object(docker_collector, "_collect_from_socket", return_value=None), \
                 patch.object(docker_collector.shutil, "which", return_value="/usr/bin/docker"), \
                 patch.object(docker_collector, "run_command", side_effect=[(0, fake_ps, ""), (0, fake_imgs, "")]):
                d_items, d_conts = docker_collector.collect_docker_inventory()
                self.assertEqual([c["name"] for c in d_conts], ["demo-laravel-web-1"])
                self.assertEqual([(i.name, i.installed_version) for i in d_items], [("php", "7.4-cli-bullseye")])

    def test_container_os_release_follows_symlink_and_alpine_fallback(self) -> None:
        self.assertEqual(
            _resolve_container_archive_target("/etc/os-release", "../usr/lib/os-release"),
            "/usr/lib/os-release",
        )
        self.assertEqual(
            _resolve_container_archive_target("/etc/os-release", "/usr/share/os-release"),
            "/usr/share/os-release",
        )

        def _make_tar_bytes(name: str, content: bytes = b"", symlink_to: str = "") -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                info = tarfile.TarInfo(name=name)
                if symlink_to:
                    info.type = tarfile.SYMTYPE
                    info.linkname = symlink_to
                    tf.addfile(info)
                else:
                    info.size = len(content)
                    tf.addfile(info, io.BytesIO(content))
            return buf.getvalue()

        class _FakeResp:
            def __init__(self, status_code: int, body: bytes) -> None:
                self.status_code = status_code
                self._body = body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def iter_bytes(self):
                yield self._body

        class _FakeClient:
            def __init__(self, files: dict[str, bytes]) -> None:
                self._files = files

            def stream(self, method: str, url: str, params=None, timeout=None):
                path = (params or {}).get("path", "")
                if path not in self._files:
                    return _FakeResp(404, b"")
                return _FakeResp(200, self._files[path])

        debian_client = _FakeClient({
            "/etc/os-release": _make_tar_bytes("os-release", symlink_to="../usr/lib/os-release"),
            "/usr/lib/os-release": _make_tar_bytes(
                "os-release",
                content=b'ID=debian\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\n',
            ),
        })
        deb_txt = _read_container_os_release(debian_client, "cid123")
        self.assertIsNotNone(deb_txt)
        parsed = parse_os_release(deb_txt or "")
        self.assertEqual(osv_os_ecosystem(parsed["ID"], parsed["VERSION_ID"]), "Debian:12")

        alpine_client = _FakeClient({
            "/etc/alpine-release": _make_tar_bytes("alpine-release", content=b"3.21.3\n"),
        })
        alp_txt = _read_container_os_release(alpine_client, "cid456")
        self.assertIsNotNone(alp_txt)
        parsed_alp = parse_os_release(alp_txt or "")
        self.assertEqual(osv_os_ecosystem(parsed_alp["ID"], parsed_alp["VERSION_ID"]), "Alpine:v3.21")

    def test_lockfiles_tag_dev_dependencies_and_prod_wins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p_lock = Path(tmp) / "package-lock.json"
            p_lock.write_text(
                json.dumps({
                    "packages": {
                        "": {},
                        "node_modules/vite": {"version": "7.3.6", "dev": True},
                        "node_modules/semver": {"version": "7.8.5", "dev": True},
                        "node_modules/pkg/node_modules/semver": {"version": "7.8.5"},
                        "node_modules/axios": {"version": "1.18.1"},
                    }
                }),
                encoding="utf-8",
            )
            npm_by_name = {p.name: p for p in parse_package_lock_json(p_lock)}
            self.assertTrue(npm_by_name["vite"].extra["is_dev"])
            self.assertFalse(npm_by_name["axios"].extra["is_dev"])
            self.assertFalse(npm_by_name["semver"].extra["is_dev"])

            c_lock = Path(tmp) / "composer.lock"
            c_lock.write_text(
                json.dumps({
                    "packages": [{"name": "symfony/http-foundation", "version": "v6.4.14"}],
                    "packages-dev": [
                        {"name": "phpunit/phpunit", "version": "11.0.0"},
                        {"name": "symfony/http-foundation", "version": "v6.4.14"},
                    ],
                }),
                encoding="utf-8",
            )
            php_by_name = {p.name: p for p in parse_composer_lock_json(c_lock)}
            self.assertFalse(php_by_name["symfony/http-foundation"].extra["is_dev"])
            self.assertTrue(php_by_name["phpunit/phpunit"].extra["is_dev"])

    def test_dashboard_hides_dev_dependencies_by_default(self) -> None:
        from patchmon.web.dashboard_data import filter_unified_dashboard

        data = {
            "servers": [{"id": "srv1", "name": "srv1", "os": "Ubuntu 24.04", "status": "online", "reboot_required": False, "eol_count": 0}],
            "findings": [
                {"drawer_key": "k1", "server_id": "srv1", "server_name": "srv1", "vuln_id": "CVE-2026-1001", "package_name": "axios", "instance_name": "app", "layer_type": "apps", "severity": "HIGH", "cvss_score": 8.0, "patch_bucket": "patched", "patch_status": "patched_available", "summary": "prod vuln", "is_dev": False},
                {"drawer_key": "k2", "server_id": "srv1", "server_name": "srv1", "vuln_id": "CVE-2026-1002", "package_name": "vite", "instance_name": "app", "layer_type": "apps", "severity": "CRITICAL", "cvss_score": 9.1, "patch_bucket": "patched", "patch_status": "patched_available", "summary": "dev vuln", "is_dev": True},
            ],
            "up_to_date": [],
        }
        vm_default = filter_unified_dashboard(data, tab="patched", include_dev=False)
        self.assertEqual(vm_default["stats"]["patched_total"], 1)
        self.assertEqual(vm_default["dev_hidden_count"], 1)
        self.assertEqual([i["package_name"] for i in vm_default["items"]], ["axios"])

        vm_with_dev = filter_unified_dashboard(data, tab="patched", include_dev=True)
        self.assertEqual(vm_with_dev["stats"]["patched_total"], 2)

    def test_go_buildinfo_parser_and_peripheral_filter(self) -> None:
        from patchmon.collectors.docker_collector import parse_go_buildinfo_bytes
        from patchmon.web.dashboard_data import filter_unified_dashboard

        go_ver = b"go1.24.6"
        mod_info = (
            b"path\tgithub.com/tianon/gosu\n"
            b"mod\tgithub.com/tianon/gosu\tv1.17.0\th1:abc\n"
            b"dep\tgithub.com/moby/sys/user\tv0.3.0\th1:def\n"
            b"dep\tgolang.org/x/sys\tv0.28.0\th1:ghi\n"
        )
        def _uleb(n: int) -> bytes:
            out = bytearray()
            while True:
                b = n & 0x7F
                n >>= 7
                if n:
                    out.append(b | 0x80)
                else:
                    out.append(b)
                    return bytes(out)

        hdr = b"\xff Go buildinf:\x08\x02" + (b"\x00" * 16)
        blob = b"ELF..." + hdr + _uleb(len(go_ver)) + go_ver + _uleb(len(mod_info)) + mod_info
        pkgs = parse_go_buildinfo_bytes(blob, "docker://db-1/usr/local/bin/gosu")
        by_name = {p.name: p.installed_version for p in pkgs}
        self.assertEqual(by_name["stdlib"], "1.24.6")
        self.assertEqual(by_name["github.com/moby/sys/user"], "v0.3.0")
        self.assertEqual(by_name["golang.org/x/sys"], "v0.28.0")

        data = {
            "servers": [{"id": "s1", "name": "s1", "os": "Ubuntu 24.04", "status": "online", "reboot_required": False, "eol_count": 0}],
            "findings": [
                {"drawer_key": "k1", "server_id": "s1", "server_name": "s1", "vuln_id": "CVE-2026-145930", "package_name": "linux-image-6.8.0-149-generic", "instance_name": "ubuntu-os", "layer_type": "os", "severity": "HIGH", "cvss_score": 8.5, "patch_bucket": "unpatched", "patch_status": "unpatched", "vendor_status_raw": "needed", "summary": "tls bug"},
                {"drawer_key": "k2", "server_id": "s1", "server_name": "s1", "vuln_id": "CVE-2022-50240", "package_name": "linux-image-6.8.0-149-generic", "instance_name": "ubuntu-os", "layer_type": "os", "severity": "HIGH", "cvss_score": 7.8, "patch_bucket": "unpatched", "patch_status": "unpatched", "vendor_status_raw": "needed_peripheral:android_binder", "is_peripheral": True, "peripheral_label": "android_binder", "summary": "android binder"},
            ],
            "up_to_date": [],
        }
        vm_all = filter_unified_dashboard(data, tab="unpatched", hide_peripheral=False, show_all=True)
        self.assertEqual(vm_all["stats"]["unpatched_total"], 2)
        self.assertEqual(vm_all["peripheral_count"], 1)

        # Default zero-day focus hides peripheral drivers without needing hide_peripheral=True
        vm_zd = filter_unified_dashboard(data, tab="unpatched", show_all=False)
        self.assertEqual(vm_zd["stats"]["unpatched_total"], 1)
        self.assertEqual(vm_zd["narrowed_hidden_count"], 1)
        self.assertEqual([i["vuln_id"] for i in vm_zd["items"]], ["CVE-2026-145930"])

        vm_clean = filter_unified_dashboard(data, tab="unpatched", hide_peripheral=True, show_all=True)
        self.assertEqual(vm_clean["stats"]["unpatched_total"], 1)
        self.assertEqual([i["vuln_id"] for i in vm_clean["items"]], ["CVE-2026-145930"])

    def test_v4_fase1_kev_epss_cache_inactive_kernels_and_pkg_grouping(self) -> None:
        import asyncio
        import json
        import platform
        import time
        from unittest.mock import patch
        from patchmon.collectors.base import BaseDistroAdapter
        from patchmon.collectors.kernel_reboot import collect_kernel_and_reboot
        from patchmon.collectors.service_topology import _infer_app_from_path
        from patchmon.feeds.http_client import CachedFeedFetcher
        from patchmon.feeds.kev_epss_client import KevEpssClient
        from patchmon.web.dashboard_data import _normalize_finding, filter_unified_dashboard, group_findings_by_package

        # 1. Generic directories must NOT guess cross-server app names
        self.assertEqual(_infer_app_from_path("/var/www/app/composer.lock", []), "OS Server")
        self.assertEqual(_infer_app_from_path("/srv/demo-app/composer.lock", []), "demo-app")

        # 2. Inactive kernels separated without deletion
        class FakeAdapter(BaseDistroAdapter):
            def collect_packages(self):
                return []
            def get_installed_kernels(self):
                return ["6.8.0-145-generic", "6.8.0-149-generic", "6.8.0-152-generic"]
            def build_upgrade_command(self, package_name: str) -> str:
                return ""

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            with patch.object(platform, "release", return_value="6.8.0-149-generic"):
                snap = collect_kernel_and_reboot(
                    {"hostname": "srv1", "os_name": "Ubuntu", "os_id": "ubuntu", "os_version": "24.04", "arch": "x86_64"},
                    distro_adapter=FakeAdapter("Ubuntu:24.04:LTS"),
                    reboot_required_file=tpath / "none1",
                    reboot_pkgs_file=tpath / "none2",
                )
            self.assertTrue(snap.kernel_reboot_pending)
            self.assertEqual(snap.kernel_latest_installed, "6.8.0-152-generic")
            self.assertEqual(snap.inactive_kernels, ["6.8.0-145-generic"])

            # 3. KEV + EPSS local cache hit works offline
            cache_dir = tpath / "cache"
            cache_dir.mkdir()
            (cache_dir / "cisa_kev.json").write_text(json.dumps({
                "vulnerabilities": [{"cveID": "CVE-2026-44102", "dateAdded": "2026-12-01", "dueDate": "2026-12-15", "requiredAction": "Apply updates"}]
            }), encoding="utf-8")
            (cache_dir / "cisa_kev.json.meta.json").write_text(json.dumps({"fetched_epoch": time.time()}), encoding="utf-8")
            (cache_dir / "epss_cache.json").write_text(json.dumps({
                "CVE-2026-44102": {"epss": 0.142, "percentile": 0.95, "ts": time.time()}
            }), encoding="utf-8")
            fetcher = CachedFeedFetcher(cache_dir=cache_dir)
            client = KevEpssClient(fetcher, "http://127.0.0.1:9/epss", "http://127.0.0.1:9/kev")
            kev_map, kev_res = asyncio.run(client.fetch_kev_map())
            epss_map, epss_res = asyncio.run(client.fetch_epss_scores(["CVE-2026-44102"]))
            self.assertEqual(kev_res.last_status, "cached")
            self.assertIn("CVE-2026-44102", kev_map)
            self.assertEqual(epss_res.last_status, "cached")
            self.assertAlmostEqual(epss_map["CVE-2026-44102"][0], 0.142)

        # 4. Grouping Aplikasi/Proxy/Sistem > Paket > Server + Exploited + EOL + LB progress
        servers = [
            {"id": "vps-1", "name": "vps-1", "os": "Ubuntu 24.04", "status": "online", "reboot_required": True, "inactive_kernels": ["6.8.0-145-generic"], "eol_count": 0},
            {"id": "vps-2", "name": "vps-2", "os": "Ubuntu 24.04", "status": "online", "reboot_required": False, "inactive_kernels": [], "eol_count": 0},
        ]
        f1 = _normalize_finding(
            {"id": 1, "vuln_id": "CVE-2026-44102", "package_name": "nginx", "source_name": "nginx", "ecosystem": "Ubuntu:24.04:LTS", "installed_version": "1.24.0-1", "fixed_version": "1.24.0-2", "app_name": "demo-web", "component_role": "Edge / LB / WAF", "severity": "CRITICAL", "cvss_score": 9.1, "is_kev": True, "epss_score": 0.142, "patch_status": "patched_available", "remediation_cmd": "sudo apt-get install --only-upgrade nginx"},
            "vps-2", "vps-2", "Ubuntu 24.04", is_local=False,
        )
        f2 = _normalize_finding(
            {"id": 2, "vuln_id": "CVE-2024-4577", "package_name": "php7.4", "source_name": "php7.4", "ecosystem": "Ubuntu:24.04:LTS", "installed_version": "7.4.33", "app_name": "demo-legacy", "component_role": "Aplikasi & Runtime", "severity": "HIGH", "cvss_score": 8.1, "patch_status": "eol_no_patch"},
            "vps-1", "vps-1", "Ubuntu 24.04", is_local=False,
        )
        f3 = _normalize_finding(
            {"id": 3, "vuln_id": "CVE-2026-145930", "package_name": "linux-image-6.8.0-149-generic", "source_name": "linux", "ecosystem": "Ubuntu:24.04:LTS", "installed_version": "6.8.0-149", "severity": "HIGH", "cvss_score": 8.5, "patch_status": "unpatched", "vendor_priority": "high"},
            "vps-1", "vps-1", "Ubuntu 24.04", is_local=False,
        )
        groups_pat = group_findings_by_package([f1], servers, lb_groups={"demo-prod": ["vps-1", "vps-2"]}, tab="patched")
        self.assertEqual(len(groups_pat), 1)
        self.assertEqual(groups_pat[0]["layer_type"], "proxy")
        self.assertEqual(groups_pat[0]["lb_info"]["done"], 1)
        self.assertEqual(groups_pat[0]["lb_info"]["total"], 2)
        pkg_ng = groups_pat[0]["packages"][0]
        self.assertTrue(pkg_ng["is_exploited"])
        self.assertEqual(pkg_ng["version_latest"], "1.24.0-2")
        self.assertIn("nginx", pkg_ng["remediation_restart"])

        f4 = _normalize_finding(
            {"id": 4, "vuln_id": "CVE-2026-99901", "package_name": "krb5", "source_name": "krb5", "ecosystem": "Debian:12", "installed_version": "1.20-1", "app_name": "infisical", "location_path": "docker://infisical/usr/lib", "severity": "LOW", "cvss_score": 3.5, "patch_status": "unpatched"},
            "vps-1", "vps-1", "Ubuntu 24.04", is_local=False,
        )
        groups_mixed = group_findings_by_package([f3, f4], servers, tab="unpatched")
        by_app = {g["app_name"]: g for g in groups_mixed}
        self.assertIn("infisical", by_app)
        self.assertEqual(by_app["infisical"]["layer_type"], "apps")
        self.assertIn("Sistem", by_app)
        self.assertEqual(by_app["Sistem"]["layer_type"], "os")

        data = {"servers": servers, "findings": [f1, f2, f3, f4], "up_to_date": []}
        vm_unp = filter_unified_dashboard(data, tab="unpatched", layer_type="os", show_all=True)
        self.assertEqual(vm_unp["package_groups"][0]["app_name"], "Sistem")
        self.assertIn("6.8.0-145-generic", vm_unp["package_groups"][0]["packages"][0]["servers"][0]["inactive_kernels"])

        vm_default_unp = filter_unified_dashboard(data, tab="unpatched", layer_type="apps")
        self.assertIn("infisical", {g["app_name"] for g in vm_default_unp["package_groups"]})

        vm_exp = filter_unified_dashboard(data, tab="patched", only_exploited=True)
        self.assertEqual(len(vm_exp["package_groups"]), 1)
        vm_eol = filter_unified_dashboard(data, tab="unpatched", layer_type="apps")
        self.assertTrue(vm_eol["package_groups"][0]["packages"][0]["is_eol"])

    def test_v5_narrowing_lsmod_summary_and_no_reboot_on_unpatched(self) -> None:
        from patchmon.collectors.kernel_reboot import collect_loaded_modules
        from patchmon.engine.matcher import filter_actionable_findings
        from patchmon.models import FindingItem, PackageCategory, PackageItem, PatchStatus, Severity, VulnerabilityInfo
        from patchmon.web.dashboard_data import _normalize_finding, _summarize_cve_text, group_findings_by_package

        with tempfile.TemporaryDirectory() as tmp:
            mod_file = Path(tmp) / "modules"
            mod_file.write_text("btrfs 1859584 0 - Live 0x0\nnf_tables 348160 12 - Live 0x0\n", encoding="utf-8")
            mods = collect_loaded_modules(modules_file=mod_file)
            self.assertEqual(mods, ["btrfs", "nf_tables"])

        pkg_kernel = PackageItem(
            category=PackageCategory.OS,
            ecosystem="Ubuntu:24.04:LTS",
            name="linux-image-6.8.0-149-generic",
            source_name="linux-signed",
            installed_version="6.8.0-149.149",
        )
        pkg_app = PackageItem(
            category=PackageCategory.LANG_PKG,
            ecosystem="npm",
            name="vite",
            source_name="vite",
            installed_version="5.4.8",
        )
        items = [
            FindingItem(
                package=pkg_kernel,
                vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-10001", severity=Severity.CRITICAL, cvss_score=9.4, description="In the Linux kernel, the following vulnerability has been resolved: ice: unload driver"),
                patch_status=PatchStatus.UNPATCHED, data_source="ubuntu_oval", vendor_status_raw="needed",
            ),
            FindingItem(
                package=pkg_kernel,
                vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-10006", severity=Severity.CRITICAL, cvss_score=9.2, description="In the Linux kernel, the following vulnerability has been resolved: net: ethernet: mediatek: bug"),
                patch_status=PatchStatus.UNPATCHED, data_source="ubuntu_oval", vendor_status_raw="needed",
            ),
            FindingItem(
                package=pkg_kernel,
                vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-10007", severity=Severity.CRITICAL, cvss_score=9.1, description="In the Linux kernel, the following vulnerability has been resolved: net: gro: no mitigation"),
                patch_status=PatchStatus.UNPATCHED, data_source="ubuntu_oval", vendor_status_raw="needed",
                vendor_status_note="Kernel aktif terdampak; belum ada patch resmi dari Canonical (needed).",
            ),
            FindingItem(
                package=pkg_kernel,
                vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-10002", severity=Severity.HIGH, cvss_score=7.8, epss_score=0.02, description="In the Linux kernel, the following vulnerability has been resolved: btrfs: active fs bug"),
                patch_status=PatchStatus.UNPATCHED, data_source="ubuntu_oval", vendor_status_raw="needed",
                vendor_status_note="Mitigasi resmi Canonical: sudo sysctl -w kernel.unprivileged_userns_clone=0",
            ),
            FindingItem(
                package=pkg_kernel,
                vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-10003", severity=Severity.CRITICAL, cvss_score=9.1, description="netfilter: core active bug"),
                patch_status=PatchStatus.UNPATCHED, data_source="ubuntu_oval", vendor_status_raw="pending", fixed_version="6.8.0-163.163",
                vendor_status_note="Mitigasi resmi Canonical: sudo sysctl -w kernel.unprivileged_userns_clone=0",
            ),
            FindingItem(
                package=pkg_app,
                vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-10004", severity=Severity.LOW, cvss_score=3.1, epss_score=0.001),
                patch_status=PatchStatus.PATCHED_AVAILABLE, fixed_version="5.4.21", data_source="osv",
            ),
            FindingItem(
                package=pkg_app,
                vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-10005", severity=Severity.MEDIUM, cvss_score=5.5, epss_score=0.08),
                patch_status=PatchStatus.PATCHED_AVAILABLE, fixed_version="5.4.21", data_source="osv",
            ),
        ]
        narrowed = filter_actionable_findings(items, loaded_modules=["btrfs", "nf_tables"])
        self.assertEqual([f.vulnerability.vuln_id for f in narrowed], ["CVE-2026-10002", "CVE-2026-10005"])

        short, full = _summarize_cve_text("In the Linux kernel, the following vulnerability has been resolved: netfilter: pf-&gt;vsi_stats overflow " + ("details " * 40))
        self.assertNotIn("&gt;", full)
        self.assertIn("pf->vsi_stats", short)
        self.assertFalse(short.startswith("In the Linux kernel"))
        self.assertLessEqual(len(short), 181)
        self.assertGreater(len(full), len(short))

        servers = [{"id": "s1", "name": "s1", "os": "Ubuntu 24.04", "status": "online", "reboot_required": True, "inactive_kernels": [], "eol_count": 0}]
        nf_unp = _normalize_finding(
            {"id": 10, "vuln_id": "CVE-2026-145930", "package_name": "linux-image-6.8.0-149-generic", "source_name": "linux-signed", "ecosystem": "Ubuntu:24.04:LTS", "installed_version": "6.8.0-149.149", "fixed_version": "6.8.0-163.163", "severity": "CRITICAL", "cvss_score": 9.0, "patch_status": "unpatched"},
            "s1", "s1", "Ubuntu 24.04", is_local=False,
        )
        grps = group_findings_by_package([nf_unp], servers, tab="unpatched")
        pkg_row = grps[0]["packages"][0]
        self.assertIsNone(pkg_row["version_latest"])
        self.assertIsNone(pkg_row["remediation_restart"])
        self.assertFalse(pkg_row["servers"][0]["reboot_required"])
        self.assertTrue(pkg_row["servers"][0]["reboot_pending_note"])

        # Stack grouping collapses multiple npm/php libraries inside one app into per-stack rows
        f_npm1 = _normalize_finding(
            {"id": 11, "vuln_id": "CVE-2026-20001", "package_name": "vite", "source_name": "vite", "ecosystem": "npm", "installed_version": "7.3.6", "fixed_version": "7.3.7", "app_name": "office-lab", "component_role": "Aplikasi & Runtime", "severity": "CRITICAL", "cvss_score": 9.1, "patch_status": "patched_available", "remediation_cmd": "npm install vite@7.3.7"},
            "s1", "s1", "Ubuntu 24.04", is_local=False,
        )
        f_npm2 = _normalize_finding(
            {"id": 12, "vuln_id": "CVE-2026-20002", "package_name": "brace-expansion", "source_name": "brace-expansion", "ecosystem": "npm", "installed_version": "2.1.4", "fixed_version": "2.1.5", "app_name": "office-lab", "component_role": "Aplikasi & Runtime", "severity": "HIGH", "cvss_score": 7.5, "patch_status": "patched_available", "remediation_cmd": "npm install brace-expansion@2.1.5"},
            "s1", "s1", "Ubuntu 24.04", is_local=False,
        )
        f_php = _normalize_finding(
            {"id": 13, "vuln_id": "CVE-2026-20003", "package_name": "symfony/http-foundation", "source_name": "symfony/http-foundation", "ecosystem": "Packagist", "installed_version": "7.4.15", "fixed_version": "7.4.19", "app_name": "office-lab", "component_role": "Aplikasi & Runtime", "severity": "HIGH", "cvss_score": 7.4, "patch_status": "patched_available", "remediation_cmd": "composer require symfony/http-foundation:^7.4.19"},
            "s1", "s1", "Ubuntu 24.04", is_local=False,
        )
        stk_groups = group_findings_by_package([f_npm1, f_npm2, f_php], servers, tab="patched")
        self.assertEqual(len(stk_groups), 1)
        stk_rows = {p["source_pkg"]: p for p in stk_groups[0]["packages"]}
        self.assertEqual(set(stk_rows.keys()), {"Library Node.js (npm)", "Library PHP (Composer)"})
        self.assertEqual(stk_rows["Library Node.js (npm)"]["pkg_count"], 2)
        self.assertIn("npm update", stk_rows["Library Node.js (npm)"]["remediation_update"])
        self.assertIn("vite", stk_rows["Library Node.js (npm)"]["remediation_update"])
        self.assertIn("brace-expansion", stk_rows["Library Node.js (npm)"]["remediation_update"])
        self.assertEqual(stk_rows["Library PHP (Composer)"]["pkg_count"], 1)

        from patchmon.web.dashboard_data import _normalize_up_to_date, group_up_to_date_by_stack
        clean_pkgs = [
            _normalize_up_to_date({"name": "phpseclib/phpseclib", "ecosystem": "Packagist", "installed_version": "3.0.55", "category": "lang_pkg", "app_name": "office-lab", "component_role": "Aplikasi & Runtime"}, "s1", "s1", "Ubuntu 24.04"),
            _normalize_up_to_date({"name": "firebase/php-jwt", "ecosystem": "Packagist", "installed_version": "7.0.5", "category": "lang_pkg", "app_name": "office-lab", "component_role": "Aplikasi & Runtime"}, "s1", "s1", "Ubuntu 24.04"),
            _normalize_up_to_date({"name": "curl", "ecosystem": "Ubuntu:24.04:LTS", "installed_version": "8.5.0", "category": "os"}, "s1", "s1", "Ubuntu 24.04"),
            _normalize_up_to_date({"name": "apache2", "ecosystem": "Ubuntu:24.04:LTS", "installed_version": "2.4.58", "category": "os", "app_name": "apache2", "component_role": "Edge / LB / WAF"}, "s1", "s1", "Ubuntu 24.04"),
            _normalize_up_to_date({"name": "apache2-bin", "ecosystem": "Ubuntu:24.04:LTS", "installed_version": "2.4.58", "category": "os", "app_name": "OS Server", "component_role": "Edge / LB / WAF"}, "s1", "s1", "Ubuntu 24.04"),
            _normalize_up_to_date({"name": "apache2-data", "ecosystem": "Ubuntu:24.04:LTS", "installed_version": "2.4.58", "category": "os", "app_name": "OS Server", "component_role": "Edge / LB / WAF"}, "s1", "s1", "Ubuntu 24.04"),
            _normalize_up_to_date({"name": "apache2-utils", "ecosystem": "Ubuntu:24.04:LTS", "installed_version": "2.4.58", "category": "os", "app_name": "OS Server", "component_role": "Edge / LB / WAF"}, "s1", "s1", "Ubuntu 24.04"),
            _normalize_up_to_date({"name": "nginx", "ecosystem": "Alpine:v3.21", "installed_version": "1.24.0", "category": "os", "app_name": "demo-laravel", "component_role": "Edge / LB / WAF"}, "s1", "s1", "Ubuntu 24.04"),
            _normalize_up_to_date({"name": "nginx-module-njs", "ecosystem": "Alpine:v3.21", "installed_version": "1.24.0", "category": "os", "app_name": "demo-laravel", "component_role": "Edge / LB / WAF"}, "s1", "s1", "Ubuntu 24.04"),
        ]
        latest_groups = group_up_to_date_by_stack(clean_pkgs, servers)
        by_app_latest = {g["app_name"]: g for g in latest_groups}
        self.assertEqual(by_app_latest["office-lab"]["packages"][0]["source_pkg"], "Library PHP (Composer)")
        self.assertEqual(by_app_latest["office-lab"]["packages"][0]["pkg_count"], 2)
        self.assertEqual(by_app_latest["Sistem"]["packages"][0]["source_pkg"], "OS Ubuntu 24.04")
        self.assertNotIn("apache2-bin", by_app_latest)
        self.assertEqual(len(by_app_latest["apache2"]["packages"]), 1)
        self.assertEqual(by_app_latest["apache2"]["packages"][0]["pkg_count"], 4)
        self.assertEqual(by_app_latest["demo-laravel"]["packages"][0]["source_pkg"], "Nginx Proxy & Modules")
        self.assertEqual(by_app_latest["demo-laravel"]["packages"][0]["pkg_count"], 2)

        # Verify hub_matcher preserves agent runtime EOL alongside Hub OS EOL evaluation
        import asyncio
        from patchmon.config import PatchmonConfig
        from patchmon.engine.hub_matcher import match_inventory_on_hub
        with tempfile.TemporaryDirectory() as tmp_hm:
            cfg_hm = PatchmonConfig()
            cfg_hm.feeds.cache_dir = tmp_hm
            raw_v3 = {
                "schema_version": 3,
                "host": {"os_id": "ubuntu", "os_name": "Ubuntu", "os_version": "26.04", "hostname": "aws-ec2"},
                "scan": {"total_packages": 1, "upgradable_packages": 0},
                "packages": [],
                "eol": [
                    {"product_type": "os", "product_slug": "ubuntu", "cycle": "26.04", "is_eol": False, "display_name": "Ubuntu 26.04"},
                    {"product_type": "runtime", "product_slug": "php", "cycle": "7.4", "is_eol": True, "display_name": "PHP 7.4", "eol_date": "2022-11-28"},
                ],
            }
            enriched, _ = asyncio.run(match_inventory_on_hub(cfg_hm, raw_v3))
            self.assertEqual(enriched["summary"]["eol"], 1)
            self.assertTrue(any(e.get("product_slug") == "php" and e.get("is_eol") for e in enriched["eol"]))

        # Verify extended EOL runtime rules (nginx, postgresql) & search relevance + EOL Resume visibility
        from patchmon.collectors.runtime_collector import infer_runtimes_from_docker_images, infer_runtimes_from_os_packages
        from patchmon.models import PackageCategory, PackageItem
        docker_imgs = [
            PackageItem(category=PackageCategory.DOCKER_IMAGE, ecosystem="Docker", name="nginx", installed_version="1.24-alpine", extra={"running_containers": ["demo-laravel-nginx"], "app_name": "demo-laravel"}),
            PackageItem(category=PackageCategory.DOCKER_IMAGE, ecosystem="Docker", name="php", installed_version="7.4-cli-bullseye", extra={"running_containers": ["demo-laravel-web-1"], "runtime_exact_version": "7.4.33", "app_name": "demo-laravel"}),
        ]
        rts = infer_runtimes_from_docker_images(docker_imgs)
        self.assertEqual({r.name: r.installed_version for r in rts}, {"nginx": "1.24", "php": "7.4.33"})
        os_rts = infer_runtimes_from_os_packages([PackageItem(category=PackageCategory.OS, ecosystem="Ubuntu:24.04", name="postgresql-16", installed_version="16.4-0ubuntu0.24.04")])
        self.assertEqual(os_rts[0].extra["eol_slug"], "postgresql")

        # Verify search q='on' ignores generic summary noise in unpatched & hides empty search cleanly
        from patchmon.web.dashboard_data import filter_unified_dashboard
        search_data = {
            "servers": [{"id": "s1", "name": "s1", "os": "Ubuntu 24.04", "status": "online", "reboot_required": False, "eol_count": 1, "eol_records": [{"product_type": "runtime", "product_slug": "php", "display_name": "PHP 7.4", "installed_version": "7.4.33", "cycle": "7.4", "eol_date": "2022-11-28", "is_eol": True, "reference_url": "https://endoflife.date/php"}], "topology": {"apps": [{"name": "demo-laravel", "components": [{"name": "demo-laravel-web-1", "image": "php:7.4-cli-bullseye"}]}]}}],
            "findings": [
                {"drawer_key": "k-os", "server_id": "s1", "server_name": "s1", "vuln_id": "CVE-2026-1000", "package_name": "linux-image", "source_name": "linux", "instance_name": "ubuntu-os", "layer_type": "os", "severity": "HIGH", "cvss_score": 8.0, "patch_bucket": "unpatched", "patch_status": "unpatched", "summary": "Vulnerability on Linux kernel subsystem"},
            ],
            "up_to_date": [],
        }
        vm_on = filter_unified_dashboard(search_data, tab="unpatched", q="on")
        self.assertEqual(vm_on["pkg_total_items"], 0)
        vm_php = filter_unified_dashboard(search_data, tab="unpatched", q="php")
        self.assertEqual(len(vm_php["eol_alerts"]), 1)
        self.assertEqual(vm_php["eol_alerts"][0]["app_name"], "demo-laravel")

        # Verify upstream container runtime advisory parsers (php/php-src GHSA, nginx.org, nodejs/security-wg)
        from patchmon.feeds.upstream_advisories import (
            parse_nginx_security_html,
            parse_nodejs_secwg_advisories,
            parse_php_ghsa_advisories,
        )
        php_hits = parse_php_ghsa_advisories([
            {
                "ghsa_id": "GHSA-test-1", "cve_id": "CVE-2026-150691", "severity": "critical",
                "summary": "OPcache shared memory overflow", "cvss_severities": {"cvss_v4": {"score": 9.2}},
                "vulnerabilities": [{"vulnerable_version_range": "< 8.2.37", "patched_versions": "8.2.37"}],
            },
            {
                "ghsa_id": "GHSA-test-win", "cve_id": "CVE-2024-4577", "severity": "critical",
                "summary": "Argument injection in PHP-CGI on Windows",
                "vulnerabilities": [{"vulnerable_version_range": "< 8.2.20", "patched_versions": "8.2.20"}],
            },
            {
                "ghsa_id": "GHSA-test-jit", "cve_id": "CVE-2026-150699", "severity": "high",
                "summary": "JIT memory corruption",
                "vulnerabilities": [{"vulnerable_version_range": "< 8.2.37", "patched_versions": "8.2.37"}],
            },
            {
                "ghsa_id": "GHSA-test-fpm", "cve_id": "CVE-2026-129289", "severity": "high",
                "summary": "PHP-FPM request smuggling",
                "vulnerabilities": [{"vulnerable_version_range": "< 8.2.37", "patched_versions": "8.2.37"}],
            },
            {
                "ghsa_id": "GHSA-test-2", "cve_id": "CVE-2026-999999", "severity": "high",
                "summary": "PHP 8.4 only",
                "vulnerabilities": [{"vulnerable_version_range": ">= 8.4.0, < 8.4.2", "patched_versions": "8.4.2"}],
            },
        ], "7.4.33", location_hint="docker-image:php:7.4-cli-bullseye")
        self.assertEqual([h["vuln_id"] for h in php_hits], ["CVE-2026-150691"])
        self.assertEqual(php_hits[0]["cvss_score"], 9.2)

        ngx_html = '<li><p>Body UAF<br><a href="https://www.cve.org/CVERecord?id=CVE-2026-137663">CVE-2026-137663</a><br>Not vulnerable: 1.31.11+, 1.30.9+<br>Vulnerable: 0.8.21-1.31.10</p></li>'
        self.assertEqual([h["vuln_id"] for h in parse_nginx_security_html(ngx_html, "1.24.0")], ["CVE-2026-137663"])
        self.assertEqual(parse_nginx_security_html(ngx_html, "1.31.11"), [])

        node_hits = parse_nodejs_secwg_advisories({"1": {"cve": ["CVE-2025-1111"], "vulnerable": "18.x || ^20.0.0", "patched": "^18.20.1", "severity": "high"}}, "18.19.0")
        self.assertEqual([h["vuln_id"] for h in node_hits], ["CVE-2025-1111"])

        # Verify Debian embedded source version comparison suppresses Samba binary false positives (2:2.11.0+samba4.22.11 vs 2:4.13.2)
        from patchmon.engine.matcher import (
            apply_poc_links,
            collect_upstream_container_runtime_findings,
            deduplicate_container_and_bind_findings,
            match_debian_findings,
        )
        from patchmon.models import AuthoritativeLink, EolRecord, FindingItem, PatchStatus, Severity, VulnerabilityInfo
        samba_pkg = PackageItem(
            category=PackageCategory.OS, ecosystem="Debian:13", name="libldb2", source_name="samba",
            installed_version="2:2.11.0+samba4.22.11+dfsg-0+deb13u1", location_path="docker://backend/var/lib/dpkg/status",
        )
        samba_tracker = {"samba": [{"vuln_id": "CVE-2020-1472", "status": "resolved", "fixed_version": "2:4.13.2+dfsg-2", "severity": "CRITICAL"}]}
        self.assertEqual(match_debian_findings([samba_pkg], samba_tracker, False, {}, {}, include_docker=True), [])

        # Verify multi-version Nginx EOL cycle separation (1.27 active vs 1.24 EOL)
        ngx_127 = PackageItem(
            category=PackageCategory.RUNTIME, ecosystem="Docker", name="nginx", installed_version="1.27",
            location_path="docker-image:nginx:1.27-alpine",
            extra={"source_kind": "docker_image", "eol_slug": "nginx", "normalized_version": "1.27", "app_name": "vpn-only", "running_containers": ["vpn-only-nginx"]},
        )
        ngx_124 = PackageItem(
            category=PackageCategory.RUNTIME, ecosystem="Docker", name="nginx", installed_version="1.24",
            location_path="docker-image:nginx:1.24-alpine",
            extra={"source_kind": "docker_image", "eol_slug": "nginx", "normalized_version": "1.24", "app_name": "demo-laravel", "running_containers": ["demo-laravel-nginx"]},
        )
        os_ngx_127 = PackageItem(
            category=PackageCategory.OS, ecosystem="Alpine:v3.21", name="nginx", installed_version="1.27.5-r0",
            location_path="docker://vpn-only-nginx/lib/apk/db/installed",
        )
        os_ngx_124 = PackageItem(
            category=PackageCategory.OS, ecosystem="Alpine:v3.17", name="nginx", installed_version="1.24.0-r0",
            location_path="docker://demo-laravel-nginx/lib/apk/db/installed",
        )
        eol_multi = {
            "nginx": EolRecord(product_type="runtime", product_slug="nginx", display_name="Nginx 1.27", installed_version="1.27", cycle="1.27", latest_in_cycle="1.27.5", is_eol=False, reference_url="https://endoflife.date/nginx"),
            "nginx:1.27": EolRecord(product_type="runtime", product_slug="nginx", display_name="Nginx 1.27", installed_version="1.27", cycle="1.27", latest_in_cycle="1.27.5", is_eol=False, reference_url="https://endoflife.date/nginx"),
            "nginx:1.24": EolRecord(product_type="runtime", product_slug="nginx", display_name="Nginx 1.24", installed_version="1.24", cycle="1.24", latest_in_cycle="1.24.0", is_eol=True, reference_url="https://endoflife.date/nginx"),
        }

        class _StubNvd:
            fetcher = None

        class _StubUpstream:
            async def fetch_nginx_advisories(self, ver: str):
                return parse_nginx_security_html(ngx_html, ver)

        rt_findings = asyncio.run(collect_upstream_container_runtime_findings(
            _StubNvd(), [ngx_127, ngx_124], [os_ngx_127, os_ngx_124], eol_multi, {}, {}, upstream_feed=_StubUpstream()
        ))
        self.assertEqual(len(rt_findings), 1)
        self.assertEqual(rt_findings[0].package.installed_version, "1.24.0")
        self.assertEqual(rt_findings[0].package.extra["app_name"], "demo-laravel")

        # Verify bind-mount dedup collapses duplicate container vs host lockfile findings & keeps PoC links distinct from KEV
        f_docker = FindingItem(
            package=PackageItem(category=PackageCategory.LANG_PKG, ecosystem="Packagist", name="laravel/framework", installed_version="8.0.0", location_path="docker://web-1/var/www/composer.lock", extra={"app_name": "demo-laravel"}),
            vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-145930", severity=Severity.HIGH, is_kev=False),
            patch_status=PatchStatus.UNPATCHED, data_source="osv",
        )
        f_host = FindingItem(
            package=PackageItem(category=PackageCategory.LANG_PKG, ecosystem="Packagist", name="laravel/framework", installed_version="8.0.0", location_path="/var/www/composer.lock", extra={"app_name": "demo-laravel", "cicd": True}),
            vulnerability=VulnerabilityInfo(vuln_id="CVE-2026-145930", severity=Severity.HIGH, is_kev=False),
            patch_status=PatchStatus.UNPATCHED, data_source="osv",
        )
        deduped = deduplicate_container_and_bind_findings([f_host, f_docker])
        self.assertEqual(len(deduped), 1)
        self.assertTrue(deduped[0].package.location_path.startswith("docker://"))
        apply_poc_links(deduped, {"CVE-2026-145930": [{"label": "PoC GitHub (B1a0k/pcx)", "type": "poc", "url": "https://github.com/B1a0k/pcx"}]})
        self.assertFalse(deduped[0].vulnerability.is_kev)
        self.assertEqual([r.url for r in deduped[0].vulnerability.references if r.type == "poc"], ["https://github.com/B1a0k/pcx"])

        # Verify UNKNOWN severity derives from computed CVSS vector and alert guidance includes PoC Publik + mitigation
        from patchmon.alerts.evaluator import _build_finding_alert_guidance
        from patchmon.engine.matcher import _build_vuln_info
        v_unknown = _build_vuln_info("CVE-2026-125350", "UNKNOWN", None, None, [], None, [], {}, {}, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(v_unknown.severity, Severity.CRITICAL)
        lbl, has_p, mit = _build_finding_alert_guidance(deduped[0])
        self.assertFalse(has_p)
        self.assertIn("PoC Publik", lbl)
        self.assertIn("https://github.com/B1a0k/pcx", mit)


if __name__ == "__main__":
    unittest.main()
